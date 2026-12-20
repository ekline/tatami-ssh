use super::*;
use crate::json::Value;
use crate::text::{escape_bytes, quoted};
use alloc::string::ToString;
use core::fmt;
use tatami_ssh::keys::trust::TrustDecision;
use tatami_ssh::tcp::handshake::{OwnedIdentification, SkippedMessage};
use tatami_ssh::tcp::negotiate::{Direction, Negotiated, StrictKex, is_aead};
use tatami_ssh::tcp::wire::kexinit::{KexName, OwnedKexInit, classify_kex_name};
use tatami_ssh::tcp::wire::msg;
use tatami_ssh::tcp::wire::transport::disconnect_reason;

impl Report {
    /// Writes the human-readable report. All peer-supplied text is
    /// escaped; lists are printed in advertised order and each direction
    /// separately; advertised and selected values are shown side by side.
    pub fn write_text(&self, w: &mut dyn fmt::Write) -> fmt::Result {
        writeln!(w, "Target: {}", target(&self.host, self.port))?;
        match (self.peer, self.local) {
            (Some(peer), Some(local)) => {
                writeln!(w, "Connected to: {peer} (local address {local})")?;
            }
            (Some(peer), None) => writeln!(w, "Connected to: {peer}")?,
            _ => writeln!(w, "Connected to: (not connected)")?,
        }

        if let Some(h) = &self.handshake {
            self.write_observed(w, h)?;
        }

        writeln!(
            w,
            "Outcome: {} (code: {})",
            completion_line(&self.completion, self.handshake.as_ref()),
            self.completion.code()
        )?;
        writeln!(w, "User authentication: not attempted")?;
        writeln!(w, "user_authenticated: false")?;
        writeln!(w, "Rekeying: not supported by this diagnostic")?;
        if let Some(e) = self.elapsed {
            writeln!(w, "Elapsed after connect: {:.3}s", e.as_secs_f64())?;
        }
        Ok(())
    }

    fn write_observed(&self, w: &mut dyn fmt::Write, h: &HandshakeReport) -> fmt::Result {
        writeln!(
            w,
            "Client identification sent: {}",
            escape_bytes(&h.client_identification)
        )?;
        for line in &h.server_prelude_lines {
            writeln!(w, "Server pre-identification line: {}", quoted(line))?;
        }
        match &h.server_identification {
            Some(i) => {
                writeln!(w, "Server identification: {}", escape_bytes(&i.line))?;
                writeln!(w, "  protocol version: {}", i.protocol_version)?;
                writeln!(w, "  software version: {}", i.software_version)?;
                if let Some(c) = &i.comments {
                    writeln!(w, "  comments: {}", quoted(c))?;
                }
                for a in &h.server_identification_anomalies {
                    writeln!(w, "  anomaly: {a}")?;
                }
            }
            None => writeln!(w, "Server identification: not received")?,
        }
        for m in &h.skipped_messages {
            write_skipped(w, m)?;
        }

        write_negotiation(w, h, &self.completion)?;
        write_strict_kex(w, h)?;
        write_host_key(w, h)?;
        write_trust(w, &self.trust, self.lookup_name.as_deref(), h)?;

        writeln!(w, "Protected transport:")?;
        writeln!(w, "  NEWKEYS sent: {}", yes_no(h.newkeys_sent))?;
        writeln!(w, "  NEWKEYS received: {}", yes_no(h.newkeys_received))?;
        writeln!(w, "  protected packets sent: {}", h.protected_packets_sent)?;
        writeln!(
            w,
            "  protected packets received: {}",
            h.protected_packets_received
        )?;

        write_ext_info(w, h)?;

        match &h.service_accepted {
            Some(s) => writeln!(w, "Service accepted: {}", escape_bytes(s.as_bytes()))?,
            None => writeln!(w, "Service: SERVICE_ACCEPT not received")?,
        }
        if let Some(d) = &h.server_disconnect {
            writeln!(
                w,
                "Server DISCONNECT: reason {}{}: {}",
                d.reason_code,
                reason_suffix(d.reason_code),
                quoted(&d.description)
            )?;
        }
        Ok(())
    }
}

fn write_skipped(w: &mut dyn fmt::Write, m: &SkippedMessage) -> fmt::Result {
    match m {
        SkippedMessage::Ignored { data_len } => {
            writeln!(w, "Server SSH_MSG_IGNORE: {data_len} data byte(s)")
        }
        SkippedMessage::Debug {
            always_display,
            message,
            language_tag,
        } => writeln!(
            w,
            "Server SSH_MSG_DEBUG (always_display={always_display}, lang={}): {}",
            quoted(language_tag),
            quoted(message)
        ),
        SkippedMessage::Unimplemented { sequence_number } => {
            writeln!(
                w,
                "Server SSH_MSG_UNIMPLEMENTED for sequence {sequence_number}"
            )
        }
    }
}

/// One negotiated field: both advertised lists and the selection.
fn write_field(
    w: &mut dyn fmt::Write,
    label: &str,
    client: &[String],
    server: Option<&[String]>,
    selected: Option<&str>,
    note: Option<&str>,
) -> fmt::Result {
    writeln!(w, "  {label}:")?;
    writeln!(w, "    client advertised: {}", list(client))?;
    match server {
        Some(s) => writeln!(w, "    server advertised: {}", list(s))?,
        None => writeln!(w, "    server advertised: (no server KEXINIT)")?,
    }
    match selected {
        Some(s) => writeln!(w, "    selected: {}", escape_bytes(s.as_bytes()))?,
        None => writeln!(w, "    selected: (none)")?,
    }
    if let Some(n) = note {
        writeln!(w, "    note: {n}")?;
    }
    Ok(())
}

fn write_negotiation(
    w: &mut dyn fmt::Write,
    h: &HandshakeReport,
    completion: &Completion,
) -> fmt::Result {
    let c = &h.advertised.client;
    let s = h.advertised.server.as_ref();
    let sel = h.selected.as_ref();
    writeln!(
        w,
        "Algorithm negotiation (RFC 4253 §7.1; markers are never selected):"
    )?;
    let selected_kex = sel.map(|n| n.kex.as_str());
    write_field(
        w,
        "KEX",
        &c.kex_algorithms,
        s.map(|s| &s.kex_algorithms[..]),
        selected_kex,
        (selected_kex == Some("curve25519-sha256")).then_some(
            "classical compatibility method selected; use --require-hybrid-kex to refuse it",
        ),
    )?;
    write_field(
        w,
        "Host-key algorithm",
        &c.server_host_key_algorithms,
        s.map(|s| &s.server_host_key_algorithms[..]),
        sel.map(|n| n.host_key.as_str()),
        None,
    )?;
    write_field(
        w,
        "Cipher client->server",
        &c.encryption_client_to_server,
        s.map(|s| &s.encryption_client_to_server[..]),
        sel.map(|n| n.encryption_client_to_server.as_str()),
        None,
    )?;
    write_field(
        w,
        "Cipher server->client",
        &c.encryption_server_to_client,
        s.map(|s| &s.encryption_server_to_client[..]),
        sel.map(|n| n.encryption_server_to_client.as_str()),
        None,
    )?;
    let aead_note = "MAC lists ignored per draft-miller-sshm-aes-gcm-01 §2 (AEAD cipher)";
    write_field(
        w,
        "MAC client->server",
        &c.mac_client_to_server,
        s.map(|s| &s.mac_client_to_server[..]),
        sel.map(|n| n.mac_client_to_server.as_str()),
        sel.filter(|n| is_aead(n.encryption_client_to_server.as_bytes()))
            .map(|_| aead_note),
    )?;
    write_field(
        w,
        "MAC server->client",
        &c.mac_server_to_client,
        s.map(|s| &s.mac_server_to_client[..]),
        sel.map(|n| n.mac_server_to_client.as_str()),
        sel.filter(|n| is_aead(n.encryption_server_to_client.as_bytes()))
            .map(|_| aead_note),
    )?;
    write_field(
        w,
        "Compression client->server",
        &c.compression_client_to_server,
        s.map(|s| &s.compression_client_to_server[..]),
        sel.map(|n| n.compression_client_to_server.as_str()),
        None,
    )?;
    write_field(
        w,
        "Compression server->client",
        &c.compression_server_to_client,
        s.map(|s| &s.compression_server_to_client[..]),
        sel.map(|n| n.compression_server_to_client.as_str()),
        None,
    )?;
    writeln!(
        w,
        "  Markers offered by client: {}",
        list(&markers(&c.kex_algorithms))
    )?;
    match s {
        Some(s) => {
            writeln!(
                w,
                "  Markers offered by server: {}",
                list(&markers(&s.kex_algorithms))
            )?;
            writeln!(
                w,
                "  EXT_INFO advertised by server (ext-info-s): {}",
                yes_no(s.kex_algorithms.iter().any(|n| n == "ext-info-s"))
            )?;
            writeln!(
                w,
                "  Server first_kex_packet_follows: {}",
                s.first_kex_packet_follows
            )?;
            if h.server_guess_discarded {
                writeln!(
                    w,
                    "  Server guessed wrong; its first KEX packet was discarded"
                )?;
            }
        }
        None => writeln!(w, "  Markers offered by server: (no server KEXINIT)")?,
    }
    let result = match (sel, completion, s) {
        (Some(_), _, _) => String::from("negotiated"),
        (None, Completion::NegotiationFailed(e), _) => {
            alloc::format!("failed; {}", negotiation_failure(e, c, s))
        }
        (None, _, None) => String::from("not reached (no server KEXINIT)"),
        (None, _, Some(_)) => String::from("not performed"),
    };
    writeln!(w, "  Result: {result}")
}

/// Names of the failing field's two lists, for a negotiation failure
/// message that shows what each side offered.
fn negotiation_failure(e: &NegotiationError, c: &OwnedKexInit, s: Option<&OwnedKexInit>) -> String {
    let offered = |what: &str, cl: &[String], sv: Option<&[String]>| {
        alloc::format!(
            "no common {what}; client offered {}, server offered {}",
            list(cl),
            sv.map(list).unwrap_or_else(|| String::from("(nothing)"))
        )
    };
    match e {
        NegotiationError::NoCommonKex => offered(
            "key-exchange method (markers excluded)",
            &c.kex_algorithms,
            s.map(|s| &s.kex_algorithms[..]),
        ),
        NegotiationError::NoCommonHostKey => offered(
            "host-key algorithm",
            &c.server_host_key_algorithms,
            s.map(|s| &s.server_host_key_algorithms[..]),
        ),
        NegotiationError::NoCommonCipher(d) => {
            let (cl, sv) = match d {
                Direction::ClientToServer => (
                    &c.encryption_client_to_server,
                    s.map(|s| &s.encryption_client_to_server[..]),
                ),
                Direction::ServerToClient => (
                    &c.encryption_server_to_client,
                    s.map(|s| &s.encryption_server_to_client[..]),
                ),
            };
            offered(&alloc::format!("cipher {d}"), cl, sv)
        }
        NegotiationError::NoCommonCompression(d) => {
            let (cl, sv) = match d {
                Direction::ClientToServer => (
                    &c.compression_client_to_server,
                    s.map(|s| &s.compression_client_to_server[..]),
                ),
                Direction::ServerToClient => (
                    &c.compression_server_to_client,
                    s.map(|s| &s.compression_server_to_client[..]),
                ),
            };
            offered(&alloc::format!("compression algorithm {d}"), cl, sv)
        }
        NegotiationError::NoMacImplemented(_) | NegotiationError::UnsupportedSelection { .. } => {
            e.to_string()
        }
    }
}

fn write_strict_kex(w: &mut dyn fmt::Write, h: &HandshakeReport) -> fmt::Result {
    let s: &StrictKex = &h.strict_kex;
    writeln!(w, "Strict KEX (draft-ietf-sshm-strict-kex):")?;
    writeln!(
        w,
        "  offered by client: {}",
        marker_names(s.offered_pre_standard, s.offered_standard, "kex-strict-c")
    )?;
    if h.advertised.server.is_some() {
        writeln!(
            w,
            "  offered by server: {}",
            marker_names(s.server_pre_standard, s.server_standard, "kex-strict-s")
        )?;
    } else {
        writeln!(w, "  offered by server: (no server KEXINIT)")?;
    }
    writeln!(w, "  negotiated: {}", s.negotiated)?;
    writeln!(
        w,
        "  KEXINIT was first packet: {}",
        match h.kexinit_was_first_packet {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        }
    )
}

fn marker_names(pre_standard: bool, standard: bool, base: &str) -> String {
    let mut names = Vec::new();
    if pre_standard {
        names.push(alloc::format!("{base}-v00@openssh.com (pre-standard)"));
    }
    if standard {
        names.push(alloc::format!("{base} (standard)"));
    }
    if names.is_empty() {
        String::from("(none)")
    } else {
        names.join(", ")
    }
}

fn write_host_key(w: &mut dyn fmt::Write, h: &HandshakeReport) -> fmt::Result {
    let Some(k) = &h.host_key else {
        return writeln!(w, "Server host key: not received");
    };
    writeln!(w, "Server host key:")?;
    writeln!(w, "  algorithm: {}", escape_bytes(k.algorithm.as_bytes()))?;
    writeln!(w, "  fingerprint: {}", k.fingerprint)?;
    writeln!(w, "  blob length: {} byte(s)", k.blob_len)?;
    writeln!(
        w,
        "  signature: {}",
        match h.signature_valid {
            Some(true) => "valid",
            Some(false) => "invalid",
            None => "not verified",
        }
    )?;
    if let Some(e) = &h.signature_error {
        writeln!(w, "  signature error: {}", escape_bytes(e.as_bytes()))?;
    }
    Ok(())
}

fn write_trust(
    w: &mut dyn fmt::Write,
    trust: &TrustConfig,
    lookup_name: Option<&str>,
    h: &HandshakeReport,
) -> fmt::Result {
    writeln!(w, "Host trust:")?;
    write_trust_source(w, trust, lookup_name)?;
    writeln!(w, "  result: {}", trust_text(h.trust))
}

fn write_trust_source(
    w: &mut dyn fmt::Write,
    trust: &TrustConfig,
    lookup_name: Option<&str>,
) -> fmt::Result {
    match trust {
        TrustConfig::Pin(pin) => {
            writeln!(w, "  source: pinned fingerprint (--host-key-sha256)")?;
            writeln!(w, "  pinned: {pin}")
        }
        TrustConfig::KnownHostsFile(path) => {
            writeln!(
                w,
                "  source: known_hosts file (--known-hosts) {}",
                escape_bytes(path.display().to_string().as_bytes())
            )?;
            match lookup_name {
                Some(name) => writeln!(w, "  lookup name: {}", escape_bytes(name.as_bytes())),
                None => writeln!(w, "  lookup name: (not bound)"),
            }
        }
    }
}

fn write_ext_info(w: &mut dyn fmt::Write, h: &HandshakeReport) -> fmt::Result {
    let Some(e) = &h.ext_info else {
        return writeln!(w, "EXT_INFO (RFC 8308): protected phase not reached");
    };
    writeln!(w, "EXT_INFO (RFC 8308):")?;
    writeln!(w, "  received: {}", yes_no(e.received))?;
    match &e.server_sig_algs {
        Some(algs) => writeln!(w, "  server-sig-algs: {}", list(algs))?,
        None => writeln!(w, "  server-sig-algs: (absent)")?,
    }
    let others: Vec<String> = e
        .extension_names
        .iter()
        .filter(|n| n.as_str() != "server-sig-algs")
        .cloned()
        .collect();
    writeln!(w, "  other extensions: {}", list(&others))
}

fn completion_line(c: &Completion, h: Option<&HandshakeReport>) -> String {
    match c {
        Completion::Complete => String::from(
            "completed; key exchange, host-key verification, host trust \
             and service request all succeeded",
        ),
        Completion::HostNotTrusted {
            reason: UntrustedReason::FingerprintMismatch,
        } => String::from(
            "host key not trusted; presented fingerprint does not match \
             --host-key-sha256 (no NEWKEYS sent)",
        ),
        Completion::HostNotTrusted { reason } => alloc::format!(
            "host key not trusted; {}{} (no NEWKEYS sent)",
            reason.describe(),
            reason
                .line()
                .map(|l| alloc::format!(" at known_hosts line {l}"))
                .unwrap_or_default()
        ),
        // The error names an operator-supplied path: escape it like
        // every other untrusted text in the report.
        Completion::TrustConfiguration(e) => alloc::format!(
            "not started; trust configuration unusable ({}): {}",
            e.code(),
            escape_bytes(e.to_string().as_bytes())
        ),
        Completion::SignatureInvalid => {
            String::from("host signature over the exchange hash is invalid")
        }
        Completion::NegotiationFailed(e) => match h {
            Some(h) => alloc::format!(
                "negotiation failed; {}",
                negotiation_failure(e, &h.advertised.client, h.advertised.server.as_ref())
            ),
            None => alloc::format!("negotiation failed; {e}"),
        },
        Completion::StrictKexViolation { detail } => {
            alloc::format!("strict KEX violation: {}", escape_bytes(detail.as_bytes()))
        }
        Completion::ProtocolError(v) => alloc::format!("protocol error: {v}"),
        Completion::ServerDisconnected {
            reason_code,
            description,
        } => alloc::format!(
            "server disconnected; reason {reason_code}{}: {}",
            reason_suffix(*reason_code),
            quoted(description)
        ),
        Completion::RekeyNotSupported => String::from(
            "server requested a re-exchange; not supported by this diagnostic (DISCONNECT sent)",
        ),
        Completion::UnexpectedMessage { number, phase } => alloc::format!(
            "unexpected {} while {phase}",
            msg::name(*number)
                .map(String::from)
                .unwrap_or_else(|| alloc::format!("message number {number}"))
        ),
        Completion::TagMismatch => String::from("protected packet failed authentication"),
        Completion::Eof { phase } => {
            alloc::format!("incomplete; connection closed by peer while {phase}")
        }
        Completion::InputOverflow(o) => alloc::format!("incomplete; {o}"),
        Completion::Limit(l) => alloc::format!("incomplete; limit exceeded: {l}"),
        Completion::TimedOut {
            phase,
            pending_bytes,
        } => alloc::format!(
            "incomplete; deadline passed while {phase} ({pending_bytes} unparsed byte(s))"
        ),
        Completion::Io { phase, error } => {
            alloc::format!("incomplete; socket error while {phase}: {error}")
        }
        Completion::ConnectFailed(e) => alloc::format!("not connected; {e}"),
        Completion::NotStarted(e) => alloc::format!("not started; {e}"),
    }
}

fn reason_suffix(code: u32) -> String {
    disconnect_reason::name(code)
        .map(|n| alloc::format!(" ({n})"))
        .unwrap_or_default()
}

fn markers(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|n| classify_kex_name(n.as_bytes()) != KexName::Method)
        .cloned()
        .collect()
}

const fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn target(host: &str, port: u16) -> String {
    if host.contains(':') {
        alloc::format!("[{host}]:{port}")
    } else {
        alloc::format!("{host}:{port}")
    }
}

fn list(names: &[String]) -> String {
    let mut out = String::from("[");
    for (i, n) in names.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&escape_bytes(n.as_bytes()));
    }
    out.push(']');
    out
}

// ----- JSON ----------------------------------------------------------

impl Report {
    /// One JSON object (schema 1, `event: "tcp_handshake"`); see the
    /// module documentation for the field list. Raw bytes are lossy UTF-8
    /// text plus hex; no key material is present.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let h = self.handshake.as_ref();
        let (trust_source, mut untrusted_reason, trust_line) = match h.and_then(|h| h.trust) {
            Some(TrustDecision::Trusted { source }) => (Some(source.code()), None, source.line()),
            Some(TrustDecision::Untrusted { reason }) => (None, Some(reason.code()), reason.line()),
            None => (None, None, None),
        };
        // Stable code, as in the QUIC report; the message is in `outcome`.
        let trust_error = match &self.completion {
            Completion::TrustConfiguration(e) => {
                untrusted_reason = Some(e.code());
                Some(e.code())
            }
            _ => None,
        };
        let negotiation_error_code = match &self.completion {
            Completion::NegotiationFailed(e) => Some(e.code()),
            _ => None,
        };
        Value::object()
            .field("schema", 1u64)
            .field("event", "tcp_handshake")
            .field(
                "target",
                Value::object()
                    .field("host", self.host.as_str())
                    .field("port", u64::from(self.port)),
            )
            .opt("peer", self.peer.map(|a| a.to_string()))
            .opt("local", self.local.map(|a| a.to_string()))
            .opt(
                "pinned_fingerprint_sha256",
                self.trust.pin().map(|p| p.to_string()),
            )
            .opt(
                "known_hosts_file",
                self.trust
                    .known_hosts_file()
                    .map(|p| p.display().to_string()),
            )
            .opt("known_hosts_lookup", self.lookup_name.clone())
            .opt("phase", h.map(|h| h.phase.code()))
            .opt(
                "client_identification",
                h.map(|h| Value::lossy_text(&h.client_identification)),
            )
            .field(
                "server_prelude_lines",
                Value::Array(
                    h.map(|h| {
                        h.server_prelude_lines
                            .iter()
                            .map(|l| bytes_record(l))
                            .collect()
                    })
                    .unwrap_or_default(),
                ),
            )
            .opt(
                "server_identification",
                h.and_then(|h| h.server_identification.as_ref().map(|i| ident_record(i, h))),
            )
            .field(
                "skipped_messages",
                Value::Array(
                    h.map(|h| h.skipped_messages.iter().map(skipped_record).collect())
                        .unwrap_or_default(),
                ),
            )
            .opt(
                "advertised",
                h.map(|h| {
                    Value::object()
                        .field("client", kexinit_record(&h.advertised.client))
                        .opt("server", h.advertised.server.as_ref().map(kexinit_record))
                }),
            )
            .opt(
                "selected",
                h.and_then(|h| h.selected.as_ref()).map(selected_record),
            )
            .opt("strict_kex", h.map(|h| strict_kex_record(&h.strict_kex)))
            .opt(
                "kexinit_was_first_packet",
                h.and_then(|h| h.kexinit_was_first_packet),
            )
            .field(
                "server_guess_discarded",
                h.is_some_and(|h| h.server_guess_discarded),
            )
            .opt(
                "host_key",
                h.and_then(|h| h.host_key.as_ref()).map(|k| {
                    Value::object()
                        .field("algorithm", k.algorithm.as_str())
                        .field("fingerprint_sha256", k.fingerprint.to_string())
                        .field("blob_len", k.blob_len)
                }),
            )
            .opt(
                "fingerprint_sha256",
                h.and_then(|h| h.host_key.as_ref())
                    .map(|k| k.fingerprint.to_string()),
            )
            .opt(
                "host_key_signature_valid",
                h.and_then(|h| h.signature_valid),
            )
            .opt(
                "signature_error",
                h.and_then(|h| h.signature_error.as_deref()),
            )
            .field("trust_policy", self.trust.mode())
            .opt(
                "host_trusted",
                h.and_then(|h| h.trust).map(|t| t.is_trusted()),
            )
            .opt("trust_source", trust_source)
            .opt("trust_line", trust_line)
            .opt("untrusted_reason", untrusted_reason)
            .opt("trust_error", trust_error)
            .field(
                "key_exchange_completed",
                h.is_some_and(|h| h.newkeys_sent && h.newkeys_received),
            )
            .field("newkeys_sent", h.is_some_and(|h| h.newkeys_sent))
            .field("newkeys_received", h.is_some_and(|h| h.newkeys_received))
            .field(
                "protected_packets_sent",
                h.map_or(0, |h| h.protected_packets_sent),
            )
            .field(
                "protected_packets_received",
                h.map_or(0, |h| h.protected_packets_received),
            )
            .opt(
                "ext_info",
                h.and_then(|h| h.ext_info.as_ref()).map(|e| {
                    Value::object()
                        .field("received", e.received)
                        .opt(
                            "server_sig_algs",
                            e.server_sig_algs
                                .as_ref()
                                .map(|a| Value::strings(a.iter().cloned())),
                        )
                        .field(
                            "extension_names",
                            Value::strings(e.extension_names.iter().cloned()),
                        )
                }),
            )
            .opt(
                "service_accepted",
                h.and_then(|h| h.service_accepted.as_deref()),
            )
            .opt(
                "server_disconnect",
                h.and_then(|h| h.server_disconnect.as_ref()).map(|d| {
                    Value::object()
                        .field("reason_code", d.reason_code)
                        .opt("reason_name", disconnect_reason::name(d.reason_code))
                        .field("description", Value::lossy_text(&d.description))
                        .field("description_hex", Value::hex(&d.description))
                }),
            )
            .field("outcome", completion_line(&self.completion, h))
            .field("outcome_code", self.completion.code())
            .opt("negotiation_error_code", negotiation_error_code)
            .field("user_authenticated", false)
            .field("rekey_supported", false)
            .opt(
                "elapsed_ms",
                self.elapsed
                    .map(|e| u64::try_from(e.as_millis()).unwrap_or(u64::MAX)),
            )
            .build()
    }
}

fn bytes_record(bytes: &[u8]) -> Value {
    Value::object()
        .field("text", Value::lossy_text(bytes))
        .field("hex", Value::hex(bytes))
        .build()
}

fn ident_record(i: &OwnedIdentification, h: &HandshakeReport) -> Value {
    Value::object()
        .field("line", Value::lossy_text(&i.line))
        .field("protocol_version", i.protocol_version.as_str())
        .field("software_version", i.software_version.as_str())
        .opt("comments", i.comments.as_deref().map(Value::lossy_text))
        .opt("comments_hex", i.comments.as_deref().map(Value::hex))
        .field(
            "anomalies",
            Value::strings(h.server_identification_anomalies.iter().map(|a| a.code())),
        )
        .build()
}

fn skipped_record(m: &SkippedMessage) -> Value {
    match m {
        SkippedMessage::Ignored { data_len } => Value::object()
            .field("type", "ignore")
            .field("data_len", *data_len)
            .build(),
        SkippedMessage::Debug {
            always_display,
            message,
            language_tag,
        } => Value::object()
            .field("type", "debug")
            .field("always_display", *always_display)
            .field("message", Value::lossy_text(message))
            .field("message_hex", Value::hex(message))
            .field("language_tag", Value::lossy_text(language_tag))
            .build(),
        SkippedMessage::Unimplemented { sequence_number } => Value::object()
            .field("type", "unimplemented")
            .field("sequence_number", *sequence_number)
            .build(),
    }
}

fn kexinit_record(k: &OwnedKexInit) -> Value {
    let strings = |v: &[String]| Value::strings(v.iter().cloned());
    Value::object()
        .field("cookie_hex", Value::hex(&k.cookie))
        .field("kex_algorithms", strings(&k.kex_algorithms))
        .field("kex_markers", strings(&markers(&k.kex_algorithms)))
        .field(
            "server_host_key_algorithms",
            strings(&k.server_host_key_algorithms),
        )
        .field(
            "encryption_client_to_server",
            strings(&k.encryption_client_to_server),
        )
        .field(
            "encryption_server_to_client",
            strings(&k.encryption_server_to_client),
        )
        .field("mac_client_to_server", strings(&k.mac_client_to_server))
        .field("mac_server_to_client", strings(&k.mac_server_to_client))
        .field(
            "compression_client_to_server",
            strings(&k.compression_client_to_server),
        )
        .field(
            "compression_server_to_client",
            strings(&k.compression_server_to_client),
        )
        .field(
            "languages_client_to_server",
            strings(&k.languages_client_to_server),
        )
        .field(
            "languages_server_to_client",
            strings(&k.languages_server_to_client),
        )
        .field("first_kex_packet_follows", k.first_kex_packet_follows)
        .field("reserved", k.reserved)
        .build()
}

fn selected_record(n: &Negotiated) -> Value {
    Value::object()
        .field("kex", n.kex.as_str())
        .field("host_key", n.host_key.as_str())
        .field(
            "encryption_client_to_server",
            n.encryption_client_to_server.as_str(),
        )
        .field(
            "encryption_server_to_client",
            n.encryption_server_to_client.as_str(),
        )
        .field("mac_client_to_server", n.mac_client_to_server.as_str())
        .field("mac_server_to_client", n.mac_server_to_client.as_str())
        .field(
            "compression_client_to_server",
            n.compression_client_to_server.as_str(),
        )
        .field(
            "compression_server_to_client",
            n.compression_server_to_client.as_str(),
        )
        .field("ext_info", n.ext_info)
        .field("server_guess_wrong", n.server_guess_wrong)
        .build()
}

fn strict_kex_record(s: &StrictKex) -> Value {
    Value::object()
        .field("offered_pre_standard", s.offered_pre_standard)
        .field("offered_standard", s.offered_standard)
        .field("server_pre_standard", s.server_pre_standard)
        .field("server_standard", s.server_standard)
        .field("negotiated", s.negotiated)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use tatami_ssh::keys::fingerprint::Sha256Fingerprint;

    fn pin() -> Sha256Fingerprint {
        "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8"
            .parse()
            .unwrap()
    }

    /// Regression (fuzz `handshake_report_json`): a known_hosts path
    /// with control bytes reached the text report unescaped. The
    /// file is never read: reading fails first.
    #[test]
    fn trust_configuration_error_text_is_escaped() {
        let options = Options::new(
            "127.0.0.1",
            22,
            TrustConfig::KnownHostsFile(std::path::PathBuf::from("/nonexistent/k\u{1b}[31mh\u{7}")),
        );
        let report = run(&options);
        assert!(matches!(
            report.completion,
            Completion::TrustConfiguration(_)
        ));
        assert!(report.peer.is_none(), "nothing may be connected");
        let mut text = String::new();
        report.write_text(&mut text).unwrap();
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        assert!(text.contains("trust_configuration_error"), "{text}");
        let json = report.to_json().to_json();
        assert!(json.contains("\"untrusted_reason\":\"io_error\""), "{json}");
    }

    #[test]
    fn initialization_failure_retains_connection_facts() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut options = Options::new("127.0.0.1", addr.port(), pin());
        options.io.overall_timeout = Duration::MAX;
        let report = run(&options);
        assert!(matches!(report.completion, Completion::NotStarted(_)));
        assert_eq!(report.peer, Some(addr));
        assert!(report.local.is_some());
        assert!(report.elapsed.is_some());
        assert!(report.handshake.is_none());
    }

    #[test]
    fn connect_refused_is_reported_without_a_handshake_report() {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut options = Options::new("127.0.0.1", port, pin());
        options.io.connect_timeout = Duration::from_secs(2);
        let report = run(&options);
        assert!(!report.is_complete());
        assert!(matches!(report.completion, Completion::ConnectFailed(_)));
        assert!(report.handshake.is_none());
        assert_eq!(report.completion.code(), "connect_failed");

        let mut text = String::new();
        report.write_text(&mut text).unwrap();
        assert!(text.contains("Connected to: (not connected)"));
        assert!(text.contains("Outcome: not connected;"));
        assert!(text.contains("(code: connect_failed)"));
        assert!(text.contains("user_authenticated: false"));
        assert!(text.contains("Rekeying: not supported by this diagnostic"));

        let json = report.to_json().to_json();
        assert!(json.starts_with("{\"schema\":1,\"event\":\"tcp_handshake\","));
        assert!(json.contains("\"outcome_code\":\"connect_failed\""));
        assert!(json.contains("\"user_authenticated\":false"));
        assert!(json.contains("\"key_exchange_completed\":false"));
        assert!(json.contains("\"host_trusted\":null"));
        assert!(json.contains("\"advertised\":null"));
        assert!(json.contains("\"strict_kex\":null"));
        assert!(json.contains(&alloc::format!(
            "\"pinned_fingerprint_sha256\":\"{}\"",
            pin()
        )));
    }

    #[test]
    fn peer_that_closes_after_identification_is_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut s, _) = listener.accept().unwrap();
            let mut b = [0u8; 1];
            let mut got = Vec::new();
            while !got.ends_with(b"\n") {
                s.read_exact(&mut b).unwrap();
                got.push(b[0]);
            }
            s.write_all(b"Hello \x1b[1m!\r\nSSH-2.0-Closer c\"m\r\n")
                .unwrap();
            // Signal EOF, then drain the client's KEXINIT so the close
            // is a FIN rather than an RST for unread data.
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut sink = [0u8; 1024];
            while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
        });
        let mut options = Options::new("127.0.0.1", port, pin());
        options.io.overall_timeout = Duration::from_secs(5);
        let report = run(&options);
        peer.join().unwrap();

        assert!(matches!(
            report.completion,
            Completion::Eof {
                phase: Phase::ServerKexInit
            }
        ));
        let h = report.handshake.as_ref().unwrap();
        assert_eq!(
            h.server_identification.as_ref().unwrap().software_version,
            "Closer"
        );

        let mut text = String::new();
        report.write_text(&mut text).unwrap();
        assert!(text.contains("Server pre-identification line: \"Hello \\x1b[1m!\""));
        assert!(
            !text.contains('\x1b'),
            "escape sequences must not reach the text"
        );
        assert!(text.contains("Server identification: SSH-2.0-Closer c\"m"));
        assert!(text.contains("  comments: \"c\\\"m\""));
        assert!(text.contains("    server advertised: (no server KEXINIT)"));
        assert!(text.contains("  Result: not reached (no server KEXINIT)"));
        assert!(text.contains("  offered by client: kex-strict-c-v00@openssh.com (pre-standard), kex-strict-c (standard)"));
        assert!(text.contains("  negotiated: false"));
        assert!(text.contains("  KEXINIT was first packet: unknown"));
        assert!(text.contains("Server host key: not received"));
        assert!(text.contains("  result: not decided (host key not verified)"));
        assert!(text.contains("  NEWKEYS sent: no"));
        assert!(text.contains("EXT_INFO (RFC 8308): protected phase not reached"));
        assert!(text.contains("Service: SERVICE_ACCEPT not received"));
        assert!(!text.contains("Service accepted"));
        assert!(text.contains(
            "Outcome: incomplete; connection closed by peer while awaiting server KEXINIT (code: eof)"
        ));

        let json = report.to_json().to_json();
        assert!(json.contains("\"outcome_code\":\"eof\""));
        assert!(json.contains("\"software_version\":\"Closer\""));
        assert!(json.contains("\"text\":\"Hello \\u001b[1m!\""));
        assert!(json.contains("\"offered_pre_standard\":true"));
        assert!(json.contains(
            "\"kex_markers\":[\"ext-info-c\",\"kex-strict-c-v00@openssh.com\",\"kex-strict-c\"]"
        ));
        assert!(json.contains("\"server\":null"));
        assert!(json.contains("\"service_accepted\":null"));
    }

    #[test]
    fn completion_codes_and_marker_names() {
        assert_eq!(Completion::Complete.code(), "completed");
        assert!(Completion::Complete.is_complete());
        assert!(
            !Completion::HostNotTrusted {
                reason: UntrustedReason::FingerprintMismatch
            }
            .is_complete()
        );
        assert_eq!(
            Completion::from_outcome(HandshakeOutcome::TagMismatch).code(),
            HandshakeOutcome::TagMismatch.code()
        );
        assert_eq!(marker_names(false, false, "kex-strict-s"), "(none)");
        assert_eq!(
            marker_names(true, false, "kex-strict-s"),
            "kex-strict-s-v00@openssh.com (pre-standard)"
        );
        assert_eq!(target("2001:db8::1", 22), "[2001:db8::1]:22");
        assert_eq!(
            completion_line(
                &Completion::UnexpectedMessage {
                    number: msg::KEXINIT,
                    phase: Phase::Service
                },
                None
            ),
            "unexpected SSH_MSG_KEXINIT while awaiting SERVICE_ACCEPT"
        );
        assert_eq!(
            completion_line(
                &Completion::UnexpectedMessage {
                    number: 200,
                    phase: Phase::EcdhReply
                },
                None
            ),
            "unexpected message number 200 while awaiting key exchange reply"
        );
    }
}
