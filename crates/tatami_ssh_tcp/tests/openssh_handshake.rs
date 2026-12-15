//! Interoperability tests against a real, locally started OpenSSH `sshd`.
//!
//! Each test generates an ephemeral Ed25519 host key with `ssh-keygen`,
//! takes the operator's pin from `ssh-keygen -lf` (an independent source
//! for the fingerprint), starts `sshd -D -e -f /dev/null` on an ephemeral
//! loopback port with stderr captured, waits for its "Server listening"
//! line, runs the handshake, then kills the daemon and removes the key.
//!
//! Set `TATAMI_REQUIRE_OPENSSH=1` to fail instead of skipping if the tools
//! are missing. Tests that configure an RFC 10042 peer also skip if that
//! daemon rejects `mlkem768x25519-sha256`; `TATAMI_REQUIRE_OPENSSH_HYBRID=1`
//! makes both the tools and hybrid support mandatory. Neither flag depends
//! on the version banner or on sshd's default KEX list.

#![cfg(all(feature = "std", feature = "kex"))]

#[path = "../../../tests/support/handshake.rs"]
pub mod fixture;
use fixture::{Sshd, assert_no_authentication_attempt, flip_pin, openssh};
use std::io::Write;
use std::time::Duration;

use tatami_ssh_keys::fingerprint::Sha256Fingerprint;
use tatami_ssh_keys::trust::{PinnedSha256, TrustDecision, TrustSource, UntrustedReason};
use tatami_ssh_tcp::handshake::{HandshakeConfig, HandshakeOutcome, HandshakeReport};
use tatami_ssh_tcp::io::handshake::{
    HandshakeEnd, HandshakeIo, HandshakeRun, establish_service, run_handshake,
};
use tatami_ssh_tcp::negotiate::{KexPolicy, NegotiationError};
use tatami_ssh_wire::kexinit::{OwnedKexInit, classify_kex_name};

const HYBRID: &str = "mlkem768x25519-sha256";
const CLASSICAL: &str = "curve25519-sha256";
const REQUIRE_HYBRID: &str = "TATAMI_REQUIRE_OPENSSH_HYBRID";

fn openssh_available(test: &str) -> bool {
    openssh::available(test, std::env::var_os(REQUIRE_HYBRID).is_some())
}

impl Sshd {
    fn start(extra_options: &[&str]) -> Sshd {
        Self::start_retrying("openssh-handshake", extra_options, &[])
            .unwrap_or_else(|log| panic!("sshd exited early:\n{log}"))
    }

    /// Probe the daemon we actually use by configuring its exact KEX list.
    /// Only its explicit rejection of the hybrid method is an optional skip;
    /// a broken fixture or a failed handshake is always a test failure.
    fn start_hybrid(test: &str, methods: &[&str]) -> Option<Sshd> {
        if !openssh_available(test) {
            return None;
        }
        let option = format!("KexAlgorithms={}", methods.join(","));
        match Self::start_retrying("openssh-handshake", &[&option], &[]) {
            Ok(sshd) => Some(sshd),
            Err(log) if log.contains(&format!("Unsupported KEX algorithm \"{HYBRID}\"")) => {
                assert!(
                    std::env::var_os(REQUIRE_HYBRID).is_none(),
                    "{test}: {REQUIRE_HYBRID} is set:\n{log}"
                );
                eprintln!("SKIP {test}: {log}");
                None
            }
            Err(log) => panic!("{test}: sshd exited early:\n{log}"),
        }
    }

    fn parsed_pin(&self) -> Sha256Fingerprint {
        self.pin.parse().expect("parse fingerprint")
    }

    fn run(&self, config: HandshakeConfig, pin: Sha256Fingerprint) -> HandshakeRun {
        let io = HandshakeIo {
            connect_timeout: Duration::from_secs(5),
            overall_timeout: Duration::from_secs(10),
            read_chunk: 4096,
        };
        let stream = io
            .connect("127.0.0.1", self.daemon.port)
            .expect("connect to sshd");
        run_handshake(stream, config, &PinnedSha256(pin), None, &io).expect("run handshake")
    }

    fn print_evidence(&self, run: &HandshakeRun, log: &str) {
        let r = &run.report;
        eprintln!("--- sshd command: {}", self.daemon.command_line);
        eprintln!("--- ssh-keygen -lf pin: {}", self.pin);
        eprintln!(
            "--- server identification: {}",
            r.server_identification
                .as_ref()
                .map(|i| String::from_utf8_lossy(&i.line).into_owned())
                .unwrap_or_default()
        );
        eprintln!("--- end: {}", run.end.label());
        eprintln!("--- selected: {:?}", r.selected);
        eprintln!("--- strict_kex: {:?}", r.strict_kex);
        eprintln!(
            "--- kexinit_was_first_packet: {:?}",
            r.kexinit_was_first_packet
        );
        eprintln!("--- host_key: {:?}", r.host_key);
        eprintln!(
            "--- signature_valid: {:?}, trust: {:?}",
            r.signature_valid, r.trust
        );
        eprintln!(
            "--- newkeys sent/received: {}/{}, protected sent/received: {}/{}",
            r.newkeys_sent,
            r.newkeys_received,
            r.protected_packets_sent,
            r.protected_packets_received
        );
        eprintln!("--- ext_info: {:?}", r.ext_info);
        eprintln!("--- service_accepted: {:?}", r.service_accepted);
        eprintln!("--- user_authenticated: {}", r.user_authenticated);
        eprintln!("--- elapsed: {:?}", run.elapsed);
        eprintln!("--- sshd log:\n{log}\n---");
    }
}

fn outcome(run: &HandshakeRun) -> &HandshakeOutcome {
    match &run.end {
        HandshakeEnd::Finished(o) => o,
        other => panic!("handshake did not finish: {other:?}"),
    }
}

fn with_policy(kex_policy: KexPolicy) -> HandshakeConfig {
    HandshakeConfig {
        kex_policy,
        ..HandshakeConfig::default()
    }
}

fn methods(proposal: &OwnedKexInit) -> Vec<&str> {
    proposal
        .kex_algorithms
        .iter()
        .map(String::as_str)
        .filter(|name| !classify_kex_name(name.as_bytes()).is_marker())
        .collect()
}

fn assert_offers(run: &HandshakeRun, client: &[&str], server: &[&str]) {
    let advertised = &run.report.advertised;
    assert_eq!(
        methods(&advertised.client),
        client,
        "client KEXINIT methods"
    );
    assert_eq!(
        methods(advertised.server.as_ref().expect("server KEXINIT")),
        server,
        "sshd KEXINIT methods"
    );
}

fn assert_completed(sshd: &Sshd, run: &HandshakeRun, expected_kex: &str) {
    let log = sshd.daemon.wait_for_log("tatami diagnostic complete");
    sshd.print_evidence(run, &log);

    assert_eq!(
        outcome(run),
        &HandshakeOutcome::Completed,
        "{}",
        run.end.label()
    );
    let r = &run.report;
    let ident = r
        .server_identification
        .as_ref()
        .expect("server identification");
    assert!(ident.software_version.starts_with("OpenSSH_"), "{ident:?}");
    let selected = r.selected.as_ref().expect("negotiated");
    assert_eq!(selected.kex, expected_kex);
    assert_eq!(selected.host_key, "ssh-ed25519");
    assert_eq!(
        selected.encryption_client_to_server,
        "aes128-gcm@openssh.com"
    );
    assert_eq!(
        selected.encryption_server_to_client,
        "aes128-gcm@openssh.com"
    );
    assert_eq!(selected.mac_client_to_server.as_str(), "implicit (AEAD)");
    assert_eq!(selected.compression_client_to_server, "none");
    let server = r.advertised.server.as_ref().expect("server KEXINIT");
    let offers = |marker| server.kex_algorithms.iter().any(|k| k == marker);
    assert_eq!(selected.ext_info, offers("ext-info-s"));
    assert_eq!(
        r.strict_kex.server_pre_standard,
        offers("kex-strict-s-v00@openssh.com")
    );
    assert_eq!(
        r.strict_kex.negotiated,
        offers("kex-strict-s-v00@openssh.com") || offers("kex-strict-s")
    );
    assert_eq!(r.kexinit_was_first_packet, Some(true));
    let host_key = r.host_key.as_ref().expect("host key");
    assert_eq!(host_key.algorithm, "ssh-ed25519");
    assert_eq!(
        host_key.fingerprint,
        sshd.parsed_pin(),
        "fingerprint equals ssh-keygen -l"
    );
    assert_eq!(host_key.fingerprint.to_string(), sshd.pin);
    assert_eq!(r.signature_valid, Some(true));
    assert_eq!(
        r.trust,
        Some(TrustDecision::Trusted {
            source: TrustSource::PinnedFingerprint
        })
    );
    assert!(r.newkeys_sent && r.newkeys_received);
    let ext = r.ext_info.as_ref().expect("protected phase reached");
    assert!(ext.received, "OpenSSH sends EXT_INFO right after NEWKEYS");
    let sig_algs = ext
        .server_sig_algs
        .as_ref()
        .expect("server-sig-algs present");
    assert!(sig_algs.iter().any(|a| a == "ssh-ed25519"), "{sig_algs:?}");
    assert!(ext.extension_names.iter().any(|n| n == "server-sig-algs"));
    assert_eq!(r.service_accepted.as_deref(), Some("ssh-userauth"));
    assert_eq!(
        r.protected_packets_sent, 2,
        "SERVICE_REQUEST and DISCONNECT"
    );
    assert!(
        r.protected_packets_received >= 2,
        "EXT_INFO and SERVICE_ACCEPT"
    );
    assert!(!r.user_authenticated);

    // sshd decrypted our protected DISCONNECT and closed in the userauth
    // phase; no authentication was attempted.
    assert!(log.contains("[preauth]"), "no preauth close in log:\n{log}");
    assert!(
        log.contains("tatami diagnostic complete"),
        "sshd did not log our DISCONNECT description:\n{log}"
    );
    assert!(
        log.contains("Received disconnect") || log.contains("Disconnected from"),
        "no disconnect line:\n{log}"
    );
    assert_no_authentication_attempt(&log);
}

#[test]
fn default_sshd_completes_the_profile_handshake() {
    if !openssh_available("default_sshd_completes_the_profile_handshake") {
        return;
    }
    let sshd = Sshd::start(&[]);
    let run = sshd.run(HandshakeConfig::default(), sshd.parsed_pin());
    let server = run
        .report
        .advertised
        .server
        .as_ref()
        .expect("server KEXINIT");
    let expected = if methods(server).contains(&HYBRID) {
        HYBRID
    } else {
        CLASSICAL
    };
    assert_completed(&sshd, &run, expected);
}

#[test]
fn default_prefers_hybrid_even_when_sshd_lists_classical_first() {
    let Some(sshd) = Sshd::start_hybrid(
        "default_prefers_hybrid_even_when_sshd_lists_classical_first",
        &[CLASSICAL, HYBRID],
    ) else {
        return;
    };
    let config = HandshakeConfig::default();
    assert_eq!(config.kex_policy, KexPolicy::PreferHybrid);
    let run = sshd.run(config, sshd.parsed_pin());
    assert_offers(&run, &[HYBRID, CLASSICAL], &[CLASSICAL, HYBRID]);
    assert_completed(&sshd, &run, HYBRID);
}

#[test]
fn require_hybrid_completes_against_hybrid_only_sshd() {
    let Some(sshd) = Sshd::start_hybrid(
        "require_hybrid_completes_against_hybrid_only_sshd",
        &[HYBRID],
    ) else {
        return;
    };
    let run = sshd.run(with_policy(KexPolicy::RequireHybrid), sshd.parsed_pin());
    assert_offers(&run, &[HYBRID], &[HYBRID]);
    assert_completed(&sshd, &run, HYBRID);
}

#[test]
fn classical_only_client_completes_against_sshd() {
    if !openssh_available("classical_only_client_completes_against_sshd") {
        return;
    }
    let sshd = Sshd::start(&[]);
    let run = sshd.run(with_policy(KexPolicy::ClassicalOnly), sshd.parsed_pin());
    assert_eq!(methods(&run.report.advertised.client), [CLASSICAL]);
    assert_completed(&sshd, &run, CLASSICAL);
}

#[test]
fn service_handoff_leaves_the_verified_socket_open() {
    if !openssh_available("service_handoff_leaves_the_verified_socket_open") {
        return;
    }
    let sshd = Sshd::start(&[]);
    let io = HandshakeIo::default();
    let stream = io.connect("127.0.0.1", sshd.daemon.port).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let peer = stream.peer_addr().unwrap();
    let (mut stream, transport) = establish_service(
        stream,
        HandshakeConfig::default(),
        &PinnedSha256(sshd.parsed_pin()),
        None,
        &io,
    )
    .unwrap();
    assert_eq!(stream.peer_addr().unwrap(), peer);
    assert_eq!(stream.read_timeout().unwrap(), Some(Duration::from_secs(3)));
    assert_eq!(
        stream.write_timeout().unwrap(),
        Some(Duration::from_secs(4))
    );
    assert_eq!(transport.service(), b"ssh-userauth");
    assert_eq!(transport.host_identity().sha256, sshd.parsed_pin());
    stream.write_all(&transport.disconnect().unwrap()).unwrap();
    let log = sshd.daemon.wait_for_log("service closed by application");
    assert!(log.contains("service closed by application"), "{log}");
    assert!(!log.contains("tatami diagnostic complete"), "{log}");
    assert_no_authentication_attempt(&log);
}

fn assert_before_newkeys(r: &HandshakeReport) {
    assert!(!r.newkeys_sent);
    assert!(!r.newkeys_received);
    assert_eq!(r.protected_packets_sent, 0);
    assert_eq!(r.protected_packets_received, 0);
    assert!(r.ext_info.is_none(), "protected phase never began");
    assert!(r.service_accepted.is_none());
    assert!(!r.user_authenticated);
}

fn assert_wrong_pin(sshd: &Sshd, config: HandshakeConfig, expected_kex: &str) {
    let flipped = flip_pin(&sshd.pin);
    let wrong_pin: Sha256Fingerprint = flipped.parse().expect("flipped pin parses");

    let run = sshd.run(config, wrong_pin);
    let log = sshd.daemon.wait_for_log("Connection closed by");
    sshd.print_evidence(&run, &log);

    assert_eq!(
        outcome(&run),
        &HandshakeOutcome::HostNotTrusted {
            reason: UntrustedReason::FingerprintMismatch
        },
        "{}",
        run.end.label()
    );
    let r = &run.report;
    assert_eq!(
        r.signature_valid,
        Some(true),
        "the key is genuine, just not the pinned one"
    );
    assert_eq!(r.host_key.as_ref().unwrap().fingerprint, sshd.parsed_pin());
    assert_eq!(r.selected.as_ref().unwrap().kex, expected_kex);
    assert_before_newkeys(r);

    // The connection closed during KEX: no disconnect message from us, no
    // service request, no authentication.
    assert!(log.contains("Connection closed by"), "{log}");
    assert!(!log.contains("Received disconnect"), "{log}");
    assert!(!log.contains("tatami diagnostic complete"), "{log}");
    assert_no_authentication_attempt(&log);
}

#[test]
fn wrong_pin_stops_before_newkeys_against_sshd() {
    if !openssh_available("wrong_pin_stops_before_newkeys_against_sshd") {
        return;
    }
    let sshd = Sshd::start(&["KexAlgorithms=curve25519-sha256"]);
    assert_wrong_pin(&sshd, HandshakeConfig::default(), CLASSICAL);
}

#[test]
fn wrong_pin_stops_before_newkeys_with_required_hybrid() {
    let Some(sshd) = Sshd::start_hybrid(
        "wrong_pin_stops_before_newkeys_with_required_hybrid",
        &[HYBRID],
    ) else {
        return;
    };
    assert_wrong_pin(&sshd, with_policy(KexPolicy::RequireHybrid), HYBRID);
}

#[test]
fn sshd_restricted_to_the_profile_completes() {
    if !openssh_available("sshd_restricted_to_the_profile_completes") {
        return;
    }
    let sshd = Sshd::start(&[
        "KexAlgorithms=curve25519-sha256",
        "HostKeyAlgorithms=ssh-ed25519",
        "Ciphers=aes128-gcm@openssh.com",
    ]);
    let run = sshd.run(HandshakeConfig::default(), sshd.parsed_pin());
    assert_offers(&run, &[HYBRID, CLASSICAL], &[CLASSICAL]);
    assert_completed(&sshd, &run, CLASSICAL);
    let server = run
        .report
        .advertised
        .server
        .as_ref()
        .expect("server KEXINIT");
    assert_eq!(
        server.encryption_client_to_server,
        ["aes128-gcm@openssh.com"]
    );
    assert_eq!(server.server_host_key_algorithms, ["ssh-ed25519"]);
}

#[test]
fn require_hybrid_rejects_classical_only_sshd_before_newkeys() {
    // No hybrid capability needed on sshd: this must run on older OpenSSH too.
    if !openssh_available("require_hybrid_rejects_classical_only_sshd_before_newkeys") {
        return;
    }
    let sshd = Sshd::start(&["KexAlgorithms=curve25519-sha256"]);
    let run = sshd.run(with_policy(KexPolicy::RequireHybrid), sshd.parsed_pin());
    let log = sshd
        .daemon
        .wait_for_log("no matching key exchange method found");
    sshd.print_evidence(&run, &log);
    assert_eq!(
        outcome(&run),
        &HandshakeOutcome::NegotiationFailed(NegotiationError::NoCommonKex)
    );
    assert_offers(&run, &[HYBRID], &[CLASSICAL]);
    let r = &run.report;
    assert!(r.selected.is_none() && r.host_key.is_none() && r.trust.is_none());
    assert_before_newkeys(r);
    assert!(
        log.contains("no matching key exchange method found"),
        "{log}"
    );
    assert!(log.contains(HYBRID), "our offer is in sshd's log:\n{log}");
    assert_no_authentication_attempt(&log);
}

#[test]
fn sshd_outside_the_profile_fails_negotiation_cleanly() {
    if !openssh_available("sshd_outside_the_profile_fails_negotiation_cleanly") {
        return;
    }
    let sshd = Sshd::start(&["Ciphers=aes256-ctr"]);
    let run = sshd.run(HandshakeConfig::default(), sshd.parsed_pin());
    let log = sshd.daemon.wait_for_log("no matching cipher");
    sshd.print_evidence(&run, &log);

    assert!(
        matches!(
            outcome(&run),
            HandshakeOutcome::NegotiationFailed(NegotiationError::NoCommonCipher(_))
        ),
        "{}",
        run.end.label()
    );
    let r = &run.report;
    assert!(r.selected.is_none());
    let server = r
        .advertised
        .server
        .as_ref()
        .expect("server KEXINIT was received");
    assert_eq!(server.encryption_client_to_server, ["aes256-ctr"]);
    assert!(r.host_key.is_none());
    assert!(!r.newkeys_sent);
    // sshd reached the same conclusion from its side.
    assert!(log.contains("no matching cipher found"), "{log}");
    assert!(
        log.contains("aes128-gcm@openssh.com"),
        "our offer is in sshd's log:\n{log}"
    );
    assert_no_authentication_attempt(&log);
}
