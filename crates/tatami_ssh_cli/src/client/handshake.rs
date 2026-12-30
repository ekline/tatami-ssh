//! TCP active handshake: options, structured report, text and JSON
//! output.
//!
//! [`run`] prepares the trust policy ([`TrustConfig`]: an SSH `SHA256:`
//! pin or an explicit `known_hosts` file bound to the lookup name),
//! connects, drives `tatami_ssh::tcp::io::handshake::run_handshake` with it
//! and returns a [`Report`]; it prints nothing. [`Report::write_text`] renders the
//! human-readable form used by `tatami handshake` and
//! [`Report::to_json`] the machine-readable one (`--json`). Every
//! peer-supplied byte string is escaped in the text form and rendered as
//! lossy UTF-8 (plus bounded hex where fidelity matters) in JSON. Neither
//! form contains key material: the state machine's report never does.
//!
//! # What "complete" means
//!
//! [`Report::is_complete`] is `true` only for
//! [`HandshakeOutcome::Completed`]: negotiation succeeded, the host
//! signature over the exchange hash verified, the presented host key was
//! trusted by the operator's pin or explicit `known_hosts` policy, `NEWKEYS`
//! was exchanged in both directions and the server accepted the requested
//! service (`ssh-userauth`). Service acceptance does not authenticate a user:
//! the report's `user_authenticated` is always `false`, and re-exchange is not
//! supported.
//!
//! # Trust
//!
//! Exactly one source per run: the pin, or a `known_hosts` file named
//! explicitly (never `~/.ssh` implicitly). There is no prompting and no
//! enrollment; an untrusted key ends the run before `NEWKEYS` is sent
//! ([`HandshakeOutcome::HostNotTrusted`], with the reason: fingerprint
//! mismatch, unknown host, key changed, revoked, ...). A `known_hosts`
//! file that cannot be read or parsed ends the run before connecting
//! ([`Completion::TrustConfiguration`]); so does a hashed `|1|` entry in
//! a build without `openssh-hashed-hosts` (`unsupported_configuration`).
//! Pins and entries must come from
//! an independent channel, for example
//! `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` run on the server.
//!
//! # JSON record (`schema` = 1, `event` = `tcp_handshake`)
//!
//! One object with, in order: `target {host, port}`, `peer`, `local`,
//! `pinned_fingerprint_sha256` (pin mode), `known_hosts_file`,
//! `known_hosts_lookup` (`known_hosts` mode), `phase`, `client_identification`,
//! `server_prelude_lines`, `server_identification`, `skipped_messages`,
//! `advertised {client, server}`, `selected`, `strict_kex
//! {offered_pre_standard, offered_standard, server_pre_standard,
//! server_standard, negotiated}`, `kexinit_was_first_packet`,
//! `server_guess_discarded`, `host_key {algorithm, fingerprint_sha256,
//! blob_len}`, `fingerprint_sha256`, `host_key_signature_valid`,
//! `signature_error`, `trust_policy` (`pinned_fingerprint` or
//! `known_hosts`), `host_trusted`, `trust_source`, `trust_line`,
//! `untrusted_reason`, `trust_error`, `key_exchange_completed`, `newkeys_sent`,
//! `newkeys_received`, `protected_packets_sent`,
//! `protected_packets_received`, `ext_info {received, server_sig_algs,
//! extension_names}`, `service_accepted`, `server_disconnect`, `outcome`,
//! `outcome_code`, `negotiation_error_code`, `user_authenticated`
//! (always `false`), `rekey_supported` (always `false`), `elapsed_ms`.
//! `advertised.server.kex_algorithms` lists the peer's offers, not the
//! negotiated method. `selected.kex` names that method if negotiation
//! succeeded; it does not imply the key exchange completed.
//! Fields that could not be observed are `null`, never guessed.

use alloc::string::String;
use alloc::vec::Vec;
use std::net::SocketAddr;
use std::time::Duration;

use tatami_ssh::keys::trust::UntrustedReason;
use tatami_ssh::tcp::handshake::{
    HandshakeConfig, HandshakeOutcome, HandshakeReport, LimitKind, Phase, ProtocolViolation,
};
use tatami_ssh::tcp::initial::InputOverflow;
use tatami_ssh::tcp::io::ConnectError;
use tatami_ssh::tcp::io::handshake::{HandshakeEnd, HandshakeIo, HandshakeRun, run_handshake};
use tatami_ssh::tcp::negotiate::NegotiationError;

pub use tatami_ssh::trust::{TrustConfig, TrustConfigError, trust_text};

/// Options for one handshake.
#[derive(Clone, Debug)]
pub struct Options {
    /// Host name or numeric address. IPv6 literals are given bare
    /// (no brackets); the port is always separate.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// How the host key is judged (exactly one source).
    pub trust: TrustConfig,
    /// Host timing policy (connect deadline, overall deadline).
    pub io: HandshakeIo,
    /// Portable handshake configuration (KEX policy, markers, limits, service).
    pub config: HandshakeConfig,
}

impl Options {
    /// Options with the library's default deadlines and limits. `trust`
    /// may be a `Sha256Fingerprint` (pin) or a [`TrustConfig`].
    #[must_use]
    pub fn new(host: impl Into<String>, port: u16, trust: impl Into<TrustConfig>) -> Self {
        Options {
            host: host.into(),
            port,
            trust: trust.into(),
            io: HandshakeIo::default(),
            config: HandshakeConfig::default(),
        }
    }
}

/// How the run ended. The first thirteen variants mirror
/// [`HandshakeOutcome`]; the rest are host-side ends.
#[derive(Debug)]
pub enum Completion {
    /// Service accepted after a verified, trusted, protected exchange.
    Complete,
    /// The pin did not match (or no policy applied). No `NEWKEYS` sent.
    HostNotTrusted {
        /// Why.
        reason: UntrustedReason,
    },
    /// The host signature over the exchange hash did not verify.
    SignatureInvalid,
    /// RFC 4253 §7.1 negotiation failed.
    NegotiationFailed(NegotiationError),
    /// A strict-KEX rule was broken.
    StrictKexViolation {
        /// What was seen.
        detail: String,
    },
    /// A protocol violation.
    ProtocolError(ProtocolViolation),
    /// The server sent `DISCONNECT`.
    ServerDisconnected {
        /// Reason code.
        reason_code: u32,
        /// Raw description bytes.
        description: Vec<u8>,
    },
    /// The server requested a re-exchange; a `DISCONNECT` was sent.
    RekeyNotSupported,
    /// A message that is not valid in the phase it arrived in.
    UnexpectedMessage {
        /// Message number.
        number: u8,
        /// Phase it arrived in.
        phase: Phase,
    },
    /// A protected packet failed authentication.
    TagMismatch,
    /// The server closed the connection.
    Eof {
        /// Phase at close.
        phase: Phase,
    },
    /// Input exceeded the state machine's buffer bound.
    InputOverflow(InputOverflow),
    /// A local budget was exhausted.
    Limit(LimitKind),
    /// The overall deadline passed.
    TimedOut {
        /// Phase at the deadline.
        phase: Phase,
        /// Buffered unconsumed bytes at that point.
        pending_bytes: usize,
    },
    /// Socket error after connecting.
    Io {
        /// Phase at the error.
        phase: Phase,
        /// The error.
        error: std::io::Error,
    },
    /// No connection could be established.
    ConnectFailed(ConnectError),
    /// The trust configuration (a `known_hosts` file) could not be
    /// used. Detected before connecting; nothing was sent.
    TrustConfiguration(TrustConfigError),
    /// Connected, but the handshake could not start (socket addresses
    /// unreadable, invalid configured identification, or OS entropy
    /// failure). No byte was exchanged.
    NotStarted(std::io::Error),
}

impl Completion {
    /// `true` only for [`Completion::Complete`].
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self, Completion::Complete)
    }

    /// Stable, machine-readable code. Equal to
    /// [`HandshakeOutcome::code`] for the mirrored variants.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Completion::Complete => "completed",
            Completion::HostNotTrusted { .. } => "host_not_trusted",
            Completion::SignatureInvalid => "signature_invalid",
            Completion::NegotiationFailed(_) => "negotiation_failed",
            Completion::StrictKexViolation { .. } => "strict_kex_violation",
            Completion::ProtocolError(_) => "protocol_error",
            Completion::ServerDisconnected { .. } => "server_disconnected",
            Completion::RekeyNotSupported => "rekey_not_supported",
            Completion::UnexpectedMessage { .. } => "unexpected_message",
            Completion::TagMismatch => "tag_mismatch",
            Completion::Eof { .. } => "eof",
            Completion::InputOverflow(_) => "input_overflow",
            Completion::Limit(_) => "limit",
            Completion::TimedOut { .. } => "timed_out",
            Completion::Io { .. } => "io_error",
            Completion::ConnectFailed(_) => "connect_failed",
            Completion::TrustConfiguration(_) => "trust_configuration_error",
            Completion::NotStarted(_) => "not_started",
        }
    }

    fn from_outcome(outcome: HandshakeOutcome) -> Self {
        match outcome {
            HandshakeOutcome::Completed => Completion::Complete,
            HandshakeOutcome::HostNotTrusted { reason } => Completion::HostNotTrusted { reason },
            HandshakeOutcome::SignatureInvalid => Completion::SignatureInvalid,
            HandshakeOutcome::NegotiationFailed(e) => Completion::NegotiationFailed(e),
            HandshakeOutcome::StrictKexViolation { detail } => {
                Completion::StrictKexViolation { detail }
            }
            HandshakeOutcome::ProtocolError(v) => Completion::ProtocolError(v),
            HandshakeOutcome::ServerDisconnected {
                reason_code,
                description,
            } => Completion::ServerDisconnected {
                reason_code,
                description,
            },
            HandshakeOutcome::RekeyNotSupported => Completion::RekeyNotSupported,
            HandshakeOutcome::UnexpectedMessage { number, phase } => {
                Completion::UnexpectedMessage { number, phase }
            }
            HandshakeOutcome::TagMismatch => Completion::TagMismatch,
            HandshakeOutcome::Eof { phase } => Completion::Eof { phase },
            HandshakeOutcome::InputOverflow(o) => Completion::InputOverflow(o),
            HandshakeOutcome::Limit(l) => Completion::Limit(l),
        }
    }
}

/// Structured result of a handshake. Everything observed before the end
/// is populated even when the run did not complete.
#[derive(Debug)]
pub struct Report {
    /// Requested host.
    pub host: String,
    /// Requested port.
    pub port: u16,
    /// The trust source the run was configured with.
    pub trust: TrustConfig,
    /// The `known_hosts` lookup name bound before connecting.
    pub lookup_name: Option<String>,
    /// Address that actually connected, if any.
    pub peer: Option<SocketAddr>,
    /// Local address, if connected.
    pub local: Option<SocketAddr>,
    /// The state machine's report; `None` when no connection was made
    /// or the handshake could not start.
    pub handshake: Option<HandshakeReport>,
    /// Outcome.
    pub completion: Completion,
    /// Time from connect success to end, if connected.
    pub elapsed: Option<Duration>,
}

impl Report {
    /// `true` only when the service was accepted after a verified and
    /// trusted exchange ([`Completion::Complete`]).
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.completion.is_complete()
    }

    fn unconnected(options: &Options, lookup_name: Option<String>, completion: Completion) -> Self {
        Report {
            host: options.host.clone(),
            port: options.port,
            trust: options.trust.clone(),
            lookup_name,
            peer: None,
            local: None,
            handshake: None,
            completion,
            elapsed: None,
        }
    }
}

/// Runs the handshake. Blocks for at most the connect deadline plus the
/// overall deadline plus name resolution (see `tatami_ssh::tcp::io` for the
/// resolution caveat). Never prints.
#[must_use]
pub fn run(options: &Options) -> Report {
    // Bind the logical lookup name before any resolution or connect.
    let prepared = match options.trust.prepare(&options.host, options.port) {
        Ok(p) => p,
        Err(e) => {
            return Report::unconnected(options, None, Completion::TrustConfiguration(e));
        }
    };
    let lookup_name = prepared.lookup_name.clone();
    let stream = match options.io.connect(&options.host, options.port) {
        Ok(s) => s,
        Err(e) => {
            return Report::unconnected(options, lookup_name, Completion::ConnectFailed(e));
        }
    };
    // The driver consumes the stream even when initialization fails.
    let started = std::time::Instant::now();
    let peer = stream.peer_addr().ok();
    let local = stream.local_addr().ok();
    // RSA / ECDSA P-256 host keys are verified by the host provider
    // when this build has them; otherwise only ssh-ed25519 is offered.
    #[cfg(any(feature = "rsa", feature = "ecdsa-p256"))]
    let provider = tatami_ssh::host::signature::provider();
    #[cfg(not(any(feature = "rsa", feature = "ecdsa-p256")))]
    let provider = None;
    match run_handshake(
        stream,
        options.config.clone(),
        // Use HostTrustPolicy's forwarding impl for &P. Coercing the
        // shared-policy trait object directly requires trait upcasting,
        // which is unavailable on the workspace's Rust 1.85 MSRV.
        &prepared.policy.as_ref(),
        provider,
        &options.io,
    ) {
        Ok(run) => from_run(options, lookup_name, run),
        Err(e) => Report {
            peer,
            local,
            elapsed: Some(started.elapsed()),
            ..Report::unconnected(options, lookup_name, Completion::NotStarted(e))
        },
    }
}

fn from_run(options: &Options, lookup_name: Option<String>, run: HandshakeRun) -> Report {
    let completion = match run.end {
        HandshakeEnd::Finished(outcome) => Completion::from_outcome(outcome),
        HandshakeEnd::TimedOut {
            phase,
            pending_bytes,
        } => Completion::TimedOut {
            phase,
            pending_bytes,
        },
        HandshakeEnd::Io { phase, error } => Completion::Io { phase, error },
    };
    Report {
        host: options.host.clone(),
        port: options.port,
        trust: options.trust.clone(),
        lookup_name,
        peer: Some(run.peer),
        local: Some(run.local),
        handshake: Some(run.report),
        completion,
        elapsed: Some(run.elapsed),
    }
}

mod render;
