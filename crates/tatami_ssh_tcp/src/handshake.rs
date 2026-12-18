//! Portable client key-exchange and service-negotiation state machine
//! (`mlkem768x25519-sha256` or `curve25519-sha256`, `aes128-gcm@openssh.com`, and the host signature
//! schemes `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-512`,
//! `rsa-sha2-256`).
//!
//! # Host keys
//!
//! Ed25519 is verified in `tatami_ssh_keys`. RSA/SHA-2 and ECDSA P-256 are
//! offered only when a host-supplied
//! [`SignatureProvider`]
//! that supports them is passed to
//! [`ClientHandshake::with_signature_provider`]; without one (for example
//! on bare metal) only `ssh-ed25519` is offered. The presented `K_S` must be
//! of the negotiated scheme's key type, and the signature must carry the
//! negotiated scheme's label (so an `rsa-sha2-512` exchange never accepts
//! an `rsa-sha2-256` or `ssh-rsa` signature).
//!
//! # What it does
//!
//! 1. Queues the client identification and `KEXINIT` for the host to send.
//! 2. Reads the server identification (prelude lines allowed) and `KEXINIT`,
//!    negotiates ([`crate::negotiate`]) and sends the selected method's init (30).
//! 3. Reads the method's reply (31), parses `K_S`, computes the shared secret and
//!    exchange hash ([`crate::transcript`]), verifies the host signature and
//!    then **stops** with [`Step::TrustDecisionRequired`]. Nothing further is
//!    sent until [`ClientHandshake::provide_trust`] answers.
//! 4. On `Trusted`: sends `NEWKEYS`, switches its own sending direction to
//!    protected packets ([`crate::gcm`]), reads the server `NEWKEYS`,
//!    switches its receiving direction, sends `SERVICE_REQUEST`, accepts
//!    `EXT_INFO` (first protected packet only, RFC 8308 §2.4; accepted
//!    whether or not `ext-info-c` was offered, as OpenSSH does),
//!    `IGNORE`/`DEBUG` and `SERVICE_ACCEPT`, then sends `DISCONNECT` and
//!    finishes [`HandshakeOutcome::Completed`].
//!
//! It never sends `USERAUTH_REQUEST`: `HandshakeReport::user_authenticated`
//! is always `false`. A server `KEXINIT` after `NEWKEYS` (a re-exchange
//! request) ends the run as [`HandshakeOutcome::RekeyNotSupported`] after a
//! `DISCONNECT` is queued.
//!
//! Library callers can instead drive [`ClientHandshake::step_until_service`]
//! and take the verified transport with [`ClientHandshake::into_service`].
//! This path does not send a diagnostic `DISCONNECT` at `SERVICE_ACCEPT`.
//!
//! # Strictness
//!
//! Unlike the passive [`crate::probe`], which skips whatever it can, this
//! state machine is a validator. When strict KEX is negotiated
//! (draft-ietf-sshm-strict-kex-02, both sides' markers of the same
//! spelling): the server `KEXINIT` must have been the first packet; only
//! `KEXINIT`, `NEWKEYS` and key-exchange-specific messages (30–49) are
//! accepted until the initial exchange completes, each the expected number
//! of times; sequence numbers reset to zero after `NEWKEYS` is sent and
//! after it is received; a sequence number that would wrap before the
//! initial exchange completes is fatal. Because strictness is only known
//! once the server `KEXINIT` has been read, a non-`KEXINIT` first packet is
//! accepted provisionally and becomes fatal at that point. Without strict
//! KEX, `IGNORE`/`DEBUG`/`UNIMPLEMENTED` are accepted (and reported) before
//! `NEWKEYS`, counted against the pre-KEX packet budget.
//!
//! If the server set `first_kex_packet_follows` and guessed wrong
//! (RFC 4253 §7.1), exactly one key-exchange-specific message is discarded
//! before the real `KEX_ECDH_REPLY`; that is permitted in strict mode
//! because it is a key-exchange message.
//!
//! # Output contract
//!
//! [`ClientHandshake::step`] returns [`Step::Send`] while serialized bytes
//! are waiting in the output queue; the host calls
//! [`ClientHandshake::take_output`] and writes them (handling partial
//! writes itself), then calls `step` again. The state machine never makes
//! progress while output is pending, so at most one message set
//! (identification + `KEXINIT`, `KEX_ECDH_INIT`, `NEWKEYS`,
//! `SERVICE_REQUEST`, or `DISCONNECT`) is ever queued. Protected packets are
//! sealed exactly once when queued; a nonce is never reused and never reset.
//!
//! # Entropy and padding
//!
//! [`ClientHandshake::new`] draws, in this order, 16 cookie bytes, two independent
//! 32-byte ML-KEM seeds when offering hybrid KEX, 32 bytes for X25519, and a
//! separate 32-byte padding seed, all through fallible `try_fill_bytes`. Only the
//! negotiated public share is sent. Padding bytes for every packet are expanded
//! from the seed with SHA-256 in counter mode: padding is not key material
//! (RFC 4253 §6 asks only that it be random-looking) and the RNG is not
//! retained beyond construction.
//!
//! # Bounds
//!
//! Input lives in a bounded [`InputBuffer`]; excess input is rejected before
//! copying. Pre-`NEWKEYS` packets and bytes are budgeted
//! ([`HandshakeConfig::max_pre_kex_packets`], `max_pre_kex_bytes`), protected
//! packets by `max_protected_packets`, `EXT_INFO` entries by
//! `max_ext_info_extensions`.
//!
//! # Reports
//!
//! [`HandshakeReport`] contains no secret: algorithm names, the host-key
//! fingerprint and blob length, counters, flags and the outcome. Keys, the
//! shared secret and the ephemeral scalar are zeroized when dropped.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rand_core::{CryptoRngCore, RngCore};
use sha2::{Digest, Sha256};
use tatami_ssh_keys::algorithm::SignatureScheme;
use tatami_ssh_keys::blob::{PublicKeyBlob, SignatureBlob};
use tatami_ssh_keys::error::KeyError;
use tatami_ssh_keys::fingerprint::Sha256Fingerprint;
use tatami_ssh_keys::host_key::HostKey;
use tatami_ssh_keys::provider::SignatureProvider;
use tatami_ssh_keys::trust::{HostIdentity, TrustDecision, UntrustedReason};
use tatami_ssh_wire::ext_info::{ExtInfo, ExtInfoError};
use tatami_ssh_wire::kex::{KexEcdhInit, KexEcdhReply, NewKeys};
use tatami_ssh_wire::kexinit::{KexInit, OwnedKexInit};
use tatami_ssh_wire::transport::{
    Debug as DebugMsg, Disconnect, Ignore, ServiceAccept, ServiceRequest, Unimplemented,
    disconnect_reason,
};
use tatami_ssh_wire::{EncodeError, MessageError, msg};
use zeroize::{Zeroize, Zeroizing};

use crate::gcm::{AeadDirection, LENGTH_LEN, OpenError, OpenStep, SealError, TAG_LEN};
pub use crate::ident::OwnedIdentification;
use crate::ident::{
    IdentAnomaly, IdentError, IdentLimits, IdentStep, IdentificationReader,
    InvalidLocalIdentification, build_identification,
};
pub use crate::initial::SkippedMessage;
use crate::initial::{InitialLimits, InputBuffer, InputOverflow, MsgName};
use crate::negotiate::{
    ClientProposal, HostKeyAlgorithms, KexPolicy, Negotiated, NegotiationError, StrictKex,
    negotiate,
};
use crate::packet::{
    HEADER_LEN, PacketError, PacketLimits, PacketStep, decode_initial_packet,
    encode_initial_packet_with,
};
use crate::transcript::{
    ClientEphemeral, ExchangeHashInputs, KexError, KeySchedule, KeySet, PendingEphemeral,
    SessionId, exchange_hash,
};

/// Software version token sent in the client identification.
pub const DEFAULT_SOFTWARE_VERSION: &str = crate::probe::DEFAULT_SOFTWARE_VERSION;

/// Description sent in the final `DISCONNECT` after `SERVICE_ACCEPT`.
pub const COMPLETE_DESCRIPTION: &[u8] = b"tatami diagnostic complete";

/// Description sent in the `DISCONNECT` that answers a re-exchange request.
pub const REKEY_DESCRIPTION: &[u8] = b"rekeying is not supported by this diagnostic";

/// Configuration for one handshake. Numeric limits are local policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeConfig {
    /// `softwareversion` token for the client identification.
    pub software_version: String,
    /// Allowed key exchanges. The default prefers RFC 10042, but permits RFC 8731.
    pub kex_policy: KexPolicy,
    /// Offer `ext-info-c` and accept a server `EXT_INFO`.
    pub advertise_ext_info: bool,
    /// Offer both strict-KEX client markers.
    pub offer_strict_kex: bool,
    /// Identification phase limits.
    pub ident: IdentLimits,
    /// Packet-length cap for both unprotected and protected packets.
    pub packet: PacketLimits,
    /// Maximum packets accepted before the server `NEWKEYS`, inclusive.
    pub max_pre_kex_packets: usize,
    /// Maximum framed bytes accepted before the server `NEWKEYS`, inclusive.
    pub max_pre_kex_bytes: usize,
    /// Maximum protected packets accepted after the server `NEWKEYS`. On
    /// handoff this also caps total protected sends, including `SERVICE_REQUEST`.
    pub max_protected_packets: usize,
    /// Maximum `nr-extensions` accepted in `EXT_INFO`.
    pub max_ext_info_extensions: usize,
    /// Service requested after `NEWKEYS`; `ssh-userauth` by default.
    pub service: Vec<u8>,
    /// Host signature schemes to offer. `None` (the default): every scheme
    /// this build and the supplied provider can verify, in
    /// [`SignatureScheme::PREFERENCE`] order. `Some`: exactly this list, in
    /// this order (to force one scheme); construction fails if one of them
    /// cannot be verified.
    pub host_key_algorithms: Option<HostKeyAlgorithms>,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        let initial = InitialLimits::default();
        HandshakeConfig {
            software_version: String::from(DEFAULT_SOFTWARE_VERSION),
            kex_policy: KexPolicy::default(),
            advertise_ext_info: true,
            offer_strict_kex: true,
            ident: IdentLimits::default(),
            packet: initial.packet,
            max_pre_kex_packets: initial.max_packets,
            max_pre_kex_bytes: initial.max_bytes,
            max_protected_packets: 64,
            max_ext_info_extensions: 64,
            service: tatami_ssh_wire::algorithms::SSH_USERAUTH.to_vec(),
            host_key_algorithms: None,
        }
    }
}

impl HandshakeConfig {
    /// Largest amount of unconsumed input the state machine will hold.
    #[must_use]
    pub fn buffer_capacity(&self) -> usize {
        let cap = self.packet.max_packet_length as usize;
        let unprotected = cap + HEADER_LEN;
        let protected = cap + LENGTH_LEN + TAG_LEN;
        let ident = self
            .ident
            .max_prelude_line
            .max(self.ident.max_identification_line);
        protected.max(unprotected).max(ident) + ident
    }
}

/// Where the handshake is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Waiting for the server identification (prelude lines may arrive).
    ServerIdentification,
    /// Waiting for the server `KEXINIT`.
    ServerKexInit,
    /// The selected method's init (30) was sent; waiting for its reply (31).
    EcdhReply,
    /// Signature verified; waiting for [`ClientHandshake::provide_trust`].
    TrustDecision,
    /// Client `NEWKEYS` sent; waiting for the server `NEWKEYS`.
    ServerNewKeys,
    /// Both directions protected; `SERVICE_REQUEST` sent.
    Service,
    /// The caller took over the accepted service; no user login is implied.
    Established,
    /// A terminal outcome exists.
    Finished,
}

impl Phase {
    /// Stable, machine-readable name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Phase::ServerIdentification => "server_identification",
            Phase::ServerKexInit => "server_kexinit",
            Phase::EcdhReply => "kex_ecdh_reply",
            Phase::TrustDecision => "trust_decision",
            Phase::ServerNewKeys => "server_newkeys",
            Phase::Service => "service",
            Phase::Established => "established",
            Phase::Finished => "finished",
        }
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Phase::ServerIdentification => "awaiting server identification",
            Phase::ServerKexInit => "awaiting server KEXINIT",
            Phase::EcdhReply => "awaiting key exchange reply",
            Phase::TrustDecision => "awaiting host trust decision",
            Phase::ServerNewKeys => "awaiting server NEWKEYS",
            Phase::Service => "awaiting SERVICE_ACCEPT",
            Phase::Established => "using the accepted service",
            Phase::Finished => "finished",
        })
    }
}

/// Owned copy of what a trust policy gets to see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostIdentityOwned {
    /// Public-key algorithm name from the blob.
    pub algorithm: String,
    /// The complete host-key blob (`K_S`).
    pub blob: Vec<u8>,
    /// SHA-256 of `blob`.
    pub sha256: Sha256Fingerprint,
}

impl HostIdentityOwned {
    /// Borrowed view for [`tatami_ssh_keys::trust::HostTrustPolicy::decide`].
    #[must_use]
    pub fn as_identity(&self) -> HostIdentity<'_> {
        HostIdentity {
            algorithm: self.algorithm.as_bytes(),
            blob: &self.blob,
            sha256: self.sha256,
        }
    }
}

/// Result of [`ClientHandshake::step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// No progress possible without more input.
    NeedMore,
    /// Serialized bytes are waiting in [`ClientHandshake::take_output`].
    Send,
    /// The host signature verified; call [`ClientHandshake::provide_trust`]
    /// before anything else is sent.
    TrustDecisionRequired(HostIdentityOwned),
    /// The handshake has finished. Further calls return the same value.
    Finished(Box<HandshakeOutcome>),
}

/// A protocol violation that ends the handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolViolation {
    /// Identification phase failure (including an unsupported version).
    Ident(IdentError),
    /// Unprotected packet framing failure.
    Packet(PacketError),
    /// Protected packet framing failure other than a tag mismatch.
    Protected(OpenError),
    /// A packet had an empty payload.
    EmptyPayload,
    /// A recognised message failed to decode.
    Message {
        /// Message number.
        number: u8,
        /// Decoder error.
        error: MessageError,
    },
    /// `K_S` is malformed or of an unsupported algorithm.
    HostKey(KeyError),
    /// `Q_S` is malformed or produced an all-zero secret.
    Kex(KexError),
    /// `EXT_INFO` failed validation.
    ExtInfo(ExtInfoError),
    /// `SERVICE_ACCEPT` named a different service than requested.
    ServiceMismatch {
        /// What we asked for.
        requested: Vec<u8>,
        /// What the server accepted.
        accepted: Vec<u8>,
    },
    /// A packet could not be sealed.
    Seal(SealError),
    /// A `KEXINIT` payload could not be encoded (cannot happen with the
    /// fixed proposal; reported rather than panicked on).
    Encode(EncodeError),
}

impl fmt::Display for ProtocolViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolViolation::Ident(e) => write!(f, "identification: {e}"),
            ProtocolViolation::Packet(e) => write!(f, "packet framing: {e}"),
            ProtocolViolation::Protected(e) => write!(f, "protected packet: {e}"),
            ProtocolViolation::EmptyPayload => f.write_str("packet with empty payload"),
            ProtocolViolation::Message { number, error } => {
                write!(f, "malformed {}: {error}", MsgName(*number))
            }
            ProtocolViolation::HostKey(e) => write!(f, "host key: {e}"),
            ProtocolViolation::Kex(e) => write!(f, "key agreement: {e}"),
            ProtocolViolation::ExtInfo(e) => write!(f, "EXT_INFO: {e}"),
            ProtocolViolation::ServiceMismatch {
                requested,
                accepted,
            } => write!(
                f,
                "SERVICE_ACCEPT named {} byte(s) of service, not the requested {} byte(s)",
                accepted.len(),
                requested.len()
            ),
            ProtocolViolation::Seal(e) => write!(f, "sealing: {e}"),
            ProtocolViolation::Encode(e) => write!(f, "encoding: {e}"),
        }
    }
}

/// Which local budget was exhausted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    /// More than [`HandshakeConfig::max_pre_kex_packets`] packets.
    PreKexPackets {
        /// The configured limit.
        limit: usize,
    },
    /// More than [`HandshakeConfig::max_pre_kex_bytes`] bytes.
    PreKexBytes {
        /// The configured limit.
        limit: usize,
    },
    /// More than [`HandshakeConfig::max_protected_packets`] packets.
    ProtectedPackets {
        /// The configured limit.
        limit: usize,
    },
}

impl fmt::Display for LimitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LimitKind::PreKexPackets { limit } => {
                write!(f, "more than {limit} packets before NEWKEYS")
            }
            LimitKind::PreKexBytes { limit } => write!(f, "more than {limit} bytes before NEWKEYS"),
            LimitKind::ProtectedPackets { limit } => {
                write!(f, "more than {limit} protected packets")
            }
        }
    }
}

/// Terminal outcome of a handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandshakeOutcome {
    /// Key exchange, host verification, `NEWKEYS` and `SERVICE_ACCEPT` all
    /// succeeded and our `DISCONNECT` was queued.
    Completed,
    /// The trust policy refused the host key. No `NEWKEYS` was sent.
    HostNotTrusted {
        /// The policy's reason.
        reason: UntrustedReason,
    },
    /// The host signature over the exchange hash did not verify (algorithm
    /// mismatch, malformed blob or invalid signature).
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
        /// Raw description. Untrusted.
        description: Vec<u8>,
    },
    /// The server requested a re-exchange, which this diagnostic does not
    /// support. The diagnostic queues a `DISCONNECT`; a handed-off transport
    /// instead fails closed.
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
    /// The adapter reported end of input.
    Eof {
        /// Phase at EOF.
        phase: Phase,
    },
    /// The caller offered more input than the buffer bound allows.
    InputOverflow(InputOverflow),
    /// A local budget was exhausted.
    Limit(LimitKind),
}

impl HandshakeOutcome {
    /// Stable, machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            HandshakeOutcome::Completed => "completed",
            HandshakeOutcome::HostNotTrusted { .. } => "host_not_trusted",
            HandshakeOutcome::SignatureInvalid => "signature_invalid",
            HandshakeOutcome::NegotiationFailed(_) => "negotiation_failed",
            HandshakeOutcome::StrictKexViolation { .. } => "strict_kex_violation",
            HandshakeOutcome::ProtocolError(_) => "protocol_error",
            HandshakeOutcome::ServerDisconnected { .. } => "server_disconnected",
            HandshakeOutcome::RekeyNotSupported => "rekey_not_supported",
            HandshakeOutcome::UnexpectedMessage { .. } => "unexpected_message",
            HandshakeOutcome::TagMismatch => "tag_mismatch",
            HandshakeOutcome::Eof { .. } => "eof",
            HandshakeOutcome::InputOverflow(_) => "input_overflow",
            HandshakeOutcome::Limit(_) => "limit",
        }
    }

    /// `true` only for [`HandshakeOutcome::Completed`].
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self, HandshakeOutcome::Completed)
    }
}

impl fmt::Display for HandshakeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeOutcome::Completed => f.write_str("complete: service accepted"),
            HandshakeOutcome::HostNotTrusted { reason } => {
                write!(f, "host key not trusted: {reason:?}")
            }
            HandshakeOutcome::SignatureInvalid => {
                f.write_str("host signature over the exchange hash is invalid")
            }
            HandshakeOutcome::NegotiationFailed(e) => write!(f, "negotiation failed: {e}"),
            HandshakeOutcome::StrictKexViolation { detail } => {
                write!(f, "strict KEX violation: {detail}")
            }
            HandshakeOutcome::ProtocolError(e) => write!(f, "protocol error: {e}"),
            HandshakeOutcome::ServerDisconnected { reason_code, .. } => {
                match disconnect_reason::name(*reason_code) {
                    Some(name) => write!(f, "server disconnected: {name}"),
                    None => write!(f, "server disconnected: reason code {reason_code}"),
                }
            }
            HandshakeOutcome::RekeyNotSupported => {
                f.write_str("server requested a re-exchange; not supported")
            }
            HandshakeOutcome::UnexpectedMessage { number, phase } => {
                write!(f, "unexpected {} while {phase}", MsgName(*number))
            }
            HandshakeOutcome::TagMismatch => f.write_str("protected packet failed authentication"),
            HandshakeOutcome::Eof { phase } => write!(f, "connection closed by peer while {phase}"),
            HandshakeOutcome::InputOverflow(e) => write!(f, "{e}"),
            HandshakeOutcome::Limit(l) => write!(f, "limit exceeded: {l}"),
        }
    }
}

impl core::error::Error for HandshakeOutcome {}

impl From<ProtocolViolation> for HandshakeOutcome {
    fn from(v: ProtocolViolation) -> Self {
        HandshakeOutcome::ProtocolError(v)
    }
}

/// Failure of [`ClientHandshake::new`].
#[derive(Debug)]
pub enum HandshakeInitError {
    /// The configured software version cannot form a valid identification.
    Identification(InvalidLocalIdentification),
    /// The entropy source failed.
    Entropy(rand_core::Error),
    /// The proposal could not be encoded (cannot happen with the fixed
    /// lists; surfaced rather than panicked on).
    Encode(EncodeError),
    /// A configured host-key algorithm cannot be verified: its key-type
    /// feature is off, or it needs a signature provider that was not
    /// supplied or does not support it.
    HostKeyAlgorithm(SignatureScheme),
}

impl fmt::Display for HandshakeInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeInitError::Identification(e) => write!(f, "{e}"),
            HandshakeInitError::Entropy(e) => write!(f, "entropy source failed: {e}"),
            HandshakeInitError::Encode(e) => write!(f, "cannot encode KEXINIT: {e}"),
            HandshakeInitError::HostKeyAlgorithm(s) => write!(
                f,
                "host-key algorithm {s} cannot be verified by this build (feature or signature provider missing)"
            ),
        }
    }
}

impl core::error::Error for HandshakeInitError {}

/// The two initial proposals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advertised {
    /// Ours, as sent.
    pub client: OwnedKexInit,
    /// The server's, if received.
    pub server: Option<OwnedKexInit>,
}

/// The presented host key, without the key itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeySummary {
    /// Public-key algorithm.
    pub algorithm: String,
    /// SHA-256 of the complete blob (`ssh-keygen -l` form).
    pub fingerprint: Sha256Fingerprint,
    /// Length of the blob in bytes.
    pub blob_len: usize,
}

/// What the server's `EXT_INFO` said.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtInfoSummary {
    /// An `EXT_INFO` was received as the first protected packet.
    pub received: bool,
    /// The `server-sig-algs` name-list, if present.
    pub server_sig_algs: Option<Vec<String>>,
    /// Every extension name, known or not, in wire order.
    pub extension_names: Vec<String>,
}

/// A server `DISCONNECT`, recorded even when it is not the outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerDisconnect {
    /// Reason code.
    pub reason_code: u32,
    /// Raw description. Untrusted.
    pub description: Vec<u8>,
}

/// Everything observed, with no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeReport {
    /// Current phase.
    pub phase: Phase,
    /// Our identification without `CR LF` (`V_C`).
    pub client_identification: Vec<u8>,
    /// Server lines before its identification. Untrusted text.
    pub server_prelude_lines: Vec<Vec<u8>>,
    /// The server identification.
    pub server_identification: Option<OwnedIdentification>,
    /// Anomalies of the server identification.
    pub server_identification_anomalies: Vec<IdentAnomaly>,
    /// Both `KEXINIT`s.
    pub advertised: Advertised,
    /// The negotiation result.
    pub selected: Option<Negotiated>,
    /// Strict-KEX markers and decision (client side only until the server
    /// `KEXINIT` arrives).
    pub strict_kex: StrictKex,
    /// Whether the server `KEXINIT` was the first packet after its
    /// identification.
    pub kexinit_was_first_packet: Option<bool>,
    /// `IGNORE`/`DEBUG`/`UNIMPLEMENTED` messages accepted, in order.
    pub skipped_messages: Vec<SkippedMessage>,
    /// A wrongly guessed first key-exchange packet was discarded.
    pub server_guess_discarded: bool,
    /// The presented host key.
    pub host_key: Option<HostKeySummary>,
    /// Whether the host signature verified.
    pub signature_valid: Option<bool>,
    /// Why it did not, if it did not.
    pub signature_error: Option<String>,
    /// The trust policy's decision.
    pub trust: Option<TrustDecision>,
    /// Our `NEWKEYS` was queued.
    pub newkeys_sent: bool,
    /// The server `NEWKEYS` was received.
    pub newkeys_received: bool,
    /// Protected packets sealed.
    pub protected_packets_sent: u32,
    /// Protected packets opened.
    pub protected_packets_received: u32,
    /// Sequence number of the next packet we send.
    pub send_sequence: u32,
    /// Sequence number of the next packet we expect.
    pub receive_sequence: u32,
    /// `EXT_INFO` observations; `Some` once the protected phase began.
    pub ext_info: Option<ExtInfoSummary>,
    /// Service named in `SERVICE_ACCEPT`, if received and matching.
    pub service_accepted: Option<String>,
    /// A server `DISCONNECT`, if one was received.
    pub server_disconnect: Option<ServerDisconnect>,
    /// Terminal outcome, once finished.
    pub outcome: Option<HandshakeOutcome>,
    /// Always `false`: this diagnostic never authenticates.
    pub user_authenticated: bool,
}

/// Padding bytes for outgoing packets: SHA-256 in counter mode over a seed
/// drawn once from the injected entropy source. See the module notes. It
/// deliberately does not implement `CryptoRng`: it is an expander for
/// padding, never a source of key material.
struct PaddingSource {
    seed: Zeroizing<[u8; 32]>,
    counter: u64,
    block: Zeroizing<[u8; 32]>,
    used: usize,
}

impl PaddingSource {
    fn new(seed: [u8; 32]) -> Self {
        PaddingSource {
            seed: Zeroizing::new(seed),
            counter: 0,
            block: Zeroizing::new([0; 32]),
            used: 32,
        }
    }
}

impl RngCore for PaddingSource {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for d in dest {
            if self.used == 32 {
                *self.block = Sha256::new()
                    .chain_update(*self.seed)
                    .chain_update(self.counter.to_be_bytes())
                    .finalize()
                    .into();
                self.counter = self.counter.wrapping_add(1);
                self.used = 0;
            }
            *d = self.block[self.used];
            self.used += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// Internal result of one processing attempt.
enum Flow {
    /// State changed; re-evaluate.
    Continue,
    /// Nothing more can be done with the buffered input.
    NeedMore,
}

enum ExchangeState {
    Proposed(PendingEphemeral),
    AwaitingReply(ClientEphemeral),
}

/// Replaced as a unit for each exchange. Neither active packet direction nor
/// the first session identifier belongs to this temporary transcript.
struct Exchange {
    i_c: Vec<u8>,
    i_s: Option<Vec<u8>>,
    ephemeral: Option<ExchangeState>,
    negotiated: Option<Negotiated>,
    guess_discarded: bool,
    keys: Option<KeySet>,
}

impl Exchange {
    fn new(i_c: Vec<u8>, pending: PendingEphemeral) -> Self {
        Self {
            i_c,
            i_s: None,
            ephemeral: Some(ExchangeState::Proposed(pending)),
            negotiated: None,
            guess_discarded: false,
            keys: None,
        }
    }

    fn discard_guess(&mut self, number: u8) -> bool {
        if !self.guess_discarded
            && msg::is_kex_method_specific(number)
            && self
                .negotiated
                .as_ref()
                .is_some_and(|n| n.server_guess_wrong)
        {
            self.guess_discarded = true;
            true
        } else {
            false
        }
    }
}

/// The portable client handshake state machine.
pub struct ClientHandshake {
    config: HandshakeConfig,
    phase: Phase,
    client_line: Vec<u8>,
    ident_reader: IdentificationReader,
    buf: InputBuffer,
    out: Vec<u8>,
    /// Outcome to adopt once the queued output has been taken.
    pending_outcome: Option<HandshakeOutcome>,
    outcome: Option<HandshakeOutcome>,
    padding: PaddingSource,

    exchange: Exchange,
    host_key_algorithms: HostKeyAlgorithms,
    client_kexinit: OwnedKexInit,

    prelude: Vec<Vec<u8>>,
    server_ident: Option<OwnedIdentification>,
    server_kexinit: Option<OwnedKexInit>,
    strict: StrictKex,
    kexinit_was_first: Option<bool>,
    pre_kex_packets: usize,
    pre_kex_bytes: usize,
    skipped: Vec<SkippedMessage>,

    host_key: Option<HostKeySummary>,
    identity: Option<HostIdentityOwned>,
    signature_valid: Option<bool>,
    signature_error: Option<String>,
    provider: Option<Box<dyn SignatureProvider + Send>>,
    trust: Option<TrustDecision>,
    key_schedule: KeySchedule,
    send_aead: Option<AeadDirection>,
    recv_aead: Option<AeadDirection>,
    newkeys_sent: bool,
    newkeys_received: bool,
    send_seq: u32,
    recv_seq: u32,
    protected_sent: u32,
    protected_received: u32,
    ext_info: Option<ExtInfoSummary>,
    service_accepted: Option<String>,
    server_disconnect: Option<ServerDisconnect>,
}

impl fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientHandshake")
            .field("phase", &self.phase)
            .field("pending_input", &self.buf.len())
            .field("pending_output", &self.out.len())
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

impl ClientHandshake {
    /// Builds the state machine, draws the cookie, ephemeral key material and
    /// the padding seed from `rng`, and queues the client identification and
    /// `KEXINIT` as the first output. Without a signature provider only
    /// `ssh-ed25519` host keys can be verified; see
    /// [`ClientHandshake::with_signature_provider`].
    pub fn new(
        config: HandshakeConfig,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<Self, HandshakeInitError> {
        Self::build(config, rng, None)
    }

    /// [`ClientHandshake::new`], with a host signature provider for the RSA
    /// and ECDSA P-256 schemes it supports.
    pub fn with_signature_provider(
        config: HandshakeConfig,
        rng: &mut dyn CryptoRngCore,
        provider: Box<dyn SignatureProvider + Send>,
    ) -> Result<Self, HandshakeInitError> {
        Self::build(config, rng, Some(provider))
    }

    fn build(
        config: HandshakeConfig,
        rng: &mut dyn CryptoRngCore,
        provider: Option<Box<dyn SignatureProvider + Send>>,
    ) -> Result<Self, HandshakeInitError> {
        let can_verify = |s: SignatureScheme| {
            s.is_enabled()
                && (!s.needs_provider() || provider.as_ref().is_some_and(|p| p.supports(s)))
        };
        let host_key_algorithms = match config.host_key_algorithms {
            Some(list) => {
                if let Some(&s) = list.as_slice().iter().find(|&&s| !can_verify(s)) {
                    return Err(HandshakeInitError::HostKeyAlgorithm(s));
                }
                list
            }
            None => HostKeyAlgorithms::preferred(can_verify).ok_or(
                HandshakeInitError::HostKeyAlgorithm(SignatureScheme::Ed25519),
            )?,
        };
        let client_line = build_identification(&config.software_version)
            .map_err(HandshakeInitError::Identification)?;
        let mut cookie = [0u8; 16];
        rng.try_fill_bytes(&mut cookie)
            .map_err(HandshakeInitError::Entropy)?;
        let ephemeral =
            PendingEphemeral::draw(config.kex_policy, rng).map_err(HandshakeInitError::Entropy)?;
        let mut seed = [0u8; 32];
        rng.try_fill_bytes(&mut seed)
            .map_err(HandshakeInitError::Entropy)?;
        let padding = PaddingSource::new(seed);
        seed.zeroize();

        let proposal = ClientProposal {
            cookie,
            kex_policy: config.kex_policy,
            advertise_ext_info: config.advertise_ext_info,
            offer_strict_kex: config.offer_strict_kex,
            host_key_algorithms,
        };
        let i_c = proposal.encode().map_err(HandshakeInitError::Encode)?;
        let client_kexinit = KexInit::decode(&i_c)
            .expect("proposal encoder produces a decodable KEXINIT")
            .to_owned();
        let strict = StrictKex::offered(&KexInit::decode(&i_c).expect("decodable"));

        let mut hs = ClientHandshake {
            ident_reader: IdentificationReader::new(config.ident),
            buf: InputBuffer::new(config.buffer_capacity()),
            config,
            phase: Phase::ServerIdentification,
            client_line,
            out: Vec::new(),
            pending_outcome: None,
            outcome: None,
            padding,
            exchange: Exchange::new(i_c, ephemeral),
            host_key_algorithms,
            client_kexinit,
            prelude: Vec::new(),
            server_ident: None,
            server_kexinit: None,
            strict,
            kexinit_was_first: None,
            pre_kex_packets: 0,
            pre_kex_bytes: 0,
            skipped: Vec::new(),
            host_key: None,
            identity: None,
            signature_valid: None,
            signature_error: None,
            provider,
            trust: None,
            key_schedule: KeySchedule::default(),
            send_aead: None,
            recv_aead: None,
            newkeys_sent: false,
            newkeys_received: false,
            send_seq: 0,
            recv_seq: 0,
            protected_sent: 0,
            protected_received: 0,
            ext_info: None,
            service_accepted: None,
            server_disconnect: None,
        };
        // Identification first, then KEXINIT, in one output set.
        hs.out.extend_from_slice(&hs.client_line);
        let i_c = hs.exchange.i_c.clone();
        if let Err(outcome) = hs.send_unprotected(&i_c) {
            hs.finish(outcome);
        }
        Ok(hs)
    }

    /// Current phase.
    #[must_use]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Our identification without `CR LF` (`V_C`).
    #[must_use]
    pub fn client_identification_line(&self) -> &[u8] {
        &self.client_line[..self.client_line.len() - 2]
    }

    /// The session identifier, once the exchange hash has been computed.
    #[must_use]
    pub const fn session_id(&self) -> Option<&SessionId> {
        self.key_schedule.session_id()
    }

    /// Bytes fed but not yet consumed.
    #[must_use]
    pub fn pending_bytes(&self) -> usize {
        self.buf.len()
    }

    /// Bytes that may still be fed without overflowing the buffer bound.
    #[must_use]
    pub fn room(&self) -> usize {
        self.buf.room()
    }

    /// Appends received bytes. Input exceeding [`ClientHandshake::room`] is
    /// rejected before copying and ends the handshake. Ignored once finished.
    pub fn feed(&mut self, data: &[u8]) {
        if self.outcome.is_some() {
            return;
        }
        if let Err(e) = self.buf.push(data) {
            self.finish(HandshakeOutcome::InputOverflow(e));
        }
    }

    /// Removes and returns every queued output byte, already serialized.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.out)
    }

    /// Signals end of input.
    pub fn input_ended(&mut self) -> HandshakeOutcome {
        if let Some(o) = &self.outcome {
            return o.clone();
        }
        let outcome = HandshakeOutcome::Eof { phase: self.phase };
        self.finish(outcome.clone());
        outcome
    }

    /// Answers [`Step::TrustDecisionRequired`]. Ignored in any other phase.
    pub fn provide_trust(&mut self, decision: TrustDecision) {
        if self.phase != Phase::TrustDecision {
            return;
        }
        self.trust = Some(decision);
        match decision {
            TrustDecision::Untrusted { reason } => {
                self.exchange.keys = None;
                self.finish(HandshakeOutcome::HostNotTrusted { reason });
            }
            TrustDecision::Trusted { .. } => {
                if let Err(outcome) = self.send_newkeys() {
                    self.finish(outcome);
                }
            }
        }
    }

    fn send_newkeys(&mut self) -> Result<(), HandshakeOutcome> {
        let payload = [msg::NEWKEYS];
        if self.initial_kex_done() {
            self.send_protected(&payload)?;
        } else {
            self.send_unprotected(&payload)?;
        }
        self.newkeys_sent = true;
        // Our sending direction is protected from now on; the
        // receiving direction switches only on the server NEWKEYS.
        let keys = self
            .exchange
            .keys
            .as_ref()
            .expect("keys derived before trust decision");
        self.send_aead = Some(AeadDirection::new(&keys.client_to_server));
        if self.strict_active() {
            self.send_seq = 0;
        }
        self.phase = Phase::ServerNewKeys;
        Ok(())
    }

    /// Advances the diagnostic, sending a protected `DISCONNECT` on success.
    pub fn step(&mut self) -> Step {
        if let Some(step) = self.step_until_service() {
            return step;
        }
        match self.send_disconnect(disconnect_reason::BY_APPLICATION, COMPLETE_DESCRIPTION) {
            Ok(()) => {
                self.pending_outcome = Some(HandshakeOutcome::Completed);
                Step::Send
            }
            Err(o) => {
                self.finish(o.clone());
                Step::Finished(Box::new(o))
            }
        }
    }

    /// Advances the handshake without automatically closing the accepted service.
    /// `Some` has the same I/O and trust contract as [`Self::step`]. `None`
    /// means a matching protected `SERVICE_ACCEPT` was consumed; no further
    /// input is consumed until the caller takes the transport with [`Self::into_service`].
    pub fn step_until_service(&mut self) -> Option<Step> {
        loop {
            if !self.out.is_empty() {
                return Some(Step::Send);
            }
            if let Some(o) = &self.outcome {
                return Some(Step::Finished(Box::new(o.clone())));
            }
            if let Some(o) = self.pending_outcome.take() {
                self.finish(o);
                continue;
            }
            let flow = match self.phase {
                Phase::ServerIdentification => self.step_identification(),
                Phase::ServerKexInit | Phase::EcdhReply | Phase::ServerNewKeys => {
                    self.step_unprotected()
                }
                Phase::TrustDecision => {
                    let identity = self.identity.clone().expect("identity set with phase");
                    return Some(Step::TrustDecisionRequired(identity));
                }
                Phase::Service if self.service_accepted.is_some() => return None,
                Phase::Service => self.step_protected(),
                Phase::Established => unreachable!("owned by the accepted service"),
                Phase::Finished => unreachable!("finished without an outcome"),
            };
            match flow {
                Flow::Continue => {}
                Flow::NeedMore => return Some(Step::NeedMore),
            }
        }
    }

    /// Consumes the handshake at the live service boundary. Returns `None`
    /// before acceptance, after a failure, or if the diagnostic has already
    /// queued its disconnect. No keys or buffered bytes are copied or reset.
    pub fn into_service(mut self) -> Option<ServiceTransport> {
        if self.phase != Phase::Service
            || self.service_accepted.is_none()
            || self.pending_outcome.is_some()
            || !self.out.is_empty()
        {
            return None;
        }
        self.phase = Phase::Established;
        Some(ServiceTransport { state: self })
    }

    /// A snapshot of everything observed so far.
    #[must_use]
    pub fn report(&self) -> HandshakeReport {
        HandshakeReport {
            phase: self.phase,
            client_identification: self.client_identification_line().to_vec(),
            server_prelude_lines: self.prelude.clone(),
            server_identification: self.server_ident.clone(),
            server_identification_anomalies: self
                .server_ident
                .as_ref()
                .map(|i| i.anomalies().collect())
                .unwrap_or_default(),
            advertised: Advertised {
                client: self.client_kexinit.clone(),
                server: self.server_kexinit.clone(),
            },
            selected: self.exchange.negotiated.clone(),
            strict_kex: self.strict,
            kexinit_was_first_packet: self.kexinit_was_first,
            skipped_messages: self.skipped.clone(),
            server_guess_discarded: self.exchange.guess_discarded,
            host_key: self.host_key.clone(),
            signature_valid: self.signature_valid,
            signature_error: self.signature_error.clone(),
            trust: self.trust,
            newkeys_sent: self.newkeys_sent,
            newkeys_received: self.newkeys_received,
            protected_packets_sent: self.protected_sent,
            protected_packets_received: self.protected_received,
            send_sequence: self.send_seq,
            receive_sequence: self.recv_seq,
            ext_info: self.ext_info.clone(),
            service_accepted: self.service_accepted.clone(),
            server_disconnect: self.server_disconnect.clone(),
            outcome: self.outcome.clone(),
            user_authenticated: false,
        }
    }

    // ----- internals -----------------------------------------------------

    fn strict_active(&self) -> bool {
        self.strict.negotiated
    }

    fn initial_kex_done(&self) -> bool {
        self.newkeys_sent && self.newkeys_received
    }

    fn finish(&mut self, outcome: HandshakeOutcome) {
        self.phase = Phase::Finished;
        // Discard any earlier output. Only an explicitly queued final notice may follow.
        self.out.clear();
        self.pending_outcome = None;
        self.exchange.ephemeral = None;
        self.exchange.keys = None;
        self.send_aead = None;
        self.recv_aead = None;
        self.outcome = Some(outcome);
    }

    fn fail(&mut self, outcome: HandshakeOutcome) -> Flow {
        self.finish(outcome);
        Flow::Continue
    }

    fn strict_violation(&mut self, detail: String) -> Flow {
        self.fail(HandshakeOutcome::StrictKexViolation { detail })
    }

    fn unexpected(&mut self, number: u8) -> Flow {
        let phase = self.phase;
        self.fail(HandshakeOutcome::UnexpectedMessage { number, phase })
    }

    /// Advances a sequence counter. Wrapping before the initial exchange
    /// completes is a strict-KEX violation; otherwise it wraps as RFC 4253
    /// §6.4 describes.
    fn bump_sequence(&mut self, send: bool) -> Result<(), HandshakeOutcome> {
        let seq = if send { self.send_seq } else { self.recv_seq };
        let next = match seq.checked_add(1) {
            Some(n) => n,
            None if self.strict_active() && !self.initial_kex_done() => {
                return Err(HandshakeOutcome::StrictKexViolation {
                    detail: String::from(
                        "packet sequence number wrapped before the initial key exchange completed",
                    ),
                });
            }
            None => 0,
        };
        if send {
            self.send_seq = next;
        } else {
            self.recv_seq = next;
        }
        Ok(())
    }

    fn send_unprotected(&mut self, payload: &[u8]) -> Result<(), HandshakeOutcome> {
        // Worst case: header, payload, and two blocks of padding.
        let mut framed = alloc::vec![0u8; HEADER_LEN + payload.len() + 16];
        let padding = &mut self.padding;
        let n = encode_initial_packet_with(payload, &mut framed, |pad| padding.fill_bytes(pad))
            .map_err(|_| {
                ProtocolViolation::Encode(EncodeError::LengthOverflow { len: payload.len() })
            })?;
        self.out.extend_from_slice(&framed[..n]);
        self.bump_sequence(true)
    }

    fn send_protected(&mut self, payload: &[u8]) -> Result<(), HandshakeOutcome> {
        let aead = self
            .send_aead
            .as_mut()
            .expect("protected send before NEWKEYS");
        aead.seal(payload, &mut self.padding, &mut self.out)
            .map_err(ProtocolViolation::Seal)?;
        self.protected_sent += 1;
        self.bump_sequence(true)
    }

    fn send_disconnect(
        &mut self,
        reason_code: u32,
        description: &[u8],
    ) -> Result<(), HandshakeOutcome> {
        let mut buf = alloc::vec![0u8; 1 + 4 + 4 + description.len() + 4];
        let n = Disconnect {
            reason_code,
            description,
            language_tag: b"",
        }
        .encode(&mut buf)
        .map_err(ProtocolViolation::Encode)?;
        if self.newkeys_sent {
            self.send_protected(&buf[..n])
        } else {
            self.send_unprotected(&buf[..n])
        }
    }

    fn step_identification(&mut self) -> Flow {
        match self.ident_reader.feed(self.buf.as_slice()) {
            Ok(IdentStep::NeedMore) => Flow::NeedMore,
            Ok(IdentStep::Prelude { line, consumed, .. }) => {
                let line = line.to_vec();
                self.prelude.push(line);
                self.buf.consume(consumed);
                Flow::Continue
            }
            Ok(IdentStep::Identification { ident, consumed }) => {
                self.server_ident = Some(OwnedIdentification::from(ident));
                self.buf.consume(consumed);
                self.phase = Phase::ServerKexInit;
                Flow::Continue
            }
            Err(e) => self.fail(ProtocolViolation::Ident(e).into()),
        }
    }

    fn step_unprotected(&mut self) -> Flow {
        let packet = match decode_initial_packet(self.buf.as_slice(), &self.config.packet) {
            Ok(PacketStep::NeedMore { .. }) => return Flow::NeedMore,
            Ok(PacketStep::Complete(p)) => p,
            Err(e) => return self.fail(ProtocolViolation::Packet(e).into()),
        };
        if self.pre_kex_packets >= self.config.max_pre_kex_packets {
            return self.fail(HandshakeOutcome::Limit(LimitKind::PreKexPackets {
                limit: self.config.max_pre_kex_packets,
            }));
        }
        let bytes = self.pre_kex_bytes.saturating_add(packet.total_len);
        if bytes > self.config.max_pre_kex_bytes {
            return self.fail(HandshakeOutcome::Limit(LimitKind::PreKexBytes {
                limit: self.config.max_pre_kex_bytes,
            }));
        }
        self.pre_kex_packets += 1;
        self.pre_kex_bytes = bytes;
        let payload = packet.payload.to_vec();
        self.buf.consume(packet.total_len);
        if let Err(o) = self.bump_sequence(false) {
            return self.fail(o);
        }
        self.handle_unprotected(&payload)
    }

    fn handle_unprotected(&mut self, payload: &[u8]) -> Flow {
        let Some(&number) = payload.first() else {
            return self.fail(ProtocolViolation::EmptyPayload.into());
        };
        match self.phase {
            Phase::ServerKexInit => match number {
                msg::KEXINIT => self.on_server_kexinit(payload),
                msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED => self.skip(number, payload),
                msg::DISCONNECT => self.on_disconnect(payload, false),
                _ => self.unexpected(number),
            },
            Phase::EcdhReply | Phase::ServerNewKeys => self.handle_kex_message(number, payload),
            _ => unreachable!("unprotected packets are only read in the KEX phases"),
        }
    }

    /// Messages after the server `KEXINIT` and before its `NEWKEYS`.
    fn handle_kex_message(&mut self, number: u8, payload: &[u8]) -> Flow {
        let strict = self.strict_active();
        let awaiting_reply = self.phase == Phase::EcdhReply;
        match number {
            n if awaiting_reply && self.exchange.discard_guess(n) => Flow::Continue,
            msg::KEX_ECDH_REPLY if awaiting_reply => self.on_ecdh_reply(payload),
            msg::NEWKEYS if !awaiting_reply => self.on_server_newkeys(payload),
            msg::KEXINIT if strict => self.strict_violation(String::from(
                "second KEXINIT during the initial key exchange",
            )),
            msg::KEX_ECDH_REPLY if strict => self.strict_violation(String::from(
                "second KEX_ECDH_REPLY during the initial key exchange",
            )),
            msg::NEWKEYS if strict => {
                self.strict_violation(String::from("NEWKEYS before KEX_ECDH_REPLY"))
            }
            n if msg::is_kex_method_specific(n) && strict => self.strict_violation(alloc::format!(
                "unexpected key-exchange message {n} during the initial key exchange"
            )),
            msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED if strict => self.strict_violation(
                alloc::format!("{} during the initial key exchange", MsgName(number)),
            ),
            msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED => self.skip(number, payload),
            msg::DISCONNECT => self.on_disconnect(payload, strict),
            _ => self.unexpected(number),
        }
    }

    fn skip(&mut self, number: u8, payload: &[u8]) -> Flow {
        let malformed = |error| ProtocolViolation::Message { number, error };
        let message = match number {
            msg::IGNORE => match Ignore::decode(payload) {
                Ok(i) => SkippedMessage::Ignored {
                    data_len: i.data.len(),
                },
                Err(e) => return self.fail(malformed(e).into()),
            },
            msg::DEBUG => match DebugMsg::decode(payload) {
                Ok(d) => SkippedMessage::Debug {
                    always_display: d.always_display,
                    message: d.message.to_vec(),
                    language_tag: d.language_tag.to_vec(),
                },
                Err(e) => return self.fail(malformed(e).into()),
            },
            msg::UNIMPLEMENTED => match Unimplemented::decode(payload) {
                Ok(u) => SkippedMessage::Unimplemented {
                    sequence_number: u.sequence_number,
                },
                Err(e) => return self.fail(malformed(e).into()),
            },
            _ => unreachable!("skip called for a non-skippable message"),
        };
        self.skipped.push(message);
        Flow::Continue
    }

    /// A server `DISCONNECT`. Under strict KEX before `NEWKEYS` it is still a
    /// disallowed message; the reason is recorded in the report either way.
    fn on_disconnect(&mut self, payload: &[u8], strict_violation: bool) -> Flow {
        let d = match Disconnect::decode(payload) {
            Ok(d) => d,
            Err(error) => {
                return self.fail(
                    ProtocolViolation::Message {
                        number: msg::DISCONNECT,
                        error,
                    }
                    .into(),
                );
            }
        };
        let reason_code = d.reason_code;
        let description = d.description.to_vec();
        self.server_disconnect = Some(ServerDisconnect {
            reason_code,
            description: description.clone(),
        });
        if strict_violation {
            return self.strict_violation(alloc::format!(
                "SSH_MSG_DISCONNECT (reason code {reason_code}) during the initial key exchange"
            ));
        }
        self.fail(HandshakeOutcome::ServerDisconnected {
            reason_code,
            description,
        })
    }

    fn on_server_kexinit(&mut self, payload: &[u8]) -> Flow {
        self.kexinit_was_first = Some(self.pre_kex_packets == 1);
        let init = match self.accept_proposal(payload) {
            Ok(init) => init,
            Err(o) => return self.fail(o),
        };
        if let Err(o) = self.send_unprotected(&init) {
            return self.fail(o);
        }
        self.phase = Phase::EcdhReply;
        Flow::Continue
    }

    fn accept_proposal(&mut self, payload: &[u8]) -> Result<Vec<u8>, HandshakeOutcome> {
        let server = KexInit::decode(payload).map_err(|error| ProtocolViolation::Message {
            number: msg::KEXINIT,
            error,
        })?;
        let client = KexInit::decode(&self.exchange.i_c).expect("our own KEXINIT decodes");
        let initial = !self.initial_kex_done();
        if initial {
            self.server_kexinit = Some(server.to_owned());
            // Record the markers even when initial negotiation fails. Later
            // proposals cannot renegotiate strictness (even if marked).
            self.strict = StrictKex::evaluate(&client, &server);
        }
        self.exchange.i_s = Some(payload.to_vec());
        let negotiated = negotiate(&client, &server)
            .and_then(|n| {
                n.check_profile()?;
                Ok(n)
            })
            .map_err(HandshakeOutcome::NegotiationFailed)?;
        let method = negotiated
            .kex_method()
            .expect("check_profile validated KEX");
        self.exchange.negotiated = Some(negotiated);
        if initial && self.strict_active() && self.kexinit_was_first != Some(true) {
            return Err(HandshakeOutcome::StrictKexViolation {
                detail: String::from("KEXINIT was not the first packet received"),
            });
        }
        let Some(ExchangeState::Proposed(pending)) = self.exchange.ephemeral.take() else {
            return Err(HandshakeOutcome::UnexpectedMessage {
                number: msg::KEXINIT,
                phase: self.phase,
            });
        };
        // The negotiated method came from our own offer, never from a peer-chosen length.
        let ephemeral = pending.select(method).expect("seeded every advertised KEX");
        let mut buf = alloc::vec![0u8; 1 + 4 + ephemeral.public().len()];
        let n = KexEcdhInit {
            client_ephemeral: ephemeral.public(),
        }
        .encode(&mut buf)
        .expect("buffer sized for the local public share");
        self.exchange.ephemeral = Some(ExchangeState::AwaitingReply(ephemeral));
        buf.truncate(n);
        Ok(buf)
    }

    fn fail_kex_reply(&mut self, outcome: HandshakeOutcome) -> Flow {
        // RFC 10042 §2.1 / RFC 8731 §3. The rejection is final even if we cannot
        // deliver the notice. Don't expose which check failed or try another KEX.
        self.finish(outcome);
        if self
            .send_disconnect(
                disconnect_reason::KEY_EXCHANGE_FAILED,
                b"key exchange failed",
            )
            .is_err()
        {
            self.out.clear();
        }
        Flow::Continue
    }

    fn on_ecdh_reply(&mut self, payload: &[u8]) -> Flow {
        match self.verify_reply(payload) {
            Ok(identity) => {
                self.identity = Some(identity);
                self.phase = Phase::TrustDecision;
                Flow::Continue
            }
            Err(o) => self.fail_kex_reply(o),
        }
    }

    // The initial caller consults trust policy; the live caller instead
    // compares this freshly verified blob to the original trusted identity.
    fn verify_reply(&mut self, payload: &[u8]) -> Result<HostIdentityOwned, HandshakeOutcome> {
        let reply = KexEcdhReply::decode(payload).map_err(|error| ProtocolViolation::Message {
            number: msg::KEX_ECDH_REPLY,
            error,
        })?;
        let blob = PublicKeyBlob::decode(reply.host_key_blob)
            .map_err(|e| ProtocolViolation::HostKey(KeyError::Blob(e)))?;
        let host_key = HostKey::from_blob(&blob).map_err(ProtocolViolation::HostKey)?;
        let identity = HostIdentity::from_blob(&blob);
        self.host_key = Some(HostKeySummary {
            algorithm: String::from_utf8_lossy(identity.algorithm).into_owned(),
            fingerprint: identity.sha256,
            blob_len: identity.blob.len(),
        });
        let identity = HostIdentityOwned {
            algorithm: String::from_utf8_lossy(identity.algorithm).into_owned(),
            blob: identity.blob.to_vec(),
            sha256: identity.sha256,
        };
        // `check_profile` accepted the selection, so it names a scheme.
        let Some(scheme) = self
            .exchange
            .negotiated
            .as_ref()
            .and_then(Negotiated::host_key_scheme)
        else {
            return Err(HandshakeOutcome::UnexpectedMessage {
                number: msg::KEX_ECDH_REPLY,
                phase: self.phase,
            });
        };
        if host_key.key_type() != scheme.key_type() {
            return Err(ProtocolViolation::HostKey(KeyError::UnexpectedKeyType {
                expected: scheme.key_type().name(),
                found: blob.algorithm.to_vec(),
            })
            .into());
        }

        let Some(ExchangeState::AwaitingReply(ephemeral)) = self.exchange.ephemeral.take() else {
            return Err(HandshakeOutcome::UnexpectedMessage {
                number: msg::KEX_ECDH_REPLY,
                phase: self.phase,
            });
        };
        let q_c = ephemeral.public().to_vec();
        let k = match ephemeral.agree(reply.server_ephemeral) {
            Ok(k) => k,
            Err(e) => return Err(ProtocolViolation::Kex(e).into()),
        };
        let v_s = self
            .server_ident
            .as_ref()
            .expect("identification precedes KEX");
        let i_s = self
            .exchange
            .i_s
            .as_ref()
            .expect("server KEXINIT precedes the reply");
        let h = exchange_hash(
            &ExchangeHashInputs {
                v_c: self.client_identification_line(),
                v_s: &v_s.line,
                i_c: &self.exchange.i_c,
                i_s,
                k_s: reply.host_key_blob,
                q_c: &q_c,
                q_s: reply.server_ephemeral,
            },
            &k,
        );

        let verified = SignatureBlob::decode(reply.signature_blob)
            .map_err(|e| alloc::format!("signature blob: {e}"))
            .and_then(|sig| {
                let provider = self
                    .provider
                    .as_deref()
                    .map(|p| p as &dyn SignatureProvider);
                host_key
                    .verify(scheme, h.as_bytes(), &sig, provider)
                    .map_err(|e| alloc::format!("{e}"))
            });
        if let Err(detail) = verified {
            self.signature_valid = Some(false);
            self.signature_error = Some(detail);
            return Err(HandshakeOutcome::SignatureInvalid);
        }
        self.signature_valid = Some(true);

        // Derive now so `K` can be dropped (zeroized) immediately.
        self.exchange.keys = Some(self.key_schedule.derive(&k, &h));
        drop(k);
        Ok(identity)
    }

    fn on_server_newkeys(&mut self, payload: &[u8]) -> Flow {
        if let Err(o) = self.receive_newkeys(payload) {
            return self.fail(o);
        }
        self.phase = Phase::Service;
        self.ext_info = Some(ExtInfoSummary::default());
        let mut buf = alloc::vec![0u8; 1 + 4 + self.config.service.len()];
        let n = ServiceRequest {
            service_name: &self.config.service,
        }
        .encode(&mut buf)
        .expect("buffer sized for the service name");
        if let Err(o) = self.send_protected(&buf[..n]) {
            return self.fail(o);
        }
        Flow::Continue
    }

    fn receive_newkeys(&mut self, payload: &[u8]) -> Result<(), HandshakeOutcome> {
        NewKeys::decode(payload).map_err(|error| ProtocolViolation::Message {
            number: msg::NEWKEYS,
            error,
        })?;
        self.newkeys_received = true;
        let keys = self
            .exchange
            .keys
            .take()
            .expect("keys derived before NEWKEYS");
        self.recv_aead = Some(AeadDirection::new(&keys.server_to_client));
        if self.strict_active() {
            self.recv_seq = 0;
        }
        Ok(())
    }

    fn step_protected(&mut self) -> Flow {
        match self.open_protected() {
            Ok(Some(payload)) => self.handle_protected(&payload),
            Ok(None) => Flow::NeedMore,
            Err(o) => self.fail(o),
        }
    }

    fn open_protected(&mut self) -> Result<Option<Vec<u8>>, HandshakeOutcome> {
        let aead = self
            .recv_aead
            .as_mut()
            .expect("protected receive after NEWKEYS");
        let (payload, total_len) = match aead.open(self.buf.as_mut_slice(), &self.config.packet) {
            Ok(OpenStep::NeedMore { .. }) => return Ok(None),
            Ok(OpenStep::Packet(p)) => (p.payload.to_vec(), p.total_len),
            Err(OpenError::TagMismatch) => return Err(HandshakeOutcome::TagMismatch),
            Err(e) => return Err(ProtocolViolation::Protected(e).into()),
        };
        self.buf.consume(total_len);
        self.check_protected_budget(self.protected_received)?;
        self.protected_received += 1;
        self.bump_sequence(false)?;
        Ok(Some(payload))
    }

    fn check_protected_budget(&self, used: u32) -> Result<(), HandshakeOutcome> {
        let limit = u32::try_from(self.config.max_protected_packets).unwrap_or(u32::MAX);
        if used >= limit {
            return Err(HandshakeOutcome::Limit(LimitKind::ProtectedPackets {
                limit: limit as usize,
            }));
        }
        Ok(())
    }

    fn handle_protected(&mut self, payload: &[u8]) -> Flow {
        let Some(&number) = payload.first() else {
            return self.fail(ProtocolViolation::EmptyPayload.into());
        };
        match number {
            // RFC 8308 §2.4: only as the first packet after NEWKEYS here.
            msg::EXT_INFO if self.protected_received == 1 => self.on_ext_info(payload),
            msg::IGNORE | msg::DEBUG => self.skip(number, payload),
            msg::SERVICE_ACCEPT => self.on_service_accept(payload),
            msg::DISCONNECT => self.on_disconnect(payload, false),
            msg::KEXINIT => {
                if let Err(o) =
                    self.send_disconnect(disconnect_reason::BY_APPLICATION, REKEY_DESCRIPTION)
                {
                    return self.fail(o);
                }
                self.pending_outcome = Some(HandshakeOutcome::RekeyNotSupported);
                Flow::Continue
            }
            _ => self.unexpected(number),
        }
    }

    fn on_ext_info(&mut self, payload: &[u8]) -> Flow {
        let ext = match ExtInfo::decode(payload) {
            Ok(e) => e,
            Err(error) => {
                return self.fail(
                    ProtocolViolation::Message {
                        number: msg::EXT_INFO,
                        error,
                    }
                    .into(),
                );
            }
        };
        if let Err(e) = ext.validate(self.config.max_ext_info_extensions) {
            return self.fail(ProtocolViolation::ExtInfo(e).into());
        }
        let extension_names = ext
            .extensions()
            .filter_map(Result::ok)
            .map(|(name, _)| String::from_utf8_lossy(name).into_owned())
            .collect();
        let server_sig_algs = match ext.server_sig_algs() {
            None => None,
            Some(Ok(list)) => Some(
                list.iter()
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .collect(),
            ),
            Some(Err(e)) => return self.fail(ProtocolViolation::ExtInfo(e).into()),
        };
        self.ext_info = Some(ExtInfoSummary {
            received: true,
            server_sig_algs,
            extension_names,
        });
        Flow::Continue
    }

    fn on_service_accept(&mut self, payload: &[u8]) -> Flow {
        let accept = match ServiceAccept::decode(payload) {
            Ok(a) => a,
            Err(error) => {
                return self.fail(
                    ProtocolViolation::Message {
                        number: msg::SERVICE_ACCEPT,
                        error,
                    }
                    .into(),
                );
            }
        };
        if accept.service_name != self.config.service.as_slice() {
            let violation = ProtocolViolation::ServiceMismatch {
                requested: self.config.service.clone(),
                accepted: accept.service_name.to_vec(),
            };
            return self.fail(violation.into());
        }
        self.service_accepted = Some(String::from_utf8_lossy(accept.service_name).into_owned());
        Flow::Continue
    }
}

/// Live, server-authenticated TCP packet state for an accepted SSH service.
/// This is not an authenticated user session. The caller owns the byte I/O:
/// write each returned ciphertext exactly once, in order, handling partial
/// writes; drop both transport and stream on EOF or unrecoverable I/O error.
/// Packet errors are terminal. The configured packet-count cap applies in
/// each direction (including the initial service exchange); no rekey yet.
#[derive(Debug)]
pub struct ServiceTransport {
    state: ClientHandshake,
}

impl ServiceTransport {
    /// Identifier from the initial key exchange, for the upper-layer protocol.
    pub fn session_id(&self) -> &SessionId {
        self.state
            .session_id()
            .expect("service follows verified KEX")
    }

    /// The host key accepted by the caller's trust policy.
    pub fn host_identity(&self) -> HostIdentity<'_> {
        self.state
            .identity
            .as_ref()
            .expect("host verified")
            .as_identity()
    }

    /// Initial extension information, including any `server-sig-algs` list.
    pub fn ext_info(&self) -> &ExtInfoSummary {
        self.state
            .ext_info
            .as_ref()
            .expect("service follows NEWKEYS")
    }

    /// Exact service name accepted by the peer.
    pub fn service(&self) -> &[u8] {
        &self.state.config.service
    }

    /// Number of additional socket bytes that can be buffered.
    pub fn room(&self) -> usize {
        self.state.room()
    }

    /// Buffer socket bytes; first drain already-buffered packets with [`Self::receive`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), HandshakeOutcome> {
        self.live(|s| s.buf.push(bytes).map_err(HandshakeOutcome::InputOverflow))
    }

    /// Open the next service payload (including its message number), or
    /// `None` if more socket bytes are needed. Transport messages are not
    /// service payloads: IGNORE/DEBUG are validated and skipped, and a
    /// DISCONNECT, unsupported rekey or unexpected control message ends use.
    pub fn receive(&mut self) -> Result<Option<Vec<u8>>, HandshakeOutcome> {
        self.live(|s| {
            while let Some(p) = s.open_protected()? {
                match p.first().copied().ok_or(ProtocolViolation::EmptyPayload)? {
                    50..=255 => return Ok(Some(p)),
                    msg::IGNORE => {
                        Ignore::decode(&p).map_err(|error| ProtocolViolation::Message {
                            number: msg::IGNORE,
                            error,
                        })?;
                    }
                    msg::DEBUG => {
                        DebugMsg::decode(&p).map_err(|error| ProtocolViolation::Message {
                            number: msg::DEBUG,
                            error,
                        })?;
                    }
                    msg::DISCONNECT => {
                        let d =
                            Disconnect::decode(&p).map_err(|error| ProtocolViolation::Message {
                                number: msg::DISCONNECT,
                                error,
                            })?;
                        return Err(HandshakeOutcome::ServerDisconnected {
                            reason_code: d.reason_code,
                            description: d.description.to_vec(),
                        });
                    }
                    msg::KEXINIT => return Err(HandshakeOutcome::RekeyNotSupported),
                    number => {
                        return Err(HandshakeOutcome::UnexpectedMessage {
                            number,
                            phase: Phase::Established,
                        });
                    }
                }
            }
            Ok(None)
        })
    }

    /// Seal one upper-layer payload. Transport and KEX messages cannot be
    /// injected through this interface. The service owns its message syntax.
    pub fn send(&mut self, payload: &[u8]) -> Result<Vec<u8>, HandshakeOutcome> {
        self.live(|s| {
            let number = *payload.first().ok_or(ProtocolViolation::EmptyPayload)?;
            if number < 50 {
                return Err(HandshakeOutcome::UnexpectedMessage {
                    number,
                    phase: Phase::Established,
                });
            }
            s.check_protected_budget(s.protected_sent)?;
            // Largest whole GCM block under the cap, less the padding-length
            // byte and mandatory padding. Reject before allocating or sealing.
            let block = crate::gcm::BLOCK_SIZE;
            let cap = s.config.packet.max_packet_length as usize / block * block;
            if payload.len() > cap.saturating_sub(1 + crate::gcm::MIN_PADDING) {
                return Err(ProtocolViolation::Seal(SealError::PayloadTooLarge).into());
            }
            s.send_protected(payload)?;
            Ok(s.take_output())
        })
    }

    /// Consume the transport and return a final protected `DISCONNECT` to write.
    pub fn disconnect(mut self) -> Result<Vec<u8>, HandshakeOutcome> {
        self.live(|s| {
            s.check_protected_budget(s.protected_sent)?;
            s.send_disconnect(
                disconnect_reason::BY_APPLICATION,
                b"service closed by application",
            )?;
            Ok(s.take_output())
        })
    }

    fn live<T>(
        &mut self,
        op: impl FnOnce(&mut ClientHandshake) -> Result<T, HandshakeOutcome>,
    ) -> Result<T, HandshakeOutcome> {
        if let Some(o) = &self.state.outcome {
            return Err(o.clone());
        }
        let result = op(&mut self.state);
        if let Err(o) = &result {
            self.state.finish(o.clone());
        }
        result
    }
}

/// Shared scripted-server material for the state-machine and driver tests.
///
/// The server side is an *independent* minimal implementation: X25519 with
/// Bob's RFC 7748 secret through `x25519_dalek` directly, hashing with
/// `sha2` directly, sealing with `aes_gcm` directly, and the Ed25519
/// signatures over the deterministic exchange hashes precomputed with
/// python3 `cryptography` (RFC 8032 TEST 1 secret key). Nothing here calls
/// `transcript`, `gcm` or `negotiate`.
#[cfg(test)]
pub(crate) mod scripted;

#[cfg(test)]
mod tests;

/// RSA/SHA-2 and ECDSA P-256 host keys through a `ring`-backed test
/// provider (a dev-dependency only). The server side signs the exchange
/// hash of the real transcript with `ring`, from OpenSSH-generated fixture
/// keys (OpenSSL's PKCS#1 / SEC1 conversions of them), so these runs check
/// scheme negotiation, the key-type and label binding, and the provider
/// hand-off end to end up to the trust decision.
#[cfg(test)]
mod provider_tests;
