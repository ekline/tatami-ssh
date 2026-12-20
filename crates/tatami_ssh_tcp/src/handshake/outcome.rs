//! Where a handshake is and how it can end.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use tatami_ssh_keys::algorithm::SignatureScheme;
use tatami_ssh_keys::error::KeyError;
use tatami_ssh_keys::trust::UntrustedReason;
use tatami_ssh_wire::ext_info::ExtInfoError;
use tatami_ssh_wire::transport::disconnect_reason;
use tatami_ssh_wire::{EncodeError, MessageError};

use crate::gcm::{OpenError, SealError};
use crate::ident::{IdentError, InvalidLocalIdentification};
use crate::initial::{InputOverflow, MsgName};
use crate::negotiate::NegotiationError;
use crate::packet::PacketError;
use crate::transcript::KexError;

// Named only so that the intra-doc links below resolve.
#[cfg(doc)]
use super::{ClientHandshake, HandshakeConfig};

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
