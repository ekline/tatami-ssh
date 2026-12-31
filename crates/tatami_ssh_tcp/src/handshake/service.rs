//! The live service after `SERVICE_ACCEPT`: protected upper-layer packets
//! and repeated key exchanges on the same connection.

use alloc::vec::Vec;
use core::fmt;

use rand_core::CryptoRngCore;
use tatami_ssh_keys::SignatureScheme;
use tatami_ssh_keys::trust::HostIdentity;
use tatami_ssh_wire::transport::{
    Debug as DebugMsg, Disconnect, Ignore, Unimplemented, disconnect_reason,
};
use tatami_ssh_wire::userauth::Success;
use tatami_ssh_wire::{algorithms, msg};

use super::engine::Core;
use super::outcome::{HandshakeOutcome, Phase, ProtocolViolation};
use super::report::{ExtInfoSummary, HostIdentityOwned};
use crate::negotiate::KexMethod;
use crate::transcript::SessionId;

/// Algorithms used by a completed, host-verified TCP key exchange.
/// This describes neither a proposal nor the user's authentication signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletedExchange {
    method: KexMethod,
    host_scheme: SignatureScheme,
}

impl CompletedExchange {
    pub(super) fn from_core(core: &Core) -> Option<Self> {
        let selected = core.exchange.negotiated()?;
        Some(Self {
            method: selected.kex_method()?,
            host_scheme: selected.host_key_scheme()?,
        })
    }

    /// The negotiated key exchange method.
    pub fn kex_method(self) -> KexMethod {
        self.method
    }

    /// The verified host signature scheme, not just the public key format.
    pub fn host_key_scheme(self) -> SignatureScheme {
        self.host_scheme
    }
}

/// One action for the owner of an established service. After handling any
/// action, step again before reading the socket.
#[derive(PartialEq, Eq)]
pub enum ServiceStep {
    /// More bytes are needed; read at most [`ServiceTransport::room`].
    NeedInput,
    /// Write all of these already sealed packets, in order, before stepping again.
    Write(Vec<u8>),
    /// Deliver this upper-layer message, including its message number.
    Payload(Vec<u8>),
    /// Both directions now use fresh keys. Pending service sends may resume.
    Rekeyed,
}

// Upper-layer data can include user credentials. Never log packet contents.
impl fmt::Debug for ServiceStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeedInput => f.write_str("NeedInput"),
            Self::Write(bytes) => write!(f, "Write({} bytes)", bytes.len()),
            Self::Payload(bytes) => write!(f, "Payload({} bytes)", bytes.len()),
            Self::Rekeyed => f.write_str("Rekeyed"),
        }
    }
}

/// Errors after handoff. Only [`Self::Busy`] is recoverable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceError {
    /// A rekey is in progress; retry the unchanged payload after `Rekeyed`.
    Busy,
    /// Fresh exchange randomness could not be obtained.
    Entropy,
    /// The fresh signature verified, but the SSH public-key blob changed.
    HostKeyChanged,
    /// A packet, exchange, peer disconnect or local limit ended this connection.
    Transport(HandshakeOutcome),
}

impl From<HandshakeOutcome> for ServiceError {
    fn from(outcome: HandshakeOutcome) -> Self {
        Self::Transport(outcome)
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => f.write_str("key exchange in progress"),
            Self::Entropy => f.write_str("rekey entropy unavailable"),
            Self::HostKeyChanged => f.write_str("host key changed during rekey"),
            Self::Transport(o) => o.fmt(f),
        }
    }
}

impl core::error::Error for ServiceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Transport(o) => Some(o),
            _ => None,
        }
    }
}

/// Live, server-authenticated TCP packet state. Acceptance is not user login.
///
/// Drive [`Self::step`] until it needs input. Write each returned ciphertext
/// exactly once and resume short writes at the unsent suffix. The caller owns
/// deadlines: drop both stream and transport on EOF, timeout, unrecoverable
/// I/O errors or terminal [`ServiceError`]. The protected packet budget is
/// connection-wide in each direction, including negotiation and rekey.
///
/// Tatami requires a fresh signature with the exact original trusted host key
/// on every rekey. Use a new connection to accept a rotated key.
pub struct ServiceTransport {
    pub(super) core: Core,
    session: Session,
    last_rekey: Option<CompletedExchange>,
    pub(super) completed_rekeys: u64,
    requested: bool,
    late_ext: LateExtInfo,
    failure: Option<ServiceError>,
}

/// Second RFC 8308 §2.4 `EXT_INFO` opportunity: at most one `EXT_INFO`
/// immediately before `SSH_MSG_USERAUTH_SUCCESS`, opened only while awaiting
/// the reply to a signed authentication request.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LateExtInfo {
    Closed,
    Armed,
    MustPrecedeSuccess(ExtInfoSummary),
    Done,
}

/// Verified facts retained across replacement of the working exchange.
pub(super) struct Session {
    pub(super) initial: CompletedExchange,
    /// `H` of the first exchange. A rekey never replaces it.
    pub(super) id: SessionId,
    /// The host key the caller's trust policy accepted. Every rekey must
    /// present exactly this blob again.
    pub(super) identity: HostIdentityOwned,
    /// The server's `EXT_INFO` as observed before `SERVICE_ACCEPT`.
    pub(super) ext_info: ExtInfoSummary,
}

// The transport used to wrap the whole handshake state and printed it as
// `state`. That rendering is public output; the session facts were never
// part of it.
impl fmt::Debug for ServiceTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceTransport")
            .field("state", &self.core.debug(&None))
            .field("requested", &self.requested)
            .field("failure", &self.failure)
            .finish()
    }
}

impl ServiceTransport {
    pub(super) fn new(core: Core, session: Session) -> Self {
        Self {
            core,
            session,
            last_rekey: None,
            completed_rekeys: 0,
            requested: false,
            late_ext: LateExtInfo::Closed,
            failure: None,
        }
    }

    /// The verified initial exchange, unchanged by rekeying.
    pub fn initial_exchange(&self) -> CompletedExchange {
        self.session.initial
    }

    /// Last completed rekey, or `None` until the first [`ServiceStep::Rekeyed`].
    pub fn last_rekey(&self) -> Option<CompletedExchange> {
        self.last_rekey
    }

    /// Latest completed exchange, excluding any rekey in progress.
    pub fn current_exchange(&self) -> CompletedExchange {
        self.last_rekey.unwrap_or(self.session.initial)
    }

    /// Identifier from the initial key exchange, for the upper-layer protocol.
    pub fn session_id(&self) -> &SessionId {
        &self.session.id
    }

    /// The host key accepted by the caller's trust policy.
    pub fn host_identity(&self) -> HostIdentity<'_> {
        self.session.identity.as_identity()
    }

    /// Latest extension information observed on this connection (either before
    /// `SERVICE_ACCEPT`, or replaced by a pre-`USERAUTH_SUCCESS` `EXT_INFO`).
    pub fn ext_info(&self) -> &ExtInfoSummary {
        &self.session.ext_info
    }

    /// Permits one late `SSH_MSG_EXT_INFO` immediately preceding
    /// `SSH_MSG_USERAUTH_SUCCESS` (RFC 8308 §2.4) while awaiting a signed
    /// `ssh-userauth` reply. A rekey alone never opens this window, and once
    /// `USERAUTH_SUCCESS` is observed it cannot be reopened.
    pub fn allow_late_ext_info(&mut self) -> Result<(), ServiceError> {
        self.live(|s| {
            if s.core.config.service != algorithms::SSH_USERAUTH
                || matches!(
                    s.late_ext,
                    LateExtInfo::MustPrecedeSuccess(_) | LateExtInfo::Done
                )
            {
                return Err(HandshakeOutcome::UnexpectedMessage {
                    number: msg::EXT_INFO,
                    phase: s.core.phase,
                }
                .into());
            }
            s.late_ext = LateExtInfo::Armed;
            Ok(())
        })
    }

    /// Exact service name accepted by the peer.
    pub fn service(&self) -> &[u8] {
        &self.core.config.service
    }

    /// Number of additional socket bytes that can be buffered.
    pub fn room(&self) -> usize {
        self.core.link.room()
    }

    /// Buffer socket bytes after [`ServiceStep::NeedInput`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), ServiceError> {
        self.live(|s| {
            s.core
                .link
                .feed(bytes)
                .map_err(HandshakeOutcome::InputOverflow)?;
            Ok(())
        })
    }

    /// Request a fresh exchange on the next step. Repeated requests during
    /// the same exchange coalesce, including a simultaneous peer request.
    pub fn request_rekey(&mut self) -> Result<(), ServiceError> {
        self.live(|s| {
            if s.core.phase == Phase::Established {
                s.requested = true;
            }
            Ok(())
        })
    }

    /// Whether new service sends are paused for a pending or active rekey.
    pub fn is_rekeying(&self) -> bool {
        self.requested
            || matches!(
                self.core.phase,
                Phase::ServerKexInit | Phase::EcdhReply | Phase::ServerNewKeys
            )
    }

    /// Drive buffered input or a local request. Supply a cryptographic RNG on
    /// each call; only starting a fresh exchange consumes entropy. A peer
    /// proposal can require immediate output, even without a local request.
    pub fn step(&mut self, rng: &mut dyn CryptoRngCore) -> Result<ServiceStep, ServiceError> {
        loop {
            if let Some(event) = self.step_one(rng)? {
                if matches!(event, ServiceStep::Rekeyed) {
                    self.commit_rekey()?;
                }
                return Ok(event);
            }
        }
    }

    // Publish only when returning Rekeyed: the scheduler can still reject
    // the exchange after peer NEWKEYS (for example, an expired sending key).
    pub(super) fn commit_rekey(&mut self) -> Result<(), ServiceError> {
        self.live(|s| {
            let exchange = CompletedExchange::from_core(&s.core).ok_or(
                HandshakeOutcome::UnexpectedMessage {
                    number: msg::NEWKEYS,
                    phase: s.core.phase,
                },
            )?;
            // Each commit consumes protected packets; Link already forbids
            // wrapping either connection-wide u64 packet total.
            s.completed_rekeys += 1;
            s.last_rekey = Some(exchange);
            Ok(())
        })
    }

    // Yield even on generic transport traffic so the scheduler can evaluate
    // new usage before opening another coalesced packet.
    pub(super) fn step_one(
        &mut self,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<Option<ServiceStep>, ServiceError> {
        self.live(|s| {
            if s.requested {
                s.requested = false;
                s.core.start_rekey(rng)?;
            }
            s.drive(rng)
        })
    }

    /// Seal an upper-layer payload, including its message number. Write the
    /// result before stepping again. [`ServiceError::Busy`] consumes no packet
    /// budget or payload. Transport messages cannot be injected here.
    pub fn send(&mut self, payload: &[u8]) -> Result<Vec<u8>, ServiceError> {
        self.live(|s| {
            if s.is_rekeying() {
                return Err(ServiceError::Busy);
            }
            let number = message_number(payload)?;
            if number < 50 {
                return Err(HandshakeOutcome::UnexpectedMessage {
                    number,
                    phase: Phase::Established,
                }
                .into());
            }
            s.core.send(payload)?;
            Ok(s.core.link.take_output())
        })
    }

    /// Consume the transport and return a final protected `DISCONNECT` to write.
    pub fn disconnect(mut self) -> Result<Vec<u8>, ServiceError> {
        self.live(|s| {
            s.core.send_disconnect(
                disconnect_reason::BY_APPLICATION,
                b"service closed by application",
            )?;
            Ok(s.core.link.take_output())
        })
    }

    fn live<T>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<T, ServiceError>,
    ) -> Result<T, ServiceError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        let result = op(self);
        if let Err(error) = &result {
            if *error != ServiceError::Busy {
                self.core.retire();
                self.failure = Some(error.clone());
            }
        }
        result
    }

    /// Handles queued output or one buffered packet. `None`: transport
    /// traffic was consumed and there may be more to do.
    fn drive(&mut self, rng: &mut dyn CryptoRngCore) -> Result<Option<ServiceStep>, ServiceError> {
        let core = &mut self.core;
        // Resume on a fresh driver clock sample after synchronous verification,
        // before sealing NEWKEYS or consuming a coalesced peer NEWKEYS.
        if core.phase == Phase::EcdhReply && core.exchange.has_pending_keys() {
            core.send_newkeys()?;
        }
        if core.link.has_output() {
            return Ok(Some(ServiceStep::Write(core.link.take_output())));
        }
        let Some(p) = core.receive()? else {
            return Ok(Some(ServiceStep::NeedInput));
        };
        let number = message_number(&p)?;
        if core.discard_wrong_guess(number) {
            return Ok(None);
        }
        let malformed =
            |error| HandshakeOutcome::from(ProtocolViolation::Message { number, error });
        if matches!(self.late_ext, LateExtInfo::MustPrecedeSuccess(_)) {
            return match number {
                msg::DISCONNECT => {
                    let d = Disconnect::decode(&p).map_err(malformed)?;
                    Err(HandshakeOutcome::ServerDisconnected {
                        reason_code: d.reason_code,
                        description: d.description.to_vec(),
                    }
                    .into())
                }
                msg::USERAUTH_SUCCESS
                    if matches!(core.phase, Phase::Established | Phase::ServerKexInit) =>
                {
                    Success::decode(&p).map_err(malformed)?;
                    if let LateExtInfo::MustPrecedeSuccess(summary) =
                        core::mem::replace(&mut self.late_ext, LateExtInfo::Done)
                    {
                        self.session.ext_info = summary;
                    }
                    Ok(Some(ServiceStep::Payload(p)))
                }
                _ => Err(HandshakeOutcome::UnexpectedMessage {
                    number,
                    phase: core.phase,
                }
                .into()),
            };
        }
        match number {
            // The initial strict-KEX message restrictions do not apply here.
            msg::IGNORE => {
                Ignore::decode(&p).map_err(malformed)?;
            }
            msg::DEBUG => {
                DebugMsg::decode(&p).map_err(malformed)?;
            }
            msg::UNIMPLEMENTED => {
                Unimplemented::decode(&p).map_err(malformed)?;
            }
            msg::DISCONNECT => {
                let d = Disconnect::decode(&p).map_err(malformed)?;
                return Err(HandshakeOutcome::ServerDisconnected {
                    reason_code: d.reason_code,
                    description: d.description.to_vec(),
                }
                .into());
            }
            msg::EXT_INFO
                if self.late_ext == LateExtInfo::Armed
                    && matches!(core.phase, Phase::Established | Phase::ServerKexInit) =>
            {
                let summary = super::decode_ext_info(&p, core.config.max_ext_info_extensions)?;
                self.late_ext = LateExtInfo::MustPrecedeSuccess(summary);
            }
            // Before the peer proposal, messages sent before it saw our
            // KEXINIT may still arrive. Deliver one at a time, never queue.
            50..=255 if matches!(core.phase, Phase::Established | Phase::ServerKexInit) => {
                if core.config.service == algorithms::SSH_USERAUTH
                    && number == msg::USERAUTH_SUCCESS
                    && Success::decode(&p).is_ok()
                {
                    self.late_ext = LateExtInfo::Done;
                } else if self.late_ext == LateExtInfo::Armed && number != msg::USERAUTH_BANNER {
                    self.late_ext = LateExtInfo::Closed;
                }
                return Ok(Some(ServiceStep::Payload(p)));
            }
            msg::KEXINIT if matches!(core.phase, Phase::Established | Phase::ServerKexInit) => {
                if core.phase == Phase::Established {
                    core.start_rekey(rng)?;
                }
                // Nothing is reported after the handoff; only the result counts.
                let (_, accepted) = core.accept_proposal(&p);
                accepted?;
            }

            msg::KEX_ECDH_REPLY if core.phase == Phase::EcdhReply => {
                // The trust policy accepted one host key for this
                // connection; a fresh signature must come from the same one.
                let (_, verified) = core.verify_reply(&p);
                if verified?.blob != self.session.identity.blob {
                    return Err(ServiceError::HostKeyChanged);
                }
            }
            msg::NEWKEYS if core.phase == Phase::ServerNewKeys => {
                core.receive_newkeys(&p)?;
                core.phase = Phase::Established;
                return Ok(Some(ServiceStep::Rekeyed));
            }
            _ => {
                return Err(HandshakeOutcome::UnexpectedMessage {
                    number,
                    phase: core.phase,
                }
                .into());
            }
        }
        Ok(None)
    }
}

fn message_number(payload: &[u8]) -> Result<u8, HandshakeOutcome> {
    payload
        .first()
        .copied()
        .ok_or(ProtocolViolation::EmptyPayload.into())
}
