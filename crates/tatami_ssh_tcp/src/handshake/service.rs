use super::*;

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
#[derive(Debug)]
pub struct ServiceTransport {
    pub(super) state: ClientHandshake,
    requested: bool,
    failure: Option<ServiceError>,
}

impl ServiceTransport {
    pub(super) fn new(state: ClientHandshake) -> Self {
        Self {
            state,
            requested: false,
            failure: None,
        }
    }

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

    /// Buffer socket bytes after [`ServiceStep::NeedInput`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), ServiceError> {
        self.live(|s| {
            s.state
                .buf
                .push(bytes)
                .map_err(HandshakeOutcome::InputOverflow)?;
            Ok(())
        })
    }

    /// Request a fresh exchange on the next step. Repeated requests during
    /// the same exchange coalesce, including a simultaneous peer request.
    pub fn request_rekey(&mut self) -> Result<(), ServiceError> {
        self.live(|s| {
            if s.state.phase == Phase::Established {
                s.requested = true;
            }
            Ok(())
        })
    }

    /// Whether new service sends are paused for a pending or active rekey.
    pub fn is_rekeying(&self) -> bool {
        self.requested
            || matches!(
                self.state.phase,
                Phase::ServerKexInit | Phase::EcdhReply | Phase::ServerNewKeys
            )
    }

    /// Drive buffered input or a local request. Supply a cryptographic RNG on
    /// each call; only starting a fresh exchange consumes entropy. A peer
    /// proposal can require immediate output, even without a local request.
    pub fn step(&mut self, rng: &mut dyn CryptoRngCore) -> Result<ServiceStep, ServiceError> {
        loop {
            if let Some(event) = self.step_one(rng)? {
                return Ok(event);
            }
        }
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
                s.state.start_rekey(rng)?;
            }
            s.state.drive_service(rng)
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
            s.state.send_protected(payload)?;
            Ok(s.state.take_output())
        })
    }

    /// Consume the transport and return a final protected `DISCONNECT` to write.
    pub fn disconnect(mut self) -> Result<Vec<u8>, ServiceError> {
        self.live(|s| {
            s.state.send_disconnect(
                disconnect_reason::BY_APPLICATION,
                b"service closed by application",
            )?;
            Ok(s.state.take_output())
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
                self.state.retire();
                self.failure = Some(error.clone());
            }
        }
        result
    }
}

fn message_number(payload: &[u8]) -> Result<u8, HandshakeOutcome> {
    payload
        .first()
        .copied()
        .ok_or(ProtocolViolation::EmptyPayload.into())
}

impl ClientHandshake {
    fn start_rekey(&mut self, rng: &mut dyn CryptoRngCore) -> Result<(), ServiceError> {
        self.check_protected_budget(self.protected_sent)?;
        let mut cookie = [0; 16];
        rng.try_fill_bytes(&mut cookie)
            .map_err(|_| ServiceError::Entropy)?;
        let pending = PendingEphemeral::draw(self.config.kex_policy, rng)
            .map_err(|_| ServiceError::Entropy)?;
        let proposal = ClientProposal {
            cookie,
            kex_policy: self.config.kex_policy,
            advertise_ext_info: false,
            offer_strict_kex: false,
            host_key_algorithms: self.host_key_algorithms,
        }
        .encode()
        .map_err(|e| HandshakeOutcome::from(ProtocolViolation::Encode(e)))?;
        self.send_protected(&proposal)?;
        self.exchange = Exchange::new(proposal, pending);
        self.phase = Phase::ServerKexInit;
        Ok(())
    }

    fn drive_service(
        &mut self,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<Option<ServiceStep>, ServiceError> {
        if !self.out.is_empty() {
            return Ok(Some(ServiceStep::Write(self.take_output())));
        }
        let Some(p) = self.open_protected()? else {
            return Ok(Some(ServiceStep::NeedInput));
        };
        let number = message_number(&p)?;
        let malformed =
            |error| HandshakeOutcome::from(ProtocolViolation::Message { number, error });
        // A wrong guess occupies the very next packet (RFC 4253 §7.1).
        // Never defer the discard to a later, legitimate method reply.
        if self.phase == Phase::EcdhReply
            && self.exchange.wrong_guess_pending()
            && number != msg::DISCONNECT
        {
            if !msg::is_kex_method_specific(number) {
                return Err(HandshakeOutcome::UnexpectedMessage {
                    number,
                    phase: self.phase,
                }
                .into());
            }
            self.exchange.guess_discarded = true;
            return Ok(None);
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
            // Before the peer proposal, messages sent before it saw our
            // KEXINIT may still arrive. Deliver one at a time, never queue.
            50..=255 if matches!(self.phase, Phase::Established | Phase::ServerKexInit) => {
                return Ok(Some(ServiceStep::Payload(p)));
            }
            msg::KEXINIT if matches!(self.phase, Phase::Established | Phase::ServerKexInit) => {
                if self.phase == Phase::Established {
                    self.start_rekey(rng)?;
                }
                let init = self.accept_proposal(&p)?;
                self.send_protected(&init)?;
                self.phase = Phase::EcdhReply;
            }

            msg::KEX_ECDH_REPLY if self.phase == Phase::EcdhReply => {
                let verified = self.verify_reply(&p)?;
                if verified.blob != self.identity.as_ref().expect("trusted at handoff").blob {
                    return Err(ServiceError::HostKeyChanged);
                }
                self.send_newkeys()?;
            }
            msg::NEWKEYS if self.phase == Phase::ServerNewKeys => {
                self.receive_newkeys(&p)?;
                self.phase = Phase::Established;
                return Ok(Some(ServiceStep::Rekeyed));
            }
            _ => {
                return Err(HandshakeOutcome::UnexpectedMessage {
                    number,
                    phase: self.phase,
                }
                .into());
            }
        }
        Ok(None)
    }
}
