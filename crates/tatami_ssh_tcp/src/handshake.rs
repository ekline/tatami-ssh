//! Portable client key-exchange and service-negotiation state machine
//! (`mlkem768x25519-sha256` or `curve25519-sha256`, `aes128-gcm@openssh.com`, and the default host signature
//! schemes `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-512`,
//! `rsa-sha2-256`).
//!
//! # Host keys
//!
//! `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` are opt-in only; see
//! [`HandshakeConfig::host_key_algorithms`]. Their provider receives the
//! complete SSH key and signature blobs and the exchange hash on every KEX.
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
//! is always `false`. Before handoff a server `KEXINIT` after `NEWKEYS` (a re-exchange
//! request) ends the run as [`HandshakeOutcome::RekeyNotSupported`] after a
//! `DISCONNECT` is queued.
//!
//! Library callers can instead drive [`ClientHandshake::step_until_service`]
//! and take the verified transport with [`ClientHandshake::into_service`].
//! After `SERVICE_ACCEPT`, [`ServiceTransport::step`] supports repeated
//! peer-, locally or simultaneously initiated protected key exchanges.
//!
//! # Strictness
//!
//! Unlike the passive [`crate::probe`], which skips whatever it can, this
//! state machine is a validator. When strict KEX is negotiated
//! (draft-ietf-sshm-strict-kex-03, both sides' markers of the same
//! spelling): the server `KEXINIT` must have been the first packet; only
//! `KEXINIT`, `NEWKEYS` and key-exchange-specific messages (30–49) are
//! accepted until the initial exchange completes, each the expected number
//! of times. Each direction resets its sequence number after its `NEWKEYS`,
//! including on rekey. A sequence number that would wrap before the initial
//! exchange completes is fatal. Because strictness is known only after the
//! server `KEXINIT`, a provisionally accepted non-`KEXINIT` first packet
//! becomes fatal at that point. Without strict KEX, `IGNORE`/`DEBUG`/
//! `UNIMPLEMENTED` before `NEWKEYS` normally enter the report and always
//! count against the pre-KEX packet budget.
//!
//! If the server set `first_kex_packet_follows` and guessed wrong, only the
//! next packet can be discarded (RFC 4253 §7.1). Discard a method packet
//! (30–49) or, outside strict initial KEX, `IGNORE`/`DEBUG`/`UNIMPLEMENTED`
//! without decoding its body or reporting it as skipped. Tatami still treats
//! `DISCONNECT`, invalid transitions and unsupported messages as terminal.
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
//!
//! [`InputBuffer`]: crate::initial::InputBuffer

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::ControlFlow;

use rand_core::CryptoRngCore;
use tatami_ssh_keys::provider::SignatureProvider;
use tatami_ssh_keys::trust::TrustDecision;
use tatami_ssh_wire::ext_info::ExtInfo;
use tatami_ssh_wire::kexinit::OwnedKexInit;
use tatami_ssh_wire::msg;
use tatami_ssh_wire::transport::{
    Debug as DebugMsg, Disconnect, Ignore, ServiceAccept, ServiceRequest, Unimplemented,
    disconnect_reason,
};

pub use crate::ident::OwnedIdentification;
use crate::ident::{IdentStep, IdentificationReader};
use crate::initial::MsgName;
pub use crate::initial::SkippedMessage;
use crate::transcript::SessionId;

mod config;
mod engine;
mod link;
mod outcome;
mod padding;
mod report;
mod schedule;
mod service;

pub use config::{
    COMPLETE_DESCRIPTION, DEFAULT_SOFTWARE_VERSION, HandshakeConfig, REKEY_DESCRIPTION,
};
use engine::{Core, ReplyFacts};
pub use outcome::{HandshakeInitError, HandshakeOutcome, LimitKind, Phase, ProtocolViolation};
pub use report::{
    Advertised, ExtInfoSummary, HandshakeReport, HostIdentityOwned, HostKeySummary,
    ServerDisconnect, Step,
};
pub use schedule::{KeyUsage, LifetimeQuota, RekeyPolicy, ScheduleError, ScheduledTransport};
use service::Session;
pub use service::{CompletedExchange, ServiceError, ServiceStep, ServiceTransport};

pub(super) fn decode_ext_info(
    payload: &[u8],
    max_extensions: usize,
) -> Result<ExtInfoSummary, HandshakeOutcome> {
    let ext = ExtInfo::decode(payload).map_err(|error| ProtocolViolation::Message {
        number: msg::EXT_INFO,
        error,
    })?;
    ext.validate(max_extensions)
        .map_err(ProtocolViolation::ExtInfo)?;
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
        Some(Err(e)) => return Err(ProtocolViolation::ExtInfo(e).into()),
    };
    Ok(ExtInfoSummary {
        received: true,
        server_sig_algs,
        extension_names,
    })
}

/// Internal result of one processing attempt.
enum Flow {
    /// State changed; re-evaluate.
    Continue,
    /// Nothing more can be done with the buffered input.
    NeedMore,
}

/// What the diagnostic observed, kept only to build [`HandshakeReport`].
/// The key exchange never reads it back. Two entries also serve the handoff:
/// the accepted service name marks the point where it becomes possible, and
/// the `EXT_INFO` summary is the one part that outlives the handshake.
/// [`ClientHandshake::into_service`] drops the rest.
struct Record {
    client_kexinit: OwnedKexInit,
    prelude: Vec<Vec<u8>>,
    server_kexinit: Option<OwnedKexInit>,
    kexinit_was_first: Option<bool>,
    skipped: Vec<SkippedMessage>,
    host_key: Option<HostKeySummary>,
    signature_valid: Option<bool>,
    signature_error: Option<String>,
    trust: Option<TrustDecision>,
    ext_info: Option<ExtInfoSummary>,
    service_accepted: Option<String>,
    server_disconnect: Option<ServerDisconnect>,
}

impl Record {
    fn new(client_kexinit: OwnedKexInit) -> Self {
        Record {
            client_kexinit,
            prelude: Vec::new(),
            server_kexinit: None,
            kexinit_was_first: None,
            skipped: Vec::new(),
            host_key: None,
            signature_valid: None,
            signature_error: None,
            trust: None,
            ext_info: None,
            service_accepted: None,
            server_disconnect: None,
        }
    }

    /// Files what the one key-exchange reply of the handshake showed.
    fn note_reply(&mut self, facts: ReplyFacts) {
        self.host_key = facts.host_key;
        match facts.signature {
            Some(Ok(())) => self.signature_valid = Some(true),
            Some(Err(detail)) => {
                self.signature_valid = Some(false);
                self.signature_error = Some(detail);
            }
            None => {}
        }
    }
}

/// The portable client handshake state machine.
pub struct ClientHandshake {
    core: Core,
    ident_reader: IdentificationReader,
    record: Record,
    /// The host identity whose signature verified. Set together with
    /// [`Phase::TrustDecision`], shown to the trust policy and, once
    /// trusted, pinned by the live service for every rekey.
    identity: Option<HostIdentityOwned>,
    /// Outcome to adopt once the queued output has been taken.
    pending_outcome: Option<HandshakeOutcome>,
    outcome: Option<HandshakeOutcome>,
}

impl fmt::Debug for ClientHandshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.core.debug(&self.outcome).fmt(f)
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

    /// [`ClientHandshake::new`], with a provider for RSA, ECDSA P-256 or
    /// explicitly configured composite schemes. Retained across rekeys.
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
        let (core, client_kexinit) = Core::new(config, rng, provider)?;
        let mut hs = ClientHandshake {
            ident_reader: IdentificationReader::new(core.config.ident),
            core,
            record: Record::new(client_kexinit),
            identity: None,
            pending_outcome: None,
            outcome: None,
        };
        // Identification first, then KEXINIT, in one output set.
        if let Err(outcome) = hs.core.open() {
            hs.finish(outcome);
        }
        Ok(hs)
    }

    /// Current phase.
    #[must_use]
    pub const fn phase(&self) -> Phase {
        self.core.phase
    }

    /// Our identification without `CR LF` (`V_C`).
    #[must_use]
    pub fn client_identification_line(&self) -> &[u8] {
        self.core.client_identification_line()
    }

    /// The session identifier, once the exchange hash has been computed.
    #[must_use]
    pub const fn session_id(&self) -> Option<&SessionId> {
        self.core.session_id()
    }

    /// Bytes fed but not yet consumed.
    #[must_use]
    pub fn pending_bytes(&self) -> usize {
        self.core.link.pending_input()
    }

    /// Bytes that may still be fed without overflowing the buffer bound.
    #[must_use]
    pub fn room(&self) -> usize {
        self.core.link.room()
    }

    /// Appends received bytes. Input exceeding [`ClientHandshake::room`] is
    /// rejected before copying and ends the handshake. Ignored once finished.
    pub fn feed(&mut self, data: &[u8]) {
        if self.outcome.is_some() {
            return;
        }
        if let Err(e) = self.core.link.feed(data) {
            self.finish(HandshakeOutcome::InputOverflow(e));
        }
    }

    /// Removes and returns every queued output byte, already serialized.
    pub fn take_output(&mut self) -> Vec<u8> {
        self.core.link.take_output()
    }

    /// Signals end of input.
    pub fn input_ended(&mut self) -> HandshakeOutcome {
        if let Some(o) = &self.outcome {
            return o.clone();
        }
        let outcome = HandshakeOutcome::Eof {
            phase: self.core.phase,
        };
        self.finish(outcome.clone());
        outcome
    }

    /// Answers [`Step::TrustDecisionRequired`]. Ignored in any other phase.
    pub fn provide_trust(&mut self, decision: TrustDecision) {
        if self.core.phase != Phase::TrustDecision {
            return;
        }
        self.record.trust = Some(decision);
        match decision {
            TrustDecision::Untrusted { reason } => {
                self.core.discard_pending_keys();
                self.finish(HandshakeOutcome::HostNotTrusted { reason });
            }
            TrustDecision::Trusted { .. } => {
                if let Err(outcome) = self.core.send_newkeys() {
                    self.finish(outcome);
                }
            }
        }
    }

    /// Advances the diagnostic, sending a protected `DISCONNECT` on success.
    pub fn step(&mut self) -> Step {
        if let Some(step) = self.step_until_service() {
            return step;
        }
        self.finish_diagnostic()
    }

    pub(crate) fn finish_diagnostic(&mut self) -> Step {
        match self
            .core
            .send_disconnect(disconnect_reason::BY_APPLICATION, COMPLETE_DESCRIPTION)
        {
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
            if let ControlFlow::Break(step) = self.step_once() {
                return step;
            }
        }
    }

    // Let the blocking driver check time between coalesced packets.
    pub(crate) fn step_once(&mut self) -> ControlFlow<Option<Step>> {
        if self.core.link.has_output() {
            return ControlFlow::Break(Some(Step::Send));
        }
        if let Some(o) = &self.outcome {
            return ControlFlow::Break(Some(Step::Finished(Box::new(o.clone()))));
        }
        if let Some(o) = self.pending_outcome.take() {
            self.finish(o);
            return ControlFlow::Continue(());
        }
        let flow = match self.core.phase {
            Phase::ServerIdentification => self.step_identification(),
            Phase::ServerKexInit => self.step_message(Self::handle_before_kexinit),
            Phase::EcdhReply | Phase::ServerNewKeys => self.step_message(Self::handle_kex_message),
            Phase::TrustDecision => match &self.identity {
                Some(identity) => {
                    return ControlFlow::Break(Some(Step::TrustDecisionRequired(identity.clone())));
                }
                // Only a verified reply enters this phase, and it
                // supplies the identity in the same step.
                None => self.unexpected(msg::KEX_ECDH_REPLY),
            },
            Phase::Service if self.record.service_accepted.is_some() => {
                return ControlFlow::Break(None);
            }
            Phase::Service => self.step_message(Self::handle_service_message),
            Phase::Established => unreachable!("owned by the accepted service"),
            Phase::Finished => unreachable!("finished without an outcome"),
        };
        match flow {
            Flow::Continue => ControlFlow::Continue(()),
            Flow::NeedMore => ControlFlow::Break(Some(Step::NeedMore)),
        }
    }

    /// Consumes the handshake at the live service boundary. Returns `None`
    /// before acceptance, after a failure, or if the diagnostic has already
    /// queued its disconnect. No keys or buffered bytes are copied or reset.
    pub fn into_service(self) -> Option<ServiceTransport> {
        if self.core.phase != Phase::Service
            || self.record.service_accepted.is_none()
            || self.pending_outcome.is_some()
            || self.core.link.has_output()
        {
            return None;
        }
        // An accepted service implies a verified exchange, a trusted host
        // and the server's NEWKEYS. The service is built from those facts
        // themselves and never has to assume them.
        let (Some(id), Some(identity), Some(ext_info)) = (
            self.core.session_id().copied(),
            self.identity,
            self.record.ext_info,
        ) else {
            return None;
        };
        let initial = CompletedExchange::from_core(&self.core)?;
        let mut core = self.core;
        core.phase = Phase::Established;
        Some(ServiceTransport::new(
            core,
            Session {
                initial,
                id,
                identity,
                ext_info,
            },
        ))
    }

    /// A snapshot of everything observed so far.
    #[must_use]
    pub fn report(&self) -> HandshakeReport {
        let core = &self.core;
        let record = &self.record;
        HandshakeReport {
            phase: core.phase,
            client_identification: core.client_identification_line().to_vec(),
            server_prelude_lines: record.prelude.clone(),
            server_identification: core.server_identification().cloned(),
            server_identification_anomalies: core
                .server_identification()
                .map(|i| i.anomalies().collect())
                .unwrap_or_default(),
            advertised: Advertised {
                client: record.client_kexinit.clone(),
                server: record.server_kexinit.clone(),
            },
            selected: core.exchange.negotiated().cloned(),
            strict_kex: core.strict(),
            kexinit_was_first_packet: record.kexinit_was_first,
            skipped_messages: record.skipped.clone(),
            server_guess_discarded: core.exchange.guess_discarded(),
            host_key: record.host_key.clone(),
            signature_valid: record.signature_valid,
            signature_error: record.signature_error.clone(),
            trust: record.trust,
            // A direction leaves `Clear` exactly when its NEWKEYS is
            // exchanged and never returns, not even when retired.
            newkeys_sent: !core.link.send.keys.is_clear(),
            newkeys_received: !core.link.recv.keys.is_clear(),
            protected_packets_sent: report_count(core.link.send.protected),
            protected_packets_received: report_count(core.link.recv.protected),
            send_sequence: core.link.send.seq,
            receive_sequence: core.link.recv.seq,
            ext_info: record.ext_info.clone(),
            service_accepted: record.service_accepted.clone(),
            server_disconnect: record.server_disconnect.clone(),
            outcome: self.outcome.clone(),
            user_authenticated: false,
        }
    }

    // ----- internals -----------------------------------------------------

    fn finish(&mut self, outcome: HandshakeOutcome) {
        self.core.retire();
        self.pending_outcome = None;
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
        let phase = self.core.phase;
        self.fail(HandshakeOutcome::UnexpectedMessage { number, phase })
    }

    fn step_identification(&mut self) -> Flow {
        match self.ident_reader.feed(self.core.link.input()) {
            Ok(IdentStep::NeedMore) => Flow::NeedMore,
            Ok(IdentStep::Prelude { line, consumed, .. }) => {
                let line = line.to_vec();
                self.record.prelude.push(line);
                self.core.link.consume(consumed);
                Flow::Continue
            }
            Ok(IdentStep::Identification { ident, consumed }) => {
                let ident = OwnedIdentification::from(ident);
                self.core.link.consume(consumed);
                self.core.set_server_identification(ident);
                Flow::Continue
            }
            Err(e) => self.fail(ProtocolViolation::Ident(e).into()),
        }
    }

    /// Takes one packet off the link and hands its message to the current
    /// phase's handler.
    fn step_message(&mut self, handle: fn(&mut Self, u8, &[u8]) -> Flow) -> Flow {
        let payload = match self.core.receive() {
            Ok(Some(payload)) => payload,
            Ok(None) => return Flow::NeedMore,
            Err(o) => return self.fail(o),
        };
        let Some(&number) = payload.first() else {
            return self.fail(ProtocolViolation::EmptyPayload.into());
        };
        handle(self, number, &payload)
    }

    /// Messages before the server `KEXINIT`. Strictness is not known yet, so
    /// anything skippable is accepted provisionally.
    fn handle_before_kexinit(&mut self, number: u8, payload: &[u8]) -> Flow {
        match number {
            msg::KEXINIT => self.on_server_kexinit(payload),
            msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED => self.skip(number, payload),
            msg::DISCONNECT => self.on_disconnect(payload, false),
            _ => self.unexpected(number),
        }
    }

    /// Messages after the server `KEXINIT` and before its `NEWKEYS`.
    fn handle_kex_message(&mut self, number: u8, payload: &[u8]) -> Flow {
        if self.core.discard_wrong_guess(number) {
            return Flow::Continue;
        }
        let strict = self.core.strict().negotiated;
        let awaiting_reply = self.core.phase == Phase::EcdhReply;
        match number {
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
            // Anything else is not skippable, in whatever phase it arrived.
            _ => return self.unexpected(number),
        };
        self.record.skipped.push(message);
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
        self.record.server_disconnect = Some(ServerDisconnect {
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
        self.record.kexinit_was_first = Some(self.core.link.pre_kex_packets() == 1);
        let (server_kexinit, accepted) = self.core.accept_proposal(payload);
        self.record.server_kexinit = server_kexinit;
        match accepted {
            Ok(()) => Flow::Continue,
            Err(o) => self.fail(o),
        }
    }

    fn fail_kex_reply(&mut self, outcome: HandshakeOutcome) -> Flow {
        // RFC 10042 §2.1 / RFC 8731 §3. The rejection is final even if we cannot
        // deliver the notice. Don't expose which check failed or try another KEX.
        self.finish(outcome);
        if self
            .core
            .send_disconnect(
                disconnect_reason::KEY_EXCHANGE_FAILED,
                b"key exchange failed",
            )
            .is_err()
        {
            self.core.link.clear_output();
        }
        Flow::Continue
    }

    // The engine vouches for the signature only. Whether this host may be
    // talked to is the trust policy's call, asked for in the next step.
    fn on_ecdh_reply(&mut self, payload: &[u8]) -> Flow {
        let (facts, verified) = self.core.verify_reply(payload);
        self.record.note_reply(facts);
        match verified {
            Ok(identity) => {
                self.identity = Some(identity);
                self.core.phase = Phase::TrustDecision;
                Flow::Continue
            }
            Err(o) => self.fail_kex_reply(o),
        }
    }

    fn on_server_newkeys(&mut self, payload: &[u8]) -> Flow {
        if let Err(o) = self.core.receive_newkeys(payload) {
            return self.fail(o);
        }
        self.core.phase = Phase::Service;
        self.record.ext_info = Some(ExtInfoSummary::default());
        let service = &self.core.config.service;
        let mut buf = alloc::vec![0u8; 1 + 4 + service.len()];
        let n = match (ServiceRequest {
            service_name: service,
        })
        .encode(&mut buf)
        {
            Ok(n) => n,
            Err(e) => return self.fail(ProtocolViolation::Encode(e).into()),
        };
        if let Err(o) = self.core.send(&buf[..n]) {
            return self.fail(o);
        }
        Flow::Continue
    }

    /// Protected messages between `NEWKEYS` and `SERVICE_ACCEPT`.
    fn handle_service_message(&mut self, number: u8, payload: &[u8]) -> Flow {
        match number {
            // RFC 8308 §2.4: only as the first packet after NEWKEYS here.
            msg::EXT_INFO if self.core.link.recv.protected == 1 => self.on_ext_info(payload),
            msg::IGNORE | msg::DEBUG => self.skip(number, payload),
            msg::SERVICE_ACCEPT => self.on_service_accept(payload),
            msg::DISCONNECT => self.on_disconnect(payload, false),
            msg::KEXINIT => {
                if let Err(o) = self
                    .core
                    .send_disconnect(disconnect_reason::BY_APPLICATION, REKEY_DESCRIPTION)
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
        match decode_ext_info(payload, self.core.config.max_ext_info_extensions) {
            Ok(summary) => {
                self.record.ext_info = Some(summary);
                Flow::Continue
            }
            Err(o) => self.fail(o),
        }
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
        let requested = &self.core.config.service;
        if accept.service_name != requested.as_slice() {
            let violation = ProtocolViolation::ServiceMismatch {
                requested: requested.clone(),
                accepted: accept.service_name.to_vec(),
            };
            return self.fail(violation.into());
        }
        self.record.service_accepted =
            Some(String::from_utf8_lossy(accept.service_name).into_owned());
        Flow::Continue
    }
}

/// A lifetime packet count as the report's `u32`. The handshake's quota is
/// capped at `u32::MAX` packets, so the count fits; saturating keeps the
/// report total if that cap is ever lifted.
fn report_count(packets: u64) -> u32 {
    u32::try_from(packets).unwrap_or(u32::MAX)
}

#[cfg(test)]
pub(crate) mod hybrid_rekey_tests;
#[cfg(test)]
pub(crate) mod rekey_tests;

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
