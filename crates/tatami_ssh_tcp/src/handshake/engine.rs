//! The key-exchange engine: everything the initial handshake and a live
//! rekey have in common.
//!
//! [`Core`] owns the packet layer, the exchange in progress and the
//! connection-wide key schedule. It takes no trust decision and keeps no
//! diagnostic history. An operation hands back what it learned and its
//! caller decides what that means: the initial handshake files it in its
//! report and asks the trust policy, the live service compares it with the
//! identity it already trusts.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rand_core::CryptoRngCore;
use tatami_ssh_keys::algorithm::SignatureScheme;
use tatami_ssh_keys::blob::{PublicKeyBlob, SignatureBlob};
use tatami_ssh_keys::error::KeyError;
use tatami_ssh_keys::host_key::HostKey;
use tatami_ssh_keys::provider::SignatureProvider;
use tatami_ssh_keys::trust::HostIdentity;
use tatami_ssh_wire::kex::{KexEcdhInit, KexEcdhReply, NewKeys};
use tatami_ssh_wire::kexinit::{KexInit, OwnedKexInit};
use tatami_ssh_wire::msg;
use tatami_ssh_wire::transport::Disconnect;
use zeroize::Zeroize;

use super::config::HandshakeConfig;
use super::link::Link;
use super::outcome::{HandshakeInitError, HandshakeOutcome, Phase, ProtocolViolation};
use super::padding::PaddingSource;
use super::report::{HostIdentityOwned, HostKeySummary};
use super::service::ServiceError;
use crate::ident::{OwnedIdentification, build_identification};
use crate::negotiate::{ClientProposal, HostKeyAlgorithms, Negotiated, StrictKex, negotiate};
use crate::transcript::{
    ClientEphemeral, ExchangeHashInputs, KeySchedule, KeySet, PendingEphemeral, SessionId,
    exchange_hash,
};

enum ExchangeState {
    Proposed(PendingEphemeral),
    AwaitingReply(ClientEphemeral),
}

/// Replaced as a unit for each exchange. Neither active packet direction nor
/// the first session identifier belongs to this temporary transcript.
pub(super) struct Exchange {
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

    pub(super) fn has_pending_keys(&self) -> bool {
        self.keys.is_some()
    }

    /// The negotiation result, once the peer's proposal was accepted.
    pub(super) const fn negotiated(&self) -> Option<&Negotiated> {
        self.negotiated.as_ref()
    }

    /// The packet immediately after `KEXINIT` was discarded for a wrong guess.
    pub(super) const fn guess_discarded(&self) -> bool {
        self.guess_discarded
    }

    /// The peer announced a wrong guess and the next packet has not yet
    /// been discarded (RFC 4253 §7.1).
    pub(super) fn wrong_guess_pending(&self) -> bool {
        !self.guess_discarded
            && self
                .negotiated
                .as_ref()
                .is_some_and(|n| n.server_guess_wrong)
    }
}

/// What a key-exchange reply showed. The initial handshake reports these
/// even when the reply is then rejected, so they travel beside the result
/// instead of inside it.
#[derive(Default)]
pub(super) struct ReplyFacts {
    /// The presented host key, once `K_S` parsed as a supported key.
    pub(super) host_key: Option<HostKeySummary>,
    /// Whether the host signature verified, with the reason if it did not.
    /// `None`: the reply was rejected before its signature was checked.
    pub(super) signature: Option<Result<(), String>>,
}

/// Key-exchange and packet state of one connection, shared by the initial
/// handshake and the live service it turns into.
pub(super) struct Core {
    pub(super) config: HandshakeConfig,
    pub(super) phase: Phase,
    /// Our identification including `CR LF`.
    client_line: Vec<u8>,
    server_ident: Option<OwnedIdentification>,
    pub(super) link: Link,
    pub(super) exchange: Exchange,
    host_key_algorithms: HostKeyAlgorithms,
    strict: StrictKex,
    provider: Option<Box<dyn SignatureProvider + Send>>,
    key_schedule: KeySchedule,
}

impl Core {
    /// Draws the cookie, the ephemeral key material and the padding seed
    /// from `rng`, in that order, and prepares the first proposal. Also
    /// returns that proposal as decoded, which only the report wants.
    pub(super) fn new(
        config: HandshakeConfig,
        rng: &mut dyn CryptoRngCore,
        provider: Option<Box<dyn SignatureProvider + Send>>,
    ) -> Result<(Self, OwnedKexInit), HandshakeInitError> {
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
        // Nothing has been sent or received yet and no `HandshakeInitError`
        // describes an encoder whose own output does not parse.
        let sent = KexInit::decode(&i_c).expect("proposal encoder produces a decodable KEXINIT");
        let strict = StrictKex::offered(&sent);
        let client_kexinit = sent.to_owned();

        let core = Core {
            link: Link::new(&config, padding),
            config,
            phase: Phase::ServerIdentification,
            client_line,
            server_ident: None,
            exchange: Exchange::new(i_c, ephemeral),
            host_key_algorithms,
            strict,
            provider,
            key_schedule: KeySchedule::default(),
        };
        Ok((core, client_kexinit))
    }

    /// Queues the identification line and then our `KEXINIT`, as one output
    /// set.
    pub(super) fn open(&mut self) -> Result<(), HandshakeOutcome> {
        self.link.queue_identification(&self.client_line);
        self.link.send(&self.exchange.i_c, self.strict.negotiated)
    }

    /// Our identification without `CR LF` (`V_C`).
    pub(super) fn client_identification_line(&self) -> &[u8] {
        &self.client_line[..self.client_line.len() - 2]
    }

    /// The peer identification (`V_S`), once read.
    pub(super) const fn server_identification(&self) -> Option<&OwnedIdentification> {
        self.server_ident.as_ref()
    }

    /// Stores the peer identification, which every exchange hash on this
    /// connection covers, and moves on to the peer's `KEXINIT`.
    pub(super) fn set_server_identification(&mut self, ident: OwnedIdentification) {
        self.server_ident = Some(ident);
        self.phase = Phase::ServerKexInit;
    }

    /// Strict-KEX markers and decision. Only the initial exchange sets them.
    pub(super) const fn strict(&self) -> StrictKex {
        self.strict
    }

    /// The session identifier, once the first exchange hash was computed.
    pub(super) const fn session_id(&self) -> Option<&SessionId> {
        self.key_schedule.session_id()
    }

    /// The `phase`/buffer rendering both public state machines print.
    pub(super) const fn debug<'a>(
        &'a self,
        outcome: &'a Option<HandshakeOutcome>,
    ) -> CoreDebug<'a> {
        CoreDebug {
            core: self,
            outcome,
        }
    }

    /// The outcome for message `number` when this phase has no use for it.
    /// A broken internal invariant met while handling that message is
    /// reported the same way: the connection ends, the process does not.
    const fn unexpected(&self, number: u8) -> HandshakeOutcome {
        HandshakeOutcome::UnexpectedMessage {
            number,
            phase: self.phase,
        }
    }

    // ----- packets -------------------------------------------------------

    /// Queues one packet, framed as the sending direction's keys demand.
    pub(super) fn send(&mut self, payload: &[u8]) -> Result<(), HandshakeOutcome> {
        self.link.send(payload, self.strict.negotiated)
    }

    /// Takes one complete packet off the input, as the receiving direction's
    /// keys demand. `None`: more input is needed.
    pub(super) fn receive(&mut self) -> Result<Option<Vec<u8>>, HandshakeOutcome> {
        self.link.receive(self.strict.negotiated)
    }

    pub(super) fn send_disconnect(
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
        self.send(&buf[..n])
    }

    // ----- key exchange --------------------------------------------------

    /// RFC 4253 §7.1: only the next packet can consume a wrong guess. Call
    /// after packet checks but before decoding its body. Everything else in
    /// this slot is terminal under the caller's ordinary dispatch rules.
    pub(super) fn discard_wrong_guess(&mut self, number: u8) -> bool {
        if self.phase != Phase::EcdhReply || !self.exchange.wrong_guess_pending() {
            return false;
        }
        let strict_initial = self.strict.negotiated && !self.link.initial_kex_done();
        let generic = matches!(number, msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED);
        if msg::is_kex_method_specific(number) || (generic && !strict_initial) {
            self.exchange.guess_discarded = true;
            return true;
        }
        false
    }

    /// Starts a further exchange on an established connection: sends a
    /// fresh proposal under the current keys. The lifetime budget is checked
    /// first so that a connection that cannot send consumes no entropy.
    pub(super) fn start_rekey(&mut self, rng: &mut dyn CryptoRngCore) -> Result<(), ServiceError> {
        self.link.check_send_budget()?;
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
        self.send(&proposal)?;
        self.exchange = Exchange::new(proposal, pending);
        self.phase = Phase::ServerKexInit;
        Ok(())
    }

    /// Negotiates against the peer's `KEXINIT`, queues the selected method's
    /// init (30) and waits for its reply. Also returns the peer's proposal
    /// as decoded, for the report: present for the initial exchange only,
    /// and then even when the proposal is rejected.
    pub(super) fn accept_proposal(
        &mut self,
        payload: &[u8],
    ) -> (Option<OwnedKexInit>, Result<(), HandshakeOutcome>) {
        let mut server_kexinit = None;
        let result = self
            .negotiate_proposal(payload, &mut server_kexinit)
            .and_then(|init| self.send(&init));
        if result.is_ok() {
            self.phase = Phase::EcdhReply;
        }
        (server_kexinit, result)
    }

    fn negotiate_proposal(
        &mut self,
        payload: &[u8],
        server_kexinit: &mut Option<OwnedKexInit>,
    ) -> Result<Vec<u8>, HandshakeOutcome> {
        let server = KexInit::decode(payload).map_err(|error| ProtocolViolation::Message {
            number: msg::KEXINIT,
            error,
        })?;
        // Ours was produced by the same encoder that fed the wire.
        let Ok(client) = KexInit::decode(&self.exchange.i_c) else {
            return Err(self.unexpected(msg::KEXINIT));
        };
        let initial = !self.link.initial_kex_done();
        if initial {
            *server_kexinit = Some(server.to_owned());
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
        // `check_profile` accepted the selection, so it names a method.
        let Some(method) = negotiated.kex_method() else {
            return Err(self.unexpected(msg::KEXINIT));
        };
        self.exchange.negotiated = Some(negotiated);
        // The packet being handled is counted already: it was the first one
        // exactly if it is the only one so far.
        if initial && self.strict.negotiated && self.link.pre_kex_packets() != 1 {
            return Err(HandshakeOutcome::StrictKexViolation {
                detail: String::from("KEXINIT was not the first packet received"),
            });
        }
        let Some(ExchangeState::Proposed(pending)) = self.exchange.ephemeral.take() else {
            return Err(self.unexpected(msg::KEXINIT));
        };
        // The negotiated method came from our own offer, never from a
        // peer-chosen length, and every offered method was seeded.
        let Some(ephemeral) = pending.select(method) else {
            return Err(self.unexpected(msg::KEXINIT));
        };
        let mut buf = alloc::vec![0u8; 1 + 4 + ephemeral.public().len()];
        let n = KexEcdhInit {
            client_ephemeral: ephemeral.public(),
        }
        .encode(&mut buf)
        .map_err(ProtocolViolation::Encode)?;
        self.exchange.ephemeral = Some(ExchangeState::AwaitingReply(ephemeral));
        buf.truncate(n);
        Ok(buf)
    }

    /// Checks the method's reply (31): parses `K_S`, completes the key
    /// agreement, verifies the host signature over the exchange hash and
    /// derives the next keys. Says nothing about whether the host is
    /// trusted; the caller decides that from the returned identity.
    pub(super) fn verify_reply(
        &mut self,
        payload: &[u8],
    ) -> (ReplyFacts, Result<HostIdentityOwned, HandshakeOutcome>) {
        let mut facts = ReplyFacts::default();
        let result = self.check_reply(payload, &mut facts);
        (facts, result)
    }

    fn check_reply(
        &mut self,
        payload: &[u8],
        facts: &mut ReplyFacts,
    ) -> Result<HostIdentityOwned, HandshakeOutcome> {
        let reply = KexEcdhReply::decode(payload).map_err(|error| ProtocolViolation::Message {
            number: msg::KEX_ECDH_REPLY,
            error,
        })?;
        let blob = PublicKeyBlob::decode(reply.host_key_blob)
            .map_err(|e| ProtocolViolation::HostKey(KeyError::Blob(e)))?;
        let host_key = HostKey::from_blob(&blob).map_err(ProtocolViolation::HostKey)?;
        let identity = HostIdentity::from_blob(&blob);
        facts.host_key = Some(HostKeySummary {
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
            return Err(self.unexpected(msg::KEX_ECDH_REPLY));
        };
        if host_key.key_type() != scheme.key_type() {
            return Err(ProtocolViolation::HostKey(KeyError::UnexpectedKeyType {
                expected: scheme.key_type().name(),
                found: blob.algorithm.to_vec(),
            })
            .into());
        }

        let Some(ExchangeState::AwaitingReply(ephemeral)) = self.exchange.ephemeral.take() else {
            return Err(self.unexpected(msg::KEX_ECDH_REPLY));
        };
        let q_c = ephemeral.public().to_vec();
        let k = ephemeral
            .agree(reply.server_ephemeral)
            .map_err(ProtocolViolation::Kex)?;
        // Identification precedes every exchange and the peer's KEXINIT
        // precedes its reply.
        let (Some(v_s), Some(i_s)) = (self.server_ident.as_ref(), self.exchange.i_s.as_ref())
        else {
            return Err(self.unexpected(msg::KEX_ECDH_REPLY));
        };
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
        let valid = verified.is_ok();
        facts.signature = Some(verified);
        if !valid {
            return Err(HandshakeOutcome::SignatureInvalid);
        }

        // Derive now so `K` can be dropped (zeroized) immediately.
        self.exchange.keys = Some(self.key_schedule.derive(&k, &h));
        drop(k);
        Ok(identity)
    }

    /// Queues our `NEWKEYS` under the outgoing keys (none for the initial
    /// exchange, the current ones for a rekey) and switches the sending
    /// direction. The receiving direction switches only on the peer's
    /// `NEWKEYS`.
    pub(super) fn send_newkeys(&mut self) -> Result<(), HandshakeOutcome> {
        // Checked first: without keys to switch to, NEWKEYS must not go out.
        let Some(keys) = self.exchange.keys.as_ref() else {
            return Err(self.unexpected(msg::NEWKEYS));
        };
        self.link.send(&[msg::NEWKEYS], self.strict.negotiated)?;
        self.link
            .send
            .install(&keys.client_to_server, self.strict.negotiated);
        self.phase = Phase::ServerNewKeys;
        Ok(())
    }

    /// Handles the peer's `NEWKEYS`: switches the receiving direction and
    /// forgets the derived key material, which both directions now hold.
    pub(super) fn receive_newkeys(&mut self, payload: &[u8]) -> Result<(), HandshakeOutcome> {
        NewKeys::decode(payload).map_err(|error| ProtocolViolation::Message {
            number: msg::NEWKEYS,
            error,
        })?;
        let Some(keys) = self.exchange.keys.take() else {
            return Err(self.unexpected(msg::NEWKEYS));
        };
        self.link
            .recv
            .install(&keys.server_to_client, self.strict.negotiated);
        Ok(())
    }

    /// Drops the keys of an exchange that will not be completed.
    pub(super) fn discard_pending_keys(&mut self) {
        self.exchange.keys = None;
    }

    /// Ends the connection locally: no ephemeral secret, pending key or
    /// installed key survives. Only an explicitly queued final notice may
    /// follow.
    pub(super) fn retire(&mut self) {
        self.phase = Phase::Finished;
        self.link.retire();
        self.exchange.ephemeral = None;
        self.exchange.keys = None;
    }
}

/// See [`Core::debug`]. The live service used to wrap the whole handshake
/// and its `Debug` output says so; that text is public, so both keep it.
pub(super) struct CoreDebug<'a> {
    core: &'a Core,
    outcome: &'a Option<HandshakeOutcome>,
}

impl fmt::Debug for CoreDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientHandshake")
            .field("phase", &self.core.phase)
            .field("pending_input", &self.core.link.pending_input())
            .field("pending_output", &self.core.link.pending_output())
            .field("outcome", self.outcome)
            .finish_non_exhaustive()
    }
}
