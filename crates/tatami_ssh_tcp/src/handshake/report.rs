//! What a handshake shows its caller: each step's result and the secret-free
//! record of everything observed.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use tatami_ssh_keys::fingerprint::Sha256Fingerprint;
use tatami_ssh_keys::trust::{HostIdentity, TrustDecision};
use tatami_ssh_wire::kexinit::OwnedKexInit;

use super::outcome::{HandshakeOutcome, Phase};
use crate::ident::{IdentAnomaly, OwnedIdentification};
use crate::initial::SkippedMessage;
use crate::negotiate::{Negotiated, StrictKex};

// Named only so that the intra-doc links below resolve.
#[cfg(doc)]
use super::ClientHandshake;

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
    /// An `EXT_INFO` was received (as the first protected packet or immediately
    /// before `SSH_MSG_USERAUTH_SUCCESS`).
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
    /// `IGNORE`/`DEBUG`/`UNIMPLEMENTED` messages processed in order, excluding
    /// any packet discarded for a wrong guess.
    pub skipped_messages: Vec<SkippedMessage>,
    /// The packet immediately after `KEXINIT` was discarded for a wrong guess.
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
