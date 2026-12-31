//! Local policy for one handshake: what to offer and how much to accept.

use alloc::string::String;
use alloc::vec::Vec;

use crate::gcm::{LENGTH_LEN, TAG_LEN};
use crate::ident::IdentLimits;
use crate::initial::InitialLimits;
use crate::negotiate::{HostKeyAlgorithms, KexPolicy};
use crate::packet::{HEADER_LEN, PacketLimits};

// Named only so that the intra-doc links below resolve.
#[cfg(doc)]
use super::{LifetimeQuota, ServiceTransport};
#[cfg(doc)]
use tatami_ssh_keys::algorithm::SignatureScheme;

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
    /// Connection-wide cap per direction, including service negotiation and
    /// every protected rekey packet. Sequence resets do not renew it.
    /// Only an explicit [`LifetimeQuota`] choice at [`ServiceTransport::schedule`]
    /// can replace this cap after service acceptance.
    pub max_protected_packets: usize,
    /// Maximum `nr-extensions` accepted in `EXT_INFO`.
    pub max_ext_info_extensions: usize,
    /// Service requested after `NEWKEYS`; `ssh-userauth` by default.
    pub service: Vec<u8>,
    /// `None` (the default) filters [`SignatureScheme::PREFERENCE`] to schemes
    /// this build and provider can verify. `Some` offers exactly the given
    /// list in order; construction fails if any entry cannot be verified.
    /// Composite host keys require `Some`, the corresponding `composite-44`
    /// or `composite-87` key feature and a supporting signature provider.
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
        // Every term is caller-chosen and `max_packet_length` alone can be
        // `usize::MAX` on a 32-bit target: saturate instead of wrapping to a
        // small buffer.
        let cap = self.packet.max_packet_length as usize;
        let unprotected = cap.saturating_add(HEADER_LEN);
        let protected = cap.saturating_add(LENGTH_LEN + TAG_LEN);
        let ident = self
            .ident
            .max_prelude_line
            .max(self.ident.max_identification_line);
        protected.max(unprotected).max(ident).saturating_add(ident)
    }
}
