//! Optional scheduling for the live client. Times are absolute offsets from
//! one caller-selected monotonic origin, never wall clock timestamps.

use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rand_core::CryptoRngCore;
use tatami_ssh_keys::trust::HostIdentity;

use super::engine::Core;
use super::outcome::Phase;
use super::report::ExtInfoSummary;
use super::service::{CompletedExchange, ServiceError, ServiceStep, ServiceTransport};
use crate::gcm::{LENGTH_LEN, MAX_KEY_BYTES, MAX_KEY_PACKETS, TAG_LEN};
use crate::transcript::SessionId;

/// Soft thresholds per directional key. The first one reached starts rekey.
/// None of these can raise the underlying cipher's hard usage limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RekeyPolicy {
    /// Full protected wire bytes, including framing, padding and tags.
    pub max_bytes: u64,
    /// Protected packets, including control and exchange traffic.
    pub max_packets: u64,
    /// Time since installation of the older active key.
    pub max_age: Duration,
    /// Fixed budget from request or peer initiation through both key changes.
    pub completion_timeout: Duration,
}

impl Default for RekeyPolicy {
    fn default() -> Self {
        Self {
            max_bytes: 1_000_000_000,
            max_packets: 1 << 23,
            max_age: Duration::from_secs(3600),
            completion_timeout: Duration::from_secs(30),
        }
    }
}

// One threshold-crossing packet, KEXINIT, a possible peer guess, method
// packet and NEWKEYS. In-flight traffic has no fixed bound: the GCM checks
// still apply independently to *every* packet during the exchange.
const RESERVE: u64 = 5;

impl RekeyPolicy {
    fn validate(self, limit: u32) -> Result<(), ScheduleError> {
        let wire = u64::from(limit) + (LENGTH_LEN + TAG_LEN) as u64;
        if self.max_bytes == 0
            || self.max_packets == 0
            || self.max_age.is_zero()
            || self.completion_timeout.is_zero()
            || self.max_packets > MAX_KEY_PACKETS - RESERVE
            || self.max_bytes.saturating_add(RESERVE * wire) > MAX_KEY_BYTES
        {
            return Err(ScheduleError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Explicit choice at handoff. Totals include protected service negotiation
/// and are never reset by a key change or a strict-KEX sequence reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifetimeQuota {
    /// Preserve the bounded handshake's packet cap (64 by default).
    Keep,
    /// Replace it with this many protected packets per direction.
    Packets(u64),
    /// Remove only the lifetime quota, never the directional key ceilings.
    Unlimited,
}

/// Usage of a single active directional key, not a connection total.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyUsage {
    /// Protected wire bytes under this key.
    pub bytes: u64,
    /// Sealed or authenticated packets under this key.
    pub packets: u64,
    /// Installation time, or a conservative lower bound for the initial key.
    pub installed_at: Duration,
}

/// Only `Service(ServiceError::Busy)` permits retrying a pending payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduleError {
    /// Invalid thresholds, quota or handoff during an exchange.
    InvalidPolicy,
    /// Time moved backwards or a deadline cannot be represented.
    InvalidTime,
    /// A key lacks capacity to complete the exchange safely.
    UsageLimit,
    /// The exchange did not finish before its completion deadline.
    TimedOut,
    /// Error from the underlying service transport.
    Service(ServiceError),
}

impl From<ServiceError> for ScheduleError {
    fn from(value: ServiceError) -> Self {
        Self::Service(value)
    }
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy => f.write_str("invalid rekey policy, lifetime quota or handoff"),
            Self::InvalidTime => f.write_str("invalid monotonic time or deadline overflow"),
            Self::UsageLimit => f.write_str("insufficient key capacity for rekey"),
            Self::TimedOut => f.write_str("rekey completion deadline elapsed"),
            Self::Service(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for ScheduleError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Service(e) => Some(e),
            _ => None,
        }
    }
}

/// An automatically rekeyed service with caller-driven I/O and time.
///
/// Pass nondecreasing times on a single monotonic timeline. Drive [`Self::step`]
/// until `NeedInput`, writing each sealed suffix once before stepping again.
/// Even when idle, resume at [`Self::next_wakeup`]. After a successful send,
/// check [`Self::is_rekeying`] and step promptly if true. During a partial
/// write, call [`Self::tick`] on wake-up but finish that write before stepping.
/// Drop this object and its stream together on EOF or terminal errors.
#[derive(Debug)]
pub struct ScheduledTransport {
    pub(super) inner: ServiceTransport,
    policy: RekeyPolicy,
    last: Duration,
    wakeup: Duration,
    sent: KeyUsage,
    received: KeyUsage,
    failure: Option<ScheduleError>,
}

impl ServiceTransport {
    /// Consume the accepted transport, explicitly choosing the lifetime quota.
    /// Capture `initial_at` before starting the handshake and pass the current
    /// time as `now`. Both initial keys then age conservatively. No packet or
    /// byte counters are reset. A rekey must not already be pending.
    pub fn schedule(
        mut self,
        policy: RekeyPolicy,
        quota: LifetimeQuota,
        initial_at: Duration,
        now: Duration,
    ) -> Result<ScheduledTransport, ScheduleError> {
        policy.validate(self.core.config.packet.max_packet_length)?;
        if self.is_rekeying() || self.core.phase != Phase::Established {
            return Err(ScheduleError::InvalidPolicy);
        }
        match quota {
            LifetimeQuota::Keep => {}
            LifetimeQuota::Packets(n) => {
                let link = &self.core.link;
                if n == 0 || n < link.send.protected.max(link.recv.protected) {
                    return Err(ScheduleError::InvalidPolicy);
                }
                self.core.link.set_quota(Some(n));
            }
            LifetimeQuota::Unlimited => self.core.link.set_quota(None),
        }
        let initial = KeyUsage {
            installed_at: initial_at,
            ..KeyUsage::default()
        };
        let mut scheduled = ScheduledTransport {
            inner: self,
            policy,
            last: initial_at,
            wakeup: initial_at,
            sent: initial,
            received: initial,
            failure: None,
        };
        scheduled.tick(now)?;
        Ok(scheduled)
    }
}

impl ScheduledTransport {
    /// Number of successfully committed rekeys since service acceptance.
    /// Excludes the initial exchange and any pending or failed exchange.
    pub fn completed_rekeys(&self) -> u64 {
        self.inner.completed_rekeys
    }

    /// Absolute age wake-up, or the fixed completion deadline during rekey.
    pub fn next_wakeup(&self) -> Duration {
        self.wakeup
    }
    /// Whether a requested or active exchange is pausing service sends.
    pub fn is_rekeying(&self) -> bool {
        self.inner.is_rekeying()
    }
    /// Usage of the active client-to-server key.
    pub fn sent(&self) -> KeyUsage {
        self.sent
    }
    /// Usage of the active server-to-client key.
    pub fn received(&self) -> KeyUsage {
        self.received
    }
    /// Verified algorithms from the initial exchange, unchanged by rekey.
    pub fn initial_exchange(&self) -> CompletedExchange {
        self.inner.initial_exchange()
    }
    /// Most recent completed rekey, or `None` before one completes.
    pub fn last_rekey(&self) -> Option<CompletedExchange> {
        self.inner.last_rekey()
    }
    /// Last completed rekey or, if none, the initial exchange.
    pub fn current_exchange(&self) -> CompletedExchange {
        self.inner.current_exchange()
    }
    /// Original session identifier, unchanged by rekey.
    pub fn session_id(&self) -> &SessionId {
        self.inner.session_id()
    }
    /// Host key trusted at initial key exchange.
    pub fn host_identity(&self) -> HostIdentity<'_> {
        self.inner.host_identity()
    }
    /// Latest extension information observed on this connection.
    pub fn ext_info(&self) -> &ExtInfoSummary {
        self.inner.ext_info()
    }
    /// Permits one pre-`USERAUTH_SUCCESS` `EXT_INFO` while awaiting a signed
    /// authentication reply (RFC 8308 §2.4).
    pub fn allow_late_ext_info(&mut self) -> Result<(), ScheduleError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        let result = self
            .inner
            .allow_late_ext_info()
            .map_err(ScheduleError::from);
        if let Err(error) = &result {
            self.failure = Some(error.clone());
        }
        result
    }
    /// Accepted service name.
    pub fn service(&self) -> &[u8] {
        self.inner.service()
    }
    /// Free capacity for the next read.
    pub fn room(&self) -> usize {
        self.inner.room()
    }

    #[cfg(feature = "std")]
    pub(crate) fn max_payload(&self) -> usize {
        self.inner.core.link.max_payload()
    }

    // These steps can only produce output, never consume the next packet.
    #[cfg(feature = "std")]
    pub(crate) fn output_ready(&self) -> bool {
        let core = &self.inner.core;
        core.link.has_output()
            || (core.phase == Phase::Established && self.is_rekeying())
            || (core.phase == Phase::EcdhReply && core.exchange.has_pending_keys())
    }

    // In-flight service traffic can precede the peer proposal, even when
    // our service packet or KEXINIT is stuck on the socket. After accepting
    // that proposal, drain the flight before advancing the exchange again.
    #[cfg(feature = "std")]
    pub(crate) fn can_step_while_writing(&self) -> bool {
        matches!(
            self.inner.core.phase,
            Phase::Established | Phase::ServerKexInit
        )
    }

    /// Check timers without doing I/O or consuming entropy. A due age arms
    /// a request; a due completion deadline is terminal.
    pub fn tick(&mut self, now: Duration) -> Result<(), ScheduleError> {
        self.run(now, |_| Ok(()))
    }

    /// Coalesce manual requests with any pending automatic or peer exchange.
    pub fn request_rekey(&mut self, now: Duration) -> Result<(), ScheduleError> {
        self.run(now, |s| s.arm(now))
    }

    /// Buffer bytes after `NeedInput`; partial packets are not charged.
    pub fn feed(&mut self, now: Duration, bytes: &[u8]) -> Result<(), ScheduleError> {
        self.run(now, |s| Ok(s.inner.feed(bytes)?))
    }

    /// Seal one service payload. A threshold-crossing packet is accepted
    /// exactly once; subsequent sends are busy until `Rekeyed`.
    pub fn send(&mut self, now: Duration, payload: &[u8]) -> Result<Vec<u8>, ScheduleError> {
        self.run(now, |s| {
            let bytes = s.inner.send(payload)?;
            s.evaluate(now)?;
            Ok(bytes)
        })
    }

    /// Return the next required action. A peer proposal can produce two
    /// protected packets in one `Write`. Drain writes before reading again.
    pub fn step(
        &mut self,
        now: Duration,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<ServiceStep, ScheduleError> {
        loop {
            if let Some(event) = self.step_one(now, rng)? {
                if matches!(event, ServiceStep::Rekeyed) {
                    self.commit_rekey(now)?;
                }
                return Ok(event);
            }
        }
    }

    // Rekeyed is provisional until the caller checks its hard deadline and
    // the old completion deadline, including time spent opening peer NEWKEYS.
    pub(crate) fn commit_rekey(&mut self, now: Duration) -> Result<(), ScheduleError> {
        self.run(now, |s| {
            if now >= deadline(s.sent.installed_at, s.policy.max_age)? {
                return Err(ScheduleError::TimedOut);
            }
            Ok(s.inner.commit_rekey()?)
        })
    }

    // The blocking driver samples its clock between even unreported packets.
    pub(crate) fn step_one(
        &mut self,
        now: Duration,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<Option<ServiceStep>, ScheduleError> {
        self.run(now, |s| {
            let was_active = s.inner.is_rekeying();
            let before = s.inner.core.phase;
            let action = s.inner.step_one(rng)?;
            // Phase transitions bracket the exact NEWKEYS installation points,
            // including when the next packet is already buffered.
            if before == Phase::EcdhReply && s.inner.core.phase == Phase::ServerNewKeys {
                s.sent.installed_at = now;
            }
            if matches!(action, Some(ServiceStep::Rekeyed)) {
                s.received.installed_at = now;
            }
            if !was_active && s.inner.is_rekeying() {
                // Peer initiation. Arm before returning the first write.
                s.wakeup = deadline(now, s.policy.completion_timeout)?;
            }
            s.evaluate(now)?;
            Ok(action)
        })
    }

    /// Consume the transport and seal a final disconnect under the active key.
    pub fn disconnect(mut self, now: Duration) -> Result<Vec<u8>, ScheduleError> {
        self.tick(now)?;
        Ok(self.inner.disconnect()?)
    }

    fn run<T>(
        &mut self,
        now: Duration,
        op: impl FnOnce(&mut Self) -> Result<T, ScheduleError>,
    ) -> Result<T, ScheduleError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        let result = if now < self.last {
            Err(ScheduleError::InvalidTime)
        } else {
            self.last = now;
            self.evaluate(now).and_then(|()| op(self))
        };
        if let Err(e) = &result {
            if !matches!(e, ScheduleError::Service(ServiceError::Busy)) {
                self.inner.core.retire();
                self.failure = Some(e.clone());
            }
        }
        result
    }

    fn arm(&mut self, now: Duration) -> Result<(), ScheduleError> {
        if !self.inner.is_rekeying() {
            self.wakeup = deadline(now, self.policy.completion_timeout)?;
            self.inner.request_rekey()?;
        }
        Ok(())
    }

    fn evaluate(&mut self, now: Duration) -> Result<(), ScheduleError> {
        let core = &self.inner.core;
        // Both directions are keyed for as long as the service lives. A
        // direction without a key was retired and has no capacity left.
        let (Some(tx), Some(rx)) = (core.link.send.keys.sealed(), core.link.recv.keys.sealed())
        else {
            return Err(ScheduleError::UsageLimit);
        };
        self.sent.bytes = tx.bytes();
        self.sent.packets = tx.packets();
        self.received.bytes = rx.bytes();
        self.received.packets = rx.packets();
        if self.inner.is_rekeying() {
            if now >= self.wakeup {
                return Err(ScheduleError::TimedOut);
            }
            // In-flight peer packets can consume any nominal reserve. Refuse
            // to progress once even the mandatory remaining packets cannot fit.
            let Some(needed) = inbound_packets_needed(core) else {
                return Err(ScheduleError::UsageLimit);
            };
            let minimum = (LENGTH_LEN + TAG_LEN + crate::gcm::BLOCK_SIZE) as u64;
            if rx.remaining_invocations() < needed
                || MAX_KEY_PACKETS - rx.packets() < needed
                || MAX_KEY_BYTES - rx.bytes() < needed * minimum
            {
                return Err(ScheduleError::UsageLimit);
            }
            return Ok(());
        }
        self.wakeup = deadline(
            self.sent.installed_at.min(self.received.installed_at),
            self.policy.max_age,
        )?;
        let mut due = now >= self.wakeup;
        for direction in [tx, rx] {
            let left = direction.remaining_invocations();
            // Never loop through unusable newly installed IVs. During an
            // exchange the cipher continues checking every individual use.
            if left < 3 || (left < RESERVE && direction.packets() == 0) {
                return Err(ScheduleError::UsageLimit);
            }
            due |= left < RESERVE
                || direction.bytes() >= self.policy.max_bytes
                || direction.packets() >= self.policy.max_packets;
        }
        if due {
            self.arm(now)?;
        }
        Ok(())
    }
}

/// Packets the peer must still send before a requested or active exchange
/// completes: its proposal, the method reply (after one wrongly guessed
/// packet, if announced) and `NEWKEYS`. `None` outside a live service, whose
/// keys are gone and can carry nothing.
fn inbound_packets_needed(core: &Core) -> Option<u64> {
    match core.phase {
        Phase::Established | Phase::ServerKexInit => Some(3),
        Phase::EcdhReply if core.exchange.has_pending_keys() => Some(1),
        Phase::EcdhReply => Some(2 + u64::from(core.exchange.wrong_guess_pending())),
        Phase::ServerNewKeys => Some(1),
        Phase::ServerIdentification | Phase::TrustDecision | Phase::Service | Phase::Finished => {
            None
        }
    }
}

fn deadline(now: Duration, delay: Duration) -> Result<Duration, ScheduleError> {
    now.checked_add(delay).ok_or(ScheduleError::InvalidTime)
}
