//! The packet layer: one bounded input buffer, one output queue and the key
//! state of each direction.
//!
//! How a packet is framed is decided by the state of its direction
//! ([`Keys`]), never by which function a caller picked: a direction that has
//! not seen its `NEWKEYS` uses RFC 4253 §6 framing without protection, a
//! keyed direction seals or opens every packet, and a direction whose key
//! was dropped refuses to work at all. It can never fall back to plaintext.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use rand_core::RngCore;
use tatami_ssh_wire::EncodeError;

use super::config::HandshakeConfig;
use super::outcome::{HandshakeOutcome, LimitKind, ProtocolViolation};
use super::padding::PaddingSource;
use crate::gcm::{AeadDirection, BLOCK_SIZE, MIN_PADDING, OpenError, OpenStep, SealError};
use crate::initial::{InputBuffer, InputOverflow};
use crate::packet::{
    HEADER_LEN, PacketLimits, PacketStep, decode_initial_packet, encode_initial_packet_with,
};
use crate::transcript::AeadKeys;

/// Key state of one direction.
pub(super) enum Keys {
    /// Before this direction's `NEWKEYS`: unprotected framing.
    Clear,
    /// After it: every packet is sealed or opened under this key. Boxed so
    /// that moving the connection state never copies the cipher's round keys.
    Sealed(Box<AeadDirection>),
    /// A key was installed and has since been dropped. Terminal: the
    /// direction neither produces nor accepts another packet.
    Retired,
}

impl Keys {
    /// Whether this direction's `NEWKEYS` is still outstanding. Stays `false`
    /// once a key was installed, also after that key is retired.
    pub(super) const fn is_clear(&self) -> bool {
        matches!(self, Keys::Clear)
    }

    /// The active key, for usage accounting.
    pub(super) fn sealed(&self) -> Option<&AeadDirection> {
        match self {
            Keys::Sealed(aead) => Some(aead),
            Keys::Clear | Keys::Retired => None,
        }
    }

    /// Drops an installed key. A direction that never had one stays
    /// [`Keys::Clear`]: a key exchange rejected before `NEWKEYS` is retired
    /// first and must still be able to frame its one plaintext `DISCONNECT`.
    fn retire(&mut self) {
        if matches!(self, Keys::Sealed(_)) {
            *self = Keys::Retired;
        }
    }
}

/// One direction of the connection.
pub(super) struct Lane {
    pub(super) keys: Keys,
    /// RFC 4253 §6.4 sequence number of the next packet.
    pub(super) seq: u32,
    /// Protected packets over the whole connection. Neither a key change nor
    /// a strict-KEX sequence reset renews the lifetime budget this is
    /// charged against.
    pub(super) protected: u64,
}

impl Lane {
    const fn new() -> Self {
        Lane {
            keys: Keys::Clear,
            seq: 0,
            protected: 0,
        }
    }

    /// Switches this direction to `keys` at its `NEWKEYS`. Strict KEX
    /// restarts the sequence number together with the key.
    pub(super) fn install(&mut self, keys: &AeadKeys, reset_sequence: bool) {
        self.keys = Keys::Sealed(Box::new(AeadDirection::new(keys)));
        if reset_sequence {
            self.seq = 0;
        }
    }

    /// Advances the sequence number after one complete packet. It wraps as
    /// RFC 4253 §6.4 describes unless `wrap_is_fatal`
    /// (see [`Link::wrap_is_fatal`]).
    fn bump(&mut self, wrap_is_fatal: bool) -> Result<(), HandshakeOutcome> {
        self.seq = match self.seq.checked_add(1) {
            Some(next) => next,
            None if wrap_is_fatal => {
                return Err(HandshakeOutcome::StrictKexViolation {
                    detail: String::from(
                        "packet sequence number wrapped before the initial key exchange completed",
                    ),
                });
            }
            None => 0,
        };
        Ok(())
    }
}

/// Both directions of one connection and the bytes in flight.
pub(super) struct Link {
    limits: PacketLimits,
    max_pre_kex_packets: usize,
    max_pre_kex_bytes: usize,
    buf: InputBuffer,
    out: Vec<u8>,
    padding: PaddingSource,
    pub(super) send: Lane,
    pub(super) recv: Lane,
    /// Lifetime cap on protected packets per direction. The bounded
    /// handshake keeps it within `u32` so that its report counters fit; only
    /// explicit scheduling can replace it after service acceptance.
    quota: Option<u64>,
    pre_kex_packets: usize,
    pre_kex_bytes: usize,
}

impl Link {
    pub(super) fn new(config: &HandshakeConfig, padding: PaddingSource) -> Self {
        Link {
            limits: config.packet,
            max_pre_kex_packets: config.max_pre_kex_packets,
            max_pre_kex_bytes: config.max_pre_kex_bytes,
            buf: InputBuffer::new(config.buffer_capacity()),
            out: Vec::new(),
            padding,
            send: Lane::new(),
            recv: Lane::new(),
            quota: Some(config.max_protected_packets.min(u32::MAX as usize) as u64),
            pre_kex_packets: 0,
            pre_kex_bytes: 0,
        }
    }

    // ----- input ---------------------------------------------------------

    /// Appends received bytes, or fails before copying if they do not fit.
    pub(super) fn feed(&mut self, data: &[u8]) -> Result<(), InputOverflow> {
        self.buf.push(data)
    }

    /// Bytes that may still be fed.
    pub(super) fn room(&self) -> usize {
        self.buf.room()
    }

    // A stable bidirectional bound, not the transient room left after a
    // coalesced read. Allow even a peer using all 255 bytes of SSH padding.
    #[cfg(feature = "std")]
    pub(super) fn max_payload(&self) -> usize {
        let body = self
            .buf
            .capacity()
            .min(isize::MAX as usize)
            .saturating_sub(crate::gcm::LENGTH_LEN + crate::gcm::TAG_LEN)
            .min(self.limits.max_packet_length as usize);
        let aligned = body / BLOCK_SIZE * BLOCK_SIZE;
        aligned.saturating_sub(1 + usize::from(u8::MAX))
    }

    /// Bytes fed but not yet consumed.
    pub(super) fn pending_input(&self) -> usize {
        self.buf.len()
    }

    /// Unconsumed input, for the identification exchange that precedes the
    /// first packet.
    pub(super) fn input(&self) -> &[u8] {
        self.buf.as_slice()
    }

    /// Drops `n` bytes of identification-phase input.
    pub(super) fn consume(&mut self, n: usize) {
        self.buf.consume(n);
    }

    // ----- output --------------------------------------------------------

    /// Queues the identification line. It precedes the first packet and has
    /// no sequence number.
    pub(super) fn queue_identification(&mut self, line: &[u8]) {
        self.out.extend_from_slice(line);
    }

    pub(super) fn has_output(&self) -> bool {
        !self.out.is_empty()
    }

    pub(super) fn pending_output(&self) -> usize {
        self.out.len()
    }

    /// Removes and returns every queued byte.
    pub(super) fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.out)
    }

    pub(super) fn clear_output(&mut self) {
        self.out.clear();
    }

    // ----- accounting ----------------------------------------------------

    /// Packets accepted before the server `NEWKEYS`.
    pub(super) const fn pre_kex_packets(&self) -> usize {
        self.pre_kex_packets
    }

    /// Replaces the lifetime quota; `None` leaves only the per-key ceilings.
    pub(super) fn set_quota(&mut self, quota: Option<u64>) {
        self.quota = quota;
    }

    /// Fails if the lifetime budget cannot cover one more protected packet,
    /// so that a caller can refuse work before spending entropy on it.
    pub(super) fn check_send_budget(&self) -> Result<(), HandshakeOutcome> {
        check_budget(self.quota, self.send.protected)
    }

    /// Both `NEWKEYS` have been exchanged at least once.
    pub(super) const fn initial_kex_done(&self) -> bool {
        !self.send.keys.is_clear() && !self.recv.keys.is_clear()
    }

    /// Strict KEX forbids a sequence number from wrapping before the initial
    /// exchange completes; afterwards it wraps as usual. `strict` is the
    /// negotiated decision, which only the key-exchange engine knows.
    const fn wrap_is_fatal(&self, strict: bool) -> bool {
        strict && !self.initial_kex_done()
    }

    // ----- packets -------------------------------------------------------

    /// Queues one packet carrying `payload`, framed as the sending
    /// direction's keys demand. A failure before the packet is complete
    /// queues nothing and charges nothing.
    pub(super) fn send(&mut self, payload: &[u8], strict: bool) -> Result<(), HandshakeOutcome> {
        let wrap_is_fatal = self.wrap_is_fatal(strict);
        match &mut self.send.keys {
            Keys::Clear => {
                // Worst case: header, payload, and two blocks of padding.
                let mut framed = alloc::vec![0u8; HEADER_LEN + payload.len() + 16];
                let padding = &mut self.padding;
                let n =
                    encode_initial_packet_with(payload, &mut framed, |pad| padding.fill_bytes(pad))
                        .map_err(|_| {
                            ProtocolViolation::Encode(EncodeError::LengthOverflow {
                                len: payload.len(),
                            })
                        })?;
                self.out.extend_from_slice(&framed[..n]);
            }
            Keys::Sealed(aead) => {
                check_budget(self.quota, self.send.protected)?;
                // Include internal KEX sends in the same cap, before padding or sealing.
                let cap = self.limits.max_packet_length as usize / BLOCK_SIZE * BLOCK_SIZE;
                if payload.len() > cap.saturating_sub(1 + MIN_PADDING) {
                    return Err(ProtocolViolation::Seal(SealError::PayloadTooLarge).into());
                }
                aead.seal(payload, &mut self.padding, &mut self.out)
                    .map_err(ProtocolViolation::Seal)?;
                self.send.protected += 1;
            }
            // A dropped key has no remaining capacity.
            Keys::Retired => {
                return Err(ProtocolViolation::Seal(SealError::CounterExhausted).into());
            }
        }
        self.send.bump(wrap_is_fatal)
    }

    /// Takes one complete packet off the input, as the receiving direction's
    /// keys demand. `Ok(None)`: more input is needed; a partial packet
    /// consumes nothing and is charged to no budget.
    pub(super) fn receive(&mut self, strict: bool) -> Result<Option<Vec<u8>>, HandshakeOutcome> {
        let wrap_is_fatal = self.wrap_is_fatal(strict);
        let payload = match &mut self.recv.keys {
            Keys::Clear => {
                let packet = match decode_initial_packet(self.buf.as_slice(), &self.limits) {
                    Ok(PacketStep::NeedMore { .. }) => return Ok(None),
                    Ok(PacketStep::Complete(p)) => p,
                    Err(e) => return Err(ProtocolViolation::Packet(e).into()),
                };
                if self.pre_kex_packets >= self.max_pre_kex_packets {
                    return Err(HandshakeOutcome::Limit(LimitKind::PreKexPackets {
                        limit: self.max_pre_kex_packets,
                    }));
                }
                let bytes = self.pre_kex_bytes.saturating_add(packet.total_len);
                if bytes > self.max_pre_kex_bytes {
                    return Err(HandshakeOutcome::Limit(LimitKind::PreKexBytes {
                        limit: self.max_pre_kex_bytes,
                    }));
                }
                self.pre_kex_packets += 1;
                self.pre_kex_bytes = bytes;
                let payload = packet.payload.to_vec();
                let total_len = packet.total_len;
                self.buf.consume(total_len);
                payload
            }
            Keys::Sealed(aead) => {
                // Checked before looking at the input: an exhausted budget
                // is reported even when no further packet has arrived.
                check_budget(self.quota, self.recv.protected)?;
                let (payload, total_len) = match aead.open(self.buf.as_mut_slice(), &self.limits) {
                    Ok(OpenStep::NeedMore { .. }) => return Ok(None),
                    Ok(OpenStep::Packet(p)) => (p.payload.to_vec(), p.total_len),
                    Err(OpenError::TagMismatch) => return Err(HandshakeOutcome::TagMismatch),
                    Err(e) => return Err(ProtocolViolation::Protected(e).into()),
                };
                self.buf.consume(total_len);
                self.recv.protected += 1;
                payload
            }
            // A dropped key has no remaining capacity.
            Keys::Retired => {
                return Err(ProtocolViolation::Protected(OpenError::CounterExhausted).into());
            }
        };
        self.recv.bump(wrap_is_fatal)?;
        Ok(Some(payload))
    }

    /// Ends the connection locally: discards queued output and drops both
    /// keys. Only an explicitly queued final notice may follow.
    pub(super) fn retire(&mut self) {
        self.out.clear();
        self.send.keys.retire();
        self.recv.keys.retire();
    }
}

fn check_budget(quota: Option<u64>, used: u64) -> Result<(), HandshakeOutcome> {
    // Even without a policy quota, never wrap a connection total.
    let limit = quota.unwrap_or(u64::MAX);
    if used >= limit {
        return Err(HandshakeOutcome::Limit(LimitKind::ProtectedPackets {
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
        }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::encode_initial_packet;

    fn link() -> Link {
        Link::new(&HandshakeConfig::default(), PaddingSource::new([7; 32]))
    }

    fn keys(tag: u8) -> AeadKeys {
        AeadKeys {
            key: [tag; 16],
            iv: [tag; 12],
        }
    }

    /// A link whose directions are keyed like a peer's `C2S`/`S2C` pair.
    fn keyed() -> Link {
        let mut link = link();
        link.send.install(&keys(1), false);
        link.recv.install(&keys(2), false);
        link
    }

    #[cfg(feature = "std")]
    #[test]
    fn protected_payload_bound_accounts_for_both_independent_caps() {
        let mut link = link();
        let overhead = crate::gcm::LENGTH_LEN + crate::gcm::TAG_LEN;
        assert_eq!(link.max_payload(), 65_536 - 256);
        for (packet, capacity, expected) in [
            (33_040, 65_536, 32_784),
            (33_039, 65_536, 32_768),
            (65_536, 33_040 + overhead, 32_784),
            (65_536, 33_040 + overhead - 1, 32_768),
            (65_536, overhead - 1, 0),
        ] {
            link.limits.max_packet_length = packet;
            link.buf = InputBuffer::new(capacity);
            assert_eq!(link.max_payload(), expected);
            link.feed(&[0; 16]).unwrap();
            assert_eq!(link.max_payload(), expected);
        }
    }

    fn plaintext(payload: &[u8]) -> Vec<u8> {
        let mut wire = alloc::vec![0; payload.len() + 32];
        let n = encode_initial_packet(payload, 0, &mut wire).unwrap();
        wire.truncate(n);
        wire
    }

    fn sealed(peer: &mut AeadDirection, payload: &[u8]) -> Vec<u8> {
        let mut wire = Vec::new();
        peer.seal(payload, &mut PaddingSource::new([9; 32]), &mut wire)
            .unwrap();
        wire
    }

    fn open_plaintext(wire: &[u8]) -> Vec<u8> {
        let Ok(PacketStep::Complete(packet)) =
            decode_initial_packet(wire, &PacketLimits::default())
        else {
            panic!("not one complete unprotected packet")
        };
        assert_eq!(packet.total_len, wire.len());
        packet.payload.to_vec()
    }

    fn counters(link: &Link) -> [u64; 5] {
        [
            u64::from(link.send.seq),
            link.send.protected,
            u64::from(link.recv.seq),
            link.recv.protected,
            link.pre_kex_packets() as u64,
        ]
    }

    const SEAL_REFUSED: HandshakeOutcome =
        HandshakeOutcome::ProtocolError(ProtocolViolation::Seal(SealError::CounterExhausted));
    const OPEN_REFUSED: HandshakeOutcome =
        HandshakeOutcome::ProtocolError(ProtocolViolation::Protected(OpenError::CounterExhausted));

    #[test]
    fn clear_lanes_use_unprotected_framing_and_the_pre_kex_budget() {
        let mut link = link();
        link.send(&[20, 1, 2], false).unwrap();
        assert_eq!(open_plaintext(&link.take_output()), [20, 1, 2]);

        let wire = plaintext(&[2, 9]);
        let (last, prefix) = wire.split_last().unwrap();
        link.feed(prefix).unwrap();
        assert_eq!(link.receive(false), Ok(None));
        assert_eq!(counters(&link), [1, 0, 0, 0, 0], "a partial packet is free");
        link.feed(&[*last]).unwrap();
        assert_eq!(link.receive(false), Ok(Some(alloc::vec![2, 9])));
        assert_eq!(counters(&link), [1, 0, 1, 0, 1]);
        assert_eq!(link.pending_input(), 0);
        assert!(!link.initial_kex_done());
    }

    #[test]
    fn sealed_lanes_protect_every_packet_and_charge_the_lifetime_count() {
        let mut link = keyed();
        assert!(link.initial_kex_done());
        link.send(&[50, 1], false).unwrap();
        let mut wire = link.take_output();
        let mut peer = AeadDirection::new(&keys(1));
        let Ok(OpenStep::Packet(packet)) = peer.open(&mut wire, &PacketLimits::default()) else {
            panic!("the peer's key opens what a sealed lane sent")
        };
        assert_eq!(packet.payload, [50, 1]);

        let wire = sealed(&mut AeadDirection::new(&keys(2)), &[51, 2]);
        let (last, prefix) = wire.split_last().unwrap();
        link.feed(prefix).unwrap();
        assert_eq!(link.receive(false), Ok(None));
        assert_eq!(counters(&link), [1, 1, 0, 0, 0], "a partial packet is free");
        link.feed(&[*last]).unwrap();
        assert_eq!(link.receive(false), Ok(Some(alloc::vec![51, 2])));
        assert_eq!(counters(&link), [1, 1, 1, 1, 0]);

        // Plaintext is never accepted in place of a protected packet.
        link.feed(&plaintext(&[2, 9])).unwrap();
        assert!(link.receive(false).is_err());
        assert_eq!(counters(&link), [1, 1, 1, 1, 0]);
    }

    #[test]
    fn each_direction_switches_at_its_own_newkeys() {
        for strict in [true, false] {
            let mut link = link();
            link.send(&[21], strict).unwrap();
            link.take_output();
            link.send.install(&keys(1), strict);
            assert_eq!(link.send.seq, if strict { 0 } else { 1 });
            assert!(!link.send.keys.is_clear() && link.recv.keys.is_clear());
            assert!(!link.initial_kex_done());

            // Our direction is sealed while the peer's is still plaintext.
            link.send(&[5, 0], strict).unwrap();
            let mut wire = link.take_output();
            assert!(
                AeadDirection::new(&keys(1))
                    .open(&mut wire, &PacketLimits::default())
                    .is_ok()
            );
            link.feed(&plaintext(&[21])).unwrap();
            assert_eq!(link.receive(strict), Ok(Some(alloc::vec![21])));
            link.recv.install(&keys(2), strict);
            assert_eq!(link.recv.seq, if strict { 0 } else { 1 });
            assert!(link.initial_kex_done());
            // A key change never refunds the lifetime count.
            assert_eq!(link.send.protected, 1);
        }
    }

    #[test]
    fn retired_lanes_refuse_to_send_or_receive_and_change_nothing() {
        let mut link = keyed();
        link.send(&[50], false).unwrap();
        link.feed(&sealed(&mut AeadDirection::new(&keys(2)), &[51]))
            .unwrap();
        link.retire();
        assert!(!link.has_output(), "retiring discards queued output");
        assert!(matches!(link.send.keys, Keys::Retired));
        assert!(matches!(link.recv.keys, Keys::Retired));
        assert!(link.send.keys.sealed().is_none() && link.recv.keys.sealed().is_none());
        // Still keyed as far as NEWKEYS bookkeeping is concerned.
        assert!(link.initial_kex_done());

        let before = (counters(&link), link.pending_input());
        assert_eq!(link.send(&[50], false), Err(SEAL_REFUSED));
        assert!(
            !link.has_output(),
            "no ciphertext and no plaintext fallback"
        );
        assert_eq!(link.receive(false), Err(OPEN_REFUSED));
        link.feed(&plaintext(&[2, 9])).unwrap();
        assert_eq!(link.receive(false), Err(OPEN_REFUSED));
        assert_eq!(
            (counters(&link), link.pending_input()),
            (before.0, before.1 + plaintext(&[2, 9]).len())
        );
        // Retiring again is idempotent.
        link.retire();
        assert_eq!(link.send(&[50], false), Err(SEAL_REFUSED));
    }

    #[test]
    fn retiring_leaves_an_unkeyed_lane_clear_for_one_final_notice() {
        let mut link = link();
        link.send(&[20], false).unwrap();
        link.retire();
        assert!(!link.has_output());
        assert!(link.send.keys.is_clear() && link.recv.keys.is_clear());
        link.send(&[1, 0, 0, 0, 3], false).unwrap();
        assert_eq!(open_plaintext(&link.take_output()), [1, 0, 0, 0, 3]);
        assert_eq!(link.send.seq, 2);

        // Only the keyed direction is retired when NEWKEYS crossed one way.
        let mut link = self::link();
        link.send.install(&keys(1), false);
        link.retire();
        assert!(matches!(link.send.keys, Keys::Retired));
        assert!(link.recv.keys.is_clear());
        assert_eq!(link.send(&[1, 0, 0, 0, 3], false), Err(SEAL_REFUSED));
        assert!(!link.has_output());
    }

    #[test]
    fn sequence_wrap_is_fatal_only_under_strict_kex_before_both_newkeys() {
        for (strict, keyed_link, fatal) in [
            (true, false, true),
            (false, false, false),
            (true, true, false),
        ] {
            let mut link = if keyed_link { keyed() } else { link() };
            link.send.seq = u32::MAX;
            link.recv.seq = u32::MAX;
            link.feed(&if keyed_link {
                sealed(&mut AeadDirection::new(&keys(2)), &[2, 0, 0, 0, 0])
            } else {
                plaintext(&[2, 0, 0, 0, 0])
            })
            .unwrap();
            let sent = link.send(&[2, 0, 0, 0, 0], strict);
            let received = link.receive(strict);
            if fatal {
                for outcome in [sent.err(), received.err()] {
                    assert!(matches!(
                        outcome,
                        Some(HandshakeOutcome::StrictKexViolation { .. })
                    ));
                }
                assert_eq!((link.send.seq, link.recv.seq), (u32::MAX, u32::MAX));
            } else {
                assert_eq!(sent, Ok(()));
                assert_eq!(received, Ok(Some(alloc::vec![2, 0, 0, 0, 0])));
                assert_eq!((link.send.seq, link.recv.seq), (0, 0));
            }
        }
    }

    #[test]
    fn lifetime_quota_precedes_input_and_is_not_renewed_by_new_keys() {
        let exhausted = HandshakeOutcome::Limit(LimitKind::ProtectedPackets { limit: 1 });
        let mut link = keyed();
        link.set_quota(Some(1));
        assert_eq!(link.check_send_budget(), Ok(()));
        link.send(&[50], false).unwrap();
        let queued = link.pending_output();
        assert_eq!(link.check_send_budget(), Err(exhausted.clone()));
        assert_eq!(link.send(&[50], false), Err(exhausted.clone()));
        link.send.install(&keys(3), true);
        assert_eq!(link.send(&[50], false), Err(exhausted.clone()));
        assert_eq!(link.pending_output(), queued);
        assert_eq!((link.send.seq, link.send.protected), (0, 1));

        // Reported even though no further packet has arrived.
        link.recv.protected = 1;
        assert_eq!(link.receive(false), Err(exhausted));
        link.set_quota(None);
        assert_eq!(link.receive(false), Ok(None));
    }
}
