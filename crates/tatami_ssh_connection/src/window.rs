//! Directional SSH channel window and packetization accounting (RFC 4254 §5.2).
//!
//! # Accounting decision (`PayloadBytes`)
//!
//! Both `SSH_MSG_CHANNEL_DATA` and `SSH_MSG_CHANNEL_EXTENDED_DATA` share each
//! direction's `u32` SSH window and debit **payload bytes (`data.len()`)** only.
//! This matches OpenSSH portable 10.7p2's stream and `session` channel path
//! (`channels.c`) and deliberately departs from verified RFC 4254 erratum
//! EID 3878, which includes the four-octet `string` length field (`4 + N`) and
//! notes ambiguity on `EXTENDED_DATA`; see `docs/channel-matrix.md`.
//!
//! There is no runtime peer guessing, automatic mode switching or switch to
//! ignore windows. All arithmetic is checked across the full `0..=u32::MAX`
//! range and leaves counters untouched on any error.
//!
//! # Outbound packetization
//!
//! Wire framing adds [`DATA_HEADER_LEN`] (`9` octets) to `CHANNEL_DATA` and
//! [`EXTENDED_DATA_HEADER_LEN`] (`13` octets) to `CHANNEL_EXTENDED_DATA`. Given
//! the peer's remaining `available` window, the peer's advertised
//! `maximum_packet_size` and the local or binding encoded-message cap
//! `max_frame_payload`, [`SendWindow::max_chunk`] bounds each emitted chunk to:
//!
//! ```text
//! min(peer_window, peer.maximum_packet_size, max_frame_payload - header_len)
//! ```
//!
//! returning `0` whenever `peer.maximum_packet_size == 0` or
//! `max_frame_payload <= header_len`.

use core::fmt;

use tatami_ssh_wire::channel::{DATA_HEADER_LEN, EXTENDED_DATA_HEADER_LEN};

use crate::opening::Credit;

/// Which directional data message carries a payload slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DataStream {
    /// `SSH_MSG_CHANNEL_DATA` (stdin to server, stdout from server on
    /// `session`).
    Normal,
    /// `SSH_MSG_CHANNEL_EXTENDED_DATA` with `data_type_code`
    /// (`1` = `SSH_EXTENDED_DATA_STDERR`).
    Extended(u32),
}

impl DataStream {
    /// `SSH_EXTENDED_DATA_STDERR` (`1`, RFC 4254 §5.2).
    pub const STDERR: Self = Self::Extended(tatami_ssh_wire::channel::extended_data_type::STDERR);

    /// Fixed SSH channel message header overhead before the payload bytes.
    #[must_use]
    pub const fn header_len(self) -> usize {
        match self {
            DataStream::Normal => DATA_HEADER_LEN,
            DataStream::Extended(_) => EXTENDED_DATA_HEADER_LEN,
        }
    }
}

/// Overflow on `SSH_MSG_CHANNEL_WINDOW_ADJUST`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowOverflow {
    /// Window before the rejected adjustment.
    pub current: u32,
    /// `bytes_to_add` from the peer.
    pub added: u32,
}

impl fmt::Display for WindowOverflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "channel window adjust {} overflows current window {}",
            self.added, self.current
        )
    }
}

impl core::error::Error for WindowOverflow {}

/// Violation on inbound `CHANNEL_DATA` or `CHANNEL_EXTENDED_DATA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundWindowViolation {
    /// Payload exceeds our advertised `maximum_packet_size`.
    PacketTooLarge {
        /// Received payload byte length (`u32::MAX` if `> u32::MAX`).
        actual: u32,
        /// Our advertised `maximum_packet_size`.
        max: u32,
    },
    /// Payload exceeds our remaining advertised receive window.
    WindowExceeded {
        /// Received payload byte length.
        actual: u32,
        /// Remaining receive window before the message.
        available: u32,
    },
}

impl fmt::Display for InboundWindowViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InboundWindowViolation::PacketTooLarge { actual, max } => write!(
                f,
                "inbound channel data length {actual} exceeds maximum packet size {max}"
            ),
            InboundWindowViolation::WindowExceeded { actual, available } => write!(
                f,
                "inbound channel data length {actual} exceeds remaining window {available}"
            ),
        }
    }
}

impl core::error::Error for InboundWindowViolation {}

/// Outbound window and packetization state (governed by the peer's [`Credit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendWindow {
    available: u32,
    max_packet_size: u32,
}

impl SendWindow {
    /// Initializes from the peer's advertised [`Credit`]. Never allocates.
    #[must_use]
    pub const fn new(peer: Credit) -> Self {
        SendWindow {
            available: peer.initial_window_size,
            max_packet_size: peer.maximum_packet_size,
        }
    }

    /// Remaining peer receive window, in payload bytes.
    #[must_use]
    pub const fn available(&self) -> u32 {
        self.available
    }

    /// Peer's advertised `maximum_packet_size`.
    #[must_use]
    pub const fn max_packet_size(&self) -> u32 {
        self.max_packet_size
    }

    /// Whether the local binding frame cap and peer packet limit can carry at
    /// least one byte on `stream` once window credit exists.
    #[must_use]
    pub const fn can_frame(&self, stream: DataStream, max_frame_payload: usize) -> bool {
        self.max_packet_size > 0 && max_frame_payload > stream.header_len()
    }

    /// Largest single payload chunk currently sendable on `stream`.
    #[must_use]
    pub fn max_chunk(&self, stream: DataStream, max_frame_payload: usize) -> usize {
        let Some(frame_budget) = max_frame_payload.checked_sub(stream.header_len()) else {
            return 0;
        };
        (self.available as usize)
            .min(self.max_packet_size as usize)
            .min(frame_budget)
    }

    /// Charges `payload_len` bytes against the peer's window.
    pub fn debit(&mut self, payload_len: u32) {
        self.available = self
            .available
            .checked_sub(payload_len)
            .expect("outbound chunk exceeds send window");
    }

    /// Applies an inbound `CHANNEL_WINDOW_ADJUST`, rejecting `u32` overflow
    /// without mutating state. Returns `true` when the window transitions from
    /// `0` to `> 0`.
    pub fn adjust(&mut self, bytes_to_add: u32) -> Result<bool, WindowOverflow> {
        let was_zero = self.available == 0;
        let next = self
            .available
            .checked_add(bytes_to_add)
            .ok_or(WindowOverflow {
                current: self.available,
                added: bytes_to_add,
            })?;
        self.available = next;
        Ok(was_zero && next > 0)
    }
}

/// Inbound receive window state (governed by our advertised [`Credit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecvWindow {
    target: u32,
    available: u32,
    max_packet_size: u32,
}

impl RecvWindow {
    /// Initializes from our advertised [`Credit`]. Never allocates.
    #[must_use]
    pub const fn new(local: Credit) -> Self {
        RecvWindow {
            target: local.initial_window_size,
            available: local.initial_window_size,
            max_packet_size: local.maximum_packet_size,
        }
    }

    /// Target receive window advertised at open/accept.
    #[must_use]
    pub const fn target(&self) -> u32 {
        self.target
    }

    /// Remaining receive window currently advertised to the peer.
    #[must_use]
    pub const fn available(&self) -> u32 {
        self.available
    }

    /// Our advertised `maximum_packet_size`.
    #[must_use]
    pub const fn max_packet_size(&self) -> u32 {
        self.max_packet_size
    }

    /// Validates inbound payload length against `maximum_packet_size` and
    /// `available` without mutating state.
    pub fn check(&self, payload_len: usize) -> Result<u32, InboundWindowViolation> {
        let len = match u32::try_from(payload_len) {
            Ok(n) => n,
            Err(_) => {
                return Err(InboundWindowViolation::PacketTooLarge {
                    actual: u32::MAX,
                    max: self.max_packet_size,
                });
            }
        };
        if len > self.max_packet_size {
            return Err(InboundWindowViolation::PacketTooLarge {
                actual: len,
                max: self.max_packet_size,
            });
        }
        if len > self.available {
            return Err(InboundWindowViolation::WindowExceeded {
                actual: len,
                available: self.available,
            });
        }
        Ok(len)
    }

    /// Validates inbound payload length against `maximum_packet_size` and
    /// `available` without mutating state on failure, then debits `available`.
    pub fn check_and_debit(&mut self, payload_len: usize) -> Result<u32, InboundWindowViolation> {
        let len = self.check(payload_len)?;
        self.available -= len;
        Ok(len)
    }

    /// Restores receive credit after the application consumes or deliberately
    /// discards `consumed` buffered payload bytes. Returns the `bytes_to_add`
    /// delta (`0` if nothing is restored).
    pub fn replenish(&mut self, consumed: u32) -> u32 {
        if consumed == 0 {
            return 0;
        }
        let deficit = self.target.saturating_sub(self.available);
        let grant = consumed.min(deficit);
        self.available += grant;
        grant
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Competing window-debit interpretations from `docs/channel-matrix.md` §2.
    /// Kept in tests as an explicit comparison against `PayloadBytes`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ReferenceModel {
        /// OpenSSH stream/session accounting: payload bytes `N` only.
        PayloadBytes,
        /// Verified EID 3878 reading `4 + N` (`string` length + payload) for
        /// both `DATA` and `EXTENDED_DATA`.
        StringFramed4,
        /// EID 3878 notes' stricter reading for `EXTENDED_DATA`: `4 + N` on
        /// `DATA` and `8 + N` (`data_type_code` + `string` length + payload) on
        /// `EXTENDED_DATA`.
        StringFramedExt8,
    }

    impl ReferenceModel {
        fn debit(self, stream: DataStream, payload_len: usize) -> Option<u32> {
            let n = u32::try_from(payload_len).ok()?;
            match (self, stream) {
                (Self::PayloadBytes, _) => Some(n),
                (Self::StringFramed4, _) | (Self::StringFramedExt8, DataStream::Normal) => {
                    n.checked_add(4)
                }
                (Self::StringFramedExt8, DataStream::Extended(_)) => n.checked_add(8),
            }
        }
    }

    #[test]
    fn five_byte_window_and_one_byte_data_comparison() {
        struct Case {
            model: ReferenceModel,
            remaining_after_first: u32,
            max_one_byte_messages: usize,
        }
        let cases = [
            Case {
                model: ReferenceModel::PayloadBytes,
                remaining_after_first: 4,
                max_one_byte_messages: 5,
            },
            Case {
                model: ReferenceModel::StringFramed4,
                remaining_after_first: 0,
                max_one_byte_messages: 1,
            },
        ];
        for c in cases {
            let mut win = 5u32;
            let cost = c.model.debit(DataStream::Normal, 1).unwrap();
            win -= cost;
            assert_eq!(win, c.remaining_after_first, "{:?}", c.model);
            let mut count = 1;
            while win >= cost {
                win -= cost;
                count += 1;
            }
            assert_eq!(count, c.max_one_byte_messages, "{:?}", c.model);
        }

        // Production RecvWindow / SendWindow follow PayloadBytes (`N`).
        let credit = Credit {
            initial_window_size: 5,
            maximum_packet_size: 5,
        };
        let mut send = SendWindow::new(credit);
        let mut recv = RecvWindow::new(credit);
        for expected_left in (0..5).rev() {
            assert!(send.max_chunk(DataStream::Normal, 64) >= 1);
            send.debit(1);
            assert_eq!(recv.check_and_debit(1), Ok(1));
            assert_eq!(send.available(), expected_left);
            assert_eq!(recv.available(), expected_left);
        }
        assert_eq!(send.max_chunk(DataStream::Normal, 64), 0);
        assert_eq!(
            recv.check_and_debit(1),
            Err(InboundWindowViolation::WindowExceeded {
                actual: 1,
                available: 0,
            })
        );
        assert_eq!(recv.available(), 0, "failed debit leaves window unchanged");
    }

    #[test]
    fn alternating_data_and_stderr_share_window_and_diverge_across_models() {
        for (model, expected_pairs, expected_left) in [
            (ReferenceModel::PayloadBytes, 5usize, 0u32),
            (ReferenceModel::StringFramed4, 1, 0),
            (ReferenceModel::StringFramedExt8, 0, 5), // 1st DATA takes 5; 1st stderr needs 9 > 5
        ] {
            let mut win = 10u32;
            let mut pairs = 0;
            loop {
                let d = model.debit(DataStream::Normal, 1).unwrap();
                if win < d {
                    break;
                }
                win -= d;
                let e = model.debit(DataStream::STDERR, 1).unwrap();
                if win < e {
                    break;
                }
                win -= e;
                pairs += 1;
            }
            assert_eq!((pairs, win), (expected_pairs, expected_left), "{model:?}");
        }

        // Production RecvWindow shares one credit pool across Normal and STDERR.
        let mut recv = RecvWindow::new(Credit {
            initial_window_size: 10,
            maximum_packet_size: 4,
        });
        for _ in 0..5 {
            assert_eq!(recv.check_and_debit(1), Ok(1));
            assert_eq!(recv.check_and_debit(1), Ok(1));
        }
        assert_eq!(recv.available(), 0);
        assert_eq!(recv.replenish(3), 3);
        assert_eq!(recv.available(), 3);
    }

    #[test]
    fn empty_strings_and_cumulative_replenishment_drift() {
        // Empty string debits 0 under PayloadBytes vs 4 / 8 under framed models.
        assert_eq!(
            ReferenceModel::PayloadBytes.debit(DataStream::Normal, 0),
            Some(0)
        );
        assert_eq!(
            ReferenceModel::StringFramed4.debit(DataStream::Normal, 0),
            Some(4)
        );
        assert_eq!(
            ReferenceModel::StringFramedExt8.debit(DataStream::STDERR, 0),
            Some(8)
        );

        let mut recv = RecvWindow::new(Credit {
            initial_window_size: 5,
            maximum_packet_size: 5,
        });
        for _ in 0..10 {
            assert_eq!(recv.check_and_debit(0), Ok(0));
            assert_eq!(recv.replenish(0), 0);
        }
        assert_eq!(recv.available(), 5);

        // 1. Homogeneous PayloadBytes sender + PayloadBytes replenisher:
        // 25 one-byte writes over a 5-byte window complete with zero drift.
        let credit = Credit {
            initial_window_size: 5,
            maximum_packet_size: 5,
        };
        let mut send = SendWindow::new(credit);
        let mut recv = RecvWindow::new(credit);
        for _ in 0..25 {
            if send.available() == 0 {
                let grant = recv.replenish(5);
                assert_eq!(grant, 5);
                assert_eq!(send.adjust(grant), Ok(true));
            }
            send.debit(1);
            assert_eq!(recv.check_and_debit(1), Ok(1));
        }
        assert_eq!(recv.replenish(5), 5);
        assert_eq!(send.adjust(5), Ok(true));
        assert_eq!((send.available(), recv.available()), (5, 5));

        // 2. Mismatched 4+N sender vs N replenisher stalls permanently after 1 byte:
        // sender spends 5 -> 0, receiver replenishes +1 -> sender has 1 < 5.
        let mut framed_sender_win = 5u32;
        let framed_cost = ReferenceModel::StringFramed4
            .debit(DataStream::Normal, 1)
            .unwrap();
        framed_sender_win -= framed_cost;
        assert_eq!(framed_sender_win, 0);
        framed_sender_win += 1; // PayloadBytes receiver consumed 1 byte -> +1 adjust
        assert!(
            framed_sender_win < framed_cost,
            "permanent 4-byte drift stall"
        );

        // 3. Mismatched N sender vs 4+N replenisher inflates by +4 per 1-byte write.
        let mut payload_sender = SendWindow::new(Credit {
            initial_window_size: u32::MAX - 6,
            maximum_packet_size: 5,
        });
        payload_sender.debit(1); // u32::MAX - 7
        assert_eq!(payload_sender.adjust(5), Ok(false)); // +4 net drift -> u32::MAX - 2
        payload_sender.debit(1); // u32::MAX - 3
        assert_eq!(
            payload_sender.adjust(5),
            Err(WindowOverflow {
                current: u32::MAX - 3,
                added: 5,
            })
        );
        assert_eq!(payload_sender.available(), u32::MAX - 3);
    }

    #[test]
    fn encoded_budget_packet_maximum_and_window_are_independent() {
        const M: usize = 32_768;
        for (stream, h, default_chunk) in [
            (DataStream::Normal, 9, 32_759),
            (DataStream::STDERR, 13, 32_755),
        ] {
            assert_eq!(stream.header_len(), h);
            let credit = Credit {
                initial_window_size: u32::MAX,
                maximum_packet_size: M as u32,
            };
            let send = SendWindow::new(credit);
            for (budget, expected) in [
                (h - 1, 0),
                (h, 0),
                (h + 1, 1),
                (32_768, default_chunk),
                (h + M - 1, M - 1),
                (h + M, M),
                (h + M + 1, M),
            ] {
                assert_eq!(send.can_frame(stream, budget), expected > 0);
                assert_eq!(send.max_chunk(stream, budget), expected);
            }
            let zero = SendWindow::new(Credit {
                maximum_packet_size: 0,
                ..credit
            });
            assert!(!zero.can_frame(stream, h + M));
            assert_eq!(zero.max_chunk(stream, h + M), 0);

            for window in [0, M - 1, M, M + 1] {
                let mut send = SendWindow::new(Credit {
                    initial_window_size: window as u32,
                    ..credit
                });
                assert!(send.can_frame(stream, h + M + 1));
                let n = send.max_chunk(stream, h + M + 1);
                assert_eq!(n, window.min(M));
                send.debit(n as u32);
                assert_eq!(send.available(), (window - n) as u32);
                assert_eq!(send.adjust(1), Ok(window == n));
                assert_eq!(send.max_chunk(stream, h + M + 1), window - n + 1);
            }
        }
    }

    #[test]
    fn full_width_receive_lengths_are_checked_without_allocating() {
        let credit = Credit {
            initial_window_size: u32::MAX,
            maximum_packet_size: u32::MAX,
        };
        let mut recv = RecvWindow::new(credit);
        if let Some(too_large) = (u32::MAX as usize).checked_add(1) {
            assert!(matches!(
                recv.check_and_debit(too_large),
                Err(InboundWindowViolation::PacketTooLarge { .. })
            ));
            assert_eq!(recv.available(), u32::MAX);
        }
        for n in [u32::MAX - 1, u32::MAX] {
            let mut recv = RecvWindow::new(credit);
            assert_eq!(recv.check_and_debit(n as usize), Ok(n));
            assert_eq!(recv.available(), u32::MAX - n);
        }
    }

    #[test]
    fn packetization_accounts_for_headers_and_full_u32_range() {
        let send = SendWindow::new(Credit {
            initial_window_size: u32::MAX,
            maximum_packet_size: 0x8000,
        });
        // Smaller binding frame cap subtracts 9 for DATA and 13 for EXTENDED_DATA.
        assert_eq!(send.max_chunk(DataStream::Normal, 32), 32 - DATA_HEADER_LEN);
        assert_eq!(
            send.max_chunk(DataStream::STDERR, 32),
            32 - EXTENDED_DATA_HEADER_LEN
        );
        assert_eq!(send.max_chunk(DataStream::Normal, DATA_HEADER_LEN), 0);
        assert_eq!(
            send.max_chunk(DataStream::STDERR, EXTENDED_DATA_HEADER_LEN),
            0
        );
        assert!(!send.can_frame(DataStream::STDERR, EXTENDED_DATA_HEADER_LEN));
        assert!(send.can_frame(DataStream::STDERR, EXTENDED_DATA_HEADER_LEN + 1));

        let mut max_win = SendWindow::new(Credit {
            initial_window_size: u32::MAX,
            maximum_packet_size: u32::MAX,
        });
        assert_eq!(max_win.adjust(0), Ok(false));
        assert_eq!(
            max_win.adjust(1),
            Err(WindowOverflow {
                current: u32::MAX,
                added: 1,
            })
        );
        assert_eq!(max_win.available(), u32::MAX);

        let mut recv = RecvWindow::new(Credit {
            initial_window_size: 100,
            maximum_packet_size: 16,
        });
        assert_eq!(
            recv.check_and_debit(17),
            Err(InboundWindowViolation::PacketTooLarge {
                actual: 17,
                max: 16,
            })
        );
        assert_eq!(recv.available(), 100);
    }
}
