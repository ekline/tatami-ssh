//! Unified SSH connection and channel lifecycle engine (RFC 4254).
//!
//! [`ConnectionEngine`] builds on [`crate::opening::OpeningEngine`] as the
//! single owner of channel routing, generation-checked [`ChannelHandle`]s,
//! directional SSH windows, bounded send/receive queues, FIFO request/reply
//! correlation, `exec` and process exit status/signal state, directional `EOF`
//! and two-way `CLOSE` teardown.
//!
//! # Key invariants
//!
//! - **Single negotiated handoff.** Both establishment paths (`accept` and
//!   `handle_open_confirmation`) transfer negotiated [`Credit`]s and channel
//!   metadata out of [`OpeningEngine`] at most once via
//!   [`OpeningEngine::take_established`].
//! - **Late confirmed cancelled opens.** When the peer confirms an outgoing
//!   open that the application already cancelled, the engine immediately queues
//!   `SSH_MSG_CHANNEL_CLOSE` for the peer's channel number without exposing a
//!   usable channel handle, holds that peer number reserved until the peer's
//!   reciprocal `CHANNEL_CLOSE` arrives, and counts the closing wire channel
//!   against `max_channels`.
//! - **Payload-byte window accounting.** `DATA` and `EXTENDED_DATA` share each
//!   direction's `u32` SSH window and debit `data.len()` payload bytes on
//!   acceptance; see [`crate::window`] and `docs/channel-matrix.md`.
//! - **Control headroom.** Data backpressure (`max_*_send_bytes`,
//!   `max_*_send_messages` and zero peer window) blocks only `DATA` and
//!   `EXTENDED_DATA`; `WINDOW_ADJUST`, `REQUEST`, `SUCCESS`, `FAILURE`, `EOF`
//!   and `CLOSE` remain able to make progress.
//! - **Queued data disposition on close.** Outbound data accepted before
//!   `send_eof` or `close` remains ordered ahead of `EOF` and `CLOSE`. Inbound
//!   data queued before `PeerEof` or a peer-first `CLOSE` stays readable via
//!   [`ConnectionEngine::read_chunk`] (without sending further
//!   `WINDOW_ADJUST`); calling [`ConnectionEngine::close`] locally discards any
//!   remaining unread inbound bytes and reports the exact count in
//!   [`ConnectionEvent::Closed`], which is surfaced at most once per
//!   established channel before retiring its handle.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;

use tatami_ssh_wire::channel::{
    ChannelClose, ChannelData, ChannelEof, ChannelExtendedData, ChannelFailure, ChannelOpen,
    ChannelOpenConfirmation, ChannelOpenFailure, ChannelRequest, ChannelSuccess,
    ChannelWindowAdjust, DATA_HEADER_LEN, EXTENDED_DATA_HEADER_LEN, ExecRequest, ExitSignal,
    ExitStatus, KnownChannelRequest,
};
use tatami_ssh_wire::{EncodeError, MessageError, msg};

use crate::opening::{
    self, AcceptParams, ChannelHandle, Credit, LateReply, LocalLookup, LocalNumber, OpenError,
    OpenParams, OpeningEngine, OpeningLimits, PeerNumber, Phase,
};
use crate::window::{DataStream, InboundWindowViolation, RecvWindow, SendWindow, WindowOverflow};

/// Resource limits for [`ConnectionEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Channel-opening bounds (`max_pending_outgoing`, `max_pending_incoming`,
    /// `max_channels`, `max_tombstones`).
    pub opening: OpeningLimits,
    /// Maximum encoded SSH channel message length for outbound data
    /// packetization (includes the 9- or 13-byte channel message header).
    pub max_frame_payload: usize,
    /// Maximum unconsumed inbound payload bytes buffered on one channel.
    pub max_channel_recv_bytes: usize,
    /// Maximum unconsumed inbound payload bytes buffered across all channels.
    pub max_total_recv_bytes: usize,
    /// Maximum unconsumed inbound data messages (including empty strings)
    /// buffered on one channel.
    pub max_channel_recv_messages: usize,
    /// Maximum unconsumed inbound data messages buffered across all channels.
    pub max_total_recv_messages: usize,
    /// Maximum unsent outbound payload bytes queued on one channel.
    pub max_channel_send_bytes: usize,
    /// Maximum unsent outbound payload bytes queued across all channels.
    pub max_total_send_bytes: usize,
    /// Maximum unsent outbound data messages queued on one channel.
    pub max_channel_send_messages: usize,
    /// Maximum unsent outbound data messages queued across all channels.
    pub max_total_send_messages: usize,
    /// Maximum unanswered `want_reply = true` requests per channel, enforced
    /// independently in each direction.
    pub max_channel_pending_requests: usize,
    /// Maximum unanswered `want_reply = true` requests across all channels,
    /// enforced independently in each direction.
    pub max_total_pending_requests: usize,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        ConnectionLimits {
            opening: OpeningLimits::default(),
            max_frame_payload: 32_768,
            max_channel_recv_bytes: 2 * 1024 * 1024,
            max_total_recv_bytes: 16 * 1024 * 1024,
            max_channel_recv_messages: 1_024,
            max_total_recv_messages: 8_192,
            max_channel_send_bytes: 2 * 1024 * 1024,
            max_total_send_bytes: 16 * 1024 * 1024,
            max_channel_send_messages: 1_024,
            max_total_send_messages: 8_192,
            max_channel_pending_requests: 16,
            max_total_pending_requests: 128,
        }
    }
}

/// Correlation token for an outgoing `CHANNEL_REQUEST` sent with
/// `want_reply = true`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LocalRequestId(pub u64);

/// Correlation token for an incoming `exec` request awaiting application
/// acceptance or refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PeerRequestId(pub u64);

/// Category of an outgoing `CHANNEL_REQUEST` tracked for reply correlation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalRequestKind {
    /// `exec` command start request.
    Exec,
    /// Any other request type sent by the application.
    Custom(Vec<u8>),
}

/// Remote process termination reported via `exit-status` or `exit-signal`
/// (RFC 4254 §6.10). Never synthesized when neither message arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessExit {
    /// `exit-status`.
    Status(u32),
    /// `exit-signal`.
    Signal {
        /// Signal name without `"SIG"`.
        signal_name: Vec<u8>,
        /// Whether a core image was dumped.
        core_dumped: bool,
        /// Raw diagnostic message (untrusted).
        error_message: Vec<u8>,
        /// Raw language tag (untrusted).
        language_tag: Vec<u8>,
    },
}

/// Result of [`ConnectionEngine::read_chunk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadChunk {
    /// Next ordered payload slice (empty only if the peer sent an empty
    /// `DATA("")` or `EXTENDED_DATA("")` message).
    Data {
        /// Which stream carried these bytes.
        stream: DataStream,
        /// Payload bytes.
        bytes: Vec<u8>,
    },
    /// Receive queue is empty and the peer has not ended its data stream.
    Empty,
    /// Receive queue is empty and the peer sent `CHANNEL_EOF`.
    Eof,
}

/// Application-facing events emitted by [`ConnectionEngine`], drained in causal
/// order via [`ConnectionEngine::poll_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionEvent {
    /// Peer requested a new channel; call [`ConnectionEngine::accept`] or
    /// [`ConnectionEngine::refuse`].
    IncomingOpen {
        /// Handle for the decision.
        handle: ChannelHandle,
        /// Requested channel type (preserved even if unknown).
        channel_type: Vec<u8>,
        /// Peer's channel number.
        peer_number: PeerNumber,
        /// Peer's advertised credit.
        peer: Credit,
        /// Bounded type-specific tail.
        type_specific: Vec<u8>,
    },
    /// Channel is open in both directions.
    Established {
        /// Handle.
        handle: ChannelHandle,
        /// Channel type from the `OPEN`.
        channel_type: Vec<u8>,
        /// Our local number.
        local_number: LocalNumber,
        /// Peer's number.
        peer_number: PeerNumber,
        /// Our advertised receive credit.
        local: Credit,
        /// Peer's advertised receive credit.
        peer: Credit,
        /// Peer's confirmation tail (empty when we accepted an incoming open).
        peer_type_specific: Vec<u8>,
    },
    /// Peer refused our outgoing open; `handle` is retired.
    Refused {
        /// Retired handle.
        handle: ChannelHandle,
        /// Reason code.
        reason_code: u32,
        /// Raw description (untrusted).
        description: Vec<u8>,
        /// Raw language tag (untrusted).
        language_tag: Vec<u8>,
    },
    /// Incoming open auto-refused because pending-incoming or active-channel
    /// limits were reached.
    IncomingRefusedByLimit {
        /// Peer's number.
        peer_number: PeerNumber,
        /// Requested type.
        channel_type: Vec<u8>,
    },
    /// Reply arrived for an outgoing open that was already cancelled. When
    /// [`LateReply::Confirmed`], `CHANNEL_CLOSE` has already been queued
    /// automatically without exposing a channel handle.
    LateReply {
        /// Cancelled local number.
        local_number: LocalNumber,
        /// Confirmation or refusal details.
        reply: LateReply,
    },
    /// Inbound `DATA` or `EXTENDED_DATA` was queued for `handle`.
    DataAvailable {
        /// Handle.
        handle: ChannelHandle,
        /// Stream (`Normal` or `Extended(code)`).
        stream: DataStream,
        /// Payload bytes added (`0` for an empty string message).
        len: usize,
    },
    /// `CHANNEL_WINDOW_ADJUST` raised the peer's send window from `0` to
    /// `peer_window`.
    WriteUnblocked {
        /// Handle.
        handle: ChannelHandle,
        /// Updated peer send window.
        peer_window: u32,
    },
    /// Peer requested `exec` on a `session` channel; call
    /// [`ConnectionEngine::accept_exec`] or [`ConnectionEngine::refuse_exec`].
    ExecRequested {
        /// Handle.
        handle: ChannelHandle,
        /// Token for the decision.
        request_id: PeerRequestId,
        /// Exact command bytes.
        command: Vec<u8>,
        /// Whether the peer requested a reply.
        want_reply: bool,
    },
    /// An unsupported or duplicate `CHANNEL_REQUEST` arrived and was handled
    /// locally (sending `CHANNEL_FAILURE` iff `want_reply` was `true`).
    UnsupportedRequest {
        /// Handle.
        handle: ChannelHandle,
        /// Request type name.
        request_type: Vec<u8>,
        /// Whether a `CHANNEL_FAILURE` reply was queued.
        replied_failure: bool,
    },
    /// Peer replied `CHANNEL_SUCCESS` or `CHANNEL_FAILURE` to our oldest
    /// unanswered `want_reply = true` request on `handle`.
    RequestReply {
        /// Handle.
        handle: ChannelHandle,
        /// Correlation token returned when the request was sent.
        request_id: LocalRequestId,
        /// Request category.
        kind: LocalRequestKind,
        /// `true` for `CHANNEL_SUCCESS`, `false` for `CHANNEL_FAILURE`.
        succeeded: bool,
    },
    /// Peer delivered `exit-status` or `exit-signal`. Distinct from request
    /// replies, `EOF` and `CLOSE`.
    ProcessExit {
        /// Handle.
        handle: ChannelHandle,
        /// Exit status or signal.
        exit: ProcessExit,
    },
    /// Peer sent `CHANNEL_EOF` (no further inbound data will arrive on
    /// `handle`; opposite-direction sends and control messages continue).
    PeerEof {
        /// Handle.
        handle: ChannelHandle,
    },
    /// Peer closed the channel while unread inbound bytes remain buffered;
    /// reciprocal `CHANNEL_CLOSE` was already queued, and [`Self::Closed`] will
    /// fire once [`ConnectionEngine::read_chunk`],
    /// [`ConnectionEngine::discard_data`] or [`ConnectionEngine::close`]
    /// finishes the remaining queue.
    PeerClosed {
        /// Handle.
        handle: ChannelHandle,
    },
    /// Two-way `CHANNEL_CLOSE` completed and `handle` is retired (surfaced at
    /// most once per established channel).
    Closed {
        /// Retired handle.
        handle: ChannelHandle,
        /// Observed process exit, or `None` if none arrived.
        exit: Option<ProcessExit>,
        /// Unread inbound payload bytes discarded on local `close`.
        discarded_recv_bytes: usize,
        /// Outgoing `want_reply` requests left unanswered at close.
        abandoned_local_requests: usize,
        /// Incoming `want_reply` requests left unanswered at close.
        abandoned_peer_requests: usize,
    },
    /// Underlying transport ended; `handle` is retired without close messages.
    TransportLost {
        /// Retired handle.
        handle: ChannelHandle,
        /// Phase at loss.
        phase: Phase,
        /// Observed process exit before loss, if any.
        exit: Option<ProcessExit>,
        /// Unread inbound payload bytes discarded on loss.
        discarded_recv_bytes: usize,
    },
}

/// Wire messages (`90`–`100`) queued by [`ConnectionEngine`] in transmission
/// order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelOutgoing {
    /// `SSH_MSG_CHANNEL_OPEN` (`90`).
    Open {
        /// Channel type.
        channel_type: Vec<u8>,
        /// Our local number.
        sender_channel: LocalNumber,
        /// Our advertised credit.
        local: Credit,
        /// Type-specific tail.
        type_specific: Vec<u8>,
    },
    /// `SSH_MSG_CHANNEL_OPEN_CONFIRMATION` (`91`).
    OpenConfirmation {
        /// Peer's number.
        recipient_channel: PeerNumber,
        /// Our local number.
        sender_channel: LocalNumber,
        /// Our advertised credit.
        local: Credit,
        /// Type-specific tail.
        type_specific: Vec<u8>,
    },
    /// `SSH_MSG_CHANNEL_OPEN_FAILURE` (`92`).
    OpenFailure {
        /// Peer's number.
        recipient_channel: PeerNumber,
        /// Failure reason code.
        reason_code: u32,
        /// Raw description.
        description: Vec<u8>,
        /// Raw language tag.
        language_tag: Vec<u8>,
    },
    /// `SSH_MSG_CHANNEL_WINDOW_ADJUST` (`93`).
    WindowAdjust {
        /// Peer's number.
        recipient_channel: PeerNumber,
        /// Credit increment (`> 0`).
        bytes_to_add: u32,
    },
    /// `SSH_MSG_CHANNEL_DATA` (`94`).
    Data {
        /// Peer's number.
        recipient_channel: PeerNumber,
        /// Payload bytes.
        data: Vec<u8>,
    },
    /// `SSH_MSG_CHANNEL_EXTENDED_DATA` (`95`).
    ExtendedData {
        /// Peer's number.
        recipient_channel: PeerNumber,
        /// Extended data type code (`1` = stderr).
        data_type_code: u32,
        /// Payload bytes.
        data: Vec<u8>,
    },
    /// `SSH_MSG_CHANNEL_EOF` (`96`).
    Eof {
        /// Peer's number.
        recipient_channel: PeerNumber,
    },
    /// `SSH_MSG_CHANNEL_CLOSE` (`97`).
    Close {
        /// Peer's number.
        recipient_channel: PeerNumber,
    },
    /// `SSH_MSG_CHANNEL_REQUEST` (`98`).
    Request {
        /// Peer's number.
        recipient_channel: PeerNumber,
        /// Request type name.
        request_type: Vec<u8>,
        /// Whether a reply is requested.
        want_reply: bool,
        /// Encoded type-specific request body.
        type_specific: Vec<u8>,
    },
    /// `SSH_MSG_CHANNEL_SUCCESS` (`99`).
    Success {
        /// Peer's number.
        recipient_channel: PeerNumber,
    },
    /// `SSH_MSG_CHANNEL_FAILURE` (`100`).
    Failure {
        /// Peer's number.
        recipient_channel: PeerNumber,
    },
}

impl From<opening::Outgoing> for ChannelOutgoing {
    fn from(value: opening::Outgoing) -> Self {
        match value {
            opening::Outgoing::Open {
                channel_type,
                sender_channel,
                local,
                type_specific,
            } => ChannelOutgoing::Open {
                channel_type,
                sender_channel,
                local,
                type_specific,
            },
            opening::Outgoing::OpenConfirmation {
                recipient_channel,
                sender_channel,
                local,
                type_specific,
            } => ChannelOutgoing::OpenConfirmation {
                recipient_channel,
                sender_channel,
                local,
                type_specific,
            },
            opening::Outgoing::OpenFailure {
                recipient_channel,
                reason_code,
                description,
                language_tag,
            } => ChannelOutgoing::OpenFailure {
                recipient_channel,
                reason_code,
                description,
                language_tag,
            },
        }
    }
}

impl ChannelOutgoing {
    /// Exact encoded payload byte length of this message.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            ChannelOutgoing::Open {
                channel_type,
                type_specific,
                ..
            } => 1 + 4 + channel_type.len() + 12 + type_specific.len(),
            ChannelOutgoing::OpenConfirmation { type_specific, .. } => 17 + type_specific.len(),
            ChannelOutgoing::OpenFailure {
                description,
                language_tag,
                ..
            } => 1 + 8 + 4 + description.len() + 4 + language_tag.len(),
            ChannelOutgoing::WindowAdjust { .. } => 9,
            ChannelOutgoing::Data { data, .. } => DATA_HEADER_LEN + data.len(),
            ChannelOutgoing::ExtendedData { data, .. } => EXTENDED_DATA_HEADER_LEN + data.len(),
            ChannelOutgoing::Eof { .. }
            | ChannelOutgoing::Close { .. }
            | ChannelOutgoing::Success { .. }
            | ChannelOutgoing::Failure { .. } => 5,
            ChannelOutgoing::Request {
                request_type,
                type_specific,
                ..
            } => 10 + request_type.len() + type_specific.len(),
        }
    }

    /// Encodes the message into `out` using `tatami_ssh_wire::channel` codecs.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        match self {
            ChannelOutgoing::Open {
                channel_type,
                sender_channel,
                local,
                type_specific,
            } => ChannelOpen {
                channel_type,
                sender_channel: sender_channel.0,
                initial_window_size: local.initial_window_size,
                maximum_packet_size: local.maximum_packet_size,
                type_specific,
            }
            .encode(out),
            ChannelOutgoing::OpenConfirmation {
                recipient_channel,
                sender_channel,
                local,
                type_specific,
            } => ChannelOpenConfirmation {
                recipient_channel: recipient_channel.0,
                sender_channel: sender_channel.0,
                initial_window_size: local.initial_window_size,
                maximum_packet_size: local.maximum_packet_size,
                type_specific,
            }
            .encode(out),
            ChannelOutgoing::OpenFailure {
                recipient_channel,
                reason_code,
                description,
                language_tag,
            } => ChannelOpenFailure {
                recipient_channel: recipient_channel.0,
                reason_code: *reason_code,
                description,
                language_tag,
            }
            .encode(out),
            ChannelOutgoing::WindowAdjust {
                recipient_channel,
                bytes_to_add,
            } => ChannelWindowAdjust {
                recipient_channel: recipient_channel.0,
                bytes_to_add: *bytes_to_add,
            }
            .encode(out),
            ChannelOutgoing::Data {
                recipient_channel,
                data,
            } => ChannelData {
                recipient_channel: recipient_channel.0,
                data,
            }
            .encode(out),
            ChannelOutgoing::ExtendedData {
                recipient_channel,
                data_type_code,
                data,
            } => ChannelExtendedData {
                recipient_channel: recipient_channel.0,
                data_type_code: *data_type_code,
                data,
            }
            .encode(out),
            ChannelOutgoing::Eof { recipient_channel } => ChannelEof {
                recipient_channel: recipient_channel.0,
            }
            .encode(out),
            ChannelOutgoing::Close { recipient_channel } => ChannelClose {
                recipient_channel: recipient_channel.0,
            }
            .encode(out),
            ChannelOutgoing::Request {
                recipient_channel,
                request_type,
                want_reply,
                type_specific,
            } => ChannelRequest {
                recipient_channel: recipient_channel.0,
                request_type,
                want_reply: *want_reply,
                type_specific,
            }
            .encode(out),
            ChannelOutgoing::Success { recipient_channel } => ChannelSuccess {
                recipient_channel: recipient_channel.0,
            }
            .encode(out),
            ChannelOutgoing::Failure { recipient_channel } => ChannelFailure {
                recipient_channel: recipient_channel.0,
            }
            .encode(out),
        }
    }
}

/// Protocol violations detected on inbound peer channel messages.
///
/// Violations leave engine counters and channel state untouched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelViolation {
    /// Opening-layer protocol violation.
    Opening(opening::Violation),
    /// Message `93`–`100` named an unallocated, retired or evicted channel.
    UnknownRecipient {
        /// `recipient channel` field.
        recipient: u32,
    },
    /// Message `93`–`100` named a local channel whose `OPEN` is still pending
    /// or was cancelled before confirmation.
    MessageBeforeConfirmation {
        /// `recipient channel` field.
        recipient: u32,
    },
    /// `WINDOW_ADJUST` overflowed `u32::MAX`.
    WindowOverflow {
        /// `recipient channel` field.
        recipient: u32,
        /// Overflow detail.
        overflow: WindowOverflow,
    },
    /// Inbound `DATA` or `EXTENDED_DATA` violated `maximum_packet_size` or
    /// remaining advertised receive window.
    InboundWindow {
        /// `recipient channel` field.
        recipient: u32,
        /// Window or packet-size violation.
        violation: InboundWindowViolation,
    },
    /// Inbound `DATA` or `EXTENDED_DATA` exceeded local byte or message queue
    /// caps (including empty-message flooding).
    ReceiveQueueFull {
        /// `recipient channel` field.
        recipient: u32,
    },
    /// `DATA` or `EXTENDED_DATA` arrived after the peer already sent
    /// `CHANNEL_EOF`.
    DataAfterEof {
        /// `recipient channel` field.
        recipient: u32,
    },
    /// Peer sent a second `CHANNEL_EOF` on the same channel.
    DuplicateEof {
        /// `recipient channel` field.
        recipient: u32,
    },
    /// Known `CHANNEL_REQUEST` (`exec`, `exit-status`, `exit-signal`) had a
    /// malformed type-specific body.
    MalformedRequest {
        /// `recipient channel` field.
        recipient: u32,
        /// Wire decode error.
        error: MessageError,
    },
    /// `exit-status` or `exit-signal` violated RFC 4254 §6.10 (`want_reply` set,
    /// sent on a non-`session` channel, or sent more than once).
    InvalidExitRequest {
        /// `recipient channel` field.
        recipient: u32,
    },
    /// Peer exceeded the unanswered `want_reply = true` request limit.
    TooManyPendingPeerRequests {
        /// `recipient channel` field.
        recipient: u32,
    },
    /// `CHANNEL_SUCCESS` or `CHANNEL_FAILURE` arrived with no matching
    /// outgoing `want_reply = true` request pending on that channel.
    UnexpectedRequestReply {
        /// `recipient channel` field.
        recipient: u32,
    },
}

impl fmt::Display for ChannelViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChannelViolation::Opening(v) => Display::fmt(v, f),
            ChannelViolation::UnknownRecipient { recipient } => {
                write!(f, "channel message for unknown recipient {recipient}")
            }
            ChannelViolation::MessageBeforeConfirmation { recipient } => write!(
                f,
                "channel message for unconfirmed outgoing channel {recipient}"
            ),
            ChannelViolation::WindowOverflow {
                recipient,
                overflow,
            } => write!(f, "channel {recipient}: {overflow}"),
            ChannelViolation::InboundWindow {
                recipient,
                violation,
            } => write!(f, "channel {recipient}: {violation}"),
            ChannelViolation::ReceiveQueueFull { recipient } => {
                write!(
                    f,
                    "channel {recipient}: inbound receive queue limit exceeded"
                )
            }
            ChannelViolation::DataAfterEof { recipient } => {
                write!(f, "channel {recipient}: data received after CHANNEL_EOF")
            }
            ChannelViolation::DuplicateEof { recipient } => {
                write!(f, "channel {recipient}: duplicate CHANNEL_EOF")
            }
            ChannelViolation::MalformedRequest { recipient, error } => {
                write!(f, "channel {recipient}: malformed request body: {error}")
            }
            ChannelViolation::InvalidExitRequest { recipient } => write!(
                f,
                "channel {recipient}: invalid or duplicate exit-status/exit-signal request"
            ),
            ChannelViolation::TooManyPendingPeerRequests { recipient } => write!(
                f,
                "channel {recipient}: too many unanswered peer channel requests"
            ),
            ChannelViolation::UnexpectedRequestReply { recipient } => write!(
                f,
                "channel {recipient}: unexpected CHANNEL_SUCCESS/CHANNEL_FAILURE"
            ),
        }
    }
}

use core::fmt::Display;
impl core::error::Error for ChannelViolation {}

/// Error returned by [`ConnectionEngine::handle_payload`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboundError {
    /// Payload failed syntactic decoding or was not a channel message
    /// (`90`–`100`).
    Wire(MessageError),
    /// Decoded channel message violated RFC 4254 or local resource caps.
    Violation(ChannelViolation),
}

impl fmt::Display for InboundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InboundError::Wire(e) => write!(f, "invalid channel message: {e}"),
            InboundError::Violation(v) => Display::fmt(v, f),
        }
    }
}

impl core::error::Error for InboundError {}

/// Application command error on an existing [`ChannelHandle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelError {
    /// Handle never existed or has been retired.
    Stale,
    /// Acceptance ran out of local channel numbers and auto-refused the open.
    NumbersExhausted,
    /// Channel is still in an opening phase rather than established (or vice
    /// versa for `cancel`/`accept`/`refuse`).
    WrongPhase {
        /// Actual phase.
        actual: Phase,
    },
    /// Operation is valid only on `"session"` channels.
    NotSessionChannel,
    /// Local `CHANNEL_EOF` has already been sent on this channel.
    EofSent,
    /// Channel is already closing or closed on the wire.
    Closing,
    /// Peer `maximum_packet_size` is `0` or `max_frame_payload` cannot fit the
    /// channel data header.
    UnusablePacketLimit,
    /// Outgoing `want_reply = true` request limit reached.
    TooManyPendingRequests,
    /// An `exec` request is already pending or started on this channel.
    ExecAlreadyActive,
    /// Exit notification (`exit-status` / `exit-signal`) was already sent.
    ExitAlreadySent,
    /// `PeerRequestId` does not match an awaiting incoming `exec` on this
    /// channel.
    UnknownRequest,
}

impl From<opening::HandleError> for ChannelError {
    fn from(value: opening::HandleError) -> Self {
        match value {
            opening::HandleError::Stale => ChannelError::Stale,
            opening::HandleError::NumbersExhausted => ChannelError::NumbersExhausted,
            opening::HandleError::WrongPhase { actual } => ChannelError::WrongPhase { actual },
        }
    }
}

impl fmt::Display for ChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChannelError::Stale => f.write_str("stale channel handle"),
            ChannelError::NumbersExhausted => f.write_str("local channel numbers exhausted"),
            ChannelError::WrongPhase { actual } => write!(f, "channel is {actual:?}"),
            ChannelError::NotSessionChannel => f.write_str("not a session channel"),
            ChannelError::EofSent => f.write_str("local CHANNEL_EOF already sent"),
            ChannelError::Closing => f.write_str("channel is closing or closed"),
            ChannelError::UnusablePacketLimit => {
                f.write_str("packet or frame limit cannot carry channel data")
            }
            ChannelError::TooManyPendingRequests => {
                f.write_str("too many unanswered outgoing channel requests")
            }
            ChannelError::ExecAlreadyActive => {
                f.write_str("exec already pending or started on this session channel")
            }
            ChannelError::ExitAlreadySent => {
                f.write_str("exit notification already sent on this session channel")
            }
            ChannelError::UnknownRequest => {
                f.write_str("unknown or already-resolved peer request id")
            }
        }
    }
}

impl core::error::Error for ChannelError {}

/// Minimum consumed prefix before an un-appended [`RecvEntry`] compacts during
/// incremental reads, keeping single-byte reads `O(1)` amortized.
const COMPACT_MIN_PREFIX: usize = 64;

#[derive(Clone, Debug)]
struct RecvEntry {
    stream: DataStream,
    bytes: Vec<u8>,
    offset: usize,
}

impl RecvEntry {
    fn new(stream: DataStream, data: &[u8]) -> Self {
        let mut bytes = Vec::new();
        bytes.reserve_exact(data.len());
        bytes.extend_from_slice(data);
        RecvEntry {
            stream,
            bytes,
            offset: 0,
        }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn compact(&mut self) {
        if self.offset == 0 {
            return;
        }
        let rem = self.remaining();
        if rem == 0 {
            self.bytes.clear();
        } else {
            self.bytes.copy_within(self.offset.., 0);
            self.bytes.truncate(rem);
        }
        self.offset = 0;
    }

    /// Advances `offset` by `taken` without shifting on every byte; compacts
    /// once at least half the buffer (and at least [`COMPACT_MIN_PREFIX`]
    /// bytes) has been consumed, shrinking excess heap capacity.
    fn advance(&mut self, taken: usize, max_chan_bytes: usize) {
        self.offset += taken;
        let rem = self.remaining();
        if self.offset >= rem && self.offset >= COMPACT_MIN_PREFIX {
            self.compact();
            let keep = (rem * 2)
                .max(COMPACT_MIN_PREFIX)
                .min(max_chan_bytes.max(rem));
            if self.bytes.capacity() > keep * 2 {
                self.bytes.shrink_to(keep);
            }
        }
    }

    /// Appends `data`, reclaiming any consumed prefix first whenever appending
    /// would exceed `max_chan_bytes`, current capacity or `remaining()`, and
    /// capping allocation growth at `max_chan_bytes`.
    fn append(&mut self, data: &[u8], max_chan_bytes: usize) {
        let rem = self.remaining();
        let cap_bound = max_chan_bytes.max(rem + data.len());
        if self.offset > 0
            && (self.bytes.len() + data.len() > self.bytes.capacity()
                || self.bytes.len() + data.len() > cap_bound
                || self.offset >= rem)
        {
            self.compact();
        }
        let needed = self.bytes.len() + data.len();
        if self.bytes.capacity() < needed {
            let target = needed
                .checked_next_power_of_two()
                .unwrap_or(needed)
                .min(cap_bound);
            self.bytes.reserve_exact(target - self.bytes.len());
        }
        self.bytes.extend_from_slice(data);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalExecState {
    Idle,
    PendingReply(LocalRequestId),
    Started,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerExecState {
    Idle,
    AwaitingDecision { id: PeerRequestId, want_reply: bool },
    Started,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerReplySlot {
    AwaitingApp(PeerRequestId),
    Ready(bool),
}

#[derive(Clone, Debug)]
struct PendingLocalReply {
    id: LocalRequestId,
    kind: LocalRequestKind,
}

#[derive(Clone, Debug)]
struct LiveChannel {
    channel_type: Vec<u8>,
    local_number: LocalNumber,
    peer_number: PeerNumber,
    send_window: SendWindow,
    recv_window: RecvWindow,
    recv_queue: VecDeque<RecvEntry>,
    queued_recv_bytes: usize,
    queued_recv_messages: usize,
    queued_send_bytes: usize,
    queued_send_messages: usize,
    discarded_recv_bytes: usize,
    pending_local_replies: VecDeque<PendingLocalReply>,
    peer_reply_queue: VecDeque<PeerReplySlot>,
    local_exec: LocalExecState,
    peer_exec: PeerExecState,
    local_exit_sent: bool,
    process_exit: Option<ProcessExit>,
    local_eof_sent: bool,
    peer_eof: bool,
    local_close_sent: bool,
    peer_closed: bool,
    wire_closed: bool,
}

impl LiveChannel {
    fn is_session(&self) -> bool {
        self.channel_type == b"session"
    }

    fn unanswered_peer_requests(&self) -> usize {
        self.peer_reply_queue.len()
    }
}

/// Cancelled outgoing open that the peer later confirmed; awaiting the peer's
/// reciprocal `CHANNEL_CLOSE`.
#[derive(Clone, Debug)]
struct LateClosing {
    local_number: LocalNumber,
    peer_number: PeerNumber,
    send_window: SendWindow,
    recv_window: RecvWindow,
    peer_eof: bool,
}

#[derive(Clone, Debug)]
struct QueuedOutgoing {
    origin: Option<ChannelHandle>,
    data_bytes: usize,
    is_data_msg: bool,
    msg: ChannelOutgoing,
}

/// Transport-independent SSH connection and channel engine.
#[derive(Clone, Debug)]
pub struct ConnectionEngine {
    limits: ConnectionLimits,
    opening: OpeningEngine,
    channels: Vec<Option<LiveChannel>>,
    closing_late: Vec<LateClosing>,
    outgoing: VecDeque<QueuedOutgoing>,
    events: VecDeque<ConnectionEvent>,
    total_recv_bytes: usize,
    total_recv_messages: usize,
    total_send_bytes: usize,
    total_send_messages: usize,
    total_pending_local_requests: usize,
    total_pending_peer_requests: usize,
    next_local_req_id: u64,
    next_peer_req_id: u64,
}

impl ConnectionEngine {
    /// Creates an empty engine with `limits`.
    #[must_use]
    pub fn new(limits: ConnectionLimits) -> Self {
        ConnectionEngine {
            opening: OpeningEngine::new(limits.opening),
            limits,
            channels: Vec::new(),
            closing_late: Vec::new(),
            outgoing: VecDeque::new(),
            events: VecDeque::new(),
            total_recv_bytes: 0,
            total_recv_messages: 0,
            total_send_bytes: 0,
            total_send_messages: 0,
            total_pending_local_requests: 0,
            total_pending_peer_requests: 0,
            next_local_req_id: 1,
            next_peer_req_id: 1,
        }
    }

    /// Configured limits.
    #[must_use]
    pub const fn limits(&self) -> &ConnectionLimits {
        &self.limits
    }

    /// Channels holding a handle slot (pending or established, including
    /// peer-closed channels with unread buffered bytes).
    #[must_use]
    pub const fn live_channels(&self) -> usize {
        self.opening.live_channels()
    }

    /// Late-confirmed cancelled opens awaiting the peer's reciprocal `CLOSE`.
    #[must_use]
    pub fn closing_late_channels(&self) -> usize {
        self.closing_late.len()
    }

    /// Active channel load (`live_channels() + closing_late_channels()`).
    #[must_use]
    pub fn active_channel_slots(&self) -> usize {
        self.opening.live_channels() + self.closing_late.len()
    }

    /// Outgoing opens awaiting peer reply.
    #[must_use]
    pub const fn pending_outgoing(&self) -> usize {
        self.opening.pending_outgoing()
    }

    /// Incoming opens awaiting application decision.
    #[must_use]
    pub const fn pending_incoming(&self) -> usize {
        self.opening.pending_incoming()
    }

    /// Unconsumed inbound payload bytes across all channels.
    #[must_use]
    pub const fn total_recv_bytes(&self) -> usize {
        self.total_recv_bytes
    }

    /// Unconsumed inbound data messages across all channels.
    #[must_use]
    pub const fn total_recv_messages(&self) -> usize {
        self.total_recv_messages
    }

    /// Unsent outbound data payload bytes queued across all channels.
    #[must_use]
    pub const fn total_send_bytes(&self) -> usize {
        self.total_send_bytes
    }

    /// Unsent outbound data messages queued across all channels.
    #[must_use]
    pub const fn total_send_messages(&self) -> usize {
        self.total_send_messages
    }

    /// Total unanswered outgoing `want_reply = true` requests.
    #[must_use]
    pub const fn total_pending_local_requests(&self) -> usize {
        self.total_pending_local_requests
    }

    /// Total unanswered incoming `want_reply = true` requests.
    #[must_use]
    pub const fn total_pending_peer_requests(&self) -> usize {
        self.total_pending_peer_requests
    }

    /// Phase of `handle`, if live.
    #[must_use]
    pub fn phase(&self, handle: ChannelHandle) -> Option<Phase> {
        self.opening.phase(handle)
    }

    /// Remaining peer send window for `handle`, if established.
    #[must_use]
    pub fn peer_window(&self, handle: ChannelHandle) -> Option<u32> {
        self.live(handle).map(|c| c.send_window.available())
    }

    /// Remaining local receive window advertised for `handle`, if established.
    #[must_use]
    pub fn local_window(&self, handle: ChannelHandle) -> Option<u32> {
        self.live(handle).map(|c| c.recv_window.available())
    }

    /// Unconsumed inbound payload bytes buffered on `handle`, if established.
    #[must_use]
    pub fn recv_queued_bytes(&self, handle: ChannelHandle) -> Option<usize> {
        self.live(handle).map(|c| c.queued_recv_bytes)
    }

    /// Observed remote process exit on `handle`, if established and received.
    #[must_use]
    pub fn process_exit(&self, handle: ChannelHandle) -> Option<&ProcessExit> {
        self.live(handle).and_then(|c| c.process_exit.as_ref())
    }

    /// Pops the next application event in causal order.
    pub fn poll_event(&mut self) -> Option<ConnectionEvent> {
        self.events.pop_front()
    }

    /// Inspects the front outgoing wire message without removing it.
    #[must_use]
    pub fn peek_outgoing(&self) -> Option<&ChannelOutgoing> {
        self.outgoing.front().map(|q| &q.msg)
    }

    /// Encodes the front outgoing wire message into `out` without removing it.
    ///
    /// If `out` is too small (`Err(EncodeError::InsufficientCapacity { .. })`)
    /// or the binding cannot flush yet, the unsent intent remains intact at the
    /// front of the queue without re-charging any SSH window. Call
    /// [`Self::pop_outgoing`] once the encoded bytes have been committed.
    pub fn encode_outgoing(&self, out: &mut [u8]) -> Result<Option<usize>, EncodeError> {
        match self.peek_outgoing() {
            Some(msg) => msg.encode(out).map(Some),
            None => Ok(None),
        }
    }

    /// Removes and returns the front outgoing wire message, releasing its
    /// outbound data-queue accounting.
    pub fn pop_outgoing(&mut self) -> Option<ChannelOutgoing> {
        let item = self.outgoing.pop_front()?;
        if item.is_data_msg {
            self.total_send_bytes -= item.data_bytes;
            self.total_send_messages -= 1;
            if let Some(handle) = item.origin {
                if let Some(ch) = self.live_mut(handle) {
                    ch.queued_send_bytes -= item.data_bytes;
                    ch.queued_send_messages -= 1;
                }
            }
        }
        Some(item.msg)
    }

    /// Alias for [`Self::pop_outgoing`], matching [`OpeningEngine::next_outgoing`].
    pub fn next_outgoing(&mut self) -> Option<ChannelOutgoing> {
        self.pop_outgoing()
    }

    // ----- opening lifecycle commands ---------------------------------------

    /// Opens an outgoing channel.
    pub fn open(&mut self, params: OpenParams) -> Result<ChannelHandle, OpenError> {
        if self.opening.pending_outgoing() >= self.limits.opening.max_pending_outgoing {
            return Err(OpenError::TooManyPendingOutgoing);
        }
        if self.active_channel_slots() >= self.limits.opening.max_channels {
            return Err(OpenError::TooManyChannels);
        }
        let handle = self.opening.open(params)?;
        self.pull_opening_outgoing();
        Ok(handle)
    }

    /// Cancels a pending outgoing open.
    pub fn cancel(&mut self, handle: ChannelHandle) -> Result<(), ChannelError> {
        self.opening.cancel(handle)?;
        Ok(())
    }

    /// Accepts a pending incoming open, transferring negotiated parameters into
    /// the live channel state once and emitting [`ConnectionEvent::Established`].
    pub fn accept(
        &mut self,
        handle: ChannelHandle,
        params: AcceptParams,
    ) -> Result<(), ChannelError> {
        let ev = match self.opening.accept(handle, params) {
            Ok(ev) => ev,
            Err(e) => {
                self.pull_opening_outgoing();
                return Err(e.into());
            }
        };
        self.pull_opening_outgoing();
        self.ingest_opening_event(ev);
        Ok(())
    }

    /// Refuses a pending incoming open with `CHANNEL_OPEN_FAILURE`.
    pub fn refuse(
        &mut self,
        handle: ChannelHandle,
        reason_code: u32,
        description: Vec<u8>,
    ) -> Result<(), ChannelError> {
        self.opening.refuse(handle, reason_code, description)?;
        self.pull_opening_outgoing();
        Ok(())
    }

    // ----- established channel data, requests, EOF and close ----------------

    /// Accepts a bounded prefix of `data` on `stream`, packetizing against
    /// `peer.maximum_packet_size`, `max_frame_payload` (accounting for the
    /// 9-byte `DATA` or 13-byte `EXTENDED_DATA` header) and remaining peer
    /// window, and charging `peer_window` once upon acceptance.
    ///
    /// Returns the accepted byte count (`0` when backpressured by zero peer
    /// window or outbound data-queue limits, or when `data` is empty). Callers
    /// retry later with `&data[accepted..]`.
    pub fn write_data(
        &mut self,
        handle: ChannelHandle,
        stream: DataStream,
        data: &[u8],
    ) -> Result<usize, ChannelError> {
        let max_frame = self.limits.max_frame_payload;
        let max_chan_bytes = self.limits.max_channel_send_bytes;
        let max_tot_bytes = self.limits.max_total_send_bytes;
        let max_chan_msgs = self.limits.max_channel_send_messages;
        let max_tot_msgs = self.limits.max_total_send_messages;

        let peer_number = {
            let ch = self.require_live_mut(handle)?;
            if ch.local_close_sent || ch.wire_closed {
                return Err(ChannelError::Closing);
            }
            if ch.local_eof_sent {
                return Err(ChannelError::EofSent);
            }
            if !ch.send_window.can_frame(stream, max_frame) {
                return Err(ChannelError::UnusablePacketLimit);
            }
            if data.is_empty() {
                return Ok(0);
            }
            ch.peer_number
        };

        let mut accepted = 0usize;
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        {
            let mut tot_bytes = self.total_send_bytes;
            let mut tot_msgs = self.total_send_messages;
            let ch = self.live_mut(handle).expect("checked above");
            while accepted < data.len() {
                if ch.queued_send_messages >= max_chan_msgs || tot_msgs >= max_tot_msgs {
                    break;
                }
                let win_chunk = ch.send_window.max_chunk(stream, max_frame);
                let chan_room = max_chan_bytes.saturating_sub(ch.queued_send_bytes);
                let tot_room = max_tot_bytes.saturating_sub(tot_bytes);
                let take = (data.len() - accepted)
                    .min(win_chunk)
                    .min(chan_room)
                    .min(tot_room);
                if take == 0 {
                    break;
                }
                ch.send_window.debit(take as u32);
                ch.queued_send_bytes += take;
                ch.queued_send_messages += 1;
                tot_bytes += take;
                tot_msgs += 1;
                chunks.push(data[accepted..accepted + take].to_vec());
                accepted += take;
            }
            self.total_send_bytes = tot_bytes;
            self.total_send_messages = tot_msgs;
        }

        for chunk in chunks {
            let len = chunk.len();
            let msg = match stream {
                DataStream::Normal => ChannelOutgoing::Data {
                    recipient_channel: peer_number,
                    data: chunk,
                },
                DataStream::Extended(data_type_code) => ChannelOutgoing::ExtendedData {
                    recipient_channel: peer_number,
                    data_type_code,
                    data: chunk,
                },
            };
            self.outgoing.push_back(QueuedOutgoing {
                origin: Some(handle),
                data_bytes: len,
                is_data_msg: true,
                msg,
            });
        }
        Ok(accepted)
    }

    /// Consumes up to `max_bytes` from the front of `handle`'s inbound queue,
    /// replenishing receive credit (`CHANNEL_WINDOW_ADJUST`) only for bytes
    /// actually consumed while the channel remains open for inbound data.
    pub fn read_chunk(
        &mut self,
        handle: ChannelHandle,
        max_bytes: usize,
    ) -> Result<ReadChunk, ChannelError> {
        self.require_live(handle)?;
        if max_bytes == 0 {
            return Ok(ReadChunk::Empty);
        }
        let max_chan_bytes = self.limits.max_channel_recv_bytes;
        let (result, consumed, popped_msg, bytes_taken, peer_number, can_grant, should_retire) = {
            let ch = self.live_mut(handle).expect("checked above");
            match ch.recv_queue.front_mut() {
                None => {
                    let res = if ch.peer_eof || ch.peer_closed {
                        ReadChunk::Eof
                    } else {
                        ReadChunk::Empty
                    };
                    return Ok(res);
                }
                Some(front) => {
                    let stream = front.stream;
                    let avail = front.remaining();
                    let (bytes, popped) = if avail == 0 {
                        (Vec::new(), true)
                    } else if avail <= max_bytes {
                        (front.bytes[front.offset..].to_vec(), true)
                    } else {
                        let slice = front.bytes[front.offset..front.offset + max_bytes].to_vec();
                        front.advance(max_bytes, max_chan_bytes);
                        (slice, false)
                    };
                    let consumed = bytes.len();
                    if popped {
                        ch.recv_queue.pop_front();
                        ch.queued_recv_messages -= 1;
                    }
                    ch.queued_recv_bytes -= consumed;
                    let can_grant = !ch.local_close_sent && !ch.wire_closed && !ch.peer_eof;
                    let grant = if can_grant {
                        ch.recv_window.replenish(consumed as u32)
                    } else {
                        0
                    };
                    let should_retire = ch.wire_closed && ch.recv_queue.is_empty();
                    (
                        ReadChunk::Data { stream, bytes },
                        grant,
                        popped,
                        consumed,
                        ch.peer_number,
                        can_grant && grant > 0,
                        should_retire,
                    )
                }
            }
        };
        if popped_msg {
            self.total_recv_messages -= 1;
        }
        self.total_recv_bytes -= bytes_taken;
        if can_grant {
            self.push_or_coalesce_window_adjust(handle, peer_number, consumed);
        }
        if should_retire {
            self.finish_retirement(handle);
        }
        Ok(result)
    }

    /// Deliberately discards up to `max_bytes` from `handle`'s inbound queue,
    /// granting corresponding receive credit (`CHANNEL_WINDOW_ADJUST`) if the
    /// inbound direction is still open. Returns the number of payload bytes
    /// discarded.
    pub fn discard_data(
        &mut self,
        handle: ChannelHandle,
        max_bytes: usize,
    ) -> Result<usize, ChannelError> {
        self.require_live(handle)?;
        let max_chan_bytes = self.limits.max_channel_recv_bytes;
        let (discarded, popped_msgs, grant, peer_number, should_retire) = {
            let ch = self.live_mut(handle).expect("checked above");
            let mut left = max_bytes;
            let mut discarded = 0usize;
            let mut popped_msgs = 0usize;
            while let Some(front) = ch.recv_queue.front_mut() {
                let avail = front.remaining();
                if avail == 0 {
                    ch.recv_queue.pop_front();
                    ch.queued_recv_messages -= 1;
                    popped_msgs += 1;
                    continue;
                }
                if left == 0 {
                    break;
                }
                if avail <= left {
                    left -= avail;
                    discarded += avail;
                    ch.recv_queue.pop_front();
                    ch.queued_recv_messages -= 1;
                    popped_msgs += 1;
                } else {
                    front.advance(left, max_chan_bytes);
                    discarded += left;
                    left = 0;
                }
            }
            ch.queued_recv_bytes -= discarded;
            let can_grant = !ch.local_close_sent && !ch.wire_closed && !ch.peer_eof;
            let grant = if can_grant {
                ch.recv_window.replenish(discarded as u32)
            } else {
                0
            };
            let should_retire = ch.wire_closed && ch.recv_queue.is_empty();
            (discarded, popped_msgs, grant, ch.peer_number, should_retire)
        };
        self.total_recv_messages -= popped_msgs;
        self.total_recv_bytes -= discarded;
        if grant > 0 {
            self.push_or_coalesce_window_adjust(handle, peer_number, grant);
        }
        if should_retire {
            self.finish_retirement(handle);
        }
        Ok(discarded)
    }

    /// Sends an `exec` request on an established `session` channel.
    ///
    /// Prevents a second `exec` start once one is pending or accepted. Returns
    /// `Some(LocalRequestId)` iff `want_reply` is `true`.
    pub fn send_exec(
        &mut self,
        handle: ChannelHandle,
        command: &[u8],
        want_reply: bool,
    ) -> Result<Option<LocalRequestId>, ChannelError> {
        let max_chan_reqs = self.limits.max_channel_pending_requests;
        let max_tot_reqs = self.limits.max_total_pending_requests;
        let total_reqs = self.total_pending_local_requests;
        let next_id = LocalRequestId(self.next_local_req_id);

        let peer_number = {
            let ch = self.require_live_mut(handle)?;
            if ch.local_close_sent || ch.wire_closed {
                return Err(ChannelError::Closing);
            }
            if !ch.is_session() {
                return Err(ChannelError::NotSessionChannel);
            }
            if ch.local_exec != LocalExecState::Idle {
                return Err(ChannelError::ExecAlreadyActive);
            }
            if want_reply
                && (ch.pending_local_replies.len() >= max_chan_reqs || total_reqs >= max_tot_reqs)
            {
                return Err(ChannelError::TooManyPendingRequests);
            }
            if want_reply {
                ch.local_exec = LocalExecState::PendingReply(next_id);
                ch.pending_local_replies.push_back(PendingLocalReply {
                    id: next_id,
                    kind: LocalRequestKind::Exec,
                });
            } else {
                ch.local_exec = LocalExecState::Started;
            }
            ch.peer_number
        };

        let mut body = alloc::vec![0u8; 4 + command.len()];
        let n = ExecRequest { command }
            .encode_body(&mut body)
            .expect("exact body buffer");
        debug_assert_eq!(n, body.len());

        let token = if want_reply {
            self.next_local_req_id += 1;
            self.total_pending_local_requests += 1;
            Some(next_id)
        } else {
            None
        };
        self.push_control_outgoing(ChannelOutgoing::Request {
            recipient_channel: peer_number,
            request_type: b"exec".to_vec(),
            want_reply,
            type_specific: body,
        });
        Ok(token)
    }

    /// Sends an arbitrary custom `CHANNEL_REQUEST` (`request_type` must not be
    /// `exec`, `exit-status` or `exit-signal`, which have typed methods).
    pub fn send_custom_request(
        &mut self,
        handle: ChannelHandle,
        request_type: &[u8],
        type_specific: &[u8],
        want_reply: bool,
    ) -> Result<Option<LocalRequestId>, ChannelError> {
        if matches!(request_type, b"exec" | b"exit-status" | b"exit-signal") {
            return Err(ChannelError::UnknownRequest);
        }
        let max_chan_reqs = self.limits.max_channel_pending_requests;
        let max_tot_reqs = self.limits.max_total_pending_requests;
        let total_reqs = self.total_pending_local_requests;
        let next_id = LocalRequestId(self.next_local_req_id);

        let peer_number = {
            let ch = self.require_live_mut(handle)?;
            if ch.local_close_sent || ch.wire_closed {
                return Err(ChannelError::Closing);
            }
            if want_reply
                && (ch.pending_local_replies.len() >= max_chan_reqs || total_reqs >= max_tot_reqs)
            {
                return Err(ChannelError::TooManyPendingRequests);
            }
            if want_reply {
                ch.pending_local_replies.push_back(PendingLocalReply {
                    id: next_id,
                    kind: LocalRequestKind::Custom(request_type.to_vec()),
                });
            }
            ch.peer_number
        };
        let token = if want_reply {
            self.next_local_req_id += 1;
            self.total_pending_local_requests += 1;
            Some(next_id)
        } else {
            None
        };
        self.push_control_outgoing(ChannelOutgoing::Request {
            recipient_channel: peer_number,
            request_type: request_type.to_vec(),
            want_reply,
            type_specific: type_specific.to_vec(),
        });
        Ok(token)
    }

    /// Accepts an incoming `exec` request identified by `request_id`, marking
    /// `exec` started on `handle` (preventing any second start) and queuing
    /// `CHANNEL_SUCCESS` in FIFO reply order when `want_reply` was requested.
    pub fn accept_exec(
        &mut self,
        handle: ChannelHandle,
        request_id: PeerRequestId,
    ) -> Result<(), ChannelError> {
        self.resolve_peer_exec(handle, request_id, true)
    }

    /// Refuses an incoming `exec` request identified by `request_id`, leaving
    /// no command started and queuing `CHANNEL_FAILURE` in FIFO reply order
    /// when `want_reply` was requested.
    pub fn refuse_exec(
        &mut self,
        handle: ChannelHandle,
        request_id: PeerRequestId,
    ) -> Result<(), ChannelError> {
        self.resolve_peer_exec(handle, request_id, false)
    }

    fn resolve_peer_exec(
        &mut self,
        handle: ChannelHandle,
        request_id: PeerRequestId,
        accept: bool,
    ) -> Result<(), ChannelError> {
        let to_send = {
            let ch = self.require_live_mut(handle)?;
            if ch.local_close_sent || ch.wire_closed {
                return Err(ChannelError::Closing);
            }
            let PeerExecState::AwaitingDecision { id, want_reply } = ch.peer_exec else {
                return Err(ChannelError::UnknownRequest);
            };
            if id != request_id {
                return Err(ChannelError::UnknownRequest);
            }
            ch.peer_exec = if accept {
                PeerExecState::Started
            } else {
                PeerExecState::Idle
            };
            let mut ready = Vec::new();
            if want_reply {
                for slot in &mut ch.peer_reply_queue {
                    if *slot == PeerReplySlot::AwaitingApp(request_id) {
                        *slot = PeerReplySlot::Ready(accept);
                        break;
                    }
                }
                while let Some(PeerReplySlot::Ready(ok)) = ch.peer_reply_queue.front().copied() {
                    ch.peer_reply_queue.pop_front();
                    ready.push((ch.peer_number, ok));
                }
            }
            ready
        };
        self.total_pending_peer_requests -= to_send.len();
        for (peer_number, ok) in to_send {
            self.push_control_outgoing(if ok {
                ChannelOutgoing::Success {
                    recipient_channel: peer_number,
                }
            } else {
                ChannelOutgoing::Failure {
                    recipient_channel: peer_number,
                }
            });
        }
        Ok(())
    }

    /// Sends `exit-status` (`want_reply = false`, RFC 4254 §6.10) on an
    /// established `session` channel.
    pub fn send_exit_status(
        &mut self,
        handle: ChannelHandle,
        exit_status: u32,
    ) -> Result<(), ChannelError> {
        let peer_number = {
            let ch = self.require_live_mut(handle)?;
            if ch.local_close_sent || ch.wire_closed {
                return Err(ChannelError::Closing);
            }
            if !ch.is_session() {
                return Err(ChannelError::NotSessionChannel);
            }
            if ch.local_exit_sent {
                return Err(ChannelError::ExitAlreadySent);
            }
            ch.local_exit_sent = true;
            ch.peer_number
        };
        let mut body = [0u8; 4];
        ExitStatus { exit_status }
            .encode_body(&mut body)
            .expect("4-byte exit-status");
        self.push_control_outgoing(ChannelOutgoing::Request {
            recipient_channel: peer_number,
            request_type: b"exit-status".to_vec(),
            want_reply: false,
            type_specific: body.to_vec(),
        });
        Ok(())
    }

    /// Sends `exit-signal` (`want_reply = false`, RFC 4254 §6.10) on an
    /// established `session` channel.
    pub fn send_exit_signal(
        &mut self,
        handle: ChannelHandle,
        signal_name: &[u8],
        core_dumped: bool,
        error_message: &[u8],
        language_tag: &[u8],
    ) -> Result<(), ChannelError> {
        let peer_number = {
            let ch = self.require_live_mut(handle)?;
            if ch.local_close_sent || ch.wire_closed {
                return Err(ChannelError::Closing);
            }
            if !ch.is_session() {
                return Err(ChannelError::NotSessionChannel);
            }
            if ch.local_exit_sent {
                return Err(ChannelError::ExitAlreadySent);
            }
            ch.local_exit_sent = true;
            ch.peer_number
        };
        let cap = 4 + signal_name.len() + 1 + 4 + error_message.len() + 4 + language_tag.len();
        let mut body = alloc::vec![0u8; cap];
        let n = ExitSignal {
            signal_name,
            core_dumped,
            error_message,
            language_tag,
        }
        .encode_body(&mut body)
        .expect("exact exit-signal buffer");
        debug_assert_eq!(n, cap);
        self.push_control_outgoing(ChannelOutgoing::Request {
            recipient_channel: peer_number,
            request_type: b"exit-signal".to_vec(),
            want_reply: false,
            type_specific: body,
        });
        Ok(())
    }

    /// Queues `CHANNEL_EOF` in our sending direction behind all previously
    /// accepted outbound data. Opposite-direction data and control messages
    /// continue normally, even at zero SSH window.
    pub fn send_eof(&mut self, handle: ChannelHandle) -> Result<(), ChannelError> {
        let peer_number = {
            let ch = self.require_live_mut(handle)?;
            if ch.local_close_sent || ch.wire_closed {
                return Err(ChannelError::Closing);
            }
            if ch.local_eof_sent {
                return Err(ChannelError::EofSent);
            }
            ch.local_eof_sent = true;
            ch.peer_number
        };
        self.push_control_outgoing(ChannelOutgoing::Eof {
            recipient_channel: peer_number,
        });
        Ok(())
    }

    /// Initiates local channel close (or finishes retirement of a peer-closed
    /// channel with unread buffered bytes).
    ///
    /// Discards any unread inbound bytes on `handle` (reporting them in
    /// [`ConnectionEvent::Closed`]) and sends `CHANNEL_CLOSE` at most once.
    pub fn close(&mut self, handle: ChannelHandle) -> Result<(), ChannelError> {
        self.require_live(handle)?;
        let (send_close, retire_now, dropped_bytes, dropped_msgs) = {
            let ch = self.live_mut(handle).expect("checked above");
            if ch.wire_closed {
                // Peer already closed first and reciprocal CLOSE was already
                // sent; drop unread buffered data and retire now.
                let dropped = ch.queued_recv_bytes;
                let msgs = ch.queued_recv_messages;
                ch.recv_queue.clear();
                ch.queued_recv_bytes = 0;
                ch.queued_recv_messages = 0;
                ch.discarded_recv_bytes += dropped;
                (None, true, dropped, msgs)
            } else if ch.local_close_sent {
                return Err(ChannelError::Closing);
            } else {
                ch.local_close_sent = true;
                let dropped = ch.queued_recv_bytes;
                let msgs = ch.queued_recv_messages;
                ch.recv_queue.clear();
                ch.queued_recv_bytes = 0;
                ch.queued_recv_messages = 0;
                ch.discarded_recv_bytes += dropped;
                // Cancel any unanswered incoming requests: RFC 4254 §5.3
                // forbids sending SUCCESS/FAILURE after our CHANNEL_CLOSE.
                if let PeerExecState::AwaitingDecision { .. } = ch.peer_exec {
                    ch.peer_exec = PeerExecState::Idle;
                }
                (Some(ch.peer_number), ch.peer_closed, dropped, msgs)
            }
        };
        self.total_recv_bytes -= dropped_bytes;
        self.total_recv_messages -= dropped_msgs;
        if let Some(peer_number) = send_close {
            self.push_control_outgoing(ChannelOutgoing::Close {
                recipient_channel: peer_number,
            });
        }
        if retire_now {
            self.finish_retirement(handle);
        }
        Ok(())
    }

    /// Marks the underlying transport lost: discards queued outgoing messages
    /// and unread inbound data, emits one [`ConnectionEvent::TransportLost`]
    /// per live channel, and resets all live counters to zero.
    pub fn transport_lost(&mut self) {
        let mut extra: Vec<Option<(Option<ProcessExit>, usize)>> =
            alloc::vec![None; self.channels.len()];
        for (idx, slot) in self.channels.iter_mut().enumerate() {
            if let Some(ch) = slot.take() {
                extra[idx] = Some((
                    ch.process_exit,
                    ch.discarded_recv_bytes + ch.queued_recv_bytes,
                ));
            }
        }
        let lost = self.opening.transport_lost();
        self.closing_late.clear();
        self.outgoing.clear();
        self.total_recv_bytes = 0;
        self.total_recv_messages = 0;
        self.total_send_bytes = 0;
        self.total_send_messages = 0;
        self.total_pending_local_requests = 0;
        self.total_pending_peer_requests = 0;

        for ev in lost {
            if let opening::Event::TransportLost { handle, phase } = ev {
                let (exit, discarded_recv_bytes) = extra
                    .get_mut(handle.index() as usize)
                    .and_then(Option::take)
                    .unwrap_or((None, 0));
                self.events.push_back(ConnectionEvent::TransportLost {
                    handle,
                    phase,
                    exit,
                    discarded_recv_bytes,
                });
            }
        }
    }

    // ----- inbound peer message dispatch ------------------------------------

    /// Decodes and handles one complete channel message payload (`90`–`100`).
    pub fn handle_payload(&mut self, payload: &[u8]) -> Result<(), InboundError> {
        let Some(&num) = payload.first() else {
            return Err(InboundError::Wire(MessageError::Empty));
        };
        match num {
            msg::CHANNEL_OPEN => {
                let m = ChannelOpen::decode(payload).map_err(InboundError::Wire)?;
                self.handle_open(&m).map_err(InboundError::Violation)
            }
            msg::CHANNEL_OPEN_CONFIRMATION => {
                let m = ChannelOpenConfirmation::decode(payload).map_err(InboundError::Wire)?;
                self.handle_open_confirmation(&m)
                    .map_err(InboundError::Violation)
            }
            msg::CHANNEL_OPEN_FAILURE => {
                let m = ChannelOpenFailure::decode(payload).map_err(InboundError::Wire)?;
                self.handle_open_failure(&m)
                    .map_err(InboundError::Violation)
            }
            msg::CHANNEL_WINDOW_ADJUST => {
                let m = ChannelWindowAdjust::decode(payload).map_err(InboundError::Wire)?;
                self.handle_window_adjust(&m)
                    .map_err(InboundError::Violation)
            }
            msg::CHANNEL_DATA => {
                let m = ChannelData::decode(payload).map_err(InboundError::Wire)?;
                self.handle_data(&m).map_err(InboundError::Violation)
            }
            msg::CHANNEL_EXTENDED_DATA => {
                let m = ChannelExtendedData::decode(payload).map_err(InboundError::Wire)?;
                self.handle_extended_data(&m)
                    .map_err(InboundError::Violation)
            }
            msg::CHANNEL_EOF => {
                let m = ChannelEof::decode(payload).map_err(InboundError::Wire)?;
                self.handle_eof(&m).map_err(InboundError::Violation)
            }
            msg::CHANNEL_CLOSE => {
                let m = ChannelClose::decode(payload).map_err(InboundError::Wire)?;
                self.handle_close(&m).map_err(InboundError::Violation)
            }
            msg::CHANNEL_REQUEST => {
                let m = ChannelRequest::decode(payload).map_err(InboundError::Wire)?;
                self.handle_request(&m).map_err(InboundError::Violation)
            }
            msg::CHANNEL_SUCCESS => {
                let m = ChannelSuccess::decode(payload).map_err(InboundError::Wire)?;
                self.handle_success(&m).map_err(InboundError::Violation)
            }
            msg::CHANNEL_FAILURE => {
                let m = ChannelFailure::decode(payload).map_err(InboundError::Wire)?;
                self.handle_failure(&m).map_err(InboundError::Violation)
            }
            found => Err(InboundError::Wire(MessageError::UnexpectedMessage {
                expected: msg::CHANNEL_OPEN,
                found,
            })),
        }
    }

    /// Handles a decoded `CHANNEL_OPEN` (`90`).
    pub fn handle_open(&mut self, msg: &ChannelOpen<'_>) -> Result<(), ChannelViolation> {
        let peer_number = PeerNumber(msg.sender_channel);
        if self.peer_in_closing_late(peer_number) {
            return Err(ChannelViolation::Opening(
                opening::Violation::DuplicatePeerNumber { peer_number },
            ));
        }
        // Account for late-closing channels against `max_channels` while still
        // checking peer-number uniqueness in `OpeningEngine` first.
        if !self.closing_late.is_empty()
            && self.active_channel_slots() >= self.limits.opening.max_channels
        {
            if self.opening_uses_peer(peer_number) {
                return Err(ChannelViolation::Opening(
                    opening::Violation::DuplicatePeerNumber { peer_number },
                ));
            }
            self.push_control_outgoing(ChannelOutgoing::OpenFailure {
                recipient_channel: peer_number,
                reason_code: tatami_ssh_wire::channel::open_failure_reason::RESOURCE_SHORTAGE,
                description: b"too many pending channels".to_vec(),
                language_tag: Vec::new(),
            });
            self.events
                .push_back(ConnectionEvent::IncomingRefusedByLimit {
                    peer_number,
                    channel_type: msg.channel_type.to_vec(),
                });
            return Ok(());
        }
        let ev = self
            .opening
            .handle_open(msg)
            .map_err(ChannelViolation::Opening)?;
        self.pull_opening_outgoing();
        self.ingest_opening_event(ev);
        Ok(())
    }

    /// Handles a decoded `CHANNEL_OPEN_CONFIRMATION` (`91`).
    pub fn handle_open_confirmation(
        &mut self,
        msg: &ChannelOpenConfirmation<'_>,
    ) -> Result<(), ChannelViolation> {
        let peer_number = PeerNumber(msg.sender_channel);
        // Check recipient validity before peer-number collision if recipient
        // itself is invalid, matching `OpeningEngine::handle_open_confirmation`.
        if self.peer_in_closing_late(peer_number) {
            // Only report DuplicatePeerNumber when recipient is a valid target.
            match self
                .opening
                .lookup_local(LocalNumber(msg.recipient_channel))
            {
                LocalLookup::PendingOutgoing(_) | LocalLookup::Tombstoned => {
                    return Err(ChannelViolation::Opening(
                        opening::Violation::DuplicatePeerNumber { peer_number },
                    ));
                }
                _ => {}
            }
        }
        let ev = self
            .opening
            .handle_open_confirmation(msg)
            .map_err(ChannelViolation::Opening)?;
        self.pull_opening_outgoing();
        self.ingest_opening_event(ev);
        Ok(())
    }

    /// Handles a decoded `CHANNEL_OPEN_FAILURE` (`92`).
    pub fn handle_open_failure(
        &mut self,
        msg: &ChannelOpenFailure<'_>,
    ) -> Result<(), ChannelViolation> {
        let ev = self
            .opening
            .handle_open_failure(msg)
            .map_err(ChannelViolation::Opening)?;
        self.pull_opening_outgoing();
        self.ingest_opening_event(ev);
        Ok(())
    }

    /// Handles a decoded `CHANNEL_WINDOW_ADJUST` (`93`).
    pub fn handle_window_adjust(
        &mut self,
        msg: &ChannelWindowAdjust,
    ) -> Result<(), ChannelViolation> {
        match self.route_post_open(msg.recipient_channel)? {
            PostOpenTarget::Live(handle) => {
                let ch = self.live_mut(handle).expect("routed live");
                let unblocked = ch
                    .send_window
                    .adjust(msg.bytes_to_add)
                    .map_err(|overflow| ChannelViolation::WindowOverflow {
                        recipient: msg.recipient_channel,
                        overflow,
                    })?;
                let peer_window = ch.send_window.available();
                if unblocked && !ch.local_close_sent {
                    self.events.push_back(ConnectionEvent::WriteUnblocked {
                        handle,
                        peer_window,
                    });
                }
                Ok(())
            }
            PostOpenTarget::Late(idx) => {
                self.closing_late[idx]
                    .send_window
                    .adjust(msg.bytes_to_add)
                    .map_err(|overflow| ChannelViolation::WindowOverflow {
                        recipient: msg.recipient_channel,
                        overflow,
                    })?;
                Ok(())
            }
        }
    }

    /// Handles a decoded `CHANNEL_DATA` (`94`).
    pub fn handle_data(&mut self, msg: &ChannelData<'_>) -> Result<(), ChannelViolation> {
        self.handle_inbound_bytes(msg.recipient_channel, DataStream::Normal, msg.data)
    }

    /// Handles a decoded `CHANNEL_EXTENDED_DATA` (`95`).
    pub fn handle_extended_data(
        &mut self,
        msg: &ChannelExtendedData<'_>,
    ) -> Result<(), ChannelViolation> {
        self.handle_inbound_bytes(
            msg.recipient_channel,
            DataStream::Extended(msg.data_type_code),
            msg.data,
        )
    }

    fn handle_inbound_bytes(
        &mut self,
        recipient: u32,
        stream: DataStream,
        data: &[u8],
    ) -> Result<(), ChannelViolation> {
        match self.route_post_open(recipient)? {
            PostOpenTarget::Live(handle) => {
                let max_chan_bytes = self.limits.max_channel_recv_bytes;
                let max_tot_bytes = self.limits.max_total_recv_bytes;
                let max_chan_msgs = self.limits.max_channel_recv_messages;
                let max_tot_msgs = self.limits.max_total_recv_messages;
                let tot_bytes = self.total_recv_bytes;
                let tot_msgs = self.total_recv_messages;

                let (local_closing, added_entry) = {
                    let ch = self.live_mut(handle).expect("routed live");
                    if ch.peer_eof {
                        return Err(ChannelViolation::DataAfterEof { recipient });
                    }
                    let coalesces = !data.is_empty()
                        && ch
                            .recv_queue
                            .back()
                            .is_some_and(|b| b.stream == stream && b.remaining() > 0);
                    if !ch.local_close_sent {
                        let fits_msgs = coalesces
                            || (ch.queued_recv_messages < max_chan_msgs && tot_msgs < max_tot_msgs);
                        let fits_chan_bytes = ch
                            .queued_recv_bytes
                            .checked_add(data.len())
                            .is_some_and(|n| n <= max_chan_bytes);
                        let fits_tot_bytes = tot_bytes
                            .checked_add(data.len())
                            .is_some_and(|n| n <= max_tot_bytes);
                        if !(fits_msgs && fits_chan_bytes && fits_tot_bytes) {
                            return Err(ChannelViolation::ReceiveQueueFull { recipient });
                        }
                    }
                    ch.recv_window
                        .check_and_debit(data.len())
                        .map_err(|violation| ChannelViolation::InboundWindow {
                            recipient,
                            violation,
                        })?;
                    if ch.local_close_sent {
                        ch.discarded_recv_bytes += data.len();
                        (true, false)
                    } else if coalesces {
                        ch.recv_queue
                            .back_mut()
                            .expect("checked back")
                            .append(data, max_chan_bytes);
                        ch.queued_recv_bytes += data.len();
                        (false, false)
                    } else {
                        ch.recv_queue.push_back(RecvEntry::new(stream, data));
                        ch.queued_recv_bytes += data.len();
                        ch.queued_recv_messages += 1;
                        (false, true)
                    }
                };
                if !local_closing {
                    self.total_recv_bytes += data.len();
                    if added_entry {
                        self.total_recv_messages += 1;
                    }
                    self.events.push_back(ConnectionEvent::DataAvailable {
                        handle,
                        stream,
                        len: data.len(),
                    });
                }
                Ok(())
            }
            PostOpenTarget::Late(idx) => {
                let late = &mut self.closing_late[idx];
                if late.peer_eof {
                    return Err(ChannelViolation::DataAfterEof { recipient });
                }
                late.recv_window
                    .check_and_debit(data.len())
                    .map_err(|violation| ChannelViolation::InboundWindow {
                        recipient,
                        violation,
                    })?;
                Ok(())
            }
        }
    }

    /// Handles a decoded `CHANNEL_EOF` (`96`).
    pub fn handle_eof(&mut self, msg: &ChannelEof) -> Result<(), ChannelViolation> {
        match self.route_post_open(msg.recipient_channel)? {
            PostOpenTarget::Live(handle) => {
                let local_closing = {
                    let ch = self.live_mut(handle).expect("routed live");
                    if ch.peer_eof {
                        return Err(ChannelViolation::DuplicateEof {
                            recipient: msg.recipient_channel,
                        });
                    }
                    ch.peer_eof = true;
                    ch.local_close_sent
                };
                if !local_closing {
                    self.events.push_back(ConnectionEvent::PeerEof { handle });
                }
                Ok(())
            }
            PostOpenTarget::Late(idx) => {
                let late = &mut self.closing_late[idx];
                if late.peer_eof {
                    return Err(ChannelViolation::DuplicateEof {
                        recipient: msg.recipient_channel,
                    });
                }
                late.peer_eof = true;
                Ok(())
            }
        }
    }

    /// Handles a decoded `CHANNEL_CLOSE` (`97`).
    pub fn handle_close(&mut self, msg: &ChannelClose) -> Result<(), ChannelViolation> {
        match self.route_post_open(msg.recipient_channel)? {
            PostOpenTarget::Live(handle) => {
                let (reciprocal, retire_now) = {
                    let ch = self.live_mut(handle).expect("routed live");
                    ch.peer_closed = true;
                    ch.wire_closed = true;
                    let reciprocal = if ch.local_close_sent {
                        None
                    } else {
                        ch.local_close_sent = true;
                        Some(ch.peer_number)
                    };
                    if let PeerExecState::AwaitingDecision { .. } = ch.peer_exec {
                        ch.peer_exec = PeerExecState::Idle;
                    }
                    (reciprocal, ch.recv_queue.is_empty())
                };
                if let Some(peer_number) = reciprocal {
                    self.push_control_outgoing(ChannelOutgoing::Close {
                        recipient_channel: peer_number,
                    });
                }
                if retire_now {
                    self.finish_retirement(handle);
                } else {
                    // Detach wire numbers immediately so peer_number can be
                    // reused and any later message to local_number fails, while
                    // preserving unread inbound bytes for `read_chunk`.
                    self.opening.mark_wire_closed(handle);
                    let (local_reqs, peer_reqs) = {
                        let ch = self.live(handle).expect("still buffered");
                        (
                            ch.pending_local_replies.len(),
                            ch.unanswered_peer_requests(),
                        )
                    };
                    self.total_pending_local_requests -= local_reqs;
                    self.total_pending_peer_requests -= peer_reqs;
                    self.events
                        .push_back(ConnectionEvent::PeerClosed { handle });
                }
                Ok(())
            }
            PostOpenTarget::Late(idx) => {
                self.closing_late.remove(idx);
                Ok(())
            }
        }
    }

    /// Handles a decoded `CHANNEL_REQUEST` (`98`).
    pub fn handle_request(&mut self, msg: &ChannelRequest<'_>) -> Result<(), ChannelViolation> {
        let recipient = msg.recipient_channel;
        let parsed = msg
            .parse_known()
            .map_err(|error| ChannelViolation::MalformedRequest { recipient, error })?;

        match self.route_post_open(recipient)? {
            PostOpenTarget::Late(_) => {
                if matches!(
                    parsed,
                    KnownChannelRequest::ExitStatus(_) | KnownChannelRequest::ExitSignal(_)
                ) && msg.want_reply
                {
                    return Err(ChannelViolation::InvalidExitRequest { recipient });
                }
                // We already sent CHANNEL_CLOSE for this cancelled channel;
                // RFC 4254 §5.3 forbids sending CHANNEL_FAILURE afterwards.
                Ok(())
            }
            PostOpenTarget::Live(handle) => {
                let max_chan_reqs = self.limits.max_channel_pending_requests;
                let max_tot_reqs = self.limits.max_total_pending_requests;
                let tot_peer_reqs = self.total_pending_peer_requests;
                let next_req_id = PeerRequestId(self.next_peer_req_id);

                match parsed {
                    KnownChannelRequest::ExitStatus(ExitStatus { exit_status }) => {
                        if msg.want_reply {
                            return Err(ChannelViolation::InvalidExitRequest { recipient });
                        }
                        let ch = self.live_mut(handle).expect("routed live");
                        if !ch.is_session() || ch.process_exit.is_some() {
                            return Err(ChannelViolation::InvalidExitRequest { recipient });
                        }
                        let exit = ProcessExit::Status(exit_status);
                        ch.process_exit = Some(exit.clone());
                        self.events
                            .push_back(ConnectionEvent::ProcessExit { handle, exit });
                        Ok(())
                    }
                    KnownChannelRequest::ExitSignal(sig) => {
                        if msg.want_reply {
                            return Err(ChannelViolation::InvalidExitRequest { recipient });
                        }
                        let ch = self.live_mut(handle).expect("routed live");
                        if !ch.is_session() || ch.process_exit.is_some() {
                            return Err(ChannelViolation::InvalidExitRequest { recipient });
                        }
                        let exit = ProcessExit::Signal {
                            signal_name: sig.signal_name.to_vec(),
                            core_dumped: sig.core_dumped,
                            error_message: sig.error_message.to_vec(),
                            language_tag: sig.language_tag.to_vec(),
                        };
                        ch.process_exit = Some(exit.clone());
                        self.events
                            .push_back(ConnectionEvent::ProcessExit { handle, exit });
                        Ok(())
                    }
                    KnownChannelRequest::Exec(ExecRequest { command }) => {
                        let mut immediate_failure = None;
                        let mut emit_exec = false;
                        {
                            let ch = self.live_mut(handle).expect("routed live");
                            if ch.local_close_sent {
                                return Ok(());
                            }
                            if msg.want_reply
                                && (ch.peer_reply_queue.len() >= max_chan_reqs
                                    || tot_peer_reqs >= max_tot_reqs)
                            {
                                return Err(ChannelViolation::TooManyPendingPeerRequests {
                                    recipient,
                                });
                            }
                            if ch.is_session() && ch.peer_exec == PeerExecState::Idle {
                                ch.peer_exec = PeerExecState::AwaitingDecision {
                                    id: next_req_id,
                                    want_reply: msg.want_reply,
                                };
                                if msg.want_reply {
                                    ch.peer_reply_queue
                                        .push_back(PeerReplySlot::AwaitingApp(next_req_id));
                                }
                                emit_exec = true;
                            } else if msg.want_reply {
                                if ch.peer_reply_queue.is_empty() {
                                    immediate_failure = Some(ch.peer_number);
                                } else {
                                    ch.peer_reply_queue.push_back(PeerReplySlot::Ready(false));
                                }
                            }
                        }
                        if emit_exec {
                            self.next_peer_req_id += 1;
                            if msg.want_reply {
                                self.total_pending_peer_requests += 1;
                            }
                            self.events.push_back(ConnectionEvent::ExecRequested {
                                handle,
                                request_id: next_req_id,
                                command: command.to_vec(),
                                want_reply: msg.want_reply,
                            });
                        } else {
                            if msg.want_reply && immediate_failure.is_none() {
                                self.total_pending_peer_requests += 1;
                            }
                            if let Some(peer_number) = immediate_failure {
                                self.push_control_outgoing(ChannelOutgoing::Failure {
                                    recipient_channel: peer_number,
                                });
                            }
                            self.events.push_back(ConnectionEvent::UnsupportedRequest {
                                handle,
                                request_type: b"exec".to_vec(),
                                replied_failure: msg.want_reply,
                            });
                        }
                        Ok(())
                    }
                    KnownChannelRequest::Unknown { request_type, .. } => {
                        let mut immediate_failure = None;
                        let mut queued_behind_awaiting = false;
                        let local_closing = {
                            let ch = self.live_mut(handle).expect("routed live");
                            if ch.local_close_sent {
                                true
                            } else {
                                if msg.want_reply {
                                    if ch.peer_reply_queue.len() >= max_chan_reqs
                                        || tot_peer_reqs >= max_tot_reqs
                                    {
                                        return Err(ChannelViolation::TooManyPendingPeerRequests {
                                            recipient,
                                        });
                                    }
                                    if ch.peer_reply_queue.is_empty() {
                                        immediate_failure = Some(ch.peer_number);
                                    } else {
                                        ch.peer_reply_queue.push_back(PeerReplySlot::Ready(false));
                                        queued_behind_awaiting = true;
                                    }
                                }
                                false
                            }
                        };
                        if !local_closing {
                            if queued_behind_awaiting {
                                self.total_pending_peer_requests += 1;
                            }
                            if let Some(peer_number) = immediate_failure {
                                self.push_control_outgoing(ChannelOutgoing::Failure {
                                    recipient_channel: peer_number,
                                });
                            }
                            self.events.push_back(ConnectionEvent::UnsupportedRequest {
                                handle,
                                request_type: request_type.to_vec(),
                                replied_failure: msg.want_reply,
                            });
                        }
                        Ok(())
                    }
                }
            }
        }
    }

    /// Handles a decoded `CHANNEL_SUCCESS` (`99`).
    pub fn handle_success(&mut self, msg: &ChannelSuccess) -> Result<(), ChannelViolation> {
        self.handle_request_reply(msg.recipient_channel, true)
    }

    /// Handles a decoded `CHANNEL_FAILURE` (`100`).
    pub fn handle_failure(&mut self, msg: &ChannelFailure) -> Result<(), ChannelViolation> {
        self.handle_request_reply(msg.recipient_channel, false)
    }

    fn handle_request_reply(
        &mut self,
        recipient: u32,
        succeeded: bool,
    ) -> Result<(), ChannelViolation> {
        match self.route_post_open(recipient)? {
            PostOpenTarget::Late(_) => Err(ChannelViolation::UnexpectedRequestReply { recipient }),
            PostOpenTarget::Live(handle) => {
                let (pending, local_closing) = {
                    let ch = self.live_mut(handle).expect("routed live");
                    let Some(pending) = ch.pending_local_replies.pop_front() else {
                        return Err(ChannelViolation::UnexpectedRequestReply { recipient });
                    };
                    if ch.local_exec == LocalExecState::PendingReply(pending.id) {
                        ch.local_exec = if succeeded {
                            LocalExecState::Started
                        } else {
                            LocalExecState::Idle
                        };
                    }
                    (pending, ch.local_close_sent)
                };
                self.total_pending_local_requests -= 1;
                if !local_closing {
                    self.events.push_back(ConnectionEvent::RequestReply {
                        handle,
                        request_id: pending.id,
                        kind: pending.kind,
                        succeeded,
                    });
                }
                Ok(())
            }
        }
    }

    // ----- internal helpers -------------------------------------------------

    fn pull_opening_outgoing(&mut self) {
        while let Some(msg) = self.opening.next_outgoing() {
            self.push_control_outgoing(msg.into());
        }
    }

    fn push_control_outgoing(&mut self, msg: ChannelOutgoing) {
        self.outgoing.push_back(QueuedOutgoing {
            origin: None,
            data_bytes: 0,
            is_data_msg: false,
            msg,
        });
    }

    /// Coalesces consecutive `WINDOW_ADJUST` credits into the back of
    /// `self.outgoing` when it belongs to the same `handle` and is not the
    /// front element (leaving index `0` immutable for [`Self::peek_outgoing`]).
    fn push_or_coalesce_window_adjust(
        &mut self,
        handle: ChannelHandle,
        peer_number: PeerNumber,
        grant: u32,
    ) {
        debug_assert!(grant > 0);
        if self.outgoing.len() > 1 {
            if let Some(back) = self.outgoing.back_mut() {
                if back.origin == Some(handle) {
                    if let ChannelOutgoing::WindowAdjust {
                        recipient_channel,
                        bytes_to_add,
                    } = &mut back.msg
                    {
                        debug_assert_eq!(*recipient_channel, peer_number);
                        if let Some(sum) = bytes_to_add.checked_add(grant) {
                            *bytes_to_add = sum;
                            return;
                        }
                    }
                }
            }
        }
        self.outgoing.push_back(QueuedOutgoing {
            origin: Some(handle),
            data_bytes: 0,
            is_data_msg: false,
            msg: ChannelOutgoing::WindowAdjust {
                recipient_channel: peer_number,
                bytes_to_add: grant,
            },
        });
    }

    fn ingest_opening_event(&mut self, ev: opening::Event) {
        match ev {
            opening::Event::IncomingOpen {
                handle,
                channel_type,
                peer_number,
                peer,
                type_specific,
            } => {
                self.events.push_back(ConnectionEvent::IncomingOpen {
                    handle,
                    channel_type,
                    peer_number,
                    peer,
                    type_specific,
                });
            }
            opening::Event::Established { handle, .. } => {
                let est = self
                    .opening
                    .take_established(handle)
                    .expect("established channel state transferred once");
                debug_assert!(self.opening.take_established(handle).is_none());
                let idx = handle.index() as usize;
                if self.channels.len() <= idx {
                    self.channels.resize_with(idx + 1, || None);
                }
                self.channels[idx] = Some(LiveChannel {
                    channel_type: est.channel_type.clone(),
                    local_number: est.local_number,
                    peer_number: est.peer_number,
                    send_window: SendWindow::new(est.peer),
                    recv_window: RecvWindow::new(est.local),
                    recv_queue: VecDeque::new(),
                    queued_recv_bytes: 0,
                    queued_recv_messages: 0,
                    queued_send_bytes: 0,
                    queued_send_messages: 0,
                    discarded_recv_bytes: 0,
                    pending_local_replies: VecDeque::new(),
                    peer_reply_queue: VecDeque::new(),
                    local_exec: LocalExecState::Idle,
                    peer_exec: PeerExecState::Idle,
                    local_exit_sent: false,
                    process_exit: None,
                    local_eof_sent: false,
                    peer_eof: false,
                    local_close_sent: false,
                    peer_closed: false,
                    wire_closed: false,
                });
                self.events.push_back(ConnectionEvent::Established {
                    handle,
                    channel_type: est.channel_type,
                    local_number: est.local_number,
                    peer_number: est.peer_number,
                    local: est.local,
                    peer: est.peer,
                    peer_type_specific: est.peer_type_specific,
                });
            }
            opening::Event::Refused {
                handle,
                reason_code,
                description,
                language_tag,
            } => {
                self.events.push_back(ConnectionEvent::Refused {
                    handle,
                    reason_code,
                    description,
                    language_tag,
                });
            }
            opening::Event::IncomingRefusedByLimit {
                peer_number,
                channel_type,
            } => {
                self.events
                    .push_back(ConnectionEvent::IncomingRefusedByLimit {
                        peer_number,
                        channel_type,
                    });
            }
            opening::Event::LateReply {
                local_number,
                reply,
            } => {
                if let LateReply::Confirmed { peer_number, peer } = &reply {
                    let local_credit =
                        self.opening
                            .take_late_credit(local_number)
                            .unwrap_or(Credit {
                                initial_window_size: 0,
                                maximum_packet_size: 0,
                            });
                    self.closing_late.push(LateClosing {
                        local_number,
                        peer_number: *peer_number,
                        send_window: SendWindow::new(*peer),
                        recv_window: RecvWindow::new(local_credit),
                        peer_eof: false,
                    });
                    self.push_control_outgoing(ChannelOutgoing::Close {
                        recipient_channel: *peer_number,
                    });
                }
                self.events.push_back(ConnectionEvent::LateReply {
                    local_number,
                    reply,
                });
            }
            opening::Event::TransportLost { .. } => {
                unreachable!("transport_lost is handled directly")
            }
        }
    }

    fn route_post_open(&self, recipient: u32) -> Result<PostOpenTarget, ChannelViolation> {
        let local = LocalNumber(recipient);
        if let Some(idx) = self
            .closing_late
            .iter()
            .position(|c| c.local_number == local)
        {
            return Ok(PostOpenTarget::Late(idx));
        }
        match self.opening.lookup_local(local) {
            LocalLookup::Established(handle) => Ok(PostOpenTarget::Live(handle)),
            LocalLookup::PendingOutgoing(_) | LocalLookup::Tombstoned => {
                Err(ChannelViolation::MessageBeforeConfirmation { recipient })
            }
            LocalLookup::Unknown => Err(ChannelViolation::UnknownRecipient { recipient }),
        }
    }

    fn finish_retirement(&mut self, handle: ChannelHandle) {
        let idx = handle.index() as usize;
        let ch = self.channels[idx]
            .take()
            .expect("live channel state present on retirement");
        debug_assert!(ch.recv_queue.is_empty());
        // If `PeerClosed` did not already subtract pending requests, subtract now.
        // We check whether `mark_wire_closed` ran by clearing queues at whichever
        // step runs first!
        let abandoned_local = ch.pending_local_replies.len();
        let abandoned_peer = ch.unanswered_peer_requests();
        // Only subtract if we hadn't already detached wire_open earlier:
        if self.opening.lookup_local(ch.local_number) == LocalLookup::Established(handle) {
            self.total_pending_local_requests -= abandoned_local;
            self.total_pending_peer_requests -= abandoned_peer;
        }
        let retired = self.opening.retire_established(handle);
        debug_assert!(retired);
        self.events.push_back(ConnectionEvent::Closed {
            handle,
            exit: ch.process_exit,
            discarded_recv_bytes: ch.discarded_recv_bytes,
            abandoned_local_requests: abandoned_local,
            abandoned_peer_requests: abandoned_peer,
        });
    }

    fn peer_in_closing_late(&self, peer_number: PeerNumber) -> bool {
        self.closing_late
            .iter()
            .any(|c| c.peer_number == peer_number)
    }

    fn opening_uses_peer(&self, peer_number: PeerNumber) -> bool {
        self.opening.has_peer_number(peer_number)
    }

    fn live(&self, handle: ChannelHandle) -> Option<&LiveChannel> {
        if self.opening.phase(handle) != Some(Phase::Established) {
            return None;
        }
        self.channels.get(handle.index() as usize)?.as_ref()
    }

    fn live_mut(&mut self, handle: ChannelHandle) -> Option<&mut LiveChannel> {
        if self.opening.phase(handle) != Some(Phase::Established) {
            return None;
        }
        self.channels.get_mut(handle.index() as usize)?.as_mut()
    }

    fn require_live(&self, handle: ChannelHandle) -> Result<&LiveChannel, ChannelError> {
        match self.opening.phase(handle) {
            None => Err(ChannelError::Stale),
            Some(Phase::Established) => Ok(self.channels[handle.index() as usize]
                .as_ref()
                .expect("established channel present")),
            Some(actual) => Err(ChannelError::WrongPhase { actual }),
        }
    }

    fn require_live_mut(
        &mut self,
        handle: ChannelHandle,
    ) -> Result<&mut LiveChannel, ChannelError> {
        match self.opening.phase(handle) {
            None => Err(ChannelError::Stale),
            Some(Phase::Established) => Ok(self.channels[handle.index() as usize]
                .as_mut()
                .expect("established channel present")),
            Some(actual) => Err(ChannelError::WrongPhase { actual }),
        }
    }
}

enum PostOpenTarget {
    Live(ChannelHandle),
    Late(usize),
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ConnectionEngine {
        /// Private test inspection: `(sum of RecvEntry::bytes.len(), sum of RecvEntry::bytes.capacity())`
        /// across all live channels.
        fn retained_recv_storage(&self) -> (usize, usize) {
            let mut len = 0usize;
            let mut cap = 0usize;
            for ch in self.channels.iter().flatten() {
                for entry in &ch.recv_queue {
                    len += entry.bytes.len();
                    cap += entry.bytes.capacity();
                }
            }
            (len, cap)
        }
    }

    #[test]
    fn partial_read_and_discard_with_coalescing_bounds_backing_storage() {
        for use_discard in [false, true] {
            for stream in [DataStream::Normal, DataStream::STDERR] {
                let limits = ConnectionLimits {
                    max_channel_recv_bytes: 16,
                    max_total_recv_bytes: 32,
                    ..ConnectionLimits::default()
                };
                let mut engine = ConnectionEngine::new(limits);
                let h = engine
                    .open(OpenParams {
                        channel_type: b"session".to_vec(),
                        local: Credit {
                            initial_window_size: 16,
                            maximum_packet_size: 16,
                        },
                        type_specific: Vec::new(),
                    })
                    .unwrap();
                let _ = engine.pop_outgoing();
                engine
                    .handle_open_confirmation(&ChannelOpenConfirmation {
                        recipient_channel: 0,
                        sender_channel: 4,
                        initial_window_size: 16,
                        maximum_packet_size: 16,
                        type_specific: b"",
                    })
                    .unwrap();
                while engine.poll_event().is_some() {}

                let send_in = |eng: &mut ConnectionEngine, bytes: &[u8]| match stream {
                    DataStream::Normal => eng
                        .handle_data(&ChannelData {
                            recipient_channel: 0,
                            data: bytes,
                        })
                        .unwrap(),
                    DataStream::Extended(code) => eng
                        .handle_extended_data(&ChannelExtendedData {
                            recipient_channel: 0,
                            data_type_code: code,
                            data: bytes,
                        })
                        .unwrap(),
                };

                // Seed 16 bytes, then consume 15 leaving 1 unread byte.
                let mut expected_seq: u8 = 0;
                let mut read_seq: u8 = 0;
                let first: Vec<u8> = (0..16)
                    .map(|_| {
                        let b = expected_seq;
                        expected_seq = expected_seq.wrapping_add(1);
                        b
                    })
                    .collect();
                send_in(&mut engine, &first);

                for _ in 0..200 {
                    if use_discard {
                        assert_eq!(engine.discard_data(h, 15), Ok(15));
                        read_seq = read_seq.wrapping_add(15);
                    } else {
                        // Consume 15 bytes in 1-byte steps to verify amortized compaction too.
                        for _ in 0..15 {
                            let ReadChunk::Data {
                                stream: got_s,
                                bytes,
                            } = engine.read_chunk(h, 1).unwrap()
                            else {
                                panic!("expected 1 byte");
                            };
                            assert_eq!(got_s, stream);
                            assert_eq!(bytes, [read_seq]);
                            read_seq = read_seq.wrapping_add(1);
                        }
                    }
                    assert_eq!(engine.recv_queued_bytes(h), Some(1));
                    while engine.poll_event().is_some() {}
                    let mut granted = 0u32;
                    while let Some(out) = engine.pop_outgoing() {
                        match out {
                            ChannelOutgoing::WindowAdjust {
                                recipient_channel: PeerNumber(4),
                                bytes_to_add,
                            } => granted += bytes_to_add,
                            other => panic!("unexpected outgoing {other:?}"),
                        }
                    }
                    assert_eq!(granted, 15);

                    let next_chunk: Vec<u8> = (0..15)
                        .map(|_| {
                            let b = expected_seq;
                            expected_seq = expected_seq.wrapping_add(1);
                            b
                        })
                        .collect();
                    send_in(&mut engine, &next_chunk);
                    let (backing_len, backing_cap) = engine.retained_recv_storage();
                    assert!(
                        backing_len <= 16 && backing_cap <= 64,
                        "unbounded backing storage: len={backing_len}, cap={backing_cap}"
                    );
                }

                // Final 16 unread bytes remain in exact sequence order.
                let ReadChunk::Data { bytes, .. } = engine.read_chunk(h, 16).unwrap() else {
                    panic!("expected final 16 bytes");
                };
                let want: Vec<u8> = (0..16).map(|i| read_seq.wrapping_add(i)).collect();
                assert_eq!(bytes, want);
                assert_eq!(engine.retained_recv_storage(), (0, 0));
                assert_eq!(engine.write_data(h, stream, b""), Ok(0));
            }
        }
    }

    #[test]
    fn aggregate_backing_storage_across_channels_peer_close_shrink_and_transport_loss() {
        let limits = ConnectionLimits {
            max_channel_recv_bytes: 512,
            max_total_recv_bytes: 1_024,
            ..ConnectionLimits::default()
        };
        let mut engine = ConnectionEngine::new(limits);
        let mut hs = Vec::new();
        for i in 0..2u32 {
            let h = engine
                .open(OpenParams {
                    channel_type: b"session".to_vec(),
                    local: Credit {
                        initial_window_size: 512,
                        maximum_packet_size: 512,
                    },
                    type_specific: Vec::new(),
                })
                .unwrap();
            let _ = engine.pop_outgoing();
            engine
                .handle_open_confirmation(&ChannelOpenConfirmation {
                    recipient_channel: i,
                    sender_channel: 10 + i,
                    initial_window_size: 512,
                    maximum_packet_size: 512,
                    type_specific: b"",
                })
                .unwrap();
            hs.push(h);
        }
        while engine.poll_event().is_some() {}

        // Fill both channels to 512 bytes, then drain ch0 down to 16 bytes in
        // single-byte reads: amortized compaction shrinks ch0's heap capacity!
        for rc in 0..2u32 {
            engine
                .handle_data(&ChannelData {
                    recipient_channel: rc,
                    data: &[0x5a; 512],
                })
                .unwrap();
        }
        assert_eq!(engine.retained_recv_storage(), (1_024, 1_024));
        for _ in 0..(512 - 16) {
            let _ = engine.read_chunk(hs[0], 1).unwrap();
        }
        let (len_after_shrink, cap_after_shrink) = engine.retained_recv_storage();
        assert!(len_after_shrink <= 64 + 512, "{len_after_shrink}");
        assert!(
            cap_after_shrink <= 128 + 512,
            "expected ch0 capacity to shrink, got {cap_after_shrink}"
        );

        // Peer-first close on ch0 keeps only its 16 unread bytes until drained.
        while engine.pop_outgoing().is_some() {}
        engine
            .handle_close(&ChannelClose {
                recipient_channel: 0,
            })
            .unwrap();
        let _ = engine.read_chunk(hs[0], 16).unwrap();
        assert_eq!(engine.phase(hs[0]), None);
        assert_eq!(engine.retained_recv_storage(), (512, 512));

        // Transport loss releases all remaining backing storage immediately.
        engine.transport_lost();
        assert_eq!(engine.retained_recv_storage(), (0, 0));
    }
}
