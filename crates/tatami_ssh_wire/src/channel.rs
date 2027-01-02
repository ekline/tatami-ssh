//! Channel message codecs (RFC 4254 §§5.1–5.4, 6.5, 6.10): opening (`90`–`92`),
//! window and data (`93`–`95`), directional EOF and close (`96`–`97`), and
//! channel requests and replies (`98`–`100`).
//!
//! These decoders consume an already delimited payload and never need to
//! understand an unknown channel or request type to find the end of the
//! message: the type-specific tail of `OPEN`, `OPEN_CONFIRMATION` and
//! `CHANNEL_REQUEST` is the remainder of the payload, exposed as a bounded byte
//! slice, while messages without a variable tail reject trailing bytes.
//!
//! A confirmation does not repeat the channel type, so interpreting its
//! tail requires the type recorded for the pending open. Known session request
//! bodies (`exec`, `exit-status`, `exit-signal`) have exact sub-decoders via
//! [`ChannelRequest::parse_known`]; unknown request types remain bounded and
//! opaque so the connection engine can refuse them cleanly.
//!
//! Window and maximum-packet fields are decoded and preserved as plain
//! integers. This module assigns them no transport-specific meaning.

use crate::EncodeError;
use crate::error::MessageError;
use crate::message::{expect_message, field, finish};
use crate::msg;
use crate::primitives::{Reader, Writer};

/// Reason codes for `CHANNEL_OPEN_FAILURE` (RFC 4254 §5.1). Unknown codes are
/// preserved as the raw `u32` in [`ChannelOpenFailure::reason_code`].
pub mod open_failure_reason {
    /// `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`.
    pub const ADMINISTRATIVELY_PROHIBITED: u32 = 1;
    /// `SSH_OPEN_CONNECT_FAILED`.
    pub const CONNECT_FAILED: u32 = 2;
    /// `SSH_OPEN_UNKNOWN_CHANNEL_TYPE`.
    pub const UNKNOWN_CHANNEL_TYPE: u32 = 3;
    /// `SSH_OPEN_RESOURCE_SHORTAGE`.
    pub const RESOURCE_SHORTAGE: u32 = 4;

    /// Registered symbolic name for a reason code, if known.
    #[must_use]
    pub const fn name(code: u32) -> Option<&'static str> {
        Some(match code {
            ADMINISTRATIVELY_PROHIBITED => "SSH_OPEN_ADMINISTRATIVELY_PROHIBITED",
            CONNECT_FAILED => "SSH_OPEN_CONNECT_FAILED",
            UNKNOWN_CHANNEL_TYPE => "SSH_OPEN_UNKNOWN_CHANNEL_TYPE",
            RESOURCE_SHORTAGE => "SSH_OPEN_RESOURCE_SHORTAGE",
            _ => return None,
        })
    }
}

/// `SSH_MSG_CHANNEL_OPEN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelOpen<'a> {
    /// Channel type name, e.g. `session`. Unknown types are preserved.
    pub channel_type: &'a [u8],
    /// The opener's channel number for this channel.
    pub sender_channel: u32,
    /// The opener's initial receive window, in bytes.
    pub initial_window_size: u32,
    /// The opener's maximum packet size, in bytes.
    pub maximum_packet_size: u32,
    /// Type-specific data: everything after the fixed fields, bounded by the
    /// payload. Empty for `session`.
    pub type_specific: &'a [u8],
}

impl<'a> ChannelOpen<'a> {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_OPEN)?;
        let channel_type = field(&mut r, "channel_type", Reader::read_string)?;
        let sender_channel = field(&mut r, "sender_channel", Reader::read_u32)?;
        let initial_window_size = field(&mut r, "initial_window_size", Reader::read_u32)?;
        let maximum_packet_size = field(&mut r, "maximum_packet_size", Reader::read_u32)?;
        let type_specific = r.remaining();
        Ok(ChannelOpen {
            channel_type,
            sender_channel,
            initial_window_size,
            maximum_packet_size,
            type_specific,
        })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_OPEN)?;
        w.write_string(self.channel_type)?;
        w.write_u32(self.sender_channel)?;
        w.write_u32(self.initial_window_size)?;
        w.write_u32(self.maximum_packet_size)?;
        w.write_bytes(self.type_specific)?;
        Ok(w.position())
    }
}

/// `SSH_MSG_CHANNEL_OPEN_CONFIRMATION`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelOpenConfirmation<'a> {
    /// The opener's channel number, echoed back.
    pub recipient_channel: u32,
    /// The confirmer's channel number for this channel.
    pub sender_channel: u32,
    /// The confirmer's initial receive window, in bytes.
    pub initial_window_size: u32,
    /// The confirmer's maximum packet size, in bytes.
    pub maximum_packet_size: u32,
    /// Type-specific data, bounded by the payload. Its interpretation
    /// depends on the channel type from the corresponding `OPEN`.
    pub type_specific: &'a [u8],
}

impl<'a> ChannelOpenConfirmation<'a> {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_OPEN_CONFIRMATION)?;
        let recipient_channel = field(&mut r, "recipient_channel", Reader::read_u32)?;
        let sender_channel = field(&mut r, "sender_channel", Reader::read_u32)?;
        let initial_window_size = field(&mut r, "initial_window_size", Reader::read_u32)?;
        let maximum_packet_size = field(&mut r, "maximum_packet_size", Reader::read_u32)?;
        let type_specific = r.remaining();
        Ok(ChannelOpenConfirmation {
            recipient_channel,
            sender_channel,
            initial_window_size,
            maximum_packet_size,
            type_specific,
        })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_OPEN_CONFIRMATION)?;
        w.write_u32(self.recipient_channel)?;
        w.write_u32(self.sender_channel)?;
        w.write_u32(self.initial_window_size)?;
        w.write_u32(self.maximum_packet_size)?;
        w.write_bytes(self.type_specific)?;
        Ok(w.position())
    }
}

/// `SSH_MSG_CHANNEL_OPEN_FAILURE`.
///
/// This message has no type-specific tail, so trailing bytes are rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelOpenFailure<'a> {
    /// The opener's channel number, echoed back.
    pub recipient_channel: u32,
    /// Reason code; see [`open_failure_reason`]. Unknown codes preserved.
    pub reason_code: u32,
    /// Human-readable description, nominally UTF-8, untrusted.
    pub description: &'a [u8],
    /// RFC 3066 language tag, untrusted.
    pub language_tag: &'a [u8],
}

impl<'a> ChannelOpenFailure<'a> {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_OPEN_FAILURE)?;
        let recipient_channel = field(&mut r, "recipient_channel", Reader::read_u32)?;
        let reason_code = field(&mut r, "reason_code", Reader::read_u32)?;
        let description = field(&mut r, "description", Reader::read_string)?;
        let language_tag = field(&mut r, "language_tag", Reader::read_string)?;
        finish(&r)?;
        Ok(ChannelOpenFailure {
            recipient_channel,
            reason_code,
            description,
            language_tag,
        })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_OPEN_FAILURE)?;
        w.write_u32(self.recipient_channel)?;
        w.write_u32(self.reason_code)?;
        w.write_string(self.description)?;
        w.write_string(self.language_tag)?;
        Ok(w.position())
    }
}

/// Wire header size of [`ChannelData`] before the payload bytes (`1 + 4 + 4`).
pub const DATA_HEADER_LEN: usize = 9;

/// Wire header size of [`ChannelExtendedData`] before the payload bytes
/// (`1 + 4 + 4 + 4`).
pub const EXTENDED_DATA_HEADER_LEN: usize = 13;

/// Registered `data_type_code` values for [`ChannelExtendedData`]
/// (RFC 4254 §5.2). Unknown codes are preserved as the raw `u32`.
pub mod extended_data_type {
    /// `SSH_EXTENDED_DATA_STDERR`.
    pub const STDERR: u32 = 1;

    /// Registered symbolic name for a data type code, if known.
    #[must_use]
    pub const fn name(code: u32) -> Option<&'static str> {
        match code {
            STDERR => Some("SSH_EXTENDED_DATA_STDERR"),
            _ => None,
        }
    }
}

/// `SSH_MSG_CHANNEL_WINDOW_ADJUST` (`93`, RFC 4254 §5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelWindowAdjust {
    /// Target channel number on the receiver.
    pub recipient_channel: u32,
    /// Window credit to add, in bytes.
    pub bytes_to_add: u32,
}

impl ChannelWindowAdjust {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_WINDOW_ADJUST)?;
        let recipient_channel = field(&mut r, "recipient_channel", Reader::read_u32)?;
        let bytes_to_add = field(&mut r, "bytes_to_add", Reader::read_u32)?;
        finish(&r)?;
        Ok(ChannelWindowAdjust {
            recipient_channel,
            bytes_to_add,
        })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_WINDOW_ADJUST)?;
        w.write_u32(self.recipient_channel)?;
        w.write_u32(self.bytes_to_add)?;
        Ok(w.position())
    }
}

/// `SSH_MSG_CHANNEL_DATA` (`94`, RFC 4254 §5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelData<'a> {
    /// Target channel number on the receiver.
    pub recipient_channel: u32,
    /// Arbitrary binary payload bytes.
    pub data: &'a [u8],
}

impl<'a> ChannelData<'a> {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_DATA)?;
        let recipient_channel = field(&mut r, "recipient_channel", Reader::read_u32)?;
        let data = field(&mut r, "data", Reader::read_string)?;
        finish(&r)?;
        Ok(ChannelData {
            recipient_channel,
            data,
        })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_DATA)?;
        w.write_u32(self.recipient_channel)?;
        w.write_string(self.data)?;
        Ok(w.position())
    }
}

/// `SSH_MSG_CHANNEL_EXTENDED_DATA` (`95`, RFC 4254 §5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelExtendedData<'a> {
    /// Target channel number on the receiver.
    pub recipient_channel: u32,
    /// Data type code; see [`extended_data_type`].
    pub data_type_code: u32,
    /// Arbitrary binary payload bytes.
    pub data: &'a [u8],
}

impl<'a> ChannelExtendedData<'a> {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_EXTENDED_DATA)?;
        let recipient_channel = field(&mut r, "recipient_channel", Reader::read_u32)?;
        let data_type_code = field(&mut r, "data_type_code", Reader::read_u32)?;
        let data = field(&mut r, "data", Reader::read_string)?;
        finish(&r)?;
        Ok(ChannelExtendedData {
            recipient_channel,
            data_type_code,
            data,
        })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_EXTENDED_DATA)?;
        w.write_u32(self.recipient_channel)?;
        w.write_u32(self.data_type_code)?;
        w.write_string(self.data)?;
        Ok(w.position())
    }
}

/// `SSH_MSG_CHANNEL_EOF` (`96`, RFC 4254 §5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelEof {
    /// Target channel number on the receiver.
    pub recipient_channel: u32,
}

impl ChannelEof {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_EOF)?;
        let recipient_channel = field(&mut r, "recipient_channel", Reader::read_u32)?;
        finish(&r)?;
        Ok(ChannelEof { recipient_channel })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_EOF)?;
        w.write_u32(self.recipient_channel)?;
        Ok(w.position())
    }
}

/// `SSH_MSG_CHANNEL_CLOSE` (`97`, RFC 4254 §5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelClose {
    /// Target channel number on the receiver.
    pub recipient_channel: u32,
}

impl ChannelClose {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_CLOSE)?;
        let recipient_channel = field(&mut r, "recipient_channel", Reader::read_u32)?;
        finish(&r)?;
        Ok(ChannelClose { recipient_channel })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_CLOSE)?;
        w.write_u32(self.recipient_channel)?;
        Ok(w.position())
    }
}

/// `SSH_MSG_CHANNEL_REQUEST` (`98`, RFC 4254 §5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelRequest<'a> {
    /// Target channel number on the receiver.
    pub recipient_channel: u32,
    /// Request type name, e.g. `exec`, `exit-status`, `exit-signal`.
    pub request_type: &'a [u8],
    /// Whether the sender requests a `CHANNEL_SUCCESS` / `CHANNEL_FAILURE` reply.
    pub want_reply: bool,
    /// Type-specific request body, bounded by the message payload.
    pub type_specific: &'a [u8],
}

impl<'a> ChannelRequest<'a> {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_REQUEST)?;
        let recipient_channel = field(&mut r, "recipient_channel", Reader::read_u32)?;
        let request_type = field(&mut r, "request_type", Reader::read_string)?;
        let want_reply = field(&mut r, "want_reply", Reader::read_bool)?;
        let type_specific = r.remaining();
        Ok(ChannelRequest {
            recipient_channel,
            request_type,
            want_reply,
            type_specific,
        })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_REQUEST)?;
        w.write_u32(self.recipient_channel)?;
        w.write_string(self.request_type)?;
        w.write_bool(self.want_reply)?;
        w.write_bytes(self.type_specific)?;
        Ok(w.position())
    }

    /// Byte offset of [`Self::type_specific`] inside a full `CHANNEL_REQUEST`
    /// payload (`1 + 4 + 4 + request_type.len() + 1`).
    #[must_use]
    pub const fn type_specific_offset(&self) -> usize {
        10 + self.request_type.len()
    }

    /// Parses [`Self::type_specific`] when [`Self::request_type`] is one of
    /// the recognized session requests (`exec`, `exit-status`, `exit-signal`),
    /// shifting any [`MessageError::Field`] offset to be payload-relative.
    /// Unrecognized request types keep [`Self::type_specific`] opaque.
    pub fn parse_known(&self) -> Result<KnownChannelRequest<'a>, MessageError> {
        let base = self.type_specific_offset();
        let shift = |err: MessageError| match err {
            MessageError::Field {
                field,
                offset,
                error,
            } => MessageError::Field {
                field,
                offset: base + offset,
                error,
            },
            other => other,
        };
        match self.request_type {
            b"exec" => ExecRequest::decode_body(self.type_specific)
                .map(KnownChannelRequest::Exec)
                .map_err(shift),
            b"exit-status" => ExitStatus::decode_body(self.type_specific)
                .map(KnownChannelRequest::ExitStatus)
                .map_err(shift),
            b"exit-signal" => ExitSignal::decode_body(self.type_specific)
                .map(KnownChannelRequest::ExitSignal)
                .map_err(shift),
            _ => Ok(KnownChannelRequest::Unknown {
                request_type: self.request_type,
                type_specific: self.type_specific,
            }),
        }
    }
}

/// Typed classification of [`ChannelRequest`] bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnownChannelRequest<'a> {
    /// `exec` command start request (RFC 4254 §6.5).
    Exec(ExecRequest<'a>),
    /// `exit-status` process exit code notification (RFC 4254 §6.10).
    ExitStatus(ExitStatus),
    /// `exit-signal` signal termination notification (RFC 4254 §6.10).
    ExitSignal(ExitSignal<'a>),
    /// Unrecognized request type with bounded opaque tail.
    Unknown {
        /// Request type name as received.
        request_type: &'a [u8],
        /// Uninterpreted type-specific bytes.
        type_specific: &'a [u8],
    },
}

/// Body of an `exec` channel request (RFC 4254 §6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecRequest<'a> {
    /// Command string; arbitrary binary bytes are preserved verbatim.
    pub command: &'a [u8],
}

impl<'a> ExecRequest<'a> {
    /// Decodes `type_specific` bytes of an `exec` [`ChannelRequest`].
    pub fn decode_body(type_specific: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(type_specific);
        let command = field(&mut r, "command", Reader::read_string)?;
        finish(&r)?;
        Ok(ExecRequest { command })
    }

    /// Encodes only the `exec` body (`string command`) into `out`.
    pub fn encode_body(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_string(self.command)?;
        Ok(w.position())
    }

    /// Encodes a complete `SSH_MSG_CHANNEL_REQUEST` for `exec` into `out`
    /// without intermediate allocation.
    pub fn encode_request(
        &self,
        recipient_channel: u32,
        want_reply: bool,
        out: &mut [u8],
    ) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_REQUEST)?;
        w.write_u32(recipient_channel)?;
        w.write_string(b"exec")?;
        w.write_bool(want_reply)?;
        w.write_string(self.command)?;
        Ok(w.position())
    }
}

/// Body of an `exit-status` channel request (RFC 4254 §6.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitStatus {
    /// Process exit status (`uint32`).
    pub exit_status: u32,
}

impl ExitStatus {
    /// Decodes `type_specific` bytes of an `exit-status` [`ChannelRequest`].
    pub fn decode_body(type_specific: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(type_specific);
        let exit_status = field(&mut r, "exit_status", Reader::read_u32)?;
        finish(&r)?;
        Ok(ExitStatus { exit_status })
    }

    /// Encodes only the `exit-status` body (`uint32 exit_status`) into `out`.
    pub fn encode_body(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u32(self.exit_status)?;
        Ok(w.position())
    }

    /// Encodes a complete `SSH_MSG_CHANNEL_REQUEST` for `exit-status` with
    /// `want_reply = false` (RFC 4254 §6.10).
    pub fn encode_request(
        &self,
        recipient_channel: u32,
        out: &mut [u8],
    ) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_REQUEST)?;
        w.write_u32(recipient_channel)?;
        w.write_string(b"exit-status")?;
        w.write_bool(false)?;
        w.write_u32(self.exit_status)?;
        Ok(w.position())
    }
}

/// Body of an `exit-signal` channel request (RFC 4254 §6.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitSignal<'a> {
    /// Signal name without the `"SIG"` prefix (or vendor `name@domain`).
    pub signal_name: &'a [u8],
    /// Whether a core image was dumped.
    pub core_dumped: bool,
    /// Diagnostic text, nominally ISO-10646 UTF-8, untrusted raw bytes.
    pub error_message: &'a [u8],
    /// RFC 3066 language tag, untrusted raw bytes.
    pub language_tag: &'a [u8],
}

impl<'a> ExitSignal<'a> {
    /// Decodes `type_specific` bytes of an `exit-signal` [`ChannelRequest`].
    pub fn decode_body(type_specific: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(type_specific);
        let signal_name = field(&mut r, "signal_name", Reader::read_string)?;
        let core_dumped = field(&mut r, "core_dumped", Reader::read_bool)?;
        let error_message = field(&mut r, "error_message", Reader::read_string)?;
        let language_tag = field(&mut r, "language_tag", Reader::read_string)?;
        finish(&r)?;
        Ok(ExitSignal {
            signal_name,
            core_dumped,
            error_message,
            language_tag,
        })
    }

    /// Encodes only the `exit-signal` body into `out`.
    pub fn encode_body(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_string(self.signal_name)?;
        w.write_bool(self.core_dumped)?;
        w.write_string(self.error_message)?;
        w.write_string(self.language_tag)?;
        Ok(w.position())
    }

    /// Encodes a complete `SSH_MSG_CHANNEL_REQUEST` for `exit-signal` with
    /// `want_reply = false` (RFC 4254 §6.10).
    pub fn encode_request(
        &self,
        recipient_channel: u32,
        out: &mut [u8],
    ) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_REQUEST)?;
        w.write_u32(recipient_channel)?;
        w.write_string(b"exit-signal")?;
        w.write_bool(false)?;
        w.write_string(self.signal_name)?;
        w.write_bool(self.core_dumped)?;
        w.write_string(self.error_message)?;
        w.write_string(self.language_tag)?;
        Ok(w.position())
    }
}

/// `SSH_MSG_CHANNEL_SUCCESS` (`99`, RFC 4254 §5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelSuccess {
    /// Target channel number on the receiver.
    pub recipient_channel: u32,
}

impl ChannelSuccess {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_SUCCESS)?;
        let recipient_channel = field(&mut r, "recipient_channel", Reader::read_u32)?;
        finish(&r)?;
        Ok(ChannelSuccess { recipient_channel })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_SUCCESS)?;
        w.write_u32(self.recipient_channel)?;
        Ok(w.position())
    }
}

/// `SSH_MSG_CHANNEL_FAILURE` (`100`, RFC 4254 §5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelFailure {
    /// Target channel number on the receiver.
    pub recipient_channel: u32,
}

impl ChannelFailure {
    /// Decodes a complete payload starting at the message number.
    pub fn decode(payload: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::CHANNEL_FAILURE)?;
        let recipient_channel = field(&mut r, "recipient_channel", Reader::read_u32)?;
        finish(&r)?;
        Ok(ChannelFailure { recipient_channel })
    }

    /// Encodes the message into `out`, returning the number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        w.write_u8(msg::CHANNEL_FAILURE)?;
        w.write_u32(self.recipient_channel)?;
        Ok(w.position())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DecodeError;

    #[test]
    fn open_session_fixture() {
        // RFC 4254 §6.1 session open: type "session", sender 0,
        // window 0x200000, max packet 0x8000, no tail.
        let payload = [
            90, 0, 0, 0, 7, b's', b'e', b's', b's', b'i', b'o', b'n', 0, 0, 0, 0, 0, 0x20, 0, 0, 0,
            0, 0x80, 0,
        ];
        let o = ChannelOpen::decode(&payload).unwrap();
        assert_eq!(o.channel_type, b"session");
        assert_eq!(o.sender_channel, 0);
        assert_eq!(o.initial_window_size, 0x0020_0000);
        assert_eq!(o.maximum_packet_size, 0x8000);
        assert!(o.type_specific.is_empty());

        let mut out = [0u8; 32];
        let n = o.encode(&mut out).unwrap();
        assert_eq!(&out[..n], &payload);
    }

    #[test]
    fn open_unknown_type_keeps_bounded_tail() {
        // Unknown type "x@example" with a 5-byte opaque tail.
        let payload = [
            90, 0, 0, 0, 9, b'x', b'@', b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 0, 5, 0, 0,
            0, 1, 0, 0, 0, 2, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        ];
        let o = ChannelOpen::decode(&payload).unwrap();
        assert_eq!(o.channel_type, b"x@example");
        assert_eq!(o.sender_channel, 5);
        assert_eq!(o.type_specific, &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
    }

    #[test]
    fn open_truncated_in_fixed_fields() {
        let payload = [90, 0, 0, 0, 1, b's', 0, 0, 0, 1, 0, 0];
        match ChannelOpen::decode(&payload) {
            Err(MessageError::Field {
                field: "initial_window_size",
                offset: 10,
                error:
                    DecodeError::Truncated {
                        needed: 4,
                        available: 2,
                    },
            }) => {}
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(
            ChannelOpen::decode(&[90, 0, 0, 0, 9, b'a']),
            Err(MessageError::Field {
                field: "channel_type",
                offset: 1,
                error: DecodeError::LengthOverflow {
                    claimed: 9,
                    available: 1
                },
            })
        );
    }

    #[test]
    fn confirmation_fixture_with_tail() {
        let payload = [91, 0, 0, 0, 3, 0, 0, 0, 9, 0, 0, 1, 0, 0, 0, 0, 0x40, 1, 2];
        let c = ChannelOpenConfirmation::decode(&payload).unwrap();
        assert_eq!(c.recipient_channel, 3);
        assert_eq!(c.sender_channel, 9);
        assert_eq!(c.initial_window_size, 0x100);
        assert_eq!(c.maximum_packet_size, 0x40);
        assert_eq!(c.type_specific, &[1, 2]);

        let mut out = [0u8; 32];
        let n = c.encode(&mut out).unwrap();
        assert_eq!(&out[..n], &payload);

        assert_eq!(
            ChannelOpenConfirmation::decode(&payload[..16]),
            Err(MessageError::Field {
                field: "maximum_packet_size",
                offset: 13,
                error: DecodeError::Truncated {
                    needed: 4,
                    available: 3
                },
            })
        );
    }

    #[test]
    fn failure_fixture_unknown_code_and_trailing_rejected() {
        let payload = [
            92, 0, 0, 0, 7, 0, 0, 0, 200, 0, 0, 0, 2, b'n', b'o', 0, 0, 0, 0,
        ];
        let f = ChannelOpenFailure::decode(&payload).unwrap();
        assert_eq!(f.recipient_channel, 7);
        assert_eq!(f.reason_code, 200);
        assert_eq!(open_failure_reason::name(200), None);
        assert_eq!(
            open_failure_reason::name(open_failure_reason::UNKNOWN_CHANNEL_TYPE),
            Some("SSH_OPEN_UNKNOWN_CHANNEL_TYPE")
        );
        assert_eq!(f.description, b"no");
        assert_eq!(f.language_tag, b"");

        let mut out = [0u8; 32];
        let n = f.encode(&mut out).unwrap();
        assert_eq!(&out[..n], &payload);

        let mut extended = [0u8; 20];
        extended[..19].copy_from_slice(&payload);
        assert_eq!(
            ChannelOpenFailure::decode(&extended),
            Err(MessageError::TrailingBytes { count: 1 })
        );
    }

    #[test]
    fn wrong_message_numbers() {
        assert_eq!(
            ChannelOpenConfirmation::decode(&[90, 0, 0, 0, 0]),
            Err(MessageError::UnexpectedMessage {
                expected: 91,
                found: 90
            })
        );
        assert_eq!(ChannelOpenFailure::decode(&[]), Err(MessageError::Empty));
    }

    fn check_exact_and_short(
        expected: &[u8],
        encode: impl Fn(&mut [u8]) -> Result<usize, EncodeError>,
    ) {
        let mut buf = [0xEEu8; 128];
        let n = encode(&mut buf[..expected.len()]).unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(&buf[..n], expected);
        for short in 0..expected.len() {
            assert!(
                matches!(
                    encode(&mut buf[..short]),
                    Err(EncodeError::InsufficientCapacity { .. })
                ),
                "expected InsufficientCapacity at len {short}"
            );
        }
    }

    #[test]
    fn window_adjust_data_and_extended_data_codecs() {
        let wa_bytes = [93, 0, 0, 0, 7, 0, 1, 0, 0];
        let wa = ChannelWindowAdjust::decode(&wa_bytes).unwrap();
        assert_eq!(wa.recipient_channel, 7);
        assert_eq!(wa.bytes_to_add, 0x1_0000);
        check_exact_and_short(&wa_bytes, |out| wa.encode(out));
        assert_eq!(
            ChannelWindowAdjust::decode(&[93, 0, 0, 0, 7, 0, 0, 0]),
            Err(MessageError::Field {
                field: "bytes_to_add",
                offset: 5,
                error: DecodeError::Truncated {
                    needed: 4,
                    available: 3,
                },
            })
        );
        assert_eq!(
            ChannelWindowAdjust::decode(&[93, 0, 0, 0, 7, 0, 0, 0, 1, 0xFF]),
            Err(MessageError::TrailingBytes { count: 1 })
        );

        // Arbitrary binary bytes (including NUL, CR/LF and 0xFF) preserved.
        let bin = b"\x00\xff\r\nSSH-2.0-fake";
        let mut data_bytes = [0u8; 64];
        let data_msg = ChannelData {
            recipient_channel: 0x0102_0304,
            data: bin,
        };
        let n = data_msg.encode(&mut data_bytes).unwrap();
        assert_eq!(n, DATA_HEADER_LEN + bin.len());
        assert_eq!(&data_bytes[..9], &[94, 1, 2, 3, 4, 0, 0, 0, 16]);
        assert_eq!(ChannelData::decode(&data_bytes[..n]).unwrap(), data_msg);
        check_exact_and_short(&data_bytes[..n], |out| data_msg.encode(out));
        data_bytes[n] = 0xAA;
        assert_eq!(
            ChannelData::decode(&data_bytes[..=n]),
            Err(MessageError::TrailingBytes { count: 1 })
        );
        assert_eq!(
            ChannelData::decode(&[94, 0, 0, 0, 1, 0, 0, 0, 5, 1, 2]),
            Err(MessageError::Field {
                field: "data",
                offset: 5,
                error: DecodeError::LengthOverflow {
                    claimed: 5,
                    available: 2,
                },
            })
        );

        let mut ext_bytes = [0u8; 64];
        let ext_msg = ChannelExtendedData {
            recipient_channel: 9,
            data_type_code: extended_data_type::STDERR,
            data: b"\x00err\xff",
        };
        let n = ext_msg.encode(&mut ext_bytes).unwrap();
        assert_eq!(n, EXTENDED_DATA_HEADER_LEN + 5);
        assert_eq!(
            extended_data_type::name(extended_data_type::STDERR),
            Some("SSH_EXTENDED_DATA_STDERR")
        );
        assert_eq!(extended_data_type::name(2), None);
        assert_eq!(
            ChannelExtendedData::decode(&ext_bytes[..n]).unwrap(),
            ext_msg
        );
        check_exact_and_short(&ext_bytes[..n], |out| ext_msg.encode(out));
        ext_bytes[n] = 0;
        assert_eq!(
            ChannelExtendedData::decode(&ext_bytes[..=n]),
            Err(MessageError::TrailingBytes { count: 1 })
        );
    }

    #[test]
    fn eof_close_success_and_failure_codecs() {
        for (num, name) in [
            (96u8, "SSH_MSG_CHANNEL_EOF"),
            (97, "SSH_MSG_CHANNEL_CLOSE"),
            (99, "SSH_MSG_CHANNEL_SUCCESS"),
            (100, "SSH_MSG_CHANNEL_FAILURE"),
        ] {
            assert_eq!(msg::name(num), Some(name));
        }

        let eof_b = [96, 0, 0, 0, 42];
        let eof = ChannelEof::decode(&eof_b).unwrap();
        assert_eq!(eof.recipient_channel, 42);
        check_exact_and_short(&eof_b, |out| eof.encode(out));
        assert_eq!(
            ChannelEof::decode(&[96, 0, 0, 0, 42, 0]),
            Err(MessageError::TrailingBytes { count: 1 })
        );

        let close_b = [97, 0xFF, 0xFF, 0xFF, 0xFE];
        let close = ChannelClose::decode(&close_b).unwrap();
        assert_eq!(close.recipient_channel, 0xFFFF_FFFE);
        check_exact_and_short(&close_b, |out| close.encode(out));
        assert_eq!(
            ChannelClose::decode(&[97, 1, 2]),
            Err(MessageError::Field {
                field: "recipient_channel",
                offset: 1,
                error: DecodeError::Truncated {
                    needed: 4,
                    available: 2,
                },
            })
        );

        let succ_b = [99, 0, 0, 1, 2];
        let succ = ChannelSuccess::decode(&succ_b).unwrap();
        assert_eq!(succ.recipient_channel, 0x0102);
        check_exact_and_short(&succ_b, |out| succ.encode(out));

        let fail_b = [100, 0, 0, 3, 4];
        let fail = ChannelFailure::decode(&fail_b).unwrap();
        assert_eq!(fail.recipient_channel, 0x0304);
        check_exact_and_short(&fail_b, |out| fail.encode(out));
        assert_eq!(
            ChannelFailure::decode(&[99, 0, 0, 0, 0]),
            Err(MessageError::UnexpectedMessage {
                expected: 100,
                found: 99,
            })
        );
    }

    #[test]
    fn channel_requests_exec_exit_status_exit_signal_and_unknown_tail() {
        // 1. exec with binary command bytes.
        let exec = ExecRequest {
            command: b"printf '\\0\\377' && exit 23\x00",
        };
        let mut buf = [0u8; 96];
        let n = exec.encode_request(5, true, &mut buf).unwrap();
        check_exact_and_short(&buf[..n], |out| exec.encode_request(5, true, out));
        let req = ChannelRequest::decode(&buf[..n]).unwrap();
        assert_eq!(req.recipient_channel, 5);
        assert_eq!(req.request_type, b"exec");
        assert!(req.want_reply);
        assert_eq!(req.parse_known(), Ok(KnownChannelRequest::Exec(exec)));
        check_exact_and_short(&buf[..n], |out| req.encode(out));

        // Malformed exec tail: trailing byte and truncated command string.
        buf[n] = 0x7F;
        let bad_tail = ChannelRequest::decode(&buf[..=n]).unwrap();
        assert_eq!(
            bad_tail.parse_known(),
            Err(MessageError::TrailingBytes { count: 1 })
        );
        let short_len = ChannelRequest::decode(&buf[..16]).unwrap();
        assert_eq!(
            short_len.parse_known(),
            Err(MessageError::Field {
                field: "command",
                offset: 14,
                error: DecodeError::Truncated {
                    needed: 4,
                    available: 2,
                },
            })
        );
        let short_exec = ChannelRequest::decode(&buf[..20]).unwrap();
        assert_eq!(
            short_exec.parse_known(),
            Err(MessageError::Field {
                field: "command",
                offset: 14,
                error: DecodeError::LengthOverflow {
                    claimed: 27,
                    available: 2,
                },
            })
        );

        // 2. exit-status (want_reply = false).
        let status = ExitStatus { exit_status: 23 };
        let n = status.encode_request(11, &mut buf).unwrap();
        check_exact_and_short(&buf[..n], |out| status.encode_request(11, out));
        let req = ChannelRequest::decode(&buf[..n]).unwrap();
        assert_eq!(req.recipient_channel, 11);
        assert_eq!(req.request_type, b"exit-status");
        assert!(!req.want_reply);
        assert_eq!(
            req.parse_known(),
            Ok(KnownChannelRequest::ExitStatus(status))
        );
        let short_status = ChannelRequest::decode(&buf[..n - 1]).unwrap();
        assert_eq!(
            short_status.parse_known(),
            Err(MessageError::Field {
                field: "exit_status",
                offset: 21,
                error: DecodeError::Truncated {
                    needed: 4,
                    available: 3,
                },
            })
        );

        // 3. exit-signal with non-zero boolean canonicalisation on decode.
        let sig = ExitSignal {
            signal_name: b"TERM",
            core_dumped: true,
            error_message: b"killed\xff",
            language_tag: b"en",
        };
        let n = sig.encode_request(12, &mut buf).unwrap();
        check_exact_and_short(&buf[..n], |out| sig.encode_request(12, out));
        let req = ChannelRequest::decode(&buf[..n]).unwrap();
        assert!(!req.want_reply);
        assert_eq!(req.parse_known(), Ok(KnownChannelRequest::ExitSignal(sig)));

        // 4. Unknown request keeps opaque type-specific tail without parsing it.
        let unknown_wire = [
            98, 0, 0, 0, 3, 0, 0, 0, 11, b'f', b'o', b'o', b'@', b'e', b'x', b'a', b'm', b'p',
            b'l', b'e', 5, 0xDE, 0xAD, 0xBE,
        ];
        let u = ChannelRequest::decode(&unknown_wire).unwrap();
        assert!(u.want_reply);
        assert_eq!(
            u.parse_known(),
            Ok(KnownChannelRequest::Unknown {
                request_type: b"foo@example",
                type_specific: &[0xDE, 0xAD, 0xBE],
            })
        );
    }

    const ASSOC_RECORD: [u8; 13] = [
        0x00, 0x00, 0x00, 0x09, 0x5e, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00,
    ];
    const STDOUT_RECORD: [u8; 15] = [
        0x00, 0x00, 0x00, 0x0b, 0x5e, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x02, 0x68, 0x69,
    ];
    const STDERR_RECORD: [u8; 18] = [
        0x00, 0x00, 0x00, 0x0e, 0x5f, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x01, 0x21,
    ];

    #[test]
    fn quic_mapping_doc_byte_examples_decode_and_encode() {
        // Verify the four byte examples in `docs/quic-channel-mapping.md` and
        // `docs/ssh-over-quic-draft-00.md` §8.3 using existing wire codecs only
        // (no production QUIC framing API).

        // 1. Client -> server on stream 4, first association record for server channel 23:
        //    00 00 00 09  5e 00 00 00 17 00 00 00 00 (4-byte record prefix + 9-byte message)
        let mut r = Reader::new(&ASSOC_RECORD);
        let msg_bytes = r.read_string().unwrap();
        r.finish().unwrap();
        assert_eq!(msg_bytes.len(), DATA_HEADER_LEN);
        let assoc = ChannelData::decode(msg_bytes).unwrap();
        assert_eq!(assoc.recipient_channel, 23);
        assert!(assoc.data.is_empty());
        let mut enc = [0u8; 13];
        let mut w = Writer::new(&mut enc);
        w.write_u32(DATA_HEADER_LEN as u32).unwrap();
        let n = assoc.encode(&mut enc[4..]).unwrap();
        assert_eq!(n, 9);
        assert_eq!(enc, ASSOC_RECORD);

        // 2. Server -> client on stream 4, ordinary output "hi" for client channel 7:
        //    00 00 00 0b  5e 00 00 00 07 00 00 00 02 68 69
        let mut r = Reader::new(&STDOUT_RECORD);
        let msg_bytes = r.read_string().unwrap();
        r.finish().unwrap();
        assert_eq!(msg_bytes.len(), 11);
        let stdout = ChannelData::decode(msg_bytes).unwrap();
        assert_eq!(stdout.recipient_channel, 7);
        assert_eq!(stdout.data, b"hi");
        let mut enc = [0u8; 15];
        enc[..4].copy_from_slice(&11u32.to_be_bytes());
        assert_eq!(stdout.encode(&mut enc[4..]).unwrap(), 11);
        assert_eq!(enc, STDOUT_RECORD);

        // 3. Server -> client on stream 4, stderr "!" for client channel 7:
        //    00 00 00 0e  5f 00 00 00 07 00 00 00 01 00 00 00 01 21
        let mut r = Reader::new(&STDERR_RECORD);
        let msg_bytes = r.read_string().unwrap();
        r.finish().unwrap();
        assert_eq!(msg_bytes.len(), EXTENDED_DATA_HEADER_LEN + 1);
        let stderr = ChannelExtendedData::decode(msg_bytes).unwrap();
        assert_eq!(stderr.recipient_channel, 7);
        assert_eq!(stderr.data_type_code, extended_data_type::STDERR);
        assert_eq!(stderr.data, b"!");
        let mut enc = [0u8; 18];
        enc[..4].copy_from_slice(&14u32.to_be_bytes());
        assert_eq!(stderr.encode(&mut enc[4..]).unwrap(), 14);
        assert_eq!(enc, STDERR_RECORD);

        // 4. Separate future RFC 9221 DATAGRAM payload: recipient 23 and [0x00, 0xff],
        //    no outer 4-byte stream record prefix:
        //    5e 00 00 00 17 00 00 00 02 00 ff
        let dgram_payload: [u8; 11] = [
            0x5e, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x02, 0x00, 0xff,
        ];
        let dgram = ChannelData::decode(&dgram_payload).unwrap();
        assert_eq!(dgram.recipient_channel, 23);
        assert_eq!(dgram.data, &[0x00, 0xff]);
        let mut enc = [0u8; 11];
        assert_eq!(dgram.encode(&mut enc).unwrap(), 11);
        assert_eq!(enc, dgram_payload);
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Record<'a> {
        Association,
        Data(ChannelData<'a>),
        Extended(ChannelExtendedData<'a>),
    }

    #[derive(Debug, PartialEq, Eq)]
    enum RecordError {
        Cap,
        Length,
        Overflow,
        Type,
        Recipient,
        Association,
        PacketSize,
        Window,
        Capacity,
        Truncated,
    }

    // Test-only model of one receiving direction in draft §8.3 (dual-window
    // baseline). The caller supplies bounded storage, never sized from input.
    struct ExampleStream<'a> {
        buf: &'a mut [u8],
        used: usize,
        cap: u32,
        recipient: u32,
        awaiting_marker: bool,
        maximum: u32,
        window: u32,
    }

    impl<'a> ExampleStream<'a> {
        fn new(buf: &'a mut [u8], cap: u32) -> Self {
            Self {
                buf,
                used: 0,
                cap,
                recipient: 7,
                awaiting_marker: false,
                maximum: 32_768,
                window: 32_768,
            }
        }

        fn fill_to(&mut self, input: &mut &[u8], end: usize) -> Result<bool, RecordError> {
            if end > self.buf.len() {
                return Err(RecordError::Capacity);
            }
            let take = end.saturating_sub(self.used).min(input.len());
            let (chunk, rest) = input.split_at(take);
            self.buf[self.used..self.used + take].copy_from_slice(chunk);
            self.used += take;
            *input = rest;
            Ok(self.used >= end)
        }

        // Stop at the first complete record, leaving any coalesced suffix in input.
        fn next(&mut self, input: &mut &[u8]) -> Result<Option<Record<'_>>, RecordError> {
            use RecordError::*;
            if !self.fill_to(input, 4)? {
                return Ok(None);
            }
            let l = Reader::new(&self.buf[..4]).read_u32().unwrap();
            if l > self.cap {
                return Err(Cap);
            }
            if l < DATA_HEADER_LEN as u32 {
                return Err(Length);
            }
            if !self.fill_to(input, 5)? {
                return Ok(None);
            }
            let kind = self.buf[4];
            let h = match kind {
                msg::CHANNEL_DATA => DATA_HEADER_LEN,
                msg::CHANNEL_EXTENDED_DATA => EXTENDED_DATA_HEADER_LEN,
                _ => return Err(Type),
            };
            let header = u32::try_from(h).map_err(|_| Overflow)?;
            if l < header {
                return Err(Length);
            }
            if !self.fill_to(input, 4 + h)? {
                return Ok(None);
            }
            let mut fields = Reader::new(&self.buf[5..4 + h]);
            if fields.read_u32().unwrap() != self.recipient {
                return Err(Recipient);
            }
            if kind == msg::CHANNEL_EXTENDED_DATA {
                fields.read_u32().unwrap(); // data_type_code
            }
            let n = fields.read_u32().unwrap();
            if header.checked_add(n).ok_or(Overflow)? != l {
                return Err(Length);
            }
            if self.awaiting_marker && (kind != msg::CHANNEL_DATA || n != 0) {
                return Err(Association);
            }
            if n > self.maximum {
                return Err(PacketSize);
            }
            let remaining = self.window.checked_sub(n).ok_or(Window)?;
            let end = usize::try_from(l)
                .map_err(|_| Overflow)?
                .checked_add(4)
                .ok_or(Overflow)?;
            if !self.fill_to(input, end)? {
                return Ok(None);
            }
            let message = &self.buf[4..end];
            let record = if kind == msg::CHANNEL_DATA {
                let data = ChannelData::decode(message).map_err(|_| Length)?;
                if self.awaiting_marker {
                    self.awaiting_marker = false;
                    Record::Association
                } else {
                    Record::Data(data)
                }
            } else {
                Record::Extended(ChannelExtendedData::decode(message).map_err(|_| Length)?)
            };
            self.window = remaining;
            self.used = 0;
            Ok(Some(record))
        }

        fn finish(&self) -> Result<(), RecordError> {
            if self.used != 0 || self.awaiting_marker {
                return Err(RecordError::Truncated);
            }
            Ok(())
        }
    }

    #[test]
    fn quic_mapping_full_size_records_split_prefix_header_and_body() {
        let mut data = [0; 32_768];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = (i * 31) as u8;
        }
        for (h, message_len, record_len, budget_data) in [
            (DATA_HEADER_LEN, 32_777, 32_781, 32_759),
            (EXTENDED_DATA_HEADER_LEN, 32_781, 32_785, 32_755),
        ] {
            let mut encoded = [0; 32_785];
            let out = &mut encoded[4..record_len];
            let (len, expected) = if h == DATA_HEADER_LEN {
                let msg = ChannelData {
                    recipient_channel: 7,
                    data: &data,
                };
                (msg.encode(out).unwrap(), Record::Data(msg))
            } else {
                let msg = ChannelExtendedData {
                    recipient_channel: 7,
                    data_type_code: extended_data_type::STDERR,
                    data: &data,
                };
                (msg.encode(out).unwrap(), Record::Extended(msg))
            };
            assert_eq!(len, h + data.len());
            assert_eq!(len, message_len);
            assert_eq!(4 + len, record_len);
            assert_eq!(32_768usize.checked_sub(h), Some(budget_data));
            let l = u32::try_from(len).unwrap();
            encoded[..4].copy_from_slice(&l.to_be_bytes());
            let wire = &encoded[..record_len];
            let mut buf = [0; 32_785];
            let mut stream = ExampleStream::new(&mut buf, l - 1);
            let mut input = wire;
            assert_eq!(stream.next(&mut input), Err(RecordError::Cap));
            assert_eq!(input, &wire[4..]);

            let mut stream = ExampleStream::new(&mut buf, l);
            let mut start = 0;
            for end in [1, 3, 4, 5, 8, 4 + h - 1, 4 + h, 512, record_len - 1] {
                let mut chunk = &wire[start..end];
                assert_eq!(stream.next(&mut chunk), Ok(None));
                assert!(chunk.is_empty());
                assert_eq!(stream.window, 32_768);
                assert_eq!(stream.finish(), Err(RecordError::Truncated));
                start = end;
            }
            assert_eq!(stream.next(&mut &wire[start..]), Ok(Some(expected)));
            assert_eq!(stream.window, 0);
            assert_eq!(stream.finish(), Ok(()));
        }
    }

    #[test]
    fn quic_mapping_coalesced_records_bind_only_once() {
        let mut buf = [0; 18];
        let mut stream = ExampleStream::new(&mut buf, 14);
        let mut output = [0; 33];
        output[..15].copy_from_slice(&STDOUT_RECORD);
        output[15..].copy_from_slice(&STDERR_RECORD);
        let mut input = output.as_slice();
        assert_eq!(
            stream.next(&mut input),
            Ok(Some(Record::Data(ChannelData {
                recipient_channel: 7,
                data: b"hi"
            })))
        );
        assert_eq!(
            stream.next(&mut input),
            Ok(Some(Record::Extended(ChannelExtendedData {
                recipient_channel: 7,
                data_type_code: extended_data_type::STDERR,
                data: b"!"
            })))
        );
        assert!(input.is_empty());
        assert_eq!(stream.window, 32_768 - 3);

        let mut stream = ExampleStream {
            recipient: 23,
            awaiting_marker: true,
            window: 0,
            ..ExampleStream::new(&mut buf, 11)
        };
        let mut request = [0; 28];
        request[..13].copy_from_slice(&ASSOC_RECORD);
        request[13..].copy_from_slice(&STDOUT_RECORD);
        request[13 + 8] = 23; // same data, addressed to the acceptor
        let mut input = request.as_slice();
        assert_eq!(stream.next(&mut input), Ok(Some(Record::Association)));
        assert_eq!(stream.window, 0);
        assert_eq!(input.len(), 15);
        stream.window = 2;
        assert_eq!(
            stream.next(&mut input),
            Ok(Some(Record::Data(ChannelData {
                recipient_channel: 23,
                data: b"hi"
            })))
        );
        assert!(input.is_empty());
        assert_eq!(
            stream.next(&mut ASSOC_RECORD.as_slice()),
            Ok(Some(Record::Data(ChannelData {
                recipient_channel: 23,
                data: b""
            })))
        );
        assert_eq!(stream.window, 0);
        assert_eq!(stream.finish(), Ok(()));
    }

    #[test]
    fn quic_mapping_invalid_records_stop_before_collecting_data() {
        use RecordError::*;
        let mut buf = [0; 18];
        for (index, value, error, consumed) in [
            (3, 0, Length, 4),
            (3, 8, Length, 4),
            (3, 10, Length, 13),
            (3, 12, Length, 13),
            (4, msg::CHANNEL_EXTENDED_DATA, Length, 5),
            (4, msg::CHANNEL_EOF, Type, 5),
            (8, 23, Recipient, 13),
            (12, 1, Length, 13),
            (12, 3, Length, 13),
        ] {
            let mut wire = STDOUT_RECORD;
            wire[index] = value;
            let mut stream = ExampleStream::new(&mut buf, 14);
            let mut input = wire.as_slice();
            assert_eq!(stream.next(&mut input), Err(error));
            assert_eq!(input, &wire[consumed..]);
            assert_eq!(stream.window, 32_768);
        }
        let mut oversized = STDOUT_RECORD;
        oversized[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        let mut stream = ExampleStream::new(&mut buf, 14);
        let mut input = oversized.as_slice();
        assert_eq!(stream.next(&mut input), Err(Cap));
        assert_eq!(input, &oversized[4..]);

        let mut overflow = STDOUT_RECORD;
        overflow[9..13].copy_from_slice(&u32::MAX.to_be_bytes());
        let mut stream = ExampleStream::new(&mut buf, 14);
        assert_eq!(stream.next(&mut overflow.as_slice()), Err(Overflow));
        for error in [PacketSize, Window, Capacity, Association] {
            let mut stream = ExampleStream::new(&mut buf, 14);
            match error {
                PacketSize => stream.maximum = 1,
                Window => stream.window = 1,
                Capacity => stream.buf = &mut stream.buf[..14],
                Association => stream.awaiting_marker = true,
                _ => unreachable!(),
            }
            let mut input = STDOUT_RECORD.as_slice();
            assert_eq!(stream.next(&mut input), Err(error));
            assert_eq!(input, b"hi");
        }
        let mut stream = ExampleStream {
            awaiting_marker: true,
            ..ExampleStream::new(&mut buf, 14)
        };
        assert_eq!(stream.next(&mut ASSOC_RECORD.as_slice()), Err(Recipient));
        assert!(stream.awaiting_marker);
    }
}
