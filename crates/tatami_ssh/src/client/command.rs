//! Single-use checked RFC 4254 session. The channel engine owns all channel
//! numbers, credit, replies and close state. This layer owns role and ordering.

use super::{CheckedClient, ServiceEvent, ServiceIoError, Snapshot};
use crate::connection::{
    engine::{
        ChannelOutgoing, ConnectionEngine, ConnectionEvent, ConnectionLimits, InboundError,
        LocalBackpressure, LocalRequestId, LocalRequestKind, ProcessExit, ReadChunk,
    },
    opening::{ChannelHandle, Credit, OpenParams, OpeningLimits},
    window::DataStream,
    wire::{Reader, channel::EXTENDED_DATA_HEADER_LEN, namelist::is_valid_name},
};
use crate::tcp::io::handshake::{DuplexConnection, DuplexStep};
use alloc::{vec, vec::Vec};
use core::fmt;
use std::{
    io,
    time::{Duration, Instant},
};

const WINDOW: usize = 65_536;
const MAX_DATA: usize = 32_768;
const CHUNK: usize = 16_384;
const GLOBAL_REQUEST: u8 = 80;
const REQUEST_SUCCESS: u8 = 81;
const REQUEST_FAILURE: u8 = 82;

/// Ordered, untrusted binary output of a remote process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    /// Ordinary channel data.
    Stdout,
    /// Extended channel data type 1.
    Stderr,
}

/// Nonblocking callbacks for [`CheckedClient::exec`]. No callbacks run on
/// background threads. Return `WouldBlock` if not ready; `Interrupted` is also
/// retried. All other errors terminate the operation. Keep each callback
/// bounded: a blocking callback also stalls rekey, expiry and cancellation.
pub trait CommandIo {
    /// Fill a prefix. Zero means permanent EOF. The peer can close before using
    /// all input, including bytes already obtained from this callback.
    fn read_stdin(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Accept a prefix of a nonempty slice, in arrival order. Zero is an error.
    /// Acceptance transfers responsibility for delivery (including any local
    /// flush) to the sink. Never interpret peer bytes as trusted terminal text.
    fn write_output(&mut self, stream: OutputStream, bytes: &[u8]) -> io::Result<usize>;
    /// Return true to abort, dropping the socket and outstanding buffers.
    fn cancelled(&self) -> bool {
        false
    }
    /// Consume a local request for a fresh key exchange. Duplicate requests
    /// during a rekey coalesce. Automatic and peer exchanges need no callback.
    fn take_rekey_request(&mut self) -> bool {
        false
    }
}

/// One accepted exec with all output delivered and the close exchange finished.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommandOutcome {
    /// `None` means the peer supplied no exit indication. Signal fields are
    /// untrusted bytes, not safe diagnostic text.
    pub exit: Option<ProcessExit>,
}

impl CommandOutcome {
    /// Only an explicit zero status establishes success.
    pub fn success(&self) -> bool {
        self.exit == Some(ProcessExit::Status(0))
    }
}

/// Terminal failure. A command may have run even when its outcome was lost.
#[derive(Debug)]
#[non_exhaustive]
pub enum CommandError {
    /// Empty, contains NUL, or exceeds 16,384 UTF-8 bytes.
    InvalidCommand,
    /// A permanent local capacity limit, not a peer protocol violation.
    Capacity,
    /// SSH channel open failure reason. No remote diagnostic is rendered.
    OpenRefused(u32),
    /// The peer returned failure for our exec request.
    ExecRefused,
    /// Channel closed before the peer accepted the request.
    ClosedBeforeReply,
    /// Malformed, misdirected or out-of-order connection message.
    Protocol,
    /// The original deadline elapsed.
    TimedOut,
    /// The retained policy's monotonic validity ended.
    Expired,
    /// The caller withdrew authority.
    Cancelled,
    /// Local producer or sink failed.
    Io(io::Error),
    /// Lost transport, failed exchange or ambiguous socket write. Never replay.
    Transport(ServiceIoError),
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidCommand => "invalid SSH command string",
            Self::Capacity => "SSH command exceeds a local capacity limit",
            Self::OpenRefused(code) => return write!(f, "session open refused ({code})"),
            Self::ExecRefused => "remote exec refused",
            Self::ClosedBeforeReply => "session closed before exec acceptance",
            Self::Protocol => "invalid SSH connection message or ordering",
            Self::TimedOut => "command deadline elapsed",
            Self::Expired => "TCP policy validity ended",
            Self::Cancelled => "command cancelled",
            Self::Io(e) => return e.fmt(f),
            Self::Transport(e) => return e.fmt(f),
        })
    }
}
impl std::error::Error for CommandError {}

type Result<T> = core::result::Result<T, CommandError>;

impl CheckedClient {
    /// Consume the checked TCP connection for **one** non-PTY session and exec.
    /// Supply a single nonempty command string (at most 16 KiB, no NUL), not
    /// argv. The remote server typically interprets it through a shell; never
    /// join untrusted arguments. No command, key or connection is retried.
    ///
    /// The absolute deadline includes open, rekeys, output drain and disconnect
    /// and cannot extend policy validity. Cancellation is sampled between turns
    /// and around callbacks; idle waits are at most 1 ms (excluding scheduling,
    /// synchronous providers and caller code). Unknown extended data types are
    /// consumed and discarded under the same window. One blocked sink can delay
    /// all later records on TCP. An error does not prove the command did not run.
    pub fn exec(
        self,
        command: &str,
        io: &mut impl CommandIo,
        deadline: Instant,
    ) -> Result<CommandOutcome> {
        let mut snapshot = self.snapshot;
        let budget = Budget {
            end: snapshot.cap(deadline),
            expiry: snapshot.expiry,
        };
        budget.check(io, Instant::now)?;
        let socket = self
            .client
            .into_connection()
            .into_duplex()
            .map_err(CommandError::Transport)?;
        let session = Session::new(command, socket.max_payload())?;
        session.run(
            &mut CheckedPort {
                socket,
                snapshot: &mut snapshot,
            },
            io,
            budget,
        )
    }
}

#[derive(PartialEq, Eq)]
enum Phase {
    Opening,
    AwaitOpen,
    Queued(LocalRequestId),
    AwaitExec(LocalRequestId),
    Running,
    Draining,
    Closed,
}

struct Session<'a> {
    command: &'a str,
    engine: ConnectionEngine,
    handle: ChannelHandle,
    phase: Phase,
    outcome: Option<CommandOutcome>,
    global_failures: u8,
    input: Vec<u8>,
    unread: core::ops::Range<usize>,
    eof: bool,
    output: Option<(OutputStream, Vec<u8>, usize)>,
    frame: Vec<u8>,
    blocked: Option<(Vec<u8>, LocalBackpressure)>,
}

impl<'a> Session<'a> {
    fn new(command: &'a str, payload_capacity: usize) -> Result<Self> {
        if command.is_empty() || command.len() > CHUNK || command.contains('\0') {
            return Err(CommandError::InvalidCommand);
        }
        if payload_capacity < MAX_DATA + EXTENDED_DATA_HEADER_LEN {
            return Err(CommandError::Capacity);
        }
        let limits = ConnectionLimits {
            // Never authorize a peer open, even during the final drain.
            opening: OpeningLimits {
                max_channels: 1,
                max_pending_incoming: 0,
                ..OpeningLimits::default()
            },
            max_channel_recv_bytes: WINDOW,
            max_channel_recv_messages: 64,
            max_channel_send_bytes: CHUNK,
            max_channel_send_messages: 1,
            max_control_messages: 16,
            max_control_bytes: MAX_DATA,
            max_events: 8,
            ..ConnectionLimits::default()
        };
        let mut engine = ConnectionEngine::new(limits);
        let handle = engine
            .open(OpenParams {
                channel_type: b"session".to_vec(),
                local: Credit {
                    initial_window_size: WINDOW as u32,
                    maximum_packet_size: MAX_DATA as u32,
                },
                type_specific: Vec::new(),
            })
            .map_err(|_| CommandError::Capacity)?;
        Ok(Self {
            command,
            engine,
            handle,
            phase: Phase::Opening,
            outcome: None,
            global_failures: 0,
            input: vec![0; CHUNK],
            unread: 0..0,
            eof: false,
            output: None,
            frame: vec![0; MAX_DATA],
            blocked: None,
        })
    }

    fn receive(&mut self, bytes: Vec<u8>) -> Result<()> {
        if let [GLOBAL_REQUEST, body @ ..] = bytes.as_slice() {
            // RFC 4254 §4. The extension tail (including hostkeys-00) is opaque;
            // it never updates the trust snapshot or enters a channel reply FIFO.
            let mut r = Reader::new(body);
            if !is_valid_name(r.read_string().map_err(|_| CommandError::Protocol)?) {
                return Err(CommandError::Protocol);
            }
            if r.read_bool().map_err(|_| CommandError::Protocol)? {
                self.global_failures = self
                    .global_failures
                    .checked_add(1)
                    .ok_or(CommandError::Capacity)?;
            }
            return Ok(());
        }
        // This client sends no global requests. Their replies cannot answer exec.
        if matches!(bytes.as_slice(), [REQUEST_SUCCESS | REQUEST_FAILURE, ..]) {
            return Err(CommandError::Protocol);
        }
        match self.engine.handle_payload(&bytes) {
            Ok(()) => self.events(),
            Err(InboundError::Backpressure(reason)) => {
                self.blocked = Some((bytes, reason));
                Ok(())
            }
            Err(InboundError::Unfittable(_)) => Err(CommandError::Capacity),
            Err(_) => Err(CommandError::Protocol),
        }
    }

    fn events(&mut self) -> Result<()> {
        use ConnectionEvent as Event;
        while let Some(event) = self.engine.poll_event() {
            match event {
                Event::Established {
                    handle,
                    peer_type_specific,
                    peer,
                    ..
                } if self.phase == Phase::AwaitOpen
                    && handle == self.handle
                    && peer_type_specific.is_empty()
                    && peer.maximum_packet_size > 0 =>
                {
                    let id = self
                        .engine
                        .send_exec(handle, self.command.as_bytes(), true)
                        .map_err(|_| CommandError::Capacity)?
                        .ok_or(CommandError::Protocol)?;
                    self.phase = Phase::Queued(id);
                }
                Event::Refused {
                    handle,
                    reason_code,
                    ..
                } if self.phase == Phase::AwaitOpen && handle == self.handle => {
                    return Err(CommandError::OpenRefused(reason_code));
                }
                Event::RequestReply {
                    handle,
                    request_id,
                    kind: LocalRequestKind::Exec,
                    succeeded,
                } if handle == self.handle && self.phase == Phase::AwaitExec(request_id) => {
                    if !succeeded {
                        return Err(CommandError::ExecRefused);
                    }
                    self.phase = Phase::Running;
                }
                Event::ExecRequested {
                    handle, request_id, ..
                } => {
                    self.engine
                        .refuse_exec(handle, request_id)
                        .map_err(|_| CommandError::Capacity)?;
                }
                Event::IncomingRefusedByLimit { .. }
                | Event::UnsupportedRequest { .. }
                | Event::WriteUnblocked { .. } => {}
                Event::ProcessExit { .. }
                    if matches!(self.phase, Phase::AwaitExec(_) | Phase::Running) => {}
                Event::DataAvailable { .. } | Event::PeerEof { .. }
                    if self.phase == Phase::Running => {}
                Event::PeerClosed { .. } if self.phase == Phase::Running => {
                    self.phase = Phase::Draining
                }
                Event::Closed {
                    exit,
                    discarded_recv_bytes: 0,
                    abandoned_local_requests: 0,
                    ..
                } if matches!(self.phase, Phase::Running | Phase::Draining) => {
                    self.outcome = Some(CommandOutcome { exit });
                    self.phase = Phase::Closed;
                }
                Event::PeerClosed { .. } | Event::Closed { .. } => {
                    return Err(CommandError::ClosedBeforeReply);
                }
                _ => return Err(CommandError::Protocol),
            }
        }
        Ok(())
    }

    fn input(
        &mut self,
        io: &mut impl CommandIo,
        budget: Budget,
        now: impl Fn() -> Instant,
    ) -> Result<bool> {
        if self.phase != Phase::Running
            || self.eof
            || self.engine.process_exit(self.handle).is_some()
            || self.engine.peek_outgoing().is_some()
        {
            return Ok(false);
        }
        if self.unread.is_empty() {
            let read = io.read_stdin(&mut self.input);
            budget.check(io, now)?;
            let Some(n) = transfer(read, CHUNK)? else {
                return Ok(false);
            };
            if n == 0 {
                self.engine
                    .send_eof(self.handle)
                    .map_err(|_| CommandError::Capacity)?;
                self.eof = true;
                return Ok(true);
            }
            self.unread = 0..n;
        }
        let n = self
            .engine
            .write_data(
                self.handle,
                DataStream::Normal,
                &self.input[self.unread.clone()],
            )
            .map_err(|_| CommandError::Capacity)?;
        self.unread.start += n;
        Ok(n != 0)
    }

    fn output(&mut self, io: &mut impl CommandIo) -> Result<bool> {
        if let Some((stream, bytes, offset)) = &mut self.output {
            let suffix = &bytes[*offset..];
            let Some(n) = transfer(io.write_output(*stream, suffix), suffix.len())? else {
                return Ok(false);
            };
            if n == 0 {
                return Err(CommandError::Io(io::ErrorKind::WriteZero.into()));
            }
            *offset += n;
            if *offset == bytes.len() {
                self.output = None;
            }
            return Ok(true);
        }
        if self.engine.total_recv_messages() == 0 {
            return Ok(false);
        }
        let ReadChunk::Data { stream, bytes } = self
            .engine
            .read_chunk(self.handle, CHUNK)
            .map_err(|_| CommandError::Protocol)?
        else {
            return Err(CommandError::Protocol);
        };
        if !bytes.is_empty() {
            let stream = match stream {
                DataStream::Normal => Some(OutputStream::Stdout),
                DataStream::Extended(1) => Some(OutputStream::Stderr),
                DataStream::Extended(_) => None,
            };
            self.output = stream.map(|s| (s, bytes, 0));
        }
        self.events()?; // Reading the last queued bytes may retire a peer-closed handle.
        Ok(true)
    }
}

fn transfer(result: io::Result<usize>, limit: usize) -> Result<Option<usize>> {
    match result {
        Ok(n) if n <= limit => Ok(Some(n)),
        Ok(_) => Err(CommandError::Io(io::ErrorKind::InvalidData.into())),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(CommandError::Io(e)),
    }
}

#[path = "command_driver.rs"]
mod driver;
use driver::{Budget, CheckedPort};

#[cfg(test)]
#[path = "command_tests.rs"]
mod tests;
