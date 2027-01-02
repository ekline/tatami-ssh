//! Blocking host driver for the portable client handshake (requires `std`
//! and `kex`).
//!
//! [`run_handshake`] drives a [`ClientHandshake`] over a connected
//! `TcpStream`: it writes whatever the state machine queues (handling
//! partial writes; the serialized bytes are written from one buffer and
//! the state machine is never asked to reserialize), reads at most
//! [`ClientHandshake::room`] bytes at a time, answers the trust question
//! with the caller's [`HostTrustPolicy`], and shuts the socket down when the
//! state machine finishes. RSA, ECDSA P-256 and opt-in composite keys are offered and
//! verified only when the caller passes a [`SignatureProvider`].
//!
//! [`establish_service`] drives the same verified handshake but returns
//! the connected socket and live packet state instead of disconnecting.
//! For automatic rekeying, capture an `Instant` before establishment and
//! pass it and the returned pair to [`ServiceConnection::new`].
//!
//! # Deadline
//!
//! One deadline, [`HandshakeIo::overall_timeout`], runs from the call to
//! `run_handshake` (connect success) until the state machine finishes and
//! covers every write and read. Synchronous verification and trust callbacks
//! cannot be interrupted; the deadline is checked before asking for trust,
//! applying the decision, handing off the service and each socket operation; a write or read that runs out of it ends the run
//! as [`HandshakeEnd::TimedOut`] with the phase reached. A write failure on
//! the final KEX rejection notice does not replace the protocol failure.
//!
//! # Entropy
//!
//! [`OsEntropy`] adapts `getrandom` to `rand_core`. The state machine uses
//! only the fallible `try_fill_bytes`; an entropy failure is reported as an
//! `io::Error` from `run_handshake`, never panicked on.
//!
//! # Testing seam
//!
//! The driver body (`run_handshake_on`, crate-private) is generic over the
//! crate-private `Conn`/`Clock` seam so its deadline arithmetic and fault
//! handling can be exercised deterministically against a scripted server
//! (see the tests).

use std::boxed::Box;
use std::io;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::string::{String, ToString};
use std::time::{Duration, Instant};

use rand_core::{CryptoRng, CryptoRngCore, RngCore};
use tatami_ssh_keys::provider::SignatureProvider;
use tatami_ssh_keys::trust::HostTrustPolicy;

use super::seam::{Clock, Conn, SystemClock, remaining_until, write_all_by};
use super::{ConnectError, IoConfig, connect, is_timeout};
use crate::handshake::{
    ClientHandshake, HandshakeConfig, HandshakeInitError, HandshakeOutcome, HandshakeReport,
    LifetimeQuota, Phase, RekeyPolicy, ScheduleError, ScheduledTransport, ServiceError,
    ServiceStep, ServiceTransport, Step,
};

mod duplex;
pub use duplex::{DuplexConnection, DuplexStep};

/// Host-side timing policy for a handshake run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeIo {
    /// Shared budget for all address attempts, starting after name resolution.
    pub connect_timeout: Duration,
    /// Single deadline from connect success to a terminal outcome,
    /// covering every write and read.
    pub overall_timeout: Duration,
    /// Requested read size, clamped to 1–65536 bytes and limited by handshake room.
    pub read_chunk: usize,
}

impl Default for HandshakeIo {
    fn default() -> Self {
        HandshakeIo {
            connect_timeout: Duration::from_secs(10),
            overall_timeout: Duration::from_secs(15),
            read_chunk: 4096,
        }
    }
}

impl HandshakeIo {
    /// Resolves synchronously without a timeout, then connects under
    /// [`HandshakeIo::connect_timeout`] (see [`super::connect`]).
    pub fn connect(&self, host: &str, port: u16) -> Result<TcpStream, ConnectError> {
        connect(
            host,
            port,
            &IoConfig {
                connect_timeout: self.connect_timeout,
                read_timeout: self.overall_timeout,
                max_connect_attempts: IoConfig::default().max_connect_attempts,
                read_chunk: self.read_chunk,
            },
        )
    }
}

/// Why a run stopped, from the host's point of view.
#[derive(Debug)]
pub enum HandshakeEnd {
    /// The state machine produced a terminal outcome.
    Finished(HandshakeOutcome),
    /// The overall deadline passed.
    TimedOut {
        /// Phase when the deadline passed.
        phase: Phase,
        /// Bytes buffered but unconsumed at that point.
        pending_bytes: usize,
    },
    /// The socket failed.
    Io {
        /// Phase when the error occurred.
        phase: Phase,
        /// The error.
        error: io::Error,
    },
}

impl HandshakeEnd {
    /// Short label for reports.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            HandshakeEnd::Finished(o) => o.to_string(),
            HandshakeEnd::TimedOut { phase, .. } => std::format!("timed out while {phase}"),
            HandshakeEnd::Io { phase, error } => {
                std::format!("socket error while {phase}: {error}")
            }
        }
    }

    /// `true` only for [`HandshakeOutcome::Completed`].
    #[must_use]
    pub fn is_complete(&self) -> bool {
        matches!(self, HandshakeEnd::Finished(o) if o.is_complete())
    }
}

/// Everything observed during one run.
#[derive(Debug)]
pub struct HandshakeRun {
    /// Address that actually connected.
    pub peer: SocketAddr,
    /// Local address of the connection.
    pub local: SocketAddr,
    /// The state machine's report at the end.
    pub report: HandshakeReport,
    /// How the run ended.
    pub end: HandshakeEnd,
    /// Wall-clock time from the call to `end`.
    pub elapsed: Duration,
}

/// OS entropy through `getrandom`, for [`ClientHandshake::new`].
///
/// The handshake calls only `try_fill_bytes`. The infallible `fill_bytes`
/// required by the trait panics on an OS failure, as `rand_core` specifies
/// for generators that cannot otherwise report one; nothing in this crate
/// calls it.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl RngCore for OsEntropy {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_ne_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_ne_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest)
            .expect("OS entropy source failed; use try_fill_bytes to handle this");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        getrandom::getrandom(dest).map_err(|e| rand_core::Error::from(e.code()))
    }
}

impl CryptoRng for OsEntropy {}

/// Runs a handshake over an already connected stream, then shuts the socket
/// down. The overall deadline starts when this function is called.
///
/// Returns `Err` only for failures before any byte is exchanged: the
/// invalid timeout, socket address lookup, or handshake initialization.
/// Initialization errors retain [`HandshakeInitError`] in [`io::Error::get_ref`];
/// entropy failures use [`io::ErrorKind::Other`], not `InvalidInput`.
pub fn run_handshake(
    mut stream: TcpStream,
    config: HandshakeConfig,
    policy: &dyn HostTrustPolicy,
    provider: Option<Box<dyn SignatureProvider + Send>>,
    io: &HandshakeIo,
) -> io::Result<HandshakeRun> {
    let started = Instant::now();
    let deadline = super::checked_deadline(started, io.overall_timeout)?;
    let peer = stream.peer_addr()?;
    let local = stream.local_addr()?;
    let mut handshake = new_client(config, provider)?;

    let _ = stream.set_nodelay(true);

    let end = run_handshake_on(
        &mut stream,
        &SystemClock,
        &mut handshake,
        policy,
        deadline,
        io.read_chunk,
    );

    // Best effort: our DISCONNECT (if any) has been written; the peer sees
    // an orderly close either way.
    let _ = stream.shutdown(Shutdown::Both);

    Ok(HandshakeRun {
        peer,
        local,
        report: handshake.report(),
        end,
        elapsed: started.elapsed(),
    })
}

fn new_client(
    config: HandshakeConfig,
    provider: Option<Box<dyn SignatureProvider + Send>>,
) -> io::Result<ClientHandshake> {
    match provider {
        Some(p) => ClientHandshake::with_signature_provider(config, &mut OsEntropy, p),
        None => ClientHandshake::new(config, &mut OsEntropy),
    }
    .map_err(init_error)
}

fn init_error(error: HandshakeInitError) -> io::Error {
    let kind = match error {
        HandshakeInitError::Entropy(_) => io::ErrorKind::Other,
        _ => io::ErrorKind::InvalidInput,
    };
    io::Error::new(kind, error)
}

/// Establishes a server-verified TCP transport without the diagnostic exit.
/// Returns the original socket with its original read/write timeouts restored.
/// Call [`ServiceTransport::step`] **before** the next socket read: bytes
/// after `SERVICE_ACCEPT` may already be buffered and require a rekey reply.
/// The caller supplies fresh entropy and owns deadlines and I/O after handoff.
/// An establishment error drops the socket; no partial session is returned.
/// This function does not authenticate a user or schedule rekeying.
pub fn establish_service(
    stream: TcpStream,
    config: HandshakeConfig,
    policy: &dyn HostTrustPolicy,
    provider: Option<Box<dyn SignatureProvider + Send>>,
    io: &HandshakeIo,
) -> Result<(TcpStream, ServiceTransport), HandshakeEnd> {
    establish(stream, config, policy, provider, io, None)
}

/// Like [`establish_service`], but stops at the earlier of `deadline` and
/// [`HandshakeIo::overall_timeout`]. Synchronous callbacks cannot be interrupted;
/// expired results are discarded. The caller owns deadlines after handoff.
pub fn establish_service_until(
    stream: TcpStream,
    config: HandshakeConfig,
    policy: &dyn HostTrustPolicy,
    provider: Option<Box<dyn SignatureProvider + Send>>,
    io: &HandshakeIo,
    deadline: Instant,
) -> Result<(TcpStream, ServiceTransport), HandshakeEnd> {
    establish(stream, config, policy, provider, io, Some(deadline))
}

fn establish(
    mut stream: TcpStream,
    config: HandshakeConfig,
    policy: &dyn HostTrustPolicy,
    provider: Option<Box<dyn SignatureProvider + Send>>,
    io: &HandshakeIo,
    cap: Option<Instant>,
) -> Result<(TcpStream, ServiceTransport), HandshakeEnd> {
    let setup = |error| HandshakeEnd::Io {
        phase: Phase::ServerIdentification,
        error,
    };
    let started = Instant::now();
    let budget = cap.map_or(io.overall_timeout, |end| {
        io.overall_timeout
            .min(end.saturating_duration_since(started))
    });
    let deadline = super::checked_deadline(started, budget).map_err(setup)?;
    if started >= deadline {
        return Err(HandshakeEnd::TimedOut {
            phase: Phase::ServerIdentification,
            pending_bytes: 0,
        });
    }
    let read_timeout = stream.read_timeout().map_err(setup)?;
    let write_timeout = stream.write_timeout().map_err(setup)?;
    let mut handshake = new_client(config, provider).map_err(setup)?;
    if let Some(end) = drive_on(
        &mut stream,
        &SystemClock,
        &mut handshake,
        policy,
        deadline,
        io.read_chunk,
        RunMode::Establish,
    ) {
        return Err(end);
    }
    stream
        .set_read_timeout(read_timeout)
        .and_then(|()| stream.set_write_timeout(write_timeout))
        .map_err(|error| HandshakeEnd::Io {
            phase: Phase::Established,
            error,
        })?;
    let pending_bytes = handshake.pending_bytes();
    let service = handshake
        .into_service()
        .expect("driver stopped at service acceptance");
    if Instant::now() >= deadline {
        return Err(HandshakeEnd::TimedOut {
            phase: Phase::Established,
            pending_bytes,
        });
    }
    Ok((stream, service))
}

/// A delivered service message or the completion of one key exchange.
#[derive(PartialEq, Eq)]
pub enum ServiceEvent {
    /// Upper-layer bytes, including the message number. Deliver once, in order.
    Payload(std::vec::Vec<u8>),
    /// Both directions switched keys. A pending send can be retried.
    Rekeyed,
}

impl std::fmt::Debug for ServiceEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Payload(bytes) => write!(f, "Payload({} bytes)", bytes.len()),
            Self::Rekeyed => f.write_str("Rekeyed"),
        }
    }
}

/// Result of driving a [`ServiceConnection`] up to a nonterminal poll wake-up.
#[derive(Debug, PartialEq, Eq)]
pub enum DriveOutcome {
    /// A delivered upper-layer payload or completed rekey.
    Event(ServiceEvent),
    /// Buffered traffic was drained and `poll_until` elapsed without a new
    /// event; the connection remains live.
    Idle,
}

/// Service driver failures. Only [`Self::Busy`] is recoverable.
#[derive(Debug)]
pub enum ServiceIoError {
    /// Not accepted. Drain pending writes and drive any rekey through
    /// `Rekeyed`, then retry unchanged.
    Busy,
    /// The caller's absolute deadline elapsed.
    TimedOut,
    /// Portable transport failure, including rekey completion timeout.
    Schedule(ScheduleError),
    /// Socket failure, including EOF or a zero-length write.
    Io(io::Error),
    /// The connection has been disconnected or discarded after a terminal error.
    Closed,
}

impl std::fmt::Display for ServiceIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("write or key exchange in progress"),
            Self::TimedOut => f.write_str("service operation deadline elapsed"),
            Self::Schedule(error) => write!(f, "service transport: {error}"),
            Self::Io(error) => error.fmt(f),
            Self::Closed => f.write_str("service connection closed"),
        }
    }
}

impl std::error::Error for ServiceIoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Schedule(e) => Some(e),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ServiceIoError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ScheduleError> for ServiceIoError {
    fn from(error: ScheduleError) -> Self {
        match error {
            ScheduleError::Service(ServiceError::Busy) => Self::Busy,
            other => Self::Schedule(other),
        }
    }
}

/// A blocking, automatically rekeyed TCP service. This does not log in a user.
///
/// There is no background worker. Call [`Self::drive`] even while idle, and
/// again after handling each event: more input may already be buffered. In
/// particular, drive promptly after a request, a busy send or a successful
/// send that starts a rekey. Do not leave the connection unattended past its
/// next wake-up. Caller deadlines are absolute and terminal, not poll timers.
/// Except for [`ServiceIoError::Busy`], errors discard both socket and keys.
pub struct ServiceConnection {
    live: Option<Live<TcpStream, SystemClock>>,
}

impl ServiceConnection {
    /// Adopt the untouched pair from [`establish_service`]. Capture `started`
    /// with `Instant::now()` **before** calling it: establishment time counts
    /// conservatively towards the age of both initial keys. Use a blocking
    /// socket without other readers or writers. The driver sets its timeouts.
    /// Choose [`LifetimeQuota::Keep`] to retain the original packet budget;
    /// [`LifetimeQuota::Unlimited`] explicitly opts out of that lifetime cap.
    pub fn new(
        established: (TcpStream, ServiceTransport),
        started: Instant,
        policy: RekeyPolicy,
        quota: LifetimeQuota,
    ) -> Result<Self, ServiceIoError> {
        Ok(Self {
            live: Some(Live::new(established, SystemClock, started, policy, quota)?),
        })
    }

    /// Read-only transport metadata (session ID, host, service and extensions),
    /// or `None` after a terminal error.
    pub fn transport(&self) -> Option<&ScheduledTransport> {
        self.live.as_ref().map(|live| &live.transport)
    }

    /// Whether a pending or active exchange currently pauses new sends.
    /// Does not advance timers; returns false for a closed connection.
    pub fn is_rekeying(&self) -> bool {
        self.transport()
            .is_some_and(ScheduledTransport::is_rekeying)
    }

    /// Absolute age or completion wake-up, or `None` if closed or beyond the
    /// platform's `Instant` range. `drive` handles these timers internally.
    pub fn next_wakeup(&self) -> Option<Instant> {
        let live = self.live.as_ref()?;
        live.started.checked_add(live.transport.next_wakeup())
    }

    /// Request a rekey without socket I/O. Duplicate requests coalesce.
    /// Call [`Self::drive`] immediately to progress the exchange.
    pub fn request_rekey(&mut self) -> Result<(), ServiceIoError> {
        operate(&mut self.live, Live::request_rekey)
    }

    /// Permits one pre-`USERAUTH_SUCCESS` `EXT_INFO` while awaiting a signed
    /// authentication reply (RFC 8308 §2.4).
    pub fn allow_late_ext_info(&mut self) -> Result<(), ServiceIoError> {
        operate(&mut self.live, |live| {
            Ok(live.transport.allow_late_ext_info()?)
        })
    }

    /// Seal and fully write one service payload (including message number)
    /// by `deadline`. Never reads. On [`ServiceIoError::Busy`] retain the
    /// unchanged payload and handle all events through [`ServiceEvent::Rekeyed`]
    /// before retrying. On success never resend, even if a timer fired mid-write.
    pub fn send(&mut self, payload: &[u8], deadline: Instant) -> Result<(), ServiceIoError> {
        operate(&mut self.live, |live| live.send(payload, deadline))
    }

    /// Process buffered input, rekey writes and idle timers until the next
    /// payload or `Rekeyed`. Keep the same `deadline` across calls to bound
    /// a whole operation, including delivery of in-flight messages.
    pub fn drive(&mut self, deadline: Instant) -> Result<ServiceEvent, ServiceIoError> {
        operate(&mut self.live, |live| live.drive(deadline, &mut OsEntropy))
    }

    /// Process buffered input, rekey writes and timers until an event, the
    /// nonterminal `poll_until` wake-up, or the terminal `deadline`.
    ///
    /// Buffered packets are drained and any sealed packet write is finished
    /// (bounded by `deadline`) before returning [`DriveOutcome::Idle`]. Only
    /// waiting for fresh socket input yields `Idle` at `poll_until`, leaving
    /// the connection healthy so the caller can check a pending signer or
    /// cancellation token. Reaching `deadline` remains terminal.
    pub fn drive_until(
        &mut self,
        poll_until: Instant,
        deadline: Instant,
    ) -> Result<DriveOutcome, ServiceIoError> {
        operate(&mut self.live, |live| {
            live.drive_until(poll_until, deadline, &mut OsEntropy)
        })
    }

    /// Consume the connection, seal and write a final protected `DISCONNECT`
    /// (`BY_APPLICATION`) by `deadline`, and shut down the socket.
    pub fn disconnect(mut self, deadline: Instant) -> Result<(), ServiceIoError> {
        let live = self.live.take().ok_or(ServiceIoError::Closed)?;
        let conn = live.disconnect(deadline)?;
        let _ = conn.shutdown(std::net::Shutdown::Both);
        Ok(())
    }
}

struct Live<C, K> {
    conn: C,
    clock: K,
    started: Instant,
    transport: ScheduledTransport,
}

fn operate<L, T>(
    live: &mut Option<L>,
    op: impl FnOnce(&mut L) -> Result<T, ServiceIoError>,
) -> Result<T, ServiceIoError> {
    let result = op(live.as_mut().ok_or(ServiceIoError::Closed)?);
    if !matches!(result, Ok(_) | Err(ServiceIoError::Busy)) {
        *live = None;
    }
    result
}

fn elapsed(started: Instant, now: Instant) -> Result<Duration, ScheduleError> {
    now.checked_duration_since(started)
        .ok_or(ScheduleError::InvalidTime)
}

impl<C: Conn, K: Clock> Live<C, K> {
    fn new(
        (conn, service): (C, ServiceTransport),
        clock: K,
        started: Instant,
        policy: RekeyPolicy,
        quota: LifetimeQuota,
    ) -> Result<Self, ServiceIoError> {
        let now = elapsed(started, clock.now())?;
        let transport = service.schedule(policy, quota, Duration::ZERO, now)?;
        Ok(Self {
            conn,
            clock,
            started,
            transport,
        })
    }

    fn request_rekey(&mut self) -> Result<(), ServiceIoError> {
        self.transport
            .request_rekey(elapsed(self.started, self.clock.now())?)?;
        Ok(())
    }

    fn now(&self, deadline: Instant) -> Result<Duration, ServiceIoError> {
        let now = self.clock.now();
        if now >= deadline {
            return Err(ServiceIoError::TimedOut);
        }
        Ok(elapsed(self.started, now)?)
    }

    // Compare in elapsed time so even a very distant age limit need not fit
    // in an Instant. None means tick before trying another socket operation.
    fn timeout(&self, deadline: Instant) -> Result<Option<Duration>, ServiceIoError> {
        let now = self.now(deadline)?;
        let until = elapsed(self.started, deadline)?.min(self.transport.next_wakeup());
        Ok(until.checked_sub(now).filter(|d| !d.is_zero()))
    }

    fn send(&mut self, payload: &[u8], deadline: Instant) -> Result<(), ServiceIoError> {
        let result = self.transport.send(self.now(deadline)?, payload);
        self.transport.tick(self.now(deadline)?)?;
        self.write(&result?, deadline)
    }

    fn write(&mut self, mut bytes: &[u8], deadline: Instant) -> Result<(), ServiceIoError> {
        loop {
            // A timer can arm a request here, but stepping before the sealed
            // suffix is drained would put KEXINIT inside a service packet.
            self.transport.tick(self.now(deadline)?)?;
            if bytes.is_empty() {
                return Ok(());
            }
            let Some(timeout) = self.timeout(deadline)? else {
                continue;
            };
            self.conn.set_write_timeout(Some(timeout))?;
            if self.timeout(deadline)?.is_none() {
                continue;
            }
            match self.conn.write(bytes) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted || is_timeout(&e) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn disconnect(mut self, deadline: Instant) -> Result<C, ServiceIoError> {
        let now = self.now(deadline)?;
        let bytes = self.transport.disconnect(now)?;
        write_all_by(&mut self.conn, &self.clock, &bytes, deadline).map_err(|e| {
            if is_timeout(&e) {
                ServiceIoError::TimedOut
            } else {
                ServiceIoError::Io(e)
            }
        })?;
        let _ = self.conn.flush();
        Ok(self.conn)
    }

    fn drive(
        &mut self,
        deadline: Instant,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<ServiceEvent, ServiceIoError> {
        match self.drive_until(deadline, deadline, rng)? {
            DriveOutcome::Event(ev) => Ok(ev),
            DriveOutcome::Idle => Err(ServiceIoError::TimedOut),
        }
    }

    fn drive_until(
        &mut self,
        poll_until: Instant,
        deadline: Instant,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<DriveOutcome, ServiceIoError> {
        let mut buf = [0; 8192];
        loop {
            let now = self.now(deadline)?;
            let completion = self
                .transport
                .is_rekeying()
                .then(|| self.transport.next_wakeup());
            let action = self.transport.step_one(now, rng);
            // Even buffered input can take time to authenticate. Check the
            // previous deadline before reporting completion or delivering data.
            let after = self.now(deadline)?;
            if completion.is_some_and(|end| after >= end) {
                return Err(ScheduleError::TimedOut.into());
            }
            let action = action?;
            if matches!(action, Some(ServiceStep::Rekeyed)) {
                self.transport.commit_rekey(after)?;
            } else {
                self.transport.tick(after)?;
            }
            let Some(action) = action else { continue };
            match action {
                ServiceStep::Write(bytes) => self.write(&bytes, deadline)?,
                ServiceStep::Payload(bytes) => {
                    return Ok(DriveOutcome::Event(ServiceEvent::Payload(bytes)));
                }
                ServiceStep::Rekeyed => return Ok(DriveOutcome::Event(ServiceEvent::Rekeyed)),
                // The post-step tick may have just queued a local proposal.
                ServiceStep::NeedInput if completion.is_none() && self.transport.is_rekeying() => {
                    continue;
                }
                ServiceStep::NeedInput => {
                    let now_inst = self.clock.now();
                    if now_inst >= deadline {
                        return Err(ServiceIoError::TimedOut);
                    }
                    let now_elapsed = elapsed(self.started, now_inst)?;
                    if now_elapsed >= self.transport.next_wakeup() {
                        continue;
                    }
                    if now_inst >= poll_until {
                        return Ok(DriveOutcome::Idle);
                    }
                    let wake_elapsed = elapsed(self.started, deadline.min(poll_until))?
                        .min(self.transport.next_wakeup());
                    let Some(timeout) = wake_elapsed
                        .checked_sub(now_elapsed)
                        .filter(|d| !d.is_zero())
                    else {
                        continue;
                    };
                    self.conn.set_read_timeout(Some(timeout))?;
                    if self.timeout(deadline)?.is_none() {
                        continue;
                    }
                    let want = self.transport.room().min(buf.len());
                    match self.conn.read(&mut buf[..want]) {
                        Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                        Ok(n) => self.transport.feed(self.now(deadline)?, &buf[..n])?,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted || is_timeout(&e) => {
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
    }
}

/// The diagnostic driver body over the testing seam.
pub(crate) fn run_handshake_on<C: Conn, K: Clock>(
    conn: &mut C,
    clock: &K,
    handshake: &mut ClientHandshake,
    policy: &dyn HostTrustPolicy,
    deadline: Instant,
    chunk: usize,
) -> HandshakeEnd {
    drive_on(
        conn,
        clock,
        handshake,
        policy,
        deadline,
        chunk,
        RunMode::Diagnostic,
    )
    .expect("diagnostic always runs to a terminal outcome")
}

enum RunMode {
    Diagnostic,
    Establish,
}

/// `None` is the handoff boundary; `Some` is terminal (including a completed diagnostic).
fn drive_on<C: Conn, K: Clock>(
    conn: &mut C,
    clock: &K,
    handshake: &mut ClientHandshake,
    policy: &dyn HostTrustPolicy,
    deadline: Instant,
    chunk: usize,
    mode: RunMode,
) -> Option<HandshakeEnd> {
    let mut buf = super::read_buffer(chunk, handshake.room());
    let timeout = |hs: &ClientHandshake| HandshakeEnd::TimedOut {
        phase: hs.phase(),
        pending_bytes: hs.pending_bytes(),
    };
    // Only the diagnostic preserves an already recorded failure over a
    // timeout writing its best-effort rejection notice.
    let expired = |hs: &ClientHandshake| {
        !(matches!(mode, RunMode::Diagnostic) && hs.phase() == Phase::Finished)
            && remaining_until(clock, deadline).is_none()
    };
    loop {
        if expired(handshake) {
            return Some(timeout(handshake));
        }
        let core::ops::ControlFlow::Break(step) = handshake.step_once() else {
            continue;
        };
        if expired(handshake) {
            return Some(timeout(handshake));
        }
        let step = match (step, &mode) {
            (Some(step), _) => step,
            (None, RunMode::Establish) => return None,
            (None, RunMode::Diagnostic) => handshake.finish_diagnostic(),
        };
        let error = match step {
            Step::Finished(outcome) => return Some(HandshakeEnd::Finished(*outcome)),
            Step::Send => match write_all_by(conn, clock, &handshake.take_output(), deadline) {
                Ok(()) => continue,
                // A best-effort DISCONNECT after rejection. Return the recorded
                // failure on the next step, not a secondary socket error.
                Err(_) if handshake.phase() == Phase::Finished => continue,
                Err(e) => e,
            },
            Step::TrustDecisionRequired(identity) => {
                let decision = policy.decide(&identity.as_identity());
                if remaining_until(clock, deadline).is_none() {
                    return Some(timeout(handshake));
                }
                handshake.provide_trust(decision);
                continue;
            }
            Step::NeedMore => {
                let Some(remaining) = remaining_until(clock, deadline) else {
                    return Some(timeout(handshake));
                };
                if let Err(error) = conn.set_read_timeout(Some(remaining)) {
                    return Some(HandshakeEnd::Io {
                        phase: handshake.phase(),
                        error,
                    });
                }
                if remaining_until(clock, deadline).is_none() {
                    return Some(timeout(handshake));
                }
                // A zero-room read of one byte lets the handshake report overflow.
                let want = buf.len().min(handshake.room()).max(1);
                match conn.read(&mut buf[..want]) {
                    Ok(0) => return Some(HandshakeEnd::Finished(handshake.input_ended())),
                    Ok(n) => {
                        handshake.feed(&buf[..n]);
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => e,
                }
            }
        };
        return Some(if is_timeout(&error) {
            HandshakeEnd::TimedOut {
                phase: handshake.phase(),
                pending_bytes: handshake.pending_bytes(),
            }
        } else {
            HandshakeEnd::Io {
                phase: handshake.phase(),
                error,
            }
        });
    }
}

/// Deterministic tests against a scripted server on the `Conn`/`Clock`
/// seam. The server-side bytes come from `handshake::scripted`: an
/// independent minimal implementation (provider calls plus Python-signed
/// fixtures), never from the code under test.
#[cfg(test)]
mod tests {
    use super::super::seam::scripted::{ReadEvent, ScriptedConn, VirtualClock, WriteEvent};
    use super::*;
    use crate::handshake::scripted::{
        Script, Sealer, client_rng, ecdh_reply, ext_info_payload, packet, plain,
        service_accept_payload, strict, string,
    };
    use crate::handshake::{COMPLETE_DESCRIPTION, REKEY_DESCRIPTION};
    use crate::transcript::fixtures::{ALICE_PUBLIC, V_S, i_c, k_s};
    use std::vec::Vec;
    use tatami_ssh_keys::fingerprint::Sha256Fingerprint;
    use tatami_ssh_keys::trust::{NoTrustPolicy, PinnedSha256, UntrustedReason};

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn data(bytes: &[u8]) -> ReadEvent {
        ReadEvent::Data(bytes.to_vec())
    }

    fn config() -> HandshakeConfig {
        HandshakeConfig {
            software_version: String::from("tatami_0.1.0"),
            kex_policy: crate::negotiate::KexPolicy::ClassicalOnly,
            ..HandshakeConfig::default()
        }
    }

    #[test]
    #[cfg(any(feature = "composite-44", feature = "composite-87"))]
    fn composite_deadline_after_provider_or_trust_prevents_newkeys_and_commit() {
        use crate::handshake::hybrid_rekey_tests::composite::proofs::{
            STARTS, enabled, pending_proof, pending_rekey,
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tatami_ssh_keys::trust::{HostIdentity, TrustDecision};

        struct ProofClock(Instant, Arc<AtomicUsize>, usize, Duration);
        impl Clock for ProofClock {
            fn now(&self) -> Instant {
                if self.1.load(Ordering::Relaxed) >= self.2 {
                    self.0 + self.3
                } else {
                    self.0
                }
            }
        }
        impl HostTrustPolicy for ProofClock {
            fn decide(&self, host: &HostIdentity<'_>) -> TrustDecision {
                self.1.fetch_add(1, Ordering::Relaxed);
                PinnedSha256(host.sha256).decide(host)
            }
        }

        for c in enabled() {
            let io_clock = VirtualClock::new();
            let started = io_clock.now();
            for expire_at in [0, 1, 2] {
                let (mut hs, calls) = pending_proof(c);
                let clock = ProofClock(started, calls, expire_at, ms(1));
                let mut conn = ScriptedConn::new(&io_clock, Vec::new(), Vec::new());
                let end = drive_on(
                    &mut conn,
                    &clock,
                    &mut hs,
                    &clock,
                    started + ms(1),
                    4096,
                    RunMode::Establish,
                );
                let expected = if expire_at == 0 {
                    Phase::EcdhReply
                } else {
                    Phase::TrustDecision
                };
                assert!(
                    matches!(end, Some(HandshakeEnd::TimedOut { phase, .. }) if phase == expected)
                );
                assert_eq!(clock.1.load(Ordering::Relaxed), expire_at);
                assert_eq!(hs.report().trust, None);
                assert!(!hs.report().newkeys_sent);
                assert!(conn.written.is_empty());
            }
            // The peer's NEWKEYS is already buffered behind its proof. The
            // completion deadline must still win before our write or commit.
            for start in STARTS {
                for caller_first in [true, false] {
                    let (transport, calls) = pending_rekey(c, start);
                    let sent = transport.sent();
                    let budget = transport.next_wakeup();
                    let mut live = Live {
                        conn: ScriptedConn::new(&io_clock, Vec::new(), Vec::new()),
                        clock: ProofClock(
                            started,
                            calls,
                            2,
                            if caller_first { ms(1) } else { budget },
                        ),
                        started,
                        transport,
                    };
                    if caller_first {
                        assert!(matches!(
                            live.drive_until(started, started + ms(1), &mut client_rng()),
                            Err(ServiceIoError::TimedOut)
                        ));
                    } else {
                        assert!(matches!(
                            live.drive(started + budget + ms(1), &mut client_rng()),
                            Err(ServiceIoError::Schedule(ScheduleError::TimedOut))
                        ));
                    }
                    assert_eq!(live.clock.1.load(Ordering::Relaxed), 2);
                    assert!(live.conn.written.is_empty());
                    assert_eq!(live.transport.sent(), sent);
                    assert_eq!(live.transport.last_rekey(), None);
                    assert_eq!(live.transport.completed_rekeys(), 0);
                }

                // Expire while opening an already-buffered peer NEWKEYS.

                let (mut transport, _) = pending_rekey(c, start);
                assert!(matches!(
                    transport.step(Duration::ZERO, &mut client_rng()),
                    Ok(ServiceStep::Write(_))
                ));
                let clock = VirtualClock::new();
                let started = clock.now();
                let mut live = Live {
                    conn: ScriptedConn::new(&clock, Vec::new(), Vec::new()),
                    clock: AdvancingClock(clock),
                    started,
                    transport,
                };
                assert!(matches!(
                    live.drive(started + ms(1), &mut client_rng()),
                    Err(ServiceIoError::TimedOut)
                ));
                assert_eq!(live.transport.last_rekey(), None);
                assert_eq!(live.transport.completed_rekeys(), 0);
            }
        }
    }

    fn pin() -> PinnedSha256 {
        PinnedSha256(Sha256Fingerprint::of_blob(&k_s()))
    }

    /// Server bytes through NEWKEYS.
    fn to_newkeys(script: &Script) -> Vec<u8> {
        let mut wire = V_S.to_vec();
        wire.extend_from_slice(b"\r\n");
        wire.extend(packet(&script.i_s));
        wire.extend(packet(&ecdh_reply(&script.signature)));
        wire.extend(packet(&[21]));
        wire
    }

    /// Server protected bytes: optional EXT_INFO, then SERVICE_ACCEPT.
    fn protected(script: &Script) -> Vec<u8> {
        let mut sealer = Sealer::new(&script.key_d, &script.iv_b);
        let mut wire = Vec::new();
        if script.ext_info {
            wire.extend(sealer.seal(&ext_info_payload()));
        }
        wire.extend(sealer.seal(&service_accept_payload(b"ssh-userauth")));
        wire
    }

    fn full_transcript(script: &Script) -> Vec<u8> {
        let mut wire = to_newkeys(script);
        wire.extend(protected(script));
        wire
    }

    struct Outcome {
        end: HandshakeEnd,
        report: HandshakeReport,
        conn: ScriptedConn,
        clock: VirtualClock,
        deadline: Duration,
    }

    impl Outcome {
        fn assert_deadline_discipline(&self) {
            for (at, timeout) in self
                .conn
                .read_timeouts
                .iter()
                .chain(&self.conn.write_timeouts)
            {
                assert_eq!(
                    *at + *timeout,
                    self.deadline,
                    "timeout {timeout:?} requested at {at:?} does not end at the deadline"
                );
            }
            assert!(self.clock.elapsed() <= self.deadline);
        }

        fn outcome(&self) -> &HandshakeOutcome {
            match &self.end {
                HandshakeEnd::Finished(o) => o,
                other => panic!("expected a handshake outcome, got {other:?}"),
            }
        }
    }

    fn run_with(
        config: HandshakeConfig,
        policy: &dyn HostTrustPolicy,
        reads: Vec<ReadEvent>,
        writes: Vec<WriteEvent>,
        deadline: Duration,
        chunk: usize,
    ) -> Outcome {
        let clock = VirtualClock::new();
        let mut conn = ScriptedConn::new(&clock, reads, writes);
        let mut hs = ClientHandshake::new(config, &mut client_rng()).unwrap();
        let end = run_handshake_on(
            &mut conn,
            &clock,
            &mut hs,
            policy,
            clock.now() + deadline,
            chunk,
        );
        Outcome {
            end,
            report: hs.report(),
            conn,
            clock,
            deadline,
        }
    }

    fn run(reads: Vec<ReadEvent>, writes: Vec<WriteEvent>) -> Outcome {
        run_with(config(), &pin(), reads, writes, ms(5_000), 4096)
    }

    /// Splits the client's output into the identification line, the
    /// unprotected payloads and the remaining protected bytes.
    fn split_client_output(written: &[u8], unprotected_packets: usize) -> (Vec<Vec<u8>>, &[u8]) {
        let ident_end = written.iter().position(|&b| b == b'\n').unwrap() + 1;
        assert_eq!(&written[..ident_end], b"SSH-2.0-tatami_0.1.0\r\n");
        let mut rest = &written[ident_end..];
        let mut payloads = Vec::new();
        for _ in 0..unprotected_packets {
            let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
            let pad = rest[4] as usize;
            payloads.push(rest[5..4 + len - pad].to_vec());
            rest = &rest[4 + len..];
        }
        (payloads, rest)
    }

    type ScriptedService = Live<ScriptedConn, VirtualClock>;

    // Spend 2 ms of the initial 10 ms age budget in establishment. Keep
    // separate I/O logs for the service, but preserve buffered handoff bytes.
    fn scheduled(
        buffered: &[u8],
        reads: Vec<ReadEvent>,
        writes: Vec<WriteEvent>,
    ) -> (ScriptedService, Sealer) {
        let clock = VirtualClock::new();
        let started = clock.now();
        let script = strict();
        let mut wire = full_transcript(&script);
        wire.extend_from_slice(buffered);
        let mut conn = ScriptedConn::new(
            &clock,
            std::vec![ReadEvent::Elapse(ms(2)), data(&wire)],
            Vec::new(),
        );
        let mut hs = ClientHandshake::new(config(), &mut client_rng()).unwrap();
        assert!(
            drive_on(
                &mut conn,
                &clock,
                &mut hs,
                &pin(),
                started + ms(100),
                4096,
                RunMode::Establish,
            )
            .is_none()
        );
        let mut opener = Sealer::new(&script.key_c, &script.iv_a);
        let (_, protected) = split_client_output(&conn.written, 3);
        let (request, n) = opener.open(protected);
        assert_eq!(request[0], 5);
        assert_eq!(n, protected.len());
        let conn = ScriptedConn::new(&clock, reads, writes);
        let policy = RekeyPolicy {
            max_age: ms(10),
            completion_timeout: ms(6),
            ..RekeyPolicy::default()
        };
        let live = Live::new(
            (conn, hs.into_service().unwrap()),
            clock,
            started,
            policy,
            LifetimeQuota::Keep,
        )
        .unwrap();
        (live, opener)
    }

    fn expect_expiry(live: &mut ScriptedService, at: Duration) {
        let result = live.drive(live.started + ms(100), &mut client_rng());
        assert!(
            matches!(
                result,
                Err(ServiceIoError::Schedule(ScheduleError::TimedOut))
            ),
            "{result:?}"
        );
        assert_eq!(live.clock.elapsed(), at);
    }

    #[test]
    fn age_crossed_while_checking_input_writes_before_reading() {
        struct Jump(VirtualClock);
        impl Clock for Jump {
            fn now(&self) -> Instant {
                let sample = self.0.now();
                if self.0.elapsed() == ms(2) {
                    self.0.advance(ms(8));
                }
                sample
            }
        }
        let Live {
            conn,
            clock,
            started,
            transport,
        } = scheduled(&[], std::vec![ReadEvent::Eof], std::vec![]).0;
        let mut live = Live {
            conn,
            clock: Jump(clock),
            started,
            transport,
        };
        assert!(
            matches!(live.drive(started + ms(100), &mut client_rng()), Err(ServiceIoError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
        assert_eq!(live.conn.write_timeouts, [(ms(10), ms(6))]);
        assert_eq!(live.conn.read_timeouts, [(ms(10), ms(6))]);
    }

    #[test]
    fn idle_age_wakes_once_then_silence_expires() {
        let (mut live, mut opener) = scheduled(&[], std::vec![], std::vec![]);
        expect_expiry(&mut live, ms(16));
        assert_eq!(live.conn.read_timeouts, [(ms(2), ms(8)), (ms(10), ms(6))]);
        assert_eq!(live.conn.write_timeouts, [(ms(10), ms(6))]);
        let (proposal, n) = opener.open(&live.conn.written);
        assert_eq!(proposal[0], 20);
        assert_eq!(n, live.conn.written.len());
    }

    #[test]
    fn age_during_partial_send_resumes_only_the_sealed_suffix() {
        let (mut live, mut opener) = scheduled(
            &[],
            std::vec![],
            std::vec![
                WriteEvent::Accept(7),
                WriteEvent::Elapse(ms(9)),
                WriteEvent::Err(io::ErrorKind::Interrupted),
                WriteEvent::Accept(1),
            ],
        );
        let deadline = live.started + ms(100);
        live.send(&[50, 42], deadline).unwrap();
        assert_eq!(live.clock.elapsed(), ms(11));
        assert!(live.transport.is_rekeying());
        assert_eq!(
            live.conn.write_timeouts,
            [
                (ms(2), ms(8)),
                (ms(2), ms(8)),
                (ms(10), ms(6)),
                (ms(11), ms(5)),
                (ms(11), ms(5)),
            ]
        );
        let (payload, n) = opener.open(&live.conn.written);
        assert_eq!(payload, [50, 42]);
        assert_eq!(n, live.conn.written.len());
        assert!(matches!(
            live.send(&[51], deadline),
            Err(ServiceIoError::Busy)
        ));
        assert!(live.conn.read_requests.is_empty());
        expect_expiry(&mut live, ms(16));
        let (proposal, m) = opener.open(&live.conn.written[n..]);
        assert_eq!(proposal[0], 20);
        assert_eq!(n + m, live.conn.written.len());
        assert_eq!(live.conn.read_timeouts, [(ms(11), ms(5))]);
    }

    #[test]
    fn stalled_first_rekey_write_has_a_fixed_completion_deadline() {
        let (mut live, _) = scheduled(
            &[],
            std::vec![],
            std::vec![
                WriteEvent::Elapse(ms(1)),
                WriteEvent::Err(io::ErrorKind::Interrupted),
                WriteEvent::Elapse(ms(1)),
                WriteEvent::Accept(2),
                WriteEvent::Elapse(ms(1)),
                WriteEvent::Err(io::ErrorKind::Interrupted),
                WriteEvent::Elapse(ms(50)),
            ],
        );
        live.request_rekey().unwrap();
        live.clock.advance(ms(1));
        live.request_rekey().unwrap();
        expect_expiry(&mut live, ms(8));
        assert_eq!(live.conn.written.len(), 2);
        assert_eq!(
            live.conn.write_timeouts,
            [
                (ms(3), ms(5)),
                (ms(4), ms(4)),
                (ms(5), ms(3)),
                (ms(6), ms(2)),
            ]
        );
        assert!(live.conn.read_requests.is_empty());
    }

    #[test]
    fn trickle_and_interrupted_reads_do_not_extend_rekey() {
        let mut reads = Vec::new();
        for _ in 0..3 {
            reads.push(ReadEvent::Elapse(ms(1)));
            reads.push(ReadEvent::Err(io::ErrorKind::Interrupted));
            reads.push(ReadEvent::Elapse(ms(1)));
            reads.push(data(&[0]));
        }
        let (mut live, _) = scheduled(&[], reads, std::vec![]);
        live.request_rekey().unwrap();
        expect_expiry(&mut live, ms(8));
        assert_eq!(
            live.conn.read_timeouts,
            (2..8).map(|i| (ms(i), ms(8 - i))).collect::<Vec<_>>()
        );
        assert_eq!(live.conn.unread_events(), 1);
        assert_eq!(live.conn.write_calls, 1);
    }

    struct AdvancingClock(VirtualClock);
    impl Clock for AdvancingClock {
        fn now(&self) -> Instant {
            let sample = self.0.now();
            self.0.advance(ms(1));
            sample
        }
    }

    #[test]
    fn hard_expiry_suppresses_buffered_success_and_busy_or_sealed_sends() {
        let mut peer = Sealer::new(&strict().key_d, &strict().iv_b);
        let _ = peer.seal(&ext_info_payload());
        let _ = peer.seal(&service_accept_payload(b"ssh-userauth"));
        let buffered = peer.seal(&[52]);
        let setup = || {
            let Live {
                conn,
                clock,
                started,
                transport,
            } = scheduled(&buffered, Vec::new(), Vec::new()).0;
            let deadline = clock.now() + ms(1);
            (
                Live {
                    conn,
                    clock: AdvancingClock(clock),
                    started,
                    transport,
                },
                deadline,
            )
        };
        let (mut live, deadline) = setup();
        assert!(matches!(
            live.drive_until(live.started, deadline, &mut client_rng()),
            Err(ServiceIoError::TimedOut)
        ));
        assert!(live.conn.read_requests.is_empty());
        for busy in [false, true] {
            let (mut live, deadline) = setup();
            if busy {
                live.transport.request_rekey(ms(2)).unwrap();
            }
            assert!(matches!(
                live.send(&[50], deadline),
                Err(ServiceIoError::TimedOut)
            ));
            assert_eq!(live.conn.write_calls, 0);
        }
    }

    #[test]
    fn caller_deadline_wins_on_idle_read_and_stalled_write() {
        let (mut live, _) = scheduled(&[], std::vec![], std::vec![]);
        let deadline = live.started + ms(5);
        assert!(matches!(
            live.drive(deadline, &mut client_rng()),
            Err(ServiceIoError::TimedOut)
        ));
        assert_eq!(live.conn.read_timeouts, [(ms(2), ms(3))]);
        assert_eq!(live.conn.write_calls, 0);
        assert_eq!(live.clock.elapsed(), ms(5));

        let (mut live, _) = scheduled(
            &[],
            std::vec![],
            std::vec![WriteEvent::Accept(1), WriteEvent::Elapse(ms(50)),],
        );
        live.request_rekey().unwrap();
        let deadline = live.started + ms(5);
        assert!(matches!(
            live.drive(deadline, &mut client_rng()),
            Err(ServiceIoError::TimedOut)
        ));
        assert_eq!(live.conn.write_timeouts, [(ms(2), ms(3)), (ms(2), ms(3))]);
        assert_eq!(live.clock.elapsed(), ms(5));
    }

    #[test]
    fn busy_preserves_in_flight_payloads_but_eof_discards_the_pair() {
        let script = strict();
        let mut peer = Sealer::new(&script.key_d, &script.iv_b);
        let _ = peer.seal(&ext_info_payload());
        let _ = peer.seal(&service_accept_payload(b"ssh-userauth"));
        let mut buffered = peer.seal(&[51, 1]);
        buffered.extend(peer.seal(&[51, 2]));
        let (live, _) = scheduled(&buffered, std::vec![ReadEvent::Eof], std::vec![]);
        let deadline = live.started + ms(100);
        let mut slot = Some(live);
        operate(&mut slot, Live::request_rekey).unwrap();
        for i in 1..=2 {
            assert!(matches!(
                operate(&mut slot, |s| s.send(&[50], deadline)),
                Err(ServiceIoError::Busy)
            ));
            let event = operate(&mut slot, |s| s.drive(deadline, &mut client_rng())).unwrap();
            assert_eq!(event, ServiceEvent::Payload(std::vec![51, i]));
        }
        assert!(slot.as_ref().unwrap().conn.read_requests.is_empty());
        assert_eq!(slot.as_ref().unwrap().conn.write_calls, 1);
        assert!(
            matches!(operate(&mut slot, |s| s.drive(deadline, &mut client_rng())),
            Err(ServiceIoError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
        assert!(slot.is_none());
        assert!(matches!(
            operate(&mut slot, Live::request_rekey),
            Err(ServiceIoError::Closed)
        ));
    }

    fn expected_disconnect(description: &[u8]) -> Vec<u8> {
        let mut d = std::vec![1u8, 0, 0, 0, 11];
        d.extend(string(description));
        d.extend(string(b""));
        d
    }

    #[test]
    fn full_scripted_handshake_completes_with_short_writes() {
        let script = strict();
        let out = run(
            std::vec![data(&full_transcript(&script))],
            std::vec![
                WriteEvent::Accept(3),
                WriteEvent::Accept(40),
                WriteEvent::Accept(1),
            ],
        );
        assert!(out.end.is_complete(), "{}", out.end.label());
        assert_eq!(out.end.label(), "complete: service accepted");
        out.assert_deadline_discipline();

        let (payloads, protected) = split_client_output(&out.conn.written, 3);
        assert_eq!(payloads[0], i_c());
        let mut ecdh_init = std::vec![30u8];
        ecdh_init.extend(string(&ALICE_PUBLIC));
        assert_eq!(payloads[1], ecdh_init);
        assert_eq!(payloads[2], [21]);
        // The two protected client packets decrypt with the independent
        // opener under key C / IV A.
        let mut opener = Sealer::new(&script.key_c, &script.iv_a);
        let (request, n) = opener.open(protected);
        let mut expected = std::vec![5u8];
        expected.extend(string(b"ssh-userauth"));
        assert_eq!(request, expected);
        let (disconnect, m) = opener.open(&protected[n..]);
        assert_eq!(disconnect, expected_disconnect(COMPLETE_DESCRIPTION));
        assert_eq!(n + m, protected.len(), "nothing after our DISCONNECT");

        // Five write calls for the first set (3 + 40 + 1 + rest), then one
        // each for ECDH_INIT, NEWKEYS, SERVICE_REQUEST, DISCONNECT.
        assert_eq!(out.conn.write_calls, 8);
        let r = &out.report;
        assert_eq!(r.outcome, Some(HandshakeOutcome::Completed));
        assert!(r.strict_kex.negotiated);
        assert_eq!(r.kexinit_was_first_packet, Some(true));
        assert_eq!(r.trust.map(|t| t.is_trusted()), Some(true));
        assert_eq!(r.service_accepted.as_deref(), Some("ssh-userauth"));
        assert!(r.ext_info.as_ref().unwrap().received);
        assert_eq!(r.protected_packets_sent, 2);
        assert_eq!(r.protected_packets_received, 2);
        assert!(!r.user_authenticated);
    }

    #[test]
    fn rejected_reply_survives_a_failed_disconnect_write() {
        let mut script = strict();
        script.signature[0] ^= 1;
        let out = run(
            std::vec![data(&to_newkeys(&script))],
            std::vec![
                WriteEvent::Accept(usize::MAX), // identification and KEXINIT
                WriteEvent::Accept(usize::MAX), // client share
                WriteEvent::Err(io::ErrorKind::BrokenPipe), // DISCONNECT
            ],
        );
        assert_eq!(out.outcome(), &HandshakeOutcome::SignatureInvalid);
        assert_eq!(out.report.outcome, Some(HandshakeOutcome::SignatureInvalid));
        assert!(!out.report.newkeys_sent && !out.report.newkeys_received);
        assert_eq!(out.conn.write_calls, 3);
    }

    #[test]
    fn wrong_pin_writes_no_newkeys() {
        let script = strict();
        let wrong = PinnedSha256(Sha256Fingerprint::from_bytes([0x42; 32]));
        let out = run_with(
            config(),
            &wrong,
            std::vec![data(&full_transcript(&script))],
            Vec::new(),
            ms(5_000),
            4096,
        );
        assert_eq!(
            out.outcome(),
            &HandshakeOutcome::HostNotTrusted {
                reason: UntrustedReason::FingerprintMismatch
            }
        );
        let (payloads, rest) = split_client_output(&out.conn.written, 2);
        assert_eq!(payloads[0][0], 20);
        assert_eq!(payloads[1][0], 30);
        assert!(rest.is_empty(), "nothing after ECDH_INIT");
        assert!(!out.report.newkeys_sent);
        assert_eq!(out.report.signature_valid, Some(true));
        // With no pin at all the default is to refuse.
        let out = run_with(
            config(),
            &NoTrustPolicy,
            std::vec![data(&full_transcript(&script))],
            Vec::new(),
            ms(5_000),
            4096,
        );
        assert_eq!(
            out.outcome(),
            &HandshakeOutcome::HostNotTrusted {
                reason: UntrustedReason::NoPolicy
            }
        );
    }

    #[test]
    fn flipped_signature_byte_is_signature_invalid() {
        let script = strict();
        let mut sig = script.signature;
        sig[17] ^= 0x10;
        let mut wire = V_S.to_vec();
        wire.extend_from_slice(b"\r\n");
        wire.extend(packet(&script.i_s));
        wire.extend(packet(&ecdh_reply(&sig)));
        let out = run(std::vec![data(&wire)], Vec::new());
        assert_eq!(out.outcome(), &HandshakeOutcome::SignatureInvalid);
        assert_eq!(out.report.signature_valid, Some(false));
        assert_eq!(out.report.trust, None);
        assert!(!out.report.newkeys_sent);
        let (payloads, rest) = split_client_output(&out.conn.written, 3);
        let notice = tatami_ssh_wire::transport::Disconnect::decode(&payloads[2]).unwrap();
        assert_eq!(notice.reason_code, 3, "SSH_DISCONNECT_KEY_EXCHANGE_FAILED");
        assert_eq!(notice.description, b"key exchange failed");
        assert!(rest.is_empty());
    }

    #[test]
    fn tampered_protected_byte_is_tag_mismatch() {
        let script = strict();
        let mut wire = full_transcript(&script);
        let tail = wire.len();
        wire[tail - 30] ^= 0x01;
        let out = run(std::vec![data(&wire)], Vec::new());
        assert_eq!(out.outcome(), &HandshakeOutcome::TagMismatch);
        // EXT_INFO was fine; SERVICE_ACCEPT was not.
        assert_eq!(out.report.protected_packets_received, 1);
        let (_, protected) = split_client_output(&out.conn.written, 3);
        let mut opener = Sealer::new(&script.key_c, &script.iv_a);
        let (_, n) = opener.open(protected);
        assert_eq!(n, protected.len(), "only SERVICE_REQUEST, no DISCONNECT");
    }

    #[test]
    fn ignore_before_kexinit_is_fatal_under_strict_kex_and_fine_otherwise() {
        let ignore = packet(&[2, 0, 0, 0, 3, 1, 2, 3]);
        let mut strict_wire = V_S.to_vec();
        strict_wire.extend_from_slice(b"\r\n");
        strict_wire.extend(&ignore);
        strict_wire.extend(&full_transcript(&strict())[V_S.len() + 2..]);
        let out = run(std::vec![data(&strict_wire)], Vec::new());
        assert_eq!(
            out.outcome(),
            &HandshakeOutcome::StrictKexViolation {
                detail: String::from("KEXINIT was not the first packet received")
            }
        );
        assert_eq!(out.report.kexinit_was_first_packet, Some(false));
        let (_, rest) = split_client_output(&out.conn.written, 1);
        assert!(rest.is_empty(), "no ECDH_INIT after the violation");

        let plain_script = plain();
        let mut plain_wire = V_S.to_vec();
        plain_wire.extend_from_slice(b"\r\n");
        plain_wire.extend(&ignore);
        plain_wire.extend(&full_transcript(&plain_script)[V_S.len() + 2..]);
        let out = run(std::vec![data(&plain_wire)], Vec::new());
        assert!(out.end.is_complete(), "{}", out.end.label());
        assert!(!out.report.strict_kex.negotiated);
        assert_eq!(out.report.kexinit_was_first_packet, Some(false));
        assert_eq!(out.report.skipped_messages.len(), 1);
    }

    #[test]
    fn server_kexinit_after_newkeys_is_rekey_not_supported_with_our_disconnect() {
        let script = strict();
        let mut wire = to_newkeys(&script);
        let mut sealer = Sealer::new(&script.key_d, &script.iv_b);
        wire.extend(sealer.seal(&ext_info_payload()));
        wire.extend(sealer.seal(&script.i_s));
        let out = run(std::vec![data(&wire)], Vec::new());
        assert_eq!(out.outcome(), &HandshakeOutcome::RekeyNotSupported);
        let (_, protected) = split_client_output(&out.conn.written, 3);
        let mut opener = Sealer::new(&script.key_c, &script.iv_a);
        let (_, n) = opener.open(protected);
        let (disconnect, m) = opener.open(&protected[n..]);
        assert_eq!(disconnect, expected_disconnect(REKEY_DESCRIPTION));
        assert_eq!(n + m, protected.len());
        assert_eq!(out.report.protected_packets_sent, 2);
    }

    #[test]
    fn newkeys_tail_and_protected_head_in_one_read() {
        let script = strict();
        let pre = to_newkeys(&script);
        let post = protected(&script);
        // Everything up to the middle of the NEWKEYS packet, then a chunk
        // holding NEWKEYS' last 9 bytes plus the first 11 protected bytes
        // (inside the EXT_INFO length+ciphertext), then the rest.
        let cut1 = pre.len() - 9;
        let mut mixed = pre[cut1..].to_vec();
        mixed.extend_from_slice(&post[..11]);
        let out = run(
            std::vec![data(&pre[..cut1]), data(&mixed), data(&post[11..])],
            Vec::new(),
        );
        assert!(out.end.is_complete(), "{}", out.end.label());
        assert_eq!(out.report.protected_packets_received, 2);
        assert!(out.report.ext_info.as_ref().unwrap().received);
        out.assert_deadline_discipline();
    }

    #[test]
    fn byte_at_a_time_delivery_equals_all_at_once() {
        let script = strict();
        let wire = full_transcript(&script);
        let all = run(std::vec![data(&wire)], Vec::new());
        // chunk = 1 makes every read return one byte.
        let one = run_with(
            config(),
            &pin(),
            std::vec![data(&wire)],
            Vec::new(),
            ms(5_000),
            1,
        );
        assert!(all.end.is_complete());
        assert!(one.end.is_complete());
        assert_eq!(one.conn.written, all.conn.written);
        assert_eq!(one.report, all.report);
        assert_eq!(one.conn.read_requests.len(), wire.len());
        assert!(one.conn.read_requests.iter().all(|&n| n == 1));
        one.assert_deadline_discipline();
    }

    #[test]
    fn reads_never_exceed_room_and_eof_is_reported_with_phase() {
        let script = strict();
        let mut cfg = config();
        cfg.packet.max_packet_length = 1024;
        cfg.ident.max_prelude_line = 64;
        cfg.ident.max_identification_line = 64;
        let capacity = cfg.buffer_capacity();
        let wire = to_newkeys(&script);
        let out = run_with(
            cfg,
            &pin(),
            std::vec![data(&wire), ReadEvent::Eof],
            Vec::new(),
            ms(5_000),
            usize::MAX,
        );
        assert_eq!(
            out.outcome(),
            &HandshakeOutcome::Eof {
                phase: Phase::Service
            }
        );
        assert!(out.conn.read_requests.iter().all(|&n| n <= capacity));
        assert_eq!(
            out.end.label(),
            "connection closed by peer while awaiting SERVICE_ACCEPT"
        );
        assert!(out.report.newkeys_sent && out.report.newkeys_received);
    }

    #[test]
    fn deadline_exhaustion_mid_protected_read() {
        let script = strict();
        let pre = to_newkeys(&script);
        let post = protected(&script);
        let out = run_with(
            config(),
            &pin(),
            std::vec![
                ReadEvent::Elapse(ms(100)),
                data(&pre),
                ReadEvent::Elapse(ms(200)),
                data(&post[..20]),
                ReadEvent::Elapse(ms(10_000)),
                data(&post[20..]),
            ],
            Vec::new(),
            ms(1_000),
            4096,
        );
        match &out.end {
            HandshakeEnd::TimedOut {
                phase,
                pending_bytes,
            } => {
                assert_eq!(*phase, Phase::Service);
                assert_eq!(*pending_bytes, 20);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(out.clock.elapsed(), ms(1_000));
        assert_eq!(out.end.label(), "timed out while awaiting SERVICE_ACCEPT");
        // The remaining silence and the never-read tail are still queued.
        assert_eq!(out.conn.unread_events(), 2);
        out.assert_deadline_discipline();
        // The report is still a complete picture of what happened.
        assert!(out.report.newkeys_received);
        assert_eq!(out.report.outcome, None);
    }

    #[test]
    fn write_timeout_and_write_errors_carry_the_phase() {
        let script = strict();
        let out = run_with(
            config(),
            &pin(),
            std::vec![data(&full_transcript(&script))],
            std::vec![WriteEvent::Elapse(ms(10_000))],
            ms(1_000),
            4096,
        );
        assert!(matches!(
            out.end,
            HandshakeEnd::TimedOut {
                phase: Phase::ServerIdentification,
                pending_bytes: 0
            }
        ));
        assert_eq!(out.clock.elapsed(), ms(1_000));

        let out = run_with(
            config(),
            &pin(),
            std::vec![data(&full_transcript(&script))],
            std::vec![WriteEvent::Zero],
            ms(1_000),
            4096,
        );
        assert!(matches!(
            out.end,
            HandshakeEnd::Io {
                phase: Phase::ServerIdentification,
                ref error
            } if error.kind() == io::ErrorKind::WriteZero
        ));

        // A reset while writing NEWKEYS: the trust decision was made.
        let out = run_with(
            config(),
            &pin(),
            std::vec![data(&full_transcript(&script))],
            std::vec![
                WriteEvent::Accept(usize::MAX),
                WriteEvent::Accept(usize::MAX),
                WriteEvent::Err(io::ErrorKind::ConnectionReset),
            ],
            ms(1_000),
            4096,
        );
        assert!(matches!(
            out.end,
            HandshakeEnd::Io {
                phase: Phase::ServerNewKeys,
                ref error
            } if error.kind() == io::ErrorKind::ConnectionReset
        ));
        assert!(out.report.newkeys_sent);
    }

    #[test]
    fn interrupted_reads_are_retried_and_silence_times_out() {
        let script = strict();
        let wire = full_transcript(&script);
        let out = run(
            std::vec![
                ReadEvent::Err(io::ErrorKind::Interrupted),
                data(&wire[..10]),
                ReadEvent::Err(io::ErrorKind::Interrupted),
                data(&wire[10..]),
            ],
            Vec::new(),
        );
        assert!(out.end.is_complete(), "{}", out.end.label());

        let out = run_with(
            config(),
            &pin(),
            std::vec![data(b"SSH-2.0-silent\r\n")],
            Vec::new(),
            ms(700),
            4096,
        );
        assert!(matches!(
            out.end,
            HandshakeEnd::TimedOut {
                phase: Phase::ServerKexInit,
                pending_bytes: 0
            }
        ));
        assert_eq!(out.clock.elapsed(), ms(700));
        assert_eq!(
            out.conn.read_requests.len(),
            2,
            "one read, one wait; no spin"
        );
    }

    #[test]
    fn os_entropy_fills_and_differs() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        OsEntropy.try_fill_bytes(&mut a).unwrap();
        OsEntropy.try_fill_bytes(&mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(OsEntropy.next_u64(), OsEntropy.next_u64());
        let hs = ClientHandshake::new(config(), &mut OsEntropy).unwrap();
        assert_eq!(hs.phase(), Phase::ServerIdentification);
    }

    #[test]
    fn setup_keeps_typed_errors_and_distinguishes_entropy() {
        let mut invalid = config();
        invalid.software_version.clear();
        let err = new_client(invalid, None).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(matches!(
            err.get_ref().unwrap().downcast_ref::<HandshakeInitError>(),
            Some(HandshakeInitError::Identification(_))
        ));

        let code = core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap();
        let err = init_error(HandshakeInitError::Entropy(code.into()));
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(
            matches!(err.get_ref().unwrap().downcast_ref::<HandshakeInitError>(),
            Some(HandshakeInitError::Entropy(e)) if e.code() == Some(code))
        );
    }

    #[test]
    fn earlier_establishment_deadline_prevents_even_identification() {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for (overall_timeout, cap) in [(ms(1000), Duration::ZERO), (Duration::ZERO, ms(1000))] {
            let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            let io = HandshakeIo {
                overall_timeout,
                ..HandshakeIo::default()
            };
            assert!(matches!(
                establish_service_until(stream, config(), &pin(), None, &io, Instant::now() + cap),
                Err(HandshakeEnd::TimedOut {
                    phase: Phase::ServerIdentification,
                    ..
                })
            ));
            assert_eq!(Read::read(&mut peer, &mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn oversized_handshake_deadlines_fail_before_io() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = || TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let io = HandshakeIo {
            overall_timeout: Duration::MAX,
            ..HandshakeIo::default()
        };
        let err = run_handshake(stream(), config(), &pin(), None, &io).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            matches!(establish_service(stream(), config(), &pin(), None, &io),
            Err(HandshakeEnd::Io { error, .. }) if error.kind() == io::ErrorKind::InvalidInput)
        );
    }

    #[test]
    fn handshake_io_connect_uses_its_own_timeout() {
        // Port 1 on loopback is refused promptly; the point is that the
        // helper builds a valid IoConfig and surfaces the connect error.
        let io = HandshakeIo {
            connect_timeout: ms(2_000),
            ..HandshakeIo::default()
        };
        assert!(io.connect("127.0.0.1", 1).is_err());
    }

    #[test]
    fn immediate_poll_delivers_coalesced_success_without_a_second_read() {
        let mut sealer = Sealer::new(&strict().key_d, &strict().iv_b);
        let _ = sealer.seal(&ext_info_payload());
        let _ = sealer.seal(&service_accept_payload(b"ssh-userauth"));
        let mut batch = sealer.seal(&[60]); // Opaque to the service transport.
        batch.extend(sealer.seal(&[52]));
        let (mut live, _) = scheduled(&[], std::vec![data(&batch)], std::vec![]);
        let hard = live.started + ms(100);
        assert_eq!(
            live.drive(hard, &mut client_rng()).unwrap(),
            ServiceEvent::Payload(std::vec![60])
        );
        assert_eq!(
            live.drive_until(live.clock.now(), hard, &mut client_rng())
                .unwrap(),
            DriveOutcome::Event(ServiceEvent::Payload(std::vec![52]))
        );
        assert_eq!(live.conn.read_timeouts.len(), 1);
    }

    #[test]
    fn drive_until_wakes_nonterminally_honors_earlier_rekey_and_drains_buffered_packets() {
        let mut sealer = Sealer::new(&strict().key_d, &strict().iv_b);
        let _ = sealer.seal(&ext_info_payload());
        let _ = sealer.seal(&service_accept_payload(b"ssh-userauth"));
        let first = sealer.seal(&[53, 0, 0, 0, 0, 0, 0, 0, 0]);
        let second = sealer.seal(&[52]);
        let mut combined = first;
        combined.extend_from_slice(&second);

        // 1. Two coalesced packets are drained before yielding Idle, even when
        // `poll_until` is already in the past.
        let (mut live, _) = scheduled(&combined, std::vec![], std::vec![]);
        let hard = live.started + ms(100);
        let past = live.started;
        assert_eq!(
            live.drive_until(past, hard, &mut client_rng()).unwrap(),
            DriveOutcome::Event(ServiceEvent::Payload(std::vec![53, 0, 0, 0, 0, 0, 0, 0, 0]))
        );
        assert_eq!(
            live.drive_until(past, hard, &mut client_rng()).unwrap(),
            DriveOutcome::Event(ServiceEvent::Payload(std::vec![52]))
        );
        assert_eq!(
            live.drive_until(past, hard, &mut client_rng()).unwrap(),
            DriveOutcome::Idle
        );

        // 2. Nonterminal wake-up at 5ms keeps connection alive; advancing past
        // 10ms honors the earlier age-rekey wake-up, sends KEXINIT at 10ms,
        // wakes nonterminally at 12ms, and expires at 16ms.
        let (mut live, mut opener) = scheduled(&[], std::vec![], std::vec![]);
        let hard = live.started + ms(100);
        assert_eq!(
            live.drive_until(live.started + ms(5), hard, &mut client_rng())
                .unwrap(),
            DriveOutcome::Idle
        );
        assert_eq!(live.clock.elapsed(), ms(5));
        assert!(live.conn.written.is_empty());

        assert_eq!(
            live.drive_until(live.started + ms(12), hard, &mut client_rng())
                .unwrap(),
            DriveOutcome::Idle
        );
        assert_eq!(live.clock.elapsed(), ms(12));
        let (proposal, n) = opener.open(&live.conn.written);
        assert_eq!(proposal[0], 20);
        assert_eq!(n, live.conn.written.len());

        expect_expiry(&mut live, ms(16));
    }
}
