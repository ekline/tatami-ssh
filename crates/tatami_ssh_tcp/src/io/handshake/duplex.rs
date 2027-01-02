use super::{
    Clock, Conn, Live, OsEntropy, ScheduleError, ScheduledTransport, ServiceConnection,
    ServiceEvent, ServiceIoError, ServiceStep, SystemClock, elapsed, operate,
};
use rand_core::CryptoRngCore;
use std::io::{self, ErrorKind};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use std::vec::Vec;

/// Result of one bounded, nonblocking service turn.
#[derive(Debug, PartialEq, Eq)]
pub enum DuplexStep {
    /// No permitted work available now. Not a timeout; back off before retrying.
    Idle,
    /// Bytes moved or a transport step completed. Poll again promptly.
    Progress,
    /// One upper-layer message or committed key exchange, in order.
    Event(ServiceEvent),
}

/// Single owner of a nonblocking socket, scheduled transport and sealed suffix.
///
/// There is no worker. Check cancellation between calls, keep the same absolute
/// deadline throughout an operation and poll promptly even during rekey. On
/// `Idle`, wait briefly (bounded by your deadline and cancellation budget).
/// Entropy and signature providers are still synchronous. Only
/// [`ServiceIoError::Busy`] is recoverable; never replay an accepted packet.
/// Output is bounded by one service packet plus at most the two packets of
/// the initial rekey flight. No queue of received service events is retained.
pub struct DuplexConnection {
    io: Option<Duplex<TcpStream, SystemClock>>,
}

impl ServiceConnection {
    /// Permanently switch the sole socket owner to resumable I/O. Retains the
    /// original clock origin, buffered input, packet counters and rekey state.
    pub fn into_duplex(self) -> Result<DuplexConnection, ServiceIoError> {
        let live = self.live.ok_or(ServiceIoError::Closed)?;
        live.conn.set_nonblocking(true)?;
        Ok(DuplexConnection {
            io: Some(Duplex::new(live)),
        })
    }
}

impl DuplexConnection {
    /// Accept and seal one message, including its message number, without I/O.
    /// `Busy` accepts nothing: retain the original message until the preceding
    /// write and any rekey finish. Success may itself trigger a rekey.
    pub fn try_send(&mut self, payload: &[u8], deadline: Instant) -> Result<(), ServiceIoError> {
        operate(&mut self.io, |io| io.accept(Some(payload), deadline))
    }

    /// Attempt at most one write, one transport step and one bounded read.
    /// With `allow_input = false`, flush and service timers without reading or
    /// consuming buffered input. A blocked message therefore also holds up
    /// later messages and peer rekey traffic on this ordered stream.
    pub fn poll(
        &mut self,
        allow_input: bool,
        deadline: Instant,
    ) -> Result<DuplexStep, ServiceIoError> {
        let step = operate(&mut self.io, |io| {
            io.poll(allow_input, deadline, &mut OsEntropy)
        })?;
        if self.transport().is_none() && !self.has_pending_write() {
            self.io = None;
        }
        Ok(step)
    }

    /// True for an unwritten suffix or immediately runnable transport output.
    pub fn has_pending_write(&self) -> bool {
        self.io.as_ref().is_some_and(|io| io.pending.is_some())
            || self
                .transport()
                .is_some_and(ScheduledTransport::output_ready)
    }

    /// Request or coalesce a rekey. Poll to advance it, even during a write.
    pub fn request_rekey(&mut self) -> Result<(), ServiceIoError> {
        operate(&mut self.io, Duplex::request_rekey)
    }

    /// Read-only metadata, or `None` after disconnect starts or on failure.
    pub fn transport(&self) -> Option<&ScheduledTransport> {
        self.io.as_ref()?.transport.as_ref()
    }

    /// Conservative bidirectional budget for one encoded service payload,
    /// including its message number but not transport framing. Reserves room
    /// for maximum peer padding; independent of current buffer occupancy,
    /// channel limits and packet quotas. Zero when no transport remains.
    pub fn max_payload(&self) -> usize {
        self.transport().map_or(0, ScheduledTransport::max_payload)
    }

    /// Seal the final protected `DISCONNECT` and retire the keys, or return
    /// `Busy` before acceptance if there is pending output or a rekey. Poll
    /// with input disabled until [`Self::has_pending_write`] becomes false.
    pub fn start_disconnect(&mut self, deadline: Instant) -> Result<(), ServiceIoError> {
        operate(&mut self.io, |io| io.accept(None, deadline))
    }
}

struct Pending {
    bytes: Vec<u8>,
    offset: usize,
    deadline: Instant,
}

struct Duplex<C, K> {
    conn: C,
    clock: K,
    started: Instant,
    // None only while flushing the final disconnect, which consumes the keys.
    transport: Option<ScheduledTransport>,
    pending: Option<Pending>,
}

impl<C: Conn, K: Clock> Duplex<C, K> {
    fn new(live: Live<C, K>) -> Self {
        Self {
            conn: live.conn,
            clock: live.clock,
            started: live.started,
            transport: Some(live.transport),
            pending: None,
        }
    }

    fn tick(&mut self, deadline: Instant) -> Result<Duration, ServiceIoError> {
        let now = self.clock.now();
        if now >= deadline {
            return Err(ServiceIoError::TimedOut);
        }
        let now = elapsed(self.started, now)?;
        if let Some(transport) = &mut self.transport {
            transport.tick(now)?;
        }
        Ok(now)
    }

    fn request_rekey(&mut self) -> Result<(), ServiceIoError> {
        let now = self.clock.now();
        if self.pending.as_ref().is_some_and(|p| now >= p.deadline) {
            return Err(ServiceIoError::TimedOut);
        }
        self.transport
            .as_mut()
            .ok_or(ServiceIoError::Closed)?
            .request_rekey(elapsed(self.started, now)?)?;
        Ok(())
    }

    fn accept(&mut self, payload: Option<&[u8]>, deadline: Instant) -> Result<(), ServiceIoError> {
        let deadline = self
            .pending
            .as_ref()
            .map_or(deadline, |p| p.deadline.min(deadline));
        let now = self.tick(deadline)?;
        if self.pending.is_some()
            || self
                .transport
                .as_ref()
                .is_some_and(ScheduledTransport::is_rekeying)
        {
            return Err(ServiceIoError::Busy);
        }
        let bytes = match payload {
            Some(p) => self
                .transport
                .as_mut()
                .ok_or(ServiceIoError::Closed)?
                .send(now, p)?,
            None => self
                .transport
                .take()
                .ok_or(ServiceIoError::Closed)?
                .disconnect(now)?,
        };
        self.tick(deadline)?;
        self.pending = Some(Pending {
            bytes,
            offset: 0,
            deadline,
        });
        Ok(())
    }

    fn write_once(&mut self, deadline: Instant) -> Result<DuplexStep, ServiceIoError> {
        let Some(p) = &mut self.pending else {
            return Ok(DuplexStep::Idle);
        };
        p.deadline = deadline;
        match self.conn.write(&p.bytes[p.offset..]) {
            Ok(0) => Err(io::Error::from(ErrorKind::WriteZero).into()),
            Ok(n) => {
                p.offset += n;
                if p.offset == p.bytes.len() {
                    self.pending = None;
                }
                Ok(DuplexStep::Progress)
            }
            Err(e) if retry_later(&e) => Ok(DuplexStep::Idle),
            Err(e) => Err(e.into()),
        }
    }

    fn read_once(
        &mut self,
        room: usize,
        deadline: Instant,
        status: DuplexStep,
    ) -> Result<DuplexStep, ServiceIoError> {
        let mut buf = [0; 8192];
        let want = room.min(buf.len());
        if want == 0 {
            return Err(io::Error::from(ErrorKind::InvalidData).into());
        }
        let read = self.conn.read(&mut buf[..want]);
        let now = self.tick(deadline)?;
        let transport = self.transport.as_mut().ok_or(ServiceIoError::Closed)?;
        match read {
            Ok(0) => Err(io::Error::from(ErrorKind::UnexpectedEof).into()),
            Ok(n) => {
                transport.feed(now, &buf[..n])?;
                Ok(DuplexStep::Progress)
            }
            // The age timer can arm a proposal even on an empty read.
            Err(e) if retry_later(&e) && transport.output_ready() => Ok(DuplexStep::Progress),
            Err(e) if retry_later(&e) => Ok(status),
            Err(e) => Err(e.into()),
        }
    }

    fn poll(
        &mut self,
        allow_input: bool,
        deadline: Instant,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<DuplexStep, ServiceIoError> {
        // A later poll cannot extend the time allowed for an accepted packet.
        let (status, now, deadline) = if let Some(p) = &self.pending {
            let end = p.deadline.min(deadline);
            self.tick(end)?;
            let status = self.write_once(end)?;
            (status, self.tick(end)?, end)
        } else {
            (DuplexStep::Idle, self.tick(deadline)?, deadline)
        };
        let Some(transport) = &mut self.transport else {
            return Ok(status);
        };
        if (!allow_input && !transport.output_ready())
            || (self.pending.is_some() && !transport.can_step_while_writing())
        {
            return Ok(status);
        }

        // Check the *old* completion deadline after synchronous verification
        // or opening NEWKEYS, before publishing any exchange or payload.
        let completion = transport.is_rekeying().then(|| transport.next_wakeup());
        let action = transport.step_one(now, rng);
        let after = self.clock.now();
        if after >= deadline {
            return Err(ServiceIoError::TimedOut);
        }
        let after = elapsed(self.started, after)?;
        if completion.is_some_and(|end| after >= end) {
            return Err(ScheduleError::TimedOut.into());
        }
        let action = action?;
        if matches!(action, Some(ServiceStep::Rekeyed)) {
            transport.commit_rekey(after)?;
            return Ok(DuplexStep::Event(ServiceEvent::Rekeyed));
        }
        transport.tick(after)?;
        match action {
            Some(ServiceStep::Payload(bytes)) => {
                Ok(DuplexStep::Event(ServiceEvent::Payload(bytes)))
            }
            Some(ServiceStep::Write(bytes)) => {
                // Only the local KEXINIT can join an outstanding service
                // packet. Accepting the peer proposal queues at most the
                // proposal + method init in Link and closes the step gate.
                if let Some(p) = &mut self.pending {
                    p.bytes.extend(bytes);
                } else {
                    self.pending = Some(Pending {
                        bytes,
                        offset: 0,
                        deadline,
                    });
                }
                Ok(DuplexStep::Progress)
            }
            Some(ServiceStep::NeedInput) if !transport.output_ready() => {
                let room = transport.room();
                self.read_once(room, deadline, status)
            }
            // Generic traffic, verified reply, queued output, or a timer
            // armed between the transport step and the post-step check.
            _ => Ok(DuplexStep::Progress),
        }
    }
}

fn retry_later(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}

#[cfg(test)]
mod tests;
