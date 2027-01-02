use super::*;

#[derive(Clone, Copy)]
pub(super) struct Budget {
    pub(super) end: Instant,
    pub(super) expiry: Option<Instant>,
}

impl Budget {
    fn at(self, now: Instant) -> Result<()> {
        if now < self.end {
            return Ok(());
        }
        Err(if self.expiry == Some(self.end) {
            CommandError::Expired
        } else {
            CommandError::TimedOut
        })
    }

    pub(super) fn check(self, io: &impl CommandIo, now: impl Fn() -> Instant) -> Result<()> {
        self.at(now())?;
        if io.cancelled() {
            return Err(CommandError::Cancelled);
        }
        self.at(now())
    }
}

// Private seam: only this binding can submit arbitrary service messages.
pub(super) trait Port {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn wait(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
    fn pending(&self) -> bool;
    fn rekeying(&self) -> bool;
    fn request_rekey(&mut self) -> Result<()>;
    fn report_rekey(&mut self, io: &impl CommandIo, budget: Budget) -> Result<()>;
    fn poll(&mut self, read: bool, end: Instant) -> Result<DuplexStep>;
    /// None starts the final disconnect. False means pre-acceptance Busy.
    fn submit(&mut self, payload: Option<&[u8]>, end: Instant) -> Result<bool>;
}

pub(super) struct CheckedPort<'a> {
    pub(super) socket: DuplexConnection,
    pub(super) snapshot: &'a mut Snapshot,
}

impl Port for CheckedPort<'_> {
    fn pending(&self) -> bool {
        self.socket.has_pending_write()
    }
    fn rekeying(&self) -> bool {
        self.socket.transport().is_some_and(|t| t.is_rekeying())
    }
    fn request_rekey(&mut self) -> Result<()> {
        self.socket.request_rekey().map_err(CommandError::Transport)
    }
    fn report_rekey(&mut self, io: &impl CommandIo, budget: Budget) -> Result<()> {
        let transport = self.socket.transport().ok_or(CommandError::Protocol)?;
        for (selection, ordinal) in Snapshot::exchange_uses(transport) {
            self.snapshot.record(selection, ordinal);
            budget.check(io, Instant::now)?;
        }
        Ok(())
    }
    fn poll(&mut self, read: bool, end: Instant) -> Result<DuplexStep> {
        self.socket.poll(read, end).map_err(CommandError::Transport)
    }
    fn submit(&mut self, payload: Option<&[u8]>, end: Instant) -> Result<bool> {
        let result = match payload {
            Some(bytes) => self.socket.try_send(bytes, end),
            None => self.socket.start_disconnect(end),
        };
        match result {
            Ok(()) => Ok(true),
            Err(ServiceIoError::Busy) => Ok(false),
            Err(error) => Err(CommandError::Transport(error)),
        }
    }
}

impl Session<'_> {
    // Pop only on transport acceptance, not on encoding or write completion.
    fn send(&mut self, port: &mut impl Port, end: Instant, idle: bool) -> Result<bool> {
        if self.global_failures != 0 {
            if !port.submit(Some(&[REQUEST_FAILURE]), end)? {
                return Ok(false);
            }
            self.global_failures -= 1;
            return Ok(true);
        }
        let Some(front) = self.engine.peek_outgoing() else {
            return Ok(false);
        };
        // Drain already-buffered input before the two reply-bearing sends.
        // A confirmation coalesced with premature success must not grant exec.
        if !idle
            && matches!(
                front,
                ChannelOutgoing::Open { .. } | ChannelOutgoing::Request { .. }
            )
        {
            return Ok(false);
        }
        let n = self
            .engine
            .encode_outgoing(&mut self.frame)
            .map_err(|_| CommandError::Capacity)?
            .ok_or(CommandError::Protocol)?;
        if !port.submit(Some(&self.frame[..n]), end)? {
            return Ok(false);
        }
        match self.engine.pop_outgoing() {
            Some(ChannelOutgoing::Open { .. }) => self.phase = Phase::AwaitOpen,
            Some(ChannelOutgoing::Request { .. }) => {
                let Phase::Queued(id) = self.phase else {
                    return Err(CommandError::Protocol);
                };
                self.phase = Phase::AwaitExec(id);
            }
            Some(_) => {}
            None => return Err(CommandError::Protocol),
        }
        Ok(true)
    }

    pub(super) fn run(
        mut self,
        port: &mut impl Port,
        io: &mut impl CommandIo,
        budget: Budget,
    ) -> Result<CommandOutcome> {
        let end = budget.end;
        let mut disconnecting = false;
        loop {
            budget.check(io, || port.now())?;
            if disconnecting && !port.pending() {
                return self.outcome.ok_or(CommandError::Protocol);
            }
            let closing = matches!(self.phase, Phase::Draining | Phase::Closed);
            if !closing {
                let rekey = io.take_rekey_request();
                budget.check(io, || port.now())?;
                if rekey {
                    port.request_rekey()?;
                    budget.check(io, || port.now())?;
                }
            }
            // Do not read a reply while its small OPEN/exec packet is still
            // being written. During bulk transfer poll both halves every turn.
            let writing_request =
                port.pending() && matches!(self.phase, Phase::AwaitOpen | Phase::AwaitExec(_));
            let read = !disconnecting
                && self.blocked.is_none()
                && !writing_request
                && (!closing || port.rekeying());
            let step = port.poll(read, end);
            budget.check(io, || port.now())?;
            let step = step?;
            let idle = step == DuplexStep::Idle;
            let mut progress = !idle;
            match step {
                DuplexStep::Event(ServiceEvent::Rekeyed) => {
                    port.report_rekey(io, budget)?;
                    budget.check(io, || port.now())?;
                }
                DuplexStep::Event(ServiceEvent::Payload(bytes)) => self.receive(bytes)?,
                _ => {}
            }
            if !disconnecting {
                let before = self.engine.total_recv_messages();
                let bytes = self.engine.total_recv_bytes();
                budget.check(io, || port.now())?;
                progress |= self.output(io)?;
                budget.check(io, || port.now())?;
                let consumed = before > self.engine.total_recv_messages()
                    || bytes > self.engine.total_recv_bytes();
                if !port.pending() && !port.rekeying() && self.blocked.is_none() {
                    progress |= self.input(io, budget, || port.now())?;
                    budget.check(io, || port.now())?;
                }
                let controls = self.engine.queued_control_messages();
                let sent = !port.pending() && !port.rekeying() && self.send(port, end, idle)?;
                progress |= sent;
                budget.check(io, || port.now())?;
                if let Some((_, reason)) = &self.blocked {
                    let released = match reason {
                        LocalBackpressure::ReceiveQueue { .. } => consumed,
                        LocalBackpressure::ControlQueue => {
                            self.engine.queued_control_messages() < controls
                        }
                        // This binding drains all events and resolves every peer
                        // request synchronously, before another inbound message.
                        LocalBackpressure::EventQueue | LocalBackpressure::PendingReplies => {
                            return Err(CommandError::Capacity);
                        }
                    };
                    if released {
                        let (bytes, _) = self.blocked.take().expect("retained record");
                        self.receive(bytes)?;
                    }
                }
                if self.outcome.is_some()
                    && self.output.is_none()
                    && self.engine.peek_outgoing().is_none()
                    && self.global_failures == 0
                    && !port.pending()
                    && !port.rekeying()
                {
                    budget.check(io, || port.now())?;
                    disconnecting = port.submit(None, end)?;
                    progress |= disconnecting;
                }
            }
            if !progress {
                let remaining = end.saturating_duration_since(port.now());
                port.wait(remaining.min(Duration::from_millis(1)));
            }
        }
    }
}
