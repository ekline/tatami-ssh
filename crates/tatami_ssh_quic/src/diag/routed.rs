//! Two raw endpoints on an addressed, virtual-time network (`test-util`
//! only). Unlike [`super::inmem::raw_handshake`], a datagram keeps the source
//! and destination it was *sent* with, so a path can change, lose, delay or
//! duplicate packets while the connections stay alive.
//!
//! Loss is decided when a datagram is sent; packets already in flight still
//! arrive with their original tuple. A datagram addressed to a client address
//! that is no longer bound is dropped on arrival, never redirected.
//!
//! Handshake completion is not scenario success: [`Network::run`] succeeds
//! only when the caller's condition holds on non-terminal peers within every
//! [`Budget`] allowance, and reports exhaustion, loss and deadlines as
//! distinct errors.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::string::ToString as _;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::vec::Vec;

use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    Connection, ConnectionError, ConnectionHandle, DatagramEvent, EcnCodepoint, Endpoint, Event,
    ReadError, StreamId, Transmit, TransportConfig,
};

use super::inmem::Direction;
use super::{ConfigError, QUIC_VERSION_1, endpoint_config};

/// Length of the connection IDs both endpoints issue (quinn-proto default).
const CID_LEN: usize = 8;

/// Hard limits on one network's lifetime.
///
/// Exact use of an allowance is valid (`used == budget`). Any attempt to
/// exceed an allowance sets sticky exhaustion before copying payload bytes,
/// logging a send or queuing delivery, and yields [`Stop::Budget`].
///
/// [`Fault::Duplicate`] does not count as a second sender transmission in
/// `datagrams`, `bytes` or [`Network::log`]; instead, every packet copy held in
/// the network (`1` for normal or delayed delivery, `2` for a duplicate, `0`
/// for a drop) is bounded by the separate `flight` queue cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Virtual-clock advances.
    pub steps: usize,
    /// Outgoing UDP datagrams transmitted by either endpoint (including direct
    /// endpoint responses).
    pub datagrams: usize,
    /// Outgoing UDP payload bytes transmitted across `datagrams`.
    pub bytes: usize,
    /// Endpoint events, connection events and packet deliveries processed,
    /// bounding same-instant drains when the clock does not advance.
    pub events: usize,
    /// Maximum packet copies simultaneously queued in flight (including extra
    /// copies scheduled by [`Fault::Duplicate`]).
    pub flight: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            steps: 20_000,
            datagrams: 20_000,
            bytes: 8 << 20,
            events: 100_000,
            flight: 2_048,
        }
    }
}

/// Inputs of [`Network::new`].
pub struct Setup {
    /// Client TLS and transport configuration.
    pub client: (Arc<QuicClientConfig>, Arc<TransportConfig>),
    /// Server TLS and transport configuration.
    pub server: (Arc<QuicServerConfig>, Arc<TransportConfig>),
    /// Optional client and server Quinn seeds for reproducible packet-number
    /// skips and loss recovery. Test network only; does not seed TLS.
    pub endpoint_seeds: Option<[[u8; 32]; 2]>,
    /// Name given to TLS.
    pub server_name: &'static str,
    /// The server accepts packets from a changed client address.
    pub allow_migration: bool,
    /// The only server address.
    pub server_addr: SocketAddr,
    /// First client address.
    pub client_addr: SocketAddr,
    /// One-way delay.
    pub latency: Duration,
    /// Limits.
    pub budget: Budget,
}

/// Fault applied to one datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Deliver normally (a placeholder in a schedule).
    None,
    /// Lose it.
    Drop,
    /// Deliver this much later than usual, which also reorders.
    Delay(Duration),
    /// Deliver a second copy this much later. Consumes two [`Budget::flight`]
    /// queue slots while in flight, without counting as a second sender
    /// transmit in [`Budget::datagrams`] or [`Budget::bytes`].
    Duplicate(Duration),
}

/// One client address as the server sees it.
#[derive(Clone, Debug)]
pub struct Link {
    /// The client still receives at this address.
    pub bound: bool,
    /// Client to server works.
    pub to_server: bool,
    /// Server to client works.
    pub to_client: bool,
    /// Inclusive UDP payload ceiling toward the server; `None` is unlimited.
    pub max_payload_to_server: Option<usize>,
    /// Inclusive UDP payload ceiling toward the client; `None` is unlimited.
    pub max_payload_to_client: Option<usize>,
    /// Applied to the next datagrams sent to the server, in order.
    pub faults_to_server: VecDeque<Fault>,
    /// Applied to the next datagrams sent to the client, in order.
    pub faults_to_client: VecDeque<Fault>,
}

impl Link {
    fn up() -> Self {
        Link {
            bound: true,
            to_server: true,
            to_client: true,
            max_payload_to_server: None,
            max_payload_to_client: None,
            faults_to_server: VecDeque::new(),
            faults_to_client: VecDeque::new(),
        }
    }

    fn route(&mut self, direction: Direction) -> Option<(Option<usize>, &mut VecDeque<Fault>)> {
        match direction {
            Direction::ToServer if self.to_server => {
                Some((self.max_payload_to_server, &mut self.faults_to_server))
            }
            Direction::ToClient if self.to_client => {
                Some((self.max_payload_to_client, &mut self.faults_to_client))
            }
            _ => None,
        }
    }

    fn cut(&mut self) {
        self.bound = false;
        self.to_server = false;
        self.to_client = false;
    }
}

/// Sender counter changes during a single, unsegmented `poll_transmit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Traffic {
    /// Included at least one STREAM frame (possibly a retransmission).
    Stream,
    /// Quinn counted a path MTU probe.
    MtuProbe,
    /// Neither counter increased, or a direct endpoint response.
    Other,
}

/// Metadata of one sent datagram. No payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    /// Direction.
    pub direction: Direction,
    /// Virtual time since the network started.
    pub at: Duration,
    /// Source tuple on the wire.
    pub source: SocketAddr,
    /// Destination tuple on the wire.
    pub destination: SocketAddr,
    /// UDP payload length in bytes.
    pub size: usize,
    /// Destination connection ID of a short-header packet.
    pub cid: Option<[u8; CID_LEN]>,
    /// Sender-side evidence, not a count of bytes received by the application.
    pub traffic: Traffic,
    /// Exceeded the live route's UDP payload ceiling at send time.
    pub oversized: bool,
    /// Lost at the sender's link.
    pub dropped: bool,
    /// Copies actually handed to the destination endpoint (zero to two).
    pub delivered: u8,
}

struct Packet {
    sent_index: usize,
    direction: Direction,
    source: SocketAddr,
    destination: SocketAddr,
    ecn: Option<EcnCodepoint>,
    payload: Vec<u8>,
    due: Instant,
    order: u64,
}

/// One endpoint with at most one connection.
pub struct Side {
    endpoint: Endpoint,
    conn: Option<(ConnectionHandle, Connection)>,
    connected: bool,
    lost: Option<ConnectionError>,
    buf: Vec<u8>,
}

impl Side {
    fn new(endpoint: Endpoint) -> Self {
        Side {
            endpoint,
            conn: None,
            connected: false,
            lost: None,
            buf: Vec::new(),
        }
    }

    /// The connection. Panics if the server has not accepted one.
    pub fn conn(&mut self) -> &mut Connection {
        &mut self.conn.as_mut().expect("connection exists").1
    }

    /// Local handshake completion (the peer's Finished was verified).
    #[must_use]
    pub fn connected(&self) -> bool {
        self.connected
    }

    /// Why the connection ended, if it did.
    #[must_use]
    pub fn lost(&self) -> Option<&ConnectionError> {
        self.lost.as_ref()
    }

    fn drain_endpoint_events(&mut self, used_events: &mut usize, max_events: usize) -> bool {
        if let Some((ch, conn)) = self.conn.as_mut() {
            while let Some(ev) = conn.poll_endpoint_events() {
                if *used_events >= max_events {
                    return false;
                }
                *used_events += 1;
                if let Some(ev) = self.endpoint.handle_event(*ch, ev) {
                    conn.handle_event(ev);
                }
            }
        }
        true
    }

    fn drain_connection_events(&mut self, used_events: &mut usize, max_events: usize) -> bool {
        let Some((_, conn)) = self.conn.as_mut() else {
            return true;
        };
        while let Some(ev) = conn.poll() {
            if *used_events >= max_events {
                return false;
            }
            *used_events += 1;
            match ev {
                Event::Connected => self.connected = true,
                Event::ConnectionLost { reason } => {
                    self.lost.get_or_insert(reason);
                }
                _ => {}
            }
        }
        true
    }

    fn timeout(&mut self) -> Option<Instant> {
        self.conn.as_mut().and_then(|(_, c)| c.poll_timeout())
    }

    fn fire(&mut self, now: Instant) {
        if let Some((_, c)) = self.conn.as_mut() {
            if c.poll_timeout().is_some_and(|t| t <= now) {
                c.handle_timeout(now);
            }
        }
    }
}

/// Why [`Network::run`] did not reach the caller's condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    /// A [`Budget`] limit was exceeded. Sticky once reached.
    Budget,
    /// The given deadline passed.
    Deadline,
    /// Nothing is in flight and no timer is armed.
    Idle,
    /// The client connection ended.
    ClientLost(ConnectionError),
    /// The server connection ended.
    ServerLost(ConnectionError),
}

/// Why the fixture refused a deliberate migration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationRefused {
    /// The server does not permit it.
    Forbidden,
    /// No `HANDSHAKE_DONE` has been processed yet.
    Unconfirmed,
    /// The peer issued no unused connection ID.
    NoSpareCid,
}

/// The network and both endpoints.
pub struct Network {
    /// Client endpoint.
    pub client: Side,
    /// Server endpoint.
    pub server: Side,
    /// Metadata of every datagram sent within budget. Keep indices stable:
    /// in-flight copies update their entry on arrival.
    pub log: Vec<Sent>,
    /// `Endpoint::accept` calls. Continuity requires exactly one.
    pub accepts: usize,
    /// Further connection attempts, all refused.
    pub refused: usize,
    /// Datagrams that arrived for an address no longer bound.
    pub undeliverable: usize,
    start: Instant,
    now: Instant,
    server_addr: SocketAddr,
    /// Source the server will see on the client's next datagram.
    source: SocketAddr,
    links: Vec<(SocketAddr, Link)>,
    flight: VecDeque<Packet>,
    latency: Duration,
    allow_migration: bool,
    migrations: u64,
    order: u64,
    budget: Budget,
    used: Budget,
    exhausted: bool,
}

impl Network {
    /// Creates both endpoints and starts the only client connection.
    pub fn new(setup: Setup) -> Result<Self, ConfigError> {
        let start = Instant::now();
        let mut sc = quinn_proto::ServerConfig::with_crypto(setup.server.0);
        sc.transport_config(setup.server.1);
        sc.migration(setup.allow_migration);
        let mut cc = quinn_proto::ClientConfig::new(setup.client.0);
        cc.transport_config(setup.client.1);
        cc.version(QUIC_VERSION_1);
        // This virtual link never fragments. Only transports explicitly opting
        // into discovery use this capability; the diagnostic disables it.
        let allow_mtud = true;
        let config = |index: usize| {
            let mut config = endpoint_config();
            if let Some(seeds) = setup.endpoint_seeds {
                Arc::make_mut(&mut config).rng_seed(Some(seeds[index]));
            }
            config
        };
        let mut client = Side::new(Endpoint::new(config(0), None, allow_mtud, None));
        client.conn = Some(
            client
                .endpoint
                .connect(start, cc, setup.server_addr, setup.server_name)
                .map_err(|e| ConfigError::Quic(e.to_string()))?,
        );
        Ok(Network {
            client,
            server: Side::new(Endpoint::new(
                config(1),
                Some(Arc::new(sc)),
                allow_mtud,
                None,
            )),
            log: Vec::new(),
            accepts: 0,
            refused: 0,
            undeliverable: 0,
            start,
            now: start,
            server_addr: setup.server_addr,
            source: setup.client_addr,
            links: std::vec![(setup.client_addr, Link::up())],
            flight: VecDeque::new(),
            latency: setup.latency,
            allow_migration: setup.allow_migration,
            migrations: 0,
            order: 0,
            budget: setup.budget,
            used: Budget {
                steps: 0,
                datagrams: 0,
                bytes: 0,
                events: 0,
                flight: 0,
            },
            exhausted: false,
        })
    }

    /// Configured resource caps.
    #[must_use]
    pub const fn budget(&self) -> Budget {
        self.budget
    }

    /// Cumulative work consumed so far (`flight` records peak concurrent
    /// queued packet copies). Never exceeds [`Self::budget`].
    #[must_use]
    pub const fn used(&self) -> Budget {
        self.used
    }

    /// `true` once an operation attempted to exceed [`Self::budget`].
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Packet copies currently queued in flight.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.flight.len()
    }

    /// Virtual time since the start.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.now - self.start
    }

    /// Virtual now, for calls into a connection.
    #[must_use]
    pub fn now(&self) -> Instant {
        self.now
    }

    /// The client address the server currently sees on new datagrams.
    #[must_use]
    pub fn source(&self) -> SocketAddr {
        self.source
    }

    /// The link of a client address used so far.
    pub fn link(&mut self, addr: SocketAddr) -> &mut Link {
        let link = self.links.iter_mut().find(|(a, _)| *a == addr);
        &mut link.expect("known client address").1
    }

    fn attach(&mut self, addr: SocketAddr) {
        match self.links.iter_mut().find(|(a, _)| *a == addr) {
            Some((_, link)) => *link = Link::up(),
            None => self.links.push((addr, Link::up())),
        }
        self.source = addr;
    }

    /// The NAT forgets the mapping and assigns `external`. The client is not
    /// told; nothing sent to the old mapping can arrive any more.
    pub fn nat_rebind(&mut self, external: SocketAddr) {
        let old = self.source;
        self.link(old).cut();
        self.attach(external);
    }

    /// Whether the client could migrate deliberately now.
    pub fn migration_ready(&mut self) -> Result<(), MigrationRefused> {
        if !self.allow_migration {
            return Err(MigrationRefused::Forbidden);
        }
        let rx = self.client.conn().stats().frame_rx;
        if rx.handshake_done == 0 {
            return Err(MigrationRefused::Unconfirmed);
        }
        if rx.new_connection_id <= self.migrations {
            return Err(MigrationRefused::NoSpareCid);
        }
        Ok(())
    }

    /// Moves the client to `local` and tells its QUIC stack, which rotates
    /// the connection ID and sends. With `keep_old` the previous address
    /// still works both ways.
    pub fn migrate(&mut self, local: SocketAddr, keep_old: bool) -> Result<(), MigrationRefused> {
        self.migration_ready()?;
        let old = self.source;
        if !keep_old {
            self.link(old).cut();
        }
        self.attach(local);
        self.migrations += 1;
        self.client.conn().local_address_changed();
        Ok(())
    }

    /// Runs until `done` returns `true` on live peers within budget. `done` is
    /// called after all output possible at the current instant was sent, and
    /// any output `done` queues is flushed and budget-checked before returning.
    pub fn run(
        &mut self,
        deadline: Option<Duration>,
        done: impl FnMut(&mut Self) -> bool,
    ) -> Result<(), Stop> {
        self.pump(deadline, true, done)
    }

    fn check_loss(&self) -> Result<(), Stop> {
        if let Some(e) = self.client.lost.clone() {
            return Err(Stop::ClientLost(e));
        }
        if let Some(e) = self.server.lost.clone() {
            return Err(Stop::ServerLost(e));
        }
        Ok(())
    }

    fn pump(
        &mut self,
        deadline: Option<Duration>,
        stop_on_loss: bool,
        mut done: impl FnMut(&mut Self) -> bool,
    ) -> Result<(), Stop> {
        if self.exhausted {
            return Err(Stop::Budget);
        }
        let deadline = deadline.map(|d| self.start + d);
        loop {
            self.flush()?;
            if stop_on_loss {
                self.check_loss()?;
            }
            let finished = done(self);
            self.flush()?;
            if self.exhausted {
                return Err(Stop::Budget);
            }
            if stop_on_loss {
                self.check_loss()?;
            }
            if finished {
                return Ok(());
            }
            if deadline.is_some_and(|d| self.now >= d) {
                return Err(Stop::Deadline);
            }
            let next = self
                .flight
                .iter()
                .map(|p| p.due)
                .chain(self.client.timeout())
                .chain(self.server.timeout())
                .chain(deadline)
                .min()
                .ok_or(Stop::Idle)?;
            if self.used.steps >= self.budget.steps {
                self.exhausted = true;
                return Err(Stop::Budget);
            }
            self.used.steps += 1;
            self.now = self.now.max(next);
            self.deliver()?;
            self.client.fire(self.now);
            self.server.fire(self.now);
        }
    }

    /// Runs the clock for `d`, continuing past the loss of either connection
    /// while still enforcing [`Budget`].
    pub fn wait(&mut self, d: Duration) -> Result<(), Stop> {
        let end = self.elapsed() + d;
        self.pump(Some(end), false, |n| n.elapsed() >= end)
    }

    /// Runs until both ends completed the handshake and neither is closed or
    /// lost.
    pub fn handshake(&mut self) -> Result<(), Stop> {
        self.run(None, |n| {
            n.client.connected
                && n.server.connected
                && n.client.lost.is_none()
                && n.server.lost.is_none()
                && !n.client.conn().is_closed()
                && !n.server.conn().is_closed()
        })
    }

    fn flush(&mut self) -> Result<(), Stop> {
        self.flush_side(Direction::ToServer)?;
        self.flush_side(Direction::ToClient)
    }

    fn flush_side(&mut self, direction: Direction) -> Result<(), Stop> {
        if self.exhausted {
            return Err(Stop::Budget);
        }
        let max_events = self.budget.events;
        {
            let side = match direction {
                Direction::ToServer => &mut self.client,
                Direction::ToClient => &mut self.server,
            };
            if !side.drain_endpoint_events(&mut self.used.events, max_events)
                || !side.drain_connection_events(&mut self.used.events, max_events)
            {
                self.exhausted = true;
                return Err(Stop::Budget);
            }
        }
        loop {
            let (transmit, traffic) = {
                let side = match direction {
                    Direction::ToServer => &mut self.client,
                    Direction::ToClient => &mut self.server,
                };
                let Some((_, conn)) = side.conn.as_mut() else {
                    break;
                };
                side.buf.clear();
                let before = conn.stats();
                let Some(t) = conn.poll_transmit(self.now, 1, &mut side.buf) else {
                    break;
                };
                let after = conn.stats();
                let traffic = if after.path.sent_plpmtud_probes > before.path.sent_plpmtud_probes {
                    Traffic::MtuProbe
                } else if after.frame_tx.stream > before.frame_tx.stream {
                    Traffic::Stream
                } else {
                    Traffic::Other
                };
                (t, traffic)
            };
            self.send_from_side_buf(direction, transmit, traffic)?;
        }
        let side = match direction {
            Direction::ToServer => &mut self.client,
            Direction::ToClient => &mut self.server,
        };
        if !side.drain_endpoint_events(&mut self.used.events, max_events) {
            self.exhausted = true;
            return Err(Stop::Budget);
        }
        Ok(())
    }

    /// Checks datagram, byte and in-flight allowances *before* copying out of
    /// the emitting side's scratch buffer, logging `Sent` or queuing delivery.
    fn send_from_side_buf(
        &mut self,
        direction: Direction,
        t: Transmit,
        traffic: Traffic,
    ) -> Result<(), Stop> {
        assert!(t.segment_size.is_none(), "segmentation is off");
        let source = match direction {
            Direction::ToServer => self.source,
            Direction::ToClient => {
                assert!(t.src_ip.is_none_or(|ip| ip == self.server_addr.ip()));
                self.server_addr
            }
        };
        let client = match direction {
            Direction::ToServer => source,
            Direction::ToClient => t.destination,
        };
        // Each attempt on a live route consumes one scheduled slot, even
        // when the ceiling overrides a delay or duplicate. Peek until budgeted.
        let route = self
            .links
            .iter_mut()
            .find(|(a, _)| *a == client)
            .and_then(|(_, link)| link.route(direction));
        let (fault, oversized) = match &route {
            Some((Some(limit), _)) if t.size > *limit => (Fault::Drop, true),
            Some((_, faults)) => (faults.front().copied().unwrap_or(Fault::None), false),
            None => (Fault::Drop, false),
        };
        let copies = match fault {
            Fault::Drop => 0,
            Fault::None | Fault::Delay(_) => 1,
            Fault::Duplicate(_) => 2,
        };
        let next_datagrams = self.used.datagrams.checked_add(1);
        let next_bytes = self.used.bytes.checked_add(t.size);
        let next_flight = self.flight.len().checked_add(copies);
        let within_caps = next_datagrams.is_some_and(|n| n <= self.budget.datagrams)
            && next_bytes.is_some_and(|n| n <= self.budget.bytes)
            && next_flight.is_some_and(|n| n <= self.budget.flight);
        if !within_caps {
            self.exhausted = true;
            return Err(Stop::Budget);
        }

        if let Some((_, faults)) = route {
            faults.pop_front();
        }
        self.used.datagrams = next_datagrams.unwrap();
        self.used.bytes = next_bytes.unwrap();

        let payload_slice = match direction {
            Direction::ToServer => &self.client.buf[..t.size],
            Direction::ToClient => &self.server.buf[..t.size],
        };
        let cid = (payload_slice.len() > CID_LEN && payload_slice[0] & 0x80 == 0)
            .then(|| payload_slice[1..=CID_LEN].try_into().unwrap());
        let payload = (copies > 0).then(|| payload_slice.to_vec());

        self.log.push(Sent {
            direction,
            at: self.now - self.start,
            source,
            destination: t.destination,
            size: t.size,
            cid,
            traffic,
            oversized,
            dropped: fault == Fault::Drop,
            delivered: 0,
        });
        let base = self.now + self.latency;
        match (fault, payload) {
            (Fault::Drop, _) => {}
            (Fault::None, Some(payload)) => {
                self.enqueue_packet(direction, source, &t, payload, base);
            }
            (Fault::Delay(d), Some(payload)) => {
                self.enqueue_packet(direction, source, &t, payload, base + d);
            }
            (Fault::Duplicate(d), Some(payload)) => {
                self.enqueue_packet(direction, source, &t, payload.clone(), base);
                self.enqueue_packet(direction, source, &t, payload, base + d);
            }
            (_, None) => unreachable!("non-drop faults copy payload"),
        }
        self.used.flight = self.used.flight.max(self.flight.len());
        Ok(())
    }

    fn enqueue_packet(
        &mut self,
        direction: Direction,
        source: SocketAddr,
        t: &Transmit,
        payload: Vec<u8>,
        due: Instant,
    ) {
        self.order += 1;
        let packet = Packet {
            sent_index: self.log.len() - 1,
            direction,
            source,
            destination: t.destination,
            ecn: t.ecn,
            payload,
            due,
            order: self.order,
        };
        let pos = self
            .flight
            .iter()
            .position(|q| (q.due, q.order) > (packet.due, packet.order))
            .unwrap_or(self.flight.len());
        self.flight.insert(pos, packet);
    }

    fn deliver(&mut self) -> Result<(), Stop> {
        let now = self.now;
        while self.flight.front().is_some_and(|p| p.due <= now) {
            if self.used.events >= self.budget.events {
                self.exhausted = true;
                return Err(Stop::Budget);
            }
            self.used.events += 1;
            let p = self.flight.pop_front().expect("checked front");
            let response = {
                let side = match p.direction {
                    Direction::ToServer => {
                        assert_eq!(p.destination, self.server_addr);
                        &mut self.server
                    }
                    Direction::ToClient => {
                        let bound = self
                            .links
                            .iter()
                            .any(|(a, l)| *a == p.destination && l.bound);
                        if !bound {
                            self.undeliverable += 1;
                            continue;
                        }
                        &mut self.client
                    }
                };
                self.log[p.sent_index].delivered += 1;
                side.buf.clear();
                let event = side.endpoint.handle(
                    now,
                    p.source,
                    Some(p.destination.ip()),
                    p.ecn,
                    p.payload[..].into(),
                    &mut side.buf,
                );
                match event {
                    Some(DatagramEvent::ConnectionEvent(ch, ev)) => {
                        let (own, conn) = side.conn.as_mut().expect("event for a live connection");
                        assert_eq!(*own, ch, "event for another connection");
                        conn.handle_event(ev);
                        None
                    }
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        side.buf.clear();
                        if self.accepts > 0 {
                            self.refused += 1;
                            Some(side.endpoint.refuse(incoming, &mut side.buf))
                        } else {
                            self.accepts += 1;
                            match side.endpoint.accept(incoming, now, &mut side.buf, None) {
                                Ok(pair) => {
                                    side.conn = Some(pair);
                                    None
                                }
                                Err(e) => {
                                    side.lost = Some(e.cause);
                                    e.response
                                }
                            }
                        }
                    }
                    Some(DatagramEvent::Response(t)) => Some(t),
                    None => None,
                }
            };
            // Note: `response` was written into the *receiving* side's `buf`,
            // which is now the *sending* side for `back`.
            if let Some(t) = response {
                let back = match p.direction {
                    Direction::ToServer => Direction::ToClient,
                    Direction::ToClient => Direction::ToServer,
                };
                self.send_from_side_buf(back, t, Traffic::Other)?;
            }
        }
        Ok(())
    }
}

/// How a read stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadEnd {
    /// Nothing more is available now, or `max` was reached without peeking past
    /// the caller's allowance.
    Open,
    /// The peer finished the stream.
    Finished,
    /// The peer reset the stream.
    Reset,
}

/// Appends at most `max` ordered bytes from `id` to `out`. Reading is what
/// returns flow-control credit to the peer.
///
/// When `max` bytes are copied (`left == 0`), this stops immediately and
/// returns [`ReadEnd::Open`], leaving any subsequent ordered bytes or trailing
/// `FIN` untouched in `RecvStream` for the next reader.
pub fn read(conn: &mut Connection, id: StreamId, max: usize, out: &mut Vec<u8>) -> ReadEnd {
    let mut stream = conn.recv_stream(id);
    let Ok(mut chunks) = stream.read(true) else {
        return ReadEnd::Finished;
    };
    let mut left = max;
    let end = loop {
        if left == 0 {
            break ReadEnd::Open;
        }
        match chunks.next(left) {
            Ok(Some(chunk)) => {
                left -= chunk.bytes.len();
                out.extend_from_slice(&chunk.bytes);
            }
            Ok(None) => break ReadEnd::Finished,
            Err(ReadError::Blocked) => break ReadEnd::Open,
            Err(ReadError::Reset(_)) => break ReadEnd::Reset,
        }
    };
    // Window updates are sent by the next poll_transmit in any case.
    let _ = chunks.finalize();
    end
}
