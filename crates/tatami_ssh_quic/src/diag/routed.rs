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
//! only when the caller's condition holds, and reports exhaustion, loss and
//! deadlines as distinct errors.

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
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    /// Clock advances.
    pub steps: usize,
    /// Datagrams sent.
    pub datagrams: usize,
    /// UDP payload bytes sent.
    pub bytes: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            steps: 20_000,
            datagrams: 20_000,
            bytes: 8 << 20,
        }
    }
}

/// Inputs of [`Network::new`].
pub struct Setup {
    /// Client TLS and transport configuration.
    pub client: (Arc<QuicClientConfig>, Arc<TransportConfig>),
    /// Server TLS and transport configuration.
    pub server: (Arc<QuicServerConfig>, Arc<TransportConfig>),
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
    /// Deliver a second copy this much later.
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
            faults_to_server: VecDeque::new(),
            faults_to_client: VecDeque::new(),
        }
    }

    fn cut(&mut self) {
        self.bound = false;
        self.to_server = false;
        self.to_client = false;
    }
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
    /// Destination connection ID of a short-header packet.
    pub cid: Option<[u8; CID_LEN]>,
    /// Lost at the sender's link.
    pub dropped: bool,
}

struct Packet {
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

    fn endpoint_events(&mut self) {
        if let Some((ch, conn)) = self.conn.as_mut() {
            while let Some(ev) = conn.poll_endpoint_events() {
                if let Some(ev) = self.endpoint.handle_event(*ch, ev) {
                    conn.handle_event(ev);
                }
            }
        }
    }

    fn drive(&mut self, now: Instant, out: &mut Vec<(Transmit, Vec<u8>)>) {
        self.endpoint_events();
        let Some((_, conn)) = self.conn.as_mut() else {
            return;
        };
        while let Some(ev) = conn.poll() {
            match ev {
                Event::Connected => self.connected = true,
                Event::ConnectionLost { reason } => {
                    self.lost.get_or_insert(reason);
                }
                _ => {}
            }
        }
        loop {
            self.buf.clear();
            let Some(t) = conn.poll_transmit(now, 1, &mut self.buf) else {
                break;
            };
            let payload = self.buf[..t.size].to_vec();
            out.push((t, payload));
        }
        self.endpoint_events();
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
    /// A [`Budget`] limit was reached.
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
    /// Metadata of every datagram sent.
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
    flight: Vec<Packet>,
    latency: Duration,
    allow_migration: bool,
    migrations: u64,
    order: u64,
    left: Budget,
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
        let mut client = Side::new(Endpoint::new(endpoint_config(), None, false, None));
        client.conn = Some(
            client
                .endpoint
                .connect(start, cc, setup.server_addr, setup.server_name)
                .map_err(|e| ConfigError::Quic(e.to_string()))?,
        );
        Ok(Network {
            client,
            server: Side::new(Endpoint::new(
                endpoint_config(),
                Some(Arc::new(sc)),
                false,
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
            flight: Vec::new(),
            latency: setup.latency,
            allow_migration: setup.allow_migration,
            migrations: 0,
            order: 0,
            left: setup.budget,
        })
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

    /// Runs until `done` returns `true`. `done` is called after all output
    /// possible at the current instant was sent, and may use the connections.
    pub fn run(
        &mut self,
        deadline: Option<Duration>,
        done: impl FnMut(&mut Self) -> bool,
    ) -> Result<(), Stop> {
        self.pump(deadline, true, done)
    }

    fn pump(
        &mut self,
        deadline: Option<Duration>,
        stop_on_loss: bool,
        mut done: impl FnMut(&mut Self) -> bool,
    ) -> Result<(), Stop> {
        let deadline = deadline.map(|d| self.start + d);
        loop {
            self.flush();
            let finished = done(self);
            self.flush();
            if finished {
                return Ok(());
            }
            if stop_on_loss {
                if let Some(e) = self.client.lost.clone() {
                    return Err(Stop::ClientLost(e));
                }
                if let Some(e) = self.server.lost.clone() {
                    return Err(Stop::ServerLost(e));
                }
            }
            if deadline.is_some_and(|d| self.now >= d) {
                return Err(Stop::Deadline);
            }
            if self.left.steps == 0 || self.left.datagrams == 0 || self.left.bytes == 0 {
                return Err(Stop::Budget);
            }
            self.left.steps -= 1;
            let next = self
                .flight
                .iter()
                .map(|p| p.due)
                .chain(self.client.timeout())
                .chain(self.server.timeout())
                .chain(deadline)
                .min()
                .ok_or(Stop::Idle)?;
            self.now = self.now.max(next);
            self.deliver();
            self.client.fire(self.now);
            self.server.fire(self.now);
        }
    }

    /// Runs the clock for `d`, continuing past the loss of either connection.
    pub fn wait(&mut self, d: Duration) -> Result<(), Stop> {
        let end = self.elapsed() + d;
        self.pump(Some(end), false, |n| n.elapsed() >= end)
    }

    /// Runs until both ends completed the handshake.
    pub fn handshake(&mut self) -> Result<(), Stop> {
        self.run(None, |n| n.client.connected && n.server.connected)
    }

    fn flush(&mut self) {
        let mut out = Vec::new();
        self.client.drive(self.now, &mut out);
        for (t, payload) in out.drain(..) {
            self.send(Direction::ToServer, t, payload);
        }
        self.server.drive(self.now, &mut out);
        for (t, payload) in out {
            self.send(Direction::ToClient, t, payload);
        }
    }

    fn send(&mut self, direction: Direction, t: Transmit, payload: Vec<u8>) {
        assert!(t.segment_size.is_none(), "segmentation is off");
        self.left.datagrams = self.left.datagrams.saturating_sub(1);
        self.left.bytes = self.left.bytes.saturating_sub(payload.len());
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
        let link = self.links.iter_mut().find(|(a, _)| *a == client);
        let fault = match (link, direction) {
            (Some((_, l)), Direction::ToServer) if l.to_server => l.faults_to_server.pop_front(),
            (Some((_, l)), Direction::ToClient) if l.to_client => l.faults_to_client.pop_front(),
            _ => Some(Fault::Drop),
        }
        .unwrap_or(Fault::None);
        let cid = (payload.len() > CID_LEN && payload[0] & 0x80 == 0)
            .then(|| payload[1..=CID_LEN].try_into().unwrap());
        self.log.push(Sent {
            direction,
            at: self.now - self.start,
            source,
            destination: t.destination,
            cid,
            dropped: fault == Fault::Drop,
        });
        let base = self.now + self.latency;
        let due = match fault {
            Fault::Drop => return,
            Fault::None => std::vec![base],
            Fault::Delay(d) => std::vec![base + d],
            Fault::Duplicate(d) => std::vec![base, base + d],
        };
        for due in due {
            self.order += 1;
            self.flight.push(Packet {
                direction,
                source,
                destination: t.destination,
                ecn: t.ecn,
                payload: payload.clone(),
                due,
                order: self.order,
            });
        }
    }

    fn deliver(&mut self) {
        let now = self.now;
        let (mut due, later): (Vec<_>, Vec<_>) = core::mem::take(&mut self.flight)
            .into_iter()
            .partition(|p| p.due <= now);
        self.flight = later;
        due.sort_by_key(|p| (p.due, p.order));
        for p in due {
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
            side.buf.clear();
            let event = side.endpoint.handle(
                now,
                p.source,
                Some(p.destination.ip()),
                p.ecn,
                p.payload[..].into(),
                &mut side.buf,
            );
            let response = match event {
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
            };
            if let Some(t) = response {
                let payload = side.buf[..t.size].to_vec();
                let back = match p.direction {
                    Direction::ToServer => Direction::ToClient,
                    Direction::ToClient => Direction::ToServer,
                };
                self.send(back, t, payload);
            }
        }
    }
}

/// How a read stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadEnd {
    /// Nothing more is available, or `max` was reached.
    Open,
    /// The peer finished the stream.
    Finished,
    /// The peer reset the stream.
    Reset,
}

/// Appends at most `max` ordered bytes from `id` to `out`. Reading is what
/// returns flow-control credit to the peer.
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
