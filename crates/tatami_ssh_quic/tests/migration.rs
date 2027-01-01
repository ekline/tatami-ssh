//! Round 9E.2: one connection and one open stream across changes of the
//! client's address, in memory. The payload is a counter pattern, not SSH, and
//! its ALPN is not a candidate profile.
//!
//! What this can show: exact ordered delivery both ways on the new tuple with
//! the old one dead, one accepted connection, no new handshake, and unchanged
//! exporter output. quinn-proto does not expose which PATH_RESPONSE matched
//! which challenge, so none of this is direct proof of path validation.

#![cfg(feature = "quinn-backend")]

mod support;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use tatami_ssh_quic::diag::inmem::Direction;
use tatami_ssh_quic::diag::quinn_proto::{
    ConnectionError, Dir, Side as Initiator, StreamId, VarInt,
};
use tatami_ssh_quic::diag::routed::{
    Budget, Fault, MigrationRefused, Network, ReadEnd, Sent, Stop, read,
};
use tatami_ssh_quic::profile::Profile;

use support::{IDLE, LATENCY, Options, addr, agreed_export, attempt, home, matching, server_addr};

const CHUNK: usize = 3_000;

fn pattern(direction: Direction, offset: usize) -> u8 {
    let salt = if direction == Direction::ToServer {
        7
    } else {
        101
    };
    (offset % 251) as u8 ^ salt
}

fn network(allow_migration: bool, budget: Budget) -> Network {
    let (mut client, mut server, _) = matching(Profile::RpkV0);
    client.alpn = vec![b"tatami-migration-test/0".to_vec()];
    server.alpn.clone_from(&client.alpn);
    let options = Options {
        allow_migration,
        budget,
        ..Options::default()
    };
    attempt(&client, &server, options).unwrap().net
}

/// Marks one direction's progress on the open stream.
#[derive(Default)]
struct Flow {
    sent: usize,
    received: usize,
}

struct Session {
    net: Network,
    id: StreamId,
    up: Flow,
    down: Flow,
    exporter: [u8; 32],
    peer: Vec<u8>,
    crypto_frames: (u64, u64),
}

impl Session {
    /// Confirmed connection with a spare CID and proven two-way progress.
    fn start() -> Self {
        let mut net = network(true, Budget::default());
        net.handshake().unwrap();
        net.run(None, |n| n.migration_ready().is_ok()).unwrap();
        let id = net.client.conn().streams().open(Dir::Bi).unwrap();
        assert_eq!(id, StreamId::new(Initiator::Client, Dir::Bi, 0));
        let mut s = Session {
            id,
            up: Flow::default(),
            down: Flow::default(),
            exporter: agreed_export(&mut net),
            peer: peer_key(&mut net),
            crypto_frames: crypto_frames(&mut net),
            net,
        };
        s.send(Direction::ToServer, CHUNK);
        s.receive(None).unwrap();
        assert_eq!(s.net.server.conn().streams().accept(Dir::Bi), Some(id));
        s.exchange(3);
        assert_eq!(s.net.server.conn().remote_address(), home());
        s
    }

    fn send(&mut self, direction: Direction, len: usize) {
        let (side, flow) = match direction {
            Direction::ToServer => (&mut self.net.client, &mut self.up),
            Direction::ToClient => (&mut self.net.server, &mut self.down),
        };
        let data: Vec<_> = (flow.sent..flow.sent + len)
            .map(|i| pattern(direction, i))
            .collect();
        let n = side.conn().send_stream(self.id).write(&data).unwrap();
        assert_eq!(n, len, "test data fits the default windows");
        flow.sent += len;
    }

    /// Runs until everything sent has arrived, checking every byte.
    fn receive(&mut self, deadline: Option<Duration>) -> Result<(), Stop> {
        let (id, up, down) = (self.id, &mut self.up, &mut self.down);
        self.net.run(deadline, |n| {
            for (side, flow, direction) in [
                (&mut n.server, &mut *up, Direction::ToServer),
                (&mut n.client, &mut *down, Direction::ToClient),
            ] {
                let mut got = Vec::new();
                assert_eq!(read(side.conn(), id, 1 << 16, &mut got), ReadEnd::Open);
                for b in got {
                    assert!(b == pattern(direction, flow.received), "stream corrupted");
                    flow.received += 1;
                }
                assert!(flow.received <= flow.sent, "duplicate stream bytes");
            }
            up.received == up.sent && down.received == down.sent
        })
    }

    /// Sequential request/response rounds of fresh bytes.
    fn exchange(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.send(Direction::ToServer, CHUNK);
            self.receive(None).unwrap();
            self.send(Direction::ToClient, CHUNK);
            self.receive(None).unwrap();
        }
    }

    /// Same connection, stream, peer and exporter; server now sees `at`.
    fn assert_continuous(&mut self, at: SocketAddr) {
        assert_eq!(self.net.server.conn().remote_address(), at);
        assert_eq!((self.net.accepts, self.net.refused), (1, 0));
        assert_eq!(crypto_frames(&mut self.net), self.crypto_frames);
        assert!(peer_key(&mut self.net) == self.peer);
        assert!(agreed_export(&mut self.net) == self.exporter);
        assert!(self.net.client.lost().is_none() && self.net.server.lost().is_none());
    }

    fn sent_since(&self, mark: usize, direction: Direction) -> impl Iterator<Item = &Sent> {
        self.net.log[mark..]
            .iter()
            .filter(move |s| s.direction == direction)
    }
}

fn peer_key(net: &mut Network) -> Vec<u8> {
    tatami_ssh_quic::diag::control::server_credential(net.client.conn())
        .unwrap()
        .1
}

/// CRYPTO frames received by each end. More would mean more handshake data.
fn crypto_frames(net: &mut Network) -> (u64, u64) {
    (
        net.client.conn().stats().frame_rx.crypto,
        net.server.conn().stats().frame_rx.crypto,
    )
}

fn cids<'a>(sent: impl Iterator<Item = &'a Sent>) -> BTreeSet<[u8; 8]> {
    sent.filter_map(|s| s.cid).collect()
}

#[test]
fn baseline_keeps_one_connection_and_stream() {
    let mut s = Session::start();
    s.exchange(5);
    s.assert_continuous(home());
    assert!(s.net.log.iter().all(|d| match d.direction {
        Direction::ToServer => d.source == home() && d.destination == server_addr(),
        Direction::ToClient => d.source == server_addr() && d.destination == home(),
    }));
}

#[test]
fn nat_rebinding_continues_without_telling_the_client() {
    let mut s = Session::start();
    let external = addr("192.0.2.10:51000");
    let before = cids(s.sent_since(0, Direction::ToServer));
    let mark = s.net.log.len();
    s.net.nat_rebind(external);
    s.exchange(5);
    s.assert_continuous(external);
    assert!(
        s.sent_since(mark, Direction::ToServer)
            .all(|d| d.source == external)
    );
    // The client did not migrate: it keeps using a CID the server knew.
    let after = cids(s.sent_since(mark, Direction::ToServer));
    assert!(after.is_subset(&before), "client rotated its CID");
}

#[test]
fn deliberate_migration_rotates_the_cid_and_survives_the_old_path() {
    let mut s = Session::start();
    let before = cids(s.sent_since(0, Direction::ToServer));
    let mark = s.net.log.len();
    let new = addr("198.51.100.10:50000");
    s.net.migrate(new, false).unwrap();
    s.exchange(5);
    s.assert_continuous(new);
    let after = cids(s.sent_since(mark, Direction::ToServer));
    assert!(!after.is_empty() && after.is_disjoint(&before));
    // Observed on the wire, though not matched to a particular challenge.
    let rx = s.net.client.conn().stats().frame_rx;
    assert!(rx.path_challenge > 0);
    assert!(s.net.server.conn().stats().frame_rx.path_response > 0);
}

#[test]
fn both_change_with_a_late_packet_from_the_old_path() {
    let mut s = Session::start();
    let new = addr("198.51.100.10:52000");
    // This packet leaves on the old path and arrives well after the switch.
    let link = s.net.link(home());
    link.faults_to_server
        .push_back(Fault::Delay(Duration::from_millis(400)));
    s.send(Direction::ToServer, 900);
    s.net.run(None, |_| true).unwrap();
    let late = *s.net.log.last().unwrap();
    assert_eq!((late.source, late.dropped), (home(), false));

    let mark = s.net.log.len();
    s.net.migrate(new, false).unwrap();
    s.exchange(3);
    assert!(s.net.elapsed() < late.at + Duration::from_millis(400));
    s.net.wait(Duration::from_millis(500)).unwrap();
    s.exchange(5);
    s.assert_continuous(new);
    assert!(
        s.sent_since(mark, Direction::ToServer)
            .all(|d| d.source == new)
    );
}

#[test]
fn loss_duplication_and_reordering_preserve_exact_bytes() {
    let mut s = Session::start();
    let new = addr("198.51.100.10:50000");
    s.net.migrate(new, false).unwrap();
    let ms = Duration::from_millis;
    let schedule = [
        Fault::None,
        Fault::Drop,
        Fault::Duplicate(ms(35)),
        Fault::Delay(ms(60)),
        Fault::None,
        Fault::Drop,
        Fault::Duplicate(Duration::ZERO),
    ];
    let link = s.net.link(new);
    link.faults_to_server.extend(schedule);
    link.faults_to_client.extend(schedule);
    s.exchange(8);
    let link = s.net.link(new);
    assert!(link.faults_to_server.is_empty() && link.faults_to_client.is_empty());
    s.assert_continuous(new);
}

#[test]
fn one_way_new_path_is_not_success() {
    let mut s = Session::start();
    let new = addr("198.51.100.10:50000");
    s.net.migrate(new, false).unwrap();
    s.net.link(new).to_client = false;
    s.send(Direction::ToServer, CHUNK);
    s.send(Direction::ToClient, CHUNK);
    let end = s.net.elapsed() + Duration::from_secs(1);
    assert_eq!(s.receive(Some(end)), Err(Stop::Deadline));
    // Packets did arrive, and the server even follows the new address.
    assert!(s.up.received > 0);
    assert_eq!(s.down.received, s.down.sent - CHUNK);
    assert!(matches!(
        s.receive(None),
        Err(Stop::ClientLost(ConnectionError::TimedOut)
            | Stop::ServerLost(ConnectionError::TimedOut))
    ));
}

#[test]
fn failed_new_path_can_return_to_a_working_old_one() {
    let mut s = Session::start();
    let new = addr("198.51.100.10:50000");
    s.net.migrate(new, true).unwrap();
    let link = s.net.link(new);
    (link.to_server, link.to_client) = (false, false);
    s.send(Direction::ToServer, CHUNK);
    let end = s.net.elapsed() + Duration::from_millis(500);
    assert_eq!(s.receive(Some(end)), Err(Stop::Deadline));
    assert_eq!(s.net.server.conn().remote_address(), home());
    // The host goes back; quinn-proto does not do this by itself.
    s.net.migrate(home(), false).unwrap();
    s.receive(None).unwrap();
    s.exchange(5);
    s.assert_continuous(home());
}

#[test]
fn losing_every_path_times_out_on_both_ends_without_reconnecting() {
    let mut s = Session::start();
    let link = s.net.link(home());
    (link.to_server, link.to_client) = (false, false);
    s.send(Direction::ToServer, CHUNK);
    let start = s.net.elapsed();
    assert!(matches!(
        s.receive(None),
        Err(Stop::ClientLost(ConnectionError::TimedOut)
            | Stop::ServerLost(ConnectionError::TimedOut))
    ));
    assert!(s.net.elapsed() - start >= IDLE - 2 * LATENCY);
    // `run` stops at the first loss; let the other end's timer fire too.
    s.net.wait(2 * IDLE).unwrap();
    for side in [&s.net.client, &s.net.server] {
        assert_eq!(side.lost(), Some(&ConnectionError::TimedOut));
    }
    assert_eq!((s.net.accepts, s.net.refused), (1, 0));
}

#[test]
fn migration_needs_confirmation_permission_and_a_spare_cid() {
    let mut net = network(true, Budget::default());
    // Locally complete at the client, HANDSHAKE_DONE not yet processed.
    net.run(None, |n| n.client.connected()).unwrap();
    let new = addr("198.51.100.10:50000");
    assert_eq!(net.migrate(new, false), Err(MigrationRefused::Unconfirmed));
    assert_eq!(net.source(), home());
    net.run(None, |n| n.migration_ready().is_ok()).unwrap();
    // Every issued CID used up without giving the server time to replace it.
    let issued = net.client.conn().stats().frame_rx.new_connection_id;
    for _ in 0..issued {
        net.migrate(home(), true).unwrap();
    }
    assert_eq!(net.migrate(new, false), Err(MigrationRefused::NoSpareCid));

    let mut net = network(false, Budget::default());
    net.handshake().unwrap();
    net.wait(4 * LATENCY).unwrap();
    assert_eq!(net.migrate(new, false), Err(MigrationRefused::Forbidden));
    // Forcing the address anyway makes the server ignore the client.
    net.nat_rebind(new);
    let id = net.client.conn().streams().open(Dir::Bi).unwrap();
    net.client.conn().send_stream(id).write(b"x").unwrap();
    assert!(
        net.run(None, |n| n
            .server
            .conn()
            .streams()
            .accept(Dir::Bi)
            .is_some())
            .is_err()
    );
}

#[test]
fn a_completed_handshake_does_not_hide_a_later_stall_or_loss() {
    let budget = Budget {
        steps: 200,
        ..Budget::default()
    };
    let mut net = network(true, budget);
    net.handshake().unwrap();
    // Endless traffic, so neither idle timer can end the run instead.
    let stalled = net.run(None, |n| {
        n.client.conn().ping();
        false
    });
    assert_eq!(stalled, Err(Stop::Budget));
    assert!(net.client.connected() && net.server.connected());

    let mut net = network(true, Budget::default());
    net.handshake().unwrap();
    let now = net.now();
    net.server
        .conn()
        .close(now, VarInt::from_u32(9), (&b""[..]).into());
    assert!(matches!(
        net.run(None, |_| false),
        Err(Stop::ClientLost(ConnectionError::ApplicationClosed(_)))
    ));
}

#[test]
fn reconnecting_gives_fresh_exporter_output() {
    let first = Session::start();
    let second = Session::start();
    assert!(first.exporter != second.exporter);
}
