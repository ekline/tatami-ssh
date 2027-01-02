//! Rounds 9E.2 and 10B.0b: one connection and one open stream across changes of the
//! client's address, in memory. The payload is a counter pattern, not SSH, and
//! its ALPN is not a candidate profile.
//!
//! What this can show: exact ordered delivery both ways on the new tuple with
//! the old one dead, one accepted connection, no new handshake, and unchanged
//! exporter output. quinn-proto does not expose which PATH_RESPONSE matched
//! which challenge, so none of this is direct proof of path validation.

#![cfg(feature = "quinn-backend")]

#[path = "migration/mtu.rs"]
mod mtu;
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
    configured_network(Options {
        allow_migration,
        budget,
        ..Options::default()
    })
}

fn configured_network(options: Options) -> Network {
    let (mut client, mut server, _) = matching(Profile::RpkV0);
    client.alpn = vec![b"tatami-migration-test/0".to_vec()];
    server.alpn.clone_from(&client.alpn);
    attempt(&client, &server, options).unwrap().net
}

/// Marks one direction's progress on the open stream.
#[derive(Default)]
struct Flow {
    generated: Vec<u8>,
    accepted: usize,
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
    fn open(mut net: Network) -> Self {
        net.run(Some(IDLE), |n| {
            n.client.connected() && n.server.connected() && n.migration_ready().is_ok()
        })
        .unwrap();
        let id = net.client.conn().streams().open(Dir::Bi).unwrap();
        assert_eq!(id, StreamId::new(Initiator::Client, Dir::Bi, 0));
        Session {
            id,
            up: Flow::default(),
            down: Flow::default(),
            exporter: agreed_export(&mut net),
            peer: peer_key(&mut net),
            crypto_frames: crypto_frames(&mut net),
            net,
        }
    }

    /// Confirmed connection with a spare CID and proven two-way progress.
    fn start() -> Self {
        let mut s = Self::open(network(true, Budget::default()));
        s.send(Direction::ToServer, CHUNK);
        s.receive(None).unwrap();
        assert_eq!(s.net.server.conn().streams().accept(Dir::Bi), Some(s.id));
        s.exchange(3);
        assert_eq!(s.net.server.conn().remote_address(), home());
        s
    }

    fn flow(&mut self, direction: Direction) -> &mut Flow {
        match direction {
            Direction::ToServer => &mut self.up,
            Direction::ToClient => &mut self.down,
        }
    }

    fn send(&mut self, direction: Direction, len: usize) {
        let flow = self.flow(direction);
        let start = flow.generated.len();
        flow.generated
            .extend((start..start + len).map(|i| pattern(direction, i)));
        self.submit(direction, len);
    }

    fn submit(&mut self, direction: Direction, len: usize) {
        let (side, flow) = match direction {
            Direction::ToServer => (&mut self.net.client, &mut self.up),
            Direction::ToClient => (&mut self.net.server, &mut self.down),
        };
        let data = &flow.generated[flow.accepted..flow.accepted + len];
        let n = side.conn().send_stream(self.id).write(data).unwrap();
        flow.accepted += n;
        assert_eq!(n, len, "test data fits the default windows");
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
                let end = flow.received + got.len();
                assert!(end <= flow.accepted, "duplicate stream bytes");
                assert!(
                    got == flow.generated[flow.received..end],
                    "{direction:?} stream corrupted at offset {}",
                    flow.received
                );
                flow.received = end;
            }
            up.received == up.accepted && down.received == down.accepted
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
        assert_eq!(self.net.source(), at);
        assert_eq!(self.net.client.conn().remote_address(), server_addr());
        assert_eq!(self.net.server.conn().remote_address(), at);
        assert_eq!(self.net.server.conn().streams().accept(Dir::Bi), None);
        assert!(!self.net.client.conn().is_closed() && !self.net.server.conn().is_closed());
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
    fn probe_new_path(to_server: bool, to_client: bool) -> (usize, usize, SocketAddr) {
        let mut s = Session::start();
        let (up_before, down_before) = (s.up.received, s.down.received);
        assert_eq!(up_before, 4 * CHUNK);
        let new = addr("198.51.100.10:50000");
        s.net.migrate(new, false).unwrap();
        let link = s.net.link(new);
        link.to_server = to_server;
        link.to_client = to_client;
        s.send(Direction::ToServer, CHUNK);
        s.send(Direction::ToClient, CHUNK);
        // Short window after one-way latency (10 ms) and before the server's
        // 3 * PTO path-validation timer reverts the unvalidated tuple.
        let short = s.net.elapsed() + Duration::from_millis(80);
        assert_eq!(s.receive(Some(short)), Err(Stop::Deadline));
        let up_delta = s.up.received - up_before;
        let down_delta = s.down.received - down_before;
        let observed = s.net.server.conn().remote_address();
        assert_eq!((s.net.accepts, s.net.refused), (1, 0));

        // Without return traffic, neither side can sustain the session: both
        // eventually time out without reconnecting.
        assert!(matches!(
            s.receive(None),
            Err(Stop::ClientLost(ConnectionError::TimedOut)
                | Stop::ServerLost(ConnectionError::TimedOut))
        ));
        s.net.wait(2 * IDLE).unwrap();
        for side in [&s.net.client, &s.net.server] {
            assert_eq!(side.lost(), Some(&ConnectionError::TimedOut));
        }
        assert_eq!((s.net.accepts, s.net.refused), (1, 0));
        (up_delta, down_delta, observed)
    }

    let new = addr("198.51.100.10:50000");
    let (up_one_way, down_one_way, seen_one_way) = probe_new_path(true, false);
    assert!(
        up_one_way > 0 && up_one_way <= CHUNK,
        "expected fresh upstream bytes on one-way path, got {up_one_way}"
    );
    assert_eq!(down_one_way, 0);
    assert_eq!(seen_one_way, new);

    // Otherwise identical all-loss control: cutting the upstream leg too
    // produces zero deltas in both directions and leaves the server's observed
    // peer tuple at `home()`, invalidating `up_delta > 0`.
    let (up_dead, down_dead, seen_dead) = probe_new_path(false, false);
    assert_eq!((up_dead, down_dead), (0, 0));
    assert_eq!(seen_dead, home());
}

fn assert_within_caps(net: &Network) {
    let b = net.budget();
    let u = net.used();
    assert!(u.steps <= b.steps, "{u:?} > {b:?}");
    assert!(u.datagrams <= b.datagrams, "{u:?} > {b:?}");
    assert!(u.bytes <= b.bytes, "{u:?} > {b:?}");
    assert!(u.events <= b.events, "{u:?} > {b:?}");
    assert!(u.flight <= b.flight, "{u:?} > {b:?}");
    assert!(net.in_flight() <= b.flight);
    assert_eq!(net.log.len(), u.datagrams);
    assert_eq!(net.log.iter().map(|s| s.size).sum::<usize>(), u.bytes);
}

#[test]
fn simulator_enforces_zero_one_short_exact_batch_and_same_instant_budgets() {
    // 1. Zero allowances: nothing copied, logged or queued; exhaustion is sticky.
    for budget in [
        Budget {
            datagrams: 0,
            ..Budget::default()
        },
        Budget {
            bytes: 0,
            ..Budget::default()
        },
        Budget {
            flight: 0,
            ..Budget::default()
        },
    ] {
        let mut net = network(true, budget);
        assert_eq!(net.run(None, |_| true), Err(Stop::Budget));
        assert!(net.is_exhausted());
        assert_eq!(net.elapsed(), Duration::ZERO);
        assert!(net.log.is_empty() && net.in_flight() == 0);
        assert_within_caps(&net);
        // Sticky even on a subsequent no-op run or wait.
        assert_eq!(net.run(None, |_| true), Err(Stop::Budget));
        assert_eq!(net.wait(LATENCY), Err(Stop::Budget));
    }

    // Zero steps: same-instant initial flush fits, advancing the clock fails.
    {
        let mut net = network(
            true,
            Budget {
                steps: 0,
                ..Budget::default()
            },
        );
        assert_eq!(net.run(None, |_| true), Ok(()));
        assert_eq!(net.handshake(), Err(Stop::Budget));
        assert_eq!(net.elapsed(), Duration::ZERO);
        assert_within_caps(&net);
    }

    // 2. Exact fit vs one-short across steps, datagrams, bytes, events and flight.
    // Note: cryptographic handshakes draw fresh ephemeral randomness whose wire
    // values cannot change Initial/Handshake frame sizes for Ed25519 + X25519.
    let exact = {
        let mut probe = network(true, Budget::default());
        probe.handshake().unwrap();
        probe.used()
    };
    {
        let mut fit = network(true, exact);
        fit.handshake().unwrap();
        assert!(!fit.is_exhausted());
        assert_eq!(fit.used(), exact);
        assert_within_caps(&fit);
    }
    for short in [
        Budget {
            steps: exact.steps - 1,
            ..exact
        },
        Budget {
            datagrams: exact.datagrams - 1,
            ..exact
        },
        Budget {
            bytes: exact.bytes - 1,
            ..exact
        },
        Budget {
            events: exact.events - 1,
            ..exact
        },
        Budget {
            flight: exact.flight - 1,
            ..exact
        },
    ] {
        let mut net = network(true, short);
        assert_eq!(net.handshake(), Err(Stop::Budget), "{short:?}");
        assert!(net.is_exhausted());
        assert_within_caps(&net);
    }

    // 3. Multi-send batch and separate duplicate queue cost (`flight`).
    {
        let mut probe = network(true, Budget::default());
        probe.handshake().unwrap();
        let base = probe.used();
        let cap = Budget {
            datagrams: base.datagrams + 2,
            ..Budget::default()
        };
        let mut net = network(true, cap);
        net.handshake().unwrap();
        let id = net.client.conn().streams().open(Dir::Bi).unwrap();
        // Queue ~6 KB (> 4 MTU datagrams) at one virtual instant.
        net.client
            .conn()
            .send_stream(id)
            .write(&[0x5a; 6_000])
            .unwrap();
        let before_t = net.elapsed();
        assert_eq!(net.run(None, |_| false), Err(Stop::Budget));
        assert_eq!(net.elapsed(), before_t);
        assert_eq!(net.log.len(), cap.datagrams);
        assert_within_caps(&net);
    }
    {
        // One datagram duplicated by the link requires 2 `flight` slots while
        // counting as 1 datagram. With `flight: 1`, it fails before queuing.
        let mut net = network(
            true,
            Budget {
                flight: 1,
                ..Budget::default()
            },
        );
        net.link(home())
            .faults_to_server
            .push_back(Fault::Duplicate(LATENCY));
        assert_eq!(net.run(None, |_| true), Err(Stop::Budget));
        assert!(net.log.is_empty() && net.in_flight() == 0);
        assert_within_caps(&net);
    }

    // 4. A true completion predicate that queues output beyond remaining budget
    // must yield `Stop::Budget`, not `Ok(())`.
    {
        let mut net = network(
            true,
            Budget {
                datagrams: exact.datagrams,
                ..Budget::default()
            },
        );
        net.handshake().unwrap();
        assert_eq!(net.used().datagrams, exact.datagrams);
        let res = net.run(None, |n| {
            n.client.conn().ping();
            true
        });
        assert_eq!(res, Err(Stop::Budget));
        assert_within_caps(&net);
    }

    // 5. Same-instant event exhaustion without advancing time:
    // (a) initial endpoint-event drain at t = 0 with zero event allowance;
    // (b) post-predicate event drain at fixed `t` with zero remaining events.
    {
        let mut net = network(
            true,
            Budget {
                events: 0,
                ..Budget::default()
            },
        );
        // Initial transmit uses 0 events and arms the client's timers at t = 0.
        assert_eq!(net.run(None, |_| true), Ok(()));
        assert_eq!(net.used().events, 0);
        let future = net.now() + 2 * IDLE;
        net.client.conn().handle_timeout(future);
        assert_eq!(net.run(None, |_| true), Err(Stop::Budget));
        assert_eq!(net.elapsed(), Duration::ZERO);
        assert_eq!(net.used().steps, 0);
        assert_within_caps(&net);
    }
    {
        let mut net = network(
            true,
            Budget {
                events: exact.events,
                ..Budget::default()
            },
        );
        net.handshake().unwrap();
        let t = net.elapsed();
        let steps = net.used().steps;
        let res = net.run(None, |n| {
            let future = n.now() + 2 * IDLE;
            n.client.conn().handle_timeout(future);
            true
        });
        assert_eq!(res, Err(Stop::Budget));
        assert_eq!(net.elapsed(), t);
        assert_eq!(net.used().steps, steps);
        assert_within_caps(&net);
    }

    // 6. Terminal state check: a true predicate never masks a lost peer.
    {
        let mut net = network(true, Budget::default());
        net.handshake().unwrap();
        let now = net.now();
        net.server
            .conn()
            .close(now, VarInt::from_u32(7), (&b""[..]).into());
        let res = net.run(None, |n| n.client.lost().is_some());
        assert!(matches!(
            res,
            Err(Stop::ClientLost(ConnectionError::ApplicationClosed(_)))
        ));
    }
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
