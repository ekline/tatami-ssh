//! Round 10B.0b: silent UDP payload ceilings, not IP fragmentation or SSH.

use super::*;
use support::transport;
use tatami_ssh_quic::diag::inmem::Direction::{ToClient, ToServer};
use tatami_ssh_quic::diag::quinn_proto::MtuDiscoveryConfig;
use tatami_ssh_quic::diag::routed::Traffic;

const FIXED: u16 = 1_200;
const LARGE: usize = 1_500 - 20 - 8;
const SMALL: usize = 1_280 - 20 - 8;
const DATA: usize = 4 + 9 + 32_768;
const EXTENDED: usize = 4 + 13 + 32_768;

fn away() -> SocketAddr {
    addr("198.51.100.10:50000")
}

fn ceilings(net: &mut Network, [up, down]: [usize; 2]) {
    let link = net.link(net.source());
    link.max_payload_to_server = Some(up);
    link.max_payload_to_client = Some(down);
}

#[test]
fn link_accepts_exact_ceiling_and_drops_one_over_whole() {
    // Force known full-size STREAM transmits independent of discovery.
    for size in [SMALL, SMALL + 1] {
        let mut net = configured_network(Options {
            client: transport(|t| {
                t.initial_mtu(size as u16);
            }),
            ..Options::default()
        });
        ceilings(&mut net, [SMALL, LARGE]);
        let mut s = Session::open(net);
        s.net.wait(10 * LATENCY).unwrap();
        let mark = s.net.log.len();
        s.net
            .link(home())
            .faults_to_server
            .extend([Fault::Duplicate(LATENCY), Fault::Drop]);
        s.send(ToServer, 6_000);
        s.net.run(Some(IDLE), |_| true).unwrap();
        let first = s.net.log[mark];
        assert_eq!((first.size, first.traffic), (size, Traffic::Stream));
        assert_eq!(
            (first.oversized, first.dropped),
            (size > SMALL, size > SMALL)
        );
        assert_eq!(first.delivered, 0);
        assert!(s.net.link(home()).faults_to_server.is_empty());
        assert!(s.net.log[mark + 1].dropped);
        s.net.wait(2 * LATENCY).unwrap();
        assert_eq!(s.net.log[mark].delivered, if size == SMALL { 2 } else { 0 });
        assert_within_caps(&s.net);
    }

    // A filtered Initial consumes the entire sender allowance but no flight
    // slots, even when its scheduled fault would otherwise need two.
    let mut net = network(
        true,
        Budget {
            datagrams: 1,
            bytes: 1_200,
            flight: 0,
            ..Budget::default()
        },
    );
    let link = net.link(home());
    link.max_payload_to_server = Some(1_199);
    link.faults_to_server
        .extend([Fault::Duplicate(LATENCY), Fault::Delay(LATENCY)]);
    net.run(Some(IDLE), |_| true).unwrap();
    assert_eq!((net.used().bytes, net.in_flight()), (1_200, 0));
    assert!(net.log[0].oversized && net.log[0].dropped);
    assert_eq!(net.run(Some(IDLE), |_| false), Err(Stop::Budget));
    assert_eq!(
        net.link(home()).faults_to_server.front(),
        Some(&Fault::Delay(LATENCY))
    );
    assert_within_caps(&net);
}

/// Only the four-byte length has meaning here. Vary every body's pattern by
/// direction and absolute offset, including between equal-sized records.
fn generate(s: &mut Session, direction: Direction, size: usize) {
    let flow = s.flow(direction);
    assert_eq!(flow.received, flow.generated.len());
    let start = flow.generated.len();
    let len = u32::try_from(size - 4).unwrap();
    flow.generated.extend(len.to_be_bytes());
    flow.generated
        .extend((start + 4..start + size).map(|i| pattern(direction, i)));
}

fn finish(s: &mut Session, direction: Direction, deadline: Duration) {
    let flow = s.flow(direction);
    let remaining = flow.generated.len() - flow.accepted;
    s.submit(direction, remaining);
    s.receive(Some(deadline)).unwrap();
    let flow = s.flow(direction);
    assert_eq!(flow.received, flow.generated.len());
}

fn exchange_records(s: &mut Session, deadline: Duration) {
    for size in [DATA, EXTENDED] {
        for direction in [ToServer, ToClient] {
            generate(s, direction, size);
            finish(s, direction, deadline);
        }
    }
    // Allow trailing ACKs to reach the link and check for extra ordered bytes.
    s.net.wait(5 * LATENCY).unwrap();
    assert!(s.net.elapsed() <= deadline);
    s.receive(Some(deadline)).unwrap();
    s.assert_continuous(s.net.source());
    assert_within_caps(&s.net);
}

fn open(discovery: Option<MtuDiscoveryConfig>) -> Session {
    let mut net = configured_network(Options {
        endpoint_seeds: Some([[1; 32], [2; 32]]),
        client: transport(|t| {
            t.initial_mtu(FIXED).mtu_discovery_config(discovery.clone());
        }),
        server: transport(|t| {
            t.initial_mtu(FIXED)
                .mtu_discovery_config(discovery)
                .max_concurrent_bidi_streams(VarInt::from_u32(1));
        }),
        ..Options::default()
    });
    ceilings(&mut net, [LARGE; 2]);
    let mut s = Session::open(net);
    generate(&mut s, ToServer, DATA);
    finish(&mut s, ToServer, IDLE);
    assert_eq!(s.net.server.conn().streams().accept(Dir::Bi), Some(s.id));
    s
}

fn start_with_discovery() -> Session {
    let mut discovery = MtuDiscoveryConfig::default();
    discovery.upper_bound(LARGE as u16);
    let mut s = open(Some(discovery));
    s.net
        .run(Some(IDLE), |n| {
            [n.client.conn(), n.server.conn()]
                .iter()
                .all(|c| usize::from(c.current_mtu()) > SMALL)
        })
        .unwrap();
    let mark = s.net.log.len();
    exchange_records(&mut s, IDLE);
    for direction in [ToServer, ToClient] {
        assert!(
            s.sent_since(0, direction)
                .any(|p| p.traffic == Traffic::MtuProbe)
        );
        assert!(
            s.sent_since(mark, direction)
                .any(|p| { p.traffic == Traffic::Stream && p.size > SMALL && p.delivered > 0 }),
            "discovery observation requires delivery of larger STREAM payloads, not just probes"
        );
    }
    s
}

/// Per send epoch and actual client tuple. Never infer delivery from the
/// absence of a drop: packets may still be in flight or arrive unbound.
fn report(s: &mut Session, mark: usize, limits: [usize; 2]) {
    let at = s.net.source();
    for (direction, limit) in [(ToServer, limits[0]), (ToClient, limits[1])] {
        let mut attempts = (0, 0);
        let mut drops = (0, 0);
        let mut delivered = (0, 0);
        let mut stream = (0, 0);
        let mut disabled = (0, 0);
        let mut probe_drops = 0;
        let mut oversize_stream_drops = 0;
        let count = |(n, max): &mut (usize, usize), size| {
            *n += 1;
            *max = (*max).max(size);
        };
        for p in s.sent_since(mark, direction) {
            let route = if direction == ToServer {
                p.source
            } else {
                p.destination
            };
            if route != at {
                assert_eq!(direction, ToClient);
                assert!(p.dropped && p.delivered == 0, "old path still working");
                count(&mut disabled, p.size);
                continue;
            }
            count(&mut attempts, p.size);
            assert_eq!(p.oversized, p.size > limit);
            if p.dropped {
                assert_eq!(p.delivered, 0);
                count(&mut drops, p.size);
                probe_drops += usize::from(p.traffic == Traffic::MtuProbe);
                oversize_stream_drops += usize::from(p.oversized && p.traffic == Traffic::Stream);
            } else {
                assert!(!p.oversized);
                for _ in 0..p.delivered {
                    count(&mut delivered, p.size);
                    if p.traffic == Traffic::Stream {
                        count(&mut stream, p.size);
                    }
                }
            }
        }
        let stats = match direction {
            ToServer => s.net.client.conn(),
            ToClient => s.net.server.conn(),
        }
        .stats()
        .path;
        eprintln!(
            "{at} {direction:?} limit={limit} (count, max) sent={attempts:?} dropped={drops:?} \
             ({probe_drops} probes, {oversize_stream_drops} oversized STREAM) delivered={delivered:?} \
             delivered-stream={stream:?} disabled-route-drops={disabled:?} estimate={} cumulative-black-holes={}",
            stats.current_mtu, stats.black_holes_detected
        );
        assert!(attempts.0 > 0);
        if limit > 0 {
            assert!(stream.0 > 1);
            assert!(usize::from(stats.current_mtu) <= limit);
        } else {
            assert_eq!(delivered.0, 0);
        }
    }
}

/// Stop partway through one record: the receiver has its exact
/// prefix, the next transmission is outstanding, and the suffix is unsent.
fn cut(s: &mut Session, size: usize, fault: Fault) -> usize {
    let start = s.up.received;
    generate(s, ToServer, size);
    s.submit(ToServer, 4_096);
    let end = s.net.elapsed() + IDLE;
    s.receive(Some(end)).unwrap();
    s.net.wait(10 * LATENCY).unwrap();
    let mark = s.net.log.len();
    s.net.link(s.net.source()).faults_to_server.push_back(fault);
    s.submit(ToServer, 900);
    s.net.run(Some(end), |_| true).unwrap();
    let sent = s.net.log[mark];
    assert_eq!(
        (sent.source, sent.traffic, sent.delivered),
        (s.net.source(), Traffic::Stream, 0)
    );
    assert_eq!(sent.dropped, fault == Fault::Drop);
    assert!(!sent.oversized);
    assert_eq!(
        (
            s.up.generated.len() - start,
            s.up.accepted - start,
            s.up.received - start
        ),
        (size, 4_996, 4_096)
    );
    mark
}

fn change(s: &mut Session, new: SocketAddr, limit: usize) -> usize {
    let mark = s.net.log.len();
    let old = s.net.source();
    s.net.migrate(new, false).unwrap();
    let link = s.net.link(old);
    assert!(!link.bound && !link.to_server && !link.to_client);
    ceilings(&mut s.net, [limit; 2]);
    let start = s.net.elapsed();
    let deadline = start + IDLE;
    finish(s, ToServer, deadline);
    let recovered = s.net.elapsed() - start;
    s.assert_continuous(new);
    exchange_records(s, deadline);
    eprintln!(
        "{new} incomplete record finished in {recovered:?}; two more each way by {:?}",
        s.net.elapsed() - start
    );
    mark
}

fn out_and_back(s: &mut Session) {
    cut(s, DATA, Fault::Drop);
    report(s, 0, [LARGE; 2]);
    let small = change(s, away(), SMALL);
    cut(s, EXTENDED, Fault::Drop);
    report(s, small, [SMALL; 2]);
    let back = change(s, home(), LARGE);
    report(s, back, [LARGE; 2]);
    assert_eq!(s.up.received, 2 * DATA + EXTENDED + 3 * (DATA + EXTENDED));
    assert_eq!(s.down.received, 3 * (DATA + EXTENDED));
    eprintln!(
        "ordered bytes: {} up / {} down",
        s.up.received, s.down.received
    );
}

#[test]
fn fixed_1200_preserves_stream_continuity_mid_record() {
    let mut s = open(None);
    exchange_records(&mut s, IDLE);
    out_and_back(&mut s);

    // Include handshake, lost transmissions and replies to disabled tuples.
    for p in &s.net.log {
        assert!(p.size <= usize::from(FIXED));
        assert!(!p.oversized && p.traffic != Traffic::MtuProbe);
    }
}

#[test]
#[ignore = "optional Quinn MTU discovery observation"]
fn smaller_ip_path_then_return_mid_record_with_loss() {
    out_and_back(&mut start_with_discovery());
}

#[test]
#[ignore = "optional Quinn MTU discovery observation"]
fn delayed_old_path_copy_arrives_after_small_path_progress() {
    let mut s = start_with_discovery();
    let delay = Duration::from_secs(2);
    let late = cut(&mut s, DATA, Fault::Delay(delay));
    let mark = change(&mut s, away(), SMALL);
    assert_eq!(s.net.log[late].delivered, 0);
    s.net.wait(delay).unwrap();
    assert_eq!(
        (s.net.log[late].source, s.net.log[late].delivered),
        (home(), 1)
    );
    s.assert_continuous(away());
    let deadline = s.net.elapsed() + IDLE;
    exchange_records(&mut s, deadline);
    report(&mut s, mark, [SMALL; 2]);
}

#[test]
#[ignore = "optional Quinn MTU discovery observation"]
fn new_ip_unchanged_ceiling() {
    let mut s = start_with_discovery();
    cut(&mut s, DATA, Fault::Drop);
    let mark = change(&mut s, away(), LARGE);
    report(&mut s, mark, [LARGE; 2]);
}

fn shrink_in_place(limits: [usize; 2]) -> Session {
    let mut s = start_with_discovery();
    let mark = s.net.log.len();
    ceilings(&mut s.net, limits);
    let deadline = s.net.elapsed() + IDLE;
    exchange_records(&mut s, deadline);
    report(&mut s, mark, limits);
    s.assert_continuous(home());
    for (direction, limit) in [(ToServer, limits[0]), (ToClient, limits[1])] {
        assert_eq!(
            s.sent_since(mark, direction)
                .any(|p| p.oversized && p.traffic == Traffic::Stream),
            limit == SMALL
        );
    }
    s
}

#[test]
#[ignore = "optional Quinn MTU discovery observation"]
fn same_ip_smaller_ceiling() {
    shrink_in_place([SMALL; 2]);
}

#[test]
#[ignore = "optional Quinn MTU discovery observation"]
fn asymmetric_ceilings_then_no_usable_path() {
    for limits in [[SMALL, LARGE], [LARGE, SMALL]] {
        let mut s = shrink_in_place(limits);
        s.net.wait(10 * LATENCY).unwrap();
        let mark = s.net.log.len();
        ceilings(&mut s.net, [0; 2]);
        let before = (s.up.received, s.down.received);
        for direction in [ToServer, ToClient] {
            generate(&mut s, direction, DATA);
            s.submit(direction, DATA);
        }
        let deadline = s.net.elapsed() + 2 * IDLE;
        assert!(matches!(
            s.receive(Some(deadline)),
            Err(Stop::ClientLost(ConnectionError::TimedOut)
                | Stop::ServerLost(ConnectionError::TimedOut))
        ));
        s.net.wait(deadline - s.net.elapsed()).unwrap();
        for side in [&s.net.client, &s.net.server] {
            assert_eq!(side.lost(), Some(&ConnectionError::TimedOut));
        }
        assert_eq!(before, (s.up.received, s.down.received));
        assert_eq!((s.net.accepts, s.net.refused), (1, 0));
        assert_eq!(crypto_frames(&mut s.net), s.crypto_frames);
        report(&mut s, mark, [0; 2]);
        for direction in [ToServer, ToClient] {
            assert!(
                s.sent_since(mark, direction)
                    .any(|p| p.traffic == Traffic::Stream)
            );
            assert!(
                s.sent_since(mark, direction)
                    .all(|p| p.oversized && p.dropped && p.delivered == 0)
            );
        }
        assert_within_caps(&s.net);
    }
}
