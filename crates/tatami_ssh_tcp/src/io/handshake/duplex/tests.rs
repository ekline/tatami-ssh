use super::*;
use crate::gcm::OpenError;
use crate::handshake::rekey_tests::Keys;
use crate::handshake::scripted::plain;
use crate::handshake::{
    HandshakeOutcome, LifetimeQuota, ProtocolViolation, RekeyPolicy, ServiceError, ServiceTransport,
};
use crate::io::seam::scripted::{ReadEvent, ScriptedConn, VirtualClock, WriteEvent};
use crate::packet::PacketLimits;
use crate::transcript::testing::QueueRng;
use std::net::TcpListener;
use std::vec;
use tatami_ssh_wire::channel::{ChannelData, ChannelExtendedData, extended_data_type};
use tatami_ssh_wire::msg;
use tatami_ssh_wire::transport::{Disconnect, disconnect_reason};

const SECOND: Duration = Duration::from_secs(1);
type Scripted = Duplex<ScriptedConn, VirtualClock>;

fn driver(
    service: ServiceTransport,
    policy: RekeyPolicy,
    reads: Vec<ReadEvent>,
    writes: Vec<WriteEvent>,
) -> Scripted {
    let clock = VirtualClock::new();
    let started = clock.now();
    let conn = ScriptedConn::new(&clock, reads, writes).nonblocking();
    Duplex::new(Live::new((conn, service), clock, started, policy, LifetimeQuota::Keep).unwrap())
}

fn idle_rng() -> QueueRng {
    QueueRng::new(&[])
}

#[test]
fn stalled_suffix_does_not_block_input_and_paused_input_does_not_block_output() {
    use WriteEvent::{Accept, Err as Fail};
    let (mut service, mut keys) = Keys::service(PacketLimits::default());
    service.feed(&keys.s2c.seal(&[193, 1])).unwrap();
    let mut inbound = keys.s2c.seal(&[193, 2]);
    inbound.extend(keys.s2c.seal(&[193, 3]));
    let mut io = driver(
        service,
        RekeyPolicy::default(),
        vec![ReadEvent::Data(inbound)],
        vec![
            Accept(2),
            Fail(ErrorKind::WouldBlock),
            Fail(ErrorKind::Interrupted),
            Fail(ErrorKind::WouldBlock),
            Accept(3),
            Accept(100),
            Accept(1),
            Fail(ErrorKind::WouldBlock),
        ],
    );
    let end = io.started + SECOND;
    let payload = [192, 0x42];
    io.accept(Some(&payload), end).unwrap();
    let sealed = io.pending.as_ref().unwrap().bytes.clone();
    assert_eq!(sealed.len(), 36);
    let mut rng = idle_rng();
    assert_eq!(io.poll(false, end, &mut rng).unwrap(), DuplexStep::Progress);
    assert_eq!(io.poll(false, end, &mut rng).unwrap(), DuplexStep::Idle);
    assert!(io.conn.read_requests.is_empty());
    assert_eq!(io.conn.write_calls, 2);
    assert_eq!(io.conn.written, sealed[..2]);
    for _ in 0..64 {
        assert!(matches!(
            io.accept(Some(&[192, 2]), end),
            Err(ServiceIoError::Busy)
        ));
        assert!(matches!(io.accept(None, end), Err(ServiceIoError::Busy)));
    }
    assert_eq!(io.transport.as_ref().unwrap().sent().packets, 2);
    assert_eq!(io.pending.as_ref().unwrap().bytes, sealed);
    let event = |i| DuplexStep::Event(ServiceEvent::Payload(vec![193, i]));
    assert_eq!(io.poll(true, end, &mut rng).unwrap(), event(1));
    assert_eq!(io.poll(true, end, &mut rng).unwrap(), DuplexStep::Progress);
    assert_eq!(io.conn.written.len(), 2);
    assert_eq!(io.poll(true, end, &mut rng).unwrap(), event(2));
    assert_eq!(io.conn.written.len(), 5);
    assert_eq!(io.poll(false, end, &mut rng).unwrap(), DuplexStep::Progress);
    assert_eq!(io.conn.written, sealed);
    assert_eq!(io.poll(false, end, &mut rng).unwrap(), DuplexStep::Idle);
    assert_eq!(io.poll(true, end, &mut rng).unwrap(), event(3));
    assert_eq!(io.poll(true, end, &mut rng).unwrap(), DuplexStep::Idle);
    assert_eq!(io.clock.elapsed(), Duration::ZERO);
    assert_eq!(
        keys.c2s.open(&io.conn.written),
        (payload.to_vec(), sealed.len())
    );

    io.accept(None, end).unwrap();
    assert!(io.transport.is_none());
    assert_eq!(io.poll(false, end, &mut rng).unwrap(), DuplexStep::Progress);
    assert_eq!(io.poll(false, end, &mut rng).unwrap(), DuplexStep::Idle);
    assert_eq!(io.poll(false, end, &mut rng).unwrap(), DuplexStep::Progress);
    assert!(io.pending.is_none());
    let (notice, used) = keys.c2s.open(&io.conn.written[sealed.len()..]);
    assert_eq!(io.conn.written.len(), sealed.len() + used);
    assert_eq!(
        Disconnect::decode(&notice).unwrap().reason_code,
        disconnect_reason::BY_APPLICATION
    );
}

#[test]
fn protected_full_channel_packets_cross_the_actual_service_decoder() {
    let body: Vec<_> = (0..32_768).map(|i| i as u8).collect();
    let data = ChannelData {
        recipient_channel: 17,
        data: &body,
    };
    let stderr = ChannelExtendedData {
        recipient_channel: 17,
        data_type_code: extended_data_type::STDERR,
        data: &body,
    };
    let mut normal = vec![0; 32_777];
    let mut extended = vec![0; 32_781];
    assert_eq!(data.encode(&mut normal).unwrap(), normal.len());
    assert_eq!(stderr.encode(&mut extended).unwrap(), extended.len());

    for limit in [PacketLimits::default().max_packet_length, 32_800, 32_799] {
        let (service, mut keys) = Keys::service(PacketLimits {
            max_packet_length: limit,
        });
        let mut wire = keys.s2c.seal(&normal);
        let second = keys.s2c.seal(&extended);
        // 4 length + (1 + encoded message + padding) + 16 tag.
        assert_eq!(wire.len(), 4 + (1 + 32_777 + 6) + 16);
        assert_eq!(second.len(), 4 + (1 + 32_781 + 18) + 16);
        wire.extend(second);
        let mut io = driver(
            service,
            RekeyPolicy::default(),
            vec![ReadEvent::Data(wire)],
            vec![],
        );
        let end = io.started + SECOND;
        let mut rng = idle_rng();
        let transport = io.transport.as_ref().unwrap();
        let budget = transport.max_payload();
        assert_eq!(budget >= extended.len(), limit == 65_536);
        let capacity = transport.room();
        assert!(capacity >= limit as usize + 20);
        // The fifth read coalesces the end of DATA and the start of stderr.
        for _ in 0..5 {
            assert_eq!(io.poll(true, end, &mut rng).unwrap(), DuplexStep::Progress);
        }
        let DuplexStep::Event(ServiceEvent::Payload(first)) = io.poll(true, end, &mut rng).unwrap()
        else {
            panic!()
        };
        assert_eq!(first, normal);
        let blocked_room = io.transport.as_ref().unwrap().room();
        assert!(blocked_room < capacity);
        assert_eq!(io.poll(false, end, &mut rng).unwrap(), DuplexStep::Idle);
        assert_eq!(io.transport.as_ref().unwrap().room(), blocked_room);
        assert_eq!(io.transport.as_ref().unwrap().max_payload(), budget);
        assert_eq!(ChannelData::decode(&first).unwrap(), data);
        if limit < 32_800 {
            assert!(matches!(
                io.poll(true, end, &mut rng),
                Err(ServiceIoError::Schedule(ScheduleError::Service(
                    ServiceError::Transport(HandshakeOutcome::ProtocolError(
                        ProtocolViolation::Protected(OpenError::TooLarge {
                            packet_length: 32_800,
                            limit: 32_799
                        })
                    ))
                )))
            ));
            continue;
        }
        for _ in 0..4 {
            assert_eq!(io.poll(true, end, &mut rng).unwrap(), DuplexStep::Progress);
        }
        let DuplexStep::Event(ServiceEvent::Payload(last)) = io.poll(true, end, &mut rng).unwrap()
        else {
            panic!()
        };
        assert_eq!(last, extended);
        assert_eq!(ChannelExtendedData::decode(&last).unwrap(), stderr);
        assert_eq!(io.transport.as_ref().unwrap().room(), capacity);
        assert_eq!(io.poll(true, end, &mut rng).unwrap(), DuplexStep::Idle);
    }
}

#[test]
fn local_peer_and_threshold_rekeys_preserve_order_across_short_writes() {
    use WriteEvent::{Accept, Err as Fail};
    for initiator in ["local", "peer", "threshold"] {
        let (mut service, mut keys) = Keys::service(PacketLimits::default());
        let proposal = plain().i_s;
        service.feed(&keys.s2c.seal(&[193, 1])).unwrap();
        service.feed(&keys.s2c.seal(&proposal)).unwrap();
        let mut policy = RekeyPolicy::default();
        if initiator == "threshold" {
            policy.max_bytes = 52 + 164; // SERVICE_REQUEST plus the accepted packet
        }
        let mut io = driver(
            service,
            policy,
            vec![],
            vec![
                Accept(1),
                Fail(ErrorKind::WouldBlock),
                Fail(ErrorKind::WouldBlock),
                Fail(ErrorKind::WouldBlock),
                Accept(4096),
                Accept(2),
                Fail(ErrorKind::WouldBlock),
                Accept(4096),
                Accept(3),
                Fail(ErrorKind::WouldBlock),
                Accept(4096),
            ],
        );
        let mut rng = QueueRng::new(&[&[7; 16], &[39; 32]]);
        let end = io.started + SECOND;
        let first = [192; 128];
        let retry = [192, 2];
        io.accept(Some(&first), end).unwrap();
        assert_eq!(
            io.transport.as_ref().unwrap().is_rekeying(),
            initiator == "threshold"
        );
        if initiator == "local" {
            io.request_rekey().unwrap();
            io.request_rekey().unwrap();
        }
        let sid = *io.transport.as_ref().unwrap().session_id().as_bytes();
        let mut arrivals = 0;
        for _ in 0..12 {
            assert!(matches!(
                io.accept(Some(&retry), end),
                Err(ServiceIoError::Busy)
            ));
            assert!(matches!(io.accept(None, end), Err(ServiceIoError::Busy)));
            if let DuplexStep::Event(ev) = io.poll(true, end, &mut rng).unwrap() {
                assert_eq!(ev, ServiceEvent::Payload(vec![193, 1]));
                assert_eq!(io.conn.written.len(), 1);
                arrivals += 1;
            }
            if io.conn.write_calls == 8 {
                break;
            }
        }
        assert_eq!(arrivals, 1);
        assert_eq!(rng.remaining(), 0);
        assert!(io.pending.is_none());
        assert_eq!(io.transport.as_ref().unwrap().sent().packets, 4);
        let (accepted, n) = keys.c2s.open(&io.conn.written);
        assert_eq!(accepted, first);
        let (client, m) = keys.c2s.open(&io.conn.written[n..]);
        assert_eq!(client[0], msg::KEXINIT);
        let (init, k) = keys.c2s.open(&io.conn.written[n + m..]);
        assert_eq!(n + m + k, io.conn.written.len());
        let (reply, mut fresh) = Keys::rekey(&client, &proposal, &init);
        let mut tail = keys.s2c.seal(&reply);
        tail.extend(keys.s2c.seal(&[msg::NEWKEYS]));
        tail.extend(fresh.s2c.seal(&[193, 2]));
        io.transport
            .as_mut()
            .unwrap()
            .feed(Duration::ZERO, &tail)
            .unwrap();
        assert_eq!(io.poll(true, end, &mut rng).unwrap(), DuplexStep::Progress);
        assert_eq!(io.poll(false, end, &mut rng).unwrap(), DuplexStep::Progress);
        assert_eq!(io.poll(true, end, &mut rng).unwrap(), DuplexStep::Progress);
        assert_eq!(io.poll(true, end, &mut rng).unwrap(), DuplexStep::Idle);
        assert_eq!(io.transport.as_ref().unwrap().completed_rekeys(), 0);
        assert_eq!(
            io.poll(true, end, &mut rng).unwrap(),
            DuplexStep::Event(ServiceEvent::Rekeyed)
        );
        let t = io.transport.as_ref().unwrap();
        assert_eq!(t.completed_rekeys(), 1);
        assert_eq!(t.session_id().as_bytes(), &sid);
        let (newkeys, used) = keys.c2s.open(&io.conn.written[n + m + k..]);
        assert_eq!(newkeys, [msg::NEWKEYS]);
        let offset = n + m + k + used;
        io.accept(Some(&retry), end).unwrap();
        assert_eq!(
            io.poll(true, end, &mut rng).unwrap(),
            DuplexStep::Event(ServiceEvent::Payload(vec![193, 2]))
        );
        assert_eq!(io.poll(true, end, &mut rng).unwrap(), DuplexStep::Idle);
        let wire = &io.conn.written[offset..];
        assert_eq!(fresh.c2s.open(wire), (retry.to_vec(), wire.len()));
    }
}

#[test]
fn hard_deadlines_apply_during_paused_input_and_partial_disconnect() {
    for payload in [Some(&[192][..]), None] {
        let (service, _) = Keys::service(PacketLimits::default());
        let mut io = driver(
            service,
            RekeyPolicy::default(),
            vec![],
            vec![WriteEvent::Accept(1)],
        );
        let end = io.started + SECOND;
        io.accept(payload, end).unwrap();
        let shorter = io.started + SECOND / 2;
        assert!(matches!(
            io.accept(Some(&[192]), shorter),
            Err(ServiceIoError::Busy)
        ));
        io.clock.advance(SECOND / 2);
        assert_eq!(
            io.poll(false, end, &mut idle_rng()).unwrap(),
            DuplexStep::Progress
        );
        io.clock.advance(SECOND / 2);
        assert!(matches!(
            io.poll(false, end + SECOND, &mut idle_rng()),
            Err(ServiceIoError::TimedOut)
        ));
        assert_eq!(io.conn.written.len(), 1);
    }
    let (service, _) = Keys::service(PacketLimits::default());
    let policy = RekeyPolicy {
        max_age: SECOND,
        completion_timeout: SECOND,
        ..Default::default()
    };
    let mut io = driver(
        service,
        policy,
        vec![],
        vec![WriteEvent::Err(ErrorKind::WouldBlock)],
    );
    let end = io.started + 5 * SECOND;
    io.accept(Some(&[192]), end).unwrap();
    io.clock.advance(SECOND);
    let mut rng = QueueRng::new(&[&[1; 16], &[33; 32]]);
    assert_eq!(io.poll(false, end, &mut rng).unwrap(), DuplexStep::Progress);
    assert!(io.transport.as_ref().unwrap().is_rekeying());
    io.clock.advance(SECOND);
    assert!(matches!(
        io.poll(false, end, &mut rng),
        Err(ServiceIoError::Schedule(ScheduleError::TimedOut))
    ));
    assert_eq!(io.conn.write_calls, 1);
    assert!(io.conn.read_requests.is_empty());
}

#[test]
fn age_crossing_an_empty_read_is_work_but_hard_expiry_is_terminal() {
    for hard in [false, true] {
        let (service, _) = Keys::service(PacketLimits::default());
        let policy = RekeyPolicy {
            max_age: SECOND,
            ..Default::default()
        };
        let mut io = driver(service, policy, vec![], vec![]);
        let clock = io.clock.clone();
        let hook = ReadEvent::Hook(std::boxed::Box::new(move || clock.advance(SECOND)));
        io.conn = ScriptedConn::new(&io.clock, vec![hook], vec![]).nonblocking();
        let end = io.started + if hard { SECOND } else { 2 * SECOND };
        let step = io.poll(true, end, &mut idle_rng());
        if hard {
            assert!(matches!(step, Err(ServiceIoError::TimedOut)));
        } else {
            assert_eq!(step.unwrap(), DuplexStep::Progress);
            assert!(io.transport.as_ref().unwrap().output_ready());
        }
        assert_eq!(io.conn.read_requests.len(), 1);
        assert_eq!(io.conn.write_calls, 0);
    }
}

#[test]
fn terminal_socket_errors_drop_the_pair_instead_of_yielding_idle_or_replaying() {
    for (event, kind) in [
        (ReadEvent::Eof, ErrorKind::UnexpectedEof),
        (ReadEvent::Err(ErrorKind::TimedOut), ErrorKind::TimedOut),
    ] {
        let (service, _) = Keys::service(PacketLimits::default());
        let io = driver(service, RekeyPolicy::default(), vec![event], vec![]);
        let end = io.started + SECOND;
        let mut slot = Some(io);
        let result = operate(&mut slot, |s| s.poll(true, end, &mut idle_rng()));
        assert!(matches!(result, Err(ServiceIoError::Io(e)) if e.kind() == kind));
        assert!(slot.is_none());
    }
    for (event, kind) in [
        (WriteEvent::Zero, ErrorKind::WriteZero),
        (
            WriteEvent::Err(ErrorKind::BrokenPipe),
            ErrorKind::BrokenPipe,
        ),
        (WriteEvent::Err(ErrorKind::TimedOut), ErrorKind::TimedOut),
    ] {
        let (service, _) = Keys::service(PacketLimits::default());
        let mut io = driver(
            service,
            RekeyPolicy::default(),
            vec![],
            vec![WriteEvent::Accept(1), event],
        );
        let end = io.started + SECOND;
        io.accept(Some(&[192]), end).unwrap();
        assert_eq!(
            io.poll(false, end, &mut idle_rng()).unwrap(),
            DuplexStep::Progress
        );
        let mut slot = Some(io);
        assert!(
            matches!(operate(&mut slot, |s| s.poll(false, end, &mut idle_rng())), Err(ServiceIoError::Io(e)) if e.kind() == kind)
        );
        assert!(slot.is_none());
        assert!(matches!(
            operate(&mut slot, |s| s.accept(Some(&[192]), end)),
            Err(ServiceIoError::Closed)
        ));
    }
}

#[test]
fn loopback_duplex_preserves_buffered_handoff_and_drains_before_close() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    stream.set_read_timeout(Some(2 * SECOND)).unwrap();
    stream.set_write_timeout(Some(2 * SECOND)).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    peer.set_read_timeout(Some(2 * SECOND)).unwrap();
    peer.set_write_timeout(Some(2 * SECOND)).unwrap();
    let (mut service, mut keys) = Keys::service(PacketLimits::default());
    service.feed(&keys.s2c.seal(&[193])).unwrap();
    let conn = ServiceConnection::new(
        (stream, service),
        Instant::now(),
        RekeyPolicy::default(),
        LifetimeQuota::Unlimited,
    )
    .unwrap();
    let mut client = conn.into_duplex().unwrap();
    let end = Instant::now() + 10 * SECOND;
    assert!(client.max_payload() >= 32_781);
    assert_eq!(client.poll(false, end).unwrap(), DuplexStep::Idle);
    assert_eq!(
        client.poll(true, end).unwrap(),
        DuplexStep::Event(ServiceEvent::Payload(vec![193]))
    );
    assert_eq!(client.poll(true, end).unwrap(), DuplexStep::Idle);
    // Withhold peer reads until the first short write or a fixed ceiling.
    // std does not expose SO_SNDBUF; the exact stall point is OS-dependent.
    let mut outbound = vec![192; client.max_payload()];
    let mut count = 0;
    for seq in 0..64u8 {
        outbound[1] = seq;
        client.try_send(&outbound, end).unwrap();
        count += 1;
        assert!(matches!(
            client.try_send(&outbound, end),
            Err(ServiceIoError::Busy)
        ));
        assert!(matches!(
            client.start_disconnect(end),
            Err(ServiceIoError::Busy)
        ));
        client.poll(false, end).unwrap();
        if client.has_pending_write() {
            break;
        }
    }
    // Make progress in the other direction *before* releasing the pressure.
    for seq in 0..16u8 {
        let mut inbound = [193; 1024];
        inbound[1] = seq;
        std::io::Write::write_all(&mut peer, &keys.s2c.seal(&inbound)).unwrap();
        loop {
            match client.poll(true, end).unwrap() {
                DuplexStep::Idle => std::thread::sleep(Duration::from_millis(1)),
                DuplexStep::Progress => {}
                DuplexStep::Event(ev) => {
                    assert_eq!(ev, ServiceEvent::Payload(inbound.to_vec()));
                    break;
                }
            }
        }
    }
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    peer.set_nonblocking(true).unwrap();
    for disconnect in [false, true] {
        if disconnect {
            client.start_disconnect(end).unwrap();
            assert!(client.transport().is_none());
        }
        while client.has_pending_write() {
            client.poll(false, end).unwrap();
            match peer.read(&mut buf) {
                Ok(n) => bytes.extend_from_slice(&buf[..n]),
                Err(e) if retry_later(&e) => std::thread::sleep(Duration::from_millis(1)),
                Err(e) => panic!("peer read: {e}"),
            }
        }
    }
    assert!(!client.has_pending_write());
    assert!(matches!(
        client.poll(false, end),
        Err(ServiceIoError::Closed)
    ));
    peer.set_nonblocking(false).unwrap();
    std::io::Read::read_to_end(&mut peer, &mut bytes).unwrap();
    let mut rest = bytes.as_slice();
    for seq in 0..count {
        let (message, n) = keys.c2s.open(rest);
        outbound[1] = seq;
        assert_eq!(message, outbound);
        rest = &rest[n..];
    }
    let (notice, n) = keys.c2s.open(rest);
    assert_eq!(notice[0], msg::DISCONNECT);
    assert_eq!(n, rest.len());
}
