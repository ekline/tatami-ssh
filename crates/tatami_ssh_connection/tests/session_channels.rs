//! Round 10A acceptance demonstration, lifecycle, flow-control and model tests
//! for `tatami_ssh_connection::engine::ConnectionEngine`.

use tatami_ssh_connection::engine::{
    ChannelError, ChannelOutgoing, ChannelViolation, ConnectOpenError, ConnectionEngine,
    ConnectionEvent, ConnectionLimits, InboundError, LocalRequestKind, ProcessExit, ReadChunk,
};
use tatami_ssh_connection::opening::{
    AcceptParams, ChannelHandle, Credit, LateReply, LocalNumber, OpenError, OpenParams,
    OpeningEngine, OpeningLimits, PeerNumber, Phase, Violation as OpenViolation,
};
use tatami_ssh_connection::window::{DataStream, InboundWindowViolation};
use tatami_ssh_wire::EncodeError;
use tatami_ssh_wire::channel::{
    ChannelClose, ChannelData, ChannelEof, ChannelOpen, ChannelOpenConfirmation,
    ChannelWindowAdjust, open_failure_reason,
};

fn session_open(window: u32, max_packet: u32) -> OpenParams {
    OpenParams {
        channel_type: b"session".to_vec(),
        local: Credit {
            initial_window_size: window,
            maximum_packet_size: max_packet,
        },
        type_specific: Vec::new(),
    }
}

fn accept_credit(window: u32, max_packet: u32) -> AcceptParams {
    AcceptParams {
        local: Credit {
            initial_window_size: window,
            maximum_packet_size: max_packet,
        },
        type_specific: Vec::new(),
    }
}

fn drain_events(engine: &mut ConnectionEngine) -> Vec<ConnectionEvent> {
    let mut out = Vec::new();
    while let Some(ev) = engine.poll_event() {
        out.push(ev);
    }
    out
}

/// Transfers all currently queued outgoing messages from `src` to `dst` via
/// real `tatami_ssh_wire` encoding and `handle_payload` decoding, recording the
/// wire message numbers in `transcript`.
fn flush_wire(
    src: &mut ConnectionEngine,
    dst: &mut ConnectionEngine,
    transcript: &mut Vec<u8>,
) -> usize {
    let mut count = 0;
    while let Some(peeked) = src.peek_outgoing() {
        let len = peeked.encoded_len();
        // Exercise short-buffer retry preservation whenever len > 0.
        if len > 0 {
            let mut short = vec![0u8; len - 1];
            assert!(matches!(
                src.encode_outgoing(&mut short),
                Err(EncodeError::InsufficientCapacity { .. })
            ));
        }
        let mut buf = vec![0u8; len];
        assert_eq!(src.encode_outgoing(&mut buf), Ok(Some(len)));
        let popped = src.pop_outgoing().unwrap();
        assert_eq!(popped.encoded_len(), len);
        transcript.push(buf[0]);
        dst.handle_payload(&buf).unwrap();
        count += 1;
    }
    count
}

fn pump_both(
    a: &mut ConnectionEngine,
    b: &mut ConnectionEngine,
    a_to_b: &mut Vec<u8>,
    b_to_a: &mut Vec<u8>,
) {
    loop {
        let mut moved = 0;
        moved += flush_wire(a, b, a_to_b);
        moved += flush_wire(b, a, b_to_a);
        if moved == 0 {
            break;
        }
    }
}

fn assert_within_limits(engine: &ConnectionEngine) {
    let lim = engine.limits();
    assert!(engine.pending_outgoing() <= lim.opening.max_pending_outgoing);
    assert!(engine.pending_incoming() <= lim.opening.max_pending_incoming);
    assert!(
        engine.active_channel_slots() + engine.tombstoned_channels()
            <= lim.opening.max_channels + lim.opening.max_tombstones
    );
    assert!(engine.total_recv_bytes() <= lim.max_total_recv_bytes);
    assert!(engine.total_recv_messages() <= lim.max_total_recv_messages);
    assert!(engine.total_send_bytes() <= lim.max_total_send_bytes);
    assert!(engine.total_send_messages() <= lim.max_total_send_messages);
    assert!(engine.total_pending_local_requests() <= lim.max_total_pending_requests);
    assert!(engine.total_pending_peer_requests() <= lim.max_total_pending_requests);
}

#[test]
fn acceptance_two_channels_asymmetric_numbers_stalled_consumer_binary_io_and_nonzero_exit() {
    // Small, asymmetric limits:
    // - Frame payload limit 25 => max 16 bytes of DATA (25 - 9) or 12 bytes of
    //   EXTENDED_DATA (25 - 13) per wire packet!
    // - Client advertises 18-byte window / 14-byte max packet; server
    //   advertises 15-byte window / 11-byte max packet.
    let client_limits = ConnectionLimits {
        max_frame_payload: 25,
        max_channel_recv_bytes: 18,
        max_total_recv_bytes: 40,
        max_channel_recv_messages: 8,
        max_total_recv_messages: 16,
        max_channel_send_bytes: 24,
        max_total_send_bytes: 48,
        max_channel_send_messages: 4,
        max_total_send_messages: 8,
        max_channel_pending_requests: 2,
        max_total_pending_requests: 4,
        ..ConnectionLimits::default()
    };
    let server_limits = ConnectionLimits {
        max_frame_payload: 25,
        max_channel_recv_bytes: 15,
        max_total_recv_bytes: 40,
        ..client_limits
    };

    let mut client = ConnectionEngine::new(client_limits);
    let mut server = ConnectionEngine::new(server_limits);
    let (mut c_to_s, mut s_to_c) = (Vec::new(), Vec::new());

    // Refuse client's initial open 0 so subsequent local and peer numbers
    // differ on every established channel (client local 1 <-> server local 0,
    // client local 2 <-> server local 1).
    let burned = client.open(session_open(18, 14)).unwrap();
    pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
    let s_burned = match server.poll_event().unwrap() {
        ConnectionEvent::IncomingOpen { handle, .. } => handle,
        other => panic!("expected IncomingOpen, got {other:?}"),
    };
    server
        .refuse(
            s_burned,
            open_failure_reason::ADMINISTRATIVELY_PROHIBITED,
            b"skip 0".to_vec(),
        )
        .unwrap();
    pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
    assert!(matches!(
        client.poll_event(),
        Some(ConnectionEvent::Refused { handle, .. }) if handle == burned
    ));
    assert_eq!(client.phase(burned), None);

    // Open two session channels with distinct local and peer numbers.
    let c1 = client.open(session_open(18, 14)).unwrap();
    let c2 = client.open(session_open(18, 14)).unwrap();
    pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);

    let s1 = match server.poll_event().unwrap() {
        ConnectionEvent::IncomingOpen {
            handle,
            peer_number,
            ..
        } => {
            assert_eq!(peer_number, PeerNumber(1));
            handle
        }
        other => panic!("unexpected {other:?}"),
    };
    let s2 = match server.poll_event().unwrap() {
        ConnectionEvent::IncomingOpen {
            handle,
            peer_number,
            ..
        } => {
            assert_eq!(peer_number, PeerNumber(2));
            handle
        }
        other => panic!("unexpected {other:?}"),
    };
    server.accept(s1, accept_credit(15, 11)).unwrap();
    server.accept(s2, accept_credit(15, 11)).unwrap();
    pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);

    // Verify asymmetric local vs peer numbers on both sides.
    let s_events = drain_events(&mut server);
    assert!(matches!(
        s_events.as_slice(),
        [
            ConnectionEvent::Established {
                handle: h1,
                local_number: LocalNumber(0),
                peer_number: PeerNumber(1),
                ..
            },
            ConnectionEvent::Established {
                handle: h2,
                local_number: LocalNumber(1),
                peer_number: PeerNumber(2),
                ..
            }
        ] if *h1 == s1 && *h2 == s2
    ));
    let c_events = drain_events(&mut client);
    assert!(matches!(
        c_events.as_slice(),
        [
            ConnectionEvent::Established {
                handle: h1,
                local_number: LocalNumber(1),
                peer_number: PeerNumber(0),
                ..
            },
            ConnectionEvent::Established {
                handle: h2,
                local_number: LocalNumber(2),
                peer_number: PeerNumber(1),
                ..
            }
        ] if *h1 == c1 && *h2 == c2
    ));

    // Start `exec` on both channels; reply out of order (channel 2 before channel 1).
    let req1 = client
        .send_exec(c1, b"run\x00primary --bin\xff", true)
        .unwrap()
        .unwrap();
    let req2 = client
        .send_exec(c2, b"fast-side-job", true)
        .unwrap()
        .unwrap();
    pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);

    let mut exec_s1 = None;
    let mut exec_s2 = None;
    for ev in drain_events(&mut server) {
        match ev {
            ConnectionEvent::ExecRequested {
                handle,
                request_id,
                command,
                want_reply: true,
            } if handle == s1 => {
                assert_eq!(command, b"run\x00primary --bin\xff");
                exec_s1 = Some(request_id);
            }
            ConnectionEvent::ExecRequested {
                handle,
                request_id,
                command,
                want_reply: true,
            } if handle == s2 => {
                assert_eq!(command, b"fast-side-job");
                exec_s2 = Some(request_id);
            }
            other => panic!("unexpected server event {other:?}"),
        }
    }
    server.accept_exec(s2, exec_s2.unwrap()).unwrap();
    server.accept_exec(s1, exec_s1.unwrap()).unwrap();
    pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
    assert_eq!(
        drain_events(&mut client),
        vec![
            ConnectionEvent::RequestReply {
                handle: c2,
                request_id: req2,
                kind: LocalRequestKind::Exec,
                succeeded: true,
            },
            ConnectionEvent::RequestReply {
                handle: c1,
                request_id: req1,
                kind: LocalRequestKind::Exec,
                succeeded: true,
            },
        ]
    );

    // Fill Channel 1's 18-byte client receive queue completely and stall its consumer!
    let ch1_stdout_1 = b"\x00OUT-A\xff\r\n123"; // 12 bytes
    let ch1_stderr_1 = b"ERR-1!"; // 6 bytes -> 12 + 6 = 18 == client window!
    let ch1_stdout_2 = b"\xfeSECOND-STDOUT-TAIL\x00"; // 20 bytes (blocked initially)
    let ch1_stderr_2 = b"\x01FINAL-ERR\x02"; // 11 bytes

    assert_eq!(
        server.write_data(s1, DataStream::Normal, ch1_stdout_1),
        Ok(12)
    );
    assert_eq!(
        server.write_data(s1, DataStream::STDERR, ch1_stderr_1),
        Ok(6)
    );
    // Server's view of Channel 1 peer window is now 0: backpressured!
    assert_eq!(server.peer_window(s1), Some(0));
    assert_eq!(
        server.write_data(s1, DataStream::Normal, ch1_stdout_2),
        Ok(0)
    );
    pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
    assert_eq!(client.recv_queued_bytes(c1), Some(18));
    assert_eq!(client.local_window(c1), Some(0));
    assert_within_limits(&client);
    assert_within_limits(&server);
    let _ = drain_events(&mut client);

    // While Channel 1 is stalled at full receive queue, Channel 2 runs a full
    // bidirectional exchange and closes cleanly!
    let ch2_msg = b"channel-two-continues-unblocked-across-multiple-windows!";
    let mut ch2_sent = 0;
    let mut ch2_got = Vec::new();
    while ch2_sent < ch2_msg.len() {
        let n = server
            .write_data(s2, DataStream::Normal, &ch2_msg[ch2_sent..])
            .unwrap();
        assert!(n > 0);
        ch2_sent += n;
        pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
        while let ReadChunk::Data { stream, bytes } = client.read_chunk(c2, 7).unwrap() {
            assert_eq!(stream, DataStream::Normal);
            ch2_got.extend_from_slice(&bytes);
        }
        pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
    }
    assert_eq!(ch2_got, ch2_msg);
    client.send_eof(c2).unwrap();
    server.send_exit_status(s2, 0).unwrap();
    server.send_eof(s2).unwrap();
    server.close(s2).unwrap();
    pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
    assert_eq!(client.phase(c2), None);
    assert_eq!(server.phase(s2), None);
    // Channel 1 is STILL full and intact while Channel 2 finished completely!
    assert_eq!(client.recv_queued_bytes(c1), Some(18));
    assert_eq!(server.peer_window(s1), Some(0));
    let _ = drain_events(&mut client);
    let _ = drain_events(&mut server);

    // Now drive Channel 1: binary stdin from client -> server under 15-byte
    // server window and 11-byte max packet, plus resumed stdout & stderr!
    let binary_stdin = b"\x00\x01\x02BINARY-STDIN-PAYLOAD\r\n\xfe\xff\x00END";
    let mut stdin_sent = 0;
    let mut server_stdin = Vec::new();
    while stdin_sent < binary_stdin.len() {
        let n = client
            .write_data(c1, DataStream::Normal, &binary_stdin[stdin_sent..])
            .unwrap();
        if n == 0 {
            // Drain 5 bytes on server to grant a small WINDOW_ADJUST.
            if let ReadChunk::Data { stream, bytes } = server.read_chunk(s1, 5).unwrap() {
                assert_eq!(stream, DataStream::Normal);
                server_stdin.extend_from_slice(&bytes);
            }
            pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
            continue;
        }
        stdin_sent += n;
        pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
        assert_within_limits(&client);
        assert_within_limits(&server);
    }
    client.send_eof(c1).unwrap();
    pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
    while let ReadChunk::Data { stream, bytes } = server.read_chunk(s1, 4).unwrap() {
        assert_eq!(stream, DataStream::Normal);
        server_stdin.extend_from_slice(&bytes);
    }
    assert_eq!(server.read_chunk(s1, 4), Ok(ReadChunk::Eof));
    assert_eq!(server_stdin, binary_stdin);

    // Resume Channel 1's stalled consumer on the client, interleaving remaining
    // stdout + stderr from the server, nonzero exit status (23), EOF and CLOSE!
    let mut client_transcript: Vec<(DataStream, Vec<u8>)> = Vec::new();
    let push_piece = |transcript: &mut Vec<(DataStream, Vec<u8>)>, s: DataStream, b: &[u8]| {
        if let Some((last_s, last_b)) = transcript.last_mut() {
            if *last_s == s {
                last_b.extend_from_slice(b);
                return;
            }
        }
        transcript.push((s, b.to_vec()));
    };

    // Consume 5 bytes at a time to unblock server's remaining stdout_2 and stderr_2.
    let mut out2_off = 0;
    let mut err2_off = 0;
    let mut exit_and_eof_sent = false;
    loop {
        while let ReadChunk::Data { stream, bytes } = client.read_chunk(c1, 5).unwrap() {
            push_piece(&mut client_transcript, stream, &bytes);
        }
        pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
        if out2_off < ch1_stdout_2.len() {
            let n = server
                .write_data(s1, DataStream::Normal, &ch1_stdout_2[out2_off..])
                .unwrap();
            out2_off += n;
        } else if err2_off < ch1_stderr_2.len() {
            let n = server
                .write_data(s1, DataStream::STDERR, &ch1_stderr_2[err2_off..])
                .unwrap();
            err2_off += n;
        } else if !exit_and_eof_sent {
            // Drain accepted data before EOF, send nonzero exit-status 23, then EOF and CLOSE.
            server.send_exit_status(s1, 23).unwrap();
            server.send_eof(s1).unwrap();
            server.close(s1).unwrap();
            exit_and_eof_sent = true;
        }
        pump_both(&mut client, &mut server, &mut c_to_s, &mut s_to_c);
        assert_within_limits(&client);
        assert_within_limits(&server);
        if exit_and_eof_sent && client.phase(c1).is_none() {
            break;
        }
    }

    // Exact directional stdout / stderr order preserved across both waves!
    assert_eq!(
        client_transcript,
        vec![
            (DataStream::Normal, ch1_stdout_1.to_vec()),
            (DataStream::STDERR, ch1_stderr_1.to_vec()),
            (DataStream::Normal, ch1_stdout_2.to_vec()),
            (DataStream::STDERR, ch1_stderr_2.to_vec()),
        ]
    );

    // Verify client saw ProcessExit(Status(23)), PeerEof, and Closed(Status(23)) in order!
    let final_client_events = drain_events(&mut client);
    let exit_pos = final_client_events
        .iter()
        .position(|e| {
            matches!(
                e,
                ConnectionEvent::ProcessExit {
                    handle,
                    exit: ProcessExit::Status(23)
                } if *handle == c1
            )
        })
        .expect("ProcessExit(23)");
    let eof_pos = final_client_events
        .iter()
        .position(|e| matches!(e, ConnectionEvent::PeerEof { handle } if *handle == c1))
        .expect("PeerEof");
    let closed_pos = final_client_events
        .iter()
        .position(|e| {
            matches!(
                e,
                ConnectionEvent::Closed {
                    handle,
                    exit: Some(ProcessExit::Status(23)),
                    discarded_recv_bytes: 0,
                    abandoned_local_requests: 0,
                    abandoned_peer_requests: 0,
                } if *handle == c1
            )
        })
        .expect("Closed(23)");
    assert!(exit_pos < eof_pos && eof_pos < closed_pos);

    // Both engines are completely clean and all handles are now stale.
    for engine in [&client, &server] {
        assert_eq!(engine.live_channels(), 0);
        assert_eq!(engine.closing_late_channels(), 0);
        assert_eq!(engine.total_recv_bytes(), 0);
        assert_eq!(engine.total_recv_messages(), 0);
        assert_eq!(engine.total_send_bytes(), 0);
        assert_eq!(engine.total_send_messages(), 0);
        assert_eq!(engine.total_pending_local_requests(), 0);
        assert_eq!(engine.total_pending_peer_requests(), 0);
        assert!(engine.peek_outgoing().is_none());
    }
    assert_eq!(client.read_chunk(c1, 8), Err(ChannelError::Stale));
    assert_eq!(server.close(s1), Err(ChannelError::Stale));
}

#[test]
fn single_establishment_handoff_and_late_confirmed_cancelled_open_closes_without_handle() {
    // 1. OpeningEngine::take_established transfers negotiated state once on both paths.
    let mut opening = OpeningEngine::new(OpeningLimits::default());
    let h_out = opening.open(session_open(100, 50)).unwrap();
    let _ = opening.next_outgoing();
    opening
        .handle_open_confirmation(&ChannelOpenConfirmation {
            recipient_channel: 0,
            sender_channel: 9,
            initial_window_size: 200,
            maximum_packet_size: 60,
            type_specific: b"ok",
        })
        .unwrap();
    let first = opening.take_established(h_out).unwrap();
    assert_eq!(first.local.initial_window_size, 100);
    assert_eq!(first.peer.initial_window_size, 200);
    assert_eq!(first.peer_type_specific, b"ok");
    assert_eq!(opening.take_established(h_out), None);

    // 2. Late confirmation of a cancelled open in ConnectionEngine queues CLOSE
    // immediately without exposing a usable channel, holds peer_number reserved
    // until peer's reciprocal CLOSE arrives, and counts against max_channels.
    let mut client = ConnectionEngine::new(ConnectionLimits {
        opening: OpeningLimits {
            max_channels: 1,
            ..OpeningLimits::default()
        },
        ..ConnectionLimits::default()
    });
    let h = client.open(session_open(4, 4)).unwrap();
    assert_eq!(
        client.pop_outgoing(),
        Some(ChannelOutgoing::Open {
            channel_type: b"session".to_vec(),
            sender_channel: LocalNumber(0),
            local: Credit {
                initial_window_size: 4,
                maximum_packet_size: 4,
            },
            type_specific: Vec::new(),
        })
    );
    client.cancel(h).unwrap();
    assert_eq!(client.phase(h), None);

    // Peer confirms the cancelled open using peer_number = 7.
    client
        .handle_open_confirmation(&ChannelOpenConfirmation {
            recipient_channel: 0,
            sender_channel: 7,
            initial_window_size: 32,
            maximum_packet_size: 16,
            type_specific: b"",
        })
        .unwrap();
    assert_eq!(
        drain_events(&mut client),
        vec![ConnectionEvent::LateReply {
            local_number: LocalNumber(0),
            reply: LateReply::Confirmed {
                peer_number: PeerNumber(7),
                peer: Credit {
                    initial_window_size: 32,
                    maximum_packet_size: 16,
                },
            },
        }]
    );
    // Automatic CLOSE queued for peer_number 7; handle remains stale.
    assert_eq!(
        client.pop_outgoing(),
        Some(ChannelOutgoing::Close {
            recipient_channel: PeerNumber(7),
        })
    );
    assert_eq!(
        client.write_data(h, DataStream::Normal, b"x"),
        Err(ChannelError::Stale)
    );
    assert_eq!(client.closing_late_channels(), 1);
    // Occupies the 1 max_channels slot until peer sends reciprocal CLOSE.
    assert_eq!(
        client.open(session_open(4, 4)),
        Err(ConnectOpenError::Opening(OpenError::TooManyChannels))
    );

    // Peer cannot reuse sender_channel 7 before sending CLOSE, and in-flight
    // peer data on local_number 0 is still window-checked!
    assert_eq!(
        client.handle_open(&ChannelOpen {
            channel_type: b"session",
            sender_channel: 7,
            initial_window_size: 16,
            maximum_packet_size: 16,
            type_specific: b"",
        }),
        Err(InboundError::Violation(ChannelViolation::Opening(
            OpenViolation::DuplicatePeerNumber {
                peer_number: PeerNumber(7),
            }
        )))
    );
    assert_eq!(
        client.handle_data(&ChannelData {
            recipient_channel: 0,
            data: b"1234",
        }),
        Ok(())
    );
    assert!(matches!(
        client.handle_data(&ChannelData {
            recipient_channel: 0,
            data: b"5",
        }),
        Err(InboundError::Violation(ChannelViolation::InboundWindow {
            recipient: 0,
            violation: InboundWindowViolation::WindowExceeded {
                actual: 1,
                available: 0,
            },
        }))
    ));

    // Reciprocal CLOSE retires the late-closing slot and frees max_channels.
    client
        .handle_close(&ChannelClose {
            recipient_channel: 0,
        })
        .unwrap();
    assert_eq!(client.closing_late_channels(), 0);
    assert!(drain_events(&mut client).is_empty());
    let next = client.open(session_open(4, 4)).unwrap();
    assert_eq!(
        client.pop_outgoing(),
        Some(ChannelOutgoing::Open {
            channel_type: b"session".to_vec(),
            sender_channel: LocalNumber(1), // monotonic: 0 is never reused
            local: Credit {
                initial_window_size: 4,
                maximum_packet_size: 4,
            },
            type_specific: Vec::new(),
        })
    );
    assert_eq!(client.phase(next), Some(Phase::PendingOutgoing));
}

#[test]
fn pending_unknown_recipients_empty_messages_control_headroom_and_fifo_requests() {
    let limits = ConnectionLimits {
        max_channel_recv_messages: 2,
        max_total_recv_messages: 3,
        max_channel_send_bytes: 6,
        max_total_send_bytes: 6,
        max_channel_pending_requests: 2,
        max_total_pending_requests: 2,
        ..ConnectionLimits::default()
    };
    let mut a = ConnectionEngine::new(limits);
    let mut b = ConnectionEngine::new(limits);
    let (mut ab, mut ba) = (Vec::new(), Vec::new());

    // Messages 93-100 to unknown or unconfirmed recipients fail cleanly.
    let pending = a.open(session_open(16, 16)).unwrap();
    let _ = a.pop_outgoing();
    assert_eq!(
        a.handle_eof(&ChannelEof {
            recipient_channel: 0
        }),
        Err(InboundError::Violation(
            ChannelViolation::MessageBeforeConfirmation { recipient: 0 }
        ))
    );
    assert_eq!(
        a.handle_window_adjust(&ChannelWindowAdjust {
            recipient_channel: 99,
            bytes_to_add: 10,
        }),
        Err(InboundError::Violation(
            ChannelViolation::UnknownRecipient { recipient: 99 }
        ))
    );
    a.cancel(pending).unwrap();
    assert_eq!(
        a.handle_data(&ChannelData {
            recipient_channel: 0,
            data: b"x",
        }),
        Err(InboundError::Violation(
            ChannelViolation::MessageBeforeConfirmation { recipient: 0 }
        ))
    );

    // Establish one session channel between a and b.
    let ha = a.open(session_open(16, 16)).unwrap();
    pump_both(&mut a, &mut b, &mut ab, &mut ba);
    let hb = match b.poll_event().unwrap() {
        ConnectionEvent::IncomingOpen { handle, .. } => handle,
        other => panic!("{other:?}"),
    };
    b.accept(hb, accept_credit(16, 16)).unwrap();
    pump_both(&mut a, &mut b, &mut ab, &mut ba);
    let _ = (drain_events(&mut a), drain_events(&mut b));

    // Empty local write emits no frame; empty inbound DATA("") messages count
    // against `max_channel_recv_messages` (2) and cannot bypass bounds!
    assert_eq!(a.write_data(ha, DataStream::Normal, b""), Ok(0));
    assert!(a.peek_outgoing().is_none());
    let local_a = 1u32; // local 0 was cancelled above
    a.handle_data(&ChannelData {
        recipient_channel: local_a,
        data: b"",
    })
    .unwrap();
    a.handle_data(&ChannelData {
        recipient_channel: local_a,
        data: b"",
    })
    .unwrap();
    assert_eq!(
        a.handle_data(&ChannelData {
            recipient_channel: local_a,
            data: b"",
        }),
        Err(InboundError::Backpressure(
            tatami_ssh_connection::engine::LocalBackpressure::ReceiveQueue { recipient: local_a }
        ))
    );
    assert_eq!(
        a.read_chunk(ha, 8),
        Ok(ReadChunk::Data {
            stream: DataStream::Normal,
            bytes: Vec::new(),
        })
    );
    assert_eq!(
        a.read_chunk(ha, 8),
        Ok(ReadChunk::Data {
            stream: DataStream::Normal,
            bytes: Vec::new(),
        })
    );
    // Draining 0-byte frames emits zero WINDOW_ADJUST.
    assert!(a.peek_outgoing().is_none());

    // Saturate `a`'s 6-byte outbound data queue without draining wire:
    // `write_data` backs off with Ok(0), yet control requests & EOF/WINDOW_ADJUST
    // still queue cleanly!
    assert_eq!(a.write_data(ha, DataStream::Normal, b"123456789"), Ok(6));
    assert_eq!(a.write_data(ha, DataStream::Normal, b"more"), Ok(0));

    // Outgoing requests: want_reply=false creates no slot; unsupported request
    // behind awaiting exec preserves strict FIFO reply order!
    assert_eq!(
        a.send_custom_request(ha, b"env", b"\0\0\0\x01A\0\0\0\x01B", false),
        Ok(None)
    );
    let exec_req = a.send_exec(ha, b"true", true).unwrap().unwrap();
    // Second exec while first is pending is prevented locally.
    assert_eq!(
        a.send_exec(ha, b"second", true),
        Err(ChannelError::ExecAlreadyActive)
    );
    let unk_req = a
        .send_custom_request(ha, b"unknown@example", b"", true)
        .unwrap()
        .unwrap();
    pump_both(&mut a, &mut b, &mut ab, &mut ba);

    // On `b`: `env` (want_reply=false) produced UnsupportedRequest with
    // replied_failure=false; `exec` is awaiting app approval; `unknown@example`
    // (want_reply=true) arrived AFTER `exec` and MUST NOT send CHANNEL_FAILURE
    // ahead of `exec`'s reply!
    assert!(
        b.peek_outgoing().is_none(),
        "auto-refusal must wait behind awaiting exec to preserve FIFO replies"
    );
    let b_evs = drain_events(&mut b);
    let peer_exec_id = b_evs
        .iter()
        .find_map(|e| match e {
            ConnectionEvent::ExecRequested { request_id, .. } => Some(*request_id),
            _ => None,
        })
        .unwrap();
    assert!(b_evs.contains(&ConnectionEvent::UnsupportedRequest {
        handle: hb,
        request_type: b"env".to_vec(),
        replied_failure: false,
    }));
    assert!(b_evs.contains(&ConnectionEvent::UnsupportedRequest {
        handle: hb,
        request_type: b"unknown@example".to_vec(),
        replied_failure: true,
    }));

    // Accepting `exec` on `b` flushes SUCCESS for `exec` followed immediately
    // by FAILURE for `unknown@example` in exact FIFO order!
    b.accept_exec(hb, peer_exec_id).unwrap();
    // A subsequent incoming `exec` on `b` is prevented because one already started.
    let _ = drain_events(&mut a);
    pump_both(&mut a, &mut b, &mut ab, &mut ba);
    assert_eq!(
        drain_events(&mut a),
        vec![
            ConnectionEvent::RequestReply {
                handle: ha,
                request_id: exec_req,
                kind: LocalRequestKind::Exec,
                succeeded: true,
            },
            ConnectionEvent::RequestReply {
                handle: ha,
                request_id: unk_req,
                kind: LocalRequestKind::Custom(b"unknown@example".to_vec()),
                succeeded: false,
            },
        ]
    );
    // And `a` still cannot start a second `exec` after the first succeeded.
    assert_eq!(
        a.send_exec(ha, b"again", false),
        Err(ChannelError::ExecAlreadyActive)
    );
}

#[test]
fn peer_first_close_without_eof_crossed_closes_outstanding_replies_exit_signal_and_transport_loss()
{
    let mut a = ConnectionEngine::new(ConnectionLimits::default());
    let mut b = ConnectionEngine::new(ConnectionLimits::default());
    let (mut ab, mut ba) = (Vec::new(), Vec::new());

    // Open 3 channels:
    // ch1: peer-first CLOSE without EOF after coalesced DATA + exit-signal
    // ch2: crossed CLOSEs with outstanding replies and no exit status (`exit: None`)
    // ch3: transport_lost with buffered unread data
    let a1 = a.open(session_open(64, 32)).unwrap();
    let a2 = a.open(session_open(64, 32)).unwrap();
    let a3 = a.open(session_open(64, 32)).unwrap();
    pump_both(&mut a, &mut b, &mut ab, &mut ba);
    let mut bs = Vec::new();
    for ev in drain_events(&mut b) {
        if let ConnectionEvent::IncomingOpen { handle, .. } = ev {
            b.accept(handle, accept_credit(64, 32)).unwrap();
            bs.push(handle);
        }
    }
    let (b1, b2, b3) = (bs[0], bs[1], bs[2]);
    pump_both(&mut a, &mut b, &mut ab, &mut ba);
    let _ = (drain_events(&mut a), drain_events(&mut b));

    // 1. Peer-first CLOSE without EOF, coalesced with DATA + exit-signal:
    assert_eq!(b.write_data(b1, DataStream::Normal, b"coalesced"), Ok(9));
    b.send_exit_signal(b1, b"TERM", false, b"terminated", b"en")
        .unwrap();
    b.close(b1).unwrap();
    pump_both(&mut a, &mut b, &mut ab, &mut ba);

    // Reciprocal CLOSE was sent once, `b1` is already retired, while `a1` holds
    // the buffered `"coalesced"` slice readable until drained!
    assert_eq!(b.phase(b1), None);
    assert_eq!(a.phase(a1), Some(Phase::Established));
    assert_eq!(
        a.read_chunk(a1, 64),
        Ok(ReadChunk::Data {
            stream: DataStream::Normal,
            bytes: b"coalesced".to_vec(),
        })
    );
    // Draining the last buffered byte retires `a1` and surfaces `Closed` once!
    assert_eq!(a.phase(a1), None);
    let evs1 = drain_events(&mut a);
    let closed_count = evs1
        .iter()
        .filter(|e| matches!(e, ConnectionEvent::Closed { handle, .. } if *handle == a1))
        .count();
    assert_eq!(closed_count, 1);
    assert!(evs1.iter().any(|e| matches!(
        e,
        ConnectionEvent::Closed {
            handle,
            exit: Some(ProcessExit::Signal { signal_name, core_dumped: false, .. }),
            discarded_recv_bytes: 0,
            ..
        } if *handle == a1 && signal_name == b"TERM"
    )));

    // 2. Crossed CLOSEs with an unanswered request on each side and NO exit
    // status: `exit` MUST be `None` (never synthesized as 0!), reciprocal CLOSE
    // must NOT be duplicated.
    let _ = a.send_exec(a2, b"hang", true).unwrap();
    let _ = b
        .send_custom_request(b2, b"keepalive@openssh.com", b"", true)
        .unwrap();
    // Both initiate close before pumping wire!
    a.close(a2).unwrap();
    b.close(b2).unwrap();
    let mut ab_close = Vec::new();
    let mut ba_close = Vec::new();
    pump_both(&mut a, &mut b, &mut ab_close, &mut ba_close);
    // Exactly one CLOSE (97) in each direction!
    assert_eq!(ab_close.iter().filter(|&&m| m == 97).count(), 1);
    assert_eq!(ba_close.iter().filter(|&&m| m == 97).count(), 1);
    assert_eq!(a.phase(a2), None);
    assert_eq!(b.phase(b2), None);
    assert!(drain_events(&mut a).iter().any(|e| matches!(
        e,
        ConnectionEvent::Closed {
            handle,
            exit: None,
            abandoned_local_requests: 1,
            ..
        } if *handle == a2
    )));
    assert!(drain_events(&mut b).iter().any(|e| matches!(
        e,
        ConnectionEvent::Closed {
            handle,
            exit: None,
            abandoned_local_requests: 1,
            ..
        } if *handle == b2
    )));

    // 3. Transport loss with unread buffered data and discard_data check.
    assert_eq!(b.write_data(b3, DataStream::STDERR, b"abcdef"), Ok(6));
    pump_both(&mut a, &mut b, &mut ab, &mut ba);
    assert_eq!(a.discard_data(a3, 2), Ok(2));
    let _ = drain_events(&mut a);
    a.transport_lost();
    assert_eq!(
        drain_events(&mut a),
        vec![ConnectionEvent::TransportLost {
            handle: a3,
            phase: Phase::Established,
            exit: None,
            discarded_recv_bytes: 4,
        }]
    );
    assert_eq!(a.live_channels(), 0);
    assert_eq!(a.total_recv_bytes(), 0);
    assert!(a.peek_outgoing().is_none());

    // Malformed wire message rejected by handle_payload without mutating `b`.
    assert!(matches!(
        b.handle_payload(&[250, 1, 2, 3]),
        Err(InboundError::Wire(_))
    ));
}

fn established(engine: &mut ConnectionEngine, local: u32) -> ChannelHandle {
    let h = engine.open(session_open(4, 4)).unwrap();
    assert!(matches!(
        engine.pop_outgoing(),
        Some(ChannelOutgoing::Open { .. })
    ));
    engine
        .handle_open_confirmation(&ChannelOpenConfirmation {
            recipient_channel: local,
            sender_channel: 10 + local,
            initial_window_size: 4,
            maximum_packet_size: 4,
            type_specific: b"",
        })
        .unwrap();
    assert!(
        matches!(engine.poll_event(), Some(ConnectionEvent::Established {handle, ..}) if handle == h)
    );
    h
}

mod packet_size {
    use super::*;
    use tatami_ssh_connection::engine::LocalBackpressure;
    use tatami_ssh_wire::channel::ChannelExtendedData;

    type Endpoint = (ConnectionEngine, ChannelHandle);

    // Both first local numbers are zero. The reverse direction advertises
    // different limits and starts blocked, so a spurious wakeup is observable.
    fn directed_pair(
        to_opener: bool,
        window: u32,
        max: u32,
        limits: ConnectionLimits,
    ) -> (Endpoint, Endpoint) {
        let mut opener = ConnectionEngine::new(limits);
        let mut confirmer = ConnectionEngine::new(limits);
        let (open, accept) = if to_opener {
            (session_open(window, max), accept_credit(0, 7))
        } else {
            (session_open(0, 7), accept_credit(window, max))
        };
        let a = opener.open(open).unwrap();
        assert_eq!(flush_wire(&mut opener, &mut confirmer, &mut Vec::new()), 1);
        let Some(ConnectionEvent::IncomingOpen { handle: b, .. }) = confirmer.poll_event() else {
            panic!("expected OPEN");
        };
        confirmer.accept(b, accept).unwrap();
        assert_eq!(flush_wire(&mut confirmer, &mut opener, &mut Vec::new()), 1);
        for engine in [&mut opener, &mut confirmer] {
            assert!(matches!(
                engine.poll_event(),
                Some(ConnectionEvent::Established { .. })
            ));
            assert_eq!(engine.poll_event(), None);
        }
        if to_opener {
            ((confirmer, b), (opener, a))
        } else {
            ((opener, a), (confirmer, b))
        }
    }

    // A peer can send a single message the local write API would split or suppress.
    fn message(stream: DataStream, data: &[u8]) -> Vec<u8> {
        let mut buf = vec![0; stream.header_len() + data.len()];
        let len = match stream {
            DataStream::Normal => ChannelData {
                recipient_channel: 0,
                data,
            }
            .encode(&mut buf),
            DataStream::Extended(data_type_code) => ChannelExtendedData {
                recipient_channel: 0,
                data_type_code,
                data,
            }
            .encode(&mut buf),
        };
        assert_eq!(len, Ok(buf.len()));
        buf
    }

    fn assert_delivery(
        rx: &mut ConnectionEngine,
        h: ChannelHandle,
        stream: DataStream,
        bytes: &[u8],
    ) {
        assert_eq!(
            drain_events(rx),
            [ConnectionEvent::DataAvailable {
                handle: h,
                stream,
                len: bytes.len()
            }]
        );
        assert_eq!(
            rx.read_chunk(h, bytes.len().max(1)),
            Ok(ReadChunk::Data {
                stream,
                bytes: bytes.to_vec()
            })
        );
        assert_eq!(rx.read_chunk(h, 1), Ok(ReadChunk::Empty));
    }

    #[test]
    fn received_message_uses_the_recipients_maximum_without_counting_framing() {
        for to_opener in [false, true] {
            for stream in [DataStream::Normal, DataStream::STDERR] {
                for max in [0u32, 1, 32_768, 65_536] {
                    let window = max + 1;
                    let bytes: Vec<_> = (0..window).map(|i| i as u8).collect();
                    for n in max.saturating_sub(1)..=max + 1 {
                        let (_, (mut rx, h)) =
                            directed_pair(to_opener, window, max, ConnectionLimits::default());
                        let data = &bytes[..n as usize];
                        let result = rx.handle_payload(&message(stream, data));
                        if n <= max {
                            result.unwrap();
                            assert_eq!(rx.local_window(h), Some(window - n));
                            assert_eq!(rx.total_recv_messages(), 1);
                            assert_delivery(&mut rx, h, stream, data);
                        } else {
                            assert_eq!(
                                result,
                                Err(InboundError::Violation(ChannelViolation::InboundWindow {
                                    recipient: 0,
                                    violation: InboundWindowViolation::PacketTooLarge {
                                        actual: n,
                                        max
                                    },
                                }))
                            );
                            assert_eq!(rx.local_window(h), Some(window));
                            assert_eq!(rx.peer_window(h), Some(0));
                            assert_eq!((rx.total_recv_bytes(), rx.total_recv_messages()), (0, 0));
                            assert_eq!((rx.total_send_bytes(), rx.total_send_messages()), (0, 0));
                            assert_eq!((rx.queued_events(), rx.queued_event_bytes()), (0, 0));
                            assert!(rx.peek_outgoing().is_none());
                            assert_eq!(rx.read_chunk(h, 1), Ok(ReadChunk::Empty));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn positive_writes_split_at_peer_or_encoded_limit_and_deliver_once() {
        let default_budget = ConnectionLimits::default().max_frame_payload;
        assert_eq!(default_budget, 32_768);
        for to_opener in [false, true] {
            for (stream, default_chunk) in
                [(DataStream::Normal, 32_759), (DataStream::STDERR, 32_755)]
            {
                let h = stream.header_len();
                for (max, budget, chunk) in [
                    (0, default_budget, 0),
                    (1, default_budget, 1),
                    (32_768, h - 1, 0),
                    (32_768, h, 0),
                    (32_768, h + 1, 1),
                    (32_768, default_budget, default_chunk),
                    (32_768, h + 32_767, 32_767),
                    (32_768, h + 32_768, 32_768),
                    (32_768, h + 32_769, 32_768),
                    (65_536, h + 65_537, 65_536),
                    (u32::MAX, default_budget, default_chunk),
                ] {
                    let limits = ConnectionLimits {
                        max_frame_payload: budget,
                        max_channel_send_messages: 1,
                        ..ConnectionLimits::default()
                    };
                    let ((mut tx, a), (mut rx, b)) =
                        directed_pair(to_opener, u32::MAX, max, limits);
                    let bytes: Vec<_> = (0..=chunk).map(|i| (i * 31) as u8).collect();
                    if chunk == 0 {
                        assert_eq!(
                            tx.write_data(a, stream, &bytes),
                            Err(ChannelError::UnusablePacketLimit)
                        );
                        assert!(tx.peek_outgoing().is_none());
                        assert_eq!(tx.peer_window(a), Some(u32::MAX));
                        continue;
                    }
                    // One queue slot forces retry of exactly the unaccepted suffix.
                    for (offset, take) in [(0, chunk), (chunk, 1)] {
                        assert_eq!(tx.write_data(a, stream, &bytes[offset..]), Ok(take));
                        assert_eq!(tx.peek_outgoing().unwrap().encoded_len(), h + take);
                        assert_eq!(flush_wire(&mut tx, &mut rx, &mut Vec::new()), 1);
                        let left = u32::MAX - (offset + take) as u32;
                        assert_eq!(tx.peer_window(a), Some(left));
                        assert_eq!(rx.local_window(b), Some(left));
                    }
                    assert_delivery(&mut rx, b, stream, &bytes);
                }
            }
        }
    }

    #[test]
    fn window_alone_limits_positive_writes_and_adjustment_resumes_the_suffix() {
        let data = b"a\x00\xff";
        for stream in [DataStream::Normal, DataStream::STDERR] {
            for window in [0, 2, 3, 4] {
                let ((mut tx, a), (mut rx, b)) =
                    directed_pair(false, window, 8, ConnectionLimits::default());
                let n = data.len().min(window as usize);
                if n < data.len() {
                    assert_eq!(
                        rx.handle_payload(&message(stream, data)),
                        Err(InboundError::Violation(ChannelViolation::InboundWindow {
                            recipient: 0,
                            violation: InboundWindowViolation::WindowExceeded {
                                actual: 3,
                                available: window
                            },
                        }))
                    );
                    assert_eq!(rx.local_window(b), Some(window));
                    assert_eq!((rx.total_recv_messages(), rx.queued_events()), (0, 0));
                }
                assert_eq!(tx.write_data(a, stream, data), Ok(n));
                assert_eq!(tx.peer_window(a), Some(window - n as u32));
                if n > 0 {
                    assert_eq!(flush_wire(&mut tx, &mut rx, &mut Vec::new()), 1);
                    assert_eq!(rx.local_window(b), Some(window - n as u32));
                    assert_delivery(&mut rx, b, stream, &data[..n]);
                }
                if n < data.len() {
                    let suffix = &data[n..];
                    assert_eq!(tx.write_data(a, stream, suffix), Ok(0));
                    assert!(tx.peek_outgoing().is_none());
                    let mut adjust = [0; 9];
                    let grant = suffix.len() as u32;
                    ChannelWindowAdjust {
                        recipient_channel: 0,
                        bytes_to_add: grant,
                    }
                    .encode(&mut adjust)
                    .unwrap();
                    tx.handle_payload(&adjust).unwrap();
                    assert_eq!(
                        drain_events(&mut tx),
                        [ConnectionEvent::WriteUnblocked {
                            handle: a,
                            peer_window: grant
                        }]
                    );
                    assert_eq!(tx.write_data(a, stream, suffix), Ok(suffix.len()));
                    let expected = message(stream, suffix);
                    let mut encoded = vec![0; expected.len()];
                    assert_eq!(tx.encode_outgoing(&mut encoded), Ok(Some(expected.len())));
                    assert_eq!(encoded, expected);
                    assert_eq!(tx.peer_window(a), Some(0));
                }
            }
        }
    }

    #[test]
    fn full_size_and_empty_messages_retry_only_after_queue_space_is_released() {
        for stream in [DataStream::Normal, DataStream::STDERR] {
            for n in [0, 32_768] {
                let limits = ConnectionLimits {
                    max_channel_recv_bytes: n,
                    max_channel_recv_messages: 1,
                    ..ConnectionLimits::default()
                };
                let first = &b"x"[..usize::from(n != 0)];
                let window = (n + first.len()) as u32;
                let (_, (mut rx, h)) = directed_pair(true, window, n as u32, limits);
                rx.handle_payload(&message(stream, first)).unwrap();
                let bytes = vec![0xab; n];
                let retained = message(stream, &bytes);
                assert_eq!(
                    rx.handle_payload(&retained),
                    Err(InboundError::Backpressure(
                        LocalBackpressure::ReceiveQueue { recipient: 0 }
                    ))
                );
                assert_eq!(rx.local_window(h), Some(n as u32));
                assert_eq!(
                    (rx.total_recv_bytes(), rx.total_recv_messages()),
                    (first.len(), 1)
                );
                assert_delivery(&mut rx, h, stream, first);
                assert_eq!(rx.local_window(h), Some(window));
                rx.handle_payload(&retained).unwrap();
                assert_eq!(rx.local_window(h), Some(window - n as u32));
                assert_eq!((rx.total_recv_bytes(), rx.total_recv_messages()), (n, 1));
                assert_delivery(&mut rx, h, stream, &bytes);
                assert_eq!(rx.local_window(h), Some(window));
                if n == 0 {
                    assert!(rx.peek_outgoing().is_none());
                }
            }
        }
    }
}

#[test]
fn alternating_streams_retry_one_retained_record_without_double_debit() {
    use tatami_ssh_connection::engine::LocalBackpressure;
    let mut e = ConnectionEngine::new(ConnectionLimits {
        max_channel_recv_messages: 2,
        ..ConnectionLimits::default()
    });
    let h = established(&mut e, 0);
    let first = [94, 0, 0, 0, 0, 0, 0, 0, 1, b'a'];
    let stderr = [95, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, b'b'];
    let blocked = [94, 0, 0, 0, 0, 0, 0, 0, 1, b'c'];
    e.handle_payload(&first).unwrap();
    e.handle_payload(&stderr).unwrap();
    assert_eq!(
        e.handle_payload(&blocked),
        Err(InboundError::Backpressure(
            LocalBackpressure::ReceiveQueue { recipient: 0 }
        ))
    );
    assert_eq!(
        (
            e.local_window(h),
            e.total_recv_bytes(),
            e.total_recv_messages(),
            e.queued_events()
        ),
        (Some(2), 2, 2, 2)
    );
    assert_eq!(
        e.read_chunk(h, 1),
        Ok(ReadChunk::Data {
            stream: DataStream::Normal,
            bytes: vec![b'a']
        })
    );
    e.handle_payload(&blocked).unwrap();
    assert_eq!(e.local_window(h), Some(2));
    assert_eq!(
        e.read_chunk(h, 1),
        Ok(ReadChunk::Data {
            stream: DataStream::STDERR,
            bytes: vec![b'b']
        })
    );
    assert_eq!(
        e.read_chunk(h, 1),
        Ok(ReadChunk::Data {
            stream: DataStream::Normal,
            bytes: vec![b'c']
        })
    );
    assert_eq!(e.read_chunk(h, 1), Ok(ReadChunk::Empty));
    assert_eq!(e.local_window(h), Some(4));
    assert_eq!(e.queued_events(), 3);
}

#[test]
fn competing_channels_static_limits_and_wire_errors_are_distinct() {
    use tatami_ssh_connection::engine::{LocalBackpressure, LocalCapacityError};
    for (bytes, slots) in [(2, 8), (8, 1)] {
        let mut e = ConnectionEngine::new(ConnectionLimits {
            max_total_recv_bytes: bytes,
            max_total_recv_messages: slots,
            max_channel_recv_bytes: 2,
            ..ConnectionLimits::default()
        });
        let a = established(&mut e, 0);
        let b = established(&mut e, 1);
        let data = ChannelData {
            recipient_channel: 0,
            data: b"ab",
        };
        let other = ChannelData {
            recipient_channel: 1,
            data: b"cd",
        };
        e.handle_data(&data).unwrap();
        assert_eq!(
            e.handle_data(&other),
            Err(InboundError::Backpressure(
                LocalBackpressure::ReceiveQueue { recipient: 1 }
            ))
        );
        assert_eq!(
            e.handle_data(&ChannelData {
                data: b"123",
                ..other
            }),
            Err(InboundError::Unfittable(LocalCapacityError::ReceiveQueue {
                recipient: 1
            }))
        );
        assert!(matches!(
            e.handle_data(&ChannelData {
                data: b"123",
                ..data
            }),
            Err(InboundError::Violation(ChannelViolation::InboundWindow {
                violation: InboundWindowViolation::WindowExceeded { .. },
                ..
            }))
        ));
        assert!(matches!(
            e.handle_data(&ChannelData {
                data: b"12345",
                ..other
            }),
            Err(InboundError::Violation(ChannelViolation::InboundWindow {
                violation: InboundWindowViolation::PacketTooLarge { .. },
                ..
            }))
        ));
        assert_eq!(
            (e.local_window(a), e.local_window(b), e.queued_events()),
            (Some(2), Some(4), 1)
        );
        assert_eq!(e.discard_data(a, 2), Ok(2));
        e.handle_data(&other).unwrap();
        assert_eq!(
            (
                e.local_window(b),
                e.total_recv_bytes(),
                e.total_recv_messages()
            ),
            (Some(2), 2, 1)
        );
        e.handle_eof(&ChannelEof {
            recipient_channel: 1,
        })
        .unwrap();
        assert_eq!(
            e.handle_data(&other),
            Err(InboundError::Violation(ChannelViolation::DataAfterEof {
                recipient: 1
            }))
        );
    }
    let mut e = ConnectionEngine::new(ConnectionLimits {
        max_total_recv_messages: 0,
        ..ConnectionLimits::default()
    });
    let h = established(&mut e, 0);
    assert_eq!(
        e.handle_data(&ChannelData {
            recipient_channel: 0,
            data: b""
        }),
        Err(InboundError::Unfittable(LocalCapacityError::ReceiveQueue {
            recipient: 0
        }))
    );
    assert_eq!((e.local_window(h), e.queued_events()), (Some(4), 0));
}

#[test]
fn late_confirmation_after_slot_reuse_converts_one_tombstone_to_close() {
    let mut e = ConnectionEngine::new(ConnectionLimits {
        opening: OpeningLimits {
            max_channels: 1,
            max_tombstones: 1,
            ..OpeningLimits::default()
        },
        ..ConnectionLimits::default()
    });
    let cancelled = e.open(session_open(4, 4)).unwrap();
    e.pop_outgoing().unwrap();
    e.cancel(cancelled).unwrap();
    let replacement = established(&mut e, 1);
    assert_eq!((e.live_channels(), e.tombstoned_channels()), (1, 1));
    e.handle_open_confirmation(&ChannelOpenConfirmation {
        recipient_channel: 0,
        sender_channel: 7,
        initial_window_size: 4,
        maximum_packet_size: 4,
        type_specific: b"",
    })
    .unwrap();
    assert_eq!((e.active_channel_slots(), e.tombstoned_channels()), (2, 0));
    assert_within_limits(&e);
    assert_eq!(e.phase(cancelled), None);
    assert_eq!(e.phase(replacement), Some(Phase::Established));
    assert_eq!(
        e.pop_outgoing(),
        Some(ChannelOutgoing::Close {
            recipient_channel: PeerNumber(7)
        })
    );
    let open = ChannelOpen {
        channel_type: b"session",
        sender_channel: 7,
        initial_window_size: 4,
        maximum_packet_size: 4,
        type_specific: b"",
    };
    assert_eq!(
        e.open(session_open(4, 4)),
        Err(ConnectOpenError::Opening(OpenError::TooManyChannels))
    );
    assert!(matches!(
        e.handle_open(&open),
        Err(InboundError::Violation(ChannelViolation::Opening(
            OpenViolation::DuplicatePeerNumber { .. }
        )))
    ));
    e.handle_open(&ChannelOpen {
        sender_channel: 8,
        ..open
    })
    .unwrap();
    assert!(matches!(
        e.pop_outgoing(),
        Some(ChannelOutgoing::OpenFailure {
            recipient_channel: PeerNumber(8),
            ..
        })
    ));
    e.handle_close(&ChannelClose {
        recipient_channel: 0,
    })
    .unwrap();
    assert_eq!(e.closing_late_channels(), 0);
    assert_eq!(e.pop_outgoing(), None);
    e.handle_close(&ChannelClose {
        recipient_channel: 1,
    })
    .unwrap();
    e.handle_open(&open).unwrap();
    assert_eq!(e.pending_incoming(), 1);
}

#[test]
fn stalled_writer_and_event_consumer_are_independent_and_atomic() {
    use tatami_ssh_connection::engine::{EVENT_BASE_BYTES, LocalBackpressure, LocalCapacityError};
    use tatami_ssh_wire::channel::ChannelRequest;
    let mut e = ConnectionEngine::new(ConnectionLimits {
        max_control_messages: 2,
        max_control_bytes: 24,
        max_events: 2,
        max_event_bytes: EVENT_BASE_BYTES + 7,
        ..ConnectionLimits::default()
    });
    let h = established(&mut e, 0);
    let request = ChannelRequest {
        recipient_channel: 0,
        request_type: b"unknown",
        want_reply: true,
        type_specific: b"",
    };
    assert_eq!(
        e.send_custom_request(h, b"x", &[0; 14], false),
        Err(ChannelError::ControlPayloadTooLarge)
    );
    assert_eq!(e.send_custom_request(h, b"x", &[0; 13], false), Ok(None));
    assert_eq!(
        (e.queued_control_messages(), e.queued_control_bytes()),
        (1, 24)
    );
    let first = e.peek_outgoing().cloned();
    assert_eq!(
        e.send_custom_request(h, b"x", b"", false),
        Err(ChannelError::ControlQueueFull)
    );
    assert_eq!(
        e.send_exec(h, b"test", true),
        Err(ChannelError::ControlQueueFull)
    );
    assert_eq!(e.total_pending_local_requests(), 0);
    assert_eq!(
        e.handle_request(&request),
        Err(InboundError::Backpressure(LocalBackpressure::ControlQueue))
    );
    assert_eq!(e.queued_events(), 0);
    e.handle_request(&ChannelRequest {
        want_reply: false,
        ..request
    })
    .unwrap();
    assert_eq!(e.queued_event_bytes(), EVENT_BASE_BYTES + 7);
    assert_eq!(e.pop_outgoing(), first);
    assert_eq!(
        e.handle_request(&request),
        Err(InboundError::Backpressure(LocalBackpressure::EventQueue))
    );
    assert_eq!(e.queued_control_bytes(), 0);
    assert_eq!(
        e.handle_request(&ChannelRequest {
            request_type: b"too-long",
            ..request
        }),
        Err(InboundError::Unfittable(LocalCapacityError::EventQueue))
    );
    assert!(matches!(
        e.poll_event(),
        Some(ConnectionEvent::UnsupportedRequest {
            replied_failure: false,
            ..
        })
    ));
    for _ in 0..2 {
        e.handle_request(&request).unwrap();
        assert!(matches!(
            e.poll_event(),
            Some(ConnectionEvent::UnsupportedRequest {
                replied_failure: true,
                ..
            })
        ));
    }
    assert_eq!(
        e.handle_request(&request),
        Err(InboundError::Backpressure(LocalBackpressure::ControlQueue))
    );
    assert_eq!(e.queued_control_bytes(), 10);
    assert_eq!(e.queued_event_bytes(), 0);
    for _ in 0..2 {
        assert!(matches!(
            e.pop_outgoing(),
            Some(ChannelOutgoing::Failure {
                recipient_channel: PeerNumber(10)
            })
        ));
    }
    assert_eq!(e.pop_outgoing(), None);
    e.send_exec(h, b"test", true).unwrap();
    assert_eq!(e.total_pending_local_requests(), 1);
}

#[test]
fn blocked_peer_reply_slot_and_empty_event_are_retryable() {
    use tatami_ssh_connection::engine::{LocalBackpressure, LocalCapacityError};
    use tatami_ssh_wire::channel::ChannelRequest;
    let exec = ChannelRequest {
        recipient_channel: 0,
        request_type: b"exec",
        want_reply: true,
        type_specific: b"\0\0\0\x01x",
    };
    let mut e = ConnectionEngine::new(ConnectionLimits {
        max_channel_pending_requests: 1,
        max_events: 1,
        ..ConnectionLimits::default()
    });
    let h = established(&mut e, 0);
    e.handle_request(&exec).unwrap();
    let Some(ConnectionEvent::ExecRequested { request_id, .. }) = e.poll_event() else {
        panic!()
    };
    let unknown = ChannelRequest {
        request_type: b"x",
        ..exec
    };
    assert_eq!(
        e.handle_request(&unknown),
        Err(InboundError::Backpressure(
            LocalBackpressure::PendingReplies
        ))
    );
    assert_eq!((e.queued_events(), e.queued_control_messages()), (0, 0));
    e.refuse_exec(h, request_id).unwrap();
    e.handle_request(&unknown).unwrap();
    assert_eq!(e.queued_control_messages(), 2);
    let empty = ChannelData {
        recipient_channel: 0,
        data: b"",
    };
    assert_eq!(
        e.handle_data(&empty),
        Err(InboundError::Backpressure(LocalBackpressure::EventQueue))
    );
    assert_eq!((e.local_window(h), e.total_recv_messages()), (Some(4), 0));
    e.poll_event().unwrap();
    e.handle_data(&empty).unwrap();
    assert_eq!((e.local_window(h), e.total_recv_messages()), (Some(4), 1));
    let mut zero = ConnectionEngine::new(ConnectionLimits {
        max_total_pending_requests: 0,
        ..ConnectionLimits::default()
    });
    established(&mut zero, 0);
    assert_eq!(
        zero.handle_request(&exec),
        Err(InboundError::Unfittable(LocalCapacityError::PendingReplies))
    );
    // An immediate failure never needs a FIFO slot.
    zero.handle_request(&unknown).unwrap();
    assert_eq!(zero.total_pending_peer_requests(), 0);
}

#[test]
fn automatic_refusal_and_confirmation_preflight_all_outputs() {
    use tatami_ssh_connection::engine::LocalBackpressure;
    let mut e = ConnectionEngine::new(ConnectionLimits {
        opening: OpeningLimits {
            max_channels: 1,
            ..OpeningLimits::default()
        },
        max_control_messages: 1,
        max_events: 1,
        ..ConnectionLimits::default()
    });
    let h = e.open(session_open(4, 4)).unwrap();
    let open = ChannelOpen {
        channel_type: b"session",
        sender_channel: 7,
        initial_window_size: 4,
        maximum_packet_size: 4,
        type_specific: b"",
    };
    assert_eq!(
        e.handle_open(&open),
        Err(InboundError::Backpressure(LocalBackpressure::ControlQueue))
    );
    assert_eq!(e.queued_events(), 0);
    e.pop_outgoing().unwrap();
    e.handle_open(&open).unwrap();
    assert!(matches!(
        e.pop_outgoing(),
        Some(ChannelOutgoing::OpenFailure {
            recipient_channel: PeerNumber(7),
            ..
        })
    ));
    assert_eq!(
        e.handle_open(&open),
        Err(InboundError::Backpressure(LocalBackpressure::EventQueue))
    );
    let confirm = ChannelOpenConfirmation {
        recipient_channel: 0,
        sender_channel: 9,
        initial_window_size: 4,
        maximum_packet_size: 4,
        type_specific: b"",
    };
    assert_eq!(
        e.handle_open_confirmation(&confirm),
        Err(InboundError::Backpressure(LocalBackpressure::EventQueue))
    );
    assert_eq!(e.phase(h), Some(Phase::PendingOutgoing));
    assert_eq!(e.queued_control_messages(), 0);
    assert!(matches!(
        e.poll_event(),
        Some(ConnectionEvent::IncomingRefusedByLimit { .. })
    ));
    e.handle_open_confirmation(&confirm).unwrap();
    assert_eq!(e.phase(h), Some(Phase::Established));
    assert_eq!(e.queued_events(), 1);
}

#[test]
fn deferred_grants_preserve_peek_and_stop_on_eof() {
    let mut e = ConnectionEngine::new(ConnectionLimits {
        max_control_messages: 1,
        ..ConnectionLimits::default()
    });
    let h = established(&mut e, 0);
    e.handle_data(&ChannelData {
        recipient_channel: 0,
        data: b"abcd",
    })
    .unwrap();
    assert_eq!(e.discard_data(h, 1), Ok(1));
    let first = e.peek_outgoing().cloned();
    assert!(matches!(
        first,
        Some(ChannelOutgoing::WindowAdjust {
            bytes_to_add: 1,
            ..
        })
    ));
    e.read_chunk(h, 1).unwrap();
    assert_eq!(e.discard_data(h, 1), Ok(1));
    assert_eq!(e.local_window(h), Some(1));
    assert_eq!(
        (e.queued_control_messages(), e.queued_control_bytes()),
        (1, 9)
    );
    assert_eq!(e.pop_outgoing(), first);
    assert_eq!(e.local_window(h), Some(3));
    e.read_chunk(h, 1).unwrap();
    e.handle_eof(&ChannelEof {
        recipient_channel: 0,
    })
    .unwrap();
    assert!(matches!(
        e.pop_outgoing(),
        Some(ChannelOutgoing::WindowAdjust {
            bytes_to_add: 2,
            ..
        })
    ));
    assert_eq!(e.pop_outgoing(), None);
    assert_eq!(e.queued_control_bytes(), 0);
}

#[test]
fn reserved_replies_close_and_loss_progress_under_pressure() {
    use tatami_ssh_connection::engine::LocalBackpressure;
    use tatami_ssh_wire::channel::ChannelRequest;
    let mut e = ConnectionEngine::new(ConnectionLimits {
        max_control_messages: 1,
        max_events: 1,
        max_total_pending_requests: 2,
        ..ConnectionLimits::default()
    });
    let h = established(&mut e, 0);
    let other = established(&mut e, 1);
    let exec = ChannelRequest {
        recipient_channel: 0,
        request_type: b"exec",
        want_reply: true,
        type_specific: b"\x00\x00\x00\x01x",
    };
    e.handle_request(&exec).unwrap();
    let Some(ConnectionEvent::ExecRequested { request_id, .. }) = e.poll_event() else {
        panic!()
    };
    e.handle_request(&ChannelRequest {
        request_type: b"x",
        ..exec
    })
    .unwrap();
    e.send_custom_request(h, b"y", b"", true).unwrap();
    let first = e.peek_outgoing().cloned();
    e.accept_exec(h, request_id).unwrap();
    assert_eq!(e.total_pending_peer_requests(), 0);
    assert_eq!(
        e.handle_payload(&[99, 0, 0, 0, 0]),
        Err(InboundError::Backpressure(LocalBackpressure::EventQueue))
    );
    assert_eq!(e.total_pending_local_requests(), 1);
    e.handle_close(&ChannelClose {
        recipient_channel: 0,
    })
    .unwrap();
    assert_eq!(e.queued_control_messages(), 4);
    assert_eq!(e.pop_outgoing(), first);
    assert!(matches!(
        e.pop_outgoing(),
        Some(ChannelOutgoing::Success { .. })
    ));
    assert!(matches!(
        e.pop_outgoing(),
        Some(ChannelOutgoing::Failure { .. })
    ));
    assert!(matches!(
        e.pop_outgoing(),
        Some(ChannelOutgoing::Close { .. })
    ));
    assert_eq!(e.pop_outgoing(), None);
    e.close(other).unwrap();
    e.transport_lost();
    e.transport_lost();
    assert_eq!(
        (e.queued_control_messages(), e.queued_control_bytes()),
        (0, 0)
    );
    assert!(matches!(
        drain_events(&mut e).as_slice(),
        [
            ConnectionEvent::UnsupportedRequest { .. },
            ConnectionEvent::Closed {
                abandoned_local_requests: 1,
                ..
            },
            ConnectionEvent::TransportLost { .. }
        ]
    ));
    assert_eq!(e.queued_event_bytes(), 0);
}

#[test]
fn deterministic_two_peer_model_preserves_streams_accounting_and_teardown() {
    // Model-based randomized exercise across 32 deterministic seeds, driving
    // two wired ConnectionEngines under tight asymmetric limits and verifying
    // exact per-channel, per-stream byte conservation and counter invariants.
    for seed_idx in 0..32u64 {
        let mut rng = 0x9e37_79b9_7f4a_7c15_u64 ^ seed_idx.wrapping_mul(0x517c_c1b7_2722_0a95);
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let limits = ConnectionLimits {
            opening: OpeningLimits {
                max_pending_outgoing: 3,
                max_pending_incoming: 3,
                max_channels: 4,
                max_tombstones: 2,
            },
            max_frame_payload: 22 + (next() as usize % 20),
            max_channel_recv_bytes: 32,
            max_total_recv_bytes: 96,
            max_channel_recv_messages: 32,
            max_total_recv_messages: 96,
            max_channel_send_bytes: 24,
            max_total_send_bytes: 72,
            max_channel_send_messages: 8,
            max_total_send_messages: 24,
            max_channel_pending_requests: 3,
            max_total_pending_requests: 8,
            ..ConnectionLimits::default()
        };
        let mut a = ConnectionEngine::new(limits);
        let mut b = ConnectionEngine::new(limits);
        let (mut ab, mut ba) = (Vec::new(), Vec::new());

        struct PairTrack {
            ha: ChannelHandle,
            hb: ChannelHandle,
            a_norm_sent: Vec<u8>,
            a_err_sent: Vec<u8>,
            b_norm_recvd: Vec<u8>,
            b_err_recvd: Vec<u8>,
            b_norm_sent: Vec<u8>,
            b_err_sent: Vec<u8>,
            a_norm_recvd: Vec<u8>,
            a_err_recvd: Vec<u8>,
            closed: bool,
        }

        let mut pairs: Vec<PairTrack> = Vec::new();
        for _ in 0..3 {
            let win_a = 8 + (next() as u32 % 25); // <= 32 == max_channel_recv_bytes
            let pkt_a = 1 + (next() as u32 % 16);
            let win_b = 8 + (next() as u32 % 25);
            let pkt_b = 1 + (next() as u32 % 16);
            let ha = a.open(session_open(win_a, pkt_a)).unwrap();
            pump_both(&mut a, &mut b, &mut ab, &mut ba);
            let hb = drain_events(&mut b)
                .into_iter()
                .find_map(|e| match e {
                    ConnectionEvent::IncomingOpen { handle, .. } => Some(handle),
                    _ => None,
                })
                .unwrap();
            b.accept(hb, accept_credit(win_b, pkt_b)).unwrap();
            pump_both(&mut a, &mut b, &mut ab, &mut ba);
            let _ = (drain_events(&mut a), drain_events(&mut b));
            pairs.push(PairTrack {
                ha,
                hb,
                a_norm_sent: Vec::new(),
                a_err_sent: Vec::new(),
                b_norm_recvd: Vec::new(),
                b_err_recvd: Vec::new(),
                b_norm_sent: Vec::new(),
                b_err_sent: Vec::new(),
                a_norm_recvd: Vec::new(),
                a_err_recvd: Vec::new(),
                closed: false,
            });
        }

        for _step in 0..120 {
            let idx = (next() as usize) % pairs.len();
            let op = next() % 6;
            if !pairs[idx].closed {
                match op {
                    0 | 1 => {
                        let stream = if op == 0 {
                            DataStream::Normal
                        } else {
                            DataStream::STDERR
                        };
                        let len = 1 + (next() as usize % 20);
                        let payload: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                        if let Ok(n) = a.write_data(pairs[idx].ha, stream, &payload) {
                            if stream == DataStream::Normal {
                                pairs[idx].a_norm_sent.extend_from_slice(&payload[..n]);
                            } else {
                                pairs[idx].a_err_sent.extend_from_slice(&payload[..n]);
                            }
                        }
                    }
                    2 | 3 => {
                        let stream = if op == 2 {
                            DataStream::Normal
                        } else {
                            DataStream::STDERR
                        };
                        let len = 1 + (next() as usize % 20);
                        let payload: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                        if let Ok(n) = b.write_data(pairs[idx].hb, stream, &payload) {
                            if stream == DataStream::Normal {
                                pairs[idx].b_norm_sent.extend_from_slice(&payload[..n]);
                            } else {
                                pairs[idx].b_err_sent.extend_from_slice(&payload[..n]);
                            }
                        }
                    }
                    4 => {
                        let max_read = 1 + (next() as usize % 11);
                        if let Ok(ReadChunk::Data { stream, bytes }) =
                            b.read_chunk(pairs[idx].hb, max_read)
                        {
                            if stream == DataStream::Normal {
                                pairs[idx].b_norm_recvd.extend_from_slice(&bytes);
                            } else {
                                pairs[idx].b_err_recvd.extend_from_slice(&bytes);
                            }
                        }
                    }
                    _ => {
                        let max_read = 1 + (next() as usize % 11);
                        if let Ok(ReadChunk::Data { stream, bytes }) =
                            a.read_chunk(pairs[idx].ha, max_read)
                        {
                            if stream == DataStream::Normal {
                                pairs[idx].a_norm_recvd.extend_from_slice(&bytes);
                            } else {
                                pairs[idx].a_err_recvd.extend_from_slice(&bytes);
                            }
                        }
                    }
                }
            }
            if next() % 3 != 0 {
                pump_both(&mut a, &mut b, &mut ab, &mut ba);
            }
            let _ = (drain_events(&mut a), drain_events(&mut b));
            assert_within_limits(&a);
            assert_within_limits(&b);
        }

        // Drain all remaining in-flight bytes, send EOF + exit-status + CLOSE,
        // and verify exact byte-for-byte equality on every stream!
        for p in &mut pairs {
            a.send_eof(p.ha).unwrap();
            b.send_exit_status(p.hb, 7).unwrap();
            b.send_eof(p.hb).unwrap();
            loop {
                pump_both(&mut a, &mut b, &mut ab, &mut ba);
                let mut progressed = false;
                while let Ok(ReadChunk::Data { stream, bytes }) = b.read_chunk(p.hb, 9) {
                    progressed = true;
                    if stream == DataStream::Normal {
                        p.b_norm_recvd.extend_from_slice(&bytes);
                    } else {
                        p.b_err_recvd.extend_from_slice(&bytes);
                    }
                }
                while let Ok(ReadChunk::Data { stream, bytes }) = a.read_chunk(p.ha, 9) {
                    progressed = true;
                    if stream == DataStream::Normal {
                        p.a_norm_recvd.extend_from_slice(&bytes);
                    } else {
                        p.a_err_recvd.extend_from_slice(&bytes);
                    }
                }
                if !progressed && a.peek_outgoing().is_none() && b.peek_outgoing().is_none() {
                    break;
                }
            }
            b.close(p.hb).unwrap();
            pump_both(&mut a, &mut b, &mut ab, &mut ba);
            p.closed = true;
            assert_eq!(p.b_norm_recvd, p.a_norm_sent);
            assert_eq!(p.b_err_recvd, p.a_err_sent);
            assert_eq!(p.a_norm_recvd, p.b_norm_sent);
            assert_eq!(p.a_err_recvd, p.b_err_sent);
        }
        assert_eq!(a.live_channels(), 0);
        assert_eq!(b.live_channels(), 0);
        assert_eq!(a.total_recv_bytes(), 0);
        assert_eq!(b.total_recv_bytes(), 0);
        assert_eq!(a.total_send_bytes(), 0);
        assert_eq!(b.total_send_bytes(), 0);
    }
}
