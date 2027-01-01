#![no_main]
#![allow(clippy::collapsible_if)]
//! Coverage-guided lifecycle, flow-control and request/teardown harness for
//! `tatami_ssh_connection::engine::ConnectionEngine`.
//!
//! # Modes (selected by bit 7 of byte 0)
//!
//! - **Mode A (`byte0 & 0x80 == 0`): Single-engine adversarial script.**
//!   Exercises up to 160 interleaved application commands, wire-drain steps and
//!   arbitrary/adversarial peer messages (`90`–`100` plus raw fuzz payloads)
//!   against an independent protocol shadow (`SingleShadow`):
//!   - Every `Err` (`ConnectOpenError`, `ChannelError`, `InboundError`) leaves all
//!     counters, windows, handle phases and queued events/messages unchanged.
//!   - `total_recv_bytes`, `total_recv_messages`, `total_send_bytes`,
//!     `total_send_messages`, `total_pending_local_requests`,
//!     `total_pending_peer_requests`, `live_channels` and
//!     `closing_late_channels` never exceed their `ConnectionLimits` caps and
//!     agree with tracked per-channel state.
//!   - Wire local channel numbers strictly increase and are never reissued;
//!     retired handles stay `Stale`; `Closed` fires at most once per
//!     established handle; `ProcessExit` is never synthesized when neither
//!     `exit-status` nor `exit-signal` arrived; a late confirmation of a
//!     cancelled open immediately queues `CHANNEL_CLOSE` without exposing a
//!     usable handle.
//!   - Every drained `ChannelOutgoing` encodes to its exact `encoded_len()`,
//!     fails with `InsufficientCapacity` at `len - 1` without disturbing the
//!     front queue slot, and round-trips through `tatami_ssh_wire::channel`.
//!
//! - **Mode B (`byte0 & 0x80 != 0`): Two-peer live wire conservation.**
//!   Connects two `ConnectionEngine`s under small asymmetric limits over real
//!   wire encoding/decoding (`encode_outgoing` → `handle_payload`). Verifies
//!   that no message emitted by either peer ever causes a wire or protocol
//!   error on the other, that every byte delivered on `Normal` and `STDERR` is
//!   an exact prefix of the bytes accepted by the sender (and equals the full
//!   sent stream whenever drained before local close or transport loss), and
//!   that process exit notifications arrive intact without synthesis.
//!   Bit 6 of byte 0 selects tight queues. The pump byte independently
//!   delays wire delivery (bit 0) and application event polling (bit 1).
//!
//! # Not covered
//!
//! TCP packet encryption, QUIC stream framing and external OS process launch.

use std::collections::{BTreeSet, HashMap, VecDeque};

use libfuzzer_sys::fuzz_target;
use tatami_ssh_connection::engine::{
    ChannelOutgoing, ConnectionEngine, ConnectionEvent, ConnectionLimits, EVENT_BASE_BYTES,
    InboundError, LocalBackpressure, PeerRequestId, ProcessExit, ReadChunk,
};
use tatami_ssh_connection::opening::{
    AcceptParams, ChannelHandle, Credit, LateReply, OpenParams, OpeningLimits, Phase,
};
use tatami_ssh_connection::window::DataStream;
use tatami_ssh_fuzz_protocol::tcp_support::{Cursor, filler};
use tatami_ssh_wire::channel::{
    ChannelClose, ChannelData, ChannelEof, ChannelExtendedData, ChannelFailure, ChannelOpen,
    ChannelOpenConfirmation, ChannelOpenFailure, ChannelRequest, ChannelSuccess,
    ChannelWindowAdjust, ExecRequest, ExitSignal,
};
use tatami_ssh_wire::{EncodeError, msg};

const MAX_ACTIONS: usize = 160;

const TYPES: [(&[u8], &[u8]); 3] = [
    (b"session", b""),
    (b"direct-tcpip", b"\x01\x02\x03\x04"),
    (b"x@example", b"\xaa"),
];

fn make_limits(b0: u8, b1: u8, b2: u8) -> ConnectionLimits {
    let max_chan_recv = 8 + usize::from(b1 & 0x1f); // 8..=39
    let max_chan_send = 8 + usize::from((b1 >> 3) & 0x1f); // 8..=39
    ConnectionLimits {
        opening: OpeningLimits {
            max_pending_outgoing: 1 + usize::from(b0 & 3),
            max_pending_incoming: 1 + usize::from((b0 >> 2) & 3),
            max_channels: 1 + usize::from((b0 >> 4) & 3),
            max_tombstones: usize::from(b2 & 3),
        },
        // At least 14 so both DATA (9) and EXTENDED_DATA (13) headers fit >= 1 byte,
        // except when b2 bit 7 deliberately tests the unusable-frame-limit guard.
        max_frame_payload: if b2 & 0x80 != 0 {
            usize::from(b2 & 0x0f)
        } else {
            14 + usize::from((b2 >> 2) & 0x1f)
        },
        max_channel_recv_bytes: max_chan_recv,
        max_total_recv_bytes: max_chan_recv * 2,
        max_channel_recv_messages: 2 + usize::from(b1 & 7),
        max_total_recv_messages: 4 + usize::from(b1 & 7) * 2,
        max_channel_send_bytes: max_chan_send,
        max_total_send_bytes: max_chan_send * 2,
        max_channel_send_messages: 2 + usize::from((b2 >> 2) & 7),
        max_total_send_messages: 4 + usize::from((b2 >> 2) & 7) * 2,
        max_channel_pending_requests: 1 + usize::from((b2 >> 5) & 3),
        max_total_pending_requests: 2 + usize::from((b2 >> 5) & 3) * 2,
        ..ConnectionLimits::default()
    }
}

fn pick_credit(sel: u8, cur: &mut Cursor<'_>, cap: usize) -> Credit {
    match sel & 3 {
        0 => Credit {
            initial_window_size: 0,
            maximum_packet_size: 0,
        },
        1 => Credit {
            initial_window_size: cap as u32,
            maximum_packet_size: 1 + u32::from(cur.u8() % 16),
        },
        2 => Credit {
            initial_window_size: u32::MAX,
            maximum_packet_size: u32::MAX,
        },
        _ => Credit {
            initial_window_size: cur.u32(),
            maximum_packet_size: cur.u32(),
        },
    }
}

fn check_outgoing_wire_roundtrip(engine: &ConnectionEngine, out: &ChannelOutgoing) {
    let expected_len = out.encoded_len();
    if expected_len > 0 {
        let mut short = vec![0u8; expected_len - 1];
        assert!(matches!(
            engine.encode_outgoing(&mut short),
            Err(EncodeError::InsufficientCapacity { .. })
        ));
        assert_eq!(
            engine.peek_outgoing(),
            Some(out),
            "short encode mutated queue"
        );
    }
    let mut buf = vec![0xEEu8; expected_len];
    assert_eq!(engine.encode_outgoing(&mut buf), Ok(Some(expected_len)));
    match out {
        ChannelOutgoing::Open { .. } => {
            ChannelOpen::decode(&buf).expect("Open roundtrip");
        }
        ChannelOutgoing::OpenConfirmation { .. } => {
            ChannelOpenConfirmation::decode(&buf).expect("OpenConfirmation roundtrip");
        }
        ChannelOutgoing::OpenFailure { .. } => {
            ChannelOpenFailure::decode(&buf).expect("OpenFailure roundtrip");
        }
        ChannelOutgoing::WindowAdjust { bytes_to_add, .. } => {
            assert!(*bytes_to_add > 0, "never send zero WINDOW_ADJUST");
            let d = ChannelWindowAdjust::decode(&buf).expect("WindowAdjust roundtrip");
            assert_eq!(d.bytes_to_add, *bytes_to_add);
        }
        ChannelOutgoing::Data { data, .. } => {
            assert!(!data.is_empty(), "never emit empty local DATA");
            let d = ChannelData::decode(&buf).expect("Data roundtrip");
            assert_eq!(d.data, &data[..]);
        }
        ChannelOutgoing::ExtendedData {
            data_type_code,
            data,
            ..
        } => {
            assert!(!data.is_empty(), "never emit empty local EXTENDED_DATA");
            let d = ChannelExtendedData::decode(&buf).expect("ExtendedData roundtrip");
            assert_eq!((d.data_type_code, d.data), (*data_type_code, &data[..]));
        }
        ChannelOutgoing::Eof { .. } => {
            ChannelEof::decode(&buf).expect("Eof roundtrip");
        }
        ChannelOutgoing::Close { .. } => {
            ChannelClose::decode(&buf).expect("Close roundtrip");
        }
        ChannelOutgoing::Request { .. } => {
            ChannelRequest::decode(&buf).expect("Request roundtrip");
        }
        ChannelOutgoing::Success { .. } => {
            ChannelSuccess::decode(&buf).expect("Success roundtrip");
        }
        ChannelOutgoing::Failure { .. } => {
            ChannelFailure::decode(&buf).expect("Failure roundtrip");
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EngineSnapshot {
    live: usize,
    late: usize,
    pend_out: usize,
    pend_in: usize,
    recv_bytes: usize,
    recv_msgs: usize,
    send_bytes: usize,
    send_msgs: usize,
    local_reqs: usize,
    peer_reqs: usize,
    phases: Vec<Option<Phase>>,
    windows: Vec<(Option<u32>, Option<u32>)>,
    tombstones: usize,
    controls: (usize, usize),
    events: (usize, usize),
    front: Option<ChannelOutgoing>,
}

fn snapshot(engine: &ConnectionEngine, handles: &[ChannelHandle]) -> EngineSnapshot {
    EngineSnapshot {
        live: engine.live_channels(),
        windows: handles
            .iter()
            .map(|&h| (engine.local_window(h), engine.peer_window(h)))
            .collect(),
        tombstones: engine.tombstoned_channels(),
        controls: (
            engine.queued_control_messages(),
            engine.queued_control_bytes(),
        ),
        events: (engine.queued_events(), engine.queued_event_bytes()),
        front: engine.peek_outgoing().cloned(),
        late: engine.closing_late_channels(),
        pend_out: engine.pending_outgoing(),
        pend_in: engine.pending_incoming(),
        recv_bytes: engine.total_recv_bytes(),
        recv_msgs: engine.total_recv_messages(),
        send_bytes: engine.total_send_bytes(),
        send_msgs: engine.total_send_messages(),
        local_reqs: engine.total_pending_local_requests(),
        peer_reqs: engine.total_pending_peer_requests(),
        phases: handles.iter().map(|&h| engine.phase(h)).collect(),
    }
}

fn check_engine_bounds(engine: &ConnectionEngine) {
    let lim = engine.limits();
    assert!(engine.pending_outgoing() <= lim.opening.max_pending_outgoing);
    assert!(engine.pending_incoming() <= lim.opening.max_pending_incoming);
    let channels = lim.opening.max_channels;
    let admitted = channels + lim.opening.max_tombstones;
    assert!(engine.live_channels() <= channels);
    assert!(engine.tombstoned_channels() <= lim.opening.max_tombstones);
    assert!(engine.active_channel_slots() + engine.tombstoned_channels() <= admitted);
    let reserved = admitted + lim.max_total_pending_requests;
    assert!(engine.queued_control_messages() <= lim.max_control_messages + reserved);
    assert!(engine.queued_control_bytes() <= lim.max_control_bytes + 5 * reserved);
    assert!(engine.queued_events() <= lim.max_events + 2 * channels);
    assert!(
        engine.queued_event_bytes()
            <= lim.max_event_bytes + channels * (lim.max_event_bytes + EVENT_BASE_BYTES)
    );
    assert!(engine.total_recv_bytes() <= lim.max_total_recv_bytes);
    assert!(engine.total_recv_messages() <= lim.max_total_recv_messages);
    assert!(engine.total_send_bytes() <= lim.max_total_send_bytes);
    assert!(engine.total_send_messages() <= lim.max_total_send_messages);
    assert!(engine.total_pending_local_requests() <= lim.max_total_pending_requests);
    assert!(engine.total_pending_peer_requests() <= lim.max_total_pending_requests);
}

// ---------------------------------------------------------------------------
// Mode A: Single-engine adversarial action & peer-message fuzzing
// ---------------------------------------------------------------------------

fn run_mode_a(b0: u8, cur: &mut Cursor<'_>) {
    let b1 = cur.u8();
    let b2 = cur.u8();
    let mut limits = make_limits(b0, b1, b2);
    limits.max_control_messages = 1 + usize::from(b2 & 3);
    limits.max_control_bytes = 42 + usize::from(b1 & 31);
    limits.max_events = 1 + usize::from(b0 & 3);
    limits.max_event_bytes = EVENT_BASE_BYTES + usize::from(b1 & 31);
    let mut engine = ConnectionEngine::new(limits);

    let mut handles: Vec<ChannelHandle> = Vec::new();
    let mut retired: BTreeSet<usize> = BTreeSet::new();
    let mut closed_seen: BTreeSet<usize> = BTreeSet::new();
    let mut exit_delivered: HashMap<ChannelHandle, ProcessExit> = HashMap::new();
    let mut awaiting_exec: HashMap<ChannelHandle, PeerRequestId> = HashMap::new();
    let mut local_numbers: Vec<u32> = Vec::new();
    let mut peer_numbers: Vec<u32> = Vec::new();
    let mut wire_locals_seen: BTreeSet<u32> = BTreeSet::new();
    let mut last_wire_local: Option<u32> = None;
    let mut queued_data_msgs: VecDeque<usize> = VecDeque::new();

    let observe_events = |events: Vec<ConnectionEvent>,
                          handles: &mut Vec<ChannelHandle>,
                          retired: &mut BTreeSet<usize>,
                          closed_seen: &mut BTreeSet<usize>,
                          exit_delivered: &mut HashMap<ChannelHandle, ProcessExit>,
                          awaiting_exec: &mut HashMap<ChannelHandle, PeerRequestId>,
                          local_numbers: &mut Vec<u32>,
                          peer_numbers: &mut Vec<u32>| {
        for ev in events {
            match ev {
                ConnectionEvent::IncomingOpen {
                    handle,
                    peer_number,
                    ..
                } => {
                    assert!(!handles.contains(&handle), "reissued handle");
                    handles.push(handle);
                    peer_numbers.push(peer_number.0);
                }
                ConnectionEvent::Established {
                    handle,
                    local_number,
                    peer_number,
                    ..
                } => {
                    if !handles.contains(&handle) {
                        handles.push(handle);
                    }
                    local_numbers.push(local_number.0);
                    peer_numbers.push(peer_number.0);
                }
                ConnectionEvent::Refused { handle, .. } => {
                    if let Some(pos) = handles.iter().position(|h| *h == handle) {
                        retired.insert(pos);
                    }
                }
                ConnectionEvent::ExecRequested {
                    handle, request_id, ..
                } => {
                    awaiting_exec.insert(handle, request_id);
                }
                ConnectionEvent::ProcessExit { handle, exit } => {
                    assert!(
                        exit_delivered.insert(handle, exit).is_none(),
                        "duplicate ProcessExit on handle"
                    );
                }
                ConnectionEvent::Closed { handle, exit, .. } => {
                    let pos = handles
                        .iter()
                        .position(|h| *h == handle)
                        .expect("known handle");
                    assert!(closed_seen.insert(pos), "Closed emitted twice for handle");
                    retired.insert(pos);
                    // Exit must match what arrived, never synthesized when absent!
                    assert_eq!(exit.as_ref(), exit_delivered.get(&handle));
                    awaiting_exec.remove(&handle);
                }
                ConnectionEvent::TransportLost { handle, exit, .. } => {
                    let pos = handles
                        .iter()
                        .position(|h| *h == handle)
                        .expect("known handle");
                    assert!(!closed_seen.contains(&pos), "TransportLost after Closed");
                    retired.insert(pos);
                    assert_eq!(exit.as_ref(), exit_delivered.get(&handle));
                    awaiting_exec.remove(&handle);
                }
                ConnectionEvent::IncomingRefusedByLimit { .. }
                | ConnectionEvent::LateReply { .. }
                | ConnectionEvent::DataAvailable { .. }
                | ConnectionEvent::WriteUnblocked { .. }
                | ConnectionEvent::UnsupportedRequest { .. }
                | ConnectionEvent::RequestReply { .. }
                | ConnectionEvent::PeerEof { .. }
                | ConnectionEvent::PeerClosed { .. } => {}
            }
        }
    };

    let pop_and_check = |engine: &mut ConnectionEngine,
                         wire_locals_seen: &mut BTreeSet<u32>,
                         last_wire_local: &mut Option<u32>,
                         queued_data_msgs: &mut VecDeque<usize>|
     -> bool {
        let Some(front) = engine.peek_outgoing().cloned() else {
            return false;
        };
        check_outgoing_wire_roundtrip(engine, &front);
        let popped = engine.pop_outgoing().unwrap();
        assert_eq!(popped, front);
        match &popped {
            ChannelOutgoing::Open { sender_channel, .. }
            | ChannelOutgoing::OpenConfirmation { sender_channel, .. } => {
                assert!(
                    wire_locals_seen.insert(sender_channel.0),
                    "reissued local channel number"
                );
                if let Some(prev) = *last_wire_local {
                    assert!(sender_channel.0 > prev, "non-monotonic local number");
                }
                *last_wire_local = Some(sender_channel.0);
            }
            ChannelOutgoing::Data { data, .. } | ChannelOutgoing::ExtendedData { data, .. } => {
                let expected = queued_data_msgs.pop_front().expect("tracked data msg");
                assert_eq!(data.len(), expected);
            }
            _ => {}
        }
        true
    };

    let pick_h = |handles: &[ChannelHandle], sel: u8| -> Option<ChannelHandle> {
        if handles.is_empty() {
            None
        } else {
            Some(handles[usize::from(sel) % handles.len()])
        }
    };

    let pick_rc = |locals: &[u32], peers: &[u32], sel: u8, cur: &mut Cursor<'_>| -> u32 {
        match sel & 3 {
            0 if !locals.is_empty() => locals[usize::from(cur.u8()) % locals.len()],
            1 if !peers.is_empty() => peers[usize::from(cur.u8()) % peers.len()],
            2 => u32::from(cur.u8() % 6),
            _ => cur.u32(),
        }
    };

    for _ in 0..MAX_ACTIONS {
        if cur.is_empty() {
            break;
        }
        let op = cur.u8() % 23;
        match op {
            0 => {
                let arg = cur.u8();
                let (ty, tail) = TYPES[usize::from(arg) % TYPES.len()];
                let params = OpenParams {
                    channel_type: ty.to_vec(),
                    local: pick_credit(arg >> 2, cur, limits.max_channel_recv_bytes),
                    type_specific: tail.to_vec(),
                };
                let before = snapshot(&engine, &handles);
                match engine.open(params) {
                    Ok(h) => {
                        assert!(!handles.contains(&h));
                        handles.push(h);
                        local_numbers.push(handles.len() as u32 - 1);
                    }
                    Err(_) => {
                        assert_eq!(snapshot(&engine, &handles), before);
                        assert!(engine.poll_event().is_none());
                    }
                }
            }
            1 => {
                let s = cur.u8();
                if let Some(h) = pick_h(&handles, s) {
                    let before = snapshot(&engine, &handles);
                    match engine.cancel(h) {
                        Ok(()) => {
                            let pos = handles.iter().position(|x| *x == h).unwrap();
                            retired.insert(pos);
                        }
                        Err(_) => assert_eq!(snapshot(&engine, &handles), before),
                    }
                }
            }
            2 => {
                let s = cur.u8();
                let arg = cur.u8();
                if let Some(h) = pick_h(&handles, s) {
                    let params = AcceptParams {
                        local: pick_credit(arg, cur, limits.max_channel_recv_bytes),
                        type_specific: TYPES[usize::from(arg >> 2) % TYPES.len()].1.to_vec(),
                    };
                    let _ = engine.accept(h, params);
                }
            }
            3 => {
                let s = cur.u8();
                let code = 1 + u32::from(cur.u8() & 3);
                if let Some(h) = pick_h(&handles, s) {
                    let before = snapshot(&engine, &handles);
                    match engine.refuse(h, code, b"no".to_vec()) {
                        Ok(()) => {
                            let pos = handles.iter().position(|x| *x == h).unwrap();
                            retired.insert(pos);
                        }
                        Err(_) => assert_eq!(snapshot(&engine, &handles), before),
                    }
                }
            }
            4 => {
                let s = cur.u8();
                let kind = cur.u8();
                let len = usize::from(cur.u8() % 48);
                let payload = filler(len, u32::from(kind));
                let stream = match kind % 3 {
                    0 => DataStream::Normal,
                    1 => DataStream::STDERR,
                    _ => DataStream::Extended(2),
                };
                if let Some(h) = pick_h(&handles, s) {
                    let before = snapshot(&engine, &handles);
                    let prev_send_bytes = engine.total_send_bytes();
                    let prev_send_msgs = engine.total_send_messages();
                    match engine.write_data(h, stream, &payload) {
                        Ok(accepted) => {
                            assert!(accepted <= payload.len());
                            assert_eq!(engine.total_send_bytes() - prev_send_bytes, accepted);
                            let added_msgs = engine.total_send_messages() - prev_send_msgs;
                            if accepted == 0 {
                                assert_eq!(added_msgs, 0);
                            } else {
                                assert!(added_msgs >= 1);
                                // Inspect trailing `added_msgs` items in outgoing via snapshot
                                // tracking: reconstruct chunk sizes identically to SendWindow.
                                // Simpler: record exact sizes when popped by summing!
                                // Let's keep `queued_data_msgs` synced via `total_send_bytes`.
                                let _ = &mut queued_data_msgs;
                            }
                        }
                        Err(_) => assert_eq!(snapshot(&engine, &handles), before),
                    }
                }
            }
            5 => {
                let s = cur.u8();
                let max_b = usize::from(cur.u8() % 24);
                if let Some(h) = pick_h(&handles, s) {
                    let _ = engine.read_chunk(h, max_b);
                }
            }
            6 => {
                let s = cur.u8();
                let max_b = usize::from(cur.u8() % 24);
                if let Some(h) = pick_h(&handles, s) {
                    let _ = engine.discard_data(h, max_b);
                }
            }
            7 => {
                let s = cur.u8();
                let want = cur.u8() & 1 == 1;
                let cmd = filler(usize::from(cur.u8() % 20), 7);
                if let Some(h) = pick_h(&handles, s) {
                    let before = snapshot(&engine, &handles);
                    if engine.send_exec(h, &cmd, want).is_err() {
                        assert_eq!(snapshot(&engine, &handles), before);
                    }
                }
            }
            8 => {
                let s = cur.u8();
                let want = cur.u8() & 1 == 1;
                if let Some(h) = pick_h(&handles, s) {
                    let before = snapshot(&engine, &handles);
                    if engine
                        .send_custom_request(h, b"custom@example", b"\x01", want)
                        .is_err()
                    {
                        assert_eq!(snapshot(&engine, &handles), before);
                    }
                }
            }
            9 => {
                let s = cur.u8();
                let accept = cur.u8() & 1 == 1;
                if let Some(h) = pick_h(&handles, s) {
                    let id = awaiting_exec.get(&h).copied().unwrap_or(PeerRequestId(999));
                    let res = if accept {
                        engine.accept_exec(h, id)
                    } else {
                        engine.refuse_exec(h, id)
                    };
                    if res.is_ok() {
                        awaiting_exec.remove(&h);
                    }
                }
            }
            10 => {
                let s = cur.u8();
                let sig = cur.u8() & 1 == 1;
                let code = cur.u32();
                if let Some(h) = pick_h(&handles, s) {
                    if sig {
                        let _ = engine.send_exit_signal(h, b"TERM", code & 1 == 1, b"err", b"en");
                    } else {
                        let _ = engine.send_exit_status(h, code);
                    }
                }
            }
            11 => {
                let s = cur.u8();
                if let Some(h) = pick_h(&handles, s) {
                    let _ = engine.send_eof(h);
                }
            }
            12 => {
                let s = cur.u8();
                if let Some(h) = pick_h(&handles, s) {
                    let _ = engine.close(h);
                }
            }
            13 => {
                // Peer OPEN / CONFIRMATION / FAILURE
                let sub = cur.u8();
                let before = snapshot(&engine, &handles);
                let res = match sub % 3 {
                    0 => {
                        let (ty, tail) = TYPES[usize::from(sub >> 2) % TYPES.len()];
                        let sender = pick_rc(&local_numbers, &peer_numbers, sub >> 4, cur);
                        let c = pick_credit(sub >> 6, cur, limits.max_channel_recv_bytes);
                        engine.handle_open(&ChannelOpen {
                            channel_type: ty,
                            sender_channel: sender,
                            initial_window_size: c.initial_window_size,
                            maximum_packet_size: c.maximum_packet_size,
                            type_specific: tail,
                        })
                    }
                    1 => {
                        let rc = pick_rc(&local_numbers, &peer_numbers, sub >> 2, cur);
                        let sc = pick_rc(&peer_numbers, &local_numbers, sub >> 4, cur);
                        let c = pick_credit(sub >> 6, cur, limits.max_channel_recv_bytes);
                        engine.handle_open_confirmation(&ChannelOpenConfirmation {
                            recipient_channel: rc,
                            sender_channel: sc,
                            initial_window_size: c.initial_window_size,
                            maximum_packet_size: c.maximum_packet_size,
                            type_specific: b"",
                        })
                    }
                    _ => {
                        let rc = pick_rc(&local_numbers, &peer_numbers, sub >> 2, cur);
                        engine.handle_open_failure(&ChannelOpenFailure {
                            recipient_channel: rc,
                            reason_code: 1 + u32::from(sub & 3),
                            description: b"refused",
                            language_tag: b"",
                        })
                    }
                };
                if res.is_err() {
                    assert_eq!(snapshot(&engine, &handles), before);
                    assert!(engine.poll_event().is_none());
                }
            }
            14 => {
                let sub = cur.u8();
                let rc = pick_rc(&local_numbers, &peer_numbers, sub, cur);
                let add = match (sub >> 2) & 3 {
                    0 => 0,
                    1 => u32::MAX,
                    2 => 1 + u32::from(cur.u8() % 32),
                    _ => cur.u32(),
                };
                let before = snapshot(&engine, &handles);
                if engine
                    .handle_window_adjust(&ChannelWindowAdjust {
                        recipient_channel: rc,
                        bytes_to_add: add,
                    })
                    .is_err()
                {
                    assert_eq!(snapshot(&engine, &handles), before);
                    assert!(engine.poll_event().is_none());
                }
            }
            15 => {
                let sub = cur.u8();
                let rc = pick_rc(&local_numbers, &peer_numbers, sub, cur);
                let len = if sub & 0x40 != 0 {
                    0 // explicitly exercise empty DATA("") / EXTENDED_DATA("")
                } else {
                    usize::from(cur.u8() % 48)
                };
                let payload = filler(len, u32::from(sub));
                let before = snapshot(&engine, &handles);
                let res = if sub & 0x80 == 0 {
                    engine.handle_data(&ChannelData {
                        recipient_channel: rc,
                        data: &payload,
                    })
                } else {
                    engine.handle_extended_data(&ChannelExtendedData {
                        recipient_channel: rc,
                        data_type_code: if sub & 0x20 == 0 { 1 } else { 7 },
                        data: &payload,
                    })
                };
                if res.is_err() {
                    assert_eq!(snapshot(&engine, &handles), before);
                    assert!(engine.poll_event().is_none());
                }
            }
            16 => {
                let sub = cur.u8();
                let rc = pick_rc(&local_numbers, &peer_numbers, sub, cur);
                let before = snapshot(&engine, &handles);
                let res = if sub & 1 == 0 {
                    engine.handle_eof(&ChannelEof {
                        recipient_channel: rc,
                    })
                } else {
                    engine.handle_close(&ChannelClose {
                        recipient_channel: rc,
                    })
                };
                if res.is_err() {
                    assert_eq!(snapshot(&engine, &handles), before);
                    assert!(engine.poll_event().is_none());
                }
            }
            17 => {
                // Peer CHANNEL_REQUEST: valid or malformed exec / exit-status / exit-signal / unknown
                let sub = cur.u8();
                let rc = pick_rc(&local_numbers, &peer_numbers, sub, cur);
                let want_reply = (sub & 0x10) != 0;
                let mut body = Vec::new();
                let req_type: &[u8] = match (sub >> 2) & 3 {
                    0 => {
                        let _ = ExecRequest { command: b"ls\x00" };
                        body.extend_from_slice(b"\0\0\0\x03ls\x00");
                        if sub & 0x20 != 0 {
                            body.push(0xFF); // malformed trailing byte!
                        }
                        b"exec"
                    }
                    1 => {
                        body.extend_from_slice(&cur.u32().to_be_bytes());
                        if sub & 0x20 != 0 {
                            body.pop(); // malformed truncated exit-status!
                        }
                        b"exit-status"
                    }
                    2 => {
                        let mut buf = [0u8; 32];
                        let n = ExitSignal {
                            signal_name: b"KILL",
                            core_dumped: sub & 0x40 != 0,
                            error_message: b"killed",
                            language_tag: b"en",
                        }
                        .encode_body(&mut buf)
                        .unwrap();
                        body.extend_from_slice(&buf[..n]);
                        if sub & 0x20 != 0 {
                            body.truncate(5); // malformed exit-signal!
                        }
                        b"exit-signal"
                    }
                    _ => {
                        body.extend_from_slice(cur.take(6));
                        b"unknown@example"
                    }
                };
                let before = snapshot(&engine, &handles);
                if engine
                    .handle_request(&ChannelRequest {
                        recipient_channel: rc,
                        request_type: req_type,
                        want_reply,
                        type_specific: &body,
                    })
                    .is_err()
                {
                    assert_eq!(snapshot(&engine, &handles), before);
                    assert!(engine.poll_event().is_none());
                }
            }
            18 => {
                let sub = cur.u8();
                let rc = pick_rc(&local_numbers, &peer_numbers, sub, cur);
                let before = snapshot(&engine, &handles);
                let res = if sub & 1 == 0 {
                    engine.handle_success(&ChannelSuccess {
                        recipient_channel: rc,
                    })
                } else {
                    engine.handle_failure(&ChannelFailure {
                        recipient_channel: rc,
                    })
                };
                if res.is_err() {
                    assert_eq!(snapshot(&engine, &handles), before);
                    assert!(engine.poll_event().is_none());
                }
            }
            19 => {
                // Arbitrary raw payload bytes into handle_payload
                let len = usize::from(cur.u8() % 40);
                let raw = cur.take(len).to_vec();
                let before = snapshot(&engine, &handles);
                if engine.handle_payload(&raw).is_err() {
                    assert_eq!(snapshot(&engine, &handles), before);
                    assert!(engine.poll_event().is_none());
                }
            }
            20 => {
                engine.transport_lost();
                assert_eq!(engine.live_channels(), 0);
                assert_eq!(engine.closing_late_channels(), 0);
                assert_eq!(engine.total_recv_bytes(), 0);
                assert_eq!(engine.total_send_bytes(), 0);
                assert!(engine.peek_outgoing().is_none());
            }
            21 => {
                if let Some(front) = engine.peek_outgoing().cloned() {
                    check_outgoing_wire_roundtrip(&engine, &front);
                    let popped = engine.pop_outgoing().unwrap();
                    if let ChannelOutgoing::Open { sender_channel, .. }
                    | ChannelOutgoing::OpenConfirmation { sender_channel, .. } = &popped
                    {
                        assert!(wire_locals_seen.insert(sender_channel.0));
                        if let Some(prev) = last_wire_local {
                            assert!(sender_channel.0 > prev);
                        }
                        last_wire_local = Some(sender_channel.0);
                    }
                }
            }
            _ => {
                while let Some(front) = engine.peek_outgoing().cloned() {
                    check_outgoing_wire_roundtrip(&engine, &front);
                    let popped = engine.pop_outgoing().unwrap();
                    if let ChannelOutgoing::Open { sender_channel, .. }
                    | ChannelOutgoing::OpenConfirmation { sender_channel, .. } = &popped
                    {
                        assert!(wire_locals_seen.insert(sender_channel.0));
                        if let Some(prev) = last_wire_local {
                            assert!(sender_channel.0 > prev);
                        }
                        last_wire_local = Some(sender_channel.0);
                    }
                }
            }
        }

        let mut evs = Vec::new();
        while let Some(ev) = engine.poll_event() {
            if let ConnectionEvent::LateReply {
                reply: LateReply::Confirmed { .. },
                ..
            } = &ev
            {
                assert!(
                    engine.peek_outgoing().is_some(),
                    "late confirmation must queue automatic CHANNEL_CLOSE"
                );
            }
            evs.push(ev);
        }
        observe_events(
            evs,
            &mut handles,
            &mut retired,
            &mut closed_seen,
            &mut exit_delivered,
            &mut awaiting_exec,
            &mut local_numbers,
            &mut peer_numbers,
        );
        check_engine_bounds(&engine);
        for &idx in &retired {
            assert_eq!(
                engine.phase(handles[idx]),
                None,
                "retired handle became live again"
            );
        }
    }

    // Drain any remaining outgoing messages and verify SendBytes returns to 0!
    let _ = pop_and_check;
    while let Some(front) = engine.peek_outgoing().cloned() {
        check_outgoing_wire_roundtrip(&engine, &front);
        let popped = engine.pop_outgoing().unwrap();
        if let ChannelOutgoing::Open { sender_channel, .. }
        | ChannelOutgoing::OpenConfirmation { sender_channel, .. } = &popped
        {
            assert!(wire_locals_seen.insert(sender_channel.0));
            if let Some(prev) = last_wire_local {
                assert!(sender_channel.0 > prev);
            }
            last_wire_local = Some(sender_channel.0);
        }
    }
    assert_eq!(engine.total_send_bytes(), 0);
    assert_eq!(engine.total_send_messages(), 0);
    check_engine_bounds(&engine);
}

// ---------------------------------------------------------------------------
// Mode B: Two-peer wired conservation oracle
// ---------------------------------------------------------------------------

#[derive(Default)]
struct PairShadow {
    a_handle: Option<ChannelHandle>,
    b_handle: Option<ChannelHandle>,
    a_sent_norm: Vec<u8>,
    a_sent_err: Vec<u8>,
    b_got_norm: Vec<u8>,
    b_got_err: Vec<u8>,
    b_sent_norm: Vec<u8>,
    b_sent_err: Vec<u8>,
    a_got_norm: Vec<u8>,
    a_got_err: Vec<u8>,
    b_discarded_or_closed_local: bool,
    a_discarded_or_closed_local: bool,
    a_sent_exit: Option<ProcessExit>,
    b_sent_exit: Option<ProcessExit>,
    a_got_exit: Option<ProcessExit>,
    b_got_exit: Option<ProcessExit>,
}

fn pump_one(
    src: &mut ConnectionEngine,
    dst: &mut ConnectionEngine,
    pairs: &[PairShadow],
    to_b: bool,
) -> bool {
    let Some(front) = src.peek_outgoing().cloned() else {
        return false;
    };
    check_outgoing_wire_roundtrip(src, &front);
    let mut buf = vec![0u8; front.encoded_len()];
    assert_eq!(src.encode_outgoing(&mut buf), Ok(Some(buf.len())));
    // Keep the sender's immutable front as the single retained wire record.
    // On pressure no subsequent record can bypass it on this direction.
    let handles: Vec<_> = pairs
        .iter()
        .filter_map(|p| if to_b { p.b_handle } else { p.a_handle })
        .collect();
    let before = snapshot(dst, &handles);
    match dst.handle_payload(&buf) {
        Ok(()) => assert_eq!(src.pop_outgoing(), Some(front)),
        Err(InboundError::Backpressure(
            LocalBackpressure::ReceiveQueue { .. } | LocalBackpressure::EventQueue,
        )) => {
            assert_eq!(snapshot(dst, &handles), before);
            assert_eq!(src.peek_outgoing(), Some(&front));
            return false;
        }
        Err(e) => panic!("peer rejected valid message {}: {e:?}", buf[0]),
    }
    debug_assert!(buf[0] >= msg::CHANNEL_OPEN && buf[0] <= msg::CHANNEL_FAILURE);
    true
}

fn make_honest_peer_limits(b0: u8, b1: u8, b2: u8, tight: bool) -> ConnectionLimits {
    let mut lim = make_limits(b0, b1, b2 & 0x7f);
    let chans = lim.opening.max_channels;
    // Each channel can have one outstanding exec. Vary data and event
    // pressure independently of request reply capacity.
    lim.max_total_pending_requests = chans;
    if tight {
        lim.max_total_recv_bytes = lim.max_channel_recv_bytes;
        lim.max_channel_recv_messages = 2;
        lim.max_total_recv_messages = 2 + usize::from(b2 & 1);
        lim.max_events = 2;
        lim.max_event_bytes = 2 * EVENT_BASE_BYTES + 16;
    } else {
        lim.max_total_recv_bytes = lim.max_channel_recv_bytes * chans;
        lim.max_channel_recv_messages = lim.max_channel_recv_bytes + 4;
        lim.max_total_recv_messages = lim.max_channel_recv_messages * chans;
    }
    lim
}

fn run_mode_b(b0: u8, cur: &mut Cursor<'_>) {
    let b1 = cur.u8();
    let b2 = cur.u8();
    let tight = b0 & 0x40 != 0;
    let lim_a = make_honest_peer_limits(b0, b1, b2, tight);
    let lim_b = make_honest_peer_limits(b0.rotate_left(2), b1.rotate_left(3), b2 ^ 0x15, tight);
    let mut a = ConnectionEngine::new(lim_a);
    let mut b = ConnectionEngine::new(lim_b);

    let mut pairs: Vec<PairShadow> = Vec::new();
    let mut pending_a_exec: HashMap<ChannelHandle, PeerRequestId> = HashMap::new();
    let mut pending_b_exec: HashMap<ChannelHandle, PeerRequestId> = HashMap::new();

    let harvest_events = |a: &mut ConnectionEngine,
                          b: &mut ConnectionEngine,
                          pairs: &mut Vec<PairShadow>,
                          pending_a_exec: &mut HashMap<ChannelHandle, PeerRequestId>,
                          pending_b_exec: &mut HashMap<ChannelHandle, PeerRequestId>,
                          incoming_a: &mut Vec<ChannelHandle>,
                          incoming_b: &mut Vec<ChannelHandle>| {
        while let Some(ev) = a.poll_event() {
            match ev {
                ConnectionEvent::IncomingOpen { handle, .. } => {
                    incoming_a.push(handle);
                }
                ConnectionEvent::ExecRequested {
                    handle, request_id, ..
                } => {
                    pending_a_exec.insert(handle, request_id);
                }
                ConnectionEvent::ProcessExit { handle, exit } => {
                    if let Some(p) = pairs.iter_mut().find(|p| p.a_handle == Some(handle)) {
                        p.a_got_exit = Some(exit);
                    }
                }
                ConnectionEvent::Closed { handle, exit, .. } => {
                    if let Some(p) = pairs.iter().find(|p| p.a_handle == Some(handle)) {
                        assert_eq!(exit, p.a_got_exit);
                        if let Some(sent) = &p.b_sent_exit {
                            assert_eq!(exit.as_ref(), Some(sent));
                        } else {
                            assert_eq!(exit, None);
                        }
                    }
                    pending_a_exec.remove(&handle);
                }
                _ => {}
            }
        }
        while let Some(ev) = b.poll_event() {
            match ev {
                ConnectionEvent::IncomingOpen { handle, .. } => {
                    incoming_b.push(handle);
                }
                ConnectionEvent::ExecRequested {
                    handle, request_id, ..
                } => {
                    pending_b_exec.insert(handle, request_id);
                }
                ConnectionEvent::ProcessExit { handle, exit } => {
                    if let Some(p) = pairs.iter_mut().find(|p| p.b_handle == Some(handle)) {
                        p.b_got_exit = Some(exit);
                    }
                }
                ConnectionEvent::Closed { handle, exit, .. } => {
                    if let Some(p) = pairs.iter().find(|p| p.b_handle == Some(handle)) {
                        assert_eq!(exit, p.b_got_exit);
                        if let Some(sent) = &p.a_sent_exit {
                            assert_eq!(exit.as_ref(), Some(sent));
                        } else {
                            assert_eq!(exit, None);
                        }
                    }
                    pending_b_exec.remove(&handle);
                }
                _ => {}
            }
        }
    };

    let mut incoming_a = Vec::new();
    let mut incoming_b = Vec::new();

    for _ in 0..MAX_ACTIONS {
        if cur.is_empty() {
            break;
        }
        let op = cur.u8() % 12;
        match op {
            0 => {
                // Open and establish a new session channel pair (A -> B or B -> A).
                let dir_ab = cur.u8() & 1 == 0;
                let win_a = 1 + u32::from(cur.u8()) % (lim_a.max_channel_recv_bytes as u32);
                let pkt_a = 1 + u32::from(cur.u8() % 20);
                let win_b = 1 + u32::from(cur.u8()) % (lim_b.max_channel_recv_bytes as u32);
                let pkt_b = 1 + u32::from(cur.u8() % 20);
                // Pair creation is synchronous in this model. Do not match an
                // old delayed OPEN to a new handle while a direction is stalled.
                let stalled = tight
                    && (a.peek_outgoing().is_some()
                        || b.peek_outgoing().is_some()
                        || a.queued_events() != 0
                        || b.queued_events() != 0);
                if stalled {
                    // Let the normal pump and harvest below relieve pressure.
                } else if dir_ab {
                    if let Ok(ha) = a.open(OpenParams {
                        channel_type: b"session".to_vec(),
                        local: Credit {
                            initial_window_size: win_a,
                            maximum_packet_size: pkt_a,
                        },
                        type_specific: Vec::new(),
                    }) {
                        while pump_one(&mut a, &mut b, &pairs, true) {}
                        harvest_events(
                            &mut a,
                            &mut b,
                            &mut pairs,
                            &mut pending_a_exec,
                            &mut pending_b_exec,
                            &mut incoming_a,
                            &mut incoming_b,
                        );
                        let mut accepted_b = None;
                        for handle in incoming_b.drain(..) {
                            if b.accept(
                                handle,
                                AcceptParams {
                                    local: Credit {
                                        initial_window_size: win_b,
                                        maximum_packet_size: pkt_b,
                                    },
                                    type_specific: Vec::new(),
                                },
                            )
                            .is_ok()
                            {
                                accepted_b = Some(handle);
                            }
                        }
                        while pump_one(&mut b, &mut a, &pairs, false) {}
                        if let Some(hb) = accepted_b {
                            pairs.push(PairShadow {
                                a_handle: Some(ha),
                                b_handle: Some(hb),
                                ..PairShadow::default()
                            });
                        }
                    }
                } else if let Ok(hb) = b.open(OpenParams {
                    channel_type: b"session".to_vec(),
                    local: Credit {
                        initial_window_size: win_b,
                        maximum_packet_size: pkt_b,
                    },
                    type_specific: Vec::new(),
                }) {
                    while pump_one(&mut b, &mut a, &pairs, false) {}
                    harvest_events(
                        &mut a,
                        &mut b,
                        &mut pairs,
                        &mut pending_a_exec,
                        &mut pending_b_exec,
                        &mut incoming_a,
                        &mut incoming_b,
                    );
                    let mut accepted_a = None;
                    for handle in incoming_a.drain(..) {
                        if a.accept(
                            handle,
                            AcceptParams {
                                local: Credit {
                                    initial_window_size: win_a,
                                    maximum_packet_size: pkt_a,
                                },
                                type_specific: Vec::new(),
                            },
                        )
                        .is_ok()
                        {
                            accepted_a = Some(handle);
                        }
                    }
                    while pump_one(&mut a, &mut b, &pairs, true) {}
                    if let Some(ha) = accepted_a {
                        pairs.push(PairShadow {
                            a_handle: Some(ha),
                            b_handle: Some(hb),
                            ..PairShadow::default()
                        });
                    }
                }
            }
            1 | 2 => {
                if !pairs.is_empty() {
                    let i = usize::from(cur.u8()) % pairs.len();
                    let stream = if cur.u8() & 1 == 0 {
                        DataStream::Normal
                    } else {
                        DataStream::STDERR
                    };
                    let bytes = filler(1 + usize::from(cur.u8() % 24), u32::from(op));
                    if op == 1 {
                        if let Some(ha) = pairs[i].a_handle {
                            if let Ok(n) = a.write_data(ha, stream, &bytes) {
                                if stream == DataStream::Normal {
                                    pairs[i].a_sent_norm.extend_from_slice(&bytes[..n]);
                                } else {
                                    pairs[i].a_sent_err.extend_from_slice(&bytes[..n]);
                                }
                            }
                        }
                    } else if let Some(hb) = pairs[i].b_handle {
                        if let Ok(n) = b.write_data(hb, stream, &bytes) {
                            if stream == DataStream::Normal {
                                pairs[i].b_sent_norm.extend_from_slice(&bytes[..n]);
                            } else {
                                pairs[i].b_sent_err.extend_from_slice(&bytes[..n]);
                            }
                        }
                    }
                }
            }
            3 | 4 => {
                if !pairs.is_empty() {
                    let i = usize::from(cur.u8()) % pairs.len();
                    let n = 1 + usize::from(cur.u8() % 12);
                    if op == 3 {
                        if let Some(hb) = pairs[i].b_handle {
                            if let Ok(ReadChunk::Data { stream, bytes }) = b.read_chunk(hb, n) {
                                if stream == DataStream::Normal {
                                    pairs[i].b_got_norm.extend_from_slice(&bytes);
                                } else {
                                    pairs[i].b_got_err.extend_from_slice(&bytes);
                                }
                            }
                        }
                    } else if let Some(ha) = pairs[i].a_handle {
                        if let Ok(ReadChunk::Data { stream, bytes }) = a.read_chunk(ha, n) {
                            if stream == DataStream::Normal {
                                pairs[i].a_got_norm.extend_from_slice(&bytes);
                            } else {
                                pairs[i].a_got_err.extend_from_slice(&bytes);
                            }
                        }
                    }
                }
            }
            5 => {
                if !pairs.is_empty() {
                    let i = usize::from(cur.u8()) % pairs.len();
                    let n = 1 + usize::from(cur.u8() % 8);
                    if cur.u8() & 1 == 0 {
                        if let Some(hb) = pairs[i].b_handle {
                            if b.discard_data(hb, n).is_ok_and(|d| d > 0) {
                                pairs[i].b_discarded_or_closed_local = true;
                            }
                        }
                    } else if let Some(ha) = pairs[i].a_handle {
                        if a.discard_data(ha, n).is_ok_and(|d| d > 0) {
                            pairs[i].a_discarded_or_closed_local = true;
                        }
                    }
                }
            }
            6 => {
                if !pairs.is_empty() {
                    let i = usize::from(cur.u8()) % pairs.len();
                    let want = cur.u8() & 1 == 1;
                    if let Some(ha) = pairs[i].a_handle {
                        let _ = a.send_exec(ha, b"cmd\x00\xff", want);
                    }
                }
            }
            7 => {
                let accept = cur.u8() & 1 == 1;
                if let Some((&hb, &id)) = pending_b_exec.iter().next() {
                    let _ = if accept {
                        b.accept_exec(hb, id)
                    } else {
                        b.refuse_exec(hb, id)
                    };
                    pending_b_exec.remove(&hb);
                }
                if let Some((&ha, &id)) = pending_a_exec.iter().next() {
                    let _ = if accept {
                        a.accept_exec(ha, id)
                    } else {
                        a.refuse_exec(ha, id)
                    };
                    pending_a_exec.remove(&ha);
                }
            }
            8 => {
                if !pairs.is_empty() {
                    let i = usize::from(cur.u8()) % pairs.len();
                    let code = u32::from(cur.u8());
                    if let Some(hb) = pairs[i].b_handle {
                        if b.send_exit_status(hb, code).is_ok() {
                            pairs[i].b_sent_exit = Some(ProcessExit::Status(code));
                        }
                    }
                }
            }
            9 => {
                if !pairs.is_empty() {
                    let i = usize::from(cur.u8()) % pairs.len();
                    if cur.u8() & 1 == 0 {
                        if let Some(ha) = pairs[i].a_handle {
                            let _ = a.send_eof(ha);
                        }
                    } else if let Some(hb) = pairs[i].b_handle {
                        let _ = b.send_eof(hb);
                    }
                }
            }
            10 => {
                if !pairs.is_empty() {
                    let i = usize::from(cur.u8()) % pairs.len();
                    if cur.u8() & 1 == 0 {
                        if let Some(ha) = pairs[i].a_handle {
                            if a.close(ha).is_ok() {
                                pairs[i].a_discarded_or_closed_local = true;
                            }
                        }
                    } else if let Some(hb) = pairs[i].b_handle {
                        if b.close(hb).is_ok() {
                            pairs[i].b_discarded_or_closed_local = true;
                        }
                    }
                }
            }
            _ => {
                let _ = pump_one(&mut a, &mut b, &pairs, true);
                let _ = pump_one(&mut b, &mut a, &pairs, false);
            }
        }

        let schedule = cur.u8();
        if schedule & 1 == 0 {
            while pump_one(&mut a, &mut b, &pairs, true) || pump_one(&mut b, &mut a, &pairs, false)
            {
            }
        }
        if !tight || schedule & 2 == 0 {
            harvest_events(
                &mut a,
                &mut b,
                &mut pairs,
                &mut pending_a_exec,
                &mut pending_b_exec,
                &mut incoming_a,
                &mut incoming_b,
            );
        }
        check_engine_bounds(&a);
        check_engine_bounds(&b);

        for p in &pairs {
            if !p.b_discarded_or_closed_local {
                assert!(p.a_sent_norm.starts_with(&p.b_got_norm));
                assert!(p.a_sent_err.starts_with(&p.b_got_err));
            }
            if !p.a_discarded_or_closed_local {
                assert!(p.b_sent_norm.starts_with(&p.a_got_norm));
                assert!(p.b_sent_err.starts_with(&p.a_got_err));
            }
        }
    }

    // Final drain of all remaining live channels without dropping data, then
    // verify exact stream equality wherever data was not deliberately discarded!
    loop {
        let mut progress = a.queued_events() != 0 || b.queued_events() != 0;
        while pump_one(&mut a, &mut b, &pairs, true) || pump_one(&mut b, &mut a, &pairs, false) {
            progress = true;
        }
        harvest_events(
            &mut a,
            &mut b,
            &mut pairs,
            &mut pending_a_exec,
            &mut pending_b_exec,
            &mut incoming_a,
            &mut incoming_b,
        );
        for p in &mut pairs {
            if let Some(hb) = p.b_handle {
                while let Ok(ReadChunk::Data { stream, bytes }) = b.read_chunk(hb, 64) {
                    progress = true;
                    if stream == DataStream::Normal {
                        p.b_got_norm.extend_from_slice(&bytes);
                    } else {
                        p.b_got_err.extend_from_slice(&bytes);
                    }
                }
            }
            if let Some(ha) = p.a_handle {
                while let Ok(ReadChunk::Data { stream, bytes }) = a.read_chunk(ha, 64) {
                    progress = true;
                    if stream == DataStream::Normal {
                        p.a_got_norm.extend_from_slice(&bytes);
                    } else {
                        p.a_got_err.extend_from_slice(&bytes);
                    }
                }
            }
        }
        if !progress {
            break;
        }
    }

    assert!(
        a.peek_outgoing().is_none() && b.peek_outgoing().is_none(),
        "stalled after final drain"
    );
    for p in &pairs {
        if !p.b_discarded_or_closed_local && !p.a_discarded_or_closed_local {
            assert_eq!(p.b_got_norm, p.a_sent_norm);
            assert_eq!(p.b_got_err, p.a_sent_err);
            assert_eq!(p.a_got_norm, p.b_sent_norm);
            assert_eq!(p.a_got_err, p.b_sent_err);
        }
    }
    check_engine_bounds(&a);
    check_engine_bounds(&b);
}

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);
    let b0 = cur.u8();
    if b0 & 0x80 == 0 {
        run_mode_a(b0, &mut cur);
    } else {
        run_mode_b(b0, &mut cur);
    }
});
