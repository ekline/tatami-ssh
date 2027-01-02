use super::{driver::Port, *};
use crate::connection::wire::{channel::*, msg::*};
use alloc::{collections::VecDeque, rc::Rc};
use core::cell::Cell;

// The peer releases a reply only after observing the corresponding write.
// Adjacent Payloads, by contrast, are already available in the same read.
enum Turn {
    After(u8),
    Payload(Vec<u8>),
    Busy(u8),
    BeginRekey,
    Rekeyed,
    Stop,
    Loss,
}
use Turn::{After, Loss, Payload};

fn confirm() -> Turn {
    Payload(vec![
        CHANNEL_OPEN_CONFIRMATION,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        7,
        0,
        0,
        0,
        4,
        0,
        0,
        0,
        3,
    ])
}
fn global(name: &[u8], want_reply: bool, body_string: &[u8]) -> Turn {
    let mut buf = [0; 128];
    let mut w = crate::connection::wire::Writer::new(&mut buf);
    w.write_u8(80).unwrap();
    w.write_string(name).unwrap();
    w.write_bool(want_reply).unwrap();
    w.write_string(body_string).unwrap();
    Payload(w.written().to_vec())
}
fn channel(kind: u8) -> Turn {
    Payload(vec![kind, 0, 0, 0, 0])
}
fn status(n: u32) -> Turn {
    let mut buf = [0; 64];
    let n = ExitStatus { exit_status: n }
        .encode_request(0, &mut buf)
        .unwrap();
    Payload(buf[..n].to_vec())
}
fn signal() -> Turn {
    let mut buf = [0; 64];
    let n = ExitSignal {
        signal_name: b"TERM",
        core_dumped: true,
        error_message: b"\xff",
        language_tag: b"en",
    }
    .encode_request(0, &mut buf)
    .unwrap();
    Payload(buf[..n].to_vec())
}
fn data(code: u32, bytes: &[u8]) -> Turn {
    let mut buf = vec![0; bytes.len() + 13];
    let n = if code == 0 {
        ChannelData {
            recipient_channel: 0,
            data: bytes,
        }
        .encode(&mut buf)
        .unwrap()
    } else {
        ChannelExtendedData {
            recipient_channel: 0,
            data_type_code: code,
            data: bytes,
        }
        .encode(&mut buf)
        .unwrap()
    };
    buf.truncate(n);
    Payload(buf)
}
fn exec() -> Vec<Turn> {
    vec![After(CHANNEL_OPEN), confirm(), After(CHANNEL_REQUEST)]
}
fn accepted() -> Vec<Turn> {
    let mut script = exec();
    script.push(channel(CHANNEL_SUCCESS));
    script
}

struct Peer {
    script: VecDeque<Turn>,
    writes: Vec<Vec<u8>>,
    start: Instant,
    now: Instant,
    end: Instant,
    pending: usize,
    disconnected: bool,
    deadline_checks: usize,
    rekey: bool,
    reports: usize,
    refused: Option<Vec<u8>>,
    cancel_at_stop: Option<Rc<Cell<bool>>>,
    paused: usize,
}

impl Peer {
    fn new(script: Vec<Turn>) -> Self {
        let start = Instant::now();
        Self {
            script: script.into(),
            writes: Vec::new(),
            start,
            now: start,
            end: start + Duration::from_secs(1),
            pending: 0,
            disconnected: false,
            deadline_checks: 0,
            rekey: false,
            reports: 0,
            refused: None,
            cancel_at_stop: None,
            paused: 0,
        }
    }
    fn run(&mut self, streams: &mut Streams) -> Result<CommandOutcome> {
        let budget = Budget {
            end: self.end,
            expiry: None,
        };
        Session::new("one & only", 32_781)?.run(self, streams, budget)
    }
    fn kinds(&self) -> Vec<u8> {
        self.writes.iter().map(|v| v[0]).collect()
    }
    fn check(&mut self, end: Instant) {
        assert_eq!(end, self.end);
        assert!(self.now < self.end);
        self.deadline_checks += 1;
        assert!(self.deadline_checks < 5000, "spinning without progress");
    }
}
impl Port for Peer {
    fn now(&self) -> Instant {
        self.now
    }
    fn wait(&mut self, duration: Duration) {
        assert!(duration <= Duration::from_millis(1));
        self.now += duration;
    }
    fn pending(&self) -> bool {
        self.pending != 0
    }
    fn rekeying(&self) -> bool {
        self.rekey
    }
    fn request_rekey(&mut self) -> Result<()> {
        panic!("unexpected rekey")
    }
    fn report_rekey(&mut self, _: &impl CommandIo, _: Budget) -> Result<()> {
        self.reports += 1;
        Ok(())
    }
    fn poll(&mut self, read: bool, end: Instant) -> Result<DuplexStep> {
        self.check(end);
        if matches!(self.script.front(), Some(Turn::Stop)) {
            self.script.pop_front();
            if let Some(cancel) = &self.cancel_at_stop {
                cancel.set(true);
            } else {
                self.now = end;
            }
            return Ok(DuplexStep::Idle);
        }
        if self.pending > 0 {
            self.pending -= 1;
            return Ok(DuplexStep::Progress);
        }
        if !read {
            self.paused += 1;
            return Ok(DuplexStep::Idle);
        }
        if matches!(self.script.front(), Some(After(_) | Turn::Busy(_))) {
            return Ok(DuplexStep::Idle);
        }
        match self.script.pop_front() {
            Some(Payload(bytes)) => Ok(DuplexStep::Event(ServiceEvent::Payload(bytes))),
            Some(Loss) => Err(CommandError::Transport(ServiceIoError::Closed)),
            Some(Turn::BeginRekey) => {
                self.rekey = true;
                Ok(DuplexStep::Progress)
            }
            Some(Turn::Rekeyed) => {
                assert!(self.rekey);
                self.rekey = false;
                Ok(DuplexStep::Event(ServiceEvent::Rekeyed))
            }
            Some(After(_) | Turn::Busy(_) | Turn::Stop) => unreachable!(),
            None => Ok(DuplexStep::Idle),
        }
    }
    fn submit(&mut self, payload: Option<&[u8]>, end: Instant) -> Result<bool> {
        self.check(end);
        assert!(!self.pending() && !self.disconnected);
        if let Some(bytes) = payload {
            assert!(!self.rekey);
            if matches!(self.script.front(), Some(Turn::Busy(kind)) if *kind == bytes[0]) {
                self.script.pop_front();
                self.refused = Some(bytes.to_vec());
                self.rekey = true;
                return Ok(false);
            }
            if let Some(previous) = self.refused.take() {
                assert_eq!(bytes, previous);
            }
            if matches!(self.script.front(), Some(After(kind)) if *kind == bytes[0]) {
                self.script.pop_front();
            }
            self.writes.push(bytes.to_vec());
        } else {
            self.disconnected = true;
        }
        self.pending = 1;
        Ok(true)
    }
}

#[derive(Default)]
struct Streams {
    input: Vec<u8>,
    output: Vec<(OutputStream, u8)>,
    reads: usize,
    stall: usize,
    broken: bool,
    stall_input: usize,
    stdin_after_output: usize,
    cancel_on_read: bool,
    cancelled: Rc<Cell<bool>>,
}
impl CommandIo for Streams {
    fn read_stdin(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        if self.output.len() < self.stdin_after_output {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.stall_input > 0 {
            self.stall_input -= 1;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.cancel_on_read {
            self.cancelled.set(true);
        }
        let n = self.input.len();
        buf[..n].copy_from_slice(&self.input);
        self.input.clear();
        Ok(n)
    }
    fn write_output(&mut self, stream: OutputStream, bytes: &[u8]) -> io::Result<usize> {
        if self.broken {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.stall > 0 {
            self.stall -= 1;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.output.push((stream, bytes[0]));
        Ok(1)
    }
    fn cancelled(&self) -> bool {
        self.cancelled.get()
    }
}

#[test]
fn cancellation_and_expiry_are_terminal_at_each_boundary() {
    use Turn::{BeginRekey, Stop};
    for cancel in [false, true] {
        for (script, expected) in [
            (vec![Stop], vec![]),
            (vec![After(90), confirm(), Stop], vec![90]),
            (vec![After(90), confirm(), After(98), Stop], vec![90, 98]),
            (
                vec![
                    After(90),
                    confirm(),
                    After(98),
                    channel(99),
                    BeginRekey,
                    Stop,
                ],
                vec![90, 98, 96],
            ),
            (
                vec![
                    After(90),
                    confirm(),
                    After(98),
                    channel(99),
                    status(0),
                    data(1, b"tail"),
                    channel(97),
                    Stop,
                ],
                vec![90, 98, 96, 93, 97],
            ),
        ] {
            let mut peer = Peer::new(script);
            let mut io = Streams {
                stall: 100,
                ..Streams::default()
            };
            if cancel {
                peer.cancel_at_stop = Some(io.cancelled.clone());
            }
            let budget = Budget {
                end: peer.end,
                expiry: Some(peer.end),
            };
            let result = Session::new("x", 32_781)
                .unwrap()
                .run(&mut peer, &mut io, budget);
            if cancel {
                assert!(matches!(result, Err(CommandError::Cancelled)));
            } else {
                assert!(matches!(result, Err(CommandError::Expired)));
            }
            assert_eq!(peer.kinds(), expected);
            assert!(!peer.disconnected && peer.script.is_empty() && io.output.is_empty());
            assert_eq!(peer.reports, 0);
        }
    }
    let mut peer = Peer::new(accepted());
    let mut io = Streams {
        cancel_on_read: true,
        input: vec![1],
        ..Streams::default()
    };
    assert!(matches!(peer.run(&mut io), Err(CommandError::Cancelled)));
    assert_eq!(peer.kinds(), [90, 98]);
}

#[test]
fn busy_at_exec_and_data_retains_exact_front_and_one_charged_suffix() {
    use Turn::{Busy, Rekeyed};
    let mut peer = Peer::new(vec![
        After(90),
        confirm(),
        Busy(98),
        Rekeyed,
        After(98),
        channel(99),
        Busy(94),
        data(1, b"reply"),
        Rekeyed,
        After(94),
        After(94),
        Payload(vec![93, 0, 0, 0, 0, 0, 0, 0, 3]),
        After(94),
        After(96),
        status(0),
        channel(97),
    ]);
    let bytes = b"a\x00c\xffefg";
    let mut io = Streams {
        input: bytes.to_vec(),
        stall_input: 3,
        stall: 5,
        ..Streams::default()
    };
    assert!(peer.run(&mut io).unwrap().success());
    assert_eq!(peer.reports, 2);
    assert!(peer.refused.is_none() && peer.script.is_empty());
    let chunks: Vec<_> = peer
        .writes
        .iter()
        .filter(|b| b[0] == 94)
        .map(|b| ChannelData::decode(b).unwrap().data)
        .collect();
    assert_eq!(chunks, [&bytes[..3], &bytes[3..4], &bytes[4..]]);
    assert_eq!(peer.kinds().iter().filter(|&&kind| kind == 96).count(), 1);
    assert_eq!(io.reads, 5);
    assert_eq!(
        io.output.iter().map(|&(_, b)| b).collect::<Vec<_>>(),
        b"reply"
    );
}

#[test]
fn ordered_retry_after_full_queue_includes_empty_messages_and_no_later_rekey() {
    let mut script = accepted();
    script.push(data(0, b"!"));
    for _ in 0..64 {
        script.push(data(0, b""));
    }
    script.extend([
        data(1, b"last"),
        Turn::BeginRekey,
        Turn::Rekeyed,
        status(0),
        channel(97),
    ]);
    let mut peer = Peer::new(script);
    let mut io = Streams {
        stall: 100,
        ..Streams::default()
    };
    assert!(peer.run(&mut io).unwrap().success());
    assert!(peer.paused >= 30);
    assert_eq!(peer.reports, 1);
    assert_eq!(
        io.output.iter().map(|&(_, b)| b).collect::<Vec<_>>(),
        b"!last"
    );
    assert_eq!(io.output[1].0, OutputStream::Stderr);
}

#[test]
fn full_control_queue_defers_grant_until_rekey_releases_the_front() {
    let mut script = accepted();
    script.push(Turn::BeginRekey);
    for _ in 0..16 {
        let mut buf = [0; 64];
        let n = ChannelRequest {
            recipient_channel: 0,
            request_type: b"unsupported",
            want_reply: true,
            type_specific: b"",
        }
        .encode(&mut buf)
        .unwrap();
        script.push(Payload(buf[..n].to_vec()));
    }
    script.extend([
        data(0, b"released"),
        Turn::Rekeyed,
        After(93),
        status(0),
        channel(97),
    ]);
    let mut peer = Peer::new(script);
    let mut io = Streams::default();
    assert!(peer.run(&mut io).unwrap().success());
    assert_eq!(peer.reports, 1);
    assert_eq!(peer.kinds()[3..19], [100; 16]);
    assert_eq!(peer.kinds()[19..], [93, 97]);
    assert_eq!(
        ChannelWindowAdjust::decode(&peer.writes[19])
            .unwrap()
            .bytes_to_add,
        8
    );
    assert_eq!(io.output.len(), 8);
}

#[test]
fn window_adjust_frequency_with_one_byte_output_writes() {
    const TOTAL: usize = 1024;
    for size in [1, 32, TOTAL] {
        let mut script = accepted();
        for record in [b'x'; TOTAL].chunks(size) {
            script.push(data(0, record));
        }
        // Keep the channel open until the sink drains, without waiting for any
        // particular number of grants or forcing a round trip per record.
        script.extend([After(CHANNEL_EOF), status(0), channel(CHANNEL_CLOSE)]);
        let mut peer = Peer::new(script);
        let mut io = Streams {
            stdin_after_output: TOTAL,
            ..Streams::default()
        };
        assert!(peer.run(&mut io).unwrap().success());
        assert_eq!(io.output.len(), TOTAL);
        let grants: Vec<_> = peer
            .writes
            .iter()
            .filter(|b| b[0] == CHANNEL_WINDOW_ADJUST)
            .map(|b| ChannelWindowAdjust::decode(b).unwrap().bytes_to_add)
            .collect();
        std::eprintln!(
            "{TOTAL} one-byte writes, {size}-byte records: {} WINDOW_ADJUST",
            grants.len()
        );
        assert_eq!(grants.iter().sum::<u32>(), TOTAL as u32);
    }
}

#[test]
fn stalled_or_broken_consumer_never_reports_success() {
    for broken in [false, true] {
        let mut script = accepted();
        script.extend([status(0), data(0, b"not delivered"), channel(97)]);
        let mut peer = Peer::new(script);
        let mut io = Streams {
            broken,
            stall: if broken { 0 } else { usize::MAX },
            ..Streams::default()
        };
        let result = peer.run(&mut io);
        if broken {
            assert!(
                matches!(result,Err(CommandError::Io(e)) if e.kind()==io::ErrorKind::BrokenPipe)
            );
        } else {
            assert!(matches!(result, Err(CommandError::TimedOut)));
            assert_eq!(peer.now, peer.end);
        }
        assert!(!peer.disconnected);
    }
}

#[test]
fn preflight_and_actual_open_fields() {
    for invalid in ["", "x\0y", &"a".repeat(CHUNK + 1)] {
        assert!(matches!(
            Session::new(invalid, 32_781),
            Err(CommandError::InvalidCommand)
        ));
    }
    assert!(matches!(
        Session::new("x", 32_780),
        Err(CommandError::Capacity)
    ));
    let mut script = accepted();
    script.extend([After(CHANNEL_EOF), status(0), channel(CHANNEL_CLOSE)]);
    let mut peer = Peer::new(script);
    let mut streams = Streams::default();
    assert!(peer.run(&mut streams).unwrap().success());
    assert_eq!(streams.reads, 1);
    assert_eq!(peer.kinds(), [90, 98, 96, 97]);
    let open = ChannelOpen::decode(&peer.writes[0]).unwrap();
    assert_eq!(open.channel_type, b"session");
    assert_eq!(
        (open.initial_window_size, open.maximum_packet_size),
        (65_536, 32_768)
    );
    let request = ChannelRequest::decode(&peer.writes[1]).unwrap();
    assert!(request.want_reply);
    assert_eq!(request.recipient_channel, 7);
    assert_eq!(request.request_type, b"exec");
    assert_eq!(
        ExecRequest::decode_body(request.type_specific)
            .unwrap()
            .command,
        b"one & only"
    );
    assert!(peer.disconnected && !peer.pending());
}

#[test]
fn openssh_hostkeys_before_confirmation_neither_replies_nor_reports_key_use() {
    use crate::keys::blob;
    let mut key = [0; blob::ED25519_BLOB_LEN];
    blob::encode_ed25519_blob(&[0x58; 32], &mut key).unwrap();
    let mut peer = Peer::new(vec![
        After(CHANNEL_OPEN),
        global(b"hostkeys-00@openssh.com", false, &key),
        confirm(),
        After(CHANNEL_REQUEST),
        channel(CHANNEL_SUCCESS),
        After(CHANNEL_EOF),
        status(0),
        channel(CHANNEL_CLOSE),
    ]);
    assert!(peer.run(&mut Streams::default()).unwrap().success());
    assert_eq!(peer.kinds(), [90, 98, 96, 97]);
    assert_eq!(peer.reports, 0);
}

#[test]
fn unsupported_global_request_does_not_answer_pending_exec() {
    let mut script = exec();
    script.extend([
        global(b"unsupported@example.com", true, b"opaque"),
        After(82),
        channel(CHANNEL_FAILURE),
    ]);
    let mut peer = Peer::new(script);
    let mut io = Streams::default();
    assert!(matches!(peer.run(&mut io), Err(CommandError::ExecRefused)));
    assert!(peer.script.is_empty());
    assert_eq!(peer.kinds(), [90, 98, 82]);
    assert_eq!(peer.writes[2], [82]);
    assert_eq!(io.reads, 0);
}

#[test]
fn premature_wrong_and_duplicate_replies_do_not_start_input() {
    for script in [
        vec![confirm()],
        vec![After(90), confirm(), status(0)],
        vec![After(90), confirm(), channel(99)],
        vec![
            After(90),
            confirm(),
            After(98),
            Payload(vec![99, 0, 0, 0, 7]),
        ],
        // No global request is outstanding. Neither §4 reply can answer exec.
        vec![After(90), confirm(), After(98), Payload(vec![81])],
        vec![After(90), confirm(), After(98), Payload(vec![82])],
        vec![After(90), confirm(), After(98), data(0, b"early")],
        vec![Payload(vec![80, 0, 0, 0, 8, 1])],
    ] {
        let mut peer = Peer::new(script);
        let mut io = Streams::default();
        assert!(matches!(peer.run(&mut io), Err(CommandError::Protocol)));
        assert_eq!(io.reads, 0);
        assert!(io.output.is_empty());
    }
    for pair in [
        [channel(99), status(0)],
        [status(0), status(0)],
        [signal(), status(0)],
        [status(0), signal()],
    ] {
        let mut script = accepted();
        script.extend(pair);
        assert!(matches!(
            Peer::new(script).run(&mut Streams::default()),
            Err(CommandError::Protocol)
        ));
    }
}

#[test]
fn status_is_neither_a_reply_nor_proof_of_clean_closure() {
    let run = |tail: Vec<Turn>| {
        let mut script = exec();
        script.extend(tail);
        Peer::new(script).run(&mut Streams::default())
    };
    assert!(matches!(
        run(vec![status(0), channel(97)]),
        Err(CommandError::ClosedBeforeReply)
    ));
    assert!(matches!(run(vec![status(0)]), Err(CommandError::TimedOut)));
    assert!(matches!(
        run(vec![channel(100), status(0)]),
        Err(CommandError::ExecRefused)
    ));
    assert!(matches!(
        run(vec![channel(99), status(0), Loss]),
        Err(CommandError::Transport(_))
    ));
    assert!(
        run(vec![status(0), channel(99), channel(97)])
            .unwrap()
            .success()
    );
    let missing = run(vec![channel(99), channel(97)]).unwrap();
    assert!(!missing.success() && missing.exit.is_none());
    assert_eq!(
        run(vec![channel(99), status(u32::MAX), channel(97)])
            .unwrap()
            .exit,
        Some(ProcessExit::Status(u32::MAX))
    );
    assert_eq!(
        run(vec![channel(99), signal(), channel(97)]).unwrap().exit,
        Some(ProcessExit::Signal {
            signal_name: b"TERM".to_vec(),
            core_dumped: true,
            error_message: vec![255],
            language_tag: b"en".to_vec(),
        })
    );
}

#[test]
fn incoming_opens_and_process_requests_never_grant_authority() {
    let mut script = accepted();
    let mut buf = [0; 96];
    let n = ChannelOpen {
        channel_type: b"session",
        sender_channel: 8,
        initial_window_size: 4,
        maximum_packet_size: 3,
        type_specific: b"",
    }
    .encode(&mut buf)
    .unwrap();
    script.push(Payload(buf[..n].to_vec()));
    for reply in [false, true] {
        let n = ExecRequest {
            command: b"untrusted",
        }
        .encode_request(0, reply, &mut buf)
        .unwrap();
        script.push(Payload(buf[..n].to_vec()));
        let n = ChannelRequest {
            recipient_channel: 0,
            request_type: b"shell",
            want_reply: reply,
            type_specific: &[],
        }
        .encode(&mut buf)
        .unwrap();
        script.push(Payload(buf[..n].to_vec()));
        script.push(global(b"hostkeys-00@openssh.com", reply, &[1]));
    }
    script.extend([status(0), channel(97)]);
    let mut peer = Peer::new(script);
    assert!(peer.run(&mut Streams::default()).unwrap().success());
    assert_eq!(peer.kinds(), [90, 98, 96, 92, 100, 100, 82, 97]);
}

#[test]
fn partial_output_loss_is_terminal_and_peer_first_close_drains_stderr() {
    use OutputStream::*;
    let mut script = accepted();
    script.extend([data(0, b"ab"), Loss]);
    let mut io = Streams::default();
    assert!(matches!(
        Peer::new(script).run(&mut io),
        Err(CommandError::Transport(_))
    ));
    assert_eq!(io.output, [(Stdout, b'a')]);
    let mut script = accepted();
    script.extend([
        data(0, b"\0\xff"),
        data(2, b"ignore"),
        data(0, b""),
        data(1, b"X!"),
        status(37),
        channel(97),
    ]);
    let mut io = Streams {
        stall: 12,
        ..Streams::default()
    };
    let mut peer = Peer::new(script);
    assert_eq!(
        peer.run(&mut io).unwrap().exit,
        Some(ProcessExit::Status(37))
    );
    assert_eq!(
        io.output,
        [(Stdout, 0), (Stdout, 255), (Stderr, b'X'), (Stderr, b'!')]
    );
    assert_eq!(peer.kinds().iter().filter(|&&k| k == 97).count(), 1);
    assert!(peer.now > peer.start);
}
