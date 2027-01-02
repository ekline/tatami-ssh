use super::{driver::Port, *};
use crate::connection::wire::{channel::*, msg::*};
use alloc::{collections::VecDeque, rc::Rc};
use core::cell::Cell;

// The peer releases a reply only after observing the corresponding write.
// Adjacent Payloads, by contrast, are already available in the same read.
enum Turn {
    After(u8),
    Payload(Vec<u8>),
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
        false
    }
    fn request_rekey(&mut self) -> Result<()> {
        panic!("unexpected rekey")
    }
    fn report_rekey(&mut self) -> Result<()> {
        panic!("unexpected report")
    }
    fn poll(&mut self, read: bool, end: Instant) -> Result<DuplexStep> {
        self.check(end);
        if self.pending > 0 {
            self.pending -= 1;
            return Ok(DuplexStep::Progress);
        }
        if !read || matches!(self.script.front(), Some(After(_))) {
            return Ok(DuplexStep::Idle);
        }
        match self.script.pop_front() {
            Some(Payload(bytes)) => Ok(DuplexStep::Event(ServiceEvent::Payload(bytes))),
            Some(Loss) => Err(CommandError::Transport(ServiceIoError::Closed)),
            Some(After(_)) => unreachable!(),
            None => Ok(DuplexStep::Idle),
        }
    }
    fn submit(&mut self, payload: Option<&[u8]>, end: Instant) -> Result<bool> {
        self.check(end);
        assert!(!self.pending() && !self.disconnected);
        if let Some(bytes) = payload {
            if matches!(self.script.front(),Some(After(kind)) if *kind==bytes[0]) {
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
    cancelled: Rc<Cell<bool>>,
}
impl CommandIo for Streams {
    fn read_stdin(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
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
        vec![After(90), confirm(), After(98), Payload(vec![81])],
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
        let mut global = b"\x50\0\0\0\x17hostkeys-00@openssh.com".to_vec();
        global.extend([u8::from(reply), 0, 0, 0, 1, 1]);
        script.push(Payload(global));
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
