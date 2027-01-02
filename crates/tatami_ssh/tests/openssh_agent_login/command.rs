use super::*;
use std::io;
use std::net::TcpStream;
use std::sync::Mutex;
use tatami_ssh::client::checked::{
    CheckedClient, CheckedPlan, CheckedProgress, CommandError, CommandIo, CommandOutcome,
    OutputStream, UseEvent,
};
use tatami_ssh::connection::engine::ProcessExit;
use tatami_ssh::policy::{
    Candidate, Class, DeprecatedUse, Requirements, Selection, TcpPolicy, TrustSnapshot,
};
use tatami_ssh::tcp::handshake::RekeyPolicy;

const HOST: &str = "command.example";
const ED: SignatureScheme = SignatureScheme::Ed25519;
const WINDOW: usize = 65_536;
// stdout and stderr share a directional key. With just over 1 MiB each,
// their combined traffic crosses 1.5 MiB once; stdin alone cannot trigger it.
const REKEY_BYTES: u64 = 1_572_864;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rekey {
    Manual,
    Automatic,
    Peer,
}

impl Rekey {
    fn length(self) -> usize {
        match self {
            // Exceed even three OpenSSH 2 MiB windows; finish off a packet boundary.
            Self::Manual => 96 * WINDOW + 137,
            Self::Automatic | Self::Peer => 16 * WINDOW + 137,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    Binary,
    Mismatch,
    Duplex(Rekey),
    Early,
    LoginOnly,
}

impl Case {
    fn command(self) -> &'static str {
        match self {
            Self::Binary | Self::LoginOnly => "tatami-10b binary",
            Self::Mismatch => "tatami-10b binary ", // even a trailing space must be refused
            Self::Duplex(_) => "tatami-10b duplex",
            Self::Early => "tatami-10b early",
        }
    }
}

fn login(fx: &RunningFixture, io: &Streams) -> Box<CheckedClient> {
    let port = fx.sshd.port;
    let (method, class) = match fx.server_kex {
        ServerKex::ClassicalOnly => (KexMethod::Curve25519, Class::Allowed),
        ServerKex::HybridOnly => (KexMethod::MlKem768X25519, Class::Recommended),
    };
    let policy = TcpPolicy::new(
        HOST,
        port,
        Requirements {
            require_hybrid: matches!(fx.server_kex, ServerKex::HybridOnly),
            ..Requirements::default()
        },
        [
            (Selection::Kex(method), class),
            (Selection::Host(ED), Class::Deprecated),
            (Selection::User(ED), Class::Deprecated),
        ]
        .map(|(s, c)| Candidate::new(s, c, "10B.3", "stock OpenSSH interoperability")),
    )
    .unwrap();
    let trust = TrustSnapshot::new(HOST, port, &[fx.host_pin], &[]).unwrap();
    let events = Arc::clone(&io.events);
    let plan = CheckedPlan::new(&policy, trust, &fx.user_key_blob, None, None, None)
        .unwrap()
        .on_use(move |event| events.lock().unwrap().push(event));
    let plan = if io.case == Case::Duplex(Rekey::Automatic) {
        plan.with_rekey_policy(RekeyPolicy {
            max_bytes: REKEY_BYTES,
            ..RekeyPolicy::default()
        })
    } else {
        plan
    };
    let stream =
        TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(5)).unwrap();
    if matches!(io.case, Case::Duplex(_)) {
        openssh_login::limit_socket_buffers(&stream);
    }
    let session = plan.establish(stream).unwrap();
    fx.assert_initial_exchange(session.transport().unwrap());

    assert!(!fx.user_priv_path.try_exists().unwrap());
    let deadline = Instant::now() + Duration::from_secs(10);
    let list_deadline = session.agent_deadline(deadline).unwrap();
    let mut agent =
        UnixAgent::connect(&AgentSource::SocketPath(fx.agent.socket_path().into())).unwrap();
    let list = agent.list_identities(list_deadline).unwrap();
    let selected = session.select_agent_identity(&list).unwrap();
    assert_eq!(selected.scheme(), ED);
    assert!(selected.key_blob() == fx.user_key_blob);
    if io.case != Case::LoginOnly {
        assert_eq!(list.total(), 2);
        assert!(list.identities()[0].key_blob() != selected.key_blob());
    }
    let mut login = session
        .begin_publickey(&fx.username, selected.key_blob(), deadline)
        .unwrap();
    let mut signed = false;
    let client = loop {
        match login.step(deadline).unwrap() {
            CheckedProgress::Idle | CheckedProgress::Banner { .. } => continue,
            CheckedProgress::Sign(req) => {
                assert!(!signed, "second signing request");
                signed = true;
                assert_eq!(req.scheme(), ED);
                assert!(req.key_blob() == fx.user_key_blob);
                let proof = agent.sign(&req, login.deadline()).unwrap();
                login
                    .complete_signing(req, SignerReply::Signature(proof.as_bytes()))
                    .unwrap();
            }
            CheckedProgress::Authenticated(client) => break client,
        }
    };
    assert!(signed);
    fx.assert_initial_exchange(client.transport().unwrap());
    assert_eq!(client.user_signature_scheme(), ED);
    client
}

// Do not repeat a short pattern at packet or window boundaries: losing or
// replaying a whole record must change the expected stream.
fn input_byte(i: usize) -> u8 {
    ((i * 31) ^ (i >> 8) ^ (i >> 16)) as u8
}

#[derive(Default)]
struct Sink {
    small: Vec<u8>,
    received: usize,
    stalls: usize,
    short: bool,
}

struct Streams {
    case: Case,
    sent: usize,
    stdout: Sink,
    stderr: Sink,
    requested: bool,
    events: Arc<Mutex<Vec<UseEvent>>>,
}

impl CommandIo for Streams {
    fn read_stdin(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = match self.case {
            Case::Duplex(rekey) => {
                // A short transfer fits in sshd's initial receive window. Bound
                // the producer's lead so both streams must progress before EOF.
                let consumed = self.stdout.received.min(self.stderr.received);
                if rekey != Rekey::Manual && self.sent >= consumed + 2 * WINDOW {
                    return Err(ErrorKind::WouldBlock.into());
                }
                let n = buf.len().min(rekey.length() - self.sent);
                if self.sent + n == rekey.length() {
                    // The exchange must have completed before the final input, not on drain.
                    assert_eq!(self.requested, rekey == Rekey::Manual);
                    assert_eq!(self.events.lock().unwrap().len(), 5);
                }
                for (i, b) in buf[..n].iter_mut().enumerate() {
                    *b = input_byte(self.sent + i);
                }
                n
            }
            Case::Early => {
                // The helper consumes one byte. Never give the client EOF to wait on.
                if self.sent >= 4096 {
                    return Err(ErrorKind::WouldBlock.into());
                }
                let n = buf.len().min(4096 - self.sent);
                buf[..n].fill(b'X');
                n
            }
            _ => 0,
        };
        self.sent += n;
        Ok(n)
    }

    fn write_output(&mut self, stream: OutputStream, bytes: &[u8]) -> io::Result<usize> {
        let sink = match stream {
            OutputStream::Stdout => &mut self.stdout,
            OutputStream::Stderr => &mut self.stderr,
        };
        let Case::Duplex(rekey) = self.case else {
            assert!(
                sink.small.len() + bytes.len() <= 64,
                "unexpected helper output"
            );
            sink.small.extend_from_slice(bytes);
            sink.received = sink.small.len();
            return Ok(bytes.len());
        };
        // Stall each consumer independently, then accept only a short prefix.
        if sink.received >= sink.stalls * 4 * WINDOW {
            sink.stalls += 1;
            return Err(ErrorKind::WouldBlock.into());
        }
        let n = bytes.len().min(1021);
        sink.short |= n < bytes.len();
        assert!(sink.received + n <= rekey.length());
        for (i, &b) in bytes[..n].iter().enumerate() {
            let pos = sink.received + i;
            let input = input_byte(pos);
            let expected = if stream == OutputStream::Stdout {
                input
            } else {
                !input
            };
            assert_eq!(b, expected, "{stream:?} byte {pos}");
        }
        sink.received += n;
        Ok(n)
    }

    fn take_rekey_request(&mut self) -> bool {
        if self.case != Case::Duplex(Rekey::Manual)
            || self.requested
            || self.stdout.received.min(self.stderr.received) < 4 * WINDOW
        {
            return false;
        }
        assert!((4 * WINDOW..Rekey::Manual.length()).contains(&self.sent));
        assert_eq!(self.events.lock().unwrap().len(), 3);
        self.requested = true;
        eprintln!(
            "10B.3 requesting rekey at stdin={} stdout={} stderr={}",
            self.sent, self.stdout.received, self.stderr.received
        );
        true
    }

    fn cancelled(&self) -> bool {
        false
    }
}

impl Streams {
    fn check_result(&self, result: Result<CommandOutcome, CommandError>) {
        let (status, stdout, stderr): (u32, &[u8], &[u8]) = match self.case {
            Case::LoginOnly => {
                assert!(matches!(result, Err(CommandError::OpenRefused(_))));
                assert!(self.stdout.small.is_empty() && self.stderr.small.is_empty());
                return;
            }
            Case::Binary => (0, b"\x00out\xff\r\n", b"\xfeerr\x00\n"),
            Case::Mismatch => (126, b"", b"command refused\n"),
            Case::Early => (37, b"early\x00", b"tail\xff"),
            Case::Duplex(_) => (0, b"", b""),
        };
        let outcome = result.unwrap_or_else(|error| {
            panic!(
                "{:?} failed after stdin={} stdout={} stderr={}: {error:?}",
                self.case, self.sent, self.stdout.received, self.stderr.received
            )
        });
        assert_eq!(outcome.exit, Some(ProcessExit::Status(status)));
        assert_eq!(outcome.success(), status == 0);
        assert_eq!(self.stdout.small, stdout);
        assert_eq!(self.stderr.small, stderr);
        if let Case::Duplex(rekey) = self.case {
            assert_eq!(self.requested, rekey == Rekey::Manual);
            assert_eq!(self.sent, rekey.length());
            for sink in [&self.stdout, &self.stderr] {
                assert_eq!(sink.received, rekey.length());
                assert!(sink.stalls > 1 && sink.short);
            }
            eprintln!(
                "10B.3 {rekey:?} duplex stdin={} stdout={} stderr={} stalls={}/{}",
                self.sent,
                self.stdout.received,
                self.stderr.received,
                self.stdout.stalls,
                self.stderr.stalls
            );
        }
    }

    fn check_events(&self, kex: ServerKex) {
        let kex = Selection::Kex(match kex {
            ServerKex::ClassicalOnly => KexMethod::Curve25519,
            ServerKex::HybridOnly => KexMethod::MlKem768X25519,
        });
        let event = |selection, rekey| UseEvent {
            selection,
            rekey,
            finding: (selection != kex).then_some(DeprecatedUse(selection)),
        };
        let host = Selection::Host(ED);
        let mut expected = vec![
            event(kex, None),
            event(host, None),
            event(Selection::User(ED), None),
        ];
        if matches!(self.case, Case::Duplex(_)) {
            expected.extend([event(kex, Some(1)), event(host, Some(1))]);
        }
        assert_eq!(*self.events.lock().unwrap(), expected);
    }
}

#[test]
fn checked_exec_with_stock_openssh() {
    // Pin the profile required by each stock job. No retry with a different KEX.
    let kex = if std::env::var_os("TATAMI_REQUIRE_OPENSSH_HYBRID").is_some() {
        ServerKex::HybridOnly
    } else {
        ServerKex::ClassicalOnly
    };
    for case in [
        Case::Binary,
        Case::Mismatch,
        Case::Duplex(Rekey::Manual),
        Case::Duplex(Rekey::Automatic),
        Case::Duplex(Rekey::Peer),
        Case::Early,
        Case::LoginOnly,
    ] {
        let fixture = if case == Case::LoginOnly {
            RunningFixture::setup("10B.3 login only", kex)
        } else {
            RunningFixture::start(
                "10B.3 command",
                kex,
                KeyAlgorithm::Ed25519,
                KeyAlgorithm::Ed25519,
                true,
                Sessions::FixedCommand {
                    rekey_limit: (case == Case::Duplex(Rekey::Peer)).then_some(REKEY_BYTES),
                },
            )
        };
        let Some(fx) = fixture else { return };
        let mut io = Streams {
            case,
            sent: 0,
            stdout: Sink::default(),
            stderr: Sink::default(),
            requested: false,
            events: Arc::default(),
        };
        let client = login(&fx, &io);
        let result = client.exec(
            case.command(),
            &mut io,
            Instant::now() + Duration::from_secs(45),
        );
        io.check_result(result);
        io.check_events(kex);
        if let Case::Duplex(rekey) = case {
            fx.sshd.assert_command_rekey(rekey == Rekey::Peer);
        }
        assert_single_auth_log(&fx, "Accepted");
        let starts = if case == Case::LoginOnly { 0 } else { 1 };
        if starts == 1 {
            let (forced, _) = fx.sshd.wait_for_log(
                "Starting session: forced-command (key-option)",
                Duration::from_secs(5),
            );
            assert!(forced, "{case:?}: expected forced key helper");
        }
        assert_eq!(
            fx.sshd.log_text().matches("Starting session:").count(),
            starts
        );
        eprintln!("10B.3 {case:?}: authentications=1 starts={starts}");
    }
    eprintln!("10B.3 CHECKED EXEC OK");
}
