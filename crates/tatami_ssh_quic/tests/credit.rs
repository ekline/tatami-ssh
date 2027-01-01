//! Round 9E.3 B: generic length-prefixed records under constrained stream and
//! connection credit. The ALPN is not a candidate profile and the payloads are
//! filler of realistic sizes, never service or authentication messages.
//!
//! The receiver reads bounded chunks into per-record storage, which is what
//! returns credit. A completed record is the only "effect".

#![cfg(feature = "quinn-backend")]

mod support;

use std::sync::Arc;
use std::time::Duration;

use tatami_ssh_quic::diag::inmem::Direction;
use tatami_ssh_quic::diag::quinn_proto::{Dir, StreamId, TransportConfig, VarInt, WriteError};
use tatami_ssh_quic::diag::routed::{Network, ReadEnd, Stop, read};
use tatami_ssh_quic::profile::Profile;
use tatami_ssh_quic::wire::{Writer, userauth::PublicKeyRequest};

use support::{Options, attempt, matching, transport};

const START: u32 = 4_096;
const LARGE: u32 = 1 << 20;
const READ: usize = 512;

/// Sizes from `docs/tatami-ssh-pqc-roadmap.md` (256-octet user name).
struct Scheme {
    name: &'static [u8],
    key: usize,
    signature: usize,
    query: usize,
    signed: usize,
}

const SCHEMES: [Scheme; 2] = [
    Scheme {
        name: b"ssh-mldsa44-ed25519",
        key: 1_371,
        signature: 2_511,
        query: 1_691,
        signed: 4_206,
    },
    Scheme {
        name: b"ssh-mldsa87-p384",
        key: 2_717,
        signature: 4_757,
        query: 3_034,
        signed: 7_795,
    },
];

impl Scheme {
    /// Payload sizes towards the server: identification, service, query and
    /// signed request; and back: identification, service, PK_OK, success.
    fn payloads(&self, direction: Direction) -> [usize; 4] {
        match direction {
            Direction::ToServer => [253, 17, self.query, self.signed],
            Direction::ToClient => [253, 17, 1 + 4 + self.name.len() + 4 + self.key, 1],
        }
    }
}

fn encode(s: &Scheme, signature: Option<usize>, sid: Option<usize>) -> usize {
    let (user, key) = ([b'u'; 256], vec![0; s.key]);
    let request = PublicKeyRequest {
        username: &user,
        service: b"ssh-connection",
        algorithm: s.name,
        key_blob: &key,
    };
    let mut out = vec![0; 16_384];
    match sid {
        Some(n) => {
            let mut w = Writer::new(&mut out);
            w.write_string(&vec![0; n]).unwrap();
            request.write_signed_prefix(&mut w).unwrap();
            w.position()
        }
        None => request
            .encode(&mut out, signature.map(|n| vec![0; n]).as_deref())
            .unwrap(),
    }
}

#[test]
fn record_sizes_match_the_request_encoder() {
    for (s, inputs) in SCHEMES.iter().zip([(1_727, 2_719), (3_070, 4_062)]) {
        assert_eq!(encode(s, None, None), s.query);
        assert_eq!(encode(s, Some(s.signature), None), s.signed);
        // Only what is signed grows with the identifier, never the request.
        assert_eq!(encode(s, None, Some(32)), inputs.0);
        assert_eq!(encode(s, None, Some(1_024)), inputs.1);
    }
    // P-384 integers vary: structural minimum, the draft's example, maximum.
    for signature in [4_661, 4_755, 4_757] {
        let n = encode(&SCHEMES[1], Some(signature), None);
        assert_eq!(n, 7_795 - (4_757 - signature));
    }
}

/// What one transfer showed.
#[derive(Debug, Default)]
struct Measured {
    effects: Vec<usize>,
    /// Most bytes ever accepted by the sender and not yet read.
    peak_unread: usize,
    /// Most bytes ever held for one incomplete record.
    peak_partial: usize,
    /// The sender passed its initial credit while the last record was partial.
    credit_before_complete: bool,
    /// Writes that returned `Blocked`.
    blocked: usize,
}

struct Transfer {
    net: Network,
    direction: Direction,
    id: StreamId,
    payloads: Vec<usize>,
    pending: Vec<u8>,
    written: usize,
    total_read: usize,
    write_size: usize,
    initial: usize,
    header: Vec<u8>,
    body: Vec<u8>,
    m: Measured,
}

impl Transfer {
    fn new(
        direction: Direction,
        stream: u32,
        connection: u32,
        payloads: &[usize],
        write_size: usize,
    ) -> Self {
        let limited = |streams: u32, limit: bool| {
            transport(|t: &mut TransportConfig| {
                t.max_concurrent_bidi_streams(VarInt::from_u32(streams));
                if limit {
                    t.stream_receive_window(VarInt::from_u32(stream))
                        .receive_window(VarInt::from_u32(connection));
                }
            })
        };
        let up = direction == Direction::ToServer;
        let configs: (Arc<_>, Arc<_>) = (limited(0, !up), limited(1, up));
        let (mut client, mut server, _) = matching(Profile::RpkV0);
        client.alpn = vec![b"tatami-credit-test/0".to_vec()];
        server.alpn.clone_from(&client.alpn);
        let options = Options {
            client: configs.0,
            server: configs.1,
            ..Options::default()
        };
        let mut net = attempt(&client, &server, options).unwrap().net;
        net.handshake().unwrap();
        let id = net.client.conn().streams().open(Dir::Bi).unwrap();
        if !up {
            // Make the stream known to the server without using its credit.
            net.client.conn().send_stream(id).write(b"o").unwrap();
            net.run(None, |n| {
                n.server.conn().streams().accept(Dir::Bi).is_some()
            })
            .unwrap();
        }
        let mut pending = Vec::new();
        for (i, n) in payloads.iter().enumerate() {
            pending.extend_from_slice(&u32::try_from(*n).unwrap().to_be_bytes());
            pending.resize(pending.len() + n, i as u8 + 1);
        }
        Transfer {
            net,
            direction,
            id,
            payloads: payloads.to_vec(),
            pending,
            written: 0,
            total_read: 0,
            write_size,
            initial: stream.min(connection) as usize,
            header: Vec::new(),
            body: Vec::new(),
            m: Measured::default(),
        }
    }

    /// Runs until everything arrived or `deadline` passes. `read_budget` caps
    /// total bytes read across the run (`None` = unlimited, `Some(0)` = no
    /// reads, withholding credit).
    fn run_bounded(
        &mut self,
        deadline: Option<Duration>,
        mut read_budget: Option<usize>,
    ) -> Result<(), Stop> {
        let Transfer {
            net,
            direction,
            id,
            payloads,
            pending,
            written,
            total_read,
            write_size,
            initial,
            header,
            body,
            m,
        } = self;
        net.run(deadline, |n| {
            let (sender, receiver) = match direction {
                Direction::ToServer => (&mut n.client, &mut n.server),
                Direction::ToClient => (&mut n.server, &mut n.client),
            };
            while *written < pending.len() {
                let end = written.saturating_add(*write_size).min(pending.len());
                match sender
                    .conn()
                    .send_stream(*id)
                    .write(&pending[*written..end])
                {
                    Ok(k) => *written += k,
                    Err(WriteError::Blocked) => {
                        m.blocked += 1;
                        break;
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            m.peak_unread = m.peak_unread.max(*written - *total_read);
            loop {
                let allowed = read_budget.unwrap_or(usize::MAX);
                if allowed == 0 {
                    break;
                }
                // One bounded chunk, never past the current record or budget.
                let want = if header.len() < 4 {
                    4 - header.len()
                } else {
                    let len = u32::from_be_bytes(header[..].try_into().unwrap()) as usize;
                    // The state's own limit, far below the 65,536 ceiling.
                    assert_eq!(len, payloads[m.effects.len()]);
                    len - body.len()
                };
                let mut chunk = Vec::new();
                let end = read(
                    receiver.conn(),
                    *id,
                    want.min(READ).min(allowed),
                    &mut chunk,
                );
                assert_eq!(end, ReadEnd::Open);
                if chunk.is_empty() {
                    break;
                }
                if let Some(rem) = &mut read_budget {
                    *rem -= chunk.len();
                }
                *total_read += chunk.len();
                if header.len() < 4 {
                    header.extend_from_slice(&chunk);
                    continue;
                }
                body.extend_from_slice(&chunk);
                m.peak_partial = m.peak_partial.max(body.len());
                if chunk.len() == want {
                    let tag = m.effects.len() as u8 + 1;
                    assert!(body.iter().all(|b| *b == tag), "record corrupted");
                    m.effects.push(body.len());
                    header.clear();
                    body.clear();
                }
            }
            if !body.is_empty() && *written > *initial {
                m.credit_before_complete = true;
            }
            m.effects.len() == payloads.len()
        })
    }

    fn run(&mut self, deadline: Option<Duration>, reading: bool) -> Result<(), Stop> {
        self.run_bounded(deadline, (!reading).then_some(0))
    }

    /// (`MAX_DATA`, `MAX_STREAM_DATA`) received by the sender.
    fn grants(&mut self) -> (u64, u64) {
        let side = match self.direction {
            Direction::ToServer => &mut self.net.client,
            Direction::ToClient => &mut self.net.server,
        };
        let rx = side.conn().stats().frame_rx;
        (rx.max_data, rx.max_stream_data)
    }
}

#[test]
fn records_progress_under_either_limit() {
    for scheme in &SCHEMES {
        for direction in [Direction::ToServer, Direction::ToClient] {
            let payloads = scheme.payloads(direction);
            let total: usize = payloads.iter().map(|n| n + 4).sum();
            for (stream, connection) in [
                (START, START),
                (START, LARGE),
                (LARGE, START),
                (START, 700),
                (700, START),
                (64, 64),
            ] {
                let case = format!("{direction:?} {total} stream={stream} conn={connection}");
                let mut t = Transfer::new(direction, stream, connection, &payloads, usize::MAX);
                t.run(None, true)
                    .unwrap_or_else(|e| panic!("{case}: {e:?}"));
                assert_eq!(t.m.effects, payloads, "{case}");
                let limit = stream.min(connection) as usize;
                assert!(t.m.peak_unread <= limit, "{case}: {:?}", t.m);
                assert!(t.m.peak_partial <= *payloads.iter().max().unwrap());
                let (data, stream_data) = t.grants();
                if total > limit {
                    // More than the initial credit: only updates can explain
                    // completion, and every binding limit must advance.
                    assert!(t.m.blocked > 0, "{case}");
                    if stream <= connection {
                        assert!(stream_data > 0, "{case}: expected MAX_STREAM_DATA");
                    }
                    if connection <= stream {
                        assert!(data > 0, "{case}: expected MAX_DATA");
                    }
                } else {
                    assert_eq!(t.m.blocked, 0, "{case}");
                    assert_eq!((data, stream_data), (0, 0), "{case}");
                }
                if (stream, connection) == (START, START) {
                    let expected = match (direction, total) {
                        (Direction::ToServer, 6_183) => (1, 1),
                        (Direction::ToServer, 11_115) => (2, 2),
                        (Direction::ToClient, 1_686 | 3_029) => (0, 0),
                        other => panic!("unexpected 4096/4096 fixture row {other:?}"),
                    };
                    assert_eq!((data, stream_data), expected, "{case}");
                }
                if limit < scheme.signed && direction == Direction::ToServer {
                    assert!(t.m.credit_before_complete, "{case}: {:?}", t.m);
                }
                println!(
                    "{case}: MAX_DATA {data} MAX_STREAM_DATA {stream_data} blocked {} unread {} record {}",
                    t.m.blocked, t.m.peak_unread, t.m.peak_partial
                );
            }
        }
    }
}

#[test]
fn cumulative_sizes_against_the_proposed_startup_credit() {
    let total = |s: &Scheme, d| s.payloads(d).iter().map(|n| n + 4).sum::<usize>();
    let sums: Vec<_> = SCHEMES
        .iter()
        .map(|s| (total(s, Direction::ToServer), total(s, Direction::ToClient)))
        .collect();
    assert_eq!(sums, [(6_183, 1_686), (11_115, 3_029)]);
    // The signed record alone, with its prefix.
    assert_eq!(SCHEMES.map(|s| s.signed + 4), [4_210, 7_799]);
}

#[test]
fn small_writes_and_variable_signatures() {
    for signature in [4_661, 4_755, 4_757] {
        let signed = encode(&SCHEMES[1], Some(signature), None);
        let mut t = Transfer::new(Direction::ToServer, START, START, &[3_034, signed], 7);
        t.run(None, true).unwrap();
        assert_eq!(t.m.effects, [3_034, signed]);
    }
}

#[test]
fn delayed_credit_resumes_exactly_where_it_stopped() {
    for (stream, connection) in [(START, LARGE), (LARGE, START)] {
        let payloads = SCHEMES[1].payloads(Direction::ToServer);
        let mut t = Transfer::new(
            Direction::ToServer,
            stream,
            connection,
            &payloads,
            usize::MAX,
        );
        let end = t.net.elapsed() + Duration::from_secs(1);
        assert_eq!(t.run(Some(end), false), Err(Stop::Deadline));
        assert_eq!((t.written, t.total_read), (START as usize, 0));
        assert!(t.m.effects.is_empty(), "effect without reading");
        t.run(None, true).unwrap();
        assert_eq!(t.m.effects, payloads);
    }
}

#[test]
fn withheld_credit_ends_at_the_deadline_without_spinning() {
    // One record larger than the window, whose reader stops part-way.
    let mut t = Transfer::new(Direction::ToServer, START, START, &[7_795], usize::MAX);
    let sent_before = t.net.log.len();
    let deadline = t.net.elapsed() + Duration::from_secs(4);
    assert_eq!(t.run(Some(deadline), false), Err(Stop::Deadline));
    assert_eq!(t.net.elapsed(), deadline);
    assert_eq!(t.written, START as usize);
    assert!(t.m.effects.is_empty());
    let (attempts, datagrams) = (t.m.blocked, t.net.log.len() - sent_before);
    assert!(attempts < 50 && datagrams < 50, "{attempts} {datagrams}");
}

#[test]
fn partial_body_stall_has_no_early_effect_and_either_resumes_or_times_out() {
    for resume in [true, false] {
        // 7,795-byte payload (7,799 stream bytes) exceeds the 4,096 initial
        // window. Read 4 header bytes + 1,024 body bytes into the incomplete
        // record, then stop reading through a 1 s blocked interval.
        let mut t = Transfer::new(Direction::ToServer, START, START, &[7_795], usize::MAX);
        let prefix = 4 + 1_024;
        let pause_end = t.net.elapsed() + Duration::from_secs(1);
        assert_eq!(
            t.run_bounded(Some(pause_end), Some(prefix)),
            Err(Stop::Deadline)
        );
        assert_eq!(t.total_read, prefix);
        assert_eq!((t.header.len(), t.body.len()), (4, 1_024));
        assert!(t.m.effects.is_empty(), "incomplete record triggered effect");
        // Reading 1,028 bytes replenished credit once, allowing the sender past
        // 4,096 up to 5,124 before blocking again with <= 4,096 bytes unread.
        assert_eq!(t.written, START as usize + prefix);
        assert_eq!(t.grants(), (1, 1));
        assert!(t.m.blocked > 0);
        assert!(t.m.peak_unread <= START as usize);
        assert_eq!(t.m.peak_partial, 1_024);

        // Hold reading stopped across an extra blocked interval.
        let stall_end = t.net.elapsed() + Duration::from_secs(1);
        let log_before = t.net.log.len();
        let blocked_before = t.m.blocked;
        assert_eq!(t.run(Some(stall_end), false), Err(Stop::Deadline));
        assert!(t.m.effects.is_empty());
        assert_eq!(t.body.len(), 1_024);

        if resume {
            t.run(None, true).unwrap();
            assert_eq!(t.m.effects, [7_795]);
            assert!(t.header.is_empty() && t.body.is_empty());
            assert!(t.m.peak_unread <= START as usize);
            assert_eq!(t.m.peak_partial, 7_795);
        } else {
            let deadline = t.net.elapsed() + Duration::from_secs(2);
            assert_eq!(t.run(Some(deadline), false), Err(Stop::Deadline));
            assert_eq!(t.net.elapsed(), deadline);
            assert!(t.m.effects.is_empty());
            assert_eq!(t.body.len(), 1_024);
            let attempts = t.m.blocked - blocked_before;
            let datagrams = t.net.log.len() - log_before;
            assert!(attempts < 50 && datagrams < 50, "{attempts} {datagrams}");
        }
    }
}
