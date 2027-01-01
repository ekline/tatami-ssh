//! Round 9E.3 A, offline: the identification exchange alone, with no QUIC.
//! Outcomes must not depend on how bytes were split.

use std::time::Duration;

use tatami_ssh_quic::bootstrap::{DEFAULT_TIMEOUT, Exchange, Failure, MAX_SUFFIX, Role, Transport};
use tatami_ssh_quic::profile::{Credential, MAX_IDENTIFICATION, Profile};

const OURS: &[u8] = b"SSH-2.0-ours";
const PEER: &[u8] = b"SSH-2.0-peer  two  spaces ";
/// RFC 8032 §7.1 TEST 1 public key. Decoding requires a real curve point.
const PUBLIC_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
/// SERVICE_REQUEST record. Only ever carried as uninterpreted bytes here.
const REQUEST: &[u8] = b"\0\0\0\x11\x05\0\0\0\x0cssh-userauth";

fn blob() -> Vec<u8> {
    let mut blob = [0; 51];
    let n = tatami_ssh_keys::blob::encode_ed25519_blob(&PUBLIC_KEY, &mut blob).unwrap();
    blob[..n].to_vec()
}

fn transport() -> Transport {
    Transport {
        finished_verified: true,
        server_trusted: true,
        alpn: Profile::RpkV0.alpn().to_vec(),
        credential: Credential::RawPublicKey,
        server_key: blob(),
    }
}

fn exchange(role: Role) -> Exchange {
    Exchange::new(
        Profile::RpkV0,
        role,
        transport(),
        OURS,
        Duration::ZERO,
        DEFAULT_TIMEOUT,
        None,
    )
    .unwrap()
}

fn record(payload: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

/// Feeds `input` in pieces chosen by `next`, stopping at the first failure or
/// when nothing more is taken. Returns the failure and bytes taken.
fn feed(
    x: &mut Exchange,
    input: &[u8],
    mut next: impl FnMut() -> usize,
) -> (Option<Failure>, usize) {
    let mut at = 0;
    while at < input.len() && x.room() > 0 {
        let end = (at + next().max(1)).min(input.len());
        match x.receive(&input[at..end]) {
            Ok(n) => at += n,
            Err(e) => return (Some(e), at),
        }
    }
    (None, at)
}

fn write_all(x: &mut Exchange) {
    while !x.output().is_empty() {
        x.wrote(1); // Shortest possible writes.
    }
}

#[test]
fn every_split_gives_the_same_inputs_and_leaves_the_suffix_alone() {
    let mut input = record(PEER);
    input.extend_from_slice(REQUEST);
    for role in [Role::Client, Role::Server] {
        for cut in 0..=input.len() {
            let mut x = exchange(role);
            for part in [&input[..cut], &input[cut..]] {
                assert_eq!(x.receive(part), Ok(part.len()));
            }
            write_all(&mut x);
            let ready = x.binding_inputs().unwrap().expect("ready");
            let (client, server) = match role {
                Role::Client => (OURS, PEER),
                Role::Server => (PEER, OURS),
            };
            assert_eq!((&ready.client[..], &ready.server[..]), (client, server));
            assert_eq!(ready.server_key, blob());
            assert_eq!(x.suffix(), REQUEST);
        }
        let mut x = exchange(role);
        assert_eq!(feed(&mut x, &input, || 1), (None, input.len()));
        assert_eq!(x.suffix(), REQUEST);
    }
}

#[test]
fn output_order_and_short_writes() {
    let mut client = exchange(Role::Client);
    assert_eq!(client.output(), record(OURS));
    client.wrote(5);
    assert_eq!(client.output(), &record(OURS)[5..]);

    // The server says nothing until the client is valid, then at once.
    let mut server = exchange(Role::Server);
    let input = record(PEER);
    let (last, head) = input.split_last().unwrap();
    server.receive(head).unwrap();
    assert!(server.output().is_empty());
    server.receive(&[*last]).unwrap();
    assert_eq!(server.output(), record(OURS));
    // Validated input alone is not ready: our record is not out yet.
    assert_eq!(server.binding_inputs(), Ok(None));
    write_all(&mut server);
    assert!(server.binding_inputs().unwrap().is_some());

    write_all(&mut client);
    assert_eq!(client.binding_inputs(), Ok(None));
}

#[test]
fn lengths_are_checked_before_the_body() {
    for bad in [0, 254, 255, 65_536, u32::MAX] {
        let mut x = exchange(Role::Server);
        assert_eq!(x.receive(&bad.to_be_bytes()), Err(Failure::Length));
        assert_eq!((x.room(), x.output().len()), (0, 0));
        assert_eq!(x.binding_inputs(), Err(Failure::Length));
    }
    let mut longest = b"SSH-2.0-x ".to_vec();
    longest.resize(MAX_IDENTIFICATION, b'c');
    let mut x = exchange(Role::Server);
    assert_eq!(x.receive(&record(&longest)), Ok(257));
    write_all(&mut x);
    assert_eq!(x.binding_inputs().unwrap().unwrap().client, longest);
    // One byte is a legal length and an illegal identification.
    assert_eq!(
        exchange(Role::Server).receive(&record(b"S")),
        Err(Failure::Syntax)
    );
}

#[test]
fn content_is_strict_and_preserved() {
    for (bad, why) in [
        (&b"SSH-1.99-x"[..], Failure::Version),
        (b"SSH-1.5-x", Failure::Version),
        (b"SSH-2.00-x", Failure::Version),
        (b"SSH-2.0-x\r\n", Failure::Syntax),
        (b"SSH-2.0-x y\n", Failure::Syntax),
        (b"SSH-2.0-x\0", Failure::Syntax),
        (b"SSH-2.0-", Failure::Syntax),
        (b"ssh-2.0-x", Failure::Syntax),
        (b"banner", Failure::Syntax),
    ] {
        let input = record(bad);
        for size in [1, 3, input.len()] {
            let mut x = exchange(Role::Server);
            assert_eq!(feed(&mut x, &input, || size).0, Some(why), "{bad:?}");
        }
    }
    for good in [&b"SSH-2.0-x"[..], b"SSH-2.0-x ", b"SSH-2.0-x  a \xff"] {
        let mut x = exchange(Role::Server);
        x.receive(&record(good)).unwrap();
        write_all(&mut x);
        assert_eq!(x.binding_inputs().unwrap().unwrap().client, good);
    }
}

#[test]
fn unmet_preconditions_never_start() {
    let start = |t: Transport, profile, ours: &[u8]| {
        Exchange::new(
            profile,
            Role::Client,
            t,
            ours,
            Duration::ZERO,
            DEFAULT_TIMEOUT,
            None,
        )
        .map(|_| ())
    };
    let changes: [fn(&mut Transport); 6] = [
        |t| t.finished_verified = false,
        |t| t.server_trusted = false,
        |t| t.alpn = b"tatami-diag/0".to_vec(),
        |t| t.credential = Credential::X509,
        |t| t.server_key.push(0),
        |t| t.server_key.clear(),
    ];
    for change in changes {
        let mut t = transport();
        change(&mut t);
        assert!(matches!(
            start(t, Profile::RpkV0, OURS),
            Err(Failure::Precondition(_))
        ));
    }
    assert!(matches!(
        start(transport(), Profile::PkixTrial, OURS),
        Err(Failure::Precondition(_))
    ));
    for bad in [&b""[..], b"SSH-2.0-x\r\n", b"SSH-1.99-x", &[b'S'; 254]] {
        assert_eq!(
            start(transport(), Profile::RpkV0, bad),
            Err(Failure::LocalIdentification)
        );
    }
    assert_eq!(start(transport(), Profile::RpkV0, OURS), Ok(()));
}

#[test]
fn suffix_is_bounded_and_dropped_on_failure() {
    let mut input = record(PEER);
    let ident = input.len();
    input.resize(ident + 4 * MAX_SUFFIX, 0xaa);
    let mut x = exchange(Role::Server);
    assert_eq!(x.receive(&input), Ok(ident + MAX_SUFFIX));
    assert_eq!((x.room(), x.suffix().len()), (0, MAX_SUFFIX));
    assert_eq!(x.receive(&input), Ok(0));
    assert_eq!(x.fail(Failure::Lost), Failure::Lost);
    assert!(x.suffix().is_empty() && x.output().is_empty());
    // The first failure is the one reported.
    assert_eq!(x.received_fin(), Failure::Lost);
    assert_eq!(x.receive(b"x"), Err(Failure::Lost));
}

#[test]
fn end_of_stream_is_always_terminal() {
    let input = record(PEER);
    for cut in 0..=input.len() {
        let mut x = exchange(Role::Server);
        x.receive(&input[..cut]).unwrap();
        let expected = if cut == 0 || cut == input.len() {
            Failure::Finished
        } else {
            Failure::Truncated
        };
        assert_eq!(x.received_fin(), expected, "after {cut}");
        assert_eq!(x.binding_inputs(), Err(expected));
    }
}

#[test]
fn one_absolute_deadline() {
    let s = Duration::from_secs;
    let new = |timeout, caller| {
        Exchange::new(
            Profile::RpkV0,
            Role::Server,
            transport(),
            OURS,
            s(3),
            timeout,
            caller,
        )
        .unwrap()
    };
    assert_eq!(new(s(10), None).deadline(), s(13));
    assert_eq!(new(s(10), Some(s(60))).deadline(), s(13));
    assert_eq!(new(s(10), Some(s(5))).deadline(), s(5));
    assert_eq!(new(Duration::MAX, None).deadline(), Duration::MAX);

    let mut x = new(s(10), None);
    for (i, b) in record(PEER).into_iter().take(9).enumerate() {
        x.check_time(s(4 + i as u64)).unwrap();
        x.receive(&[b]).unwrap();
        assert_eq!(x.deadline(), s(13));
    }
    assert_eq!(x.check_time(s(13)), Err(Failure::Deadline));
    assert_eq!(x.receive(b"-"), Err(Failure::Deadline));
}

/// Bounded property check: mutated records, random splits, one-shot oracle.
#[test]
fn random_splits_match_a_single_read() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    let mut ready = 0;
    for _ in 0..20_000 {
        let mut input = record(PEER);
        input.extend_from_slice(REQUEST);
        for _ in 0..random() % 3 {
            let at = random() % input.len();
            input[at] = random() as u8;
        }
        input.truncate(1 + random() % input.len());
        let run = |next: &mut dyn FnMut() -> usize| {
            let mut x = exchange(Role::Server);
            let failure = feed(&mut x, &input, next).0;
            if failure.is_none() {
                write_all(&mut x);
            }
            (failure, x.binding_inputs(), x.suffix().to_vec())
        };
        let whole = run(&mut || input.len());
        assert_eq!(run(&mut || 1 + random() % 9), whole);
        ready += usize::from(matches!(whole.1, Ok(Some(_))));
    }
    assert!(ready > 1_000, "only {ready} accepted inputs");
}
