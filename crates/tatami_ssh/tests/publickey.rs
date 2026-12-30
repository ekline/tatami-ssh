//! Scripted RFC 4252 §7 exchange using only the public facade. The fixed
//! answers were generated independently of Tatami and checked with OpenSSL.

#![cfg(feature = "kex")]

use tatami_ssh::auth::keys::{SignatureScheme, blob};
use tatami_ssh::auth::{
    Error, Event, MAX_REQUEST_LEN, PublicKeyAttempt, SessionOrigin, SignerReply, SigningRequest,
};

const USER_KEY: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
const QUERY: &str = concat!(
    "3200000004746573740000000e7373682d636f6e6e656374696f6e0000000970",
    "75626c69636b6579000000000b7373682d65643235353139000000330000000b",
    "7373682d65643235353139000000202152f8d19b791d24453242e15f2eab6cb7",
    "cffa7b6a5ed30097960e069881db12",
);
const PK_OK: &str = concat!(
    "3c0000000b7373682d65643235353139000000330000000b7373682d65643235",
    "353139000000202152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097",
    "960e069881db12",
);
const INPUT: &str = concat!(
    "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b",
    "1c1d1e1f3200000004746573740000000e7373682d636f6e6e656374696f6e00",
    "0000097075626c69636b6579010000000b7373682d6564323535313900000033",
    "0000000b7373682d65643235353139000000202152f8d19b791d24453242e15f",
    "2eab6cb7cffa7b6a5ed30097960e069881db12",
);
const SIGNED: &str = concat!(
    "3200000004746573740000000e7373682d636f6e6e656374696f6e0000000970",
    "75626c69636b6579010000000b7373682d65643235353139000000330000000b",
    "7373682d65643235353139000000202152f8d19b791d24453242e15f2eab6cb7",
    "cffa7b6a5ed30097960e069881db12000000530000000b7373682d6564323535",
    "3139000000406a1d75a637bf5ba5f99678fe04a13c45919bb7b5ea545e8ef70f",
    "668a10148dcece5042f799fa109db1023febe620a84f158f236c4cece207a9f4",
    "8d39f3126d03",
);

fn hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn session_id() -> [u8; 32] {
    std::array::from_fn(|i| i as u8)
}

fn pending(id: &[u8]) -> (PublicKeyAttempt, SigningRequest) {
    let mut key = [0; blob::ED25519_BLOB_LEN];
    blob::encode_ed25519_blob(&hex(USER_KEY), &mut key).unwrap();
    let mut attempt =
        PublicKeyAttempt::new(SessionOrigin::TcpExchangeHash, id, "test", &key).unwrap();
    let mut out = [0; 111];
    assert!(attempt.poll_output(&mut out[..110]).is_err());
    assert_eq!(attempt.poll_output(&mut out), Ok(Some(111)));
    assert!(out == hex(QUERY), "unsigned payload differs");
    assert_eq!(attempt.poll_output(&mut out), Ok(None));
    let Event::Sign(request) = attempt.receive(&hex::<71>(PK_OK)).unwrap() else {
        panic!("expected signing request");
    };
    assert_eq!(request.origin(), SessionOrigin::TcpExchangeHash);
    assert_eq!(request.scheme(), SignatureScheme::Ed25519);
    assert_eq!(request.key_blob(), key);
    assert!(!attempt.is_authenticated());
    (attempt, request)
}

fn signature() -> [u8; 83] {
    hex::<198>(SIGNED)[115..].try_into().unwrap()
}

fn signed_attempt() -> PublicKeyAttempt {
    let (mut attempt, request) = pending(&session_id());
    assert!(
        request.input() == hex::<147>(INPUT),
        "signing input differs"
    );
    let mut out = [0; 198];
    for _ in 0..2 {
        assert_eq!(attempt.poll_output(&mut out), Ok(None));
        let Event::Banner(banner) = attempt
            .receive(b"\x35\0\0\0\x02\x1b\xff\0\0\0\x02en")
            .unwrap()
        else {
            panic!("expected banner");
        };
        assert!(banner.message == b"\x1b\xff" && banner.language_tag == b"en");
    }
    attempt
        .complete_signing(request, SignerReply::Signature(&signature()))
        .unwrap();
    assert!(attempt.poll_output(&mut out[..197]).is_err());
    assert_eq!(attempt.poll_output(&mut out), Ok(Some(198)));
    assert!(out == hex(SIGNED), "signed payload differs");
    assert_eq!(attempt.poll_output(&mut out), Ok(None));
    assert!(!attempt.is_authenticated());
    attempt
}

#[test]
fn exact_exchange_authenticates_only_after_signed_success() {
    let mut attempt = signed_attempt();
    assert!(matches!(attempt.receive(&[0x34]), Ok(Event::Authenticated)));
    assert!(attempt.is_authenticated() && attempt.is_finished());
    assert!(matches!(attempt.receive(&[0x34]), Err(Error::Finished)));
    assert_eq!(attempt.cancel(), Err(Error::Finished));
}

#[test]
fn rejection_and_partial_success_end_the_attempt_without_login() {
    for partial in [false, true] {
        let mut attempt = signed_attempt();
        let mut reply = *b"\x33\0\0\0\x08password\0";
        reply[13] = u8::from(partial);
        let failure = match attempt.receive(&reply).unwrap() {
            Event::Rejected(f) if !partial => f,
            Event::FurtherAuthentication(f) if partial => f,
            _ => panic!("wrong failure outcome"),
        };
        assert_eq!(failure.partial_success, partial);
        assert_eq!(failure.methods.as_str(), "password");
        assert!(matches!(attempt.receive(&[0x34]), Err(Error::Finished)));
        assert_eq!(attempt.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));
        assert!(attempt.is_finished() && !attempt.is_authenticated());
    }
}

#[test]
fn success_with_a_tail_is_not_login() {
    let mut attempt = signed_attempt();
    assert!(matches!(
        attempt.receive(&[0x34, 0]),
        Err(Error::MalformedReply(_))
    ));
    assert!(attempt.is_finished() && !attempt.is_authenticated());
}

#[test]
fn signature_for_another_session_never_reaches_the_wire() {
    let mut id = session_id();
    id[0] ^= 1;
    let (mut attempt, request) = pending(&id);
    assert_eq!(
        attempt.complete_signing(request, SignerReply::Signature(&signature())),
        Err(Error::InvalidSignature)
    );
    assert!(attempt.is_finished() && !attempt.is_authenticated());
    assert_eq!(attempt.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));
}

#[test]
fn identical_inputs_do_not_make_handles_interchangeable() {
    let (mut a, first) = pending(&session_id());
    let (mut b, second) = pending(&session_id());
    let signature = signature();
    assert_eq!(
        a.complete_signing(second, SignerReply::Signature(&signature)),
        Err(Error::StaleSigningRequest)
    );
    assert_eq!(a.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));
    b.cancel().unwrap();
    a.complete_signing(first, SignerReply::Signature(&signature))
        .unwrap();
    assert_eq!(a.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(Some(198)));
    assert_eq!(a.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));
}

#[test]
fn cancellation_invalidates_a_real_signature_before_and_after_verification() {
    let (mut attempt, request) = pending(&session_id());
    attempt.cancel().unwrap();
    assert_eq!(
        attempt.complete_signing(request, SignerReply::Signature(&signature())),
        Err(Error::StaleSigningRequest)
    );
    assert_eq!(attempt.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));
    assert!(matches!(attempt.receive(&[0x34]), Err(Error::Finished)));

    let (mut attempt, request) = pending(&session_id());
    attempt
        .complete_signing(request, SignerReply::Signature(&signature()))
        .unwrap();
    attempt.cancel().unwrap();
    assert_eq!(attempt.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));
}

#[cfg(all(unix, feature = "std"))]
mod unix_agent {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::DirBuilderExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use tatami_ssh::host::agent::{AgentError, AgentSource, IdentityList, UnixAgent};

    const BANNER: &[u8] = b"\x35\0\0\0\x05hello\0\0\0\x02en";

    fn push_ssh_string(dst: &mut Vec<u8>, bytes: &[u8]) {
        dst.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        dst.extend_from_slice(bytes);
    }

    fn key_blob() -> [u8; blob::ED25519_BLOB_LEN] {
        let mut key = [0u8; blob::ED25519_BLOB_LEN];
        blob::encode_ed25519_blob(&hex(USER_KEY), &mut key).unwrap();
        key
    }

    fn single_ed25519_answer(key: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&0x40u32.to_be_bytes());
        frame.push(0x0c);
        frame.extend_from_slice(&1u32.to_be_bytes());
        push_ssh_string(&mut frame, key);
        push_ssh_string(&mut frame, b"");
        assert_eq!(frame.len(), 68);
        assert_eq!(&frame[..5], &[0x00, 0x00, 0x00, 0x40, 0x0c]);
        frame
    }

    fn expected_sign_request(key: &[u8]) -> Vec<u8> {
        let input = hex::<147>(INPUT);
        let mut frame = Vec::new();
        frame.extend_from_slice(&0xd3u32.to_be_bytes());
        frame.push(0x0d);
        push_ssh_string(&mut frame, key);
        push_ssh_string(&mut frame, &input);
        frame.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(frame.len(), 215);
        assert_eq!(&frame[..5], &[0x00, 0x00, 0x00, 0xd3, 0x0d]);
        frame
    }

    fn sign_reply_frame(sig_blob: &[u8]) -> Vec<u8> {
        let body_len = u32::try_from(1 + 4 + sig_blob.len()).unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&body_len.to_be_bytes());
        frame.push(0x0e);
        push_ssh_string(&mut frame, sig_blob);
        frame
    }

    #[test]
    fn lists_identity_waits_for_pk_ok_and_completes_exact_exchange() {
        let key = key_blob();
        let expected_req = expected_sign_request(&key);
        let sig_blob = signature();
        let sig_frame = sign_reply_frame(&sig_blob);
        assert_eq!(sig_frame.len(), 92);
        assert_eq!(&sig_frame[..5], &[0x00, 0x00, 0x00, 0x58, 0x0e]);

        let (client_sock, mut peer_sock) = UnixStream::pair().unwrap();
        let wait = Duration::from_secs(2);
        let (query_tx, query_rx) = mpsc::channel();
        let (checked_tx, checked_rx) = mpsc::channel();

        let peer = std::thread::spawn(move || {
            peer_sock.set_read_timeout(Some(wait)).unwrap();
            peer_sock.set_write_timeout(Some(wait)).unwrap();
            let mut req = [0u8; 5];
            peer_sock.read_exact(&mut req).unwrap();
            assert_eq!(req, [0x00, 0x00, 0x00, 0x01, 0x0b]);
            peer_sock.write_all(&single_ed25519_answer(&key)).unwrap();

            // Wait until the client has emitted the unsigned query; assert no
            // signing request arrived before PK_OK.
            query_rx.recv_timeout(wait).unwrap();
            peer_sock.set_nonblocking(true).unwrap();
            let mut probe = [0u8; 1];
            assert!(
                matches!(peer_sock.read(&mut probe), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                "agent received data before PK_OK"
            );
            peer_sock.set_nonblocking(false).unwrap();
            checked_tx.send(()).unwrap();

            let mut got = vec![0u8; expected_req.len()];
            peer_sock.read_exact(&mut got).unwrap();
            assert!(got == expected_req, "agent sign request bytes differ");
            // Fragment the reply across header and body.
            peer_sock.write_all(&sig_frame[..2]).unwrap();
            peer_sock.write_all(&sig_frame[2..10]).unwrap();
            peer_sock.write_all(&sig_frame[10..]).unwrap();
        });

        let mut agent = UnixAgent::from_stream(client_sock);
        let list = agent
            .list_identities(Instant::now() + Duration::from_secs(2))
            .unwrap();
        let IdentityList::Supported { identities, total } = list else {
            panic!("expected supported Ed25519 identity");
        };
        assert_eq!(total, 1);
        assert_eq!(identities.len(), 1);
        assert_eq!(identities[0].key_blob(), &key);

        let mut attempt = PublicKeyAttempt::new(
            SessionOrigin::TcpExchangeHash,
            &session_id(),
            "test",
            identities[0].key_blob(),
        )
        .unwrap();
        let mut out = [0u8; MAX_REQUEST_LEN];
        let n = attempt.poll_output(&mut out).unwrap().unwrap();
        assert_eq!(n, 111);
        assert!(&out[..n] == hex::<111>(QUERY).as_slice());
        query_tx.send(()).unwrap();
        // Keep PK_OK pending until the peer has checked the socket.
        checked_rx.recv_timeout(wait).unwrap();

        let Event::Sign(request) = attempt.receive(&hex::<71>(PK_OK)).unwrap() else {
            panic!("expected signing request");
        };
        let sig = agent
            .sign(&request, Instant::now() + Duration::from_secs(2))
            .unwrap();
        peer.join().unwrap();

        attempt
            .complete_signing(request, SignerReply::Signature(sig.as_bytes()))
            .unwrap();
        let n = attempt.poll_output(&mut out).unwrap().unwrap();
        assert_eq!(n, 198);
        assert!(&out[..n] == hex::<198>(SIGNED).as_slice());
        assert_eq!(attempt.poll_output(&mut out), Ok(None));
        assert!(!attempt.is_authenticated());
        assert!(matches!(attempt.receive(&[0x34]), Ok(Event::Authenticated)));
        assert!(attempt.is_authenticated());
    }

    #[test]
    fn mixed_list_with_unsupported_key_still_selects_later_ed25519() {
        let key = key_blob();
        let mut rsa_blob = Vec::new();
        push_ssh_string(&mut rsa_blob, b"ssh-rsa");
        push_ssh_string(&mut rsa_blob, b"\x01\x00\x01");
        let mut body = vec![0x0c, 0, 0, 0, 2];
        push_ssh_string(&mut body, &rsa_blob);
        push_ssh_string(&mut body, b"rsa-comment");
        push_ssh_string(&mut body, &key);
        push_ssh_string(&mut body, b"ed-comment");
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(&body);

        let (client_sock, mut peer_sock) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let mut req = [0u8; 5];
            peer_sock.read_exact(&mut req).unwrap();
            peer_sock.write_all(&frame).unwrap();
        });
        let mut agent = UnixAgent::from_stream(client_sock);
        let list = agent
            .list_identities(Instant::now() + Duration::from_secs(2))
            .unwrap();
        peer.join().unwrap();
        assert_eq!(list.total(), 2);
        assert_eq!(list.identities().len(), 1);
        assert_eq!(list.identities()[0].key_blob(), &key);
    }

    #[test]
    fn agent_failure_wrong_scheme_and_invalid_signature_emit_no_signed_payload() {
        // 1. Agent failure (type 5) -> complete with SignerReply::Failed.
        let (mut attempt, request) = pending(&session_id());
        let (client_sock, mut peer_sock) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let mut buf = vec![0u8; 215];
            peer_sock.read_exact(&mut buf).unwrap();
            peer_sock
                .write_all(&[0x00, 0x00, 0x00, 0x01, 0x05])
                .unwrap();
        });
        let mut agent = UnixAgent::from_stream(client_sock);
        let err = agent
            .sign(&request, Instant::now() + Duration::from_secs(2))
            .unwrap_err();
        peer.join().unwrap();
        assert!(matches!(err, AgentError::AgentFailure));
        assert_eq!(
            attempt.complete_signing(request, SignerReply::Failed),
            Err(Error::SignerFailed)
        );
        assert_eq!(attempt.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));
        assert!(attempt.is_finished() && !attempt.is_authenticated());

        // 2. Wrong signature scheme in agent reply -> rejected by complete_signing.
        let mut wrong_scheme = signature();
        wrong_scheme[14] = b'8'; // "ssh-ed25518"
        let (mut attempt, request) = pending(&session_id());
        let (client_sock, mut peer_sock) = UnixStream::pair().unwrap();
        let reply = sign_reply_frame(&wrong_scheme);
        let peer = std::thread::spawn(move || {
            let mut buf = vec![0u8; 215];
            peer_sock.read_exact(&mut buf).unwrap();
            peer_sock.write_all(&reply).unwrap();
        });
        let mut agent = UnixAgent::from_stream(client_sock);
        let sig = agent
            .sign(&request, Instant::now() + Duration::from_secs(2))
            .unwrap();
        peer.join().unwrap();
        assert_eq!(
            attempt.complete_signing(request, SignerReply::Signature(sig.as_bytes())),
            Err(Error::MalformedSignature)
        );
        assert_eq!(attempt.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));

        // 3. Invalid Ed25519 signature bytes -> rejected by complete_signing.
        let mut bad_sig = signature();
        bad_sig[82] ^= 1;
        let (mut attempt, request) = pending(&session_id());
        let (client_sock, mut peer_sock) = UnixStream::pair().unwrap();
        let reply = sign_reply_frame(&bad_sig);
        let peer = std::thread::spawn(move || {
            let mut buf = vec![0u8; 215];
            peer_sock.read_exact(&mut buf).unwrap();
            peer_sock.write_all(&reply).unwrap();
        });
        let mut agent = UnixAgent::from_stream(client_sock);
        let sig = agent
            .sign(&request, Instant::now() + Duration::from_secs(2))
            .unwrap();
        peer.join().unwrap();
        assert_eq!(
            attempt.complete_signing(request, SignerReply::Signature(sig.as_bytes())),
            Err(Error::InvalidSignature)
        );
        assert_eq!(attempt.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));
    }

    #[test]
    fn worker_signing_allows_banners_and_cancellation_before_late_reply() {
        let sig_frame = sign_reply_frame(&signature());

        // (a) Main thread services banners while worker waits for confirmation,
        // then completes signing when the reply arrives.
        let (mut attempt, request) = pending(&session_id());
        let (client_sock, mut peer_sock) = UnixStream::pair().unwrap();
        let (seen_tx, seen_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let reply = sig_frame.clone();
        let peer = std::thread::spawn(move || {
            let mut buf = vec![0u8; 215];
            peer_sock.read_exact(&mut buf).unwrap();
            seen_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            peer_sock.write_all(&reply).unwrap();
        });
        let worker = std::thread::spawn(move || {
            let mut agent = UnixAgent::from_stream(client_sock);
            let res = agent.sign(&request, Instant::now() + Duration::from_secs(2));
            (request, res)
        });
        seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(attempt.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));
        assert!(matches!(attempt.receive(BANNER), Ok(Event::Banner(_))));
        release_tx.send(()).unwrap();
        let (request, sig) = worker.join().unwrap();
        peer.join().unwrap();
        attempt
            .complete_signing(request, SignerReply::Signature(sig.unwrap().as_bytes()))
            .unwrap();
        let mut out = [0u8; MAX_REQUEST_LEN];
        let n = attempt.poll_output(&mut out).unwrap().unwrap();
        assert_eq!(n, 198);
        assert!(&out[..n] == hex::<198>(SIGNED).as_slice());

        // (b) Main thread cancels while worker is waiting; late valid reply is
        // rejected as stale and emits no signed payload.
        let (mut attempt, request) = pending(&session_id());
        let (client_sock, mut peer_sock) = UnixStream::pair().unwrap();
        let (seen_tx, seen_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let peer = std::thread::spawn(move || {
            let mut buf = vec![0u8; 215];
            peer_sock.read_exact(&mut buf).unwrap();
            seen_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            peer_sock.write_all(&sig_frame).unwrap();
        });
        let worker = std::thread::spawn(move || {
            let mut agent = UnixAgent::from_stream(client_sock);
            let res = agent.sign(&request, Instant::now() + Duration::from_secs(2));
            (request, res)
        });
        seen_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        attempt.cancel().unwrap();
        release_tx.send(()).unwrap();
        let (request, sig) = worker.join().unwrap();
        peer.join().unwrap();
        assert_eq!(
            attempt.complete_signing(request, SignerReply::Signature(sig.unwrap().as_bytes())),
            Err(Error::StaleSigningRequest)
        );
        assert_eq!(attempt.poll_output(&mut out), Ok(None));
        assert!(matches!(attempt.receive(&[0x34]), Err(Error::Finished)));
    }

    #[test]
    fn connect_by_explicit_path_and_disabled_never_touch_operator_agent() {
        assert!(matches!(
            UnixAgent::connect(&AgentSource::Disabled),
            Err(AgentError::Disabled)
        ));

        // Only clean up paths created by this invocation, even after PID reuse.
        let pid = std::process::id();
        let dir = (0..64)
            .find_map(|n| {
                let path = std::env::temp_dir().join(format!("tatami-{pid}-{n}"));
                match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => Some(path),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => None,
                    Err(e) => panic!("cannot create agent test directory: {e}"),
                }
            })
            .expect("no unused agent test directory");
        let missing = dir.join("missing.sock");
        assert!(matches!(
            UnixAgent::connect(&AgentSource::SocketPath(missing)),
            Err(AgentError::Io(_))
        ));

        let sock_path = dir.join("agent.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let key = key_blob();
        let peer = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req = [0u8; 5];
            conn.read_exact(&mut req).unwrap();
            assert_eq!(req, [0x00, 0x00, 0x00, 0x01, 0x0b]);
            conn.write_all(&single_ed25519_answer(&key)).unwrap();
        });
        let source = AgentSource::SocketPath(sock_path.clone());
        let mut agent = UnixAgent::connect(&source).unwrap();
        let list = agent
            .list_identities(Instant::now() + Duration::from_secs(2))
            .unwrap();
        peer.join().unwrap();
        assert_eq!(list.identities().len(), 1);
        assert_eq!(list.identities()[0].key_blob(), &key);
        std::fs::remove_file(sock_path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
