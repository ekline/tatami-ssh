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
