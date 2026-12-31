use crate::wire::{Reader, msg};
use crate::*;

mod composite;

// RFC 8032 §7.1 TEST 1 public key, echoed in a public-key acknowledgement.
const OK: &[u8; 71] = b"\x3c\0\0\0\x0bssh-ed25519\0\0\0\x33\0\0\0\x0bssh-ed25519\0\0\0\x20\
    \xd7\x5a\x98\x01\x82\xb1\x0a\xb7\xd5\x4b\xfe\xd3\xc9\x64\x07\x3a\
    \x0e\xe1\x72\xf3\xda\xa6\x23\x25\xaf\x02\x1a\x68\xf7\x07\x51\x1a";
const ORIGIN: SessionOrigin = SessionOrigin::TcpExchangeHash;
const BANNER: &[u8] = b"\x35\0\0\0\x01!\0\0\0\0";

fn attempt() -> PublicKeyAttempt {
    PublicKeyAttempt::new(ORIGIN, b"original id", "user", &OK[20..]).unwrap()
}

fn queried() -> PublicKeyAttempt {
    let mut a = attempt();
    assert!(matches!(
        a.poll_output(&mut [0; MAX_REQUEST_LEN]),
        Ok(Some(_))
    ));
    a
}

fn signing() -> (PublicKeyAttempt, SigningRequest) {
    let mut a = queried();
    let Event::Sign(request) = a.receive(OK).unwrap() else {
        panic!("expected one signing request");
    };
    (a, request)
}

fn assert_stopped(a: &mut PublicKeyAttempt) {
    assert!(a.is_finished() && !a.is_authenticated());
    assert_eq!(a.poll_output(&mut [0; MAX_REQUEST_LEN]), Ok(None));
    assert!(matches!(
        a.receive(&[msg::USERAUTH_SUCCESS]),
        Err(Error::Finished)
    ));
    assert!(!a.is_authenticated());
}

#[test]
fn bounds_and_user_key_validation_precede_the_query() {
    let key = &OK[20..];
    for id in [&[][..], &[0; MAX_SESSION_ID_LEN + 1]] {
        assert!(matches!(
            PublicKeyAttempt::new(ORIGIN, id, "user", key),
            Err(Error::InvalidSessionId)
        ));
    }
    let oversized = "é".repeat(MAX_USERNAME_LEN / 2 + 1);
    assert!(matches!(
        PublicKeyAttempt::new(ORIGIN, b"id", &oversized, key),
        Err(Error::UsernameTooLong)
    ));
    let mut wrong_algorithm = *OK;
    wrong_algorithm[24] ^= 1;
    let mut bad_length = *OK;
    bad_length[38] = 31;
    for invalid in [&key[..50], &wrong_algorithm[20..], &bad_length[20..]] {
        assert!(matches!(
            PublicKeyAttempt::new(ORIGIN, b"id", "user", invalid),
            Err(Error::InvalidUserKey)
        ));
    }
}

#[test]
fn non_32_byte_original_identifier_and_utf8_username_are_preserved() {
    let mut id = [0xa5; MAX_SESSION_ID_LEN];
    let user = "é".repeat(MAX_USERNAME_LEN / 2);
    let mut a = PublicKeyAttempt::new(ORIGIN, &id, &user, &OK[20..]).unwrap();
    id.fill(0); // The driver no longer needs its original buffer.
    a.poll_output(&mut [0; MAX_REQUEST_LEN]).unwrap().unwrap();
    let Event::Sign(request) = a.receive(OK).unwrap() else {
        panic!("expected signing request");
    };
    let mut r = Reader::new(request.input());
    assert!(r.read_string().unwrap() == [0xa5; MAX_SESSION_ID_LEN]);
    assert_eq!(r.read_u8().unwrap(), msg::USERAUTH_REQUEST);
    assert!(r.read_string().unwrap() == user.as_bytes());
}

#[test]
fn only_the_exact_acknowledgement_can_request_signing() {
    for index in [5, 70] {
        let mut changed = *OK;
        changed[index] ^= 1;
        let mut a = queried();
        assert!(matches!(a.receive(&changed), Err(Error::MismatchedKey)));
        assert_stopped(&mut a);
    }
    let mut a = queried();
    assert!(matches!(
        a.receive(&OK[..70]),
        Err(Error::MalformedReply(_))
    ));
    assert_stopped(&mut a);
}

#[test]
fn premature_success_and_duplicate_ack_terminate_the_attempt() {
    for mut a in [attempt(), queried()] {
        assert!(matches!(
            a.receive(&[52]),
            Err(Error::UnexpectedMessage(52))
        ));
        assert_stopped(&mut a);
    }
    for message in [OK.as_slice(), &[52]] {
        let (mut a, request) = signing();
        assert!(matches!(
            a.receive(message),
            Err(Error::UnexpectedMessage(_))
        ));
        assert_eq!(
            a.complete_signing(request, SignerReply::Declined),
            Err(Error::StaleSigningRequest)
        );
        assert_stopped(&mut a);
    }
}

#[test]
fn short_output_does_not_authorize_a_reply() {
    let mut a = attempt();
    assert!(a.poll_output(&mut []).is_err());
    assert!(matches!(a.receive(OK), Err(Error::UnexpectedMessage(60))));
    assert_stopped(&mut a);
}

#[test]
fn banners_preserve_the_query_and_rejection_never_triggers_signing() {
    let mut a = attempt();
    assert!(matches!(a.receive(BANNER), Ok(Event::Banner(_))));
    a.poll_output(&mut [0; MAX_REQUEST_LEN]).unwrap().unwrap();
    assert!(matches!(a.receive(BANNER), Ok(Event::Banner(_))));
    let Event::Rejected(failure) = a.receive(b"\x33\0\0\0\0\0").unwrap() else {
        panic!("expected rejection");
    };
    assert!(failure.methods.is_empty() && !failure.partial_success);
    assert_stopped(&mut a);
}

#[test]
fn oversized_or_malformed_banner_ends_the_attempt() {
    let mut a = queried();
    let mut long = alloc::vec![0; MAX_REPLY_LEN + 1];
    long[0] = msg::USERAUTH_BANNER;
    assert!(matches!(a.receive(&long), Err(Error::ReplyTooLong)));
    assert_stopped(&mut a);
    let mut a = queried();
    assert!(matches!(
        a.receive(&BANNER[..9]),
        Err(Error::MalformedReply(_))
    ));
    assert_stopped(&mut a);
}

#[test]
fn signer_failures_never_release_a_payload() {
    let mut wrong_scheme = [0; keys::blob::ED25519_SIGNATURE_BLOB_LEN];
    wrong_scheme[..19].copy_from_slice(b"\0\0\0\x0bssh-ed25518\0\0\0\x40");
    let mut invalid = wrong_scheme;
    invalid[14] = b'9';
    for (reply, error) in [
        (SignerReply::Declined, Error::SignerDeclined),
        (SignerReply::Failed, Error::SignerFailed),
        (SignerReply::Signature(&[0; 64]), Error::MalformedSignature),
        (
            SignerReply::Signature(&wrong_scheme),
            Error::MalformedSignature,
        ),
        (SignerReply::Signature(&invalid), Error::InvalidSignature),
    ] {
        let (mut a, request) = signing();
        assert_eq!(a.complete_signing(request, reply), Err(error));
        assert_stopped(&mut a);
    }
}
