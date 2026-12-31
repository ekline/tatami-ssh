use super::*;
use alloc::{boxed::Box, vec, vec::Vec};
use keys::provider::{ProviderRejected, ProviderRequest};
use keys::{SignatureProvider, SignatureScheme};

#[derive(Clone, Copy)]
struct Fixture {
    scheme: SignatureScheme,
    key: &'static [u8],
    signature: &'static [u8],
}

const CASES: [Fixture; 2] = [
    Fixture {
        scheme: SignatureScheme::MlDsa44Ed25519,
        key: include_bytes!(
            "../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa44-ed25519.pub"
        ),
        signature: include_bytes!(
            "../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa44-ed25519.sig"
        ),
    },
    Fixture {
        scheme: SignatureScheme::MlDsa87P384,
        key: include_bytes!(
            "../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa87-p384.pub"
        ),
        signature: include_bytes!(
            "../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa87-p384.sig"
        ),
    },
];

fn string(dst: &mut Vec<u8>, bytes: &[u8]) {
    dst.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    dst.extend_from_slice(bytes);
}

impl Fixture {
    fn attempt(self) -> Result<PublicKeyAttempt, Error> {
        PublicKeyAttempt::new_composite(
            ORIGIN,
            b"original id",
            "user",
            self.key,
            self.scheme,
            Box::new(self),
        )
    }

    fn fields(self) -> Vec<u8> {
        let mut fields = Vec::new();
        string(&mut fields, self.scheme.name());
        string(&mut fields, self.key);
        fields
    }

    fn prefix(self, signed: bool) -> Vec<u8> {
        let mut bytes = vec![msg::USERAUTH_REQUEST];
        string(&mut bytes, b"user");
        string(&mut bytes, b"ssh-connection");
        string(&mut bytes, b"publickey");
        bytes.push(u8::from(signed));
        bytes.extend(self.fields());
        bytes
    }

    fn queried(self) -> (PublicKeyAttempt, Vec<u8>) {
        let mut attempt = self.attempt().unwrap();
        check_output(&mut attempt, &self.prefix(false));
        let mut ok = vec![msg::USERAUTH_PK_OK];
        ok.extend(self.fields());
        (attempt, ok)
    }

    fn signing(self) -> (PublicKeyAttempt, SigningRequest) {
        let (mut attempt, ok) = self.queried();
        let Event::Sign(request) = attempt.receive(&ok).unwrap() else {
            panic!("expected signing request")
        };
        assert_eq!(request.scheme(), self.scheme);
        assert_eq!(request.key_blob(), self.key);
        assert_eq!(attempt.output_len(), None);
        (attempt, request)
    }
}

// The published signature is for another message. This test verifier accepts
// only the exact userauth input and fixture blobs, not a cryptographic proof.
impl SignatureProvider for Fixture {
    fn supports(&self, scheme: SignatureScheme) -> bool {
        scheme == self.scheme
    }

    fn verify(
        &self,
        message: &[u8],
        request: &ProviderRequest<'_>,
    ) -> Result<(), ProviderRejected> {
        let mut expected = Vec::new();
        string(&mut expected, b"original id");
        expected.extend(self.prefix(true));
        assert_eq!(message, expected);
        let ProviderRequest::Composite {
            scheme,
            key,
            signature,
        } = *request
        else {
            panic!("wrong provider role")
        };
        assert_eq!(scheme.scheme(), self.scheme);
        assert_eq!(key, self.key);
        if signature == self.signature {
            Ok(())
        } else {
            Err(ProviderRejected)
        }
    }
}

fn check_output(attempt: &mut PublicKeyAttempt, expected: &[u8]) {
    let len = expected.len();
    let mut out = vec![0; len];
    assert_eq!(attempt.output_len(), Some(len));
    assert!(attempt.poll_output(&mut out[..len - 1]).is_err());
    assert_eq!(attempt.output_len(), Some(len));
    assert_eq!(attempt.poll_output(&mut out), Ok(Some(len)));
    assert_eq!(out, expected);
    assert_eq!(attempt.poll_output(&mut out), Ok(None));
}

#[test]
fn exact_key_and_user_capability_required_before_query() {
    for (case, other) in [(CASES[0], CASES[1]), (CASES[1], CASES[0])] {
        assert!(PublicKeyAttempt::new(ORIGIN, b"id", "user", case.key).is_err());
        let new = |key: &[u8], scheme, provider| {
            PublicKeyAttempt::new_composite(ORIGIN, b"id", "user", key, scheme, Box::new(provider))
        };
        assert!(new(&OK[20..], SignatureScheme::Ed25519, case).is_err());
        assert!(new(&OK[20..], case.scheme, case).is_err());
        assert!(new(other.key, case.scheme, case).is_err());
        assert!(matches!(
            new(case.key, case.scheme, other),
            Err(Error::ProviderUnavailable)
        ));
        let mut malformed = case.key.to_vec();
        malformed[4] ^= 1;
        assert!(new(&malformed, case.scheme, case).is_err());
        assert_eq!(case.attempt().is_ok(), case.scheme.is_enabled());
    }
}

#[test]
fn exact_ack_verified_signature_and_single_use_handles() {
    for case in CASES.into_iter().filter(|c| c.scheme.is_enabled()) {
        let (mut attempt, request) = case.signing();
        let (_, unrelated) = case.signing();
        let reply = || SignerReply::Signature(case.signature);
        assert_eq!(
            attempt.complete_signing(unrelated, reply()),
            Err(Error::StaleSigningRequest)
        );
        attempt.complete_signing(request, reply()).unwrap();
        let mut signed = case.prefix(true);
        string(&mut signed, case.signature);
        check_output(&mut attempt, &signed);
        assert!(!attempt.is_authenticated());
        assert!(matches!(
            attempt.receive(&[msg::USERAUTH_SUCCESS]),
            Ok(Event::Authenticated)
        ));
        let (mut attempt, stale) = case.signing();
        attempt.cancel().unwrap();
        assert_eq!(
            attempt.complete_signing(stale, reply()),
            Err(Error::StaleSigningRequest)
        );
        assert_stopped(&mut attempt);
    }
}

#[test]
fn mismatched_echo_or_failed_proof_never_releases_output() {
    for case in CASES.into_iter().filter(|c| c.scheme.is_enabled()) {
        for index in [5, case.fields().len()] {
            let (mut attempt, mut ok) = case.queried();
            ok[index] ^= 1;
            assert!(matches!(attempt.receive(&ok), Err(Error::MismatchedKey)));
            assert_stopped(&mut attempt);
        }
        let mut invalid = case.signature.to_vec();
        *invalid.last_mut().unwrap() ^= 1;
        let mut wrong_label = case.signature.to_vec();
        wrong_label[4] ^= 1;
        for (reply, error) in [
            (SignerReply::Declined, Error::SignerDeclined),
            (SignerReply::Failed, Error::SignerFailed),
            (SignerReply::Signature(&invalid), Error::InvalidSignature),
            (
                SignerReply::Signature(&wrong_label),
                Error::MalformedSignature,
            ),
            (
                SignerReply::Signature(&case.signature[1..]),
                Error::MalformedSignature,
            ),
            (
                SignerReply::Signature(&[0; 4758]),
                Error::MalformedSignature,
            ),
        ] {
            let (mut attempt, request) = case.signing();
            assert_eq!(attempt.complete_signing(request, reply), Err(error));
            assert_stopped(&mut attempt);
        }
    }
}
