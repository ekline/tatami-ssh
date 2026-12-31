use tatami_ssh_keys::composite::{Composite, CompositePublicKey, CompositeSignature};
use tatami_ssh_keys::error::KeyError;
use tatami_ssh_wire::Writer;

const ED: Composite = Composite::MlDsa44Ed25519;
const P384: Composite = Composite::MlDsa87P384;
const ED_KEY: &[u8; 1371] = include_bytes!("fixtures/composite/ssh-mldsa44-ed25519.pub");
const ED_SIG: &[u8; 2511] = include_bytes!("fixtures/composite/ssh-mldsa44-ed25519.sig");
const P_KEY: &[u8; 2717] = include_bytes!("fixtures/composite/ssh-mldsa87-p384.pub");
const P_SIG: &[u8; 4755] = include_bytes!("fixtures/composite/ssh-mldsa87-p384.sig");

#[test]
fn identities_are_recognized_but_not_preferred() {
    use tatami_ssh_keys::{KeyType, SignatureScheme};
    for (format, scheme, key, enabled) in [
        (
            ED,
            SignatureScheme::MlDsa44Ed25519,
            KeyType::MlDsa44Ed25519,
            cfg!(feature = "composite-44"),
        ),
        (
            P384,
            SignatureScheme::MlDsa87P384,
            KeyType::MlDsa87P384,
            cfg!(feature = "composite-87"),
        ),
    ] {
        assert_eq!(format.scheme(), scheme);
        assert_eq!(scheme.composite(), Some(format));
        assert_eq!(SignatureScheme::from_name(format.name()), Some(scheme));
        assert_eq!(KeyType::from_name(format.name()), Some(key));
        assert_eq!(scheme.key_type(), key);
        assert_eq!(scheme.is_enabled(), enabled);
        assert!(scheme.needs_provider());
        assert!(SignatureScheme::ALL.contains(&scheme));
        assert!(!SignatureScheme::PREFERENCE.contains(&scheme));
        assert_eq!(key.sshfp_algorithm(), None);
    }
}

#[cfg(any(
    feature = "ed25519",
    feature = "rsa",
    feature = "ecdsa-p256",
    feature = "composite-44",
    feature = "composite-87"
))]
mod host {
    use super::*;
    use core::cell::Cell;
    use tatami_ssh_keys::provider::{ProviderRejected, ProviderRequest, SignatureProvider};
    use tatami_ssh_keys::trust::PinnedSha256;
    use tatami_ssh_keys::{
        HostIdentity, HostKey, HostTrustPolicy, PublicKeyBlob, Sha256Fingerprint, SignatureBlob,
        SignatureScheme, VerifyError, spki, sshfp::Sshfp,
    };

    const MESSAGE: &[u8] = include_bytes!("fixtures/composite/message.bin");
    const CASES: [(Composite, &[u8], &[u8]); 2] = [(ED, ED_KEY, ED_SIG), (P384, P_KEY, P_SIG)];

    struct Recorder<'a> {
        scheme: SignatureScheme,
        expected: ProviderRequest<'a>,
        calls: Cell<usize>,
        supports: bool,
        verdict: Result<(), ProviderRejected>,
    }

    impl SignatureProvider for Recorder<'_> {
        fn supports(&self, scheme: SignatureScheme) -> bool {
            assert_eq!(scheme, self.scheme);
            self.supports
        }

        fn verify(
            &self,
            message: &[u8],
            request: &ProviderRequest<'_>,
        ) -> Result<(), ProviderRejected> {
            assert_eq!(message, MESSAGE);
            assert_eq!(request, &self.expected);
            self.calls.set(self.calls.get() + 1);
            self.verdict
        }
    }

    #[test]
    fn dispatch_requires_matching_validated_blobs_and_willing_provider() {
        for (format, bytes, signature) in CASES {
            let scheme = format.scheme();
            let unsupported = KeyError::UnsupportedAlgorithm(format.name().to_vec());
            if !scheme.is_enabled() {
                assert_eq!(HostKey::parse(bytes), Err(unsupported));
                continue;
            }
            let key = HostKey::parse(bytes).unwrap();
            assert_eq!(key.key_type(), scheme.key_type());
            assert_eq!(key.to_blob(), bytes);
            assert_eq!(spki::host_key_spki(&key), Err(unsupported.clone()));
            assert_eq!(spki::ssh_blob_to_spki(bytes), Err(unsupported.clone()));
            assert_eq!(Sshfp::sha256_of_blob(bytes), Err(unsupported));
            assert!(HostKey::parse(&bytes[..bytes.len() - 1]).is_err());
            assert!(HostKey::parse(&[bytes, &[0]].concat()).is_err());

            let sig = SignatureBlob::decode(signature).unwrap();
            let mut provider = Recorder {
                scheme,
                expected: ProviderRequest::Composite {
                    scheme: format,
                    key: bytes,
                    signature,
                },
                calls: Cell::new(0),
                supports: false,
                verdict: Err(ProviderRejected),
            };
            let missing = Err(VerifyError::ProviderUnavailable {
                scheme: format.name(),
            });
            assert_eq!(key.verify(scheme, MESSAGE, &sig, None), missing);
            assert_eq!(key.verify(scheme, MESSAGE, &sig, Some(&provider)), missing);
            provider.supports = true;
            let other = if format == ED { P384 } else { ED };
            let wrong = SignatureBlob {
                algorithm: other.name(),
                ..sig
            };
            assert!(matches!(
                key.verify(scheme, MESSAGE, &wrong, Some(&provider)),
                Err(VerifyError::UnexpectedSignatureAlgorithm { .. })
            ));
            assert!(matches!(
                key.verify(other.scheme(), MESSAGE, &wrong, Some(&provider)),
                Err(VerifyError::AlgorithmMismatch { .. })
            ));
            let short = SignatureBlob {
                signature: &sig.signature[..sig.signature.len() - 1],
                ..sig
            };
            assert!(matches!(
                key.verify(scheme, MESSAGE, &short, Some(&provider)),
                Err(VerifyError::MalformedSignature(_))
            ));
            assert_eq!(provider.calls.get(), 0);
            assert_eq!(
                key.verify(scheme, MESSAGE, &sig, Some(&provider)),
                Err(VerifyError::Invalid)
            );
            provider.verdict = Ok(());
            key.verify(scheme, MESSAGE, &sig, Some(&provider)).unwrap();
            assert_eq!(provider.calls.get(), 2);
        }
    }

    fn identity(bytes: &[u8]) -> HostIdentity<'_> {
        HostIdentity::from_blob(&PublicKeyBlob::decode(bytes).unwrap())
    }

    #[test]
    fn pins_cover_the_complete_key() {
        for (format, bytes, _) in CASES {
            if !format.scheme().is_enabled() {
                continue;
            }
            let pin = PinnedSha256(Sha256Fingerprint::of_blob(bytes));
            assert!(pin.decide(&identity(bytes)).is_trusted());
            for index in [8 + format.name().len(), bytes.len() - 1] {
                let mut changed = bytes.to_vec();
                changed[index] ^= 1;
                assert!(!pin.decide(&identity(&changed)).is_trusted());
            }
        }
    }

    #[cfg(feature = "known-hosts")]
    #[test]
    fn known_hosts_checks_enabled_formats_and_matches_whole_keys() {
        use base64ct::{Base64, Encoding};
        use tatami_ssh_keys::known_hosts::{KnownHosts, KnownHostsError, Limits, Malformed};
        for (format, bytes, _) in CASES {
            let scheme = format.scheme();
            let parse = |key: &[u8]| {
                let line = format!("example.org {scheme} {}\n", Base64::encode_string(key));
                KnownHosts::parse(line.as_bytes(), &Limits::default())
            };
            let hosts = parse(bytes).unwrap();
            let malformed = parse(&bytes[..bytes.len() - 1]);
            if !scheme.is_enabled() {
                assert!(malformed.is_ok()); // Opaque entry, not a usable host key.
                continue;
            }
            assert!(
                matches!(malformed, Err(KnownHostsError::Malformed { what: Malformed::InvalidKey(kt), .. }) if kt == scheme.key_type())
            );
            let policy = hosts.policy_for("example.org", 22).unwrap();
            assert!(policy.decide(&identity(bytes)).is_trusted());
            let mut changed = bytes.to_vec();
            changed[bytes.len() - 1] ^= 1;
            assert!(!policy.decide(&identity(&changed)).is_trusted());
        }
    }
}

fn wire(write: impl FnOnce(&mut Writer<'_>)) -> Vec<u8> {
    let mut buf = [0; 4800];
    let mut w = Writer::new(&mut buf);
    write(&mut w);
    w.written().to_vec()
}

fn blob(label: &[u8], body: &[u8]) -> Vec<u8> {
    wire(|w| {
        w.write_string(label).unwrap();
        w.write_string(body).unwrap();
    })
}

fn roundtrip_signature(scheme: Composite, bytes: &[u8]) {
    let sig = scheme.decode_signature(bytes).unwrap();
    let body = wire(|w| match sig {
        CompositeSignature::MlDsa44Ed25519 { mldsa, ed25519 } => {
            assert_eq!((scheme, mldsa.len(), ed25519.len()), (ED, 2420, 64));
            w.write_bytes(mldsa).unwrap();
            w.write_bytes(ed25519).unwrap();
        }
        CompositeSignature::MlDsa87P384 { mldsa, r, s } => {
            assert_eq!((scheme, mldsa.len()), (P384, 4627));
            w.write_bytes(mldsa).unwrap();
            w.write_mpint_positive(r).unwrap();
            w.write_mpint_positive(s).unwrap();
        }
    });
    assert!(blob(scheme.name(), &body) == bytes);
    assert_eq!(format!("{sig:?}"), "CompositeSignature(..)");
    let mut changed = bytes.to_vec();
    changed[8 + scheme.name().len()] ^= 1;
    assert!(scheme.decode_signature(&changed).is_ok()); // Not a verifier.
}

#[test]
fn draft_examples_roundtrip() {
    assert_eq!(
        include_bytes!("fixtures/composite/message.bin"),
        b"Was I sleeping, while the others suffered?"
    );
    for (scheme, key, sig) in [
        (ED, &ED_KEY[..], &ED_SIG[..]),
        (P384, &P_KEY[..], &P_SIG[..]),
    ] {
        let components = scheme.decode_public_key(key).unwrap();
        let body = wire(|w| match components {
            CompositePublicKey::MlDsa44Ed25519 { mldsa, ed25519 } => {
                assert_eq!((scheme, mldsa.len(), ed25519.len()), (ED, 1312, 32));
                w.write_bytes(mldsa).unwrap();
                w.write_bytes(ed25519).unwrap();
            }
            CompositePublicKey::MlDsa87P384 { mldsa, q } => {
                assert_eq!((scheme, mldsa.len(), q.len(), q[0]), (P384, 2592, 97, 4));
                w.write_bytes(mldsa).unwrap();
                w.write_string(q).unwrap();
            }
        });
        assert_eq!(blob(scheme.name(), &body), key);
        roundtrip_signature(scheme, sig);
    }
}

fn reject_malformed(
    scheme: Composite,
    bytes: &[u8],
    split: usize,
    accepts: impl Fn(&[u8]) -> bool,
) {
    let name = scheme.name();
    let body = &bytes[8 + name.len()..];
    for end in 0..bytes.len() {
        assert!(!accepts(&bytes[..end]), "prefix {end}");
    }
    let mut wrong = name.to_vec();
    wrong[0] ^= 1;
    for label in [&wrong[..], ED.name(), P384.name(), b"ssh-ed25519"] {
        if label != name {
            assert!(!accepts(&blob(label, body)));
        }
    }
    for offset in [0, 4 + name.len()] {
        let mut bad = bytes.to_vec();
        bad[offset..offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(!accepts(&bad));
    }
    assert!(!accepts(&[bytes, &[0]].concat()));
    for invalid in [
        &body[..split],
        &body[split..],
        &body[..body.len() - 1],
        &[body, &[0]].concat(),
    ] {
        assert!(!accepts(&blob(name, invalid)));
    }
}

#[test]
fn exact_labels_lengths_and_complete_components() {
    for (scheme, key, sig, pk_len, sig_len) in [
        (ED, &ED_KEY[..], &ED_SIG[..], 1312, 2420),
        (P384, &P_KEY[..], &P_SIG[..], 2592, 4627),
    ] {
        reject_malformed(scheme, key, pk_len, |b| scheme.decode_public_key(b).is_ok());
        reject_malformed(scheme, sig, sig_len, |b| scheme.decode_signature(b).is_ok());
    }
}

#[test]
fn p384_requires_uncompressed_point() {
    for (tag, len) in [(0, 97), (2, 97), (3, 49), (4, 96), (4, 98), (6, 97), (4, 0)] {
        let body = wire(|w| {
            w.write_bytes(&[0; 2592]).unwrap();
            w.write_string(&vec![tag; len]).unwrap();
        });
        assert!(P384.decode_public_key(&blob(P384.name(), &body)).is_err());
    }
}

fn p384_signature(integers: &[&[u8]]) -> Vec<u8> {
    let body = wire(|w| {
        w.write_bytes(&[0; 4627]).unwrap();
        for integer in integers {
            w.write_string(integer).unwrap();
        }
    });
    blob(P384.name(), &body)
}

#[test]
fn p384_requires_two_canonical_positive_scalars() {
    assert!(P384.decode_signature(&p384_signature(&[&[1]])).is_err());
    for (index, field) in ["r", "s"].into_iter().enumerate() {
        let mut pair: [&[u8]; 2] = [&[1], &[2]];
        for bad in [&[][..], &[0], &[0x80], &[0, 1], &[0, 0, 0x80], &[0x80; 48]] {
            pair[index] = bad;
            assert_eq!(
                P384.decode_signature(&p384_signature(&pair)),
                Err(KeyError::NonCanonicalInteger { field })
            );
        }
        pair[index] = &[1; 49];
        assert_eq!(
            P384.decode_signature(&p384_signature(&pair)),
            Err(KeyError::ScalarTooLong { field })
        );
    }
}

#[test]
fn p384_sign_pad_does_not_count_towards_scalar_width() {
    let mut padded = [0x80; 49];
    padded[0] = 0;
    let max = p384_signature(&[&padded, &padded]);
    assert_eq!(max.len(), 4757);
    let CompositeSignature::MlDsa87P384 { r, s, .. } = P384.decode_signature(&max).unwrap() else {
        panic!()
    };
    assert_eq!((r, s), (&padded[1..], &padded[1..]));
    roundtrip_signature(P384, &max);
    roundtrip_signature(P384, &p384_signature(&[&[1], &[0, 0x80]]));
}
