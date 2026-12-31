//! Public draft-04 examples only; see the keys fixture README for provenance.
#![cfg(any(feature = "composite-44", feature = "composite-87"))]

use std::{
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tatami_ssh::host::signature::{RingSignatureProvider, provider, provider_with_deadline};
use tatami_ssh::keys::{
    HostKey, SignatureBlob, SignatureScheme, VerifyError,
    composite::Composite,
    provider::{ProviderRejected, ProviderRequest, SignatureProvider},
};

macro_rules! fixture {
    ($file:literal) => {
        include_bytes!(concat!(
            "../../tatami_ssh_keys/tests/fixtures/composite/",
            $file
        ))
        .as_slice()
    };
}
const MESSAGE: &[u8] = fixture!("message.bin");
const CASES: &[(Composite, &[u8], &[u8], bool)] = &[
    (
        Composite::MlDsa44Ed25519,
        fixture!("ssh-mldsa44-ed25519.pub"),
        fixture!("ssh-mldsa44-ed25519.sig"),
        cfg!(feature = "composite-44"),
    ),
    (
        Composite::MlDsa87P384,
        fixture!("ssh-mldsa87-p384.pub"),
        fixture!("ssh-mldsa87-p384.sig"),
        cfg!(feature = "composite-87"),
    ),
];

struct Refuse;
impl SignatureProvider for Refuse {
    fn supports(&self, _: SignatureScheme) -> bool {
        true
    }
    fn verify(&self, _: &[u8], _: &ProviderRequest<'_>) -> Result<(), ProviderRejected> {
        Err(ProviderRejected)
    }
}

#[test]
fn published_proofs_require_both_components() {
    let hosted = provider().unwrap();
    assert!(!hosted.supports(SignatureScheme::Ed25519));
    for &(scheme, key, signature, enabled) in CASES {
        let alg = scheme.scheme();
        assert_eq!(hosted.supports(alg), enabled);
        if !enabled {
            assert!(
                hosted
                    .verify(
                        MESSAGE,
                        &ProviderRequest::Composite {
                            scheme,
                            key,
                            signature
                        }
                    )
                    .is_err()
            );
            continue;
        }
        let host = HostKey::parse(key).unwrap();
        let proof = SignatureBlob::decode(signature).unwrap();
        let verify = |k: &[u8], m: &[u8], s: &[u8]| {
            HostKey::parse(k).unwrap().verify(
                alg,
                m,
                &SignatureBlob::decode(s).unwrap(),
                Some(&*hosted),
            )
        };
        verify(key, MESSAGE, signature).unwrap();
        assert_eq!(verify(key, b"wrong", signature), Err(VerifyError::Invalid));
        assert!(matches!(
            host.verify(alg, MESSAGE, &proof, None),
            Err(VerifyError::ProviderUnavailable { .. })
        ));
        assert_eq!(
            host.verify(alg, MESSAGE, &proof, Some(&Refuse)),
            Err(VerifyError::Invalid)
        );
        let other = CASES.iter().find(|c| c.0 != scheme).unwrap().0;
        for wrong in [other.scheme(), SignatureScheme::Ed25519] {
            assert!(host.verify(wrong, MESSAGE, &proof, Some(&*hosted)).is_err());
            let relabelled = SignatureBlob {
                algorithm: wrong.name(),
                signature: proof.signature,
            };
            assert!(
                host.verify(wrong, MESSAGE, &relabelled, Some(&*hosted))
                    .is_err()
            );
        }
        let start = scheme.name().len() + 8;
        for offset in [start, signature.len() - 1] {
            let mut bad = signature.to_vec();
            bad[offset] ^= 1;
            assert_eq!(verify(key, MESSAGE, &bad), Err(VerifyError::Invalid));
        }
        let mut bad = key.to_vec();
        bad[start] ^= 1;
        assert_eq!(verify(&bad, MESSAGE, signature), Err(VerifyError::Invalid));
        // Weak Ed25519 key or uncompressed (0,0), retaining the SEC1 tag.
        let coordinates = if scheme == Composite::MlDsa44Ed25519 {
            32
        } else {
            96
        };
        let mut point = key.to_vec();
        point[key.len() - coordinates..].fill(0);
        assert_eq!(
            verify(&point, MESSAGE, signature),
            Err(VerifyError::Invalid)
        );
        let mut scalar = signature.to_vec();
        match scheme {
            Composite::MlDsa44Ed25519 => scalar[signature.len() - 32..].fill(0xff),
            Composite::MlDsa87P384 => {
                // 2^384-1 as a canonical positive mpint (required sign pad).
                let s = signature.len() - 48;
                scalar[s - 1] = 49;
                scalar[s..].fill(0xff);
                scalar.insert(s, 0);
                scalar[start - 4..start]
                    .copy_from_slice(&((proof.signature.len() + 1) as u32).to_be_bytes());
            }
        }
        assert_eq!(verify(key, MESSAGE, &scalar), Err(VerifyError::Invalid));

        // Bypass HostKey to exercise the provider's own complete-blob checks.
        let direct = |scheme, key: &[u8], signature: &[u8]| {
            RingSignatureProvider.verify(
                MESSAGE,
                &ProviderRequest::Composite {
                    scheme,
                    key,
                    signature,
                },
            )
        };
        assert!(direct(other, key, signature).is_err());
        assert!(direct(scheme, &key[start..], signature).is_err());
        assert!(direct(scheme, key, proof.signature).is_err());
        assert!(direct(scheme, &[key, &[0]].concat(), signature).is_err());
        assert!(direct(scheme, key, &[signature, &[0]].concat()).is_err());
        let mut wrong = signature.to_vec();
        wrong[4] ^= 1;
        assert!(direct(scheme, key, &wrong).is_err());
    }
}

#[test]
fn deadline_and_cancel_fail_closed() {
    let &(scheme, key, signature, _) = CASES.iter().find(|c| c.3).unwrap();
    let key = HostKey::parse(key).unwrap();
    let sig = SignatureBlob::decode(signature).unwrap();
    let cancelled = Arc::new(AtomicBool::new(false));
    let verify = |deadline| {
        let p = provider_with_deadline(deadline, cancelled.clone()).unwrap();
        key.verify(scheme.scheme(), MESSAGE, &sig, Some(&*p))
    };
    assert_eq!(verify(Instant::now()), Err(VerifyError::Invalid));
    let deadline = Instant::now() + Duration::from_secs(10);
    verify(deadline).unwrap();
    cancelled.store(true, Ordering::Release);
    assert_eq!(verify(deadline), Err(VerifyError::Invalid));
}

#[test]
fn small_caller_stack_isolated() {
    const CHILD: &str = "TATAMI_COMPOSITE_STACK_CASE";
    if let Ok(index) = std::env::var(CHILD) {
        let (scheme, key, signature, _) = CASES[index.parse::<usize>().unwrap()];
        thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || {
                let key = HostKey::parse(key).unwrap();
                let sig = SignatureBlob::decode(signature).unwrap();
                for _ in 0..3 {
                    key.verify(scheme.scheme(), MESSAGE, &sig, Some(&RingSignatureProvider))
                        .unwrap();
                }
            })
            .unwrap()
            .join()
            .unwrap();
        return;
    }
    // Stack overflow aborts rather than unwinds. Give each scheme its own process.
    for (index, case) in CASES.iter().enumerate().filter(|(_, c)| c.3) {
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "small_caller_stack_isolated"])
            .env(CHILD, index.to_string())
            .status()
            .unwrap();
        assert!(status.success(), "{:?}: {status}", case.0);
    }
}
