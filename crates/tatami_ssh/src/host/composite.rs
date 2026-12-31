//! Draft-04 hosted checks. Only the SHA-512 digest crosses the thread
//! boundary, never a caller-sized message or references into a session.

use super::{
    ProviderRejected, ProviderRequest, RingSignatureProvider, SignatureProvider, SignatureScheme,
};
use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::{AtomicBool, Ordering};
use fips204::traits::{SerDes, Verifier};
use sha2::{Digest, Sha512};
use std::{
    sync::{
        OnceLock,
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};
use tatami_ssh_keys::composite::{Composite, CompositePublicKey as Key, CompositeSignature as Sig};

// The audit saw up to 320 KiB requested in optimized builds. Leave room
// for debug temporaries and compiler variation, independent of caller stack.
const STACK: usize = 4 * 1024 * 1024;
const QUEUE: usize = 8;
const MAX_WAIT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(10);

#[derive(Clone)]
pub(super) struct Limits {
    deadline: Instant,
    cancelled: Option<Arc<AtomicBool>>,
}

impl Limits {
    fn check(&self) -> Result<(), ProviderRejected> {
        if Instant::now() >= self.deadline
            || self
                .cancelled
                .as_ref()
                .is_some_and(|c| c.load(Ordering::Acquire))
        {
            return Err(ProviderRejected);
        }
        Ok(())
    }
}

/// Like [`super::provider`], with an absolute session deadline and a
/// one-way cancellation flag (set to true to cancel). Use a fresh provider
/// for a new deadline. Composite waits poll cancellation every 10 ms;
/// already running cryptography finishes but its result is discarded.
#[must_use]
pub fn provider_with_deadline(
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
) -> Option<Box<dyn SignatureProvider + Send>> {
    Some(Box::new(Limits {
        deadline,
        cancelled: Some(cancelled),
    }))
}

impl SignatureProvider for Limits {
    fn supports(&self, scheme: SignatureScheme) -> bool {
        RingSignatureProvider.supports(scheme)
    }

    fn verify(
        &self,
        message: &[u8],
        request: &ProviderRequest<'_>,
    ) -> Result<(), ProviderRejected> {
        self.check()?;
        match request {
            ProviderRequest::Composite {
                scheme,
                key,
                signature,
            } => verify(*scheme, key, signature, message, Some(self))?,
            _ => RingSignatureProvider.verify(message, request)?,
        }
        self.check()
    }
}

struct Job {
    scheme: Composite,
    key: Box<[u8]>,
    signature: Box<[u8]>,
    digest: [u8; 64],
    context: &'static [u8],
    limits: Limits,
    reply: SyncSender<Result<(), ProviderRejected>>,
}

fn worker() -> Result<&'static SyncSender<Job>, ProviderRejected> {
    static WORKER: OnceLock<Option<SyncSender<Job>>> = OnceLock::new();
    WORKER
        .get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<Job>(QUEUE);
            thread::Builder::new()
                .name("tatami-composite".into())
                .stack_size(STACK)
                .spawn(move || {
                    for job in rx {
                        if job.limits.check().is_err() {
                            continue;
                        }
                        let result = std::panic::catch_unwind(|| check(&job))
                            .unwrap_or(Err(ProviderRejected));
                        if job.limits.check().is_ok() {
                            let _ = job.reply.try_send(result);
                        }
                    }
                })
                .ok()?;
            Some(tx)
        })
        .as_ref()
        .ok_or(ProviderRejected)
}

pub(super) fn verify(
    scheme: Composite,
    key: &[u8],
    signature: &[u8],
    message: &[u8],
    limits: Option<&Limits>,
) -> Result<(), ProviderRejected> {
    submit(scheme, key, signature, message, limits, label(scheme))
}

fn submit(
    scheme: Composite,
    key: &[u8],
    signature: &[u8],
    message: &[u8],
    limits: Option<&Limits>,
    context: &'static [u8],
) -> Result<(), ProviderRejected> {
    let ceiling = Instant::now() + MAX_WAIT;
    let limits = Limits {
        deadline: limits.map_or(ceiling, |l| l.deadline.min(ceiling)),
        cancelled: limits.and_then(|l| l.cancelled.clone()),
    };
    if !RingSignatureProvider.supports(scheme.scheme()) {
        return Err(ProviderRejected);
    }
    // ProviderRequest is public. Enforce exact outer labels, framing and
    // component bounds before allocating even for direct provider calls.
    scheme
        .decode_public_key(key)
        .map_err(|_| ProviderRejected)?;
    scheme
        .decode_signature(signature)
        .map_err(|_| ProviderRejected)?;
    let digest = Sha512::digest(message).into();
    let (reply, rx) = mpsc::sync_channel(1);
    let job = Job {
        scheme,
        key: key.into(),
        signature: signature.into(),
        digest,
        context,
        limits,
        reply,
    };
    dispatch(worker()?, job, rx)
}

fn dispatch(
    tx: &SyncSender<Job>,
    job: Job,
    rx: mpsc::Receiver<Result<(), ProviderRejected>>,
) -> Result<(), ProviderRejected> {
    let limits = job.limits.clone();
    limits.check()?;
    tx.try_send(job).map_err(|_| ProviderRejected)?;
    loop {
        limits.check()?;
        match rx.recv_timeout(
            limits
                .deadline
                .saturating_duration_since(Instant::now())
                .min(POLL),
        ) {
            Ok(result) => {
                limits.check()?;
                return result;
            }
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return Err(ProviderRejected),
        }
    }
}

fn label(scheme: Composite) -> &'static [u8] {
    match scheme {
        Composite::MlDsa44Ed25519 => b"COMPSIG-MLDSA44-Ed25519-SHA512",
        Composite::MlDsa87P384 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
    }
}

fn check(job: &Job) -> Result<(), ProviderRejected> {
    let context = job.context;
    let key = job
        .scheme
        .decode_public_key(&job.key)
        .map_err(|_| ProviderRejected)?;
    let sig = job
        .scheme
        .decode_signature(&job.signature)
        .map_err(|_| ProviderRejected)?;
    // Empty SSH context is encoded as a single zero length octet. Pure
    // ML-DSA additionally takes the scheme label as its own context.
    let message = [
        b"CompositeAlgorithmSignatures2025".as_slice(),
        label(job.scheme),
        &[0],
        &job.digest,
    ]
    .concat();
    let valid = match (key, sig) {
        #[cfg(feature = "composite-44")]
        (
            Key::MlDsa44Ed25519 { mldsa, ed25519 },
            Sig::MlDsa44Ed25519 {
                mldsa: pq,
                ed25519: ed,
            },
        ) => {
            let public = ed25519_dalek::VerifyingKey::from_bytes(
                ed25519.try_into().map_err(|_| ProviderRejected)?,
            )
            .map_err(|_| ProviderRejected)?;
            let signature =
                ed25519_dalek::Signature::from_slice(ed).map_err(|_| ProviderRejected)?;
            public
                .verify_strict(&message, &signature)
                .map_err(|_| ProviderRejected)?;
            fips204::ml_dsa_44::PublicKey::try_from_bytes(
                mldsa.try_into().map_err(|_| ProviderRejected)?,
            )
            .map_err(|_| ProviderRejected)?
            .verify(
                &message,
                pq.try_into().map_err(|_| ProviderRejected)?,
                context,
            )
        }
        #[cfg(feature = "composite-87")]
        (Key::MlDsa87P384 { mldsa, q }, Sig::MlDsa87P384 { mldsa: pq, r, s }) => {
            use ring::signature::{ECDSA_P384_SHA384_FIXED, UnparsedPublicKey};
            // The decoder removed required sign pads and bounded each magnitude to 1..=48.
            let mut fixed = [0; 96];
            fixed[48 - r.len()..48].copy_from_slice(r);
            fixed[96 - s.len()..].copy_from_slice(s);
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, q)
                .verify(&message, &fixed)
                .map_err(|_| ProviderRejected)?;
            fips204::ml_dsa_87::PublicKey::try_from_bytes(
                mldsa.try_into().map_err(|_| ProviderRejected)?,
            )
            .map_err(|_| ProviderRejected)?
            .verify(
                &message,
                pq.try_into().map_err(|_| ProviderRejected)?,
                context,
            )
        }
        _ => false,
    };
    valid.then_some(()).ok_or(ProviderRejected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatami_ssh_keys::{HostKey, SignatureBlob, VerifyError};

    // Keep M' and the classical check identical, changing only the separate
    // FIPS 204 context. No production API accepts a caller-selected context.
    struct EmptyContext;
    impl SignatureProvider for EmptyContext {
        fn supports(&self, scheme: SignatureScheme) -> bool {
            RingSignatureProvider.supports(scheme)
        }
        fn verify(
            &self,
            message: &[u8],
            request: &ProviderRequest<'_>,
        ) -> Result<(), ProviderRejected> {
            let ProviderRequest::Composite {
                scheme,
                key,
                signature,
            } = request
            else {
                panic!()
            };
            submit(*scheme, key, signature, message, None, b"")
        }
    }

    #[test]
    fn stalled_full_and_disconnected_worker_fail_closed() {
        // Stand in for a stalled worker without racing the process-wide one.
        let (tx, queue) = mpsc::sync_channel(QUEUE);
        let make_job = |wait| {
            let (reply, rx) = mpsc::sync_channel(1);
            let job = Job {
                scheme: Composite::MlDsa44Ed25519,
                key: Box::default(),
                signature: Box::default(),
                digest: [0; 64],
                context: b"",
                limits: Limits {
                    deadline: Instant::now() + wait,
                    cancelled: None,
                },
                reply,
            };
            (job, rx)
        };
        let (job, rx) = make_job(Duration::from_millis(50));
        assert_eq!(dispatch(&tx, job, rx), Err(ProviderRejected));
        let late = queue.try_recv().unwrap();
        assert!(late.limits.check().is_err());
        assert!(late.reply.try_send(Ok(())).is_err());

        for _ in 0..QUEUE {
            assert!(tx.try_send(make_job(MAX_WAIT).0).is_ok());
        }
        let (job, rx) = make_job(MAX_WAIT);
        assert_eq!(dispatch(&tx, job, rx), Err(ProviderRejected));
        drop(queue);
        let (job, rx) = make_job(MAX_WAIT);
        assert_eq!(dispatch(&tx, job, rx), Err(ProviderRejected));
    }

    #[test]
    fn wrong_ml_context() {
        macro_rules! fixture {
            ($file:literal) => {
                include_bytes!(concat!(
                    "../../../tatami_ssh_keys/tests/fixtures/composite/",
                    $file
                ))
                .as_slice()
            };
        }
        for (scheme, key, sig) in [
            #[cfg(feature = "composite-44")]
            (
                Composite::MlDsa44Ed25519,
                fixture!("ssh-mldsa44-ed25519.pub"),
                fixture!("ssh-mldsa44-ed25519.sig"),
            ),
            #[cfg(feature = "composite-87")]
            (
                Composite::MlDsa87P384,
                fixture!("ssh-mldsa87-p384.pub"),
                fixture!("ssh-mldsa87-p384.sig"),
            ),
        ] {
            let key = HostKey::parse(key).unwrap();
            let sig = SignatureBlob::decode(sig).unwrap();
            assert_eq!(
                key.verify(
                    scheme.scheme(),
                    fixture!("message.bin"),
                    &sig,
                    Some(&EmptyContext)
                ),
                Err(VerifyError::Invalid)
            );
        }
    }
}
