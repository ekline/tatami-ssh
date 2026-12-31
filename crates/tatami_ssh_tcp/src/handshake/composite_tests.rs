//! Transport fixtures only: deterministic proof bytes, not a crypto implementation.
use super::*;
use crate::negotiate::HostKeyAlgorithms;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};
use tatami_ssh_keys::composite::Composite;

use tatami_ssh_keys::provider::{ProviderRejected, ProviderRequest};

const BOTH: [Composite; 2] = [Composite::MlDsa44Ed25519, Composite::MlDsa87P384];

#[cfg(any(feature = "composite-44", feature = "composite-87"))]
fn host(c: Composite) -> Vec<u8> {
    let body = match c {
        Composite::MlDsa44Ed25519 => alloc::vec![7; 1312 + 32],
        Composite::MlDsa87P384 => [alloc::vec![7; 2592], string(&[4; 97])].concat(),
    };
    [string(c.name()), string(&body)].concat()
}

fn proof(c: Composite, key: &[u8], h: &[u8]) -> Vec<u8> {
    let digest = Sha256::new().chain_update(key).chain_update(h).finalize();
    let mut body = match c {
        Composite::MlDsa44Ed25519 => alloc::vec![9; 2420 + 64],
        Composite::MlDsa87P384 => {
            [alloc::vec![9; 4627], string(&[1; 48]), string(&[2; 48])].concat()
        }
    };
    body[..32].copy_from_slice(&digest);
    [string(c.name()), string(&body)].concat()
}

#[derive(Clone)]
struct Verifier(Composite, Arc<AtomicUsize>);

impl SignatureProvider for Verifier {
    fn supports(&self, scheme: SignatureScheme) -> bool {
        scheme == self.0.scheme()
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
            panic!("expected composite proof")
        };
        assert_eq!(*scheme, self.0);
        assert_eq!(message.len(), 32);
        self.1.fetch_add(1, Ordering::Relaxed);
        if *signature == proof(*scheme, key, message) {
            Ok(())
        } else {
            Err(ProviderRejected)
        }
    }
}

fn config(c: Composite) -> HandshakeConfig {
    HandshakeConfig {
        software_version: String::from("tatami_0.1.0"),
        kex_policy: KexPolicy::PreferHybrid,
        host_key_algorithms: Some(HostKeyAlgorithms::new(&[c.scheme()]).unwrap()),
        ..HandshakeConfig::default()
    }
}

fn entropy() -> QueueRng {
    QueueRng::new(&[&[1; 16], &[2; 32], &[3; 32], &[4; 32], &PADDING_SEED])
}

#[test]
fn composite_requires_explicit_policy_enabled_format_and_matching_provider_before_entropy() {
    for c in BOTH {
        let verifier = Verifier(c, Arc::default());
        let default = HandshakeConfig {
            host_key_algorithms: None,
            ..config(c)
        };
        let hs = ClientHandshake::with_signature_provider(
            default,
            &mut entropy(),
            Box::new(verifier.clone()),
        )
        .unwrap();
        assert_eq!(
            hs.report().advertised.client.server_host_key_algorithms,
            ["ssh-ed25519"]
        );
        let mut mixed = config(c);
        mixed.host_key_algorithms =
            Some(HostKeyAlgorithms::new(&[SignatureScheme::Ed25519, c.scheme()]).unwrap());
        let mut empty = QueueRng::new(&[]);
        assert!(
            matches!(ClientHandshake::new(mixed, &mut empty), Err(HandshakeInitError::HostKeyAlgorithm(s)) if s == c.scheme())
        );
        assert!(
            matches!(ClientHandshake::with_signature_provider(config(c), &mut empty, Box::new(Ring)), Err(HandshakeInitError::HostKeyAlgorithm(s)) if s == c.scheme())
        );
        if !c.scheme().is_enabled() {
            assert!(
                matches!(ClientHandshake::with_signature_provider(config(c), &mut empty, Box::new(verifier)), Err(HandshakeInitError::HostKeyAlgorithm(s)) if s == c.scheme())
            );
        }
    }
}

#[cfg(any(feature = "composite-44", feature = "composite-87"))]
pub(crate) mod proofs {
    use super::*;
    use tatami_ssh_keys::fingerprint::Sha256Fingerprint;
    use tatami_ssh_wire::kexinit::KexInit;

    fn check_offer(i_c: &[u8], c: Composite) {
        assert!(
            KexInit::decode(i_c)
                .unwrap()
                .server_host_key_algorithms
                .iter()
                .eq([c.name()])
        );
    }

    #[derive(Clone, Copy)]
    enum Proof {
        Valid,
        Corrupt,
        WrongLabel,
    }

    // Leave the last fragment buffered so the next step processes the proof.
    fn pending(c: Composite, kind: Proof) -> (ClientHandshake, Peer, Arc<AtomicUsize>) {
        let calls = Arc::default();
        let mut hs = ClientHandshake::with_signature_provider(
            config(c),
            &mut entropy(),
            Box::new(Verifier(c, Arc::clone(&calls))),
        )
        .unwrap();
        let first = initial_output(&mut hs);
        let i_c = clear(
            first
                .strip_prefix(V_C)
                .unwrap()
                .strip_prefix(b"\r\n")
                .unwrap(),
        );
        check_offer(i_c, c);
        let i_s = server_kexinit(CLASSICAL, c.name());
        hs.feed(&[V_S, b"\r\n", &packet(&i_s)].concat());
        let init = initial_output(&mut hs);
        let key = host(c);
        let (reply, peer) = exchange_with_host(1, i_c, &i_s, clear(&init), None, &key, |h| {
            let mut signature = proof(c, &key, h);
            match kind {
                Proof::Valid => {}
                Proof::Corrupt => *signature.last_mut().unwrap() ^= 1,
                Proof::WrongLabel => signature[4] ^= 1,
            }
            signature
        });
        let wire = packet(&reply);
        let (last, prefix) = wire.split_last().unwrap();
        for fragment in prefix.chunks(37) {
            hs.feed(fragment);
            assert_eq!(hs.step_until_service(), Some(Step::NeedMore));
        }
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        hs.feed(&[*last]);
        (hs, peer, calls)
    }

    #[cfg(feature = "std")]
    pub(crate) fn pending_proof(c: Composite) -> (ClientHandshake, Arc<AtomicUsize>) {
        let (hs, _, calls) = pending(c, Proof::Valid);
        (hs, calls)
    }

    #[cfg(feature = "std")]
    pub(crate) fn pending_rekey(c: Composite) -> (ScheduledTransport, Arc<AtomicUsize>) {
        use core::time::Duration;
        let (mut hs, peer, calls) = pending(c, Proof::Valid);
        assert!(matches!(hs.step(), Step::TrustDecisionRequired(_)));
        let (service, mut peer) = finish(hs, peer);
        let now = Duration::ZERO;
        let mut scheduled = service
            .schedule(RekeyPolicy::default(), LifetimeQuota::Keep, now, now)
            .unwrap();
        scheduled.request_rekey(now).unwrap();
        let mut rng = QueueRng::new(&[&[11; 16], &[12; 32], &[13; 32], &[14; 32]]);
        let mut output = |s: &mut ScheduledTransport| {
            let ServiceStep::Write(bytes) = s.step(now, &mut rng).unwrap() else {
                panic!("expected rekey output")
            };
            peer.open.open(&bytes).0
        };
        let i_c = output(&mut scheduled);
        let i_s = server_kexinit(HYBRID, c.name());
        scheduled.feed(now, &peer.seal.seal(&i_s)).unwrap();
        let init = output(&mut scheduled);
        let key = host(c);
        let (reply, _) = exchange_with_host(11, &i_c, &i_s, &init, Some(peer.session), &key, |h| {
            proof(c, &key, h)
        });
        scheduled.feed(now, &peer.seal.seal(&reply)).unwrap();
        scheduled
            .feed(now, &peer.seal.seal(&[msg::NEWKEYS]))
            .unwrap();
        (scheduled, calls)
    }

    #[test]
    fn composite_failed_initial_proof_never_requests_trust() {
        for c in enabled() {
            for (kind, expected_calls) in [(Proof::Corrupt, 1), (Proof::WrongLabel, 0)] {
                let (mut hs, _, calls) = pending(c, kind);
                assert_eq!(initial_output(&mut hs)[5], msg::DISCONNECT);
                assert_eq!(
                    hs.step(),
                    Step::Finished(Box::new(HandshakeOutcome::SignatureInvalid))
                );
                let report = hs.report();
                assert_eq!(calls.load(Ordering::Relaxed), expected_calls);
                assert_eq!(report.signature_valid, Some(false));
                assert_eq!(report.trust, None);
                assert!(!report.newkeys_sent);
                assert!(hs.into_service().is_none());
            }
        }
    }

    pub(crate) fn enabled() -> impl Iterator<Item = Composite> {
        [
            #[cfg(feature = "composite-44")]
            Composite::MlDsa44Ed25519,
            #[cfg(feature = "composite-87")]
            Composite::MlDsa87P384,
        ]
        .into_iter()
    }

    fn rekey(c: Composite, change_key: bool) {
        let (mut hs, peer, calls) = pending(c, Proof::Valid);
        let Some(Step::TrustDecisionRequired(id)) = hs.step_until_service() else {
            panic!("expected verified composite identity")
        };
        let original = host(c);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(id.blob, original);
        assert_eq!(id.algorithm.as_bytes(), c.name());
        assert_eq!(id.sha256, Sha256Fingerprint::of_blob(&original));
        let report = hs.report();
        assert_eq!(report.selected.unwrap().host_key_scheme(), Some(c.scheme()));
        assert_eq!(report.signature_valid, Some(true));
        let summary = report.host_key.unwrap();
        assert_eq!(summary.blob_len, original.len());
        assert_eq!(summary.fingerprint, id.sha256);
        assert_eq!(summary.algorithm, id.algorithm);
        let (mut service, mut peer) = finish(hs, peer);
        let initial = service.initial_exchange();
        assert_eq!(initial.host_key_scheme(), c.scheme());
        assert_eq!(initial.kex_method(), KexMethod::Curve25519);
        check_traffic(&mut service, &mut peer, 1);
        for round in [11, 21] {
            let previous = service.last_rekey();
            let mut rng = QueueRng::new(&[
                &[round; 16],
                &[round + 1; 32],
                &[round + 2; 32],
                &[round + 3; 32],
            ]);
            service.request_rekey().unwrap();
            let i_c = write(&mut service, &mut rng, &mut peer);
            check_offer(&i_c, c);
            let i_s = server_kexinit(HYBRID, c.name());
            service.feed(&peer.seal.seal(&i_s)).unwrap();
            let init = write(&mut service, &mut rng, &mut peer);
            let mut key = original.clone();
            if round == 21 && change_key {
                // Same scheme and entire ML-DSA component, different classical tail.
                *key.last_mut().unwrap() ^= 1;
            }
            let (mut reply, next) =
                exchange_with_host(round, &i_c, &i_s, &init, Some(peer.session), &key, |h| {
                    proof(c, &key, h)
                });
            if round == 21 && !change_key {
                *reply.last_mut().unwrap() ^= 1;
            }
            let wire = peer.seal.seal(&reply);
            let (last, prefix) = wire.split_last().unwrap();
            for fragment in prefix.chunks(53) {
                service.feed(fragment).unwrap();
                assert!(matches!(service.step(&mut rng), Ok(ServiceStep::NeedInput)));
            }
            service.feed(&[*last]).unwrap();
            if round == 21 {
                let error = if change_key {
                    ServiceError::HostKeyChanged
                } else {
                    ServiceError::Transport(HandshakeOutcome::SignatureInvalid)
                };
                assert_eq!(service.step(&mut rng).unwrap_err(), error);
                assert_eq!(calls.load(Ordering::Relaxed), 3);
                assert_eq!(service.initial_exchange(), initial);
                assert_eq!(service.last_rekey(), previous);
                assert_eq!(service.current_exchange(), previous.unwrap());
                assert_eq!(service.host_identity().blob, original);
                assert_eq!(service.send(&[192]).unwrap_err(), error);
                return;
            }
            assert_eq!(write(&mut service, &mut rng, &mut peer), [msg::NEWKEYS]);
            assert_eq!(calls.load(Ordering::Relaxed), 2);
            assert_eq!(service.last_rekey(), None);
            assert_eq!(service.current_exchange(), initial);
            service.feed(&peer.seal.seal(&[msg::NEWKEYS])).unwrap();
            assert!(matches!(service.step(&mut rng), Ok(ServiceStep::Rekeyed)));
            let completed = service.last_rekey().unwrap();
            assert_eq!(completed.kex_method(), KexMethod::MlKem768X25519);
            assert_eq!(completed.host_key_scheme(), c.scheme());
            assert_eq!(service.current_exchange(), completed);
            assert_eq!(service.initial_exchange(), initial);
            assert_eq!(service.host_identity().blob, original);
            peer = next;
            check_traffic(&mut service, &mut peer, round);
        }
    }

    #[test]
    fn composite_protected_rekey_requires_fresh_proof_and_exact_original_host() {
        for c in enabled() {
            rekey(c, false);
            rekey(c, true);
        }
    }
}
