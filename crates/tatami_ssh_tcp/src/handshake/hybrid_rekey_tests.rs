use super::provider_tests::{Ring, mpint, rsa_host_key, rsa_signature, server_kexinit};
use super::scripted::*;
use super::*;
use crate::transcript::fixtures::{V_C, V_S};
use crate::transcript::testing::QueueRng;
use fips203::ml_kem_768::{EK_LEN, EncapsKey, KG};
use fips203::traits::{Encaps, KeyGen, SerDes};
use tatami_ssh_keys::trust::TrustSource;
use x25519_dalek::{PublicKey, StaticSecret};

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use tatami_ssh_keys::trust::TrustDecision;
use tatami_ssh_wire::msg;

use crate::negotiate::{KexMethod, KexPolicy, NegotiationError};
use tatami_ssh_keys::SignatureScheme;

#[path = "composite_tests.rs"]
pub(crate) mod composite;

const HYBRID: &[u8] = b"mlkem768x25519-sha256";
const CLASSICAL: &[u8] = b"curve25519-sha256";
const RSA: &[u8] = b"rsa-sha2-512";

struct Peer {
    open: Sealer,
    seal: Sealer,
    session: [u8; 32],
}

// Independent server agreement, transcript and RFC 4253 key derivation. Check
// the injected entropy against both public components, not just their lengths.
fn exchange(
    round: u8,
    i_c: &[u8],
    i_s: &[u8],
    init: &[u8],
    session: Option<[u8; 32]>,
) -> (Vec<u8>, Peer) {
    exchange_with_host(round, i_c, i_s, init, session, &rsa_host_key(), |h| {
        let mut sig = string(RSA);
        sig.extend(string(&rsa_signature(h)));
        sig
    })
}

fn exchange_with_host(
    round: u8,
    i_c: &[u8],
    i_s: &[u8],
    init: &[u8],
    session: Option<[u8; 32]>,
    host: &[u8],
    sign: impl FnOnce(&[u8; 32]) -> Vec<u8>,
) -> (Vec<u8>, Peer) {
    assert_eq!(i_c[0], 20);
    assert_eq!(i_c[1..17], [round; 16]);
    let client = &init[5..];
    assert_eq!(init[0], 30);
    assert_eq!(init[1..], string(client));
    let (pq, x) = client.split_at(client.len() - 32);
    let x = PublicKey::from(<[u8; 32]>::try_from(x).unwrap());
    assert_eq!(x, PublicKey::from(&StaticSecret::from([round + 3; 32])));
    let secret = StaticSecret::from([round + 4; 32]);
    let shared = secret.diffie_hellman(&x).to_bytes();
    let mut server = Vec::new();
    let k = if i_s[17..].starts_with(&string(CLASSICAL)) {
        assert!(pq.is_empty());
        mpint(&shared)
    } else {
        let (expected, _) = KG::keygen_from_seed([round + 1; 32], [round + 2; 32]);
        assert_eq!(pq, expected.into_bytes());
        let ek = EncapsKey::try_from_bytes(pq.try_into().unwrap()).unwrap();
        let (kem, ct) = ek.encaps_from_seed(&[round + 5; 32]);
        server.extend(ct.into_bytes());
        string(
            &Sha256::new()
                .chain_update(kem.into_bytes())
                .chain_update(shared)
                .finalize(),
        )
    };
    server.extend(PublicKey::from(&secret).to_bytes());
    let mut hash = Sha256::new();
    for part in [V_C, V_S, i_c, i_s, host, client, &server] {
        hash.update(string(part));
    }
    let h: [u8; 32] = hash.chain_update(&k).finalize().into();
    let session = session.unwrap_or(h);
    let derive = |letter: u8| {
        Sha256::new()
            .chain_update(&k)
            .chain_update(h)
            .chain_update([letter])
            .chain_update(session)
            .finalize()
    };
    let direction = |key, iv| {
        Sealer::new(
            derive(key)[..16].try_into().unwrap(),
            derive(iv)[..12].try_into().unwrap(),
        )
    };
    let peer = Peer {
        open: direction(b'C', b'A'),
        seal: direction(b'D', b'B'),
        session,
    };
    let sig = sign(&h);
    let mut reply = alloc::vec![31];
    reply.extend(string(host));
    reply.extend(string(&server));
    reply.extend(string(&sig));
    (reply, peer)
}

fn initial_output(hs: &mut ClientHandshake) -> Vec<u8> {
    assert_eq!(hs.step_until_service(), Some(Step::Send));
    hs.take_output()
}

fn clear(packet: &[u8]) -> &[u8] {
    &packet[5..packet.len() - packet[4] as usize]
}

fn expected_offer(round: u8, policy: KexPolicy, hosts: &[u8]) -> Vec<u8> {
    let mut methods = match policy {
        KexPolicy::PreferHybrid => b"mlkem768x25519-sha256,curve25519-sha256".to_vec(),
        KexPolicy::RequireHybrid => HYBRID.to_vec(),
        KexPolicy::ClassicalOnly => CLASSICAL.to_vec(),
    };
    if round == 1 {
        methods.extend(b",ext-info-c,kex-strict-c-v00@openssh.com,kex-strict-c");
    }
    let mut packet = server_kexinit(&methods, hosts);
    packet[1..17].fill(round);
    packet
}

const DEFAULT_HOSTS: &[u8] = b"ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256";

fn establish(policy: KexPolicy, method: &[u8]) -> (ServiceTransport, Peer) {
    let config = HandshakeConfig {
        software_version: String::from("tatami_0.1.0"),
        kex_policy: policy,
        ..HandshakeConfig::default()
    };
    let mut rng = QueueRng::new(&[&[1; 16], &[2; 32], &[3; 32], &[4; 32], &PADDING_SEED]);
    let mut hs =
        ClientHandshake::with_signature_provider(config, &mut rng, Box::new(Ring)).unwrap();
    let first = initial_output(&mut hs);
    let i_c = clear(
        first
            .strip_prefix(V_C)
            .unwrap()
            .strip_prefix(b"\r\n")
            .unwrap(),
    );
    assert_eq!(i_c, expected_offer(1, policy, DEFAULT_HOSTS));
    let i_s = server_kexinit(method, RSA);
    hs.feed(&[V_S, b"\r\n", &packet(&i_s)].concat());
    let init = initial_output(&mut hs);
    let (reply, peer) = exchange(1, i_c, &i_s, clear(&init), None);
    hs.feed(&packet(&reply));
    let Some(Step::TrustDecisionRequired(id)) = hs.step_until_service() else {
        panic!("expected RSA trust decision")
    };
    assert_eq!(id.blob, rsa_host_key());
    finish(hs, peer)
}

fn finish(hs: ClientHandshake, peer: Peer) -> (ServiceTransport, Peer) {
    finish_with_trust(
        hs,
        peer,
        TrustDecision::Trusted {
            source: TrustSource::PinnedFingerprint,
        },
    )
}

fn finish_with_trust(
    mut hs: ClientHandshake,
    mut peer: Peer,
    decision: TrustDecision,
) -> (ServiceTransport, Peer) {
    hs.provide_trust(decision);
    assert_eq!(clear(&initial_output(&mut hs)), [21]);
    hs.feed(&packet(&[21]));
    assert_eq!(
        peer.open.open(&initial_output(&mut hs)).0[0],
        msg::SERVICE_REQUEST
    );
    hs.feed(&peer.seal.seal(&service_accept_payload(b"ssh-userauth")));
    assert_eq!(hs.step_until_service(), None);
    (hs.into_service().unwrap(), peer)
}

fn write(service: &mut ServiceTransport, rng: &mut QueueRng, peer: &mut Peer) -> Vec<u8> {
    let ServiceStep::Write(bytes) = service.step(rng).unwrap() else {
        panic!("expected protected output")
    };
    let (payload, used) = peer.open.open(&bytes);
    assert_eq!(used, bytes.len());
    payload
}

fn traffic(service: &mut ServiceTransport, peer: &mut Peer, round: u8) {
    assert_eq!(service.host_identity().blob, rsa_host_key());
    check_traffic(service, peer, round);
}

fn check_traffic(service: &mut ServiceTransport, peer: &mut Peer, round: u8) {
    assert!(service.session_id().as_bytes() == &peer.session);
    let wire = service.send(&[192, round]).unwrap();
    assert_eq!(peer.open.open(&wire), (alloc::vec![192, round], wire.len()));
    service.feed(&peer.seal.seal(&[193, round])).unwrap();
    assert!(
        matches!(service.step(&mut QueueRng::new(&[])), Ok(ServiceStep::Payload(p)) if p == [193, round])
    );
}

#[test]
fn classical_to_hybrid_then_fresh_hybrid_with_retained_rsa_provider() {
    let (mut service, mut peer) = establish(KexPolicy::PreferHybrid, CLASSICAL);
    let initial = service.initial_exchange();
    assert_eq!(initial.kex_method(), KexMethod::Curve25519);
    assert_eq!(initial.host_key_scheme(), SignatureScheme::RsaSha2_512);
    assert_eq!(service.last_rekey(), None);
    assert_eq!(service.current_exchange(), initial);
    traffic(&mut service, &mut peer, 1);
    for round in [11, 21, 31, 41] {
        let previous = service.last_rekey();
        let mut rng = QueueRng::new(&[
            &[round; 16],
            &[round + 1; 32],
            &[round + 2; 32],
            &[round + 3; 32],
        ]);
        service.request_rekey().unwrap();
        let i_c = write(&mut service, &mut rng, &mut peer);
        assert_eq!(
            i_c,
            expected_offer(round, KexPolicy::PreferHybrid, DEFAULT_HOSTS)
        );
        let method = if round == 31 { CLASSICAL } else { HYBRID };
        let i_s = server_kexinit(method, RSA);
        service.feed(&peer.seal.seal(&i_s)).unwrap();
        let init = write(&mut service, &mut rng, &mut peer);
        assert_eq!(rng.remaining(), 0);
        assert_eq!(
            init.len(),
            5 + 32 + if method == HYBRID { EK_LEN } else { 0 }
        );
        let (mut reply, next) = exchange(round, &i_c, &i_s, &init, Some(peer.session));
        if round == 41 {
            // A retained identity is not a substitute for a fresh RSA verification.
            *reply.last_mut().unwrap() ^= 1;
            service.feed(&peer.seal.seal(&reply)).unwrap();
            assert!(matches!(
                service.step(&mut rng),
                Err(ServiceError::Transport(HandshakeOutcome::SignatureInvalid))
            ));
            assert_eq!(service.initial_exchange(), initial);
            assert_eq!(service.last_rekey(), previous);
            assert!(service.send(&[192]).is_err());
            return;
        }
        service.feed(&peer.seal.seal(&reply)).unwrap();
        assert_eq!(write(&mut service, &mut rng, &mut peer), [21]);
        assert_eq!(service.last_rekey(), previous);
        assert_eq!(service.current_exchange(), previous.unwrap_or(initial));
        service.feed(&peer.seal.seal(&[21])).unwrap();
        assert!(matches!(service.step(&mut rng), Ok(ServiceStep::Rekeyed)));
        let completed = service.last_rekey().unwrap();
        let expected = if method == HYBRID {
            KexMethod::MlKem768X25519
        } else {
            KexMethod::Curve25519
        };
        assert_eq!(completed.kex_method(), expected);
        assert_eq!(completed.host_key_scheme(), SignatureScheme::RsaSha2_512);
        assert_eq!(service.initial_exchange(), initial);
        assert_eq!(service.current_exchange(), completed);
        peer = next;
        traffic(&mut service, &mut peer, round);
    }
}

#[test]
fn automatic_hybrid_rekey_counts_large_method_packets() {
    use core::time::Duration;
    let now = Duration::ZERO;
    let (service, mut peer) = establish(KexPolicy::RequireHybrid, HYBRID);
    let policy = RekeyPolicy {
        max_packets: 2,
        ..Default::default()
    };
    let mut c = service
        .schedule(policy, LifetimeQuota::Unlimited, now, now)
        .unwrap();
    let initial = c.initial_exchange();
    assert_eq!(initial.kex_method(), KexMethod::MlKem768X25519);
    assert_eq!(initial.host_key_scheme(), SignatureScheme::RsaSha2_512);
    assert_eq!(c.current_exchange(), initial);
    assert_eq!(c.last_rekey(), None);
    let wire = c.send(now, &[192, 1]).unwrap();
    assert_eq!(peer.open.open(&wire), (alloc::vec![192, 1], wire.len()));
    assert!(c.is_rekeying());
    let mut rng = QueueRng::new(&[&[11; 16], &[12; 32], &[13; 32], &[14; 32]]);
    let mut write = |c: &mut ScheduledTransport| {
        let ServiceStep::Write(wire) = c.step(now, &mut rng).unwrap() else {
            panic!("expected hybrid output")
        };
        let (payload, used) = peer.open.open(&wire);
        assert_eq!(used, wire.len());
        (payload, used as u64)
    };
    let (i_c, proposal_bytes) = write(&mut c);
    let i_s = server_kexinit(HYBRID, RSA);
    let proposal = peer.seal.seal(&i_s);
    c.feed(now, &proposal).unwrap();
    let (init, method_bytes) = write(&mut c);
    assert_eq!(init.len(), 5 + EK_LEN + 32);
    assert_eq!(
        (c.sent().packets, c.sent().bytes),
        (4, 52 + 36 + proposal_bytes + method_bytes)
    );
    let (reply, mut next) = exchange(11, &i_c, &i_s, &init, Some(peer.session));
    let reply = peer.seal.seal(&reply);
    c.feed(now, &reply).unwrap();
    assert_eq!(write(&mut c).0, [21]);
    assert_eq!(c.last_rekey(), None);
    assert_eq!(c.current_exchange(), initial);
    assert_eq!((c.sent().packets, c.sent().bytes), (0, 0));
    assert_eq!(
        (c.received().packets, c.received().bytes),
        (3, 52 + (proposal.len() + reply.len()) as u64)
    );
    c.feed(now, &peer.seal.seal(&[21])).unwrap();
    assert_eq!(c.step(now, &mut rng).unwrap(), ServiceStep::Rekeyed);
    assert_eq!(c.initial_exchange(), initial);
    assert_eq!(c.last_rekey(), Some(initial));
    assert_eq!(c.current_exchange(), initial);
    assert!(c.session_id().as_bytes() == &next.session);
    assert_eq!(c.host_identity().blob, rsa_host_key());
    let wire = c.send(now, &[192, 2]).unwrap();
    assert_eq!(next.open.open(&wire), (alloc::vec![192, 2], wire.len()));
    c.feed(now, &next.seal.seal(&[193, 2])).unwrap();
    assert_eq!(
        c.step(now, &mut rng).unwrap(),
        ServiceStep::Payload(alloc::vec![193, 2])
    );
    assert!(!c.is_rekeying());
}

#[test]
fn hybrid_rekey_fails_closed_on_partial_entropy() {
    let (mut service, _) = establish(KexPolicy::RequireHybrid, HYBRID);
    service.request_rekey().unwrap();
    // Cookie and d are available, but not the second ML-KEM seed.
    let mut rng = QueueRng::new(&[&[9; 48]]);
    assert_eq!(service.step(&mut rng), Err(ServiceError::Entropy));
    assert_eq!(service.step(&mut client_rng()), Err(ServiceError::Entropy));
}

#[test]
fn require_hybrid_refuses_classical_rekey() {
    let (mut service, mut peer) = establish(KexPolicy::RequireHybrid, HYBRID);
    let mut rng = QueueRng::new(&[&[9; 112]]);
    service.request_rekey().unwrap();
    let proposal = write(&mut service, &mut rng, &mut peer);
    assert!(proposal[17..].starts_with(&string(HYBRID)));
    service
        .feed(&peer.seal.seal(&server_kexinit(CLASSICAL, RSA)))
        .unwrap();
    assert!(matches!(
        service.step(&mut rng),
        Err(ServiceError::Transport(
            HandshakeOutcome::NegotiationFailed(NegotiationError::NoCommonKex)
        ))
    ));
    assert!(service.step(&mut rng).is_err());
    assert!(service.send(&[192]).is_err());
    assert_eq!(
        service.initial_exchange().kex_method(),
        KexMethod::MlKem768X25519
    );
    assert_eq!(
        service.initial_exchange().host_key_scheme(),
        SignatureScheme::RsaSha2_512
    );
    assert_eq!(service.last_rekey(), None);
    assert_eq!(service.current_exchange(), service.initial_exchange());
}
