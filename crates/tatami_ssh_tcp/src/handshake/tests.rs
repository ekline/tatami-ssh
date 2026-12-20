use super::padding::PaddingSource;
use super::scripted::*;
use super::*;
use crate::transcript::fixtures::*;
use crate::transcript::testing::QueueRng;
use tatami_ssh_keys::trust::{HostTrustPolicy, PinnedSha256, TrustSource};

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use rand_core::RngCore;
use tatami_ssh_keys::algorithm::SignatureScheme;
use tatami_ssh_keys::blob::{PublicKeyBlob, SignatureBlob};
use tatami_ssh_keys::error::KeyError;
use tatami_ssh_keys::fingerprint::Sha256Fingerprint;
use tatami_ssh_keys::host_key::HostKey;
use tatami_ssh_keys::trust::{TrustDecision, UntrustedReason};
use tatami_ssh_wire::ext_info::ExtInfoError;
use tatami_ssh_wire::kex::KexEcdhInit;
use tatami_ssh_wire::msg;
use tatami_ssh_wire::transport::{Disconnect, disconnect_reason};

use crate::ident::IdentError;
use crate::initial::InputOverflow;
use crate::negotiate::{KexPolicy, NegotiationError};
use crate::packet::PacketError;
use crate::transcript::KexError;

fn config() -> HandshakeConfig {
    HandshakeConfig {
        software_version: String::from("tatami_0.1.0"),
        kex_policy: KexPolicy::ClassicalOnly, // fixed RFC 8731 transcript and signature
        ..HandshakeConfig::default()
    }
}

fn handshake(config: HandshakeConfig) -> ClientHandshake {
    ClientHandshake::new(config, &mut client_rng()).unwrap()
}

fn pin() -> PinnedSha256 {
    PinnedSha256(Sha256Fingerprint::of_blob(&k_s()))
}

fn trusted() -> TrustDecision {
    TrustDecision::Trusted {
        source: TrustSource::PinnedFingerprint,
    }
}

/// Drives `hs` on the buffered input until it blocks, collecting output
/// and answering trust with `decision`.
fn drive(hs: &mut ClientHandshake, decision: TrustDecision) -> (Vec<u8>, Option<HandshakeOutcome>) {
    let mut written = Vec::new();
    loop {
        match hs.step() {
            Step::NeedMore => return (written, None),
            Step::Send => written.extend(hs.take_output()),
            Step::TrustDecisionRequired(id) => {
                assert!(pin().decide(&id.as_identity()).is_trusted());
                hs.provide_trust(decision);
            }
            Step::Finished(o) => return (written, Some(*o)),
        }
    }
}

/// Parses the client's unprotected packets from `written` after the
/// identification line, returning payloads.
fn client_payloads(written: &[u8]) -> Vec<Vec<u8>> {
    let mut rest = written;
    let ident_end = rest.iter().position(|&b| b == b'\n').unwrap() + 1;
    assert_eq!(&rest[..ident_end], b"SSH-2.0-tatami_0.1.0\r\n");
    rest = &rest[ident_end..];
    let mut payloads = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        let pad = rest[4] as usize;
        payloads.push(rest[5..4 + len - pad].to_vec());
        rest = &rest[4 + len..];
    }
    payloads
}

/// Full server transcript up to and including NEWKEYS.
fn server_to_newkeys(script: &Script) -> Vec<u8> {
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n");
    wire.extend(packet(&script.i_s));
    wire.extend(packet(&ecdh_reply(&script.signature)));
    wire.extend(packet(&[21]));
    wire
}

fn server_protected(script: &Script, service: &[u8]) -> Vec<u8> {
    let mut sealer = Sealer::new(&script.key_d, &script.iv_b);
    let mut wire = Vec::new();
    if script.ext_info {
        wire.extend(sealer.seal(&ext_info_payload()));
    }
    wire.extend(sealer.seal(&service_accept_payload(service)));
    wire
}

#[test]
fn fixtures_are_self_consistent() {
    // The Python H equals an independent sha2 computation over the same
    // transcript, for every script.
    for s in [strict(), guess(), plain()] {
        assert_eq!(independent_h(&s.i_s), s.h);
    }
    // Bob's provider-side agreement with Alice's public value is K.
    assert_eq!(bob_shared_secret_with(&ALICE_PUBLIC), SHARED_K);
    // The Python signature verifies under the host key with tatami_ssh_keys.
    let k_s = k_s();
    let blob = PublicKeyBlob::decode(&k_s).unwrap();
    let key = HostKey::from_blob(&blob).unwrap();
    let mut sig_blob = string(b"ssh-ed25519");
    sig_blob.extend(string(&SIGNATURE));
    key.verify(
        SignatureScheme::Ed25519,
        &H,
        &SignatureBlob::decode(&sig_blob).unwrap(),
        None,
    )
    .unwrap();
    // The strict script's I_S equals the transcript fixture's I_S.
    assert_eq!(strict().i_s, i_s());
}

#[test]
fn construction_queues_identification_and_kexinit_with_the_injected_cookie() {
    let mut hs = handshake(config());
    assert_eq!(hs.phase(), Phase::ServerIdentification);
    assert_eq!(hs.step(), Step::Send);
    let out = hs.take_output();
    let payloads = client_payloads(&out);
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0], i_c(), "I_C matches the hand-built fixture");
    assert_eq!(hs.step(), Step::NeedMore);
    let r = hs.report();
    assert_eq!(r.client_identification, V_C);
    assert_eq!(r.advertised.client.cookie, CLIENT_COOKIE);
    assert!(r.strict_kex.offered_pre_standard);
    assert!(r.strict_kex.offered_standard);
    assert!(!r.strict_kex.negotiated);
    assert_eq!(r.send_sequence, 1);
    assert!(!r.user_authenticated);
}

#[test]
fn construction_failures_are_errors() {
    let bad = HandshakeConfig {
        software_version: String::from("has space"),
        ..config()
    };
    assert!(matches!(
        ClientHandshake::new(bad, &mut client_rng()),
        Err(HandshakeInitError::Identification(_))
    ));
    // 79 bytes: the padding seed draw fails.
    let mut short = QueueRng::new(&[&[0u8; 79]]);
    assert!(matches!(
        ClientHandshake::new(config(), &mut short),
        Err(HandshakeInitError::Entropy(_))
    ));
    let mut none = QueueRng::new(&[]);
    assert!(matches!(
        ClientHandshake::new(config(), &mut none),
        Err(HandshakeInitError::Entropy(_))
    ));
}

#[test]
fn hybrid_reply_cannot_switch_to_classical_even_when_both_were_offered() {
    let mut rng = QueueRng::new(&[
        &CLIENT_COOKIE,
        &[1; 32],
        &[2; 32],
        &ALICE_SECRET,
        &PADDING_SEED,
    ]);
    let mut hs = ClientHandshake::new(
        HandshakeConfig {
            kex_policy: KexPolicy::PreferHybrid,
            ..config()
        },
        &mut rng,
    )
    .unwrap();
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n");
    wire.extend(packet(&kexinit(
        0x53,
        b"curve25519-sha256,mlkem768x25519-sha256,kex-strict-s",
        false,
    )));
    // A valid classical-sized share is not a valid S_REPLY for the selected hybrid.
    wire.extend(packet(&ecdh_reply(&SIGNATURE)));
    wire.extend(packet(&[msg::NEWKEYS]));
    hs.feed(&wire);
    let mut written = Vec::new();
    for _ in 0..2 {
        // identification + KEXINIT, then the hybrid init
        assert_eq!(hs.step(), Step::Send);
        written.extend(hs.take_output());
    }
    assert_eq!(hs.step(), Step::Send); // the final DISCONNECT
    let rejection = HandshakeOutcome::ProtocolError(ProtocolViolation::Kex(
        KexError::HybridServerShareLength { found: 32 },
    ));
    assert_eq!(hs.report().outcome.as_ref(), Some(&rejection));
    assert_eq!(
        hs.input_ended(),
        rejection,
        "EOF cannot replace the rejection"
    );
    written.extend(hs.take_output());
    assert_eq!(hs.step(), Step::Finished(Box::new(rejection)));
    let packets = client_payloads(&written);
    assert_eq!(packets.len(), 3);
    assert_eq!(packets[0][0], msg::KEXINIT);
    let init = KexEcdhInit::decode(&packets[1]).unwrap();
    assert_eq!(init.client_ephemeral.len(), 1216);
    assert_eq!(&init.client_ephemeral[1184..], &ALICE_PUBLIC);
    let disconnect = Disconnect::decode(&packets[2]).unwrap();
    assert_eq!(
        disconnect.reason_code,
        disconnect_reason::KEY_EXCHANGE_FAILED
    );
    let report = hs.report();
    assert_eq!(
        report.selected.unwrap().kex_method(),
        Some(crate::negotiate::KexMethod::MlKem768X25519)
    );
    assert!(report.signature_valid.is_none() && report.trust.is_none());
    assert!(!report.newkeys_sent && !report.newkeys_received);
    assert!(hs.session_id().is_none());
}

// Coalesce all handshake bytes and a caller-chosen suffix into one read.
fn drive_to_service(hs: &mut ClientHandshake, script: &Script, suffix: &[u8]) -> Vec<u8> {
    let mut wire = server_to_newkeys(script);
    wire.extend(server_protected(script, b"ssh-userauth"));
    wire.extend_from_slice(suffix);
    hs.feed(&wire);
    let mut written = Vec::new();
    while let Some(step) = hs.step_until_service() {
        match step {
            Step::Send => written.extend(hs.take_output()),
            Step::TrustDecisionRequired(id) => hs.provide_trust(pin().decide(&id.as_identity())),
            other => panic!("expected accepted service, got {other:?}"),
        }
    }
    assert_eq!(hs.pending_bytes(), suffix.len());
    written
}

#[test]
fn handoff_preserves_pipelined_bytes_and_both_packet_directions() {
    for script in [strict(), plain()] {
        let mut peer = Sealer::new(&script.key_d, &script.iv_b);
        if script.ext_info {
            peer.seal(&ext_info_payload());
        }
        peer.seal(&service_accept_payload(b"ssh-userauth"));
        let ignored = peer.seal(&[msg::IGNORE, 0, 0, 0, 0]);
        let first = peer.seal(&[192, 1]);
        let second = peer.seal(&[192, 2]);
        let mut suffix = ignored;
        suffix.extend(first);
        suffix.extend_from_slice(&second[..3]);
        let mut hs = handshake(config());
        let written = drive_to_service(&mut hs, &script, &suffix);
        let before = hs.report();
        assert_eq!(before.protected_packets_sent, 1);
        let mut service = hs.into_service().unwrap();
        assert_eq!(service.session_id().as_bytes(), &script.h);
        assert_eq!(service.host_identity().blob, k_s());
        assert_eq!(service.ext_info().received, script.ext_info);
        assert_eq!(
            service.step(&mut client_rng()).unwrap(),
            ServiceStep::Payload(alloc::vec![192, 1])
        );
        assert_eq!(
            service.step(&mut client_rng()).unwrap(),
            ServiceStep::NeedInput
        );
        service.feed(&second[3..]).unwrap();
        assert_eq!(
            service.step(&mut client_rng()).unwrap(),
            ServiceStep::Payload(alloc::vec![192, 2])
        );
        assert_eq!(service.core.link.recv.seq, before.receive_sequence + 3);

        // The independently keyed peer opens SERVICE_REQUEST, then the
        // caller's packet: no extra disconnect or reset nonce in between.
        let mut opener = Sealer::new(&script.key_c, &script.iv_a);
        let mut tail = &written[written.iter().position(|&b| b == b'\n').unwrap() + 1..];
        for _ in 0..3 {
            let len = u32::from_be_bytes(tail[..4].try_into().unwrap()) as usize;
            tail = &tail[4 + len..];
        }
        let (request, n) = opener.open(tail);
        assert_eq!(request[0], msg::SERVICE_REQUEST);
        assert_eq!(n, tail.len());
        assert_eq!(opener.open(&service.send(&[192, 3]).unwrap()).0, [192, 3]);
        assert_eq!(service.core.link.send.seq, before.send_sequence + 1);
    }
}

// The verified identity always accompanies the trust-decision phase and an
// accepted service. Neither state below can be produced through the public
// API; they are forced to pin what replaced the former panics.
#[test]
fn a_missing_identity_fails_closed_instead_of_panicking() {
    let script = strict();
    let mut hs = handshake(config());
    hs.feed(&server_to_newkeys(&script));
    loop {
        match hs.step() {
            Step::Send => drop(hs.take_output()),
            Step::TrustDecisionRequired(_) => break,
            other => panic!("expected a trust question, got {other:?}"),
        }
    }
    hs.identity = None;
    assert_eq!(
        hs.step(),
        Step::Finished(Box::new(HandshakeOutcome::UnexpectedMessage {
            number: msg::KEX_ECDH_REPLY,
            phase: Phase::TrustDecision,
        }))
    );
    assert!(hs.take_output().is_empty());

    let mut hs = handshake(config());
    drive_to_service(&mut hs, &script, &[]);
    hs.identity = None;
    assert!(hs.into_service().is_none());
}

#[test]
fn handoff_is_not_available_before_acceptance_or_after_disconnect() {
    let script = strict();
    let mut hs = handshake(config());
    hs.feed(&server_to_newkeys(&script));
    drive(&mut hs, trusted());
    assert!(hs.into_service().is_none());
    let mut hs = handshake(config());
    drive_to_service(&mut hs, &script, &[]);
    assert_eq!(hs.step(), Step::Send); // Chose the diagnostic exit instead.
    hs.take_output();
    assert!(hs.into_service().is_none());
}

#[test]
fn service_packet_errors_prevent_further_use() {
    let script = plain();
    let mut peer = Sealer::new(&script.key_d, &script.iv_b);
    peer.seal(&service_accept_payload(b"ssh-userauth"));
    let rekey = peer.seal(&script.i_s);
    let mut tampered = rekey.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let mut hs = handshake(config());
    drive_to_service(&mut hs, &script, &rekey);
    let mut service = hs.into_service().unwrap();
    assert!(matches!(
        service.step(&mut client_rng()),
        Ok(ServiceStep::Write(_))
    ));
    assert!(service.is_rekeying());

    let mut hs = handshake(config());
    drive_to_service(&mut hs, &script, &tampered);
    let mut service = hs.into_service().unwrap();
    let expected = ServiceError::Transport(HandshakeOutcome::TagMismatch);
    assert_eq!(service.step(&mut client_rng()), Err(expected.clone()));
    assert_eq!(service.send(&[192]), Err(expected.clone()));
    assert_eq!(service.feed(&[]), Err(expected));
}

#[test]
fn service_packet_budget_includes_the_initial_exchange() {
    let mut hs = handshake(HandshakeConfig {
        max_protected_packets: 2,
        ..config()
    });
    drive_to_service(&mut hs, &plain(), &[]);
    let mut service = hs.into_service().unwrap();
    service.send(&[192]).unwrap();
    assert_eq!(
        service.send(&[192]),
        Err(ServiceError::Transport(HandshakeOutcome::Limit(
            LimitKind::ProtectedPackets { limit: 2 }
        )))
    );
}

#[test]
fn full_strict_handshake_completes() {
    let script = strict();
    let mut hs = handshake(config());
    hs.feed(&server_to_newkeys(&script));
    let (written, end) = drive(&mut hs, trusted());
    assert_eq!(end, None);
    assert_eq!(hs.phase(), Phase::Service);
    // Client sent: ident, KEXINIT, ECDH_INIT, NEWKEYS (unprotected), then
    // a protected SERVICE_REQUEST.
    let unprotected_len = written.len() - 52; // SERVICE_REQUEST: 4 + 32 + 16
    let payloads = client_payloads(&written[..unprotected_len]);
    assert_eq!(payloads.len(), 3);
    assert_eq!(payloads[0], i_c());
    let mut ecdh_init = alloc::vec![30u8];
    ecdh_init.extend(string(&ALICE_PUBLIC));
    assert_eq!(payloads[1], ecdh_init);
    assert_eq!(payloads[2], [21]);
    let mut opener = Sealer::new(&script.key_c, &script.iv_a);
    let (payload, total) = opener.open(&written[unprotected_len..]);
    assert_eq!(total, 52);
    let mut expected = alloc::vec![5u8];
    expected.extend(string(b"ssh-userauth"));
    assert_eq!(payload, expected);

    let r = hs.report();
    assert_eq!(r.kexinit_was_first_packet, Some(true));
    assert!(r.strict_kex.negotiated);
    assert!(r.newkeys_sent && r.newkeys_received);
    assert_eq!(r.signature_valid, Some(true));
    assert_eq!(r.trust, Some(trusted()));
    // Strict: both sequence numbers were reset at NEWKEYS.
    assert_eq!(
        r.send_sequence, 1,
        "SERVICE_REQUEST was packet 0 after reset"
    );
    assert_eq!(r.receive_sequence, 0);
    assert_eq!(r.protected_packets_sent, 1);
    assert_eq!(hs.session_id().unwrap().as_bytes(), &script.h);
    let selected = r.selected.unwrap();
    assert_eq!(selected.kex, "curve25519-sha256");
    assert_eq!(selected.host_key, "ssh-ed25519");
    assert_eq!(
        selected.encryption_client_to_server,
        "aes128-gcm@openssh.com"
    );
    assert_eq!(selected.mac_server_to_client.as_str(), "implicit (AEAD)");
    assert!(selected.ext_info);
    let hk = r.host_key.unwrap();
    assert_eq!(hk.algorithm, "ssh-ed25519");
    assert_eq!(hk.blob_len, 51);
    assert_eq!(hk.fingerprint, Sha256Fingerprint::of_blob(&k_s()));

    // Server protected: EXT_INFO then SERVICE_ACCEPT.
    hs.feed(&server_protected(&script, b"ssh-userauth"));
    let (written, end) = drive(&mut hs, trusted());
    assert_eq!(end, Some(HandshakeOutcome::Completed));
    let (payload, total) = opener.open(&written);
    assert_eq!(total, written.len());
    let mut expected = alloc::vec![1u8, 0, 0, 0, 11];
    expected.extend(string(COMPLETE_DESCRIPTION));
    expected.extend(string(b""));
    assert_eq!(payload, expected);
    let r = hs.report();
    assert_eq!(r.outcome, Some(HandshakeOutcome::Completed));
    assert_eq!(r.service_accepted.as_deref(), Some("ssh-userauth"));
    let ext = r.ext_info.unwrap();
    assert!(ext.received);
    assert_eq!(
        ext.server_sig_algs,
        Some(alloc::vec![String::from("ssh-ed25519")])
    );
    assert_eq!(ext.extension_names, ["server-sig-algs"]);
    assert_eq!(r.protected_packets_received, 2);
    assert_eq!(r.protected_packets_sent, 2);
    assert_eq!(r.receive_sequence, 2);
    assert_eq!(r.send_sequence, 2);
    assert!(r.outcome.unwrap().is_complete());
    assert!(matches!(hs.step(), Step::Finished(o) if *o == HandshakeOutcome::Completed));
    assert_eq!(hs.input_ended(), HandshakeOutcome::Completed);
}

#[test]
fn byte_at_a_time_matches_all_at_once() {
    let script = strict();
    let mut wire = server_to_newkeys(&script);
    wire.extend(server_protected(&script, b"ssh-userauth"));
    let mut all = handshake(config());
    all.feed(&wire);
    let (written_all, end_all) = drive(&mut all, trusted());

    let mut one = handshake(config());
    let mut written_one = Vec::new();
    let mut end_one = None;
    for b in &wire {
        one.feed(&[*b]);
        let (w, e) = drive(&mut one, trusted());
        written_one.extend(w);
        if e.is_some() {
            end_one = e;
            break;
        }
    }
    assert_eq!(end_all, Some(HandshakeOutcome::Completed));
    assert_eq!(end_one, end_all);
    assert_eq!(written_one, written_all);
    assert_eq!(one.report(), all.report());
}

#[test]
fn plain_server_without_strict_or_ext_info() {
    let script = plain();
    let mut hs = handshake(config());
    let mut wire = server_to_newkeys(&script);
    wire.extend(server_protected(&script, b"ssh-userauth"));
    hs.feed(&wire);
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(end, Some(HandshakeOutcome::Completed));
    let r = hs.report();
    assert!(!r.strict_kex.negotiated);
    assert!(!r.strict_kex.server_pre_standard && !r.strict_kex.server_standard);
    assert!(!r.selected.as_ref().unwrap().ext_info);
    let ext = r.ext_info.unwrap();
    assert!(!ext.received);
    // No reset: KEXINIT 0, ECDH_INIT 1, NEWKEYS 2, SERVICE_REQUEST 3, DISCONNECT 4.
    assert_eq!(r.send_sequence, 5);
    assert_eq!(r.receive_sequence, 4);
    assert_eq!(r.protected_packets_received, 1);
}

#[test]
fn server_guess_wrong_discards_one_kex_packet() {
    let script = guess();
    let mut hs = handshake(config());
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n");
    wire.extend(packet(&script.i_s));
    // The server's guessed DH packet (number 31 under group14 = KEXDH_REPLY,
    // here with junk contents) must be ignored.
    wire.extend(packet(&[31, 0xde, 0xad]));
    wire.extend(packet(&ecdh_reply(&script.signature)));
    wire.extend(packet(&[21]));
    wire.extend(server_protected(&script, b"ssh-userauth"));
    hs.feed(&wire);
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(end, Some(HandshakeOutcome::Completed));
    let r = hs.report();
    assert!(r.server_guess_discarded);
    assert!(r.selected.as_ref().unwrap().server_guess_wrong);
    assert!(r.strict_kex.negotiated);
    assert_eq!(hs.session_id().unwrap().as_bytes(), &script.h);
}

#[test]
fn non_strict_wrong_guess_consumes_ignore_not_the_reply() {
    let mut hs = handshake(config());
    hs.feed(V_S);
    hs.feed(b"\r\n");
    hs.feed(&packet(&kexinit(
        0x47,
        b"diffie-hellman-group14-sha256,curve25519-sha256",
        true,
    )));
    let ignore = packet(&[msg::IGNORE, 0, 0, 0, 0]);
    let (last, prefix) = ignore.split_last().unwrap();
    hs.feed(prefix);
    assert_eq!(drive(&mut hs, trusted()).1, None);
    assert!(!hs.report().server_guess_discarded);
    assert_eq!(hs.report().receive_sequence, 1);

    hs.feed(&[*last]);
    hs.feed(&packet(&[msg::KEX_ECDH_REPLY, 0])); // truncated host key length
    let (_, end) = drive(&mut hs, trusted());
    let r = hs.report();
    assert!(r.server_guess_discarded);
    assert!(r.skipped_messages.is_empty());
    assert_eq!(r.receive_sequence, 3);
    assert!(matches!(
        end,
        Some(HandshakeOutcome::ProtocolError(
            ProtocolViolation::Message {
                number: msg::KEX_ECDH_REPLY,
                ..
            }
        ))
    ));
}

#[test]
fn strict_initial_wrong_guess_still_rejects_ignore() {
    let mut hs = handshake(config());
    hs.feed(V_S);
    hs.feed(b"\r\n");
    hs.feed(&packet(&guess().i_s));
    hs.feed(&packet(&[msg::IGNORE, 0, 0, 0, 0]));
    assert_eq!(
        drive(&mut hs, trusted()).1,
        Some(HandshakeOutcome::StrictKexViolation {
            detail: String::from("SSH_MSG_IGNORE (2) during the initial key exchange")
        })
    );
    assert!(!hs.report().server_guess_discarded);
}

#[test]
fn wrong_pin_stops_before_newkeys() {
    let script = strict();
    let mut hs = handshake(config());
    hs.feed(&server_to_newkeys(&script));
    let untrusted = TrustDecision::Untrusted {
        reason: UntrustedReason::FingerprintMismatch,
    };
    let (written, end) = drive(&mut hs, untrusted);
    assert_eq!(
        end,
        Some(HandshakeOutcome::HostNotTrusted {
            reason: UntrustedReason::FingerprintMismatch
        })
    );
    let payloads = client_payloads(&written);
    assert_eq!(payloads.len(), 2, "KEXINIT and ECDH_INIT only");
    assert!(payloads.iter().all(|p| p[0] != 21), "no NEWKEYS");
    let r = hs.report();
    assert!(!r.newkeys_sent);
    assert_eq!(r.signature_valid, Some(true));
    assert_eq!(r.trust, Some(untrusted));
    assert_eq!(r.outcome.as_ref().unwrap().code(), "host_not_trusted");
    // The server's NEWKEYS was buffered but never consumed.
    assert_eq!(hs.pending_bytes(), 16);
}

#[test]
fn trust_decision_blocks_until_answered() {
    let script = strict();
    let mut hs = handshake(config());
    hs.feed(&server_to_newkeys(&script));
    loop {
        match hs.step() {
            Step::Send => {
                hs.take_output();
            }
            Step::TrustDecisionRequired(id) => {
                assert_eq!(id.algorithm, "ssh-ed25519");
                assert_eq!(id.blob, k_s());
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(hs.phase(), Phase::TrustDecision);
    // Asked again, still waiting; nothing was sent; more input is held.
    assert!(matches!(hs.step(), Step::TrustDecisionRequired(_)));
    assert!(hs.take_output().is_empty());
    hs.feed(&server_protected(&script, b"ssh-userauth"));
    assert!(matches!(hs.step(), Step::TrustDecisionRequired(_)));
    assert!(!hs.report().newkeys_sent);
    hs.provide_trust(trusted());
    assert_eq!(hs.step(), Step::Send);
    // provide_trust outside the phase is ignored.
    hs.provide_trust(TrustDecision::Untrusted {
        reason: UntrustedReason::NoPolicy,
    });
    assert_eq!(hs.report().trust, Some(trusted()));
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(end, Some(HandshakeOutcome::Completed));
}

#[test]
fn flipped_signature_byte_is_fatal() {
    let script = strict();
    for index in [0usize, 31, 63] {
        let mut hs = handshake(config());
        let mut sig = script.signature;
        sig[index] ^= 0x01;
        let mut wire = V_S.to_vec();
        wire.extend_from_slice(b"\r\n");
        wire.extend(packet(&script.i_s));
        wire.extend(packet(&ecdh_reply(&sig)));
        hs.feed(&wire);
        let (_, end) = drive(&mut hs, trusted());
        assert_eq!(
            end,
            Some(HandshakeOutcome::SignatureInvalid),
            "index {index}"
        );
        let r = hs.report();
        assert_eq!(r.signature_valid, Some(false));
        assert_eq!(
            r.signature_error.as_deref(),
            Some("signature does not verify")
        );
        assert_eq!(r.trust, None, "no trust decision was requested");
        assert!(!r.newkeys_sent);
    }
}

#[test]
fn signature_algorithm_mismatch_and_malformed_blob_are_signature_invalid() {
    let script = strict();
    let reply_with_sig_blob = |sig_blob: &[u8]| {
        let mut p = alloc::vec![31u8];
        p.extend(string(&k_s()));
        p.extend(string(&BOB_PUBLIC));
        p.extend(string(sig_blob));
        p
    };
    let mut wrong_alg = string(b"rsa-sha2-256");
    wrong_alg.extend(string(&script.signature));
    let mut trailing = string(b"ssh-ed25519");
    trailing.extend(string(&script.signature));
    trailing.push(0);
    let mut short = string(b"ssh-ed25519");
    short.extend(string(&script.signature[..63]));
    for (blob, expect) in [
        (wrong_alg, "but `ssh-ed25519` was negotiated"),
        (trailing, "trailing byte"),
        (short, "expected 64"),
    ] {
        let mut hs = handshake(config());
        let mut wire = V_S.to_vec();
        wire.extend_from_slice(b"\r\n");
        wire.extend(packet(&script.i_s));
        wire.extend(packet(&reply_with_sig_blob(&blob)));
        hs.feed(&wire);
        let (_, end) = drive(&mut hs, trusted());
        assert_eq!(end, Some(HandshakeOutcome::SignatureInvalid));
        let err = hs.report().signature_error.unwrap();
        assert!(err.contains(expect), "{err}");
    }
}

#[test]
fn host_key_problems_are_protocol_errors() {
    let script = strict();
    let reply_with_ks = |k_s: &[u8], q_s: &[u8]| {
        let mut p = alloc::vec![31u8];
        p.extend(string(k_s));
        p.extend(string(q_s));
        let mut sig_blob = string(b"ssh-ed25519");
        sig_blob.extend(string(&script.signature));
        p.extend(string(&sig_blob));
        p
    };
    let mut dss = string(b"ssh-dss");
    dss.extend(string(&[1, 0, 1]));
    let run = |reply: Vec<u8>| {
        let mut hs = handshake(config());
        let mut wire = V_S.to_vec();
        wire.extend_from_slice(b"\r\n");
        wire.extend(packet(&script.i_s));
        wire.extend(packet(&reply));
        hs.feed(&wire);
        drive(&mut hs, trusted()).1.unwrap()
    };
    assert_eq!(
        run(reply_with_ks(&dss, &BOB_PUBLIC)),
        HandshakeOutcome::ProtocolError(ProtocolViolation::HostKey(
            KeyError::UnsupportedAlgorithm(b"ssh-dss".to_vec())
        ))
    );
    // A well-formed RSA key where ssh-ed25519 was negotiated: refused
    // before any signature work (as unsupported when the `rsa` feature
    // is off in this build).
    let mut rsa = string(b"ssh-rsa");
    rsa.extend(string(&[1, 0, 1]));
    let mut n = alloc::vec![0u8, 0x80];
    n.extend([0x5a; 255]);
    let last = n.len() - 1;
    n[last] |= 1;
    rsa.extend(string(&n));
    let expected = if tatami_ssh_keys::KeyType::Rsa.is_enabled() {
        KeyError::UnexpectedKeyType {
            expected: b"ssh-ed25519",
            found: b"ssh-rsa".to_vec(),
        }
    } else {
        KeyError::UnsupportedAlgorithm(b"ssh-rsa".to_vec())
    };
    assert_eq!(
        run(reply_with_ks(&rsa, &BOB_PUBLIC)),
        HandshakeOutcome::ProtocolError(ProtocolViolation::HostKey(expected))
    );
    assert!(matches!(
        run(reply_with_ks(&[0, 0, 0, 9, b'x'], &BOB_PUBLIC)),
        HandshakeOutcome::ProtocolError(ProtocolViolation::HostKey(KeyError::Blob(_)))
    ));
    assert_eq!(
        run(reply_with_ks(&k_s(), &BOB_PUBLIC[..31])),
        HandshakeOutcome::ProtocolError(ProtocolViolation::Kex(KexError::ServerEphemeralLength {
            found: 31
        }))
    );
    assert_eq!(
        run(reply_with_ks(&k_s(), &[0u8; 32])),
        HandshakeOutcome::ProtocolError(ProtocolViolation::Kex(KexError::AllZeroSharedSecret))
    );
    // A truncated reply names the field.
    assert!(matches!(
        run(alloc::vec![31, 0, 0, 0, 5, 1]),
        HandshakeOutcome::ProtocolError(ProtocolViolation::Message { number: 31, .. })
    ));
}

#[test]
fn tampered_protected_byte_is_a_tag_mismatch() {
    let script = strict();
    let mut hs = handshake(config());
    hs.feed(&server_to_newkeys(&script));
    drive(&mut hs, trusted());
    let mut protected = server_protected(&script, b"ssh-userauth");
    protected[10] ^= 0x40;
    hs.feed(&protected);
    let (written, end) = drive(&mut hs, trusted());
    assert_eq!(end, Some(HandshakeOutcome::TagMismatch));
    assert!(written.is_empty(), "no DISCONNECT after a tag failure");
    assert_eq!(hs.report().protected_packets_received, 0);
}

#[test]
fn strict_mode_rejects_ignore_before_kexinit_retroactively() {
    let script = strict();
    let mut hs = handshake(config());
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n");
    wire.extend(packet(&[2, 0, 0, 0, 0])); // IGNORE
    wire.extend(packet(&script.i_s));
    hs.feed(&wire);
    let (written, end) = drive(&mut hs, trusted());
    assert_eq!(
        end,
        Some(HandshakeOutcome::StrictKexViolation {
            detail: String::from("KEXINIT was not the first packet received")
        })
    );
    assert_eq!(client_payloads(&written).len(), 1, "no ECDH_INIT sent");
    let r = hs.report();
    assert_eq!(r.kexinit_was_first_packet, Some(false));
    assert!(r.strict_kex.negotiated);
    assert_eq!(
        r.skipped_messages,
        [SkippedMessage::Ignored { data_len: 0 }]
    );
}

#[test]
fn non_strict_mode_accepts_ignore_and_debug_before_kexinit_and_reply() {
    let script = plain();
    let mut hs = handshake(config());
    let mut wire = b"banner line\r\n".to_vec();
    wire.extend_from_slice(V_S);
    wire.extend_from_slice(b"\r\n");
    wire.extend(packet(&[2, 0, 0, 0, 1, 9])); // IGNORE
    wire.extend(packet(&[4, 1, 0, 0, 0, 2, b'h', b'i', 0, 0, 0, 0])); // DEBUG
    wire.extend(packet(&script.i_s));
    wire.extend(packet(&[3, 0, 0, 0, 7])); // UNIMPLEMENTED
    wire.extend(packet(&ecdh_reply(&script.signature)));
    wire.extend(packet(&[2, 0, 0, 0, 0])); // IGNORE before NEWKEYS
    wire.extend(packet(&[21]));
    wire.extend(server_protected(&script, b"ssh-userauth"));
    hs.feed(&wire);
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(end, Some(HandshakeOutcome::Completed));
    let r = hs.report();
    assert_eq!(r.kexinit_was_first_packet, Some(false));
    assert!(!r.strict_kex.negotiated);
    assert_eq!(r.server_prelude_lines, [b"banner line".to_vec()]);
    assert_eq!(r.skipped_messages.len(), 4);
    assert!(matches!(
        r.skipped_messages[1],
        SkippedMessage::Debug {
            always_display: true,
            ..
        }
    ));
    assert_eq!(
        r.skipped_messages[2],
        SkippedMessage::Unimplemented { sequence_number: 7 }
    );
}

#[test]
fn strict_mode_rejects_transport_messages_during_kex() {
    let script = strict();
    for (payload, detail) in [
        (
            alloc::vec![2, 0, 0, 0, 0],
            "SSH_MSG_IGNORE (2) during the initial key exchange",
        ),
        (
            alloc::vec![4, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "SSH_MSG_DEBUG (4) during the initial key exchange",
        ),
        (
            alloc::vec![3, 0, 0, 0, 1],
            "SSH_MSG_UNIMPLEMENTED (3) during the initial key exchange",
        ),
        (
            alloc::vec![1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0],
            "SSH_MSG_DISCONNECT (reason code 2) during the initial key exchange",
        ),
        (
            script.i_s.clone(),
            "second KEXINIT during the initial key exchange",
        ),
        (alloc::vec![21], "NEWKEYS before KEX_ECDH_REPLY"),
        (
            alloc::vec![32, 1],
            "unexpected key-exchange message 32 during the initial key exchange",
        ),
    ] {
        let mut hs = handshake(config());
        let mut wire = V_S.to_vec();
        wire.extend_from_slice(b"\r\n");
        wire.extend(packet(&script.i_s));
        wire.extend(packet(&payload));
        hs.feed(&wire);
        let (_, end) = drive(&mut hs, trusted());
        assert_eq!(
            end,
            Some(HandshakeOutcome::StrictKexViolation {
                detail: String::from(detail)
            })
        );
    }
    // The disconnect reason is still recorded.
    let mut hs = handshake(config());
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n");
    wire.extend(packet(&script.i_s));
    wire.extend(packet(&[
        1, 0, 0, 0, 3, 0, 0, 0, 3, b'b', b'y', b'e', 0, 0, 0, 0,
    ]));
    hs.feed(&wire);
    drive(&mut hs, trusted());
    assert_eq!(
        hs.report().server_disconnect,
        Some(ServerDisconnect {
            reason_code: 3,
            description: b"bye".to_vec()
        })
    );
}

#[test]
fn second_ecdh_reply_is_fatal_in_strict_mode_and_unexpected_otherwise() {
    let strict_script = strict();
    let mut hs = handshake(config());
    let mut wire = server_to_newkeys(&strict_script);
    wire.truncate(wire.len() - 16); // drop NEWKEYS
    wire.extend(packet(&ecdh_reply(&strict_script.signature)));
    hs.feed(&wire);
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(
        end,
        Some(HandshakeOutcome::StrictKexViolation {
            detail: String::from("second KEX_ECDH_REPLY during the initial key exchange")
        })
    );

    let plain_script = plain();
    let mut hs = handshake(config());
    let mut wire = server_to_newkeys(&plain_script);
    wire.truncate(wire.len() - 16);
    wire.extend(packet(&ecdh_reply(&plain_script.signature)));
    hs.feed(&wire);
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(
        end,
        Some(HandshakeOutcome::UnexpectedMessage {
            number: 31,
            phase: Phase::ServerNewKeys
        })
    );
}

#[test]
fn disconnect_before_kexinit_and_after_newkeys_is_reported() {
    let mut hs = handshake(config());
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n");
    wire.extend(packet(&[
        1, 0, 0, 0, 2, 0, 0, 0, 3, b'b', b'y', b'e', 0, 0, 0, 0,
    ]));
    hs.feed(&wire);
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(
        end,
        Some(HandshakeOutcome::ServerDisconnected {
            reason_code: 2,
            description: b"bye".to_vec()
        })
    );

    let script = strict();
    let mut hs = handshake(config());
    hs.feed(&server_to_newkeys(&script));
    drive(&mut hs, trusted());
    let mut sealer = Sealer::new(&script.key_d, &script.iv_b);
    let mut disconnect = alloc::vec![1u8, 0, 0, 0, 11];
    disconnect.extend(string(b"nope"));
    disconnect.extend(string(b""));
    hs.feed(&sealer.seal(&disconnect));
    let (written, end) = drive(&mut hs, trusted());
    assert_eq!(
        end,
        Some(HandshakeOutcome::ServerDisconnected {
            reason_code: 11,
            description: b"nope".to_vec()
        })
    );
    assert!(written.is_empty());
}

#[test]
fn rekey_request_after_newkeys_sends_disconnect() {
    let script = strict();
    let mut hs = handshake(config());
    hs.feed(&server_to_newkeys(&script));
    let (mut written, _) = drive(&mut hs, trusted());
    let unprotected_len = written.len() - 52;
    let mut sealer = Sealer::new(&script.key_d, &script.iv_b);
    hs.feed(&sealer.seal(&script.i_s));
    let (more, end) = drive(&mut hs, trusted());
    written.extend(more);
    assert_eq!(end, Some(HandshakeOutcome::RekeyNotSupported));
    let protected = &written[unprotected_len..];
    let mut opener = Sealer::new(&script.key_c, &script.iv_a);
    let (_, n) = opener.open(protected); // SERVICE_REQUEST
    let (payload, _) = opener.open(&protected[n..]);
    assert_eq!(payload[0], 1);
    assert_eq!(&payload[1..5], &[0, 0, 0, 11]);
    assert_eq!(&payload[9..9 + REKEY_DESCRIPTION.len()], REKEY_DESCRIPTION);
    assert_eq!(hs.report().protected_packets_sent, 2);
}

#[test]
fn protected_phase_message_rules() {
    let script = strict();
    let run = |packets: &[Vec<u8>]| {
        let mut hs = handshake(config());
        hs.feed(&server_to_newkeys(&script));
        drive(&mut hs, trusted());
        let mut sealer = Sealer::new(&script.key_d, &script.iv_b);
        for p in packets {
            hs.feed(&sealer.seal(p));
        }
        let (_, end) = drive(&mut hs, trusted());
        (end, hs.report())
    };
    // IGNORE and DEBUG are accepted and counted; EXT_INFO is only valid
    // first.
    let (end, r) = run(&[
        alloc::vec![2, 0, 0, 0, 0],
        alloc::vec![4, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        service_accept_payload(b"ssh-userauth"),
    ]);
    assert_eq!(end, Some(HandshakeOutcome::Completed));
    assert_eq!(r.skipped_messages.len(), 2);
    assert!(!r.ext_info.unwrap().received);
    let (end, _) = run(&[alloc::vec![2, 0, 0, 0, 0], ext_info_payload()]);
    assert_eq!(
        end,
        Some(HandshakeOutcome::UnexpectedMessage {
            number: 7,
            phase: Phase::Service
        })
    );
    let (end, _) = run(&[ext_info_payload(), ext_info_payload()]);
    assert_eq!(
        end,
        Some(HandshakeOutcome::UnexpectedMessage {
            number: 7,
            phase: Phase::Service
        })
    );
    // UNIMPLEMENTED and anything else are unexpected here.
    let (end, _) = run(&[alloc::vec![3, 0, 0, 0, 0]]);
    assert_eq!(
        end,
        Some(HandshakeOutcome::UnexpectedMessage {
            number: 3,
            phase: Phase::Service
        })
    );
    let (end, _) = run(&[alloc::vec![51, 0, 0, 0, 0, 0]]);
    assert!(matches!(
        end,
        Some(HandshakeOutcome::UnexpectedMessage { number: 51, .. })
    ));
    // Service mismatch.
    let (end, r) = run(&[service_accept_payload(b"ssh-connection")]);
    assert_eq!(
        end,
        Some(HandshakeOutcome::ProtocolError(
            ProtocolViolation::ServiceMismatch {
                requested: b"ssh-userauth".to_vec(),
                accepted: b"ssh-connection".to_vec(),
            }
        ))
    );
    assert_eq!(r.service_accepted, None);
    // Empty payload (padding_length consumes everything but one byte is
    // impossible; simulate with a sealed zero-length payload).
    let (end, _) = run(&[Vec::new()]);
    assert_eq!(
        end,
        Some(HandshakeOutcome::ProtocolError(
            ProtocolViolation::EmptyPayload
        ))
    );
    // Unknown extensions are preserved by name; server-sig-algs parsed.
    let mut ext = alloc::vec![7, 0, 0, 0, 3];
    ext.extend(string(b"publickey-hostbound@openssh.com"));
    ext.extend(string(b"0"));
    ext.extend(string(b"server-sig-algs"));
    ext.extend(string(b"ssh-ed25519,rsa-sha2-512"));
    ext.extend(string(b"ping@openssh.com"));
    ext.extend(string(b"\x00\x01"));
    let (end, r) = run(&[ext, service_accept_payload(b"ssh-userauth")]);
    assert_eq!(end, Some(HandshakeOutcome::Completed));
    let info = r.ext_info.unwrap();
    assert_eq!(
        info.extension_names,
        [
            "publickey-hostbound@openssh.com",
            "server-sig-algs",
            "ping@openssh.com"
        ]
    );
    assert_eq!(
        info.server_sig_algs.unwrap(),
        ["ssh-ed25519", "rsa-sha2-512"]
    );
    // Too many extensions.
    let mut cfg = config();
    cfg.max_ext_info_extensions = 2;
    let mut hs = ClientHandshake::new(cfg, &mut client_rng()).unwrap();
    hs.feed(&server_to_newkeys(&script));
    drive(&mut hs, trusted());
    let mut sealer = Sealer::new(&script.key_d, &script.iv_b);
    let mut ext = alloc::vec![7, 0, 0, 0, 3];
    for _ in 0..3 {
        ext.extend(string(b"a"));
        ext.extend(string(b""));
    }
    hs.feed(&sealer.seal(&ext));
    let (_, end) = drive(&mut hs, trusted());
    assert!(matches!(
        end,
        Some(HandshakeOutcome::ProtocolError(ProtocolViolation::ExtInfo(
            ExtInfoError::TooManyExtensions { claimed: 3, max: 2 }
        )))
    ));
}

#[test]
fn protected_packet_budget() {
    let script = strict();
    let mut cfg = config();
    cfg.max_protected_packets = 2;
    let mut hs = ClientHandshake::new(cfg, &mut client_rng()).unwrap();
    hs.feed(&server_to_newkeys(&script));
    drive(&mut hs, trusted());
    let mut sealer = Sealer::new(&script.key_d, &script.iv_b);
    for _ in 0..3 {
        hs.feed(&sealer.seal(&[2, 0, 0, 0, 0]));
    }
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(
        end,
        Some(HandshakeOutcome::Limit(LimitKind::ProtectedPackets {
            limit: 2
        }))
    );
}

#[test]
fn pre_kex_budgets_and_framing_errors() {
    let script = plain();
    let mut cfg = config();
    cfg.max_pre_kex_packets = 2;
    let mut hs = ClientHandshake::new(cfg, &mut client_rng()).unwrap();
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n");
    wire.extend(packet(&[2, 0, 0, 0, 0]));
    wire.extend(packet(&[2, 0, 0, 0, 0]));
    wire.extend(packet(&script.i_s));
    hs.feed(&wire);
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(
        end,
        Some(HandshakeOutcome::Limit(LimitKind::PreKexPackets {
            limit: 2
        }))
    );

    let mut cfg = config();
    cfg.max_pre_kex_bytes = 20;
    let mut hs = ClientHandshake::new(cfg, &mut client_rng()).unwrap();
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n");
    wire.extend(packet(&script.i_s));
    hs.feed(&wire);
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(
        end,
        Some(HandshakeOutcome::Limit(LimitKind::PreKexBytes {
            limit: 20
        }))
    );

    // Oversized claim rejected from the header.
    let mut hs = handshake(config());
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n\xff\xff\xff\xff");
    hs.feed(&wire);
    let (_, end) = drive(&mut hs, trusted());
    assert!(matches!(
        end,
        Some(HandshakeOutcome::ProtocolError(ProtocolViolation::Packet(
            PacketError::TooLarge { .. }
        )))
    ));

    // Unsupported version.
    let mut hs = handshake(config());
    hs.feed(b"SSH-1.5-old\r\n");
    let (_, end) = drive(&mut hs, trusted());
    assert_eq!(
        end,
        Some(HandshakeOutcome::ProtocolError(ProtocolViolation::Ident(
            IdentError::UnsupportedVersion
        )))
    );

    // Negotiation failure.
    let mut hs = handshake(config());
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n");
    // The plain server's KEXINIT with the c2s cipher replaced by
    // `aes256-ctr`.
    let mut i_s = script.i_s[..17].to_vec();
    for list in [
        &b"curve25519-sha256"[..],
        b"ssh-ed25519",
        b"aes256-ctr",
        b"aes128-gcm@openssh.com",
        b"hmac-sha2-256",
        b"hmac-sha2-256",
        b"none",
        b"none",
        b"",
        b"",
    ] {
        i_s.extend(string(list));
    }
    i_s.extend_from_slice(&[0, 0, 0, 0, 0]);
    wire.extend(packet(&i_s));
    hs.feed(&wire);
    let (written, end) = drive(&mut hs, trusted());
    assert_eq!(
        end,
        Some(HandshakeOutcome::NegotiationFailed(
            NegotiationError::NoCommonCipher(crate::negotiate::Direction::ClientToServer)
        ))
    );
    assert_eq!(client_payloads(&written).len(), 1);
    assert!(hs.report().advertised.server.is_some());
}

#[test]
fn buffer_capacity_saturates_instead_of_overflowing() {
    let mut cfg = config();
    cfg.packet.max_packet_length = u32::MAX;
    cfg.ident.max_prelude_line = usize::MAX;
    assert_eq!(cfg.buffer_capacity(), usize::MAX);
    // Unchanged wherever the sum fits: the larger framing plus one more
    // identification-phase line.
    let cfg = config();
    assert_eq!(
        cfg.buffer_capacity(),
        cfg.packet.max_packet_length as usize
            + crate::gcm::LENGTH_LEN
            + crate::gcm::TAG_LEN
            + cfg.ident.max_prelude_line
    );
}

#[test]
fn eof_and_overflow() {
    let mut hs = handshake(config());
    hs.feed(b"SSH-2.0-x\r\n");
    drive(&mut hs, trusted());
    assert_eq!(
        hs.input_ended(),
        HandshakeOutcome::Eof {
            phase: Phase::ServerKexInit
        }
    );
    assert_eq!(hs.phase(), Phase::Finished);

    let mut hs = handshake(config());
    let room = hs.room();
    let too_much = alloc::vec![0u8; room + 1];
    hs.feed(&too_much);
    assert_eq!(hs.pending_bytes(), 0, "nothing copied on overflow");
    // The outcome is terminal immediately; the queued output is dropped.
    assert!(matches!(hs.step(), Step::Finished(o) if o.code() == "input_overflow"));
    assert_eq!(
        hs.input_ended(),
        HandshakeOutcome::InputOverflow(InputOverflow {
            capacity: room,
            pending: 0,
            offered: room + 1,
        })
    );
    // Exactly `room` bytes are accepted.
    let mut hs = handshake(config());
    let room = hs.room();
    hs.feed(&alloc::vec![b'x'; room]);
    assert_eq!(hs.room(), 0);
    assert_eq!(hs.pending_bytes(), room);
}

#[test]
fn outcome_codes_are_stable() {
    let cases: [(HandshakeOutcome, &str); 13] = [
        (HandshakeOutcome::Completed, "completed"),
        (
            HandshakeOutcome::HostNotTrusted {
                reason: UntrustedReason::NoPolicy,
            },
            "host_not_trusted",
        ),
        (HandshakeOutcome::SignatureInvalid, "signature_invalid"),
        (
            HandshakeOutcome::NegotiationFailed(NegotiationError::NoCommonKex),
            "negotiation_failed",
        ),
        (
            HandshakeOutcome::StrictKexViolation {
                detail: String::new(),
            },
            "strict_kex_violation",
        ),
        (
            HandshakeOutcome::ProtocolError(ProtocolViolation::EmptyPayload),
            "protocol_error",
        ),
        (
            HandshakeOutcome::ServerDisconnected {
                reason_code: 1,
                description: Vec::new(),
            },
            "server_disconnected",
        ),
        (HandshakeOutcome::RekeyNotSupported, "rekey_not_supported"),
        (
            HandshakeOutcome::UnexpectedMessage {
                number: 9,
                phase: Phase::Service,
            },
            "unexpected_message",
        ),
        (HandshakeOutcome::TagMismatch, "tag_mismatch"),
        (
            HandshakeOutcome::Eof {
                phase: Phase::ServerKexInit,
            },
            "eof",
        ),
        (
            HandshakeOutcome::InputOverflow(InputOverflow {
                capacity: 1,
                pending: 0,
                offered: 2,
            }),
            "input_overflow",
        ),
        (
            HandshakeOutcome::Limit(LimitKind::PreKexPackets { limit: 1 }),
            "limit",
        ),
    ];
    for (outcome, code) in cases {
        assert_eq!(outcome.code(), code);
        let _ = alloc::format!("{outcome}");
    }
    assert_eq!(Phase::TrustDecision.code(), "trust_decision");
    assert_eq!(
        alloc::format!("{}", Phase::Service),
        "awaiting SERVICE_ACCEPT"
    );
}

#[test]
fn padding_source_is_deterministic_and_not_constant() {
    let mut a = PaddingSource::new([1; 32]);
    let mut b = PaddingSource::new([1; 32]);
    let mut x = [0u8; 70];
    let mut y = [0u8; 70];
    a.fill_bytes(&mut x);
    b.fill_bytes(&mut y[..30]);
    b.fill_bytes(&mut y[30..]);
    assert_eq!(x, y);
    assert!(x.iter().any(|&v| v != x[0]));
    let mut c = PaddingSource::new([2; 32]);
    let mut z = [0u8; 70];
    c.fill_bytes(&mut z);
    assert_ne!(x, z);
}

#[test]
fn debug_output_of_the_state_machine_has_no_secret() {
    let script = strict();
    let mut hs = handshake(config());
    hs.feed(&server_to_newkeys(&script));
    drive(&mut hs, trusted());
    let s = alloc::format!("{hs:?}");
    assert!(s.starts_with("ClientHandshake { phase: Service"), "{s}");
    let report = alloc::format!("{:?}", hs.report());
    for secret in [
        alloc::format!("{:02x?}", &SHARED_K[..4]),
        alloc::format!("{:02x?}", &script.key_c[..4]),
        alloc::format!("{:02x?}", &ALICE_SECRET[..4]),
    ] {
        assert!(!report.contains(&secret));
    }
}
