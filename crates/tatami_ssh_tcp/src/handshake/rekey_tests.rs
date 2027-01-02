use super::scripted::*;
use super::*;
use crate::transcript::fixtures::{V_C, V_S, k_s};
use crate::transcript::testing::QueueRng;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tatami_ssh_keys::trust::{HostTrustPolicy, PinnedSha256};
use x25519_dalek::{PublicKey, StaticSecret};

use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use tatami_ssh_keys::fingerprint::Sha256Fingerprint;
use tatami_ssh_wire::msg;

use crate::gcm::{AeadDirection, OpenError, SealError};
use crate::negotiate::KexPolicy;

// RFC 8032 TEST 1, the signer of the initial scripted exchanges.
const HOST: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const METHOD: &[u8] = b"curve25519-sha256";
const RETRY: &[u8] = &[192, 42];

pub(crate) struct Keys {
    pub(crate) c2s: Sealer,
    pub(crate) s2c: Sealer,
}

#[cfg(feature = "std")]
impl Keys {
    pub(crate) fn service(packet: crate::packet::PacketLimits) -> (ServiceTransport, Self) {
        let live = Live::with_packet(strict(), 64, packet);
        (live.client, live.keys)
    }

    pub(crate) fn rekey(i_c: &[u8], i_s: &[u8], init: &[u8]) -> (Vec<u8>, Self) {
        assert_eq!(init[0], msg::KEX_ECDH_INIT);
        reply(i_c, i_s, init[5..].try_into().unwrap(), &strict().h, &HOST)
    }
}

// Server-side RFC 8731 and RFC 4253 §7.2, independent of the client schedule.
fn reply(i_c: &[u8], i_s: &[u8], q_c: [u8; 32], sid: &[u8], seed: &[u8; 32]) -> (Vec<u8>, Keys) {
    let signer = Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
    let mut host = string(b"ssh-ed25519");
    host.extend(string(signer.public_key().as_ref()));
    let secret = StaticSecret::from([i_s[1]; 32]);
    let q_s = PublicKey::from(&secret).to_bytes();
    let shared = secret.diffie_hellman(&PublicKey::from(q_c)).to_bytes();
    let first = shared.iter().position(|&b| b != 0).unwrap();
    let mut magnitude = shared[first..].to_vec();
    if magnitude[0] >= 128 {
        magnitude.insert(0, 0);
    }
    let k = string(&magnitude);
    let mut hash = Sha256::new();
    for field in [V_C, V_S, i_c, i_s, &host, &q_c, &q_s] {
        hash.update(string(field));
    }
    let h = hash.chain_update(&k).finalize();
    let derive = |letter: u8| {
        Sha256::new()
            .chain_update(&k)
            .chain_update(h.as_slice())
            .chain_update([letter])
            .chain_update(sid)
            .finalize()
    };
    let direction = |key, iv| {
        Sealer::new(
            derive(key)[..16].try_into().unwrap(),
            derive(iv)[..12].try_into().unwrap(),
        )
    };
    let mut signature = string(b"ssh-ed25519");
    signature.extend(string(signer.sign(&h).as_ref()));
    let mut payload = alloc::vec![31];
    payload.extend(string(&host));
    payload.extend(string(&q_s));
    payload.extend(string(&signature));
    (
        payload,
        Keys {
            c2s: direction(b'C', b'A'),
            s2c: direction(b'D', b'B'),
        },
    )
}

struct Live {
    client: ServiceTransport,
    keys: Keys,
    rng: QueueRng,
    sid: [u8; 32],
}

impl Live {
    fn new(script: Script, limit: usize) -> Self {
        Self::with_packet(script, limit, crate::packet::PacketLimits::default())
    }

    fn with_packet(script: Script, limit: usize, limits: crate::packet::PacketLimits) -> Self {
        let config = HandshakeConfig {
            packet: limits,
            software_version: String::from("tatami_0.1.0"),
            kex_policy: KexPolicy::ClassicalOnly,
            max_protected_packets: limit,
            ..HandshakeConfig::default()
        };
        let mut hs = ClientHandshake::new(config, &mut client_rng()).unwrap();
        let mut keys = Keys {
            c2s: Sealer::new(&script.key_c, &script.iv_a),
            s2c: Sealer::new(&script.key_d, &script.iv_b),
        };
        hs.feed(V_S);
        hs.feed(b"\r\n");
        hs.feed(&packet(&script.i_s));
        hs.feed(&packet(&ecdh_reply(&script.signature)));
        hs.feed(&packet(&[21]));
        if script.ext_info {
            hs.feed(&keys.s2c.seal(&ext_info_payload()));
        }
        hs.feed(&keys.s2c.seal(&service_accept_payload(b"ssh-userauth")));
        let pin = PinnedSha256(Sha256Fingerprint::of_blob(&k_s()));
        let mut written = Vec::new();
        while let Some(step) = hs.step_until_service() {
            match step {
                Step::Send => written.extend(hs.take_output()),
                Step::TrustDecisionRequired(id) => hs.provide_trust(pin.decide(&id.as_identity())),
                other => panic!("unexpected initial step: {other:?}"),
            }
        }
        let mut tail = &written[written.iter().position(|&b| b == b'\n').unwrap() + 1..];
        for _ in 0..3 {
            let len = u32::from_be_bytes(tail[..4].try_into().unwrap()) as usize;
            tail = &tail[4 + len..];
        }
        let (request, n) = keys.c2s.open(tail);
        assert_eq!(n, tail.len());
        assert_eq!(request[0], msg::SERVICE_REQUEST);
        Self {
            client: hs.into_service().unwrap(),
            keys,
            rng: entropy(1),
            sid: script.h,
        }
    }

    fn feed(&mut self, payload: &[u8]) {
        self.client.feed(&self.keys.s2c.seal(payload)).unwrap();
    }

    fn step(&mut self) -> ServiceStep {
        self.client.step(&mut self.rng).unwrap()
    }

    fn payload(&mut self, expected: &[u8]) {
        assert!(matches!(self.step(), ServiceStep::Payload(p) if p == expected));
    }

    fn send(&mut self, payload: &[u8]) {
        let wire = self.client.send(payload).unwrap();
        assert_eq!(self.keys.c2s.open(&wire), (payload.to_vec(), wire.len()));
    }

    // A peer start may return proposal and method in one write or two, but
    // must never ask for another read in between.
    fn writes(&mut self, count: usize) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        while packets.len() < count {
            let ServiceStep::Write(wire) = self.step() else {
                panic!("expected write")
            };
            assert!(!wire.is_empty());
            let mut rest = wire.as_slice();
            while !rest.is_empty() {
                let (p, n) = self.keys.c2s.open(rest);
                packets.push(p);
                rest = &rest[n..];
            }
        }
        assert_eq!(packets.len(), count);
        packets
    }

    fn busy(&mut self) {
        assert!(self.client.is_rekeying());
        let seq = self.client.core.link.send.seq;
        let sent = self.client.core.link.send.protected;
        assert_eq!(self.client.send(RETRY), Err(ServiceError::Busy));
        assert_eq!(self.client.core.link.send.seq, seq);
        assert_eq!(self.client.core.link.send.protected, sent);
    }

    fn start(&mut self, start: Start, i_s: &[u8], round: u8, seed: &[u8; 32]) -> (Vec<u8>, Keys) {
        self.rng = entropy(round);
        if !matches!(start, Start::Peer) {
            self.client.request_rekey().unwrap();
            self.client.request_rekey().unwrap();
            self.busy();
        }
        let (i_c, init) = if matches!(start, Start::Local) {
            let proposal = self.writes(1).remove(0);
            assert!(matches!(self.step(), ServiceStep::NeedInput));
            self.feed(&[192, 1]);
            self.feed(&[192, 2]);
            self.feed(i_s);
            self.payload(&[192, 1]);
            self.payload(&[192, 2]);
            (proposal, self.writes(1).remove(0))
        } else {
            self.feed(i_s);
            let mut packets = self.writes(2).into_iter();
            (packets.next().unwrap(), packets.next().unwrap())
        };
        self.busy();
        assert_eq!(i_c, kexinit(round, METHOD, false));
        let public = PublicKey::from(&StaticSecret::from([round + 32; 32])).to_bytes();
        assert_eq!(init[0], 30);
        assert_eq!(init[1..], string(&public));
        assert_eq!(self.rng.remaining(), 0);
        reply(&i_c, i_s, public, &self.sid, seed)
    }

    fn failed(mut self) -> ServiceError {
        let Err(error) = self.client.step(&mut self.rng) else {
            panic!("expected terminal error")
        };
        assert!(self.client.step(&mut self.rng).is_err());
        assert!(self.client.request_rekey().is_err());
        assert!(self.client.send(RETRY).is_err());
        assert!(self.client.feed(&[0]).is_err());
        assert!(self.client.disconnect().is_err());
        error
    }
}

fn entropy(round: u8) -> QueueRng {
    QueueRng::new(&[&[round; 16], &[round + 32; 32]])
}

#[derive(Clone, Copy)]
enum Start {
    Local,
    Peer,
    Crossed,
}

#[test]
fn repeated_rekeys_keep_the_first_session_and_switch_each_direction_once() {
    for strict_kex in [true, false] {
        let mut live = Live::new(if strict_kex { strict() } else { plain() }, 64);
        let ext = live.client.ext_info().clone();
        live.send(&[192, 0]);
        live.feed(&[193, 0]);
        live.payload(&[193, 0]);
        for (round, start) in [(1, Start::Local), (2, Start::Peer), (3, Start::Crossed)] {
            let send = live.client.core.link.send.seq;
            let recv = live.client.core.link.recv.seq;
            // Later offers deliberately contradict the initial strict decision.
            let methods: &[u8] = if strict_kex {
                METHOD
            } else {
                b"curve25519-sha256,kex-strict-s-v00@openssh.com"
            };
            let i_s = kexinit(80 + round, methods, false);
            let (reply, next) = live.start(start, &i_s, round, &HOST);
            live.feed(&reply);
            assert_eq!(live.writes(1)[0], [21]);
            live.busy();
            live.client.request_rekey().unwrap(); // coalesce even after local NEWKEYS
            let before_newkeys = recv + if matches!(start, Start::Local) { 4 } else { 2 };
            let after_send = if strict_kex { 0 } else { send + 3 };
            assert_eq!(live.client.core.link.send.seq, after_send);
            assert_eq!(live.client.core.link.recv.seq, before_newkeys);

            let newkeys = live.keys.s2c.seal(&[21]);
            let (last, prefix) = newkeys.split_last().unwrap();
            live.client.feed(prefix).unwrap();
            assert!(matches!(live.step(), ServiceStep::NeedInput));
            assert_eq!(live.client.core.link.recv.seq, before_newkeys);
            live.keys = next;
            let mut tail = alloc::vec![*last];
            tail.extend(live.keys.s2c.seal(&[193, round]));
            live.client.feed(&tail).unwrap();
            assert!(matches!(live.step(), ServiceStep::Rekeyed));
            assert!(!live.client.is_rekeying());
            let after_recv = if strict_kex { 0 } else { before_newkeys + 1 };
            assert_eq!(live.client.core.link.recv.seq, after_recv);
            assert_eq!(live.client.core.link.send.seq, after_send);
            live.payload(&[193, round]);
            live.send(RETRY);
            assert_eq!(live.client.core.link.recv.seq, after_recv + 1);
            assert_eq!(live.client.core.link.send.seq, after_send + 1);
            assert!(matches!(live.step(), ServiceStep::NeedInput));
            assert_eq!(live.client.session_id().as_bytes(), &live.sid);
            assert_eq!(live.client.host_identity().blob, k_s());
            assert_eq!(live.client.service(), b"ssh-userauth");
            assert_eq!(live.client.ext_info(), &ext);
        }
    }
}

#[test]
fn fresh_signature_and_original_host_required_before_newkeys() {
    for changed in [false, true] {
        let mut live = Live::new(strict(), 64);
        let seed = if changed { [77; 32] } else { HOST };
        let (mut reply, _) = live.start(Start::Peer, &plain().i_s, 1, &seed);
        if !changed {
            *reply.last_mut().unwrap() ^= 1;
        }
        live.feed(&reply);
        live.feed(&[21]);
        if changed {
            assert!(matches!(live.failed(), ServiceError::HostKeyChanged));
        } else {
            assert!(matches!(
                live.failed(),
                ServiceError::Transport(HandshakeOutcome::SignatureInvalid)
            ));
        }
    }
}

#[test]
fn discard_only_one_wrong_method_guess_and_no_correct_guess() {
    for wrong in [false, true] {
        let mut live = Live::new(strict(), 64);
        let i_s = if wrong {
            guess().i_s
        } else {
            kexinit(50, METHOD, true)
        };
        let (reply, _) = live.start(Start::Peer, &i_s, 1, &HOST);
        if wrong {
            live.feed(&[31, 0]);
        }
        live.feed(&reply);
        assert_eq!(live.writes(1)[0], [21]);
        live.feed(&[21]);
        assert!(matches!(live.step(), ServiceStep::Rekeyed));
    }
}

#[test]
fn duplicate_proposal_early_newkeys_and_service_are_not_guessed_method_packets() {
    for proposal in [plain().i_s, guess().i_s] {
        for invalid in [&proposal[..], &[21], &[192, 1]] {
            let mut live = Live::new(strict(), 64);
            live.start(Start::Peer, &proposal, 1, &HOST);
            live.feed(invalid);
            assert_eq!(
                live.failed(),
                ServiceError::Transport(HandshakeOutcome::UnexpectedMessage {
                    number: invalid[0],
                    phase: Phase::EcdhReply,
                })
            );
        }
    }
}

#[test]
fn wrong_guess_cannot_be_deferred_past_a_generic_message() {
    // Even with strict sequence resets, the initial message restrictions
    // no longer apply. The discarded DEBUG and UNIMPLEMENTED lack bodies.
    for generic in [
        &[msg::IGNORE, 0, 0, 0, 0][..],
        &[msg::DEBUG],
        &[msg::UNIMPLEMENTED],
    ] {
        let mut live = Live::new(strict(), 64);
        let (reply, _) = live.start(Start::Peer, &guess().i_s, 1, &HOST);
        live.feed(generic);
        live.feed(&reply);
        assert_eq!(live.writes(1)[0], [msg::NEWKEYS]);
        live.feed(&[msg::NEWKEYS]);
        assert!(matches!(live.step(), ServiceStep::Rekeyed));
        assert_eq!(live.client.core.link.recv.seq, 0);
    }
}

#[test]
fn service_sends_cannot_inject_transport_messages() {
    for number in [msg::KEXINIT, msg::NEWKEYS, msg::KEX_ECDH_INIT] {
        let mut live = Live::new(plain(), 64);
        let error = ServiceError::Transport(HandshakeOutcome::UnexpectedMessage {
            number,
            phase: Phase::Established,
        });
        assert_eq!(live.client.send(&[number]), Err(error.clone()));
        assert_eq!(live.failed(), error);
    }
    assert_eq!(
        alloc::format!("{:?}", ServiceStep::Payload(RETRY.to_vec())),
        "Payload(2 bytes)"
    );
}

#[test]
fn bad_newkeys_tag_and_stale_ciphertext_never_release_service_data() {
    for corrupt in [false, true] {
        let mut live = Live::new(strict(), 64);
        let (reply, mut next) = live.start(Start::Peer, &plain().i_s, 1, &HOST);
        live.feed(&reply);
        assert_eq!(live.writes(1)[0], [21]);
        let mut wire = live.keys.s2c.seal(&[21]);
        if corrupt {
            *wire.last_mut().unwrap() ^= 1;
        }
        wire.extend(live.keys.s2c.seal(RETRY));
        wire.extend(next.s2c.seal(RETRY));
        live.client.feed(&wire).unwrap();
        if !corrupt {
            assert!(matches!(live.step(), ServiceStep::Rekeyed));
        }
        assert!(matches!(
            live.failed(),
            ServiceError::Transport(HandshakeOutcome::TagMismatch)
        ));
    }
}

#[test]
fn exhausted_entropy_is_terminal_for_either_initiator() {
    for local in [false, true] {
        let mut live = Live::new(plain(), 64);
        // Local request runs out after the cookie, peer request before it.
        live.rng = if local {
            QueueRng::new(&[&[1; 16]])
        } else {
            QueueRng::new(&[])
        };
        if local {
            live.client.request_rekey().unwrap();
        } else {
            live.feed(&plain().i_s);
        }
        assert!(matches!(live.failed(), ServiceError::Entropy));
    }
}

#[test]
fn public_driver_resumes_the_unsent_suffix_or_drops_both_halves() {
    extern crate std;
    use std::io::{self, ErrorKind, Write};

    struct Socket {
        wire: Vec<u8>,
        interrupt: Option<ErrorKind>,
    }
    impl Write for Socket {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.wire.is_empty() {
                if let Some(kind) = self.interrupt.take() {
                    return Err(kind.into());
                }
            }
            let n = buf.len().min(7);
            self.wire.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn drive(
        mut client: ServiceTransport,
        mut socket: Socket,
    ) -> io::Result<(ServiceTransport, Socket)> {
        client.request_rekey().unwrap();
        let mut rng = entropy(1);
        let ServiceStep::Write(bytes) = client.step(&mut rng).unwrap() else {
            panic!("missing proposal")
        };
        socket.write_all(&bytes)?;
        assert!(matches!(client.step(&mut rng), Ok(ServiceStep::NeedInput)));
        Ok((client, socket))
    }

    for kind in [ErrorKind::Interrupted, ErrorKind::BrokenPipe] {
        let Live {
            client, mut keys, ..
        } = Live::new(plain(), 64);
        let result = drive(
            client,
            Socket {
                wire: Vec::new(),
                interrupt: Some(kind),
            },
        );
        if kind == ErrorKind::BrokenPipe {
            assert!(matches!(result, Err(e) if e.kind() == kind));
        } else {
            let (_, socket) = result.unwrap();
            assert!(socket.interrupt.is_none());
            assert_eq!(
                keys.c2s.open(&socket.wire),
                (kexinit(1, METHOD, false), socket.wire.len())
            );
        }
    }
}

#[test]
fn interrupted_read_then_eof_or_timeout_drops_the_partial_exchange() {
    extern crate std;
    use std::io::{self, ErrorKind, Read};

    struct Reader(Option<ErrorKind>, usize);
    impl Read for Reader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.1 += 1;
            match self.1 {
                1 => Err(ErrorKind::Interrupted.into()),
                2 => {
                    buf[0] = 0;
                    Ok(1)
                }
                3 => self.0.map_or(Ok(0), |kind| Err(kind.into())),
                _ => panic!("read after terminal I/O"),
            }
        }
    }
    fn drive(mut live: Live, mut stream: Reader) -> io::Result<()> {
        live.client.request_rekey().unwrap();
        live.writes(1);
        let mut buf = [0; 16];
        loop {
            assert_eq!(live.step(), ServiceStep::NeedInput);
            let room = live.client.room().min(buf.len());
            match stream.read(&mut buf[..room]) {
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(n) => live.client.feed(&buf[..n]).unwrap(),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    for failure in [None, Some(ErrorKind::TimedOut)] {
        let err = drive(Live::new(plain(), 64), Reader(failure, 0)).unwrap_err();
        assert_eq!(err.kind(), failure.unwrap_or(ErrorKind::UnexpectedEof));
    }
}

#[test]
fn strict_reset_does_not_replenish_the_send_budget_or_reopen_extensions() {
    for outbound in [true, false] {
        let mut live = Live::new(strict(), 6);
        let (reply, next) = live.start(Start::Peer, &plain().i_s, 1, &HOST);
        live.feed(&reply);
        live.writes(1);
        live.feed(&[21]);
        assert_eq!(live.step(), ServiceStep::Rekeyed);
        live.keys = next;
        if outbound {
            live.send(RETRY);
            live.send(RETRY);
            assert_eq!(
                live.client.send(RETRY),
                Err(ServiceError::Transport(HandshakeOutcome::Limit(
                    LimitKind::ProtectedPackets { limit: 6 }
                )))
            );
        } else {
            live.feed(&ext_info_payload());
            assert_eq!(
                live.failed(),
                ServiceError::Transport(HandshakeOutcome::UnexpectedMessage {
                    number: msg::EXT_INFO,
                    phase: Phase::Established,
                })
            );
        }
    }
}

#[test]
fn unarmed_success_permanently_closes_late_ext_info() {
    for rekey in [false, true] {
        let mut live = Live::new(strict(), 64);
        live.feed(&[msg::USERAUTH_SUCCESS]);
        live.payload(&[msg::USERAUTH_SUCCESS]);
        if rekey {
            let (reply, next) = live.start(Start::Peer, &plain().i_s, 1, &HOST);
            live.feed(&reply);
            live.writes(1);
            live.feed(&[msg::NEWKEYS]);
            assert_eq!(live.step(), ServiceStep::Rekeyed);
            live.keys = next;
        }
        assert!(live.client.allow_late_ext_info().is_err());
    }
}

#[test]
fn late_ext_info_requires_armed_signed_reply_and_immediate_success() {
    fn custom_ext_info(algs: &[u8], extra_name: &[u8]) -> Vec<u8> {
        let mut p = alloc::vec![msg::EXT_INFO, 0, 0, 0, 2];
        p.extend(tatami_ssh_wire::algorithms::SSH_ED25519.len().to_be_bytes());
        p.truncate(5);
        for (name, val) in [(b"server-sig-algs".as_slice(), algs), (extra_name, b"0")] {
            p.extend(u32::try_from(name.len()).unwrap().to_be_bytes());
            p.extend_from_slice(name);
            p.extend(u32::try_from(val.len()).unwrap().to_be_bytes());
            p.extend_from_slice(val);
        }
        p
    }

    let late = custom_ext_info(b"ssh-ed25519,rsa-sha2-512", b"ping@openssh.com");

    // 1. Neither, early-only, late-only, and both (late replaces early).
    for (early, send_late) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut live = Live::new(if early { strict() } else { plain() }, 64);
        assert_eq!(live.client.ext_info().received, early);
        live.client.allow_late_ext_info().unwrap();
        // A banner before late EXT_INFO keeps the opportunity armed.
        live.feed(b"\x35\0\0\0\x02hi\0\0\0\0");
        live.payload(b"\x35\0\0\0\x02hi\0\0\0\0");
        if send_late {
            live.feed(&late);
        }
        live.feed(&[msg::USERAUTH_SUCCESS]);
        live.payload(&[msg::USERAUTH_SUCCESS]);
        match (early, send_late) {
            (false, false) => assert!(!live.client.ext_info().received),
            (true, false) => {
                assert!(live.client.ext_info().received);
                assert_eq!(
                    live.client.ext_info().server_sig_algs.as_deref(),
                    Some(&[String::from("ssh-ed25519")][..])
                );
            }
            (_, true) => {
                assert!(live.client.ext_info().received);
                assert_eq!(
                    live.client.ext_info().server_sig_algs.as_deref(),
                    Some(&[String::from("ssh-ed25519"), String::from("rsa-sha2-512")][..])
                );
                assert_eq!(
                    live.client.ext_info().extension_names,
                    [
                        String::from("server-sig-algs"),
                        String::from("ping@openssh.com")
                    ]
                );
            }
        }
        // Once success has arrived, late EXT_INFO cannot be reopened.
        assert!(live.client.allow_late_ext_info().is_err());
    }

    // 2. Duplicate late EXT_INFO, or late EXT_INFO followed by banner, failure,
    // IGNORE, or KEXINIT instead of USERAUTH_SUCCESS, is rejected.
    for follower in [
        late.as_slice(),
        b"\x33\0\0\0\0\0".as_slice(),
        b"\x35\0\0\0\0\0\0\0\0".as_slice(),
        b"\x02\0\0\0\0".as_slice(),
        plain().i_s.as_slice(),
    ] {
        let mut live = Live::new(strict(), 64);
        live.client.allow_late_ext_info().unwrap();
        live.feed(&late);
        live.feed(follower);
        assert!(matches!(
            live.failed(),
            ServiceError::Transport(HandshakeOutcome::UnexpectedMessage { .. })
        ));
    }

    // 3. USERAUTH_FAILURE disarms the late EXT_INFO window, and malformed late
    // EXT_INFO fails validation.
    let mut after_failure = Live::new(plain(), 64);
    after_failure.client.allow_late_ext_info().unwrap();
    after_failure.feed(b"\x33\0\0\0\0\0");
    after_failure.payload(b"\x33\0\0\0\0\0");
    after_failure.feed(&late);
    assert!(matches!(
        after_failure.failed(),
        ServiceError::Transport(HandshakeOutcome::UnexpectedMessage {
            number: msg::EXT_INFO,
            ..
        })
    ));

    let mut malformed = Live::new(plain(), 64);
    malformed.client.allow_late_ext_info().unwrap();
    malformed.feed(&[msg::EXT_INFO, 0, 0]);
    assert!(matches!(
        malformed.failed(),
        ServiceError::Transport(HandshakeOutcome::ProtocolError(
            ProtocolViolation::Message {
                number: msg::EXT_INFO,
                ..
            }
        ))
    ));
}

#[test]
fn packet_caps_cover_internal_writes_and_survive_strict_resets() {
    for outbound in [false, true] {
        let mut live = Live::new(strict(), 5);
        if outbound {
            live.send(RETRY);
            live.send(RETRY);
        }
        let (reply, next) = live.start(Start::Peer, &plain().i_s, 1, &HOST);
        live.feed(&reply);
        if !outbound {
            assert_eq!(live.writes(1)[0], [21]);
            live.feed(&[21]);
            assert!(matches!(live.step(), ServiceStep::Rekeyed));
            live.keys = next;
            // SERVICE_REQUEST plus three KEX packets leave one outbound slot.
            live.send(RETRY);
            assert_eq!(live.client.core.link.send.seq, 1);
            // Invalid tag: the exhausted receive budget must win before AEAD.
            let mut bad = live.keys.s2c.seal(RETRY);
            *bad.last_mut().unwrap() ^= 1;
            live.client.feed(&bad).unwrap();
        }
        assert!(matches!(
            live.failed(),
            ServiceError::Transport(HandshakeOutcome::Limit(LimitKind::ProtectedPackets {
                limit: 5
            }))
        ));
    }
}

// Likewise unreachable through the public API, where the failure latch
// answers first: a retired direction neither seals nor opens, and never
// falls back to plaintext.
#[test]
fn a_retired_service_refuses_packets_without_panicking() {
    let mut live = Live::new(plain(), 64);
    live.client.core.retire();
    assert_eq!(
        live.client.send(RETRY),
        Err(ServiceError::Transport(HandshakeOutcome::ProtocolError(
            ProtocolViolation::Seal(SealError::CounterExhausted)
        )))
    );

    let mut live = Live::new(plain(), 64);
    live.feed(RETRY);
    live.client.core.retire();
    assert_eq!(
        live.client.step(&mut live.rng),
        Err(ServiceError::Transport(HandshakeOutcome::ProtocolError(
            ProtocolViolation::Protected(OpenError::CounterExhausted)
        )))
    );

    let mut live = Live::new(plain(), 64);
    live.client.core.retire();
    assert!(live.client.disconnect().is_err());
}

mod scheduled {
    use super::*;
    use core::time::Duration;

    const ZERO: Duration = Duration::ZERO;
    const SECOND: Duration = Duration::from_secs(1);

    fn write(client: &mut ScheduledTransport, now: Duration, rng: &mut QueueRng) -> Vec<u8> {
        let ServiceStep::Write(wire) = client.step(now, rng).unwrap() else {
            panic!("expected protected write")
        };
        wire
    }

    fn open(keys: &mut Keys, wire: &[u8]) -> Vec<u8> {
        let (payload, used) = keys.c2s.open(wire);
        assert_eq!(used, wire.len());
        payload
    }

    #[test]
    fn automatic_rekeys_preserve_order_and_retry_once() {
        for strict_kex in [true, false] {
            let Live {
                client,
                mut keys,
                sid,
                ..
            } = Live::new(if strict_kex { strict() } else { plain() }, 64);
            let ext = client.ext_info().clone();
            let policy = RekeyPolicy {
                max_packets: 16,
                ..Default::default()
            };
            let mut c = client
                .schedule(policy, LifetimeQuota::Unlimited, ZERO, ZERO)
                .unwrap();
            // SERVICE_REQUEST / ACCEPT each use two blocks; EXT_INFO uses three.
            assert_eq!((c.sent().packets, c.sent().bytes), (1, 52));
            assert_eq!(
                (c.received().packets, c.received().bytes),
                if strict_kex { (2, 120) } else { (1, 52) }
            );
            let (mut sent, mut received, mut rekeys) = (0, 0, 0);
            let mut now = ZERO;
            let mut rng = entropy(1);
            let mut buffered = false;
            for i in 0..128u8 {
                let wire = c.send(now, &[192, i]).unwrap();
                assert_eq!(open(&mut keys, &wire), [192, i]);
                sent += 1;
                assert_eq!(c.is_rekeying(), c.sent().packets == 16);
                // A send trigger can race the last in-flight service message.
                let proposal = c.is_rekeying().then(|| write(&mut c, now, &mut rng));
                if !buffered {
                    c.feed(now, &keys.s2c.seal(&[193, i])).unwrap();
                }
                assert_eq!(
                    c.step(now, &mut rng).unwrap(),
                    ServiceStep::Payload(alloc::vec![193, i])
                );
                buffered = false;
                received += 1;
                assert_eq!(c.is_rekeying(), c.received().packets == 16);
                if !c.is_rekeying() {
                    continue;
                }

                let round = rekeys + 1;
                let before = (c.sent().packets, c.sent().bytes, c.inner.core.link.send.seq);
                assert_eq!(
                    c.send(now, &[192, i + 1]),
                    Err(ScheduleError::Service(ServiceError::Busy))
                );
                assert_eq!(
                    (c.sent().packets, c.sent().bytes, c.inner.core.link.send.seq),
                    before
                );
                let i_s = kexinit(80 + round, METHOD, false);
                c.feed(now, &keys.s2c.seal(&i_s)).unwrap();
                let proposal = proposal.unwrap_or_else(|| write(&mut c, now, &mut rng));
                let i_c = open(&mut keys, &proposal);
                assert_eq!(i_c, kexinit(round, METHOD, false));
                let init = open(&mut keys, &write(&mut c, now, &mut rng));
                assert_eq!(init[0], 30);
                let (reply, mut next) =
                    reply(&i_c, &i_s, init[5..].try_into().unwrap(), &sid, &HOST);
                let send = c.inner.core.link.send.seq;
                let recv = c.inner.core.link.recv.seq;
                let old_bytes = c.received().bytes;
                let wire = keys.s2c.seal(&reply);
                now += SECOND;
                c.feed(now, &wire).unwrap();
                assert_eq!(open(&mut keys, &write(&mut c, now, &mut rng)), [21]);
                assert_eq!(
                    (c.sent().packets, c.sent().bytes, c.sent().installed_at),
                    (0, 0, now)
                );
                assert_eq!(
                    c.inner.core.link.send.seq,
                    if strict_kex { 0 } else { send + 1 }
                );
                assert_eq!(c.inner.core.link.recv.seq, recv + 1);
                assert_eq!(c.received().packets, 18);
                assert_eq!(c.received().bytes, old_bytes + wire.len() as u64);

                let newkeys = keys.s2c.seal(&[21]);
                let (last, prefix) = newkeys.split_last().unwrap();
                c.feed(now, prefix).unwrap();
                assert_eq!(c.step(now, &mut rng).unwrap(), ServiceStep::NeedInput);
                assert_eq!(c.received().packets, 18);
                assert_eq!(c.received().bytes, old_bytes + wire.len() as u64);
                now += SECOND;
                let mut tail = alloc::vec![*last];
                tail.extend(next.s2c.seal(&[193, i + 1]));
                buffered = true;
                c.feed(now, &tail).unwrap();
                assert_eq!(c.step(now, &mut rng).unwrap(), ServiceStep::Rekeyed);
                rekeys += 1;
                assert_eq!(c.completed_rekeys(), u64::from(rekeys));
                assert!(!c.is_rekeying());
                assert_eq!(c.sent().installed_at, now - SECOND);
                assert_eq!(
                    (
                        c.received().packets,
                        c.received().bytes,
                        c.received().installed_at
                    ),
                    (0, 0, now)
                );
                assert_eq!(
                    c.inner.core.link.recv.seq,
                    if strict_kex { 0 } else { recv + 2 }
                );
                assert_eq!(c.session_id().as_bytes(), &sid);
                assert_eq!(c.host_identity().blob, k_s());
                assert_eq!(c.service(), b"ssh-userauth");
                assert_eq!(c.ext_info(), &ext);
                keys = next;
                rng = entropy(round + 1);
            }
            assert_eq!((sent, received, rekeys), (128, 128, 8));
            assert_eq!(c.step(now, &mut rng).unwrap(), ServiceStep::NeedInput);
        }
    }

    #[test]
    fn either_direction_triggers_at_or_across_wire_limit() {
        // 4-byte length + 16-byte padded body + 16-byte tag, after negotiation.
        for max_bytes in [87, 88, 89] {
            for outbound in [true, false] {
                let Live {
                    client,
                    mut keys,
                    mut rng,
                    ..
                } = Live::new(plain(), 64);
                let policy = RekeyPolicy {
                    max_bytes,
                    ..Default::default()
                };
                let mut c = client
                    .schedule(policy, LifetimeQuota::Keep, ZERO, ZERO)
                    .unwrap();
                assert!(!c.is_rekeying());
                if outbound {
                    let wire = c.send(ZERO, RETRY).unwrap();
                    assert_eq!(wire.len(), 36);
                    assert_eq!(open(&mut keys, &wire), RETRY);
                    assert_eq!((c.sent().bytes, c.received().bytes), (88, 52));
                } else {
                    let wire = keys.s2c.seal(RETRY);
                    c.feed(ZERO, &wire[..35]).unwrap();
                    assert_eq!(c.step(ZERO, &mut rng).unwrap(), ServiceStep::NeedInput);
                    assert_eq!(c.received().bytes, 52);
                    assert!(!c.is_rekeying());
                    c.feed(ZERO, &wire[35..]).unwrap();
                    assert_eq!(
                        c.step(ZERO, &mut rng).unwrap(),
                        ServiceStep::Payload(RETRY.to_vec())
                    );
                    assert_eq!((c.sent().bytes, c.received().bytes), (52, 88));
                }
                assert_eq!(c.is_rekeying(), max_bytes <= 88);
                if c.is_rekeying() {
                    assert_eq!(
                        open(&mut keys, &write(&mut c, ZERO, &mut rng)),
                        kexinit(1, METHOD, false)
                    );
                }
            }
        }
    }

    #[test]
    fn ignore_only_burst_stops_at_packet_threshold() {
        let Live {
            client,
            mut keys,
            mut rng,
            ..
        } = Live::new(plain(), 64);
        let policy = RekeyPolicy {
            max_packets: 4,
            ..Default::default()
        };
        let mut c = client
            .schedule(policy, LifetimeQuota::Keep, ZERO, ZERO)
            .unwrap();
        let mut burst = Vec::new();
        for _ in 0..5 {
            burst.extend(keys.s2c.seal(&[msg::IGNORE, 0, 0, 0, 0]));
        }
        c.feed(ZERO, &burst).unwrap();
        assert_eq!(
            open(&mut keys, &write(&mut c, ZERO, &mut rng)),
            kexinit(1, METHOD, false)
        );
        assert_eq!((c.received().packets, c.received().bytes), (4, 52 + 3 * 36));
        let deadline = c.next_wakeup();
        assert_eq!(c.step(SECOND, &mut rng).unwrap(), ServiceStep::NeedInput);
        assert_eq!(c.received().packets, 6);
        assert_eq!(c.next_wakeup(), deadline);
    }

    #[test]
    fn idle_age_and_crossed_requests_share_one_deadline() {
        for due in [5, 6] {
            let Live {
                client,
                mut keys,
                mut rng,
                ..
            } = Live::new(plain(), 64);
            let policy = RekeyPolicy {
                max_age: SECOND * 5,
                completion_timeout: SECOND * 4,
                ..Default::default()
            };
            let mut c = client
                .schedule(policy, LifetimeQuota::Keep, ZERO, SECOND)
                .unwrap();
            assert_eq!(c.next_wakeup(), SECOND * 5);
            c.tick(SECOND * 5 - Duration::from_nanos(1)).unwrap();
            assert!(!c.is_rekeying());
            let now = SECOND * due;
            c.tick(now).unwrap();
            assert!(c.is_rekeying());
            let deadline = now + SECOND * 4;
            assert_eq!(c.next_wakeup(), deadline);
            c.request_rekey(now + SECOND).unwrap();
            c.feed(now + SECOND, &keys.s2c.seal(&plain().i_s)).unwrap();
            assert_eq!(
                open(&mut keys, &write(&mut c, now + SECOND, &mut rng)),
                kexinit(1, METHOD, false)
            );
            assert_eq!(
                open(&mut keys, &write(&mut c, now + SECOND, &mut rng))[0],
                30
            );
            assert_eq!(c.next_wakeup(), deadline);
            c.tick(deadline - Duration::from_nanos(1)).unwrap();
            assert_eq!(c.tick(deadline), Err(ScheduleError::TimedOut));
            assert!(c.send(deadline, RETRY).is_err());
        }
    }

    #[test]
    fn invalid_policy_time_and_exhaustion_fail_closed() {
        use crate::gcm::{MAX_KEY_BYTES, MAX_KEY_PACKETS};
        let default = RekeyPolicy::default();
        for policy in [
            RekeyPolicy {
                max_age: ZERO,
                ..default
            },
            RekeyPolicy {
                completion_timeout: ZERO,
                ..default
            },
            RekeyPolicy {
                max_bytes: 0,
                ..default
            },
            RekeyPolicy {
                max_packets: 0,
                ..default
            },
            RekeyPolicy {
                max_packets: MAX_KEY_PACKETS - 4,
                ..default
            },
            RekeyPolicy {
                max_bytes: MAX_KEY_BYTES - 4 * 36,
                ..default
            },
        ] {
            assert_eq!(
                Live::new(plain(), 64)
                    .client
                    .schedule(policy, LifetimeQuota::Keep, ZERO, ZERO)
                    .unwrap_err(),
                ScheduleError::InvalidPolicy
            );
        }
        for n in [0, 1] {
            assert_eq!(
                Live::new(strict(), 64)
                    .client
                    .schedule(default, LifetimeQuota::Packets(n), ZERO, ZERO)
                    .unwrap_err(),
                ScheduleError::InvalidPolicy
            );
        }
        let fresh = || {
            Live::new(plain(), 64)
                .client
                .schedule(default, LifetimeQuota::Unlimited, ZERO, SECOND)
                .unwrap()
        };
        for now in [ZERO, Duration::MAX] {
            let mut c = fresh();
            assert_eq!(c.tick(now), Err(ScheduleError::InvalidTime));
            assert_eq!(c.send(SECOND, RETRY), Err(ScheduleError::InvalidTime));
        }
        let mut c = fresh();
        c.inner.core.link.send.protected = u64::MAX;
        assert!(matches!(
            c.send(SECOND, RETRY),
            Err(ScheduleError::Service(ServiceError::Transport(
                HandshakeOutcome::Limit(_)
            )))
        ));
        assert_eq!(c.inner.core.link.send.protected, u64::MAX);
        assert!(c.tick(SECOND).is_err());

        let mut c = fresh();
        c.request_rekey(SECOND).unwrap();
        let mut iv = [0; 12];
        iv[4..].copy_from_slice(&(u64::MAX - 2).to_be_bytes());
        c.inner.core.link.recv.keys =
            link::Keys::Sealed(Box::new(AeadDirection::from_parts(&[0; 16], &iv)));
        assert_eq!(
            c.step(SECOND, &mut entropy(1)),
            Err(ScheduleError::UsageLimit)
        );
        assert!(c.inner.core.link.send.keys.sealed().is_none());
        assert_eq!(c.feed(SECOND, &[0]), Err(ScheduleError::UsageLimit));
    }

    // `Debug` output is public surface: it names the phase and buffer sizes,
    // never a key, payload or host datum, and survives internal restructuring.
    #[test]
    fn debug_renderings_are_stable() {
        let config = HandshakeConfig {
            software_version: String::from("tatami_0.1.0"),
            kex_policy: KexPolicy::ClassicalOnly,
            ..HandshakeConfig::default()
        };
        let mut hs = ClientHandshake::new(config, &mut client_rng()).unwrap();
        assert_eq!(
            alloc::format!("{hs:?}"),
            "ClientHandshake { phase: ServerIdentification, pending_input: 0, \
             pending_output: 254, outcome: None, .. }"
        );
        hs.feed(b"SSH-2.0-x");
        hs.input_ended();
        assert_eq!(
            alloc::format!("{hs:?}"),
            "ClientHandshake { phase: Finished, pending_input: 9, pending_output: 0, \
             outcome: Some(Eof { phase: ServerIdentification }), .. }"
        );

        let mut service = Live::new(plain(), 64).client;
        assert_eq!(
            alloc::format!("{service:?}"),
            "ServiceTransport { state: ClientHandshake { phase: Established, \
             pending_input: 0, pending_output: 0, outcome: None, .. }, \
             requested: false, failure: None }"
        );
        assert_eq!(
            alloc::format!("{service:#?}"),
            "ServiceTransport {\n    state: ClientHandshake {\n        phase: Established,\n        \
             pending_input: 0,\n        pending_output: 0,\n        outcome: None,\n        ..\n    \
             },\n    requested: false,\n    failure: None,\n}"
        );
        service.feed(&[1, 2, 3]).unwrap();
        service.request_rekey().unwrap();
        assert_eq!(
            alloc::format!("{service:?}"),
            "ServiceTransport { state: ClientHandshake { phase: Established, \
             pending_input: 3, pending_output: 0, outcome: None, .. }, \
             requested: true, failure: None }"
        );

        let mut failed = Live::new(plain(), 64).client;
        failed.feed(&[0xff; 64]).unwrap();
        assert!(failed.step(&mut entropy(1)).is_err());
        assert_eq!(
            alloc::format!("{failed:?}"),
            "ServiceTransport { state: ClientHandshake { phase: Finished, \
             pending_input: 64, pending_output: 0, outcome: None, .. }, \
             requested: false, failure: Some(Transport(ProtocolError(Protected(\
             TooLarge { packet_length: 4294967295, limit: 65536 })))) }"
        );

        let scheduled = Live::new(plain(), 64)
            .client
            .schedule(RekeyPolicy::default(), LifetimeQuota::Keep, ZERO, SECOND)
            .unwrap();
        assert_eq!(
            alloc::format!("{scheduled:?}"),
            "ScheduledTransport { inner: ServiceTransport { state: ClientHandshake { \
             phase: Established, pending_input: 0, pending_output: 0, outcome: None, .. }, \
             requested: false, failure: None }, policy: RekeyPolicy { \
             max_bytes: 1000000000, max_packets: 8388608, max_age: 3600s, \
             completion_timeout: 30s }, last: 1s, wakeup: 3600s, \
             sent: KeyUsage { bytes: 52, packets: 1, installed_at: 0ns }, \
             received: KeyUsage { bytes: 52, packets: 1, installed_at: 0ns }, failure: None }"
        );
    }

    // No public call sequence leaves a scheduler without keys: every error
    // latches first. Forced here to pin what replaced the former panic.
    #[test]
    fn retired_keys_have_no_capacity() {
        for rekeying in [false, true] {
            let mut c = Live::new(plain(), 64)
                .client
                .schedule(RekeyPolicy::default(), LifetimeQuota::Keep, ZERO, ZERO)
                .unwrap();
            if rekeying {
                c.request_rekey(ZERO).unwrap();
            }
            c.inner.core.retire();
            assert_eq!(c.tick(ZERO), Err(ScheduleError::UsageLimit));
            assert_eq!(c.send(ZERO, RETRY), Err(ScheduleError::UsageLimit));
        }
    }

    #[test]
    fn expired_outbound_key_at_peer_newkeys_cannot_loop() {
        let Live {
            client,
            mut keys,
            mut rng,
            sid,
        } = Live::new(plain(), 64);
        let policy = RekeyPolicy {
            max_age: SECOND,
            ..Default::default()
        };
        let mut c = client
            .schedule(policy, LifetimeQuota::Keep, ZERO, ZERO)
            .unwrap();
        let i_s = plain().i_s;
        c.feed(ZERO, &keys.s2c.seal(&i_s)).unwrap();
        let wire = write(&mut c, ZERO, &mut rng);
        let (i_c, used) = keys.c2s.open(&wire);
        let init = open(&mut keys, &wire[used..]);
        let (reply, _) = reply(&i_c, &i_s, init[5..].try_into().unwrap(), &sid, &HOST);
        c.feed(ZERO, &keys.s2c.seal(&reply)).unwrap();
        assert_eq!(open(&mut keys, &write(&mut c, ZERO, &mut rng)), [21]);
        c.feed(SECOND, &keys.s2c.seal(&[21])).unwrap();
        assert_eq!(c.step(SECOND, &mut rng), Err(ScheduleError::TimedOut));
        assert_eq!(c.last_rekey(), None);
        assert_eq!(c.current_exchange(), c.initial_exchange());
        assert_eq!(c.send(SECOND, RETRY), Err(ScheduleError::TimedOut));
    }

    #[test]
    fn combined_peer_start_charges_both_packets_against_lifetime() {
        for (limit, quota) in [(5, LifetimeQuota::Keep), (64, LifetimeQuota::Packets(5))] {
            let Live {
                client,
                mut keys,
                mut rng,
                sid,
            } = Live::new(plain(), limit);
            let mut c = client
                .schedule(RekeyPolicy::default(), quota, ZERO, ZERO)
                .unwrap();
            let i_s = plain().i_s;
            c.feed(ZERO, &keys.s2c.seal(&i_s)).unwrap();
            let wire = write(&mut c, ZERO, &mut rng);
            let (i_c, used) = keys.c2s.open(&wire);
            let init = open(&mut keys, &wire[used..]);
            assert_eq!(i_c, kexinit(1, METHOD, false));
            assert_eq!(init[0], 30);
            assert_eq!(
                (c.sent().packets, c.sent().bytes),
                (3, 52 + wire.len() as u64)
            );
            let (reply, mut next) = reply(&i_c, &i_s, init[5..].try_into().unwrap(), &sid, &HOST);
            c.feed(ZERO, &keys.s2c.seal(&reply)).unwrap();
            assert_eq!(open(&mut keys, &write(&mut c, ZERO, &mut rng)), [21]);
            c.feed(ZERO, &keys.s2c.seal(&[21])).unwrap();
            assert_eq!(c.step(ZERO, &mut rng).unwrap(), ServiceStep::Rekeyed);
            assert_eq!(open(&mut next, &c.send(ZERO, RETRY).unwrap()), RETRY);
            assert!(matches!(
                c.send(ZERO, RETRY),
                Err(ScheduleError::Service(ServiceError::Transport(
                    HandshakeOutcome::Limit(LimitKind::ProtectedPackets { limit: 5 })
                )))
            ));
        }
    }
}
