use super::scripted::*;
use super::*;
use crate::transcript::fixtures::*;
use base64ct::{Base64, Encoding as _};
use ring::signature as rs;
use tatami_ssh_keys::provider::{ProviderRejected, ProviderRequest, RsaHash};

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use tatami_ssh_keys::algorithm::SignatureScheme;
use tatami_ssh_keys::error::KeyError;
use tatami_ssh_keys::fingerprint::Sha256Fingerprint;
use tatami_ssh_keys::provider::SignatureProvider;

use crate::negotiate::{HostKeyAlgorithms, KexPolicy, NegotiationError};

/// `ssh-keygen -t rsa -b 2048 -C tatami-rsa` `.pub` blob (see
/// `tatami_ssh_keys` test vectors for provenance).
const RSA_PUB: &str = "AAAAB3NzaC1yc2EAAAADAQABAAABAQC/pUSpK/bpDncU75uYgJ+xQtxuqITHzTd9IUzFgNNlp1atsMgG+plKggA93jMaPuSc/PKrn0ShISco1UWZajKeNXyO2jdcsWtwiRXLQRLWFgT308pyunpMmewS03xJg7nBhneWSPbLjvr3PxALsDZSplTTCl15Iyuwvcoq14Jp+oPJ27Jz73sRRYqcwXoyrMqfgOOb5kTeS+EG206df1zfwVkLNmzTh+N3c5krdc49eQjg3JKGszQjpIotfyJSOwtDTHrexFcrYJgXNPjaytgO3OJ5UnAvXuQCl2YeDu3pwJUuil5rGFfLNloa5pmSD0a34c/8IxUl7LZVCbSWGGtd";
/// OpenSSL's PKCS#1 DER of the same key.
const RSA_PKCS1: &str = "MIIEogIBAAKCAQEAv6VEqSv26Q53FO+bmICfsULcbqiEx803fSFMxYDTZadWrbDIBvqZSoIAPd4zGj7knPzyq59EoSEnKNVFmWoynjV8jto3XLFrcIkVy0ES1hYE99PKcrp6TJnsEtN8SYO5wYZ3lkj2y4769z8QC7A2UqZU0wpdeSMrsL3KKteCafqDyduyc+97EUWKnMF6MqzKn4Djm+ZE3kvhBttOnX9c38FZCzZs04fjd3OZK3XOPXkI4NyShrM0I6SKLX8iUjsLQ0x63sRXK2CYFzT42srYDtzieVJwL17kApdmHg7t6cCVLopeaxhXyzZaGuaZkg9Gt+HP/CMVJey2VQm0lhhrXQIDAQABAoIBAAhlDial6x0m2c8ENundeoFKhzrerWBOLDfSOVlubPQnOhwGIiDyIbxaiPWs0cq8xgldaCjd42T2fY9jljaj6P82oxPj2ah5ChaGHrsGSPOxR7ruX1AavIg19toVQvy6ZSzlvb/KxurAQtyJOeP1Lk/9Arqy2cjYYk3N5njtc0Q+llahz8HF2kkRmJsEF+y+WI+e8GaO5QETcTnPbEE7J6FWFVhSuwDd5n9MWio5eUQUa9DzhjIHXAs7lNpcWVnN9uypDW1HcKmGANq+Uak8gH6/GlCV7mlF1Mgk3OjqtOEvxifyJqO4bD51rMtDWov3iUK1TKxnaAn6byUYwq3Gk4ECgYEA4HxmN818pH0dSdioNyqFZz/kQT4Q3xfECOeKSW4Ow2XtVeL675K5hDI9KB7yHN0yDwVHlPys1pV6xqFNVf2KGOkb7kO8COUMZEYID1kjacKHD6eYhQwmijp/zRzSqrhnvwAfndkEiypjjE+xWK18Xg0E81ZiqvZBsC2ACoUZf90CgYEA2oymBcz8Hk4TdajFYB4W0an76ogqYEWFYyV6horrYkyqBFMkKcEMfq/bgiQzTVx4ekJe6i7zHpEpYJF1zDpbOpK6lbdsohpOX1AIvN6JsUqQt+TPY0LEPVY/OzZIyZbna3Dvy04v5ImlJVMqNnP7jt5PwKaMDTsyRQrmDDNZoYECgYA9gHd0xFxoqEp05+G2M3UXA38ijMGMjXNMyTquwXNT/0HVrPj41+bxm937dvb4B3XmfZjN7afgplVbw+dvLqY+Cud3EKGcgjwx4KnmopI8MGpWVKFJmjmY10waQtJIqXrq7jq7QTCoe/WIBHFfDTCsh76aeElR82Otw9l3iF2jFQKBgAynxllhpFvQ45mVm1BUjbe4YykSl3mZrP6vxeeSlczMaa/0bIyqbCHN5yUjGYFqUGOsAjkHXPaxKzc3VR3tZyj+JCXVSEoewdkNFmRxcoG8sqKjckrqK9jtbJ3uJ8rcnSwAjzIzpdxTCCggJ7qdfryoLPAX9NYzTlbnKakdNByBAoGAaKSruN1CEJTTaZ86nMrTMvQmon7qj4BgJT/S+lhLdvZv0R7gy8QNyV7mxfryDMLbYLNMk2EGStN3hkCGMKNHDXhutCG7HqP9jEEubMZUad77O6bAndA3b6ycttA5qJ/y5EQg60/Dzd6+wI1sc9RHu+g+Wr+KaQ2PLOFDvUGIa2k=";
/// `ssh-keygen -t ecdsa -b 256 -C tatami-ecdsa` `.pub` blob.
const P256_PUB: &str = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPefqcX04ziwNySvMXeLEfDe8F0XSC8g003NOymUwN0vb5UpZ3nIXNJJQafT41xQzPXH9DJRby8NLEtRLgS20No=";
/// OpenSSL's SEC1 DER of the same key (scalar at 7..39, point last).
const P256_SEC1: &str = "MHcCAQEEILYUyJJ3H2634hSVlQKFu2gLJEWfBiDyCpd43t+LnLJOoAoGCCqGSM49AwEHoUQDQgAE95+pxfTjOLA3JK8xd4sR8N7wXRdILyDTTc07KZTA3S9vlSlnechc0klBp9PjXFDM9cf0MlFvLw0sS1EuBLbQ2g==";

fn b64(s: &str) -> Vec<u8> {
    Base64::decode_vec(s).unwrap()
}

/// Verification only, as a host adapter would implement it.
pub(super) struct Ring;

impl SignatureProvider for Ring {
    fn supports(&self, scheme: SignatureScheme) -> bool {
        scheme.needs_provider() && scheme.composite().is_none()
    }
    fn verify(&self, m: &[u8], r: &ProviderRequest<'_>) -> Result<(), ProviderRejected> {
        match r {
            ProviderRequest::Composite { .. } => return Err(ProviderRejected),
            ProviderRequest::RsaPkcs1v15 {
                hash,
                modulus,
                exponent,
                signature,
            } => {
                let alg = match hash {
                    RsaHash::Sha256 => &rs::RSA_PKCS1_2048_8192_SHA256,
                    RsaHash::Sha512 => &rs::RSA_PKCS1_2048_8192_SHA512,
                };
                rs::RsaPublicKeyComponents {
                    n: modulus,
                    e: exponent,
                }
                .verify(alg, m, signature)
            }
            ProviderRequest::EcdsaP256Sha256 {
                public_point,
                signature,
            } => rs::UnparsedPublicKey::new(&rs::ECDSA_P256_SHA256_FIXED, public_point)
                .verify(m, &signature[..]),
        }
        .map_err(|_| ProviderRejected)
    }
}

pub(super) fn server_kexinit(kex: &[u8], host_keys: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![20u8];
    out.extend_from_slice(&[0x52; 16]);
    for list in [
        kex,
        host_keys,
        b"aes128-gcm@openssh.com",
        b"aes128-gcm@openssh.com",
        b"hmac-sha2-256",
        b"hmac-sha2-256",
        b"none",
        b"none",
        b"",
        b"",
    ] {
        out.extend(string(list));
    }
    out.push(0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// Independent exchange hash (RFC 8731 / RFC 5656 §4) with sha2.
fn exchange_hash_of(i_c: &[u8], i_s: &[u8], k_s: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in [V_C, V_S, i_c, i_s, k_s, &ALICE_PUBLIC, &BOB_PUBLIC] {
        hash.update((part.len() as u32).to_be_bytes());
        hash.update(part);
    }
    hash.update(32u32.to_be_bytes());
    hash.update(SHARED_K);
    hash.finalize().into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    Rsa,
    P256,
}

fn k_s_of(key: Key) -> Vec<u8> {
    match key {
        Key::Rsa => b64(RSA_PUB),
        Key::P256 => b64(P256_PUB),
    }
}

pub(super) fn rsa_host_key() -> Vec<u8> {
    k_s_of(Key::Rsa)
}

pub(super) fn rsa_signature(message: &[u8]) -> Vec<u8> {
    sign(Key::Rsa, RsaHash::Sha512, message)
}

pub(super) fn mpint(m: &[u8]) -> Vec<u8> {
    let m = &m[m.iter().position(|&b| b != 0).unwrap_or(m.len())..];
    let mut body = Vec::new();
    if m.first().is_some_and(|b| b & 0x80 != 0) {
        body.push(0);
    }
    body.extend_from_slice(m);
    string(&body)
}

/// The raw signature for `message`: PKCS#1 v1.5 for RSA (the hash per
/// `rsa_hash`), SSH `mpint r || mpint s` for P-256.
fn sign(key: Key, rsa_hash: RsaHash, message: &[u8]) -> Vec<u8> {
    let rng = ring::rand::SystemRandom::new();
    match key {
        Key::Rsa => {
            let pair = rs::RsaKeyPair::from_der(&b64(RSA_PKCS1)).unwrap();
            let mut sig = alloc::vec![0u8; pair.public().modulus_len()];
            let pad = match rsa_hash {
                RsaHash::Sha256 => &rs::RSA_PKCS1_SHA256,
                RsaHash::Sha512 => &rs::RSA_PKCS1_SHA512,
            };
            pair.sign(pad, &rng, message, &mut sig).unwrap();
            sig
        }
        Key::P256 => {
            let sec1 = b64(P256_SEC1);
            let pair = rs::EcdsaKeyPair::from_private_key_and_public_key(
                &rs::ECDSA_P256_SHA256_FIXED_SIGNING,
                &sec1[7..39],
                &sec1[sec1.len() - 65..],
                &rng,
            )
            .unwrap();
            let fixed = pair.sign(&rng, message).unwrap();
            let fixed = fixed.as_ref();
            [mpint(&fixed[..32]), mpint(&fixed[32..])].concat()
        }
    }
}

/// How the scripted server misbehaves, if at all.
#[derive(Clone, Copy, Debug)]
struct Server {
    offers: &'static [u8],
    key: Key,
    rsa_hash: RsaHash,
    label: &'static [u8],
    corrupt: bool,
}

/// What the client ended up with.
struct Run {
    outcome: Option<HandshakeOutcome>,
    identity: Option<HostIdentityOwned>,
    report: HandshakeReport,
}

fn drive(
    hs: &mut ClientHandshake,
    out: &mut Vec<u8>,
) -> Result<Option<HostIdentityOwned>, HandshakeOutcome> {
    loop {
        match hs.step() {
            Step::NeedMore => return Ok(None),
            Step::Send => out.extend(hs.take_output()),
            Step::TrustDecisionRequired(id) => return Ok(Some(id)),
            Step::Finished(o) => return Err(*o),
        }
    }
}

/// First unprotected payload after the identification line (`I_C`).
fn first_payload(written: &[u8]) -> Vec<u8> {
    let ident_end = written.iter().position(|&b| b == b'\n').unwrap() + 1;
    let rest = &written[ident_end..];
    let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
    let pad = rest[4] as usize;
    rest[5..4 + len - pad].to_vec()
}

fn run(config: HandshakeConfig, server: Server) -> Run {
    let mut hs =
        ClientHandshake::with_signature_provider(config, &mut client_rng(), Box::new(Ring))
            .unwrap();
    let mut written = Vec::new();
    assert_eq!(drive(&mut hs, &mut written).ok(), Some(None));
    let i_c = first_payload(&written);
    let i_s = server_kexinit(b"curve25519-sha256", server.offers);
    let k_s = k_s_of(server.key);
    let mut wire = V_S.to_vec();
    wire.extend_from_slice(b"\r\n");
    wire.extend(packet(&i_s));
    hs.feed(&wire);
    if let Err(o) = drive(&mut hs, &mut written) {
        return Run {
            outcome: Some(o),
            identity: None,
            report: hs.report(),
        };
    }
    let h = exchange_hash_of(&i_c, &i_s, &k_s);
    let mut raw = sign(server.key, server.rsa_hash, &h);
    if server.corrupt {
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
    }
    let mut sig_blob = string(server.label);
    sig_blob.extend(string(&raw));
    let mut reply = alloc::vec![31u8];
    reply.extend(string(&k_s));
    reply.extend(string(&BOB_PUBLIC));
    reply.extend(string(&sig_blob));
    hs.feed(&packet(&reply));
    let (outcome, identity) = match drive(&mut hs, &mut written) {
        Ok(id) => (None, id),
        Err(o) => (Some(o), None),
    };
    Run {
        outcome,
        identity,
        report: hs.report(),
    }
}

fn config(forced: Option<&[SignatureScheme]>) -> HandshakeConfig {
    HandshakeConfig {
        software_version: String::from("tatami_0.1.0"),
        kex_policy: KexPolicy::ClassicalOnly,
        host_key_algorithms: forced.map(|l| HostKeyAlgorithms::new(l).unwrap()),
        ..HandshakeConfig::default()
    }
}

fn offered(hs: &ClientHandshake) -> String {
    hs.report()
        .advertised
        .client
        .server_host_key_algorithms
        .join(",")
}

#[test]
fn offered_lists_follow_provider_and_configuration() {
    let without = ClientHandshake::new(config(None), &mut client_rng()).unwrap();
    assert_eq!(offered(&without), "ssh-ed25519");
    let with =
        ClientHandshake::with_signature_provider(config(None), &mut client_rng(), Box::new(Ring))
            .unwrap();
    assert_eq!(
        offered(&with),
        "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256"
    );
    // Forcing RSA without a provider is a configuration error, not a
    // silent fallback.
    assert!(matches!(
        ClientHandshake::new(
            config(Some(&[SignatureScheme::RsaSha2_256])),
            &mut client_rng()
        ),
        Err(HandshakeInitError::HostKeyAlgorithm(
            SignatureScheme::RsaSha2_256
        ))
    ));
    let forced = ClientHandshake::with_signature_provider(
        config(Some(&[SignatureScheme::RsaSha2_256])),
        &mut client_rng(),
        Box::new(Ring),
    )
    .unwrap();
    assert_eq!(offered(&forced), "rsa-sha2-256");
}

#[test]
fn each_scheme_negotiates_and_verifies() {
    for (offers, key, rsa_hash, label) in [
        (
            &b"rsa-sha2-512,rsa-sha2-256"[..],
            Key::Rsa,
            RsaHash::Sha512,
            &b"rsa-sha2-512"[..],
        ),
        (b"rsa-sha2-256", Key::Rsa, RsaHash::Sha256, b"rsa-sha2-256"),
        (
            b"ecdsa-sha2-nistp256,rsa-sha2-512",
            Key::P256,
            RsaHash::Sha256,
            b"ecdsa-sha2-nistp256",
        ),
    ] {
        let r = run(
            config(None),
            Server {
                offers,
                key,
                rsa_hash,
                label,
                corrupt: false,
            },
        );
        assert_eq!(r.outcome, None, "{label:?}: {:?}", r.report.signature_error);
        assert_eq!(r.report.signature_valid, Some(true));
        let selected = r.report.selected.unwrap();
        assert_eq!(selected.host_key.as_bytes(), label);
        let id = r.identity.expect("trust decision requested");
        assert_eq!(id.blob, k_s_of(key));
        assert_eq!(id.sha256, Sha256Fingerprint::of_blob(&k_s_of(key)));
        let expected_type = if key == Key::Rsa {
            "ssh-rsa"
        } else {
            "ecdsa-sha2-nistp256"
        };
        assert_eq!(id.algorithm, expected_type);
    }
}

#[test]
fn forcing_each_rsa_hash_from_the_client() {
    // The server offers both; the client's forced list decides.
    for (forced, label, hash) in [
        (
            SignatureScheme::RsaSha2_256,
            &b"rsa-sha2-256"[..],
            RsaHash::Sha256,
        ),
        (
            SignatureScheme::RsaSha2_512,
            b"rsa-sha2-512",
            RsaHash::Sha512,
        ),
    ] {
        let r = run(
            config(Some(&[forced])),
            Server {
                offers: b"rsa-sha2-512,rsa-sha2-256,ssh-ed25519",
                key: Key::Rsa,
                rsa_hash: hash,
                label,
                corrupt: false,
            },
        );
        assert_eq!(r.outcome, None, "{:?}", r.report.signature_error);
        assert_eq!(r.report.selected.unwrap().host_key.as_bytes(), label);
    }
}

fn assert_signature_invalid(r: &Run, needle: &str) {
    assert_eq!(r.outcome, Some(HandshakeOutcome::SignatureInvalid));
    assert_eq!(r.report.signature_valid, Some(false));
    let err = r.report.signature_error.clone().unwrap();
    assert!(err.contains(needle), "{err}");
    assert!(
        r.identity.is_none(),
        "no trust decision after a bad signature"
    );
}

#[test]
fn labels_hashes_and_signatures_are_bound() {
    let rsa512 = Server {
        offers: b"rsa-sha2-512",
        key: Key::Rsa,
        rsa_hash: RsaHash::Sha512,
        label: b"rsa-sha2-512",
        corrupt: false,
    };
    // A genuine SHA-256 signature labelled as negotiated SHA-512: the
    // hash is wrong, the provider refuses.
    assert_signature_invalid(
        &run(
            config(None),
            Server {
                rsa_hash: RsaHash::Sha256,
                ..rsa512
            },
        ),
        "does not verify",
    );
    // A correct SHA-256 signature carrying its own label while SHA-512
    // was negotiated; and the RSA/SHA-1 `ssh-rsa` label.
    for label in [&b"rsa-sha2-256"[..], b"ssh-rsa"] {
        assert_signature_invalid(
            &run(
                config(None),
                Server {
                    rsa_hash: RsaHash::Sha256,
                    label,
                    ..rsa512
                },
            ),
            "was negotiated",
        );
    }
    // Tampered RSA and P-256 signatures.
    assert_signature_invalid(
        &run(
            config(None),
            Server {
                corrupt: true,
                ..rsa512
            },
        ),
        "does not verify",
    );
    assert_signature_invalid(
        &run(
            config(None),
            Server {
                offers: b"ecdsa-sha2-nistp256",
                key: Key::P256,
                rsa_hash: RsaHash::Sha256,
                label: b"ecdsa-sha2-nistp256",
                corrupt: true,
            },
        ),
        "does not verify",
    );
}

#[test]
fn presented_key_must_match_the_negotiated_type() {
    // ECDSA negotiated, RSA key presented (validly signed by it).
    let r = run(
        config(None),
        Server {
            offers: b"ecdsa-sha2-nistp256",
            key: Key::Rsa,
            rsa_hash: RsaHash::Sha256,
            label: b"ecdsa-sha2-nistp256",
            corrupt: false,
        },
    );
    assert_eq!(
        r.outcome,
        Some(HandshakeOutcome::ProtocolError(ProtocolViolation::HostKey(
            KeyError::UnexpectedKeyType {
                expected: b"ecdsa-sha2-nistp256",
                found: b"ssh-rsa".to_vec(),
            }
        )))
    );
    assert_eq!(r.report.signature_valid, None, "no signature work was done");
    // The server offers only SHA-1 RSA: nothing in common.
    let r = run(
        config(None),
        Server {
            offers: b"ssh-rsa,ssh-dss",
            key: Key::Rsa,
            rsa_hash: RsaHash::Sha256,
            label: b"ssh-rsa",
            corrupt: false,
        },
    );
    assert_eq!(
        r.outcome,
        Some(HandshakeOutcome::NegotiationFailed(
            NegotiationError::NoCommonHostKey
        ))
    );
}
