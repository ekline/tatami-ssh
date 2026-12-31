//! Envelope capacity and opt-in identity handling. Structural recognition
//! alone must not enable a key or change the legacy user entry point.
#![cfg(feature = "kex")]

use base64ct::{Base64, Encoding};
use tatami_ssh::auth::{Error, PublicKeyAttempt, SessionOrigin};
use tatami_ssh::keys::composite::Composite;
use tatami_ssh::keys::known_hosts::{KnownHosts, Limits};
use tatami_ssh::keys::wire::kex::KexEcdhReply;
use tatami_ssh::keys::{HostKey, KeyError, KeyType, Sha256Fingerprint, SignatureScheme};
use tatami_ssh::tcp::handshake::HandshakeConfig;
use tatami_ssh::tcp::initial::InputBuffer;
use tatami_ssh::tcp::packet::{PacketStep, decode_initial_packet, encode_initial_packet};

const SMALL: &[u8] =
    include_bytes!("../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa44-ed25519.pub");
const LARGE: &[u8] =
    include_bytes!("../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa87-p384.pub");

#[test]
fn full_blob_fingerprints_and_unknown_host_lines() {
    // Independent SHA-256 over the complete draft blobs, not their components.
    for (scheme, key, fingerprint, text_len, line_len) in [
        (
            Composite::MlDsa44Ed25519,
            SMALL,
            "SHA256:Lrmb3DL2gDIELV6YZfrBtqkElv/n9fEJnEaCL6IoeSg",
            1828,
            1861,
        ),
        (
            Composite::MlDsa87P384,
            LARGE,
            "SHA256:23/uwQLsm62AXyoGgGnFoySrko6bygTOIMR0LJuJPN0",
            3624,
            3654,
        ),
    ] {
        scheme.decode_public_key(key).unwrap();
        assert_eq!(Sha256Fingerprint::of_blob(key).to_string(), fingerprint);
        let text = Base64::encode_string(key);
        assert_eq!(text.len(), text_len);
        let name = std::str::from_utf8(scheme.name()).unwrap();
        let line = format!("host.example {name} {text}");
        assert_eq!(line.len(), line_len);
        let file = KnownHosts::parse(line.as_bytes(), &Limits::default()).unwrap();
        assert_eq!(file.entries()[0].blob(), key);
        let signature = scheme.scheme();
        assert_eq!(
            KeyType::from_name(scheme.name()),
            Some(signature.key_type())
        );
        assert_eq!(SignatureScheme::from_name(scheme.name()), Some(signature));
        assert!(!SignatureScheme::PREFERENCE.contains(&signature));
        if signature.is_enabled() {
            assert_eq!(HostKey::parse(key).unwrap().to_blob(), key);
        } else {
            assert!(matches!(
                HostKey::parse(key),
                Err(KeyError::UnsupportedAlgorithm(_))
            ));
        }
        assert!(matches!(
            PublicKeyAttempt::new(SessionOrigin::TcpExchangeHash, &[1; 32], "test", key),
            Err(Error::InvalidUserKey)
        ));
    }
}

#[test]
fn maximum_host_reply_fits_fragmented_initial_packet() {
    let config = HandshakeConfig::default();
    // The current hybrid server share is 1088 bytes of ciphertext + 32 bytes.
    // A synthetic signature of the maximum length tests framing, not proof.
    for (key, signature_len, payload_len, packet_len) in
        [(SMALL, 2511, 5015, 5024), (LARGE, 4757, 8607, 8616)]
    {
        let signature = vec![0; signature_len];
        let reply = KexEcdhReply {
            host_key_blob: key,
            server_ephemeral: &[0; 1120],
            signature_blob: &signature,
        };
        let mut payload = vec![0; payload_len];
        assert!(reply.encode(&mut payload[..payload_len - 1]).is_err());
        assert_eq!(reply.encode(&mut payload).unwrap(), payload_len);
        let mut wire = vec![0; packet_len];
        assert_eq!(
            encode_initial_packet(&payload, 0, &mut wire).unwrap(),
            packet_len
        );
        let mut buffer = InputBuffer::new(config.buffer_capacity());
        for part in wire.chunks(257) {
            buffer.push(part).unwrap();
            let step = decode_initial_packet(buffer.as_slice(), &config.packet).unwrap();
            if buffer.len() < packet_len {
                assert!(matches!(step, PacketStep::NeedMore { .. }));
            } else {
                let PacketStep::Complete(packet) = step else {
                    panic!("incomplete packet")
                };
                assert!(KexEcdhReply::decode(packet.payload).unwrap() == reply);
            }
        }
    }
}
