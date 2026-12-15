use alloc::vec::Vec;

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::{AeadInPlace, Aes128Gcm, KeyInit};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::packet::encode_initial_packet;
use crate::transcript::fixtures::*;
use crate::transcript::testing::QueueRng;

/// Padding seed the deterministic RNG hands the client.
pub(crate) const PADDING_SEED: [u8; 32] = [0xAB; 32];

/// The RNG the client draws from: cookie, X25519 scalar, padding seed.
pub(crate) fn client_rng() -> QueueRng {
    QueueRng::new(&[&CLIENT_COOKIE, &ALICE_SECRET, &PADDING_SEED])
}

/// One scripted server: its KEXINIT payload and the Python-signed
/// values for the exchange hash that results from it.
pub(crate) struct Script {
    pub i_s: Vec<u8>,
    pub h: [u8; 32],
    pub signature: [u8; 64],
    pub key_c: [u8; 16],
    pub iv_a: [u8; 12],
    pub key_d: [u8; 16],
    pub iv_b: [u8; 12],
    /// Server sends EXT_INFO first (it offered ext-info-s).
    pub ext_info: bool,
}

pub(super) fn kexinit(cookie: u8, kex: &[u8], first: bool) -> Vec<u8> {
    let mut out = alloc::vec![20u8];
    out.extend_from_slice(&[cookie; 16]);
    for list in [
        kex,
        &b"ssh-ed25519"[..],
        b"aes128-gcm@openssh.com",
        b"aes128-gcm@openssh.com",
        b"hmac-sha2-256",
        b"hmac-sha2-256",
        b"none",
        b"none",
        b"",
        b"",
    ] {
        out.extend_from_slice(&(list.len() as u32).to_be_bytes());
        out.extend_from_slice(list);
    }
    out.push(u8::from(first));
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

// Values below from target/fixtures/kex_fixtures2.py (python3 + hashlib
// + cryptography 50): for each server KEXINIT, H = SHA256(...) over the
// deterministic transcript, signature = Ed25519(TEST1 secret).sign(H),
// keys per RFC 4253 §7.2 with session_id = H.

/// Server offers `curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com`.
pub(crate) fn strict() -> Script {
    Script {
        i_s: kexinit(
            0x53,
            b"curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
            false,
        ),
        h: H,
        signature: SIGNATURE,
        key_c: KEY_C[..16].try_into().unwrap(),
        iv_a: KEY_A[..12].try_into().unwrap(),
        key_d: KEY_D[..16].try_into().unwrap(),
        iv_b: KEY_B[..12].try_into().unwrap(),
        ext_info: true,
    }
}

/// Server prefers `diffie-hellman-group14-sha256`, sets
/// `first_kex_packet_follows`, and is strict.
pub(crate) fn guess() -> Script {
    Script {
        i_s: kexinit(
            0x47,
            b"diffie-hellman-group14-sha256,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
            true,
        ),
        h: [
            0x21, 0x22, 0xd0, 0xff, 0xd6, 0x3e, 0xe2, 0x49, 0x48, 0x2e, 0x3c, 0x4c, 0x42, 0x1e,
            0x61, 0xcb, 0xbd, 0x15, 0xb3, 0xb5, 0x61, 0xfe, 0x05, 0x1c, 0xbe, 0x69, 0x5d, 0xe8,
            0xc1, 0x7d, 0x32, 0xb0,
        ],
        signature: [
            0x3d, 0x4b, 0x28, 0xbe, 0x38, 0x49, 0xbd, 0x00, 0xd9, 0x81, 0x85, 0xd0, 0x6b, 0x47,
            0x5f, 0x70, 0x77, 0x83, 0x1f, 0x47, 0x04, 0x44, 0x16, 0x3f, 0x11, 0x90, 0x4c, 0xdc,
            0x62, 0xc0, 0x38, 0x8b, 0x26, 0xdb, 0x31, 0x1d, 0xfe, 0xff, 0x43, 0x22, 0xb7, 0x3b,
            0xc2, 0xc5, 0x75, 0xff, 0x74, 0x1e, 0x8b, 0x34, 0x3c, 0x43, 0x36, 0xb0, 0x19, 0x60,
            0x51, 0x29, 0xaf, 0xe7, 0x9b, 0x3e, 0xe1, 0x09,
        ],
        key_c: [
            0xa7, 0xb1, 0x7e, 0x32, 0x38, 0xb7, 0xfc, 0x53, 0x7f, 0x4e, 0x9a, 0x16, 0xae, 0xdf,
            0x21, 0x7e,
        ],
        iv_a: [
            0x0a, 0xf4, 0xc0, 0xd4, 0xd4, 0xb9, 0x05, 0x8d, 0x01, 0xf7, 0xd3, 0xd0,
        ],
        key_d: [
            0xce, 0xb3, 0x6a, 0x97, 0x98, 0x63, 0x3c, 0xbe, 0xbe, 0x94, 0x38, 0x19, 0x60, 0x83,
            0x2d, 0x64,
        ],
        iv_b: [
            0x79, 0xfc, 0x83, 0x2a, 0xff, 0x0f, 0xec, 0x94, 0x01, 0x1d, 0xfa, 0x93,
        ],
        ext_info: true,
    }
}

/// Server offers only `curve25519-sha256`: no strict KEX, no EXT_INFO.
pub(crate) fn plain() -> Script {
    Script {
        i_s: kexinit(0x50, b"curve25519-sha256", false),
        h: [
            0x11, 0xa4, 0x7a, 0x09, 0x43, 0x91, 0xae, 0xfc, 0x49, 0xa2, 0x4c, 0xa5, 0xd0, 0x38,
            0x5e, 0x48, 0xc9, 0xfe, 0xd5, 0xe2, 0xc7, 0xb9, 0x45, 0x8d, 0x23, 0xff, 0x6e, 0x71,
            0x85, 0x79, 0xde, 0x53,
        ],
        signature: [
            0xb8, 0xfe, 0x61, 0x94, 0x09, 0xae, 0x0e, 0x45, 0x54, 0xa5, 0xfd, 0x8d, 0x11, 0x84,
            0x9d, 0xd4, 0x9f, 0x12, 0xaf, 0xa4, 0x8d, 0x7a, 0x38, 0xa3, 0x4f, 0x4c, 0x82, 0xbd,
            0x30, 0x83, 0x53, 0xfe, 0x6c, 0x44, 0x9f, 0xba, 0xa1, 0xa7, 0xb6, 0xa2, 0xdc, 0x39,
            0x70, 0xbf, 0x40, 0x4e, 0xd3, 0x8b, 0x31, 0xaa, 0x96, 0x58, 0x78, 0xd0, 0x01, 0x65,
            0x0c, 0x61, 0xdc, 0x8c, 0xbf, 0xfb, 0x6f, 0x04,
        ],
        key_c: [
            0x23, 0xda, 0x10, 0xe8, 0xec, 0xef, 0x87, 0x3e, 0xcb, 0xa1, 0xba, 0xd0, 0xae, 0x0f,
            0x1b, 0xf3,
        ],
        iv_a: [
            0x60, 0x54, 0xac, 0x71, 0x51, 0x88, 0x08, 0xdd, 0x6f, 0x2a, 0xd6, 0x6f,
        ],
        key_d: [
            0x08, 0xc8, 0x1a, 0x37, 0x0a, 0x5e, 0xf6, 0x8a, 0xa2, 0x57, 0xc3, 0x6f, 0x3e, 0xbe,
            0xdd, 0xe9,
        ],
        iv_b: [
            0x67, 0xdc, 0x0c, 0x2e, 0xdd, 0xa4, 0xf8, 0x45, 0x91, 0x8e, 0xfd, 0x30,
        ],
        ext_info: false,
    }
}

pub(crate) fn string(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

/// Unprotected packet with fixed padding bytes.
pub(crate) fn packet(payload: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![0u8; payload.len() + 32];
    let n = encode_initial_packet(payload, 0x5a, &mut out).unwrap();
    out.truncate(n);
    out
}

/// Independent check that the scripted transcript hashes to the Python
/// `H`: `V_C`, `V_S`, `I_C`, `I_S`, `K_S`, `A`, `B`, mpint(K) with sha2
/// directly.
pub(crate) fn independent_h(i_s: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in [
        V_C,
        V_S,
        &i_c()[..],
        i_s,
        &k_s()[..],
        &ALICE_PUBLIC,
        &BOB_PUBLIC,
    ] {
        hash.update((part.len() as u32).to_be_bytes());
        hash.update(part);
    }
    // K's first byte is 0x4a: no leading zero, no sign padding.
    hash.update(32u32.to_be_bytes());
    hash.update(SHARED_K);
    hash.finalize().into()
}

/// Bob's side of the exchange, straight from the provider.
pub(crate) fn bob_shared_secret_with(q_c: &[u8; 32]) -> [u8; 32] {
    StaticSecret::from(BOB_SECRET)
        .diffie_hellman(&PublicKey::from(*q_c))
        .to_bytes()
}

/// `KEX_ECDH_REPLY` payload: `K_S`, `Q_S = B`, signature blob.
pub(crate) fn ecdh_reply(signature: &[u8; 64]) -> Vec<u8> {
    let mut p = alloc::vec![31u8];
    p.extend(string(&k_s()));
    p.extend(string(&BOB_PUBLIC));
    let mut sig_blob = string(b"ssh-ed25519");
    sig_blob.extend(string(signature));
    p.extend(string(&sig_blob));
    p
}

pub(crate) fn ext_info_payload() -> Vec<u8> {
    let mut p = alloc::vec![7, 0, 0, 0, 1];
    p.extend(string(b"server-sig-algs"));
    p.extend(string(b"ssh-ed25519"));
    p
}

pub(crate) fn service_accept_payload(service: &[u8]) -> Vec<u8> {
    let mut p = alloc::vec![6u8];
    p.extend(string(service));
    p
}

/// Independent AES-GCM sealing (provider called directly) with the
/// RFC 5647 layout and zero padding.
pub(crate) struct Sealer {
    cipher: Aes128Gcm,
    nonce: [u8; 12],
}

impl Sealer {
    pub(crate) fn new(key: &[u8; 16], iv: &[u8; 12]) -> Self {
        Sealer {
            cipher: Aes128Gcm::new(GenericArray::from_slice(key)),
            nonce: *iv,
        }
    }

    pub(crate) fn seal(&mut self, payload: &[u8]) -> Vec<u8> {
        let n = 1 + payload.len();
        let mut pad = 16 - (n % 16);
        if pad < 4 {
            pad += 16;
        }
        let length = ((n + pad) as u32).to_be_bytes();
        let mut body = alloc::vec![pad as u8];
        body.extend_from_slice(payload);
        body.resize(n + pad, 0);
        let tag = self
            .cipher
            .encrypt_in_place_detached(GenericArray::from_slice(&self.nonce), &length, &mut body)
            .unwrap();
        self.bump();
        let mut out = length.to_vec();
        out.extend(body);
        out.extend_from_slice(&tag);
        out
    }

    /// Decrypts one packet from the front of `buf`; returns the payload
    /// and the total length.
    pub(crate) fn open(&mut self, buf: &[u8]) -> (Vec<u8>, usize) {
        let packet_length = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
        let total = 4 + packet_length + 16;
        let mut body = buf[4..4 + packet_length].to_vec();
        let tag = GenericArray::clone_from_slice(&buf[4 + packet_length..total]);
        self.cipher
            .decrypt_in_place_detached(
                GenericArray::from_slice(&self.nonce),
                &buf[..4],
                &mut body,
                &tag,
            )
            .expect("client packet authenticates");
        self.bump();
        let pad = body[0] as usize;
        assert!(pad >= 4);
        (body[1..packet_length - pad].to_vec(), total)
    }

    fn bump(&mut self) {
        let c = u64::from_be_bytes(self.nonce[4..].try_into().unwrap()) + 1;
        self.nonce[4..].copy_from_slice(&c.to_be_bytes());
    }
}
