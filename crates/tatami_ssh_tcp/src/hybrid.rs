//! One-shot client key agreement for RFC 8731 and RFC 10042.

use alloc::boxed::Box;
use fips203::ml_kem_768::{self, CipherText, DecapsKey, KG};
use fips203::traits::{Decaps, KeyGen, SerDes};
use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{EphemeralKeyPair, HASH_LEN, KEncoding, KexError, SharedSecret, X25519_LEN};
use crate::negotiate::{KexMethod, KexPolicy};

const C_INIT_LEN: usize = ml_kem_768::EK_LEN + X25519_LEN;
pub(super) const S_REPLY_LEN: usize = ml_kem_768::CT_LEN + X25519_LEN;

/// Ephemeral state for the negotiated method. Neither cloneable nor printable.
pub(crate) struct ClientEphemeral {
    x25519: EphemeralKeyPair,
    // Don't enlarge the classical handshake by the multi-kilobyte hybrid state.
    mlkem768: Option<Box<MlKem768State>>,
}

struct MlKem768State {
    dk: DecapsKey,
    c_init: [u8; C_INIT_LEN],
}

/// Draw entropy while the caller's RNG is available, but don't generate a
/// multi-kilobyte ML-KEM keypair until the peer actually negotiates it.
/// Consumed before sending message 30; there is no second attempt.
pub(crate) struct PendingEphemeral {
    x25519: EphemeralKeyPair,
    // Move only the pointer when the negotiation state changes, not the seeds.
    seeds: Option<Box<MlKemSeeds>>,
}

#[derive(Default)]
struct MlKemSeeds {
    d: Zeroizing<[u8; 32]>,
    z: Zeroizing<[u8; 32]>,
}

impl PendingEphemeral {
    pub(crate) fn draw(
        policy: KexPolicy,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<Self, rand_core::Error> {
        let seeds = match policy {
            KexPolicy::ClassicalOnly => None,
            KexPolicy::PreferHybrid | KexPolicy::RequireHybrid => {
                let mut seeds = Box::<MlKemSeeds>::default();
                rng.try_fill_bytes(seeds.d.as_mut())?;
                rng.try_fill_bytes(seeds.z.as_mut())?;
                Some(seeds)
            }
        };
        Ok(Self {
            seeds,
            x25519: EphemeralKeyPair::generate(rng)?,
        })
    }

    pub(crate) fn select(self, method: KexMethod) -> Option<ClientEphemeral> {
        let mlkem768 = match method {
            KexMethod::Curve25519 => None,
            KexMethod::MlKem768X25519 => {
                let seeds = self.seeds?;
                let (ek, dk) = KG::keygen_from_seed(*seeds.d, *seeds.z);
                let mut state = Box::new(MlKem768State {
                    dk,
                    c_init: [0; C_INIT_LEN],
                });
                let (pq, cl) = state.c_init.split_at_mut(ml_kem_768::EK_LEN);
                pq.copy_from_slice(&ek.into_bytes());
                cl.copy_from_slice(self.x25519.public());
                Some(state)
            }
        };
        Some(ClientEphemeral {
            x25519: self.x25519,
            mlkem768,
        })
    }
}

impl ClientEphemeral {
    /// Complete body of the `Q_C` or `C_INIT` SSH string, without a length prefix.
    pub(crate) fn public(&self) -> &[u8] {
        match &self.mlkem768 {
            None => self.x25519.public(),
            Some(kem) => &kem.c_init,
        }
    }

    /// Consumes the ephemeral keys, validating the entire server share for this method.
    pub(crate) fn agree(self, server_share: &[u8]) -> Result<SharedSecret, KexError> {
        let Some(kem) = self.mlkem768 else {
            return self.x25519.agree(server_share);
        };

        // Check the *entire* S_REPLY before either agreement: an exact-size
        // ML-KEM ciphertext followed by exactly one X25519 public value (§2.1).
        let bad_length = KexError::HybridServerShareLength {
            found: server_share.len(),
        };
        let (ct, x) = server_share
            .split_first_chunk::<{ ml_kem_768::CT_LEN }>()
            .ok_or(bad_length)?;
        let x = x.try_into().map_err(|_| bad_length)?;
        let k_cl = self.x25519.agree_raw(x)?;
        let ct = CipherText::try_from_bytes(*ct).map_err(|_| KexError::MlKemDecapsulation)?;
        // FIPS 203 implicit rejection is internal to the provider. Do not add
        // a ciphertext-validity oracle: a different K fails host authentication.
        let k_pq = Zeroizing::new(
            kem.dk
                .try_decaps(&ct)
                .map_err(|_| KexError::MlKemDecapsulation)?
                .into_bytes(),
        );

        // RFC 8731 §3.1 interprets the X25519 octets in network byte order;
        // re-encoding to 32 bytes for RFC 10042 §2.4 does not reverse them.
        let mut k = Zeroizing::new([0; HASH_LEN]);
        Sha256::new()
            .chain_update(k_pq.as_ref())
            .chain_update(k_cl.as_bytes())
            .finalize_into((&mut *k).into());
        Ok(SharedSecret::encode(&k, KEncoding::String))
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::String};
    use base64ct::{Base64, Encoding};
    use sha2::{Digest, Sha256};

    use super::{KexMethod, KexPolicy, PendingEphemeral};
    use crate::transcript::{
        ClientEphemeral, ExchangeHash, ExchangeHashInputs, Hex, KexError, KeySchedule, SessionId,
        derive_key, exchange_hash, fixtures::*, testing::QueueRng,
    };

    // Independent fixture: cryptography 50 / OpenSSL 4.0.3, not fips203.
    // MLKEM768PrivateKey.from_seed_bytes(bytes(range(64))); encapsulate to its
    // public key with `openssl pkeyutl -encap -pkeyopt hexikme:<40..5f>`.
    // ikme is the 32 bytes 0x40, 0x41, ..., 0x5f (FIPS 203 m).
    const CIPHERTEXT: &str = concat!(
        "aVpg2cefCDQ+2f9YAlggY8LKOmSOVD2SSv+7Oe9N5lZZHw12ieZia+fqf+2vE04sJ8Z5fHOl7a8WgI8UHIr88xYU",
        "6KtmU3lXPk0KIDfL93YEgWe6U1dgAaJZZALPJLXUU2K8iTzq7zWZ92sQgS5iYALmbbXFsPK5pwgOMtto3MjQTCT4",
        "RhpYu35H7+Zw10CtivmCADOEXvX4gPJvDgCtsqvvh29ScEd+u7At5nh85yyoeF+xgfRsP/euN4fCXGjMzu+zVRh1",
        "udd8TUObYFDrOCqs+edEIn6MRuCppVg46nA09bS8th8QI6gBhueV9LPYrpOYiZQiT6LYPiFxFnDaAeKz4nL4FhbA",
        "vIjMRvZB0W4NDAkkz0pKXBqRKMIm1JGKo5vvlBmd//ozh27wv6DZVg0l9boIBo1ScfMtL52IvPU8fc+BGo1e/mF/",
        "XgVwDTR408t5MlKNG86yQBmKTPh1LK6j04fwB1mhNWt6W/GDjSbDVz6S5p8PV8BujCVFnrg+Es3XX1Qagc5xDq/O",
        "KYR4PzDjezJ/+TtyKXxs2MeMGFrVOGSVIGnX1sO8Yzrl4aWSWFXfC35xS73iRfaIIuCVDCPJbWERdTpu0MRszkN/",
        "U7a7cIwaPiWXlzMZjZh54yN+dpRx+SLlefN8/WQdKb3P26qB7a4JrrBGNm4DdtBCgtF3eKjVR3Toyb48gisekM2I",
        "lavB24lRt2h/Y/7lDsQ/ryNzCxUYnnyYKyLYlqly2jwu5Sm7X+Y2MMnC3fudHkJjo9Sa8oMgU9l++ivReC8l17hk",
        "1vs3CL+51LxsLMZFjU8UWZlds4fotQOCWkSWxzUlKqYwobyqeiZ0cnOW3K9nAwtTRzlRZR3CbCJHa/0R0zIGrw/w",
        "Ne0DXjRxbJBejd8EOkza4UUjjY9hLby3XoeWU7ueJlfatYuUT/NPl3/hXOkH9oFKX5Izh3Tm8qtSV9JJF97N0VjG",
        "1FlBifQqm3+pFZqK9qqCW6kEZU4IyJSQEpj/snI53eqCg91FuHYDbArs8DWDukRFKXV0RMhX//bk+O1I+KGArepU",
        "l5pnjxbcasjtzI5y7QjpYILw/0Ug3GNdSoRqMCb9hqSLEpfgzfwGAIeT54O94cP8anGHHmax/rVgSVgXqrvcWfAU",
        "nz52rdm1vWzjRzTedZPtYH77hMbnMpYMdEyQipy4lHN1pVtV+i8M1nQrdcEPZVItOES+2bBb1EG7vqF8+6va75hH",
        "oO3ZyDKadi405TlgFNiLTTRPJQqt3v2Re7ISDRFpx5ywn1m60hhQdSwQmf/5i3G82qt29wYzI+ePqlIc0kP3Tdx/",
        "d3WqeZYGIuE1gKaDHmm7fyMh0UHTXaiDF3GQeNTbMZ8whZTCaDZQP2I2LEAAUCKTfBKYqSjAQIeWYTSae1Ni0Kdf",
        "KJO5eiYA1TNyOacKa2SkV+bf1cdNRi5+eQu57zzuFGE=",
    );

    // X25519PrivateKey.from_private_bytes((775).to_bytes(32, 'big')).public_key().
    // With RFC 7748 Alice this yields K_CL beginning 00 21: trimming it or
    // hashing an mpint in place of the fixed 32 octets changes the result.
    const SERVER_X: [u8; 32] = [
        0xbd, 0xa7, 0x72, 0x8a, 0x4d, 0x4b, 0xb6, 0xb3, 0x1a, 0x64, 0x54, 0x25, 0x3a, 0xbd, 0x8a,
        0x6b, 0x2e, 0xfa, 0xc3, 0x2b, 0x13, 0x55, 0xc3, 0xfd, 0xfa, 0xf5, 0x73, 0x61, 0x6d, 0x1f,
        0xa2, 0x16,
    ];

    fn hybrid() -> ClientEphemeral {
        let seed: [u8; 64] = core::array::from_fn(|i| i as u8);
        let mut rng = QueueRng::new(&[&seed, &ALICE_SECRET]);
        let pair = PendingEphemeral::draw(KexPolicy::RequireHybrid, &mut rng)
            .unwrap()
            .select(KexMethod::MlKem768X25519)
            .unwrap();
        assert_eq!(rng.remaining(), 0);
        pair
    }

    fn hex(bytes: &[u8]) -> String {
        format!("{}", Hex(bytes))
    }

    #[test]
    fn openssl_agreement_and_hashlib_transcript_and_kdf() {
        let pair = hybrid();
        let c_init = pair.public().to_vec();
        assert_eq!(c_init.len(), 1216);
        assert_eq!(&c_init[1184..], &ALICE_PUBLIC);
        assert_eq!(
            hex(&Sha256::digest(&c_init)),
            "86861a628e1a44bde5a2a295155e2a83fe7159d6080d59796e7a6dc50674d2a7"
        );
        let mut s_reply = Base64::decode_vec(CIPHERTEXT).unwrap();
        s_reply.extend_from_slice(&SERVER_X);
        assert_eq!(s_reply.len(), 1120);
        let k = pair.agree(&s_reply).unwrap();
        // string(SHA256(OpenSSL shared secret || X25519 output)). The high
        // bit of K is set: an mpint would have an extra sign octet.
        assert_eq!(
            hex(k.encoded()),
            "00000020cbb92ed7c5e268eef72f56d3ace2c7d1ef2a25fdf94fe4ecf8c88df2e38fe597"
        );

        const METHOD: &[u8] = b"mlkem768x25519-sha256";
        let (i_c, i_s, k_s) = (
            kexinit(&CLIENT_COOKIE, METHOD),
            kexinit(&SERVER_COOKIE, METHOD),
            k_s(),
        );
        let inputs = ExchangeHashInputs {
            q_c: &c_init,
            q_s: &s_reply,
            ..inputs(&i_c, &i_s, &k_s)
        };
        // hashlib.sha256(b''.join(string(p) for p in [VC, VS, IC, IS, KS, C_INIT, S_REPLY, K]))
        let h = exchange_hash(&inputs, &k);
        assert_eq!(
            hex(h.as_bytes()),
            "cac3e5fc1c183252df86396b2fcc95eadff2a4e88798e90fc6f73bbb65383f72"
        );
        let keys = KeySchedule::default().derive(&k, &h);
        assert_eq!(hex(&keys.client_to_server.iv), "d4eb0647a4b61692e3919747");
        assert_eq!(hex(&keys.server_to_client.iv), "5cf33963877683c98f514cf8");
        assert_eq!(
            hex(&keys.client_to_server.key),
            "66ae3e165f234f8438b42b597d7c717d"
        );
        assert_eq!(
            hex(&keys.server_to_client.key),
            "a3abff955c81800d88b3dc6a4f7deffb"
        );

        // Rekey, with a different session ID. For blocks 2 and 3, hashlib
        // hashes string(K) || H || all preceding expansion blocks.
        let sid = SessionId::from_initial_exchange(ExchangeHash([7; 32]));
        let mut out = [0; 72];
        derive_key(&k, &h, b'C', &sid, &mut out);
        assert_eq!(
            hex(&out),
            concat!(
                "5692b086b65be4c272318d1b7f7e5109640339e22e2b0648aa1e37528d82832d",
                "09ed46abe3545a3e930f046594f6615d363ce37644b47f49fa7f47fa5be795f9",
                "572d410aa384fe44",
            )
        );
    }

    #[test]
    fn implicit_rejection_uses_z_and_preserves_leading_zero_of_k() {
        // OpenSSL's decapsulation of this same-length, invalid ciphertext
        // equals SHAKE256(z || ct, 32). There is no validity bit at the API.
        let mut reply = [0; 1120];
        reply[1086..1088].copy_from_slice(&[0x02, 0x5b]);
        reply[1088..].copy_from_slice(&BOB_PUBLIC);
        let k = hybrid().agree(&reply).unwrap();
        assert_eq!(
            hex(k.encoded()),
            "0000002000612af6095caac5f2884e191f9f423825b78209bf293c09d6e4e64f614dbd5f"
        );
    }

    #[test]
    fn generation_propagates_failure_in_each_independent_draw() {
        for n in [0, 31, 32, 63, 64, 95] {
            let mut rng = QueueRng::new(&[&[0; 96][..n]]);
            let err = PendingEphemeral::draw(KexPolicy::RequireHybrid, &mut rng)
                .err()
                .expect("insufficient entropy");
            assert_eq!(
                err.code().unwrap().get(),
                rand_core::Error::CUSTOM_START + 1
            );
        }
    }

    #[test]
    fn rejects_truncated_extended_and_low_order_replies() {
        for n in [0, 32, 1087, 1088, 1119, 1121, 1216] {
            assert_eq!(
                hybrid().agree(&[0; 1216][..n]).err(),
                Some(KexError::HybridServerShareLength { found: n })
            );
        }
        for u in [0, 1] {
            let mut reply = [0; 1120];
            reply[1088] = u;
            assert_eq!(
                hybrid().agree(&reply).err(),
                Some(KexError::AllZeroSharedSecret)
            );
        }
    }

    #[test]
    fn classical_wrapper_uses_rfc8731() {
        let mut rng = QueueRng::new(&[&ALICE_SECRET]);
        let pair = PendingEphemeral::draw(KexPolicy::ClassicalOnly, &mut rng)
            .unwrap()
            .select(KexMethod::Curve25519)
            .unwrap();
        assert_eq!(pair.public(), ALICE_PUBLIC);
        let k = pair.agree(&BOB_PUBLIC).unwrap();
        assert_eq!(
            exchange_hash(&inputs(&i_c(), &i_s(), &k_s()), &k).as_bytes(),
            &H
        );
    }
}
