//! Draft-ietf-sshm-composite-sigs-04 structural parsers. Available even
//! without the corresponding host-key features; parsing is not verification.

use tatami_ssh_wire::Reader;

use crate::SignatureScheme;
use crate::blob::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, PublicKeyBlob, SignatureBlob, field, finish,
    positive_mpint,
};
use crate::error::KeyError;

const P384_SCALAR_LEN: usize = 48;

/// Borrowed public components. Point encoding is checked, not curve membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompositePublicKey<'a> {
    /// Raw ML-DSA-44 and Ed25519 keys.
    MlDsa44Ed25519 {
        /// 1312-byte ML-DSA-44 public key.
        mldsa: &'a [u8],
        /// 32-byte Ed25519 public key.
        ed25519: &'a [u8],
    },
    /// Raw ML-DSA-87 key and uncompressed SEC1 point (including `04`).
    MlDsa87P384 {
        /// 2592-byte ML-DSA-87 public key.
        mldsa: &'a [u8],
        /// 97-byte uncompressed P-384 point.
        q: &'a [u8],
    },
}

/// Borrowed signature components, without any verification.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CompositeSignature<'a> {
    /// Raw ML-DSA-44 and Ed25519 signatures.
    MlDsa44Ed25519 {
        /// 2420-byte ML-DSA-44 signature.
        mldsa: &'a [u8],
        /// 64-byte Ed25519 signature.
        ed25519: &'a [u8],
    },
    /// Raw ML-DSA-87 signature and positive big-endian magnitudes (no sign pad).
    MlDsa87P384 {
        /// 4627-byte ML-DSA-87 signature.
        mldsa: &'a [u8],
        /// Magnitude of r, 1 to 48 bytes.
        r: &'a [u8],
        /// Magnitude of s, 1 to 48 bytes.
        s: &'a [u8],
    },
}

impl core::fmt::Debug for CompositeSignature<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CompositeSignature(..)")
    }
}

/// A draft composite, distinct from either component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Composite {
    /// ML-DSA-44 and Ed25519.
    MlDsa44Ed25519,
    /// ML-DSA-87 and ECDSA P-384.
    MlDsa87P384,
}

impl Composite {
    /// Negotiated signature scheme for this composite.
    #[must_use]
    pub const fn scheme(self) -> SignatureScheme {
        match self {
            Self::MlDsa44Ed25519 => SignatureScheme::MlDsa44Ed25519,
            Self::MlDsa87P384 => SignatureScheme::MlDsa87P384,
        }
    }
    /// Exact SSH key and signature label in draft-04.
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::MlDsa44Ed25519 => b"ssh-mldsa44-ed25519",
            Self::MlDsa87P384 => b"ssh-mldsa87-p384",
        }
    }

    /// Recognize only the two reviewed labels.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        [Self::MlDsa44Ed25519, Self::MlDsa87P384]
            .into_iter()
            .find(|s| s.name() == name)
    }

    fn check_label(self, label: &[u8]) -> Result<(), KeyError> {
        // Bound the diagnostic copy even for attacker-controlled labels.
        let expected = self.name();
        if label.len() != expected.len() {
            return Err(KeyError::WrongLength {
                field: "algorithm",
                expected: expected.len(),
                found: label.len(),
            });
        }
        if label != expected {
            return Err(KeyError::UnexpectedKeyType {
                expected,
                found: label.to_vec(),
            });
        }
        Ok(())
    }

    /// Decode one complete draft-04 §4.1.3 public-key blob for this scheme.
    pub fn decode_public_key(self, bytes: &[u8]) -> Result<CompositePublicKey<'_>, KeyError> {
        let blob = PublicKeyBlob::decode(bytes)?;
        self.check_label(blob.algorithm)?;
        let mut body = Reader::new(blob.body);
        let key = field(&mut body, "composite_public_key", Reader::read_string)?;
        finish(&body)?;
        let mut rd = Reader::new(key);
        let components = match self {
            Self::MlDsa44Ed25519 => CompositePublicKey::MlDsa44Ed25519 {
                mldsa: field(&mut rd, "mldsa_pk", |r| r.read_bytes(1312))?,
                ed25519: field(&mut rd, "ed25519_pk", |r| {
                    r.read_bytes(ED25519_PUBLIC_KEY_LEN)
                })?,
            },
            Self::MlDsa87P384 => {
                let mldsa = field(&mut rd, "mldsa_pk", |r| r.read_bytes(2592))?;
                let q = field(&mut rd, "Q", Reader::read_string)?;
                let expected = 1 + 2 * P384_SCALAR_LEN;
                if q.len() != expected {
                    return Err(KeyError::WrongLength {
                        field: "Q",
                        expected,
                        found: q.len(),
                    });
                }
                if q[0] != 0x04 {
                    return Err(KeyError::InvalidKey);
                }
                CompositePublicKey::MlDsa87P384 { mldsa, q }
            }
        };
        finish(&rd)?;
        Ok(components)
    }

    /// Decode one complete draft-04 §4.2.2.3 signature blob for this scheme.
    pub fn decode_signature(self, bytes: &[u8]) -> Result<CompositeSignature<'_>, KeyError> {
        self.parse_signature(&SignatureBlob::decode(bytes)?)
    }

    pub(crate) fn parse_signature<'a>(
        self,
        blob: &SignatureBlob<'a>,
    ) -> Result<CompositeSignature<'a>, KeyError> {
        self.check_label(blob.algorithm)?;
        let mut rd = Reader::new(blob.signature);
        let components = match self {
            Self::MlDsa44Ed25519 => CompositeSignature::MlDsa44Ed25519 {
                mldsa: field(&mut rd, "mldsa_sig", |r| r.read_bytes(2420))?,
                ed25519: field(&mut rd, "ed25519_sig", |r| {
                    r.read_bytes(ED25519_SIGNATURE_LEN)
                })?,
            },
            Self::MlDsa87P384 => CompositeSignature::MlDsa87P384 {
                mldsa: field(&mut rd, "mldsa_sig", |r| r.read_bytes(4627))?,
                r: p384_scalar(&mut rd, "r")?,
                s: p384_scalar(&mut rd, "s")?,
            },
        };
        finish(&rd)?;
        Ok(components)
    }
}

fn p384_scalar<'a>(rd: &mut Reader<'a>, field: &'static str) -> Result<&'a [u8], KeyError> {
    let magnitude = positive_mpint(rd, field)?;
    if magnitude.len() > P384_SCALAR_LEN {
        return Err(KeyError::ScalarTooLong { field });
    }
    Ok(magnitude)
}
