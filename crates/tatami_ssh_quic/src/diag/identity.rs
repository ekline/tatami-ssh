//! Server identities for the diagnostic handshake.
//!
//! - [`TestIdentity`]: a generated self-signed X.509 certificate (`rcgen`,
//!   `PKCS_ED25519`) with its PKCS#8 key. It exists only so an X.509 TLS 1.3
//!   handshake can complete; no trust beyond an explicit pin or test root is
//!   derived from it.
//! - [`HostKeyIdentity`]: an SSH host key (Ed25519, and RSA / ECDSA P-256
//!   with the `rsa` / `ecdsa-p256` features) presented as an RFC 7250 raw
//!   public key. The same key an OpenSSH server uses on TCP; no
//!   certificate is manufactured for it. TLS 1.3 signs `CertificateVerify`
//!   with RSA-PSS (RSA keys), ECDSA P-256/SHA-256 in DER, or Ed25519 — not
//!   the SSH signature encodings; only the key is shared.
//!
//! SPKI conversion is delegated to `tatami_ssh_keys::spki`, the one
//! authoritative implementation.
//!
//! # Three fingerprints that are not the same thing
//!
//! | Name | Input | Where it appears |
//! |---|---|---|
//! | [`CertificateSha256`] | the whole certificate DER | what `tatamid observe --transport quic` prints and `--cert-sha256` pins |
//! | SPKI SHA-256 ([`SpkiSha256`]) | the `SubjectPublicKeyInfo` DER (RFC 7250 raw public key) | the raw-public-key experiment |
//! | SSH host-key fingerprint (`tatami_ssh_keys::Sha256Fingerprint`) | the `ssh-ed25519` public-key blob (`string "ssh-ed25519", string key`) | SSH `known_hosts`, `ssh-keygen -l` |
//!
//! All three are rendered `SHA256:` + unpadded base64 and all three differ
//! even for the same 32-byte Ed25519 key, because the hashed encodings
//! differ. A certificate fingerprint also changes whenever the certificate
//! is re-issued for the same key. Reports label which one they carry.

use std::format;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::string::String;
use std::vec::Vec;

use base64ct::{Base64Unpadded, Encoding as _};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// File name of the PEM certificate inside an identity directory.
pub const CERT_FILE: &str = "cert.pem";
/// File name of the PEM PKCS#8 private key inside an identity directory.
pub const KEY_FILE: &str = "key.pem";
/// Local cap on each diagnostic PEM file (`cert.pem` and `key.pem`), in bytes.
/// Separate from the smaller OpenSSH host private-key limit in `tatami_ssh_keys`.
const MAX_DIAG_PEM_BYTES: usize = 1024 * 1024;

pub use tatami_ssh_keys::spki::{ED25519_SPKI_LEN, ED25519_SPKI_PREFIX, SpkiError};

/// Failure to create, store or load a test identity.
#[derive(Debug)]
pub enum IdentityError {
    /// Certificate or key generation failed.
    Generate(rcgen::Error),
    /// Filesystem error at `path`.
    Io {
        /// File involved.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
    /// A PEM file did not contain the expected object.
    Pem {
        /// File involved.
        path: PathBuf,
        /// Description.
        detail: String,
    },
    /// The key is not of a supported type or encoding.
    UnsupportedKey,
    /// The TLS provider refused the private key (for RSA: `ring` signs
    /// only with 2048-, 3072- or 4096-bit moduli and `e >= 65537`), or the
    /// key failed the load-time proof-of-possession check.
    KeyRejected(String),
    /// The private key's public half is not the expected SSH host key.
    HostKeyMismatch,
    /// The identity directory already contains an identity.
    AlreadyExists(PathBuf),
    /// No identity in the directory and generation was not requested.
    NotFound(PathBuf),
}

impl core::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            IdentityError::Generate(e) => write!(f, "identity generation failed: {e}"),
            IdentityError::Io { path, source } => {
                write!(f, "identity file {}: {source}", path.display())
            }
            IdentityError::Pem { path, detail } => {
                write!(f, "identity file {}: {detail}", path.display())
            }
            IdentityError::UnsupportedKey => {
                f.write_str("identity key is not a supported key type or encoding")
            }
            IdentityError::KeyRejected(why) => {
                write!(f, "the TLS provider refused the host key: {why}")
            }
            IdentityError::HostKeyMismatch => {
                f.write_str("the signing key's public key is not the expected SSH host key")
            }
            IdentityError::AlreadyExists(p) => write!(
                f,
                "identity already exists in {}; refusing to overwrite",
                p.display()
            ),
            IdentityError::NotFound(p) => write!(
                f,
                "no identity in {} (expected {CERT_FILE} and {KEY_FILE}); pass --generate-identity to create one",
                p.display()
            ),
        }
    }
}

impl std::error::Error for IdentityError {}

/// SHA-256 of a complete X.509 certificate DER, rendered `SHA256:` +
/// unpadded base64 like an OpenSSH fingerprint. **Not** an SSH host-key
/// fingerprint and not the RFC 7250 SPKI hash; see the module docs.
#[derive(Clone, Copy, Eq)]
pub struct CertificateSha256([u8; 32]);

/// SHA-256 of a `SubjectPublicKeyInfo` DER (what RFC 7250 raw public keys
/// transmit). Same rendering, different input than [`CertificateSha256`].
#[derive(Clone, Copy, Eq)]
pub struct SpkiSha256([u8; 32]);

macro_rules! sha256_newtype {
    ($t:ident, $what:literal) => {
        impl $t {
            /// Digest of `der`.
            #[must_use]
            pub fn of_der(der: &[u8]) -> Self {
                $t(Sha256::digest(der).into())
            }

            /// Wraps a digest parsed or configured elsewhere.
            #[must_use]
            pub const fn from_bytes(digest: [u8; 32]) -> Self {
                $t(digest)
            }

            /// The raw digest.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            /// Parses `SHA256:<43 unpadded base64 chars>`.
            pub fn parse(text: &str) -> Result<Self, FingerprintParseError> {
                let body = text
                    .strip_prefix("SHA256:")
                    .ok_or(FingerprintParseError::MissingPrefix)?;
                if body.contains('=') {
                    return Err(FingerprintParseError::Padding);
                }
                if body.len() != 43 {
                    return Err(FingerprintParseError::WrongLength { found: body.len() });
                }
                let mut digest = [0u8; 32];
                let n = Base64Unpadded::decode(body, &mut digest)
                    .map_err(|_| FingerprintParseError::InvalidBase64)?
                    .len();
                if n != 32 {
                    return Err(FingerprintParseError::InvalidBase64);
                }
                Ok($t(digest))
            }
        }

        /// Constant-time-style equality (fold over XOR, no early exit).
        impl PartialEq for $t {
            fn eq(&self, other: &Self) -> bool {
                self.0
                    .iter()
                    .zip(other.0.iter())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0
            }
        }

        impl core::fmt::Display for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let mut buf = [0u8; 43];
                let body =
                    Base64Unpadded::encode(&self.0, &mut buf).map_err(|_| core::fmt::Error)?;
                f.write_str("SHA256:")?;
                f.write_str(body)
            }
        }

        impl core::fmt::Debug for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!($what, "({})"), self)
            }
        }

        impl core::str::FromStr for $t {
            type Err = FingerprintParseError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $t::parse(s)
            }
        }
    };
}

sha256_newtype!(CertificateSha256, "CertificateSha256");
sha256_newtype!(SpkiSha256, "SpkiSha256");

/// Why a `SHA256:` string could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FingerprintParseError {
    /// Missing the case-sensitive `SHA256:` prefix.
    MissingPrefix,
    /// Contains `=` padding.
    Padding,
    /// Body is not 43 characters.
    WrongLength {
        /// Characters found after the prefix.
        found: usize,
    },
    /// Not canonical standard-alphabet base64.
    InvalidBase64,
}

impl core::fmt::Display for FingerprintParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FingerprintParseError::MissingPrefix => f.write_str("must start with `SHA256:`"),
            FingerprintParseError::Padding => f.write_str("must not be padded with `=`"),
            FingerprintParseError::WrongLength { found } => {
                write!(f, "base64 body must be 43 characters, found {found}")
            }
            FingerprintParseError::InvalidBase64 => f.write_str("not valid standard base64"),
        }
    }
}

impl std::error::Error for FingerprintParseError {}

/// Extracts the 32-byte Ed25519 public key from its `SubjectPublicKeyInfo`
/// DER via the strict parser in `tatami_ssh_keys::spki` (any other algorithm,
/// parameters, unused bits, non-canonical DER or an invalid point is
/// rejected).
pub fn spki_ed25519_to_raw(spki: &[u8]) -> Result<[u8; 32], SpkiError> {
    tatami_ssh_keys::spki::ed25519_public_key_from_spki(spki).map(|k| *k.as_bytes())
}

/// Wraps a raw Ed25519 public key in its `SubjectPublicKeyInfo` DER. The
/// bytes are not validated as a point; use `tatami_ssh_keys::spki` for that.
#[must_use]
pub fn raw_ed25519_to_spki(key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ED25519_SPKI_LEN);
    out.extend_from_slice(&ED25519_SPKI_PREFIX);
    out.extend_from_slice(key);
    out
}

/// DER container of a private key handed to [`HostKeyIdentity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateKeyEncoding {
    /// PKCS#8 `OneAsymmetricKey` (any type).
    Pkcs8,
    /// PKCS#1 `RSAPrivateKey`.
    Pkcs1,
    /// SEC1 `ECPrivateKey`.
    Sec1,
}

/// Fixed message signed and verified once at load time.
const POSSESSION_PROBE: &[u8] = b"tatami host key load-time proof of possession";

/// An SSH host key presented over TLS as an RFC 7250 raw public key.
///
/// Built from the private key converted in memory by
/// `tatami_ssh_keys::openssh_key` and the expected SSH public-key blob:
///
/// 1. The provider (`ring`) loads the key from a **borrowed** buffer; this
///    validates RSA components and re-derives EC/Ed25519 public keys.
/// 2. The provider's public key is converted strictly to an SSH blob, which
///    must equal the expected one (the file's public key), and its SPKI
///    must be the canonical encoding.
/// 3. A probe message is signed with the scheme TLS will use for this key
///    and verified against the public key, so a key that cannot actually
///    sign (for example an RSA key with an inconsistent `d`) is refused
///    here, before any socket exists.
///
/// This type holds no secret bytes itself; the signing key lives inside
/// the provider, whose internal copies are outside this crate's control.
#[derive(Clone)]
pub struct HostKeyIdentity {
    signing: std::sync::Arc<dyn rustls::sign::SigningKey>,
    key_type: tatami_ssh_keys::KeyType,
    spki: Vec<u8>,
    ssh_blob: Vec<u8>,
}

impl core::fmt::Debug for HostKeyIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HostKeyIdentity")
            .field("ssh_host_key_sha256", &self.ssh_fingerprint())
            .finish_non_exhaustive()
    }
}

impl HostKeyIdentity {
    /// Loads an Ed25519 `pkcs8` key; see [`HostKeyIdentity::from_private_key_der`].
    pub fn from_pkcs8(pkcs8: &[u8], expected_ssh_blob: &[u8]) -> Result<Self, IdentityError> {
        Self::from_private_key_der(PrivateKeyEncoding::Pkcs8, pkcs8, expected_ssh_blob)
    }

    /// Loads `der` with the backend provider and checks it against
    /// `expected_ssh_blob` as described on the type.
    pub fn from_private_key_der(
        encoding: PrivateKeyEncoding,
        der: &[u8],
        expected_ssh_blob: &[u8],
    ) -> Result<Self, IdentityError> {
        use rustls::pki_types::{PrivatePkcs1KeyDer, PrivateSec1KeyDer};
        let der = match encoding {
            PrivateKeyEncoding::Pkcs8 => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)),
            PrivateKeyEncoding::Pkcs1 => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)),
            PrivateKeyEncoding::Sec1 => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)),
        };
        let signing = rustls::crypto::ring::sign::any_supported_type(&der)
            .map_err(|e| IdentityError::KeyRejected(format!("{e}")))?;
        let spki_der = signing.public_key().ok_or(IdentityError::UnsupportedKey)?;
        let key = tatami_ssh_keys::spki::host_key_from_spki(spki_der.as_ref())
            .map_err(|_| IdentityError::UnsupportedKey)?;
        let ssh_blob = key.to_blob();
        if ssh_blob.as_slice() != expected_ssh_blob {
            return Err(IdentityError::HostKeyMismatch);
        }
        let spki = tatami_ssh_keys::spki::host_key_spki(&key)
            .map_err(|_| IdentityError::UnsupportedKey)?;
        if spki.as_slice() != spki_der.as_ref() {
            return Err(IdentityError::UnsupportedKey);
        }
        prove_possession(signing.as_ref(), &key)?;
        Ok(HostKeyIdentity {
            signing,
            key_type: key.key_type(),
            spki,
            ssh_blob,
        })
    }

    /// The SSH key type.
    #[must_use]
    pub fn key_type(&self) -> tatami_ssh_keys::KeyType {
        self.key_type
    }

    /// The provider signing key.
    #[must_use]
    pub fn signing_key(&self) -> std::sync::Arc<dyn rustls::sign::SigningKey> {
        self.signing.clone()
    }

    /// The SPKI DER sent as the raw public key.
    #[must_use]
    pub fn subject_public_key_info_der(&self) -> &[u8] {
        &self.spki
    }

    /// The canonical SSH public-key blob.
    #[must_use]
    pub fn ssh_blob(&self) -> &[u8] {
        &self.ssh_blob
    }

    /// OpenSSH `SHA256:` fingerprint of the host key.
    #[must_use]
    pub fn ssh_fingerprint(&self) -> tatami_ssh_keys::Sha256Fingerprint {
        tatami_ssh_keys::Sha256Fingerprint::of_blob(&self.ssh_blob)
    }
}

/// What a diagnostic server presents.
#[derive(Clone, Debug)]
pub enum ServerIdentity {
    /// A generated X.509 test certificate (or its SPKI in the raw-key
    /// experiment modes).
    Test(TestIdentity),
    /// An SSH host key, always as an RFC 7250 raw public key.
    HostKey(HostKeyIdentity),
}

impl From<TestIdentity> for ServerIdentity {
    fn from(id: TestIdentity) -> Self {
        ServerIdentity::Test(id)
    }
}

impl From<HostKeyIdentity> for ServerIdentity {
    fn from(id: HostKeyIdentity) -> Self {
        ServerIdentity::HostKey(id)
    }
}

impl ServerIdentity {
    /// The public description reported in records.
    #[must_use]
    pub fn presented(&self) -> PresentedIdentity {
        match self {
            ServerIdentity::Test(t) => {
                PresentedIdentity::Certificate(t.certificate_sha256_fingerprint())
            }
            ServerIdentity::HostKey(h) => PresentedIdentity::SshHostKey {
                key_type: h.key_type(),
                fingerprint: h.ssh_fingerprint(),
            },
        }
    }
}

/// Public description of the server identity, for records and logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresentedIdentity {
    /// SHA-256 of the X.509 certificate DER (not an SSH fingerprint).
    Certificate(CertificateSha256),
    /// An SSH host key sent as a raw public key.
    SshHostKey {
        /// The SSH key type.
        key_type: tatami_ssh_keys::KeyType,
        /// OpenSSH `SHA256:` fingerprint of the SSH blob.
        fingerprint: tatami_ssh_keys::Sha256Fingerprint,
    },
}

impl PresentedIdentity {
    /// Stable code for reports.
    #[must_use]
    pub const fn mode(&self) -> &'static str {
        match self {
            PresentedIdentity::Certificate(_) => "x509_test_certificate",
            PresentedIdentity::SshHostKey { .. } => "ssh_host_key_raw_public_key",
        }
    }

    /// The certificate fingerprint, in certificate mode.
    #[must_use]
    pub const fn certificate_sha256(&self) -> Option<CertificateSha256> {
        match self {
            PresentedIdentity::Certificate(c) => Some(*c),
            PresentedIdentity::SshHostKey { .. } => None,
        }
    }

    /// The SSH host-key fingerprint, in host-key mode.
    #[must_use]
    pub const fn ssh_host_key_sha256(&self) -> Option<tatami_ssh_keys::Sha256Fingerprint> {
        match self {
            PresentedIdentity::Certificate(_) => None,
            PresentedIdentity::SshHostKey { fingerprint, .. } => Some(*fingerprint),
        }
    }

    /// The SSH key type, in host-key mode.
    #[must_use]
    pub const fn ssh_host_key_type(&self) -> Option<tatami_ssh_keys::KeyType> {
        match self {
            PresentedIdentity::Certificate(_) => None,
            PresentedIdentity::SshHostKey { key_type, .. } => Some(*key_type),
        }
    }
}

/// Maps `key` to the TLS 1.3 proof-of-possession scheme enabled in this crate.
/// A key type enabled in `tatami_ssh_keys` via feature unification but not in
/// `tatami_ssh_quic` is rejected as [`IdentityError::UnsupportedKey`] before
/// invoking the signer.
fn possession_scheme(
    key: &tatami_ssh_keys::HostKey,
) -> Result<rustls::SignatureScheme, IdentityError> {
    use rustls::SignatureScheme as S;
    use tatami_ssh_keys::HostKey;
    match key {
        HostKey::Ed25519(_) => Ok(S::ED25519),
        #[cfg(feature = "rsa")]
        HostKey::Rsa(_) => Ok(S::RSA_PSS_SHA256),
        #[cfg(feature = "ecdsa-p256")]
        HostKey::EcdsaP256(_) => Ok(S::ECDSA_NISTP256_SHA256),
        #[allow(unreachable_patterns)]
        _ => Err(IdentityError::UnsupportedKey),
    }
}

/// Signs [`POSSESSION_PROBE`] with the TLS 1.3 scheme for `key`'s type and
/// verifies it with `ring` against the public key.
fn prove_possession(
    signing: &dyn rustls::sign::SigningKey,
    key: &tatami_ssh_keys::HostKey,
) -> Result<(), IdentityError> {
    use ring::signature as rs;
    use tatami_ssh_keys::HostKey;
    let reject = |why: &str| IdentityError::KeyRejected(String::from(why));
    let scheme = possession_scheme(key)?;
    let signer = signing
        .choose_scheme(&[scheme])
        .ok_or_else(|| reject("no TLS 1.3 signature scheme for this key"))?;
    let sig = signer
        .sign(POSSESSION_PROBE)
        .map_err(|e| IdentityError::KeyRejected(format!("{e}")))?;
    let ok = match key {
        HostKey::Ed25519(k) => rs::UnparsedPublicKey::new(&rs::ED25519, k.as_bytes())
            .verify(POSSESSION_PROBE, &sig)
            .is_ok(),
        #[cfg(feature = "rsa")]
        HostKey::Rsa(k) => rs::RsaPublicKeyComponents {
            n: k.modulus(),
            e: k.exponent(),
        }
        .verify(&rs::RSA_PSS_2048_8192_SHA256, POSSESSION_PROBE, &sig)
        .is_ok(),
        #[cfg(feature = "ecdsa-p256")]
        HostKey::EcdsaP256(k) => {
            rs::UnparsedPublicKey::new(&rs::ECDSA_P256_SHA256_ASN1, &k.point()[..])
                .verify(POSSESSION_PROBE, &sig)
                .is_ok()
        }
        // A key type enabled in `tatami_ssh_keys` by another crate but not
        // in this one.
        #[allow(unreachable_patterns)]
        _ => return Err(IdentityError::UnsupportedKey),
    };
    if ok {
        Ok(())
    } else {
        Err(reject(
            "the private key does not produce valid signatures for its public key",
        ))
    }
}

/// A self-signed Ed25519 certificate with its private key.
///
/// `Debug` prints fingerprints only; the key never appears in any output.
pub struct TestIdentity {
    certificate: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    spki: Vec<u8>,
}

impl Clone for TestIdentity {
    fn clone(&self) -> Self {
        TestIdentity {
            certificate: self.certificate.clone(),
            key: self.key.clone_key(),
            spki: self.spki.clone(),
        }
    }
}

impl core::fmt::Debug for TestIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TestIdentity")
            .field("certificate_sha256", &self.certificate_sha256_fingerprint())
            .field("spki_sha256", &self.spki_sha256())
            .finish_non_exhaustive()
    }
}

/// An in-memory issuing certificate for the `RootCertificate` trust path.
/// Kept only in memory: this experiment never persists a CA key.
pub struct TestRoot {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl core::fmt::Debug for TestRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TestRoot")
            .field(
                "certificate_sha256",
                &CertificateSha256::of_der(self.cert.der()),
            )
            .finish_non_exhaustive()
    }
}

impl TestRoot {
    /// Generates an Ed25519 CA certificate named `common_name`.
    pub fn generate_ed25519(common_name: &str) -> Result<Self, IdentityError> {
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(IdentityError::Generate)?;
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        params.key_usages = std::vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let cert = params.self_signed(&key).map_err(IdentityError::Generate)?;
        Ok(TestRoot { cert, key })
    }

    /// The root certificate DER, to be given to the client as its anchor.
    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        self.cert.der()
    }
}

/// One reason a correctly issued leaf must still be refused.
#[cfg(any(test, feature = "test-util"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafDefect {
    /// `notAfter` has passed.
    Expired,
    /// `notBefore` is in the future.
    NotYetValid,
    /// `extendedKeyUsage` permits TLS clients only.
    ClientPurpose,
}

impl TestIdentity {
    /// Generates a fresh self-signed Ed25519 certificate valid for `names`
    /// (DNS names or IP literals, placed in `subjectAltName`).
    pub fn generate_ed25519(names: &[String]) -> Result<Self, IdentityError> {
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(IdentityError::Generate)?;
        let params = Self::leaf_params(names)?;
        let cert = params.self_signed(&key).map_err(IdentityError::Generate)?;
        Self::from_rcgen(cert, &key)
    }

    /// Generates an Ed25519 end-entity certificate for `names` issued by
    /// `root`, for exercising the `RootCertificate` trust path.
    pub fn generate_ed25519_issued_by(
        names: &[String],
        root: &TestRoot,
    ) -> Result<Self, IdentityError> {
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(IdentityError::Generate)?;
        let mut params = Self::leaf_params(names)?;
        params.use_authority_key_identifier_extension = true;
        let cert = params
            .signed_by(&key, &root.cert, &root.key)
            .map_err(IdentityError::Generate)?;
        Self::from_rcgen(cert, &key)
    }

    /// [`Self::generate_ed25519_issued_by`] with a defect for negative tests.
    #[cfg(any(test, feature = "test-util"))]
    pub fn generate_defective_issued_by(
        names: &[String],
        root: &TestRoot,
        defect: LeafDefect,
    ) -> Result<Self, IdentityError> {
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(IdentityError::Generate)?;
        let mut params = Self::leaf_params(names)?;
        match defect {
            LeafDefect::Expired => params.not_after = rcgen::date_time_ymd(2000, 1, 1),
            LeafDefect::NotYetValid => params.not_before = rcgen::date_time_ymd(4000, 1, 1),
            LeafDefect::ClientPurpose => {
                params.extended_key_usages = std::vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            }
        }
        let cert = params
            .signed_by(&key, &root.cert, &root.key)
            .map_err(IdentityError::Generate)?;
        Self::from_rcgen(cert, &key)
    }

    fn leaf_params(names: &[String]) -> Result<rcgen::CertificateParams, IdentityError> {
        let mut params =
            rcgen::CertificateParams::new(names.to_vec()).map_err(IdentityError::Generate)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            "tatami-quic diagnostic test identity",
        );
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.key_usages = std::vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = std::vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        Ok(params)
    }

    fn from_rcgen(cert: rcgen::Certificate, key: &rcgen::KeyPair) -> Result<Self, IdentityError> {
        let spki = key.public_key_der();
        if spki_ed25519_to_raw(&spki).is_err() {
            return Err(IdentityError::UnsupportedKey);
        }
        Ok(TestIdentity {
            certificate: cert.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()),
            spki,
        })
    }

    /// The certificate DER.
    #[must_use]
    pub fn certificate_der(&self) -> &[u8] {
        self.certificate.as_ref()
    }

    /// The certificate as a rustls type.
    #[must_use]
    pub fn certificate(&self) -> CertificateDer<'static> {
        self.certificate.clone()
    }

    /// The private key for the TLS stack. Callers must not log it.
    #[must_use]
    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.key.clone_key())
    }

    /// The `SubjectPublicKeyInfo` DER of the public key (44 bytes).
    #[must_use]
    pub fn subject_public_key_info_der(&self) -> &[u8] {
        &self.spki
    }

    /// The raw 32-byte Ed25519 public key.
    #[must_use]
    pub fn raw_public_key(&self) -> [u8; 32] {
        // Checked in `from_rcgen`/`load_pem`; the SPKI is always Ed25519 here.
        spki_ed25519_to_raw(&self.spki).unwrap_or([0u8; 32])
    }

    /// The `ssh-ed25519` public-key blob (RFC 8709 §4) for the same key:
    /// `string "ssh-ed25519", string key`. A different encoding of the same
    /// 32 bytes than the SPKI; hashing it gives the SSH host-key fingerprint.
    #[must_use]
    pub fn ssh_ed25519_blob(&self) -> Vec<u8> {
        let mut out = std::vec![0u8; tatami_ssh_keys::blob::ED25519_BLOB_LEN];
        let n = tatami_ssh_keys::blob::encode_ed25519_blob(&self.raw_public_key(), &mut out)
            .unwrap_or(0);
        out.truncate(n);
        out
    }

    /// SHA-256 over the certificate DER (see the module docs for what this
    /// is not).
    #[must_use]
    pub fn certificate_sha256_fingerprint(&self) -> CertificateSha256 {
        CertificateSha256::of_der(self.certificate_der())
    }

    /// SHA-256 over the SPKI DER (RFC 7250 raw public key).
    #[must_use]
    pub fn spki_sha256(&self) -> SpkiSha256 {
        SpkiSha256::of_der(&self.spki)
    }

    /// Writes `cert.pem` and `key.pem` into `dir` (created if missing).
    /// Refuses to overwrite an existing identity.
    pub fn save_pem(&self, dir: &Path) -> Result<(), IdentityError> {
        let cert_path = dir.join(CERT_FILE);
        let key_path = dir.join(KEY_FILE);
        if cert_path.exists() || key_path.exists() {
            return Err(IdentityError::AlreadyExists(dir.to_path_buf()));
        }
        fs::create_dir_all(dir).map_err(|source| IdentityError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let cert_pem = pem("CERTIFICATE", self.certificate_der());
        write_new(&cert_path, cert_pem.as_bytes(), false)?;
        let key_pem = pem("PRIVATE KEY", self.key.secret_pkcs8_der());
        write_new(&key_path, key_pem.as_bytes(), true)
    }

    /// Loads `cert.pem` and `key.pem` from `dir`.
    pub fn load_pem(dir: &Path) -> Result<Self, IdentityError> {
        let cert_path = dir.join(CERT_FILE);
        let key_path = dir.join(KEY_FILE);
        if !cert_path.exists() && !key_path.exists() {
            return Err(IdentityError::NotFound(dir.to_path_buf()));
        }
        let cert_pem = read_pem_file(&cert_path, MAX_DIAG_PEM_BYTES)?;
        let key_pem = read_private_pem_file(&key_path, MAX_DIAG_PEM_BYTES)?;
        let certificate =
            CertificateDer::from_pem_slice(&cert_pem).map_err(|e| IdentityError::Pem {
                path: cert_path,
                detail: format!("expected one CERTIFICATE PEM block: {e}"),
            })?;
        let key = match PrivateKeyDer::from_pem_slice(&key_pem) {
            Ok(PrivateKeyDer::Pkcs8(k)) => k,
            Ok(_) => return Err(IdentityError::UnsupportedKey),
            Err(e) => {
                return Err(IdentityError::Pem {
                    path: key_path,
                    detail: format!("expected one PRIVATE KEY PEM block: {e}"),
                });
            }
        };
        // Recover the SPKI from the key with the same provider the TLS
        // stack will use; this also proves the key loads.
        let provider = rustls::crypto::ring::default_provider();
        let signing = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(key.clone_key()))
            .map_err(|_| IdentityError::UnsupportedKey)?;
        let spki = signing
            .public_key()
            .ok_or(IdentityError::UnsupportedKey)?
            .as_ref()
            .to_vec();
        spki_ed25519_to_raw(&spki).map_err(|_| IdentityError::UnsupportedKey)?;
        Ok(TestIdentity {
            certificate,
            key,
            spki,
        })
    }

    /// Loads the identity from `dir`, generating and saving one for `names`
    /// first when `generate` is set and none exists. Never generates
    /// silently: without `generate`, a missing identity is an error.
    pub fn load_or_generate(
        dir: &Path,
        generate: bool,
        names: &[String],
    ) -> Result<(Self, bool), IdentityError> {
        match Self::load_pem(dir) {
            Ok(id) => Ok((id, false)),
            Err(IdentityError::NotFound(_)) if generate => {
                let id = Self::generate_ed25519(names)?;
                id.save_pem(dir)?;
                Ok((id, true))
            }
            Err(e) => Err(e),
        }
    }
}

fn open_regular_bounded(
    path: &Path,
    limit: usize,
) -> Result<(fs::File, fs::Metadata), IdentityError> {
    let file = fs::File::open(path).map_err(|source| IdentityError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let meta = file.metadata().map_err(|source| IdentityError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(IdentityError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"),
        });
    }
    if meta.len() > u64::try_from(limit).unwrap_or(u64::MAX) {
        return Err(IdentityError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!("larger than {limit} bytes"),
            ),
        });
    }
    Ok((file, meta))
}

fn read_into_bounded(
    reader: impl io::Read,
    path: &Path,
    limit: usize,
    buf: &mut Vec<u8>,
) -> Result<(), IdentityError> {
    use std::io::Read as _;
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    reader
        .take(cap)
        .read_to_end(buf)
        .map_err(|source| IdentityError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() > limit {
        return Err(IdentityError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!("larger than {limit} bytes"),
            ),
        });
    }
    Ok(())
}

fn read_pem_file(path: &Path, limit: usize) -> Result<Vec<u8>, IdentityError> {
    let (file, meta) = open_regular_bounded(path, limit)?;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(limit));
    read_into_bounded(file, path, limit, &mut buf)?;
    Ok(buf)
}

fn read_private_pem_file(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
    let (file, _meta) = open_regular_bounded(path, limit)?;
    // Reserve past the bound up front so `read_to_end` does not reallocate and
    // leave an unguarded scratch copy behind; partial reads and errors drop the
    // guard.
    let mut buf = Zeroizing::new(Vec::with_capacity(limit.saturating_add(64)));
    read_into_bounded(file, path, limit, &mut buf)?;
    Ok(buf)
}

/// Encodes `der` as padded Base64 wrapped at 64 columns inside PEM headers.
/// Keeps both the Base64 scratch buffer and the final PEM text inside
/// `Zeroizing` wrappers so private-key text copies owned by Tatami are guarded
/// on drop.
fn pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    // base64ct pads; PEM uses padded base64 in 64-column lines.
    let b64_len = base64ct::Base64::encoded_len(der);
    let mut encoded = Zeroizing::new(std::vec![0u8; b64_len]);
    let encoded_str = base64ct::Base64::encode(der, &mut encoded)
        .expect("base64 scratch buffer sized with encoded_len");
    let lines = encoded_str.len().div_ceil(64);
    let total = 32 + 2 * label.len() + encoded_str.len() + lines;
    let mut out = Zeroizing::new(String::with_capacity(total));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in encoded_str.as_bytes().chunks(64) {
        out.push_str(core::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    debug_assert_eq!(out.len(), total);
    out
}

fn write_new(path: &Path, contents: &[u8], private: bool) -> Result<(), IdentityError> {
    use std::io::Write as _;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = opts.open(path).map_err(|source| IdentityError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(contents)
        .and_then(|()| file.flush())
        .map_err(|source| IdentityError::Io {
            path: path.to_path_buf(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    fn names() -> Vec<String> {
        std::vec![String::from("localhost"), String::from("127.0.0.1")]
    }

    #[test]
    fn generated_identity_has_ed25519_spki_and_distinct_fingerprints() {
        let id = TestIdentity::generate_ed25519(&names()).unwrap();
        let spki = id.subject_public_key_info_der();
        assert_eq!(spki.len(), ED25519_SPKI_LEN);
        assert_eq!(&spki[..12], &ED25519_SPKI_PREFIX);
        let raw = spki_ed25519_to_raw(spki).unwrap();
        assert_eq!(raw_ed25519_to_spki(&raw), spki);

        let cert_fp = id.certificate_sha256_fingerprint();
        let spki_fp = id.spki_sha256();
        let ssh_fp = tatami_ssh_keys::Sha256Fingerprint::of_blob(&id.ssh_ed25519_blob());
        assert_ne!(cert_fp.as_bytes(), spki_fp.as_bytes());
        assert_ne!(spki_fp.as_bytes(), ssh_fp.as_bytes());
        assert_ne!(cert_fp.as_bytes(), ssh_fp.as_bytes());
        let text = cert_fp.to_string();
        assert!(text.starts_with("SHA256:"));
        assert_eq!(text.len(), 7 + 43);
        assert_eq!(CertificateSha256::parse(&text).unwrap(), cert_fp);
        assert!(!std::format!("{id:?}").contains("PRIVATE"));
    }

    #[test]
    fn spki_conversion_rejects_other_encodings() {
        assert!(matches!(
            spki_ed25519_to_raw(&[0u8; 43]),
            Err(SpkiError::UnexpectedTag { .. })
        ));
        let id = TestIdentity::generate_ed25519(&names()).unwrap();
        let mut bad = id.subject_public_key_info_der().to_vec();
        bad[8] = 0x71; // Ed448 OID would be 1.3.101.113
        assert_eq!(
            spki_ed25519_to_raw(&bad),
            Err(SpkiError::UnsupportedAlgorithm {
                known: Some("Ed448")
            })
        );
        let blob = TestIdentity::generate_ed25519(&names())
            .unwrap()
            .ssh_ed25519_blob();
        assert_eq!(blob.len(), 51);
        assert!(blob.starts_with(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"));
        assert!(
            spki_ed25519_to_raw(&blob).is_err(),
            "SSH blob is not an SPKI"
        );
    }

    #[test]
    fn fingerprint_parsing_is_strict() {
        let fp = CertificateSha256::from_bytes([0x5a; 32]);
        let text = fp.to_string();
        assert_eq!(text.parse::<CertificateSha256>().unwrap(), fp);
        assert_eq!(
            CertificateSha256::parse(&text[7..]),
            Err(FingerprintParseError::MissingPrefix)
        );
        assert_eq!(
            CertificateSha256::parse(&std::format!("{text}=")),
            Err(FingerprintParseError::Padding)
        );
        assert_eq!(
            CertificateSha256::parse("SHA256:abc"),
            Err(FingerprintParseError::WrongLength { found: 3 })
        );
        assert_eq!(
            CertificateSha256::parse(&std::format!("{}!", &text[..text.len() - 1])),
            Err(FingerprintParseError::InvalidBase64)
        );
    }

    #[test]
    fn pem_round_trip_and_no_silent_generation() {
        let dir = std::env::temp_dir().join(std::format!(
            "tatami-quic-identity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        assert!(matches!(
            TestIdentity::load_or_generate(&dir, false, &names()),
            Err(IdentityError::NotFound(_))
        ));
        let (a, generated) = TestIdentity::load_or_generate(&dir, true, &names()).unwrap();
        assert!(generated);
        let (b, generated) = TestIdentity::load_or_generate(&dir, true, &names()).unwrap();
        assert!(!generated);
        assert_eq!(a.certificate_der(), b.certificate_der());
        assert_eq!(
            a.subject_public_key_info_der(),
            b.subject_public_key_info_der()
        );
        assert_eq!(
            a.certificate_sha256_fingerprint(),
            b.certificate_sha256_fingerprint()
        );
        assert!(matches!(
            a.save_pem(&dir),
            Err(IdentityError::AlreadyExists(_))
        ));
        let key_pem = fs::read_to_string(dir.join(KEY_FILE)).unwrap();
        assert!(key_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(dir.join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_key_identity_checks_the_expected_blob() {
        // An rcgen PKCS#8 Ed25519 key stands in for a converted host key.
        let id = TestIdentity::generate_ed25519(&names()).unwrap();
        let pkcs8 = id.key.secret_pkcs8_der().to_vec();
        let blob = id.ssh_ed25519_blob();
        let host = HostKeyIdentity::from_pkcs8(&pkcs8, &blob).unwrap();
        assert_eq!(host.ssh_blob(), blob.as_slice());
        assert_eq!(
            host.subject_public_key_info_der(),
            id.subject_public_key_info_der()
        );
        assert_eq!(
            host.ssh_fingerprint(),
            tatami_ssh_keys::Sha256Fingerprint::of_blob(&blob)
        );
        let other = TestIdentity::generate_ed25519(&names())
            .unwrap()
            .ssh_ed25519_blob();
        assert!(matches!(
            HostKeyIdentity::from_pkcs8(&pkcs8, &other),
            Err(IdentityError::HostKeyMismatch)
        ));
        assert!(matches!(
            HostKeyIdentity::from_pkcs8(&pkcs8[..pkcs8.len() - 1], &blob),
            Err(IdentityError::KeyRejected(_))
        ));
        let dbg = std::format!("{host:?}");
        assert!(dbg.contains("ssh_host_key_sha256"));
        assert_eq!(
            ServerIdentity::from(host).presented().mode(),
            "ssh_host_key_raw_public_key"
        );
    }

    #[test]
    fn issued_identity_differs_from_root() {
        let root = TestRoot::generate_ed25519("tatami test root").unwrap();
        let id = TestIdentity::generate_ed25519_issued_by(&names(), &root).unwrap();
        assert_ne!(id.certificate_der(), root.certificate_der());
        assert!(std::format!("{root:?}").contains("certificate_sha256"));
    }

    fn temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(std::format!(
            "tatami-quic-identity-{tag}-{}-{}-{seq}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn bounded_pem_helpers_enforce_exact_limit_and_regular_file() {
        let dir = temp_dir("bounded-helper");
        let path = dir.join("sample.pem");
        fs::write(&path, b"12345").unwrap();

        // Exact boundary passes; one byte over fails on metadata.
        assert_eq!(read_pem_file(&path, 5).unwrap(), b"12345");
        assert_eq!(
            read_private_pem_file(&path, 5).unwrap().as_slice(),
            b"12345"
        );
        assert!(matches!(
            read_pem_file(&path, 4),
            Err(IdentityError::Io { ref source, .. }) if source.kind() == io::ErrorKind::InvalidData
        ));
        assert!(matches!(
            read_private_pem_file(&path, 4),
            Err(IdentityError::Io { ref source, .. }) if source.kind() == io::ErrorKind::InvalidData
        ));

        // Independent `take(limit + 1)` guard rejects excess without metadata.
        let mut exact = Vec::new();
        read_into_bounded(io::Cursor::new(b"12345"), &path, 5, &mut exact).unwrap();
        assert_eq!(exact, b"12345");
        let mut over = Zeroizing::new(Vec::with_capacity(16));
        assert!(matches!(
            read_into_bounded(io::Cursor::new(b"123456"), &path, 5, &mut over),
            Err(IdentityError::Io { ref source, .. }) if source.kind() == io::ErrorKind::InvalidData
        ));

        // Directories are rejected on the opened handle.
        assert!(matches!(
            read_pem_file(&dir, 64),
            Err(IdentityError::Io { ref source, .. }) if source.kind() == io::ErrorKind::InvalidInput
        ));
        assert!(matches!(
            read_private_pem_file(&dir, 64),
            Err(IdentityError::Io { ref source, .. }) if source.kind() == io::ErrorKind::InvalidInput
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_pem_rejects_malformed_directory_oversize_and_single_file_without_regenerating() {
        let valid = TestIdentity::generate_ed25519(&names()).unwrap();
        let valid_cert = pem("CERTIFICATE", valid.certificate_der());
        let valid_key = pem("PRIVATE KEY", valid.key.secret_pkcs8_der());

        // Malformed cert.pem and malformed key.pem never trigger regeneration.
        for (bad_cert, bad_key) in [(true, false), (false, true)] {
            let dir = temp_dir("malformed");
            let cert_bytes = if bad_cert {
                b"not a pem".as_slice()
            } else {
                valid_cert.as_bytes()
            };
            let key_bytes = if bad_key {
                b"not a pem".as_slice()
            } else {
                valid_key.as_bytes()
            };
            fs::write(dir.join(CERT_FILE), cert_bytes).unwrap();
            fs::write(dir.join(KEY_FILE), key_bytes).unwrap();
            assert!(matches!(
                TestIdentity::load_pem(&dir),
                Err(IdentityError::Pem { .. })
            ));
            assert!(matches!(
                TestIdentity::load_or_generate(&dir, true, &names()),
                Err(IdentityError::Pem { .. })
            ));
            assert_eq!(fs::read(dir.join(CERT_FILE)).unwrap(), cert_bytes);
            assert_eq!(fs::read(dir.join(KEY_FILE)).unwrap(), key_bytes);
            let _ = fs::remove_dir_all(&dir);
        }

        // Directory in place of cert.pem or key.pem never triggers regeneration.
        for dir_is_cert in [true, false] {
            let dir = temp_dir("dir-entry");
            if dir_is_cert {
                fs::create_dir(dir.join(CERT_FILE)).unwrap();
                fs::write(dir.join(KEY_FILE), valid_key.as_bytes()).unwrap();
            } else {
                fs::write(dir.join(CERT_FILE), valid_cert.as_bytes()).unwrap();
                fs::create_dir(dir.join(KEY_FILE)).unwrap();
            }
            assert!(matches!(
                TestIdentity::load_or_generate(&dir, true, &names()),
                Err(IdentityError::Io { .. })
            ));
            let _ = fs::remove_dir_all(&dir);
        }

        // Oversize cert.pem or key.pem (MAX_DIAG_PEM_BYTES + 1) is rejected
        // before parsing and never triggers regeneration.
        let oversize = std::vec![b'A'; MAX_DIAG_PEM_BYTES + 1];
        for over_is_cert in [true, false] {
            let dir = temp_dir("oversize");
            if over_is_cert {
                fs::write(dir.join(CERT_FILE), &oversize).unwrap();
                fs::write(dir.join(KEY_FILE), valid_key.as_bytes()).unwrap();
            } else {
                fs::write(dir.join(CERT_FILE), valid_cert.as_bytes()).unwrap();
                fs::write(dir.join(KEY_FILE), &oversize).unwrap();
            }
            assert!(matches!(
                TestIdentity::load_pem(&dir),
                Err(IdentityError::Io { ref source, .. }) if source.kind() == io::ErrorKind::InvalidData
            ));
            assert!(matches!(
                TestIdentity::load_or_generate(&dir, true, &names()),
                Err(IdentityError::Io { ref source, .. }) if source.kind() == io::ErrorKind::InvalidData
            ));
            let _ = fs::remove_dir_all(&dir);
        }

        // Both single-file cases with generate=true fail without regenerating
        // or modifying the existing file.
        for only_cert in [true, false] {
            let dir = temp_dir("single-file");
            let (present, missing, sentinel) = if only_cert {
                (
                    dir.join(CERT_FILE),
                    dir.join(KEY_FILE),
                    b"keep-cert".as_slice(),
                )
            } else {
                (
                    dir.join(KEY_FILE),
                    dir.join(CERT_FILE),
                    b"keep-key".as_slice(),
                )
            };
            fs::write(&present, sentinel).unwrap();
            assert!(matches!(
                TestIdentity::load_or_generate(&dir, true, &names()),
                Err(IdentityError::Io { ref source, .. }) if source.kind() == io::ErrorKind::NotFound
            ));
            assert_eq!(fs::read(&present).unwrap(), sentinel);
            assert!(!missing.exists());
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn pem_wrapping_and_diagnostic_secret_redaction() {
        // 49 raw bytes -> 68 Base64 chars (padded with `==`), wrapping 64 + 4.
        let sample = [0x42u8; 49];
        let encoded = pem("PRIVATE KEY", &sample);
        let lines: Vec<&str> = encoded.lines().collect();
        assert_eq!(lines[0], "-----BEGIN PRIVATE KEY-----");
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines[2].len(), 4);
        assert!(lines[2].ends_with("=="));
        assert_eq!(lines[3], "-----END PRIVATE KEY-----");
        assert!(encoded.ends_with('\n'));
        assert_eq!(
            pem("EMPTY", &[]).as_str(),
            "-----BEGIN EMPTY-----\n-----END EMPTY-----\n"
        );
        assert_eq!(
            pem("EMPTY", &[]).as_str(),
            "-----BEGIN EMPTY-----\n-----END EMPTY-----\n"
        );

        // A known synthetic secret marker inside an invalid key PEM or identity
        // must never appear in formatted diagnostic output.
        let secret = "TATAMI_SYNTHETIC_SECRET_9876543210";
        let id = TestIdentity::generate_ed25519(&names()).unwrap();
        let key_b64 = base64ct::Base64::encode_string(id.key.secret_pkcs8_der());
        let id_dbg = std::format!("{id:?}");
        assert!(!id_dbg.contains(&key_b64));
        let dir = temp_dir("redact");
        fs::write(
            dir.join(CERT_FILE),
            pem("CERTIFICATE", id.certificate_der()).as_bytes(),
        )
        .unwrap();
        fs::write(
            dir.join(KEY_FILE),
            std::format!("-----BEGIN PRIVATE KEY-----\n{secret}\n-----END PRIVATE KEY-----\n"),
        )
        .unwrap();
        let err = TestIdentity::load_pem(&dir).unwrap_err();
        let formatted = std::format!("{err} | {err:?}");
        assert!(!formatted.contains(secret));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Test-only `SigningKey` that panics if `choose_scheme` is invoked,
    /// proving disabled key types are rejected before asking the signer.
    #[cfg(not(all(feature = "rsa", feature = "ecdsa-p256")))]
    #[derive(Debug)]
    struct PanicSigningKey;

    #[cfg(not(all(feature = "rsa", feature = "ecdsa-p256")))]
    impl rustls::sign::SigningKey for PanicSigningKey {
        fn choose_scheme(
            &self,
            _offered: &[rustls::SignatureScheme],
        ) -> Option<std::boxed::Box<dyn rustls::sign::Signer>> {
            panic!("choose_scheme must not be called for a disabled key type")
        }

        fn algorithm(&self) -> rustls::SignatureAlgorithm {
            rustls::SignatureAlgorithm::Unknown(0)
        }
    }

    #[test]
    fn possession_rejects_locally_disabled_keys_as_unsupported() {
        use base64ct::Base64;
        // Disposable OpenSSH 10.2p1 test fixtures (matching tests/host_key_types.rs).
        const P256_DER: &str = "MHcCAQEEILYUyJJ3H2634hSVlQKFu2gLJEWfBiDyCpd43t+LnLJOoAoGCCqGSM49AwEHoUQDQgAE95+pxfTjOLA3JK8xd4sR8N7wXRdILyDTTc07KZTA3S9vlSlnechc0klBp9PjXFDM9cf0MlFvLw0sS1EuBLbQ2g==";
        const P256_PUB: &str = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPefqcX04ziwNySvMXeLEfDe8F0XSC8g003NOymUwN0vb5UpZ3nIXNJJQafT41xQzPXH9DJRby8NLEtRLgS20No=";
        const RSA_DER: &str = "MIIEogIBAAKCAQEAv6VEqSv26Q53FO+bmICfsULcbqiEx803fSFMxYDTZadWrbDIBvqZSoIAPd4zGj7knPzyq59EoSEnKNVFmWoynjV8jto3XLFrcIkVy0ES1hYE99PKcrp6TJnsEtN8SYO5wYZ3lkj2y4769z8QC7A2UqZU0wpdeSMrsL3KKteCafqDyduyc+97EUWKnMF6MqzKn4Djm+ZE3kvhBttOnX9c38FZCzZs04fjd3OZK3XOPXkI4NyShrM0I6SKLX8iUjsLQ0x63sRXK2CYFzT42srYDtzieVJwL17kApdmHg7t6cCVLopeaxhXyzZaGuaZkg9Gt+HP/CMVJey2VQm0lhhrXQIDAQABAoIBAAhlDial6x0m2c8ENundeoFKhzrerWBOLDfSOVlubPQnOhwGIiDyIbxaiPWs0cq8xgldaCjd42T2fY9jljaj6P82oxPj2ah5ChaGHrsGSPOxR7ruX1AavIg19toVQvy6ZSzlvb/KxurAQtyJOeP1Lk/9Arqy2cjYYk3N5njtc0Q+llahz8HF2kkRmJsEF+y+WI+e8GaO5QETcTnPbEE7J6FWFVhSuwDd5n9MWio5eUQUa9DzhjIHXAs7lNpcWVnN9uypDW1HcKmGANq+Uak8gH6/GlCV7mlF1Mgk3OjqtOEvxifyJqO4bD51rMtDWov3iUK1TKxnaAn6byUYwq3Gk4ECgYEA4HxmN818pH0dSdioNyqFZz/kQT4Q3xfECOeKSW4Ow2XtVeL675K5hDI9KB7yHN0yDwVHlPys1pV6xqFNVf2KGOkb7kO8COUMZEYID1kjacKHD6eYhQwmijp/zRzSqrhnvwAfndkEiypjjE+xWK18Xg0E81ZiqvZBsC2ACoUZf90CgYEA2oymBcz8Hk4TdajFYB4W0an76ogqYEWFYyV6horrYkyqBFMkKcEMfq/bgiQzTVx4ekJe6i7zHpEpYJF1zDpbOpK6lbdsohpOX1AIvN6JsUqQt+TPY0LEPVY/OzZIyZbna3Dvy04v5ImlJVMqNnP7jt5PwKaMDTsyRQrmDDNZoYECgYA9gHd0xFxoqEp05+G2M3UXA38ijMGMjXNMyTquwXNT/0HVrPj41+bxm937dvb4B3XmfZjN7afgplVbw+dvLqY+Cud3EKGcgjwx4KnmopI8MGpWVKFJmjmY10waQtJIqXrq7jq7QTCoe/WIBHFfDTCsh76aeElR82Otw9l3iF2jFQKBgAynxllhpFvQ45mVm1BUjbe4YykSl3mZrP6vxeeSlczMaa/0bIyqbCHN5yUjGYFqUGOsAjkHXPaxKzc3VR3tZyj+JCXVSEoewdkNFmRxcoG8sqKjckrqK9jtbJ3uJ8rcnSwAjzIzpdxTCCggJ7qdfryoLPAX9NYzTlbnKakdNByBAoGAaKSruN1CEJTTaZ86nMrTMvQmon7qj4BgJT/S+lhLdvZv0R7gy8QNyV7mxfryDMLbYLNMk2EGStN3hkCGMKNHDXhutCG7HqP9jEEubMZUad77O6bAndA3b6ycttA5qJ/y5EQg60/Dzd6+wI1sc9RHu+g+Wr+KaQ2PLOFDvUGIa2k=";
        const RSA_PUB: &str = "AAAAB3NzaC1yc2EAAAADAQABAAABAQC/pUSpK/bpDncU75uYgJ+xQtxuqITHzTd9IUzFgNNlp1atsMgG+plKggA93jMaPuSc/PKrn0ShISco1UWZajKeNXyO2jdcsWtwiRXLQRLWFgT308pyunpMmewS03xJg7nBhneWSPbLjvr3PxALsDZSplTTCl15Iyuwvcoq14Jp+oPJ27Jz73sRRYqcwXoyrMqfgOOb5kTeS+EG206df1zfwVkLNmzTh+N3c5krdc49eQjg3JKGszQjpIotfyJSOwtDTHrexFcrYJgXNPjaytgO3OJ5UnAvXuQCl2YeDu3pwJUuil5rGFfLNloa5pmSD0a34c/8IxUl7LZVCbSWGGtd";

        // Ed25519 always succeeds.
        let ed = TestIdentity::generate_ed25519(&names()).unwrap();
        assert!(
            HostKeyIdentity::from_pkcs8(ed.key.secret_pkcs8_der(), &ed.ssh_ed25519_blob(),).is_ok()
        );

        let p256_der = Base64::decode_vec(P256_DER).unwrap();
        let p256_pub = Base64::decode_vec(P256_PUB).unwrap();
        let p256_res =
            HostKeyIdentity::from_private_key_der(PrivateKeyEncoding::Sec1, &p256_der, &p256_pub);
        #[cfg(feature = "ecdsa-p256")]
        assert!(p256_res.is_ok(), "ecdsa-p256 enabled: {p256_res:?}");
        #[cfg(not(feature = "ecdsa-p256"))]
        {
            assert!(
                matches!(p256_res, Err(IdentityError::UnsupportedKey)),
                "expected UnsupportedKey when ecdsa-p256 is off, got {p256_res:?}"
            );
            // If `tatami_ssh_keys/ecdsa-p256` is unified on, verify
            // `prove_possession` itself rejects before touching the signer.
            if let Some(key) = tatami_ssh_keys::PublicKeyBlob::decode(&p256_pub)
                .ok()
                .and_then(|blob| tatami_ssh_keys::HostKey::from_blob(&blob).ok())
            {
                assert!(matches!(
                    possession_scheme(&key),
                    Err(IdentityError::UnsupportedKey)
                ));
                assert!(matches!(
                    prove_possession(&PanicSigningKey, &key),
                    Err(IdentityError::UnsupportedKey)
                ));
            }
        }

        let rsa_der = Base64::decode_vec(RSA_DER).unwrap();
        let rsa_pub = Base64::decode_vec(RSA_PUB).unwrap();
        let rsa_res =
            HostKeyIdentity::from_private_key_der(PrivateKeyEncoding::Pkcs1, &rsa_der, &rsa_pub);
        #[cfg(feature = "rsa")]
        assert!(rsa_res.is_ok(), "rsa enabled: {rsa_res:?}");
        #[cfg(not(feature = "rsa"))]
        {
            assert!(
                matches!(rsa_res, Err(IdentityError::UnsupportedKey)),
                "expected UnsupportedKey when rsa is off, got {rsa_res:?}"
            );
            if let Some(key) = tatami_ssh_keys::PublicKeyBlob::decode(&rsa_pub)
                .ok()
                .and_then(|blob| tatami_ssh_keys::HostKey::from_blob(&blob).ok())
            {
                assert!(matches!(
                    possession_scheme(&key),
                    Err(IdentityError::UnsupportedKey)
                ));
                assert!(matches!(
                    prove_possession(&PanicSigningKey, &key),
                    Err(IdentityError::UnsupportedKey)
                ));
            }
        }
    }
}
