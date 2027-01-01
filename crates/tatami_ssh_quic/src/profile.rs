//! Candidate session-binding profiles, as a closed set (P-04 is open).
//!
//! A profile fixes its ALPN, required credential, exporter label, ordered
//! context fields and output length together. There is deliberately no way to
//! supply a label or a context fragment. This module encodes public inputs
//! only: it has no access to a TLS exporter, and deciding whether a transport
//! is ready is a separate step (see [`crate::bootstrap`]).
//!
//! All names are private experiments. None is registered.

use alloc::vec::Vec;

use crate::keys::HostKey;
use crate::wire::{Writer, ident::Identification};

/// Longest identification (RFC 4253 §4.2 line budget without CRLF).
pub const MAX_IDENTIFICATION: usize = 253;

/// TLS credential a profile requires the server to present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Credential {
    /// RFC 7250 raw public key judged by SSH host trust.
    RawPublicKey,
    /// X.509 chain validated for the reference name.
    X509,
}

/// One candidate, selected before connecting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// The control in `docs/quic-bootstrap.md` §5.
    RpkV0,
    /// X.509, repeating the leaf key as a canonical SSH blob.
    PkixKeyTrial,
    /// X.509, relying on the TLS transcript for the credential.
    PkixTrial,
}

/// Inputs that cannot be encoded for the selected profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileError {
    /// An identification is out of bounds, malformed or not version 2.0.
    Identification,
    /// The key is missing where required, or not one canonical SSH blob.
    Key,
    /// A key was supplied to a profile that does not bind one.
    UnexpectedKey,
}

impl core::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Identification => "identification is not valid for this profile",
            Self::Key => "profile requires one canonical SSH host key",
            Self::UnexpectedKey => "profile does not bind an SSH host key",
        })
    }
}

impl core::error::Error for ProfileError {}

impl Profile {
    /// Every candidate.
    pub const ALL: [Self; 3] = [Self::RpkV0, Self::PkixKeyTrial, Self::PkixTrial];

    /// The only protocol offered and accepted.
    #[must_use]
    pub const fn alpn(self) -> &'static [u8] {
        match self {
            Self::RpkV0 => b"tatami-ssh/0",
            Self::PkixKeyTrial => b"tatami-ssh-pkix-key-trial/0",
            Self::PkixTrial => b"tatami-ssh-pkix-trial/0",
        }
    }

    /// Exporter label proposed for the profile. Offline use only.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::RpkV0 => "EXPERIMENTAL-tatami-ssh-session-id-v0",
            Self::PkixKeyTrial => "EXPERIMENTAL-tatami-ssh-pkix-key-session-id-v0",
            Self::PkixTrial => "EXPERIMENTAL-tatami-ssh-pkix-session-id-v0",
        }
    }

    /// Required server credential.
    #[must_use]
    pub const fn credential(self) -> Credential {
        match self {
            Self::RpkV0 => Credential::RawPublicKey,
            Self::PkixKeyTrial | Self::PkixTrial => Credential::X509,
        }
    }

    /// Whether the context repeats the server key.
    #[must_use]
    pub const fn binds_key(self) -> bool {
        !matches!(self, Self::PkixTrial)
    }

    /// Output octets. A property of the profile, not of SSH session
    /// identifiers in general.
    #[must_use]
    pub const fn output_len(self) -> usize {
        32
    }

    /// Exact exporter context: SSH strings of the ALPN, `V_C`, `V_S` and,
    /// where bound, the complete canonical SSH key blob. No outer wrapper and
    /// no prehash.
    pub fn context(
        self,
        client: &[u8],
        server: &[u8],
        key: Option<&[u8]>,
    ) -> Result<Vec<u8>, ProfileError> {
        for id in [client, server] {
            check_identification(id).map_err(|_| ProfileError::Identification)?;
        }
        let key = match (self.binds_key(), key) {
            (true, Some(blob)) => {
                let parsed = HostKey::parse(blob).map_err(|_| ProfileError::Key)?;
                if parsed.to_blob() != blob {
                    return Err(ProfileError::Key);
                }
                Some(blob)
            }
            (true, None) => return Err(ProfileError::Key),
            (false, None) => None,
            (false, Some(_)) => return Err(ProfileError::UnexpectedKey),
        };
        let fields = [Some(self.alpn()), Some(client), Some(server), key];
        let len = fields.iter().flatten().map(|f| 4 + f.len()).sum();
        let mut out = alloc::vec![0; len];
        let mut w = Writer::new(&mut out);
        for field in fields.into_iter().flatten() {
            w.write_string(field).expect("length computed above");
        }
        Ok(out)
    }
}

/// Why an identification payload was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentificationError {
    /// Empty or over [`MAX_IDENTIFICATION`].
    Length,
    /// Not `SSH-protoversion-softwareversion[ SP comments]`.
    Syntax,
    /// Protocol version other than exactly `2.0`.
    Version,
}

/// Checks one exact identification payload (no CRLF, no length prefix).
pub fn check_identification(payload: &[u8]) -> Result<(), IdentificationError> {
    if payload.is_empty() || payload.len() > MAX_IDENTIFICATION {
        return Err(IdentificationError::Length);
    }
    let id = Identification::parse(payload).map_err(|_| IdentificationError::Syntax)?;
    if id.protocol_version() != b"2.0" {
        return Err(IdentificationError::Version);
    }
    Ok(())
}
