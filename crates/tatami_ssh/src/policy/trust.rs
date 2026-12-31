//! Immutable trust inputs for one logical TCP endpoint. No I/O or enrollment.

use alloc::{string::String, vec::Vec};
use core::fmt;

use crate::keys::fingerprint::Sha256Fingerprint;
use crate::keys::known_hosts::{
    KnownHosts, KnownHostsError, KnownHostsPolicy, Limits, LookupNameError, MAX_LOOKUP_NAME_BYTES,
    lookup_name,
};
use crate::keys::trust::{
    HostIdentity, HostTrustPolicy, TrustDecision, TrustSource, UntrustedReason,
};

const MAX_FILES: usize = 64;
const MAX_PINS: usize = 256;
const MAX_SOURCE_BYTES: usize = 1024;

/// Unusable trust configuration, distinct from a refusal of a presented key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustError {
    /// Invalid logical host or overlong endpoint name.
    LookupName(LookupNameError),
    /// TCP destination port zero.
    InvalidPort,
    /// Neither pins nor named sources were supplied.
    NoInputs,
    /// Too many pins.
    TooManyPins,
    /// Too many named sources.
    TooManyFiles,
    /// Empty, overlong or control-containing name (zero-based input index).
    InvalidSource(usize),
    /// Source names must identify files unambiguously.
    DuplicateSource(String),
    /// A mandatory input failed parsing or exceeded the remaining budget.
    KnownHosts {
        /// Caller-supplied name.
        source: String,
        /// Parser detail, including the source-local line where applicable.
        error: KnownHostsError,
    },
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LookupName(error) => error.fmt(f),
            Self::InvalidPort => f.write_str("invalid TCP destination port zero"),
            Self::NoInputs => f.write_str("no host trust inputs"),
            Self::TooManyPins => write!(f, "more than {MAX_PINS} host pins"),
            Self::TooManyFiles => write!(f, "more than {MAX_FILES} known_hosts sources"),
            Self::InvalidSource(i) => write!(f, "invalid known_hosts source name at index {i}"),
            Self::DuplicateSource(name) => write!(f, "duplicate known_hosts source {name:?}"),
            Self::KnownHosts { source, error } => write!(f, "known_hosts {source:?}: {error}"),
        }
    }
}

impl core::error::Error for TrustError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::LookupName(error) => Some(error),
            Self::KnownHosts { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Owned trust for one connection. Supply every mandatory source: a pin alone
/// cannot discover a revocation. Rebuild on reconnect; withdraw an active
/// session by closing it. Trust does not verify a signature or permit a key
/// change during rekey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustSnapshot {
    host: String,
    port: u16,
    pins: Vec<Sha256Fingerprint>,
    files: Vec<(String, KnownHostsPolicy)>,
}

impl TrustSnapshot {
    /// Bind complete-blob pins and named `known_hosts` contents before I/O.
    /// Accept at most 256 pins and 64 files with distinct, nonblank names
    /// of at most 1024 bytes. The default [`Limits`] file size and entry
    /// budgets apply across all files; line and pattern limits apply per line.
    pub fn new(
        host: &str,
        port: u16,
        pins: &[Sha256Fingerprint],
        files: &[(&str, &[u8])],
    ) -> Result<Self, TrustError> {
        if port == 0 {
            return Err(TrustError::InvalidPort);
        }
        if host.len() > MAX_LOOKUP_NAME_BYTES {
            return Err(TrustError::LookupName(LookupNameError::TooLong));
        }
        let lookup = lookup_name(host, port).map_err(TrustError::LookupName)?;
        if pins.is_empty() && files.is_empty() {
            return Err(TrustError::NoInputs);
        }
        if pins.len() > MAX_PINS {
            return Err(TrustError::TooManyPins);
        }
        if files.len() > MAX_FILES {
            return Err(TrustError::TooManyFiles);
        }
        let mut limits = Limits::default();
        let mut policies = Vec::with_capacity(files.len());
        for (i, &(name, bytes)) in files.iter().enumerate() {
            if name.len() > MAX_SOURCE_BYTES
                || name.trim().is_empty()
                || name.chars().any(char::is_control)
            {
                return Err(TrustError::InvalidSource(i));
            }
            if files[..i].iter().any(|&(other, _)| other == name) {
                return Err(TrustError::DuplicateSource(name.into()));
            }
            let parsed =
                KnownHosts::parse(bytes, &limits).map_err(|error| TrustError::KnownHosts {
                    source: name.into(),
                    error,
                })?;
            limits.max_file_bytes -= bytes.len();
            limits.max_entries -= parsed.entries().len();
            policies.push((name.into(), parsed.policy_for_name(lookup.clone())));
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            port,
            pins: pins.to_vec(),
            files: policies,
        })
    }

    /// ASCII-lowercased logical reference host, without port decoration.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Bound TCP destination port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Named inputs in caller order, including those with no applicable entries.
    pub fn source_names(&self) -> impl ExactSizeIterator<Item = &str> {
        self.files.iter().map(|(name, _)| name.as_str())
    }

    /// Return the decision and its source name (none for pins). Line numbers
    /// are local to that source. A revocation always wins; otherwise report
    /// the first matching file, then a matching pin, then the most specific
    /// file refusal (first in input order on ties).
    #[must_use]
    pub fn decide_with_source(&self, host: &HostIdentity<'_>) -> (TrustDecision, Option<&str>) {
        use TrustDecision::{Trusted, Untrusted};
        use UntrustedReason::*;

        let mut best = (
            Untrusted {
                reason: FingerprintMismatch,
            },
            None,
        );
        let mut priority = 0;
        for (name, policy) in &self.files {
            let decision = policy.decide(host);
            let candidate = (decision, Some(name.as_str()));
            let rank = match decision {
                Untrusted {
                    reason: Revoked { .. },
                } => return candidate,
                Trusted { .. } => 5,
                Untrusted {
                    reason: KeyChanged { .. },
                } => 4,
                Untrusted {
                    reason: NoKeyForAlgorithm,
                } => 3,
                Untrusted {
                    reason: CertificateAuthorityOnly,
                } => 2,
                Untrusted { .. } => 1,
            };
            if rank > priority {
                best = candidate;
                priority = rank;
            }
        }
        if !best.0.is_trusted() && self.pins.contains(&host.sha256) {
            return (
                Trusted {
                    source: TrustSource::PinnedFingerprint,
                },
                None,
            );
        }
        best
    }
}

impl HostTrustPolicy for TrustSnapshot {
    fn decide(&self, host: &HostIdentity<'_>) -> TrustDecision {
        self.decide_with_source(host).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::blob::{PublicKeyBlob, encode_ed25519_blob};
    use alloc::format;
    use base64ct::{Base64, Encoding};

    const HOST: &str = "Rotation.Example";
    const PORT: u16 = 2222;
    const TARGET: &str = "[rotation.example]:2222";
    const KEY44: &[u8] =
        include_bytes!("../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa44-ed25519.pub");
    const KEY87: &[u8] =
        include_bytes!("../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa87-p384.pub");

    fn identity(blob: &[u8]) -> HostIdentity<'_> {
        HostIdentity::from_blob(&PublicKeyBlob::decode(blob).unwrap())
    }

    fn line(target: &str, key: HostIdentity<'_>) -> String {
        format!(
            "{target} {} {}\n",
            core::str::from_utf8(key.algorithm).unwrap(),
            Base64::encode_string(key.blob)
        )
    }

    fn snapshot(data: &str) -> TrustSnapshot {
        TrustSnapshot::new(HOST, PORT, &[], &[("managed", data.as_bytes())]).unwrap()
    }

    fn legacy_blob() -> [u8; 51] {
        // RFC 8032 test 1, independent of either draft-04 composite fixture.
        let mut ed = [0; 51];
        encode_ed25519_blob(
            &[
                0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
                0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
                0xf7, 0x07, 0x51, 0x1a,
            ],
            &mut ed,
        )
        .unwrap();
        ed
    }

    #[test]
    fn same_scheme_revocation_is_key_specific() {
        let ed = legacy_blob();
        let old = identity(&ed);
        let mut second = [0; 51];
        encode_ed25519_blob(KEY44.last_chunk().unwrap(), &mut second).unwrap();
        let replacement = identity(&second);
        assert_eq!(old.algorithm, replacement.algorithm);
        assert_ne!(old.sha256, replacement.sha256);
        let old_line = line(TARGET, old);
        let new_line = line(TARGET, replacement);
        let overlap = snapshot(&format!("{old_line}{new_line}"));
        assert!(overlap.decide(&old).is_trusted());
        assert!(overlap.decide(&replacement).is_trusted());
        assert_eq!(
            snapshot(&new_line).decide(&old),
            TrustDecision::Untrusted {
                reason: UntrustedReason::KeyChanged { line: 1 },
            }
        );
        let revoked = snapshot(&format!("{old_line}{new_line}@revoked {old_line}"));
        assert_eq!(
            revoked.decide(&old),
            TrustDecision::Untrusted {
                reason: UntrustedReason::Revoked { line: 3 },
            }
        );
        assert!(revoked.decide(&replacement).is_trusted());
    }

    fn rotate(blob: &[u8], component: &[u8]) {
        let ed = legacy_blob();
        let old = identity(&ed);
        let new = identity(blob);
        let legacy = line(TARGET, old);
        let next = line(TARGET, new);
        let before = snapshot(&legacy);
        assert_eq!((before.host(), before.port()), ("rotation.example", PORT));
        assert!(before.decide(&old).is_trusted());
        assert!(!before.decide(&new).is_trusted());
        let overlap = snapshot(&format!("{legacy}{next}{next}"));
        assert!(overlap.decide(&old).is_trusted());
        assert_eq!(
            overlap.decide(&new),
            TrustDecision::Trusted {
                source: TrustSource::KnownHosts { line: 2 }
            }
        );
        let retired = snapshot(&next);
        assert!(!retired.decide(&old).is_trusted());
        assert!(retired.decide(&new).is_trusted());
        assert!(!before.decide(&new).is_trusted());

        let pin = |fingerprint| TrustSnapshot::new(HOST, PORT, &[fingerprint], &[]).unwrap();
        assert!(pin(new.sha256).decide(&new).is_trusted());
        assert!(
            !pin(Sha256Fingerprint::of_blob(component))
                .decide(&new)
                .is_trusted()
        );
        assert!(
            !snapshot(&line("rotation.example", new))
                .decide(&new)
                .is_trusted()
        );
        assert!(
            !snapshot(&line("[other.example]:2222", new))
                .decide(&new)
                .is_trusted()
        );
        let unrelated = line("@revoked other.example", new);
        assert!(
            snapshot(&format!("{next}{unrelated}"))
                .decide(&new)
                .is_trusted()
        );

        let positives = format!("{legacy}{next}");
        for target in [
            "@revoked rotation.example",
            "@revoked [rotation.example]:2222",
        ] {
            let deny = format!("# admin\n{}", line(target, new));
            let allow = ("managed", positives.as_bytes());
            let revoke = ("admin", deny.as_bytes());
            for files in [[allow, revoke], [revoke, allow]] {
                for pins in [&[][..], &[new.sha256][..]] {
                    let policy = TrustSnapshot::new(HOST, PORT, pins, &files).unwrap();
                    assert_eq!(
                        policy.decide_with_source(&new),
                        (
                            TrustDecision::Untrusted {
                                reason: UntrustedReason::Revoked { line: 2 }
                            },
                            Some("admin")
                        )
                    );
                    assert!(policy.decide(&old).is_trusted());
                }
            }
            let pinned = TrustSnapshot::new(HOST, PORT, &[new.sha256], &[revoke]).unwrap();
            assert!(!pinned.decide(&new).is_trusted());
        }
    }

    #[test]
    fn rotate_mldsa44_ed25519() {
        let mut component = [0; 51];
        encode_ed25519_blob(KEY44.last_chunk().unwrap(), &mut component).unwrap();
        rotate(KEY44, &component);
    }

    #[test]
    fn rotate_mldsa87_p384() {
        // RFC 5656 standalone key, including the draft fixture's SSH string Q.
        let mut component = b"\0\0\0\x13ecdsa-sha2-nistp384\0\0\0\x08nistp384".to_vec();
        component.extend_from_slice(KEY87.last_chunk::<101>().unwrap());
        rotate(KEY87, &component);
    }

    #[test]
    fn malformed_mandatory_source_is_not_a_trust_decision() {
        let key = identity(KEY44);
        let good = line(TARGET, key);
        let error = TrustSnapshot::new(
            HOST,
            PORT,
            &[key.sha256],
            &[
                ("good", good.as_bytes()),
                ("admin", b"# rules\n@revoked other.example"),
            ],
        )
        .unwrap_err();
        assert!(
            matches!(error, TrustError::KnownHosts { source, error: KnownHostsError::Malformed { line: 2, .. } } if source == "admin")
        );
        assert_eq!(
            TrustSnapshot::new(HOST, PORT, &[], &[]),
            Err(TrustError::NoInputs)
        );
        assert_eq!(
            TrustSnapshot::new(HOST, 0, &[key.sha256], &[]),
            Err(TrustError::InvalidPort)
        );
        assert!(matches!(
            TrustSnapshot::new("*", PORT, &[key.sha256], &[]),
            Err(TrustError::LookupName(_))
        ));
        assert_eq!(
            TrustSnapshot::new(HOST, PORT, &[], &[("a", b""), ("a", b"")]),
            Err(TrustError::DuplicateSource("a".into()))
        );
    }

    #[test]
    fn bounded_inputs_including_aggregate_file_size() {
        let pin = identity(KEY87).sha256;
        assert_eq!(
            TrustSnapshot::new(HOST, PORT, &[pin; MAX_PINS + 1], &[]),
            Err(TrustError::TooManyPins)
        );
        assert_eq!(
            TrustSnapshot::new(HOST, PORT, &[], &[("a", &[][..]); MAX_FILES + 1]),
            Err(TrustError::TooManyFiles)
        );
        assert_eq!(
            TrustSnapshot::new(HOST, PORT, &[], &[(&"x".repeat(MAX_SOURCE_BYTES + 1), b"")]),
            Err(TrustError::InvalidSource(0))
        );
        let data = "# comment\n".repeat(Limits::default().max_file_bytes / 10);
        assert!(matches!(
            TrustSnapshot::new(
                HOST,
                PORT,
                &[],
                &[("a", data.as_bytes()), ("b", b"# comment\n")]
            ),
            Err(TrustError::KnownHosts {
                error: KnownHostsError::FileTooLarge { .. },
                ..
            })
        ));
    }
}
