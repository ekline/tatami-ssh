//! Portable TCP policy compilation and individual advisory checks.
//! Bind the caller's logical host and port before resolution (also for an
//! already-open socket). Never substitute a peer address or agent comment.
//! A compiled snapshot is not proof of trust or successful negotiation.
//! Enforce its deadline throughout login and every rekey. Changed rules take
//! effect on reconnect; cancel and close to withdraw a live connection.

mod compile;
mod trust;
pub use compile::*;
pub use trust::*;

use crate::keys::SignatureScheme;
use crate::tcp::negotiate::KexMethod;

/// An exact role and algorithm. No implicit component or cross-role grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// TCP key exchange.
    Kex(KexMethod),
    /// Host signature.
    Host(SignatureScheme),
    /// User signature.
    User(SignatureScheme),
}

/// Permission class, independent of the caller's ordered list of offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Preferred within the applicable profile.
    Recommended,
    /// Ordinary compatibility option.
    Allowed,
    /// Permitted during migration; report actual use.
    Deprecated,
    /// Requires a matching, unexpired exception.
    ExplicitOnly,
    /// An exception cannot override this decision.
    Prohibited,
}

/// A TCP exception scoped to an exact host, port and role. Supply only
/// current grants, after expiration checks and conflict resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant<'a> {
    /// Configured reference host, not an address learned from the peer.
    pub host: &'a str,
    /// TCP port.
    pub port: u16,
    /// Exact role and scheme.
    pub selection: Selection,
}

/// Non-overridable constraints for the candidate being evaluated.
#[derive(Clone, Copy, Debug, Default)]
pub struct Constraints {
    /// Administrator denied this candidate.
    pub admin_denied: bool,
    /// A mandatory revocation applies to this identity.
    pub revoked: bool,
    /// Application requires hybrid KEX, including on rekey.
    pub require_hybrid: bool,
    /// Exclude small curves even inside hybrid or composite algorithms.
    pub exclude_small_components: bool,
}

/// Why a candidate cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    /// Unrecognized name or prohibited legacy scheme outside the inventory.
    Unknown,
    /// Policy prohibits this candidate.
    Prohibited,
    /// A mandatory revocation applies.
    Revoked,
    /// A classical-only exchange would violate the application requirement.
    HybridRequired,
    /// An exact grant is absent.
    GrantRequired,
    /// Required implementation, provider or identity is unavailable.
    Unavailable,
}

/// A structured warning for actual use, never for an offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeprecatedUse(pub Selection);

impl Constraints {
    /// Check permission only, including hypothetical offline profiles.
    /// Passing this check says nothing about availability or trust.
    pub fn permission(
        self,
        candidate: Grant<'_>,
        class: Class,
        grants: &[Grant<'_>],
    ) -> Result<(), Denial> {
        self.mandatory(candidate.selection, class)?;
        if class == Class::ExplicitOnly && !grants.contains(&candidate) {
            return Err(Denial::GrantRequired);
        }
        Ok(())
    }

    fn mandatory(self, selection: Selection, class: Class) -> Result<(), Denial> {
        use Selection::*;
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if self.admin_denied || class == Class::Prohibited {
            return Err(Denial::Prohibited);
        }
        if self.require_hybrid && matches!(selection, Kex(KexMethod::Curve25519)) {
            return Err(Denial::HybridRequired);
        }
        if self.exclude_small_components
            && matches!(
                selection,
                Kex(KexMethod::Curve25519 | KexMethod::MlKem768X25519)
                    | Host(SignatureScheme::Ed25519 | SignatureScheme::EcdsaP256Sha256)
                    | User(SignatureScheme::Ed25519 | SignatureScheme::EcdsaP256Sha256)
                    | Host(SignatureScheme::MlDsa44Ed25519)
                    | User(SignatureScheme::MlDsa44Ed25519)
            )
        {
            return Err(Denial::Prohibited);
        }
        Ok(())
    }

    /// Assess an offer or completed selection. Pass `None` for unrecognized
    /// input. `available` includes external provider/signer evidence; it
    /// cannot activate a disabled key type.
    pub fn assess(
        self,
        candidate: Option<Grant<'_>>,
        class: Class,
        grants: &[Grant<'_>],
        available: bool,
        used: bool,
    ) -> Result<Option<DeprecatedUse>, Denial> {
        let candidate = candidate.ok_or(Denial::Unknown)?;
        self.permission(candidate, class, grants)?;
        if !available || !candidate.selection.implemented() {
            return Err(Denial::Unavailable);
        }
        Ok((used && class == Class::Deprecated).then_some(DeprecatedUse(candidate.selection)))
    }
}

impl Selection {
    fn implemented(self) -> bool {
        match self {
            Self::Kex(_) => true,
            Self::Host(s) => s.is_enabled(),
            Self::User(s) => {
                s.is_enabled() && (s == SignatureScheme::Ed25519 || s.composite().is_some())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::negotiate::KexPolicy;
    use KexMethod::*;
    use Selection::*;
    use SignatureScheme::{Ed25519, MlDsa44Ed25519 as C44, MlDsa87P384 as C87, RsaSha2_512};
    use core::time::Duration;

    fn rule(s: Selection, class: Class) -> Candidate {
        Candidate::new(s, class, "test", "migration")
    }

    fn custom(req: Requirements, rules: impl IntoIterator<Item = Candidate>) -> TcpPolicy {
        TcpPolicy::new("EXAMPLE.org", 22, req, rules).unwrap()
    }

    #[test]
    fn strict_pins_independent_roles_and_checks_build_before_provider() {
        for h in [C44, C87] {
            for u in [C44, C87] {
                let p = TcpPolicy::strict("EXAMPLE.org", 2222, h, u).unwrap();
                assert_eq!((p.host(), p.port()), ("example.org", 2222));
                let result = p.compile(None, |s| {
                    assert!(s.implemented());
                    true
                });
                if !h.is_enabled() {
                    assert_eq!(result.unwrap_err(), PolicyError::Disabled(Host(h)));
                } else if !u.is_enabled() {
                    assert_eq!(result.unwrap_err(), PolicyError::Disabled(User(u)));
                } else {
                    let c = result.unwrap();
                    assert_eq!((c.host(), c.port()), (p.host(), p.port()));
                    assert_eq!(c.kex_policy(), KexPolicy::RequireHybrid);
                    assert_eq!(c.host_algorithms().as_slice(), &[h]);
                    assert_eq!(c.user_scheme(), u);
                    assert_eq!(c.valid_until(), None);
                    for absent in [Kex(MlKem768X25519), Host(h), User(u)] {
                        assert_eq!(
                            p.compile(None, |s| s != absent).unwrap_err(),
                            PolicyError::Unavailable(absent)
                        );
                    }
                }
            }
        }
        for (h, u, bad) in [(Ed25519, C44, Host(Ed25519)), (C87, Ed25519, User(Ed25519))] {
            assert_eq!(
                TcpPolicy::strict("host", 22, h, u).unwrap_err(),
                PolicyError::CompositeRequired(bad)
            );
        }
    }

    #[test]
    fn invalid_ambiguous_and_empty_inputs_never_restore_defaults() {
        for (host, port) in [
            ("", 22),
            ("*.example.org", 22),
            ("[host]:2222", 22),
            ("host", 0),
        ] {
            assert_eq!(
                TcpPolicy::strict(host, port, C44, C87).unwrap_err(),
                PolicyError::InvalidEndpoint
            );
        }
        let h = Host(Ed25519);
        assert_eq!(
            TcpPolicy::new(
                "host",
                22,
                Requirements::default(),
                [rule(h, Class::Allowed), rule(h, Class::Prohibited)]
            )
            .unwrap_err(),
            PolicyError::DuplicateCandidate(h)
        );
        let p = custom(
            Requirements::default(),
            [rule(Kex(Curve25519), Class::Allowed)],
        );
        assert_eq!(
            p.compile(None, |_| true).unwrap_err(),
            PolicyError::Empty(Role::Host)
        );
    }

    #[test]
    fn exact_offers_and_mandatory_requirements() {
        let rules = [
            Kex(Curve25519),
            Kex(MlKem768X25519),
            Host(Ed25519),
            User(Ed25519),
        ]
        .map(|s| rule(s, Class::Allowed));
        let req = Requirements::default();
        let p = custom(req, rules.clone());
        assert_eq!(
            p.compile(None, |_| true).unwrap_err(),
            PolicyError::UnrepresentableKexOrder
        );
        assert_eq!(
            p.compile(None, |s| s != Kex(MlKem768X25519))
                .unwrap()
                .kex_policy(),
            KexPolicy::ClassicalOnly
        );
        let hybrid = custom(
            Requirements {
                require_hybrid: true,
                ..req
            },
            rules.clone(),
        )
        .compile(None, |_| true)
        .unwrap();
        assert_eq!(hybrid.kex_policy(), KexPolicy::RequireHybrid);
        assert_eq!(hybrid.host_algorithms().as_slice(), &[Ed25519]);
        assert_eq!(hybrid.user_scheme(), Ed25519);
        for (requirements, expected) in [
            (
                Requirements {
                    composite_host: true,
                    ..req
                },
                PolicyError::CompositeRequired(Host(Ed25519)),
            ),
            (
                Requirements {
                    composite_user: true,
                    ..req
                },
                PolicyError::CompositeRequired(User(Ed25519)),
            ),
            (
                Requirements {
                    exclude_small_components: true,
                    ..req
                },
                PolicyError::Denied(Kex(Curve25519), Denial::Prohibited),
            ),
            (
                Requirements {
                    exclude_small_standalone: true,
                    ..req
                },
                PolicyError::Denied(Host(Ed25519), Denial::Prohibited),
            ),
        ] {
            assert_eq!(
                custom(requirements, rules.clone())
                    .compile(None, |_| true)
                    .unwrap_err(),
                expected
            );
        }
        for scheme in [C44, C87] {
            let p = custom(
                Requirements {
                    exclude_small_standalone: true,
                    ..req
                },
                [Kex(MlKem768X25519), Host(scheme), User(scheme)].map(|s| rule(s, Class::Allowed)),
            );
            assert_eq!(p.compile(None, |_| true).is_ok(), scheme.is_enabled());
        }
    }

    #[test]
    fn scoped_grants_expire_on_the_caller_timeline() {
        let h = Host(Ed25519);
        let u = User(Ed25519);
        let mut p = custom(
            Requirements::default(),
            [
                rule(Kex(MlKem768X25519), Class::Allowed),
                rule(h, Class::ExplicitOnly),
                rule(u, Class::ExplicitOnly),
            ],
        );
        let end = Duration::from_secs(10);
        for other in [
            Grant {
                host: "other",
                ..at(h)
            },
            Grant {
                port: 2222,
                ..at(h)
            },
            at(Host(C44)),
        ] {
            assert_eq!(
                p.add_grant(other, end, "ops", "legacy"),
                Err(PolicyError::GrantMismatch(other.selection))
            );
        }
        let grant = Grant {
            host: "Example.ORG",
            ..at(h)
        };
        p.add_grant(grant, end, "ops", "legacy").unwrap();
        assert_eq!(
            p.add_grant(at(h), end, "ops", "legacy"),
            Err(PolicyError::DuplicateGrant(h))
        );
        let now = Some(Duration::from_secs(7));
        assert_eq!(
            p.compile(now, |_| true).unwrap_err(),
            PolicyError::Denied(u, Denial::GrantRequired)
        );
        p.add_grant(at(u), Duration::from_secs(20), "ops", "user")
            .unwrap();
        assert_eq!(
            p.compile(None, |_| true).unwrap_err(),
            PolicyError::UnknownTime(h)
        );
        assert_eq!(
            p.compile(Some(end), |_| true).unwrap_err(),
            PolicyError::Expired(h)
        );
        assert_eq!(
            p.compile(now, |s| s != h).unwrap_err(),
            PolicyError::Unavailable(h)
        );
        let c = p.compile(now, |_| true).unwrap();
        assert_eq!(c.valid_until(), Some(end));
        assert_eq!(c.exception(h).unwrap().source, "ops");
        assert_eq!(c.exception(h).unwrap().reason, "legacy");
        assert_eq!(c.finding(h), None);
    }

    #[test]
    fn mandatory_denials_precede_grant_freshness_and_capability() {
        let s = Kex(Curve25519);
        for (admin_denied, revoked, require_hybrid, denial) in [
            (true, false, false, Denial::Prohibited),
            (false, true, false, Denial::Revoked),
            (false, false, true, Denial::HybridRequired),
        ] {
            let mut p = custom(
                Requirements {
                    require_hybrid,
                    ..Requirements::default()
                },
                [Candidate {
                    admin_denied,
                    revoked,
                    ..rule(s, Class::ExplicitOnly)
                }],
            );
            p.add_grant(at(s), Duration::from_secs(5), "ops", "legacy")
                .unwrap();
            assert_eq!(
                p.compile(None, |_| panic!()).unwrap_err(),
                PolicyError::Denied(s, denial)
            );
        }
    }

    #[test]
    fn stable_tiers_and_findings_only_for_retained_selections() {
        let mut p = custom(
            Requirements::default(),
            [
                rule(Kex(Curve25519), Class::ExplicitOnly),
                rule(Kex(MlKem768X25519), Class::Allowed),
                rule(Host(Ed25519), Class::Deprecated),
                rule(Host(C87), Class::Allowed),
                rule(Host(RsaSha2_512), Class::Allowed),
                rule(Host(C44), Class::Recommended),
                rule(User(Ed25519), Class::Deprecated),
                rule(User(C44), Class::Recommended),
                rule(User(C87), Class::ExplicitOnly),
            ],
        );
        let end = Duration::from_secs(10);
        p.add_grant(at(Kex(Curve25519)), end, "ops", "legacy")
            .unwrap();
        p.add_grant(at(User(C87)), Duration::from_secs(1), "ops", "legacy")
            .unwrap();
        let c = p.compile(Some(Duration::ZERO), |_| true).unwrap();
        assert_eq!(c.kex_policy(), KexPolicy::PreferHybrid);
        assert_eq!(c.valid_until(), Some(end));
        assert!(c.exception(User(C87)).is_none());
        let expected: alloc::vec::Vec<_> = [C44, C87, RsaSha2_512, Ed25519]
            .into_iter()
            .filter(|s| s.is_enabled())
            .collect();
        assert_eq!(c.host_algorithms().as_slice(), expected);
        assert_eq!(
            c.user_scheme(),
            if C44.is_enabled() { C44 } else { Ed25519 }
        );
        assert_eq!(c.finding(Host(Ed25519)), Some(DeprecatedUse(Host(Ed25519))));
        assert_eq!(c.finding(Host(RsaSha2_512)), None);
        assert_eq!(
            c.finding(User(Ed25519)),
            (!C44.is_enabled()).then_some(DeprecatedUse(User(Ed25519)))
        );
        let filtered = p
            .compile(None, |s| s != Host(Ed25519) || !C44.is_enabled())
            .unwrap();
        assert_eq!(filtered.kex_policy(), KexPolicy::RequireHybrid);
        assert_eq!(filtered.valid_until(), None);
        if C44.is_enabled() {
            assert_eq!(filtered.finding(Host(Ed25519)), None);
        }
    }
    fn at(selection: Selection) -> Grant<'static> {
        Grant {
            host: "example.org",
            port: 22,
            selection,
        }
    }

    #[test]
    fn exact_exceptions_do_not_override_constraints_or_reorder_offers() {
        let p = Constraints::default();
        let grant = at(Kex(Curve25519));
        for other in [
            Grant {
                port: 2222,
                ..grant
            },
            Grant {
                host: "other",
                ..grant
            },
            at(Kex(MlKem768X25519)),
        ] {
            assert_eq!(
                p.permission(other, Class::ExplicitOnly, &[grant]),
                Err(Denial::GrantRequired)
            );
        }
        let offers = [at(Kex(MlKem768X25519)), grant];
        let first = offers.into_iter().find(|a| {
            p.permission(
                *a,
                if *a == grant {
                    Class::ExplicitOnly
                } else {
                    Class::Recommended
                },
                &[grant],
            )
            .is_ok()
        });
        assert_eq!(first, Some(offers[0]));
        assert_eq!(p.permission(grant, Class::ExplicitOnly, &[grant]), Ok(()));
        for (policy, reason) in [
            (
                Constraints {
                    admin_denied: true,
                    ..p
                },
                Denial::Prohibited,
            ),
            (Constraints { revoked: true, ..p }, Denial::Revoked),
            (
                Constraints {
                    require_hybrid: true,
                    ..p
                },
                Denial::HybridRequired,
            ),
        ] {
            assert_eq!(
                policy.permission(grant, Class::ExplicitOnly, &[grant]),
                Err(reason)
            );
        }
    }

    #[test]
    fn grants_do_not_supply_capability_or_cross_roles() {
        let p = Constraints::default();
        let h = at(Host(Ed25519));
        let u = at(User(Ed25519));
        assert_eq!(
            p.permission(u, Class::ExplicitOnly, &[h]),
            Err(Denial::GrantRequired)
        );
        assert_eq!(
            p.permission(h, Class::ExplicitOnly, &[u]),
            Err(Denial::GrantRequired)
        );
        assert_eq!(
            p.assess(None, Class::ExplicitOnly, &[u], true, true),
            Err(Denial::Unknown)
        );
        let rsa = at(Host(SignatureScheme::RsaSha2_512));
        assert_eq!(
            p.assess(Some(rsa), Class::ExplicitOnly, &[rsa], false, true),
            Err(Denial::Unavailable)
        );
        assert_eq!(
            p.assess(Some(u), Class::Deprecated, &[], true, false),
            Ok(None)
        );
        assert_eq!(
            p.assess(Some(u), Class::Deprecated, &[], true, true),
            Ok(Some(DeprecatedUse(User(Ed25519))))
        );
    }

    #[test]
    fn component_bans_are_distinct_and_can_leave_no_kex_even_on_rekey() {
        let p = Constraints::default();
        let strict = Constraints {
            exclude_small_components: true,
            ..p
        };
        let grant = at(Host(SignatureScheme::MlDsa44Ed25519));
        assert_eq!(p.permission(grant, Class::ExplicitOnly, &[grant]), Ok(()));
        for scheme in [
            SignatureScheme::MlDsa44Ed25519,
            SignatureScheme::MlDsa87P384,
        ] {
            for candidate in [at(Host(scheme)), at(User(scheme))] {
                let assess = |available| {
                    p.assess(
                        Some(candidate),
                        Class::ExplicitOnly,
                        &[candidate],
                        available,
                        false,
                    )
                };
                assert_eq!(assess(false), Err(Denial::Unavailable));
                assert_eq!(
                    assess(true),
                    scheme
                        .is_enabled()
                        .then_some(None)
                        .ok_or(Denial::Unavailable)
                );
            }
            assert_eq!(
                p.permission(at(User(scheme)), Class::ExplicitOnly, &[at(Host(scheme))]),
                Err(Denial::GrantRequired)
            );
        }
        assert_eq!(
            p.permission(at(Host(Ed25519)), Class::ExplicitOnly, &[grant]),
            Err(Denial::GrantRequired)
        );
        assert_eq!(
            p.permission(at(Host(Ed25519)), Class::Prohibited, &[at(Host(Ed25519))]),
            Err(Denial::Prohibited)
        );
        assert_eq!(
            strict.permission(grant, Class::ExplicitOnly, &[grant]),
            Err(Denial::Prohibited)
        );
        assert!(
            strict
                .permission(at(User(SignatureScheme::MlDsa87P384)), Class::Allowed, &[])
                .is_ok()
        );
        for method in [MlKem768X25519, Curve25519] {
            assert_eq!(
                strict.permission(at(Kex(method)), Class::Recommended, &[]),
                Err(Denial::Prohibited)
            );
        }
    }
}
