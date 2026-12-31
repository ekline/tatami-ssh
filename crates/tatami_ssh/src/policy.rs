//! Advisory TCP algorithm review, not wired into negotiation or authorization.
//! Evaluate each role separately, including each completed rekey. The caller
//! supplies classifications and capability evidence; neither replaces trust.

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
        use Selection::*;
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if self.admin_denied || class == Class::Prohibited {
            return Err(Denial::Prohibited);
        }
        if self.require_hybrid && matches!(candidate.selection, Kex(KexMethod::Curve25519)) {
            return Err(Denial::HybridRequired);
        }
        if self.exclude_small_components
            && matches!(
                candidate.selection,
                Kex(KexMethod::Curve25519 | KexMethod::MlKem768X25519)
                    | Host(SignatureScheme::Ed25519 | SignatureScheme::EcdsaP256Sha256)
                    | User(SignatureScheme::Ed25519 | SignatureScheme::EcdsaP256Sha256)
                    | Host(SignatureScheme::MlDsa44Ed25519)
                    | User(SignatureScheme::MlDsa44Ed25519)
            )
        {
            return Err(Denial::Prohibited);
        }
        if class == Class::ExplicitOnly && !grants.contains(&candidate) {
            return Err(Denial::GrantRequired);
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
        let implemented = match candidate.selection {
            Selection::Kex(_) | Selection::User(SignatureScheme::Ed25519) => true,
            Selection::Host(s) => s.is_enabled(),
            Selection::User(s) => s.composite().is_some() && s.is_enabled(),
        };
        if !available || !implemented {
            return Err(Denial::Unavailable);
        }
        Ok((used && class == Class::Deprecated).then_some(DeprecatedUse(candidate.selection)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use KexMethod::*;
    use Selection::*;
    use SignatureScheme::Ed25519;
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
