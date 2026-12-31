use super::{
    Class, Constraints, Denial, DeprecatedUse, Grant, KexMethod, Selection, SignatureScheme,
};
use crate::keys::known_hosts::lookup_name;
use crate::tcp::negotiate::{HostKeyAlgorithms, KexPolicy};
use alloc::{string::String, vec::Vec};
use core::{fmt, time::Duration};

/// Independent mandatory requirements, never relaxed by a grant.
#[derive(Clone, Copy, Debug, Default)]
pub struct Requirements {
    /// Require hybrid exchange, not necessarily composite signatures.
    pub require_hybrid: bool,
    /// Accept only composite host signatures.
    pub composite_host: bool,
    /// Accept only composite user signatures.
    pub composite_user: bool,
    /// Ban standalone X25519, Ed25519 and P-256, not named combinations.
    pub exclude_small_standalone: bool,
    /// Also ban small components inside combinations (currently all TCP KEX).
    pub exclude_small_components: bool,
}

/// One effective rule. Supply at most one per exact role and algorithm.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// Exact role and algorithm.
    pub selection: Selection,
    /// Preference and permission tier.
    pub class: Class,
    /// Mandatory administrative denial.
    pub admin_denied: bool,
    /// Mandatory revocation for this candidate.
    pub revoked: bool,
    /// Caller-supplied diagnostic provenance.
    pub source: String,
    /// Caller-supplied explanation.
    pub reason: String,
}

impl Candidate {
    /// A classified candidate without additional mandatory denials.
    pub fn new(selection: Selection, class: Class, source: &str, reason: &str) -> Self {
        Self {
            selection,
            class,
            admin_denied: false,
            revoked: false,
            source: source.into(),
            reason: reason.into(),
        }
    }
}

/// A TCP exception after checking its scope against the policy endpoint.
#[derive(Clone, Debug)]
pub struct Exception {
    /// Exact role and algorithm, never an implied component.
    pub selection: Selection,
    /// Exclusive absolute deadline on the caller's monotonic timeline.
    pub valid_until: Duration,
    /// Authority supplying the exception.
    pub source: String,
    /// Explanation for the exception.
    pub reason: String,
}

/// Role missing from the supplied candidate list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Key exchange.
    Kex,
    /// Host signature.
    Host,
    /// User signature.
    User,
}

/// Invalid policy input or the highest-priority refusal in an exhausted role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Invalid reference host or zero destination port.
    InvalidEndpoint,
    /// No candidates supplied for this role.
    Empty(Role),
    /// Conflicting or repeated classifications.
    DuplicateCandidate(Selection),
    /// Multiple exceptions for the same selection.
    DuplicateGrant(Selection),
    /// Exception does not name this endpoint and an explicit-only rule.
    GrantMismatch(Selection),
    /// Missing exception source or reason.
    MissingProvenance(Selection),
    /// No time supplied to establish freshness.
    UnknownTime(Selection),
    /// The exclusive exception deadline has passed or been reached.
    Expired(Selection),
    /// Mandatory restriction or missing grant.
    Denied(Selection, Denial),
    /// This signature role requires a composite.
    CompositeRequired(Selection),
    /// Not implemented for this role in this build.
    Disabled(Selection),
    /// Caller cannot supply the required capability.
    Unavailable(Selection),
    /// TCP cannot encode this ordered exchange list exactly.
    UnrepresentableKexOrder,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TCP policy refusal: {self:?}")
    }
}
impl core::error::Error for PolicyError {}

/// Owned, endpoint-specific TCP inputs. No defaults are appended.
#[derive(Clone, Debug)]
pub struct TcpPolicy {
    host: String,
    port: u16,
    requirements: Requirements,
    candidates: Vec<Candidate>,
    grants: Vec<Exception>,
}

fn reference_host(host: &str, port: u16) -> Result<String, PolicyError> {
    if port == 0 {
        return Err(PolicyError::InvalidEndpoint);
    }
    // Validate the decorated W-38 lookup length, but keep the port separate.
    lookup_name(host, port).map_err(|_| PolicyError::InvalidEndpoint)?;
    Ok(host.to_ascii_lowercase())
}

impl TcpPolicy {
    /// Pin hybrid KEX and two independently chosen composite signatures.
    /// Build and provider support are checked at compilation.
    pub fn strict(
        host: &str,
        port: u16,
        host_scheme: SignatureScheme,
        user_scheme: SignatureScheme,
    ) -> Result<Self, PolicyError> {
        for (selection, scheme) in [
            (Selection::Host(host_scheme), host_scheme),
            (Selection::User(user_scheme), user_scheme),
        ] {
            if scheme.composite().is_none() {
                return Err(PolicyError::CompositeRequired(selection));
            }
        }
        Self::new(
            host,
            port,
            Requirements {
                require_hybrid: true,
                composite_host: true,
                composite_user: true,
                ..Requirements::default()
            },
            [
                Selection::Kex(KexMethod::MlKem768X25519),
                Selection::Host(host_scheme),
                Selection::User(user_scheme),
            ]
            .map(|s| Candidate::new(s, Class::Recommended, "strict", "pinned by caller")),
        )
    }

    /// Supply all three roles in one list. Within each role, preserve input
    /// order within recommended, allowed, deprecated and explicit-only tiers,
    /// in that order. Prohibited entries are never eligible.
    pub fn new(
        host: &str,
        port: u16,
        requirements: Requirements,
        candidates: impl IntoIterator<Item = Candidate>,
    ) -> Result<Self, PolicyError> {
        let host = reference_host(host, port)?;
        let mut rules = Vec::<Candidate>::new();
        for candidate in candidates {
            if rules.iter().any(|r| r.selection == candidate.selection) {
                return Err(PolicyError::DuplicateCandidate(candidate.selection));
            }
            rules.push(candidate);
        }
        rules.sort_by_key(|r| match r.class {
            Class::Recommended => 0,
            Class::Allowed => 1,
            Class::Deprecated => 2,
            Class::ExplicitOnly => 3,
            Class::Prohibited => 4,
        });
        Ok(Self {
            host,
            port,
            requirements,
            candidates: rules,
            grants: Vec::new(),
        })
    }

    /// Add a TCP-only exception. Expiration is absolute, not a lifetime from compile.
    pub fn add_grant(
        &mut self,
        grant: Grant<'_>,
        valid_until: Duration,
        source: &str,
        reason: &str,
    ) -> Result<(), PolicyError> {
        let s = grant.selection;
        if reference_host(grant.host, grant.port)? != self.host
            || grant.port != self.port
            || !self
                .candidates
                .iter()
                .any(|r| r.selection == s && r.class == Class::ExplicitOnly)
        {
            return Err(PolicyError::GrantMismatch(s));
        }
        if self.grants.iter().any(|g| g.selection == s) {
            return Err(PolicyError::DuplicateGrant(s));
        }
        if source.trim().is_empty() || reason.trim().is_empty() {
            return Err(PolicyError::MissingProvenance(s));
        }
        self.grants.push(Exception {
            selection: s,
            valid_until,
            source: source.into(),
            reason: reason.into(),
        });
        Ok(())
    }

    /// ASCII-lowercased logical host, without port decoration.
    pub fn host(&self) -> &str {
        &self.host
    }
    /// Bound TCP port.
    pub fn port(&self) -> u16 {
        self.port
    }

    fn check(
        &self,
        rule: &Candidate,
        now: Option<Duration>,
        available: &impl Fn(Selection) -> bool,
    ) -> Result<(), PolicyError> {
        use Selection::*;
        let s = rule.selection;
        let req = self.requirements;
        let standalone = matches!(
            s,
            Kex(KexMethod::Curve25519)
                | Host(SignatureScheme::Ed25519 | SignatureScheme::EcdsaP256Sha256)
                | User(SignatureScheme::Ed25519 | SignatureScheme::EcdsaP256Sha256)
        );
        let constraints = Constraints {
            revoked: rule.revoked,
            admin_denied: rule.admin_denied || (standalone && req.exclude_small_standalone),
            require_hybrid: req.require_hybrid,
            exclude_small_components: req.exclude_small_components,
        };
        constraints
            .mandatory(s, rule.class)
            .map_err(|d| PolicyError::Denied(s, d))?;
        if matches!(s, Host(a) if req.composite_host && a.composite().is_none())
            || matches!(s, User(a) if req.composite_user && a.composite().is_none())
        {
            return Err(PolicyError::CompositeRequired(s));
        }
        if rule.class == Class::ExplicitOnly {
            let grant = self
                .grants
                .iter()
                .find(|g| g.selection == s)
                .ok_or(PolicyError::Denied(s, Denial::GrantRequired))?;
            if now.ok_or(PolicyError::UnknownTime(s))? >= grant.valid_until {
                return Err(PolicyError::Expired(s));
            }
        }
        if !s.implemented() {
            return Err(PolicyError::Disabled(s));
        }
        if !available(s) {
            return Err(PolicyError::Unavailable(s));
        }
        Ok(())
    }

    /// Freeze eligible offers and exactly one user scheme. `available` reports
    /// external capabilities, not trust. No clock is read; `None` disqualifies
    /// expiring exceptions. Recheck the snapshot deadline before every use.
    pub fn compile(
        &self,
        now: Option<Duration>,
        available: impl Fn(Selection) -> bool,
    ) -> Result<CompiledPolicy, PolicyError> {
        use KexMethod::*;
        let mut candidates = Vec::new();
        let mut methods = Vec::new();
        let mut hosts = Vec::new();
        let mut user = None;
        for role in [Role::Kex, Role::Host, Role::User] {
            let mut first_error = None;
            let before = candidates.len();
            for rule in &self.candidates {
                let candidate_role = match rule.selection {
                    Selection::Kex(_) => Role::Kex,
                    Selection::Host(_) => Role::Host,
                    Selection::User(_) => Role::User,
                };
                if candidate_role != role {
                    continue;
                }
                if let Err(error) = self.check(rule, now, &available) {
                    first_error.get_or_insert(error);
                    continue;
                }
                candidates.push(rule.clone());
                match rule.selection {
                    Selection::Kex(k) => methods.push(k),
                    Selection::Host(s) => hosts.push(s),
                    Selection::User(s) => {
                        user = Some(s);
                        break;
                    }
                }
            }
            if before == candidates.len() {
                return Err(first_error.unwrap_or(PolicyError::Empty(role)));
            }
        }
        let kex = match methods.as_slice() {
            [MlKem768X25519, Curve25519] => KexPolicy::PreferHybrid,
            [MlKem768X25519] => KexPolicy::RequireHybrid,
            [Curve25519] => KexPolicy::ClassicalOnly,
            _ => return Err(PolicyError::UnrepresentableKexOrder),
        };
        let grants = self
            .grants
            .iter()
            .filter(|g| candidates.iter().any(|r| r.selection == g.selection))
            .cloned()
            .collect();
        Ok(CompiledPolicy {
            host: self.host.clone(),
            port: self.port,
            candidates,
            grants,
            kex,
            hosts: HostKeyAlgorithms::new(&hosts).map_err(|_| PolicyError::Empty(Role::Host))?,
            user: user.ok_or(PolicyError::Empty(Role::User))?,
        })
    }
}

/// Immutable connection-scoped TCP offers and their supporting rules.
#[derive(Clone, Debug)]
pub struct CompiledPolicy {
    host: String,
    port: u16,
    candidates: Vec<Candidate>,
    grants: Vec<Exception>,
    kex: KexPolicy,
    hosts: HostKeyAlgorithms,
    user: SignatureScheme,
}

impl CompiledPolicy {
    /// Bare logical reference host.
    pub fn host(&self) -> &str {
        &self.host
    }
    /// Bound TCP port.
    pub fn port(&self) -> u16 {
        self.port
    }
    /// Exact initial and rekey offer.
    pub fn kex_policy(&self) -> KexPolicy {
        self.kex
    }
    /// Exact nonempty host offer; never restore defaults.
    pub fn host_algorithms(&self) -> HostKeyAlgorithms {
        self.hosts
    }
    /// Single eligible identity scheme to attempt, without retry.
    pub fn user_scheme(&self) -> SignatureScheme {
        self.user
    }
    /// Earliest exclusive exception deadline on the same timeline as `now`.
    pub fn valid_until(&self) -> Option<Duration> {
        self.grants.iter().map(|g| g.valid_until).min()
    }
    /// Supporting rule for a permitted selection only.
    pub fn candidate(&self, selection: Selection) -> Option<&Candidate> {
        self.candidates.iter().find(|r| r.selection == selection)
    }
    /// Supporting exception, including its source and reason.
    pub fn exception(&self, selection: Selection) -> Option<&Exception> {
        self.grants.iter().find(|g| g.selection == selection)
    }
    /// Call only for a completed exchange or accepted user signature, not offers.
    pub fn finding(&self, selection: Selection) -> Option<DeprecatedUse> {
        (self.candidate(selection)?.class == Class::Deprecated).then_some(DeprecatedUse(selection))
    }
}
