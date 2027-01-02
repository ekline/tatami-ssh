//! Connection-scoped TCP policy. Unlike the low-level session API, the checked
//! path never exposes a mutable transport or an unchecked login/connection.
//! The caller supplies trusted rules, an authorized public blob and verification
//! providers. Signer discovery remains explicit and follows host verification.
//!
//! # Strict Unix login (`composite-44`)
//!
//! The caller supplies an authenticated pin, the exact authorized public blob
//! and an explicit agent socket. No implicit trust store or agent is used.
//!
//! ```no_run
//! # #[cfg(all(unix, feature = "composite-44"))]
//! fn login(host: &str, user: &str, pin: tatami_ssh::keys::Sha256Fingerprint,
//!          key: &[u8], socket: std::path::PathBuf)
//!     -> Result<Box<tatami_ssh::client::checked::CheckedClient>, Box<dyn std::error::Error>> {
//!     use std::time::{Duration, Instant};
//!     use tatami_ssh::auth::SignerReply;
//!     use tatami_ssh::client::checked::{CheckedPlan, CheckedProgress};
//!     use tatami_ssh::host::{agent::{AgentSource, UnixAgent}, signature::provider};
//!     use tatami_ssh::keys::SignatureScheme::MlDsa44Ed25519;
//!     use tatami_ssh::policy::{TcpPolicy, TrustSnapshot};
//!     use tatami_ssh::tcp::negotiate::KexMethod;
//!
//!     let policy = TcpPolicy::strict(host, 22, MlDsa44Ed25519, MlDsa44Ed25519)?;
//!     let trust = TrustSnapshot::new(host, 22, &[pin], &[])?;
//!     let session = CheckedPlan::new(&policy, trust, key, provider(), provider(), None)?
//!         .connect()?;
//!     let deadline = Instant::now() + Duration::from_secs(10);
//!     let mut agent = UnixAgent::connect(&AgentSource::SocketPath(socket))?;
//!     let list = agent.list_identities(session.agent_deadline(deadline)?)?;
//!     let id = session.select_agent_identity(&list)?;
//!     let mut login = session.begin_composite_publickey(user, id.key_blob(), id.scheme(), deadline)?;
//!     loop {
//!         match login.step(deadline)? {
//!             CheckedProgress::Sign(req) => {
//!                 let proof = agent.sign(&req, login.deadline())?;
//!                 login.complete_signing(req, SignerReply::Signature(proof.as_bytes()))?;
//!             }
//!             CheckedProgress::Authenticated(client) => {
//!                 let initial = client.transport().ok_or("closed")?.initial_exchange();
//!                 assert_eq!(initial.kex_method(), KexMethod::MlKem768X25519);
//!                 assert_eq!(initial.host_key_scheme(), MlDsa44Ed25519);
//!                 assert_eq!(client.user_signature_scheme(), MlDsa44Ed25519);
//!                 return Ok(client);
//!             }
//!             CheckedProgress::Banner { .. } | CheckedProgress::Idle => continue,
//!         }
//!     }
//! }
//! ```

use super::{
    AuthenticatedTcpClient, EstablishError, LoginError, LoginProgress, TcpClientConfig,
    TcpPublicKeyLogin, TcpSession,
};
use crate::auth::{SignerReply, SigningRequest};
use crate::keys::{HostKey, SignatureProvider, SignatureScheme};
use crate::policy::{
    CompiledPolicy, DeprecatedUse, PolicyError, Selection, TcpPolicy, TrustSnapshot,
};
use crate::tcp::handshake::{RekeyPolicy, ScheduledTransport};
use crate::tcp::io::handshake::{
    DriveOutcome, ServiceConnection, ServiceEvent, ServiceIoError, establish_service,
    establish_service_until,
};
use crate::tcp::io::{IoConfig, connect_until};
use alloc::{boxed::Box, vec::Vec};
use core::fmt;
use std::{net::TcpStream, time::Instant};

#[path = "command.rs"]
mod command;
pub use command::{CommandError, CommandIo, CommandOutcome, OutputStream};

type Provider = Box<dyn SignatureProvider + Send>;

/// A refusal or terminal failure on the checked path.
#[derive(Debug)]
#[non_exhaustive]
pub enum CheckedError {
    /// No permissible, usable selection or ambiguous inputs.
    Policy(PolicyError),
    /// Trust was prepared for a different logical endpoint.
    EndpointMismatch,
    /// The exact authorized key or selected user scheme did not match.
    UserMismatch,
    /// An exception expired, or its deadline cannot be represented.
    Expired,
    /// Agent inventory does not contain the selected identity.
    #[cfg(unix)]
    Identity(super::IdentitySelectError),
    /// TCP establishment, proof, negotiation or trust failure.
    Establish(EstablishError),
    /// Authentication failed or was cancelled.
    Login(LoginError),
    /// Post-login transport failure.
    Transport(ServiceIoError),
}

impl fmt::Display for CheckedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(e) => e.fmt(f),
            Self::EndpointMismatch => f.write_str("trust and TCP policy endpoints differ"),
            Self::UserMismatch => f.write_str("user identity does not match TCP policy"),
            Self::Expired => f.write_str("TCP policy validity ended"),
            #[cfg(unix)]
            Self::Identity(e) => e.fmt(f),
            Self::Establish(e) => e.fmt(f),
            Self::Login(e) => e.fmt(f),
            Self::Transport(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for CheckedError {}

/// A completed use, not an offer. No wire data or signing material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UseEvent {
    /// Actual algorithm and role.
    pub selection: Selection,
    /// One-based exchange number after initial KEX; none for initial KEX or login.
    pub rekey: Option<u64>,
    /// Present only for an actual deprecated selection.
    pub finding: Option<DeprecatedUse>,
}

struct Snapshot {
    policy: CompiledPolicy,
    expiry: Option<Instant>,
    report: Box<dyn FnMut(UseEvent) + Send>,
}

impl Snapshot {
    fn check(&self) -> Result<(), CheckedError> {
        if self.expiry.is_some_and(|end| Instant::now() >= end) {
            return Err(CheckedError::Expired);
        }
        Ok(())
    }

    fn cap(&self, deadline: Instant) -> Instant {
        self.expiry.map_or(deadline, |end| end.min(deadline))
    }

    fn record(&mut self, selection: Selection, rekey: Option<u64>) {
        // The retained engine negotiates exclusively from the compiled lists.
        debug_assert!(self.policy.candidate(selection).is_some());
        (self.report)(UseEvent {
            selection,
            rekey,
            finding: self.policy.finding(selection),
        });
    }

    fn exchange(&mut self, transport: &ScheduledTransport) {
        for (selection, ordinal) in Self::exchange_uses(transport) {
            self.record(selection, ordinal);
        }
    }

    fn exchange_uses(transport: &ScheduledTransport) -> [(Selection, Option<u64>); 2] {
        let n = transport.completed_rekeys();
        let ordinal = (n != 0).then_some(n);
        let exchange = transport.current_exchange();
        [
            (Selection::Kex(exchange.kex_method()), ordinal),
            (Selection::Host(exchange.host_key_scheme()), ordinal),
        ]
    }
}

/// Single-use preflight. The logical endpoint, trust inputs, exact public
/// identity and independent verification providers cannot be replaced later.
pub struct CheckedPlan {
    snapshot: Box<Snapshot>,
    trust: TrustSnapshot,
    identity: Box<[u8]>,
    host_provider: Option<Provider>,
    user_provider: Option<Provider>,
    config: TcpClientConfig,
}

impl CheckedPlan {
    /// Compile before opening a socket. `epoch` is the fixed monotonic origin
    /// of all absolute grant times, not a fresh start time on every connection.
    /// Pass `None` when freshness is unknown. A public identity is not evidence
    /// of signer availability; select it after verified handoff.
    pub fn new(
        policy: &TcpPolicy,
        trust: TrustSnapshot,
        user_blob: &[u8],
        host_provider: Option<Provider>,
        user_provider: Option<Provider>,
        epoch: Option<Instant>,
    ) -> Result<Self, CheckedError> {
        if policy.host() != trust.host() || policy.port() != trust.port() {
            return Err(CheckedError::EndpointMismatch);
        }
        let now = Instant::now();
        let elapsed = epoch.and_then(|start| now.checked_duration_since(start));
        let supports = |provider: &Option<Provider>, scheme: SignatureScheme| {
            !scheme.needs_provider() || provider.as_ref().is_some_and(|p| p.supports(scheme))
        };
        let policy = policy
            .compile(elapsed, |selection| match selection {
                Selection::Kex(_) => true,
                Selection::Host(s) => supports(&host_provider, s),
                Selection::User(s) => supports(&user_provider, s),
            })
            .map_err(CheckedError::Policy)?;
        let expiry = match policy.valid_until() {
            None => None,
            Some(until) => Some(
                epoch
                    .and_then(|start| start.checked_add(until))
                    .ok_or(CheckedError::Expired)?,
            ),
        };
        let key = HostKey::parse(user_blob).map_err(|_| CheckedError::UserMismatch)?;
        if key.key_type() != policy.user_scheme().key_type() {
            return Err(CheckedError::UserMismatch);
        }
        let mut config = TcpClientConfig::default();
        config.handshake.kex_policy = policy.kex_policy();
        config.handshake.host_key_algorithms = Some(policy.host_algorithms());
        let snapshot = Box::new(Snapshot {
            policy,
            expiry,
            report: Box::new(|_| {}),
        });
        snapshot.check()?;
        Ok(Self {
            snapshot,
            trust,
            identity: user_blob.into(),
            host_provider,
            user_provider,
            config,
        })
    }

    /// Inspect the frozen rules, including the source and reason for exceptions.
    pub fn policy(&self) -> &CompiledPolicy {
        &self.snapshot.policy
    }

    /// Absolute, exclusive policy expiry, independent of the login deadline.
    pub fn expires_at(&self) -> Option<Instant> {
        self.snapshot.expiry
    }

    /// Set automatic rekey thresholds without changing the permitted offers.
    pub fn with_rekey_policy(mut self, policy: RekeyPolicy) -> Self {
        self.config.rekey = policy;
        self
    }

    /// Observe actual uses synchronously. Keep this callback short; deadlines
    /// continue to run. No internal history grows with connection lifetime.
    pub fn on_use(mut self, report: impl FnMut(UseEvent) + Send + 'static) -> Self {
        self.snapshot.report = Box::new(report);
        self
    }

    /// Resolve the bound host and connect. System DNS may block, but no socket
    /// attempt starts after expiration and no weaker retry is performed.
    pub fn connect(self) -> Result<CheckedSession, CheckedError> {
        self.snapshot.check()?;
        let started = Instant::now();
        let io = IoConfig {
            connect_timeout: self.config.io.connect_timeout,
            ..IoConfig::default()
        };
        let stream = connect_until(
            self.policy().host(),
            self.policy().port(),
            &io,
            self.snapshot.expiry,
        );
        self.snapshot.check()?;
        self.establish_at(
            stream.map_err(|e| CheckedError::Establish(EstablishError::Connect(e)))?,
            started,
        )
    }

    /// Adopt a blocking socket. The caller is responsible for routing it to
    /// the intended service. The policy's logical host and port remain the
    /// only reference identity, irrespective of the socket's peer address.
    pub fn establish(self, stream: TcpStream) -> Result<CheckedSession, CheckedError> {
        self.establish_at(stream, Instant::now())
    }

    fn establish_at(
        mut self,
        stream: TcpStream,
        started: Instant,
    ) -> Result<CheckedSession, CheckedError> {
        self.snapshot.check()?;
        let cfg = self.config;
        let result = match self.snapshot.expiry {
            Some(end) => establish_service_until(
                stream,
                cfg.handshake,
                &self.trust,
                self.host_provider,
                &cfg.io,
                end,
            ),
            None => establish_service(
                stream,
                cfg.handshake,
                &self.trust,
                self.host_provider,
                &cfg.io,
            ),
        };
        self.snapshot.check()?;
        let pair = result.map_err(|e| CheckedError::Establish(EstablishError::Handshake(e)))?;
        let connection = ServiceConnection::new(pair, started, cfg.rekey, cfg.quota)
            .map_err(|e| CheckedError::Establish(EstablishError::Service(e)))?;
        self.snapshot
            .exchange(connection.transport().expect("verified handoff"));
        self.snapshot.check()?;
        Ok(CheckedSession {
            session: TcpSession { connection },
            snapshot: self.snapshot,
            identity: self.identity,
            provider: self.user_provider,
        })
    }
}

/// Host-verified connection restricted to one authorized user key.
pub struct CheckedSession {
    session: TcpSession,
    snapshot: Box<Snapshot>,
    identity: Box<[u8]>,
    provider: Option<Provider>,
}

impl CheckedSession {
    /// Read-only metadata while valid.
    pub fn transport(&self) -> Option<&ScheduledTransport> {
        self.snapshot.check().ok()?;
        self.session.transport()
    }

    /// Apply the policy deadline to agent setup and identity enumeration.
    pub fn agent_deadline(&self, deadline: Instant) -> Result<Instant, CheckedError> {
        self.snapshot.check()?;
        Ok(self.snapshot.cap(deadline))
    }

    /// Select exactly the authorized blob, never the first supported identity.
    #[cfg(unix)]
    pub fn select_agent_identity<'a>(
        &self,
        list: &'a crate::host::agent::IdentityList,
    ) -> Result<&'a crate::host::agent::AgentIdentity, CheckedError> {
        self.snapshot.check()?;
        super::select_agent_identity(list, &self.identity).map_err(CheckedError::Identity)
    }

    /// Begin an authorized Ed25519 attempt only.
    pub fn begin_publickey(
        self,
        username: &str,
        key: &[u8],
        deadline: Instant,
    ) -> Result<CheckedLogin, CheckedError> {
        self.begin(username, key, SignatureScheme::Ed25519, deadline)
    }

    /// Begin an authorized composite attempt only.
    pub fn begin_composite_publickey(
        self,
        username: &str,
        key: &[u8],
        scheme: SignatureScheme,
        deadline: Instant,
    ) -> Result<CheckedLogin, CheckedError> {
        if scheme.composite().is_none() {
            return Err(CheckedError::UserMismatch);
        }
        self.begin(username, key, scheme, deadline)
    }

    fn begin(
        self,
        username: &str,
        key: &[u8],
        scheme: SignatureScheme,
        deadline: Instant,
    ) -> Result<CheckedLogin, CheckedError> {
        self.snapshot.check()?;
        if self.snapshot.policy.user_scheme() != scheme || key != &*self.identity {
            return Err(CheckedError::UserMismatch);
        }
        let deadline = self.snapshot.cap(deadline);
        let login = if scheme == SignatureScheme::Ed25519 {
            self.session.begin_publickey(username, key, deadline)
        } else {
            let provider = self
                .provider
                .ok_or(CheckedError::Policy(PolicyError::Unavailable(
                    Selection::User(scheme),
                )))?;
            self.session
                .begin_composite_publickey(username, key, scheme, provider, deadline)
        }
        .map_err(CheckedError::Login)?;
        Ok(CheckedLogin {
            login,
            snapshot: Some(self.snapshot),
        })
    }
}

/// A single checked authentication attempt.
pub struct CheckedLogin {
    login: TcpPublicKeyLogin,
    snapshot: Option<Box<Snapshot>>,
}

/// Progress from a checked login. Only server success yields a checked client.
pub enum CheckedProgress {
    /// Untrusted banner text and language tag.
    Banner {
        /// Escape before display.
        message: Vec<u8>,
        /// Untrusted language tag.
        language_tag: Vec<u8>,
    },
    /// Single-use request for the authorized key.
    Sign(SigningRequest),
    /// Nonterminal poll wake-up.
    Idle,
    /// Verified, authenticated TCP connection.
    Authenticated(Box<CheckedClient>),
}

impl CheckedLogin {
    /// Earlier of the caller deadline and policy expiry. Use for signer I/O too.
    pub fn deadline(&self) -> Instant {
        self.login.deadline()
    }

    /// Cancel and discard pending writes. An external signing call already
    /// dispatched cannot be recalled; its result can no longer be used.
    pub fn cancel(&mut self) -> Result<(), CheckedError> {
        self.login.cancel().map_err(CheckedError::Login)
    }

    /// Verify the single signer reply locally. This does not write a packet.
    pub fn complete_signing(
        &mut self,
        request: SigningRequest,
        reply: SignerReply<'_>,
    ) -> Result<(), CheckedError> {
        let result = self.login.complete_signing(request, reply);
        if let Some(snapshot) = &self.snapshot {
            snapshot.check()?;
        }
        result.map_err(CheckedError::Login)
    }

    /// Drive the attempt, including any automatic or peer-initiated rekeys.
    pub fn step(&mut self, poll_until: Instant) -> Result<CheckedProgress, CheckedError> {
        let snapshot = self
            .snapshot
            .as_mut()
            .ok_or(CheckedError::Login(LoginError::Auth(
                crate::auth::Error::Finished,
            )))?;
        let result = self
            .login
            .step_observing(poll_until, |t| snapshot.exchange(t));
        snapshot.check()?;
        Ok(match result.map_err(CheckedError::Login)? {
            LoginProgress::Banner {
                message,
                language_tag,
            } => CheckedProgress::Banner {
                message,
                language_tag,
            },
            LoginProgress::Idle => CheckedProgress::Idle,
            LoginProgress::Sign(req) => CheckedProgress::Sign(req),
            LoginProgress::Authenticated(client) => {
                snapshot.record(Selection::User(client.user_signature_scheme()), None);
                snapshot.check()?;
                CheckedProgress::Authenticated(Box::new(CheckedClient {
                    client,
                    snapshot: self.snapshot.take().expect("active login"),
                }))
            }
        })
    }
}

/// Authenticated checked transport. Drop it to withdraw the running session.
pub struct CheckedClient {
    client: AuthenticatedTcpClient,
    snapshot: Box<Snapshot>,
}

impl CheckedClient {
    /// Actual accepted user signature, unchanged on rekey.
    pub fn user_signature_scheme(&self) -> SignatureScheme {
        self.client.user_signature_scheme()
    }
    /// Read-only committed exchange metadata, never the mutable raw driver.
    pub fn transport(&self) -> Option<&ScheduledTransport> {
        self.snapshot.check().ok()?;
        self.client.transport()
    }
    /// Bound policy and provenance.
    pub fn policy(&self) -> &CompiledPolicy {
        &self.snapshot.policy
    }
    /// Schedule an exchange with the retained, exact offer lists.
    pub fn request_rekey(&mut self) -> Result<(), CheckedError> {
        self.snapshot.check()?;
        self.client.request_rekey().map_err(CheckedError::Transport)
    }
    /// Drive one event. This also services automatic and peer-initiated rekeys.
    pub fn drive(&mut self, deadline: Instant) -> Result<ServiceEvent, CheckedError> {
        loop {
            if let DriveOutcome::Event(event) = self.drive_until(deadline, deadline)? {
                return Ok(event);
            }
        }
    }
    /// Nonterminal wake-up, with the hard deadline capped by policy expiry.
    pub fn drive_until(
        &mut self,
        poll_until: Instant,
        deadline: Instant,
    ) -> Result<DriveOutcome, CheckedError> {
        let result = self
            .client
            .drive_until(poll_until, self.snapshot.cap(deadline));
        self.snapshot.check()?;
        let result = result.map_err(CheckedError::Transport)?;
        if matches!(result, DriveOutcome::Event(ServiceEvent::Rekeyed)) {
            self.snapshot
                .exchange(self.client.transport().expect("completed rekey"));
            self.snapshot.check()?;
        }
        Ok(result)
    }
    /// Disconnect under the remaining validity budget, consuming the client.
    pub fn disconnect(self, deadline: Instant) -> Result<(), CheckedError> {
        self.snapshot.check()?;
        self.client
            .disconnect(self.snapshot.cap(deadline))
            .map_err(CheckedError::Transport)
    }
}
