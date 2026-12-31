//! Host-driven TCP client establishment and `publickey` login.
//!
//! Composes `tatami_ssh_tcp::io::handshake::{establish_service, ServiceConnection}`
//! with `tatami_ssh_auth::PublicKeyAttempt`. Agent discovery, key selection,
//! confirmation prompts, and worker threading remain under caller control.
//!
//! For enforced endpoint policy use [`checked::CheckedPlan`]. The lower-level
//! entry points below leave selection, trust composition and expiry to the caller.
//!
//! # Typical call sequence
//!
//! 1. Call [`TcpSession::connect`] (or [`TcpSession::establish`] on an existing
//!    `TcpStream`) with your [`HostTrustPolicy`]. Host rejection fails here
//!    before any user key is offered or any signer is contacted.
//! 2. Select one Ed25519 or enabled composite public-key blob (for example by listing
//!    identities from `crate::host::agent::UnixAgent` and calling
//!    `select_agent_identity` on Unix).
//! 3. Call [`TcpSession::begin_publickey`] for Ed25519 or
//!    [`TcpSession::begin_composite_publickey`] with a separate user verifier.
//!    Supply an absolute [`Instant`]
//!    deadline covering the entire login attempt. The session identifier is
//!    taken directly from the verified TCP transport.
//! 4. Loop on [`TcpPublicKeyLogin::step`] with a nonterminal `poll_until`
//!    wake-up:
//!    - On [`LoginProgress::Sign`], hand the owned [`SigningRequest`] to your
//!      signer (optionally on a worker thread so [`TcpPublicKeyLogin::step`]
//!      keeps servicing banners and rekeys while waiting for confirmation),
//!      then pass the original handle and [`SignerReply`] to
//!      [`TcpPublicKeyLogin::complete_signing`].
//!    - On [`LoginProgress::Banner`], escape untrusted bytes before any
//!      display.
//!    - On [`LoginProgress::Authenticated`], continue driving the returned
//!      [`AuthenticatedTcpClient`] (which preserves the live socket, rekey
//!      state, updated `EXT_INFO`, and any packets already buffered after
//!      `SSH_MSG_USERAUTH_SUCCESS`).
//!
//! # Example (Unix, `std` + `kex`, facade-only imports)
//!
//! ```no_run
//! # #[cfg(unix)]
//! # fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use std::path::PathBuf;
//! use std::time::{Duration, Instant};
//! use tatami_ssh::auth::SignerReply;
//! use tatami_ssh::client::{
//!     LoginProgress, TcpClientConfig, TcpSession, select_agent_identity,
//! };
//! use tatami_ssh::host::agent::{AgentSource, UnixAgent};
//! use tatami_ssh::keys::Sha256Fingerprint;
//! use tatami_ssh::keys::trust::PinnedSha256;
//!
//! let host_pin: Sha256Fingerprint =
//!     "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU".parse()?;
//! let expected_user_key_blob: &[u8] = &[/* 51-byte ssh-ed25519 public-key blob */];
//!
//! // 1. Verify the server and reach SERVICE_ACCEPT("ssh-userauth") first.
//! let config = TcpClientConfig::default();
//! let session = TcpSession::connect(
//!     "127.0.0.1",
//!     2222,
//!     &PinnedSha256(host_pin),
//!     None,
//!     &config,
//! )?;
//!
//! // 2. Connect to the local SSH agent and select the expected Ed25519 key.
//! let deadline = Instant::now() + Duration::from_secs(10);
//! let source = AgentSource::SocketPath(PathBuf::from("/run/user/1000/ssh-agent.sock"));
//! let mut agent = UnixAgent::connect(&source)?;
//! let list = agent.list_identities(deadline)?;
//! let identity = select_agent_identity(&list, expected_user_key_blob)?;
//!
//! // 3. Drive one Ed25519 public-key login attempt to USERAUTH_SUCCESS.
//! let mut login = session.begin_publickey("alice", identity.key_blob(), deadline)?;
//! let client = loop {
//!     match login.step(deadline)? {
//!         LoginProgress::Banner { .. } | LoginProgress::Idle => continue,
//!         LoginProgress::Sign(req) => {
//!             let reply = match agent.sign(&req, deadline) {
//!                 Ok(sig) => {
//!                     login.complete_signing(req, SignerReply::Signature(sig.as_bytes()))?;
//!                     continue;
//!                 }
//!                 Err(_) => SignerReply::Failed,
//!             };
//!             login.complete_signing(req, reply)?;
//!         }
//!         LoginProgress::Authenticated(client) => break client,
//!     }
//! };
//!
//! // 4. Continue using the live authenticated transport, or disconnect cleanly.
//! client.disconnect(Instant::now() + Duration::from_secs(5))?;
//! # Ok(())
//! # }
//! ```

use alloc::boxed::Box;
#[path = "checked.rs"]
pub mod checked;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use std::net::TcpStream;
use std::time::Instant;

use crate::auth::{Event, PublicKeyAttempt, SessionOrigin, SignerReply, SigningRequest};
use crate::keys::trust::HostTrustPolicy;
use crate::keys::wire::{EncodeError, algorithms, msg};
use crate::keys::{SignatureProvider, SignatureScheme};
use crate::tcp::handshake::{HandshakeConfig, LifetimeQuota, RekeyPolicy, ScheduledTransport};
use crate::tcp::io::ConnectError;
use crate::tcp::io::handshake::{
    DriveOutcome, HandshakeEnd, HandshakeIo, ServiceConnection, ServiceEvent, ServiceIoError,
    establish_service,
};

/// Options for establishing and scheduling a verified TCP `ssh-userauth`
/// connection.
#[derive(Clone, Debug)]
pub struct TcpClientConfig {
    /// Initial handshake configuration (`service` must be `ssh-userauth`).
    pub handshake: HandshakeConfig,
    /// Connect and initial-handshake I/O deadlines and read chunk size.
    pub io: HandshakeIo,
    /// Automatic rekey thresholds and completion timeout after service handoff.
    pub rekey: RekeyPolicy,
    /// Connection-wide protected packet quota after service handoff.
    pub quota: LifetimeQuota,
}

impl Default for TcpClientConfig {
    fn default() -> Self {
        Self {
            handshake: HandshakeConfig::default(),
            io: HandshakeIo::default(),
            rekey: RekeyPolicy::default(),
            quota: LifetimeQuota::Unlimited,
        }
    }
}

/// Failures before user authentication begins (TCP connect, host verification,
/// `ssh-userauth` negotiation, or rekey scheduling).
#[derive(Debug)]
#[non_exhaustive]
pub enum EstablishError {
    /// `config.handshake.service` was not `ssh-userauth`.
    UnsupportedService,
    /// TCP connection setup failed before the SSH handshake started.
    Connect(ConnectError),
    /// The initial SSH handshake, host signature check, trust policy check, or
    /// `SERVICE_REQUEST("ssh-userauth")` failed.
    Handshake(HandshakeEnd),
    /// Scheduling the accepted transport (`ServiceConnection::new`) failed.
    Service(ServiceIoError),
}

impl fmt::Display for EstablishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedService => {
                f.write_str("TCP login requires handshake service `ssh-userauth`")
            }
            Self::Connect(e) => write!(f, "TCP connect failed: {e}"),
            Self::Handshake(end) => write!(f, "SSH handshake failed: {}", end.label()),
            Self::Service(e) => write!(f, "TCP service scheduling failed: {e}"),
        }
    }
}

impl std::error::Error for EstablishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(e) => Some(e),
            Self::Service(e) => Some(e),
            _ => None,
        }
    }
}

/// A host-verified, protected TCP connection on which `ssh-userauth` has been
/// accepted, ready to begin user authentication.
pub struct TcpSession {
    connection: ServiceConnection,
}

impl fmt::Debug for TcpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpSession")
            .field("open", &self.connection.transport().is_some())
            .finish()
    }
}

impl TcpSession {
    /// Captures a monotonic start timestamp, opens a TCP connection to
    /// `host:port`, verifies the server against `trust`, negotiates
    /// `ssh-userauth`, and schedules automatic rekeying.
    ///
    /// On host rejection or handshake failure no `TcpSession` is returned, so
    /// the caller never offers a user key or requests a user signature.
    pub fn connect(
        host: &str,
        port: u16,
        trust: &dyn HostTrustPolicy,
        provider: Option<Box<dyn SignatureProvider + Send>>,
        config: &TcpClientConfig,
    ) -> Result<Self, EstablishError> {
        if config.handshake.service != algorithms::SSH_USERAUTH {
            return Err(EstablishError::UnsupportedService);
        }
        let started = Instant::now();
        let stream = config
            .io
            .connect(host, port)
            .map_err(EstablishError::Connect)?;
        Self::establish_with_started(stream, started, trust, provider, config)
    }

    /// Captures a monotonic start timestamp and runs [`establish_service`] and
    /// [`ServiceConnection::new`] on an already-connected blocking `stream`.
    pub fn establish(
        stream: TcpStream,
        trust: &dyn HostTrustPolicy,
        provider: Option<Box<dyn SignatureProvider + Send>>,
        config: &TcpClientConfig,
    ) -> Result<Self, EstablishError> {
        let started = Instant::now();
        Self::establish_with_started(stream, started, trust, provider, config)
    }

    /// Like [`Self::establish`], using a caller-captured `started` instant
    /// sampled before `stream` was connected so initial keys age
    /// conservatively.
    pub fn establish_with_started(
        stream: TcpStream,
        started: Instant,
        trust: &dyn HostTrustPolicy,
        provider: Option<Box<dyn SignatureProvider + Send>>,
        config: &TcpClientConfig,
    ) -> Result<Self, EstablishError> {
        if config.handshake.service != algorithms::SSH_USERAUTH {
            return Err(EstablishError::UnsupportedService);
        }
        let pair = establish_service(
            stream,
            config.handshake.clone(),
            trust,
            provider,
            &config.io,
        )
        .map_err(EstablishError::Handshake)?;
        if pair.1.service() != algorithms::SSH_USERAUTH {
            return Err(EstablishError::UnsupportedService);
        }
        let connection = ServiceConnection::new(pair, started, config.rekey, config.quota)
            .map_err(EstablishError::Service)?;
        Ok(Self { connection })
    }

    /// Read-only transport metadata (session ID, trusted host identity,
    /// accepted service, and initial `EXT_INFO`), or `None` if closed.
    #[must_use]
    pub fn transport(&self) -> Option<&ScheduledTransport> {
        self.connection.transport()
    }

    /// Unwraps the underlying unauthenticated [`ServiceConnection`].
    #[must_use]
    pub fn into_connection(self) -> ServiceConnection {
        self.connection
    }

    /// Sends a clean protected `DISCONNECT` (`BY_APPLICATION`) and closes the
    /// socket without attempting user authentication.
    pub fn disconnect(self, deadline: Instant) -> Result<(), ServiceIoError> {
        self.connection.disconnect(deadline)
    }

    /// Starts one Ed25519 `publickey` authentication attempt bounded by the
    /// absolute `deadline`.
    ///
    /// The session identifier is extracted directly from
    /// `self.connection.transport()?.session_id().as_bytes()`.
    pub fn begin_publickey(
        self,
        username: &str,
        key_blob: &[u8],
        deadline: Instant,
    ) -> Result<TcpPublicKeyLogin, LoginError> {
        self.start_login(deadline, |sid| {
            PublicKeyAttempt::new(SessionOrigin::TcpExchangeHash, sid, username, key_blob)
        })
    }

    /// Start one explicitly selected composite login. The user verifier is
    /// independent of the host verifier retained for rekey. An unsupported
    /// scheme or provider fails before a query is sent; no fallback occurs.
    pub fn begin_composite_publickey(
        self,
        username: &str,
        key_blob: &[u8],
        scheme: SignatureScheme,
        provider: Box<dyn SignatureProvider + Send>,
        deadline: Instant,
    ) -> Result<TcpPublicKeyLogin, LoginError> {
        self.start_login(deadline, |sid| {
            PublicKeyAttempt::new_composite(
                SessionOrigin::TcpExchangeHash,
                sid,
                username,
                key_blob,
                scheme,
                provider,
            )
        })
    }

    fn start_login(
        self,
        deadline: Instant,
        create: impl FnOnce(&[u8]) -> Result<PublicKeyAttempt, crate::auth::Error>,
    ) -> Result<TcpPublicKeyLogin, LoginError> {
        let Some(transport) = self.connection.transport() else {
            return Err(LoginError::Transport(ServiceIoError::Closed));
        };
        let attempt = create(transport.session_id().as_bytes()).map_err(LoginError::Auth)?;
        Ok(TcpPublicKeyLogin {
            core: LoginCore::new(self.connection, RealClock, attempt, deadline),
        })
    }
}

/// Progress or completion from advancing [`TcpPublicKeyLogin::step`].
pub enum LoginProgress {
    /// An untrusted `SSH_MSG_USERAUTH_BANNER` arrived while login is active.
    /// Escape both fields before displaying them on a terminal.
    Banner {
        /// Untrusted message bytes (nominally UTF-8).
        message: Vec<u8>,
        /// Untrusted RFC 3066 language tag bytes.
        language_tag: Vec<u8>,
    },
    /// Matching `SSH_MSG_USERAUTH_PK_OK` arrived. Pass this single-use request
    /// to your signer and return it to [`TcpPublicKeyLogin::complete_signing`].
    Sign(SigningRequest),
    /// Buffered traffic and due timers were serviced and `poll_until` elapsed
    /// with no new userauth event. The connection remains healthy.
    Idle,
    /// `SSH_MSG_USERAUTH_SUCCESS` arrived after the verified signed request was
    /// transmitted. Yields the live authenticated connection.
    Authenticated(AuthenticatedTcpClient),
}

impl fmt::Debug for LoginProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Banner { message, .. } => write!(f, "Banner({} bytes)", message.len()),
            Self::Sign(_) => f.write_str("Sign(..)"),
            Self::Idle => f.write_str("Idle"),
            Self::Authenticated(_) => f.write_str("Authenticated(..)"),
        }
    }
}

/// Terminal failure or cancellation of a live TCP `publickey` login attempt.
///
/// On any error both the underlying TCP connection and the authentication
/// attempt are discarded together; no automatic retry or fallback occurs.
#[derive(Debug)]
#[non_exhaustive]
pub enum LoginError {
    /// The server rejected the query or signed request
    /// (`SSH_MSG_USERAUTH_FAILURE` with `partial_success == false`).
    Rejected {
        /// Remaining authentication methods advertised by the server.
        methods: Vec<String>,
    },
    /// The server accepted the signature (`partial_success == true`) and
    /// requires an additional authentication method.
    FurtherAuthentication {
        /// Remaining authentication methods advertised by the server.
        methods: Vec<String>,
    },
    /// Local policy or the user explicitly declined the signing request.
    SignerDeclined,
    /// The external signer (such as an SSH agent) failed to produce a
    /// signature.
    SignerFailed,
    /// The caller cancelled the login attempt.
    Cancelled,
    /// The absolute authentication deadline elapsed.
    TimedOut,
    /// Portable authentication protocol or signature-verification failure.
    Auth(crate::auth::Error),
    /// Protected TCP transport, rekey, or socket I/O failure.
    Transport(ServiceIoError),
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { methods } => {
                write!(
                    f,
                    "public-key authentication rejected (remaining methods: {methods:?})"
                )
            }
            Self::FurtherAuthentication { methods } => write!(
                f,
                "public-key signature accepted; further authentication required ({methods:?})"
            ),
            Self::SignerDeclined => f.write_str("signing request declined"),
            Self::SignerFailed => f.write_str("external signer failed"),
            Self::Cancelled => f.write_str("authentication cancelled"),
            Self::TimedOut => f.write_str("authentication deadline elapsed"),
            Self::Auth(e) => write!(f, "authentication error: {e}"),
            Self::Transport(e) => write!(f, "transport error during authentication: {e}"),
        }
    }
}

impl std::error::Error for LoginError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Auth(e) => Some(e),
            Self::Transport(e) => Some(e),
            _ => None,
        }
    }
}

/// Live, host-verified, user-authenticated TCP SSH connection.
///
/// Wraps the same [`ServiceConnection`] established during the initial
/// handshake, preserving its socket, original session ID, host identity,
/// directional counters, rekey schedule, updated `EXT_INFO` summary, and any
/// protected packets already buffered after `SSH_MSG_USERAUTH_SUCCESS`.
pub struct AuthenticatedTcpClient {
    connection: Box<ServiceConnection>,
    user_scheme: SignatureScheme,
}

impl fmt::Debug for AuthenticatedTcpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedTcpClient")
            .field("open", &self.connection.transport().is_some())
            .finish()
    }
}

impl AuthenticatedTcpClient {
    /// The locally verified user signature scheme accepted by the server.
    /// Transport rekeys do not change the successful login's scheme.
    #[must_use]
    pub fn user_signature_scheme(&self) -> SignatureScheme {
        self.user_scheme
    }

    /// Borrows the underlying [`ServiceConnection`].
    #[must_use]
    pub fn connection(&self) -> &ServiceConnection {
        &self.connection
    }

    /// Mutably borrows the underlying [`ServiceConnection`].
    #[must_use]
    pub fn connection_mut(&mut self) -> &mut ServiceConnection {
        &mut self.connection
    }

    /// Unwraps the underlying [`ServiceConnection`].
    #[must_use]
    pub fn into_connection(self) -> ServiceConnection {
        *self.connection
    }

    /// Read-only transport metadata (original session ID, trusted host
    /// identity, accepted service, and latest `EXT_INFO`), or `None` if closed.
    #[must_use]
    pub fn transport(&self) -> Option<&ScheduledTransport> {
        self.connection.transport()
    }

    /// Seals and writes one post-authentication service payload by `deadline`.
    pub fn send(&mut self, payload: &[u8], deadline: Instant) -> Result<(), ServiceIoError> {
        self.connection.send(payload, deadline)
    }

    /// Drives buffered packets (including any packet coalesced in the same read
    /// as `SSH_MSG_USERAUTH_SUCCESS`), rekey writes, and timers until the next
    /// event or `deadline`.
    pub fn drive(&mut self, deadline: Instant) -> Result<ServiceEvent, ServiceIoError> {
        self.connection.drive(deadline)
    }

    /// Drives buffered packets, rekey writes, and timers up to a nonterminal
    /// `poll_until` wake-up or the terminal `deadline`.
    pub fn drive_until(
        &mut self,
        poll_until: Instant,
        deadline: Instant,
    ) -> Result<DriveOutcome, ServiceIoError> {
        self.connection.drive_until(poll_until, deadline)
    }

    /// Requests a key re-exchange on the authenticated connection.
    pub fn request_rekey(&mut self) -> Result<(), ServiceIoError> {
        self.connection.request_rekey()
    }

    /// Sends a protected `DISCONNECT` (`BY_APPLICATION`) by `deadline` and
    /// shuts down the socket.
    pub fn disconnect(self, deadline: Instant) -> Result<(), ServiceIoError> {
        self.connection.disconnect(deadline)
    }
}

/// Caller-driven live `publickey` authentication state machine over an
/// established [`ServiceConnection`].
pub struct TcpPublicKeyLogin {
    core: LoginCore<ServiceConnection, RealClock>,
}

impl fmt::Debug for TcpPublicKeyLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpPublicKeyLogin")
            .field("active", &self.core.connection.is_some())
            .finish()
    }
}

impl TcpPublicKeyLogin {
    /// Absolute deadline governing the entire authentication attempt.
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.core.deadline
    }

    /// Read-only transport metadata while the login attempt is active.
    #[must_use]
    pub fn transport(&self) -> Option<&ScheduledTransport> {
        self.core.connection.as_ref()?.transport()
    }

    /// Advances outgoing requests, rekeys, timers, and incoming userauth
    /// replies up to the nonterminal `poll_until` wake-up (clamped to
    /// [`Self::deadline`]).
    ///
    /// While an external signer is awaiting confirmation, call `step` with a
    /// short `poll_until` interval so banners, peer rekeys, and rekey timers
    /// continue progressing without closing the connection.
    pub fn step(&mut self, poll_until: Instant) -> Result<LoginProgress, LoginError> {
        self.step_observing(poll_until, |_| {})
    }

    fn step_observing(
        &mut self,
        poll_until: Instant,
        mut on_rekey: impl FnMut(&ScheduledTransport),
    ) -> Result<LoginProgress, LoginError> {
        match self.core.step_observing(poll_until, |connection| {
            on_rekey(
                connection
                    .transport()
                    .expect("completed rekey on live connection"),
            );
        })? {
            CoreProgress::Banner {
                message,
                language_tag,
            } => Ok(LoginProgress::Banner {
                message,
                language_tag,
            }),
            CoreProgress::Sign(req) => Ok(LoginProgress::Sign(req)),
            CoreProgress::Idle => Ok(LoginProgress::Idle),
            CoreProgress::Authenticated(connection, user_scheme) => {
                Ok(LoginProgress::Authenticated(AuthenticatedTcpClient {
                    connection: Box::new(connection),
                    user_scheme,
                }))
            }
        }
    }

    /// Supplies the external signer's result for the outstanding
    /// [`SigningRequest`].
    ///
    /// Verifies the returned SSH signature locally before queuing the signed
    /// request; call [`Self::step`] afterward to transmit it and await
    /// `SSH_MSG_USERAUTH_SUCCESS`. On decline, signer failure, bad signature,
    /// expiry, or a cancelled/finished attempt, discards the connection and
    /// emits no packet.
    pub fn complete_signing(
        &mut self,
        request: SigningRequest,
        reply: SignerReply<'_>,
    ) -> Result<(), LoginError> {
        self.core.complete_signing(request, reply)
    }

    /// Cancels an active login attempt, invalidating any outstanding
    /// [`SigningRequest`] and discarding the underlying connection so a late
    /// signer completion cannot emit a packet.
    pub fn cancel(&mut self) -> Result<(), LoginError> {
        self.core.cancel()
    }
}

/// Errors when selecting an expected user public key from an SSH agent's
/// [`crate::host::agent::IdentityList`].
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentitySelectError {
    /// The agent reported zero identities.
    EmptyAgent,
    /// The agent reported identities, none of which is a supported user key.
    NoSupportedIdentities {
        /// Total identities advertised by the agent.
        total: usize,
    },
    /// The agent holds supported user keys, but none matched
    /// `expected_key_blob`.
    IdentityNotFound,
}

#[cfg(unix)]
impl fmt::Display for IdentitySelectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAgent => f.write_str("SSH agent holds no identities"),
            Self::NoSupportedIdentities { total } => write!(
                f,
                "SSH agent holds {total} identities, none of which is a supported user key"
            ),
            Self::IdentityNotFound => {
                f.write_str("requested user key is not loaded in the SSH agent")
            }
        }
    }
}

#[cfg(unix)]
impl std::error::Error for IdentitySelectError {}

/// Selects the exact `expected_key_blob` from `list`, keeping empty-agent,
/// unsupported-only, and missing-key outcomes distinct.
#[cfg(unix)]
pub fn select_agent_identity<'a>(
    list: &'a crate::host::agent::IdentityList,
    expected_key_blob: &[u8],
) -> Result<&'a crate::host::agent::AgentIdentity, IdentitySelectError> {
    use crate::host::agent::IdentityList;
    match list {
        IdentityList::Empty => Err(IdentitySelectError::EmptyAgent),
        IdentityList::NoSupportedKeys { total } => {
            Err(IdentitySelectError::NoSupportedIdentities { total: *total })
        }
        IdentityList::Supported { identities, .. } => identities
            .iter()
            .find(|id| id.key_blob() == expected_key_blob)
            .ok_or(IdentitySelectError::IdentityNotFound),
    }
}

// ---- internal driver core & clock/transport seam for deterministic tests ----

trait DriverConn {
    fn send(&mut self, payload: &[u8], deadline: Instant) -> Result<(), ServiceIoError>;
    fn drive_until(
        &mut self,
        poll_until: Instant,
        deadline: Instant,
    ) -> Result<DriveOutcome, ServiceIoError>;
    fn allow_late_ext_info(&mut self) -> Result<(), ServiceIoError>;
}

impl DriverConn for ServiceConnection {
    fn send(&mut self, payload: &[u8], deadline: Instant) -> Result<(), ServiceIoError> {
        ServiceConnection::send(self, payload, deadline)
    }

    fn drive_until(
        &mut self,
        poll_until: Instant,
        deadline: Instant,
    ) -> Result<DriveOutcome, ServiceIoError> {
        ServiceConnection::drive_until(self, poll_until, deadline)
    }

    fn allow_late_ext_info(&mut self) -> Result<(), ServiceIoError> {
        ServiceConnection::allow_late_ext_info(self)
    }
}

trait MonotonicClock {
    fn now(&self) -> Instant;
}

#[derive(Clone, Copy, Default)]
struct RealClock;

impl MonotonicClock for RealClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutgoingKind {
    Query,
    Signed,
}

struct PendingOut {
    buf: Box<[u8]>,
    kind: OutgoingKind,
}

impl PendingOut {
    fn stage(
        kind: OutgoingKind,
        len: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<Option<usize>, EncodeError>,
    ) -> Result<Option<Self>, EncodeError> {
        let mut buf = alloc::vec![0; len];
        let Some(written) = encode(&mut buf)? else {
            return Ok(None);
        };
        debug_assert_eq!(written, len);
        buf.truncate(written);
        Ok(Some(Self {
            buf: buf.into_boxed_slice(),
            kind,
        }))
    }
}

enum CoreProgress<C> {
    Banner {
        message: Vec<u8>,
        language_tag: Vec<u8>,
    },
    Sign(SigningRequest),
    Idle,
    Authenticated(C, SignatureScheme),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TerminalState {
    Cancelled,
    TimedOut,
    Failed,
}

struct LoginCore<C, K> {
    connection: Option<C>,
    clock: K,
    attempt: PublicKeyAttempt,
    deadline: Instant,
    pending_out: Option<PendingOut>,
    verified_scheme: Option<SignatureScheme>,
    terminal: Option<TerminalState>,
}

impl<C: DriverConn, K: MonotonicClock> LoginCore<C, K> {
    fn new(connection: C, clock: K, attempt: PublicKeyAttempt, deadline: Instant) -> Self {
        Self {
            connection: Some(connection),
            clock,
            attempt,
            deadline,
            pending_out: None,
            verified_scheme: None,
            terminal: None,
        }
    }

    fn terminate<T>(&mut self, state: TerminalState, err: LoginError) -> Result<T, LoginError> {
        self.connection = None;
        self.pending_out = None;
        let _ = self.attempt.cancel();
        self.terminal = Some(state);
        Err(err)
    }

    fn terminate_transport<T>(&mut self, error: ServiceIoError) -> Result<T, LoginError> {
        match error {
            ServiceIoError::TimedOut => {
                self.terminate(TerminalState::TimedOut, LoginError::TimedOut)
            }
            other => self.terminate(TerminalState::Failed, LoginError::Transport(other)),
        }
    }

    fn check_active(&mut self) -> Result<(), LoginError> {
        match self.terminal {
            Some(TerminalState::Cancelled) => return Err(LoginError::Cancelled),
            Some(TerminalState::TimedOut) => return Err(LoginError::TimedOut),
            Some(TerminalState::Failed) => {
                return Err(LoginError::Auth(crate::auth::Error::Finished));
            }
            None => {}
        }
        if self.connection.is_none() {
            return Err(LoginError::Auth(crate::auth::Error::Finished));
        }
        if self.clock.now() >= self.deadline {
            return self.terminate(TerminalState::TimedOut, LoginError::TimedOut);
        }
        Ok(())
    }

    fn drive(&mut self, wake: Instant) -> Result<DriveOutcome, LoginError> {
        match self
            .connection
            .as_mut()
            .expect("checked active")
            .drive_until(wake, self.deadline)
        {
            Ok(outcome) => Ok(outcome),
            Err(e) => self.terminate_transport(e),
        }
    }

    #[cfg(test)]
    fn step(&mut self, poll_until: Instant) -> Result<CoreProgress<C>, LoginError> {
        self.step_observing(poll_until, |_| {})
    }

    fn step_observing(
        &mut self,
        poll_until: Instant,
        mut on_rekey: impl FnMut(&C),
    ) -> Result<CoreProgress<C>, LoginError> {
        loop {
            self.check_active()?;

            if self.pending_out.is_none() {
                if let Some(len) = self.attempt.output_len() {
                    let kind = if self.verified_scheme.is_some() {
                        OutgoingKind::Signed
                    } else {
                        OutgoingKind::Query
                    };
                    self.pending_out =
                        match PendingOut::stage(kind, len, |buf| self.attempt.poll_output(buf)) {
                            Ok(pending) => pending,
                            Err(e) => {
                                return self.terminate(
                                    TerminalState::Failed,
                                    LoginError::Auth(crate::auth::Error::Encoding(e)),
                                );
                            }
                        };
                }
            }

            // poll_output advanced the attempt, but a complete packet left by
            // an earlier read cannot answer this write. Drain without waiting
            // for fresh input, keeping the original hard deadline.
            let wake = poll_until.min(self.deadline);
            let mut outcome = if self.pending_out.is_some() {
                self.drive(self.clock.now())?
            } else {
                self.drive(wake)?
            };
            if let (DriveOutcome::Idle, Some(pending)) = (&outcome, &self.pending_out) {
                let kind = pending.kind;
                let send_res = self
                    .connection
                    .as_mut()
                    .expect("checked active")
                    .send(&pending.buf, self.deadline);
                match send_res {
                    Ok(()) => {
                        self.pending_out = None;
                        if kind == OutgoingKind::Signed {
                            if let Err(e) = self
                                .connection
                                .as_mut()
                                .expect("checked active")
                                .allow_late_ext_info()
                            {
                                return self.terminate_transport(e);
                            }
                        }
                    }
                    Err(ServiceIoError::Busy) => {
                        // Retain identical pending bytes; service in-flight
                        // traffic and `Rekeyed` below before retrying.
                    }
                    Err(e) => return self.terminate_transport(e),
                }
                outcome = self.drive(wake)?;
            }

            match outcome {
                DriveOutcome::Idle => {
                    if self.clock.now() >= self.deadline {
                        return self.terminate(TerminalState::TimedOut, LoginError::TimedOut);
                    }
                    return Ok(CoreProgress::Idle);
                }
                DriveOutcome::Event(ServiceEvent::Rekeyed) => {
                    // Report each commit, even if several rekeys occur in one poll.
                    on_rekey(self.connection.as_ref().expect("live connection"));
                    // Retry any pending send immediately after rekey finishes.
                    continue;
                }
                DriveOutcome::Event(ServiceEvent::Payload(payload)) => {
                    let first = payload.first().copied();
                    // Never accept a reply to an unsent query or signed request.
                    if self.pending_out.is_some() && first != Some(msg::USERAUTH_BANNER) {
                        return self.terminate(
                            TerminalState::Failed,
                            LoginError::Auth(crate::auth::Error::UnexpectedMessage(
                                first.unwrap_or(0),
                            )),
                        );
                    }
                    return match self.attempt.receive(&payload) {
                        Ok(Event::Banner(b)) => Ok(CoreProgress::Banner {
                            message: b.message.to_vec(),
                            language_tag: b.language_tag.to_vec(),
                        }),
                        Ok(Event::Sign(req)) => Ok(CoreProgress::Sign(req)),
                        Ok(Event::Rejected(f)) => {
                            let methods = f
                                .methods
                                .iter()
                                .map(|m| String::from_utf8_lossy(m).into_owned())
                                .collect();
                            self.terminate(TerminalState::Failed, LoginError::Rejected { methods })
                        }
                        Ok(Event::FurtherAuthentication(f)) => {
                            let methods = f
                                .methods
                                .iter()
                                .map(|m| String::from_utf8_lossy(m).into_owned())
                                .collect();
                            self.terminate(
                                TerminalState::Failed,
                                LoginError::FurtherAuthentication { methods },
                            )
                        }
                        Ok(Event::Authenticated) => {
                            let Some(scheme) = self.verified_scheme else {
                                return self.terminate(
                                    TerminalState::Failed,
                                    LoginError::Auth(crate::auth::Error::UnexpectedMessage(
                                        msg::USERAUTH_SUCCESS,
                                    )),
                                );
                            };
                            let conn = self.connection.take().expect("checked active");
                            self.terminal = Some(TerminalState::Failed);
                            Ok(CoreProgress::Authenticated(conn, scheme))
                        }
                        Err(e) => self.terminate(TerminalState::Failed, LoginError::Auth(e)),
                    };
                }
            }
        }
    }

    fn complete_signing(
        &mut self,
        request: SigningRequest,
        reply: SignerReply<'_>,
    ) -> Result<(), LoginError> {
        self.check_active()?;
        let scheme = request.scheme();
        let result = self.attempt.complete_signing(request, reply);
        // A hosted verifier can finish after the absolute login deadline.
        self.check_active()?;
        match result {
            Ok(()) => {
                self.verified_scheme = Some(scheme);
                Ok(())
            }
            Err(crate::auth::Error::SignerDeclined) => {
                self.terminate(TerminalState::Failed, LoginError::SignerDeclined)
            }
            Err(crate::auth::Error::SignerFailed) => {
                self.terminate(TerminalState::Failed, LoginError::SignerFailed)
            }
            Err(e) => self.terminate(TerminalState::Failed, LoginError::Auth(e)),
        }
    }

    fn cancel(&mut self) -> Result<(), LoginError> {
        match self.terminal {
            Some(TerminalState::Cancelled) => return Err(LoginError::Cancelled),
            Some(TerminalState::TimedOut) => return Err(LoginError::TimedOut),
            Some(TerminalState::Failed) => {
                return Err(LoginError::Auth(crate::auth::Error::Finished));
            }
            None => {}
        }
        if self.connection.is_none() || self.attempt.is_finished() {
            return Err(LoginError::Auth(crate::auth::Error::Finished));
        }
        self.connection = None;
        self.pending_out = None;
        let _ = self.attempt.cancel();
        self.terminal = Some(TerminalState::Cancelled);
        Ok(())
    }
}

#[cfg(test)]
#[path = "tcp_tests.rs"]
mod tcp_tests;
