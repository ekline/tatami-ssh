//! Reusable SSH client composition.
//!
//! With `std` and `kex`, `tcp` composes verified TCP service establishment,
//! automatic rekeying (`ServiceConnection`), and one Ed25519 or opt-in composite
//! `publickey` authentication attempt (`crate::auth::PublicKeyAttempt`),
//! returning a live `AuthenticatedTcpClient` on `SSH_MSG_USERAUTH_SUCCESS`.
//! On Unix, `tcp::select_agent_identity` helps match an expected public key
//! from `crate::host::agent::UnixAgent::list_identities`.
//!
//! In portable `kex`-only builds (no `std`), drive
//! `crate::tcp::handshake::ClientHandshake` and `crate::auth::PublicKeyAttempt`
//! directly from your own I/O and monotonic clock loop. The diagnostic TCP
//! probe and handshake commands remain in `tatami_ssh_cli`.

#[cfg(all(feature = "std", feature = "kex"))]
pub mod tcp;

#[cfg(all(feature = "std", feature = "kex"))]
pub use tcp::{
    AuthenticatedTcpClient, EstablishError, LoginError, LoginProgress, TcpClientConfig,
    TcpPublicKeyLogin, TcpSession, checked,
};

#[cfg(all(unix, feature = "std", feature = "kex"))]
pub use tcp::{IdentitySelectError, select_agent_identity};
