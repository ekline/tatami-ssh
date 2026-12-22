//! Reusable SSH client composition.
//!
//! Live transport and user authentication composition is not implemented.
//! With `kex`, drive a single Ed25519 attempt via `crate::auth::PublicKeyAttempt`.
//! The diagnostic TCP probe and handshake live in `tatami_ssh_cli`.
