//! Portable SSH user authentication (RFC 4252), `no_std` with `alloc`.
//!
//! Enable `ed25519` (or `kex` on the `tatami_ssh` facade) for one client
//! `PublicKeyAttempt`. Without that feature only the key and wire re-exports
//! are available. There is no server implementation or built-in signer.
//!
//! `PublicKeyAttempt::new` accepts only Ed25519. For `new_composite`, enable
//! `tatami_ssh_keys/composite-44` or `tatami_ssh_keys/composite-87` as well
//! and supply a dedicated user signature verifier. Size each outgoing payload
//! with `output_len`; `MAX_REQUEST_LEN` bounds only Ed25519.
//!
//! # Driving an attempt
//!
//! 1. Establish a protected connection, verify the host and obtain acceptance
//!    of `ssh-userauth`. Supply the **original** session identifier and its
//!    origin, the user name and the user's public key, not the host key.
//! 2. Call `poll_output` to obtain the unsigned query. Queue each returned
//!    payload exactly once. Feed complete userauth replies to `receive`.
//! 3. Only a matching acknowledgement yields `Event::Sign`. Keep the owned
//!    request while awaiting confirmation; `poll_output` returns `None` and
//!    banners can still be received. Call `complete_signing` with that request
//!    and the signer's result, or `cancel` the attempt.
//! 4. After local verification, `poll_output` hands off the signed request.
//!    Only a subsequent `Event::Authenticated` means login succeeded. A
//!    rejection or partial success ends this attempt; the caller decides
//!    whether to try another method or key.
//!
//! The driver owns transport messages (including `EXT_INFO`), protection,
//! rekey, deadlines and I/O throughout. Never replace the original identifier
//! on rekey. This crate neither derives a binding nor chooses one for QUIC.

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

pub use tatami_ssh_keys as keys;
pub use tatami_ssh_wire as wire;

#[cfg(feature = "ed25519")]
mod client;
#[cfg(feature = "ed25519")]
pub use client::*;

#[cfg(all(test, feature = "ed25519"))]
mod tests;
