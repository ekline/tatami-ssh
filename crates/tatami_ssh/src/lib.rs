//! Reusable SSH client and server composition.
//!
//! `tatami_ssh` is the application-facing library facade. It re-exports the
//! protocol packages (`keys`, `auth`, `connection` and the optional `tcp`
//! and `quic` bindings), owns the reusable [`client`] composition (`std,kex`
//! TCP host verification, rekeying and public-key user login) and [`server`]
//! module (documentation-only scaffold today), the host trust selection in
//! `trust` and (behind `std`) the host adapters in `host`. It does not duplicate
//! protocol state machines that belong to lower packages. The command-line
//! programs (`tatami`, `tatamid`) and their diagnostic modules live in
//! `tatami_ssh_cli`, which depends on this crate only.
//!
//! # Features
//!
//! | Feature | Effect |
//! |---|---|
//! | `tcp` | Enables the `tatami_ssh_tcp` binding, re-exported as `tcp`. |
//! | `quic` | Enables the `tatami_ssh_quic` binding, re-exported as `quic`. |
//! | `std` | Enables `host` and forwards `std` to any enabled binding. |
//! | `kex` | Enables portable TCP key exchange, the caller-driven Ed25519 `auth::PublicKeyAttempt`, and with `std` the `trust` module, `client::tcp`, and (on Unix) `host::agent`. |
//! | `composite-44` / `composite-87` | Hosted draft-04 ML-DSA-44/Ed25519 or ML-DSA-87/P-384 verification for explicit TCP host and user choices. Includes `std,kex`; does not extend default offers. |
//! | `quic-diag` | Enables the host-only QUIC/TLS diagnostic backend in `tatami_ssh_quic`, and with it `trust` and `host::files::read_private_key`. |
//! | `rsa`, `ecdsa-p256` | Enable RSA / ECDSA P-256 host keys in `tatami_ssh_keys` (and `tatami_ssh_quic` when present) and the `ring`-backed verification provider `host::signature`. Host-only: imply `std` and `kex`. |
//! | `openssh-hashed-hosts` | Enables legacy hashed `known_hosts` names in `tatami_ssh_keys`. |
//!
//! `std` never selects a transport on its own: with `std` alone, no binding
//! is compiled. Bindings are independent; either, both or neither may be
//! enabled. Feature-gated items are referred to with plain code spans in
//! this documentation so that it builds under every feature combination.
//!
//! # Binaries
//!
//! This crate builds no binaries. `tatami` and `tatamid`, the TCP
//! initial-offer probe, the active TCP handshake, the TCP diagnostic
//! observer and the QUIC/TLS handshake diagnostic are in `tatami_ssh_cli`,
//! whose features mirror this crate's by name.
//!
//! # Portability
//!
//! The crate is `#![no_std]` with `alloc`; `std` is linked only when the
//! feature is enabled, so the portable modules never see the `std` prelude
//! even in host builds.

#![no_std]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub use tatami_ssh_auth as auth;
pub use tatami_ssh_connection as connection;
pub use tatami_ssh_keys as keys;
#[cfg(feature = "quic")]
pub use tatami_ssh_quic as quic;
#[cfg(feature = "tcp")]
pub use tatami_ssh_tcp as tcp;

pub mod client;
#[cfg(feature = "kex")]
pub mod policy;
pub mod server;
#[cfg(all(feature = "std", any(feature = "kex", feature = "quic-diag")))]
pub mod trust;

#[cfg(feature = "std")]
pub mod host;
