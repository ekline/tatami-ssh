//! Conventional SSH transport binding over TCP.
//!
//! This package owns ordinary SSH transport behaviour: identification string
//! exchange, binary packet framing and protection, key exchange, service
//! negotiation, rekeying and TCP runtime adapters. TCP mode is genuine
//! SSH and targets interoperability with unmodified clients and servers.
//!
//! It does not own QUIC bootstrap, TLS exporters, stream mapping or any
//! QUIC-specific policy, and it does not depend on `tatami_ssh_quic` or on the
//! `tatami_ssh` facade.
//!
//! # Implemented so far
//!
//! | Module | Status |
//! |---|---|
//! | [`ident`] | Incremental identification parsing with prelude handling and limits. |
//! | [`packet`] | Initial unprotected packet framing with checked bounds. |
//! | [`initial`] | Bounded input buffer and shared pre-`KEXINIT` message handling. |
//! | [`probe`] | Portable client-side initial-offer probe (no client `KEXINIT` sent). |
//! | [`observer`] | Portable server-side observer (no server `KEXINIT` sent). |
//! | `negotiate` (`kex`) | Client proposal and RFC 4253 §7.1 negotiation for the first profile; strict-KEX and `first_kex_packet_follows` evaluation. |
//! | `transcript` (`kex`) | Hybrid ML-KEM-768/X25519 or classical X25519 agreement, exchange hash, session ID and key derivation. |
//! | `gcm` (`kex`) | `aes128-gcm@openssh.com` protected packets with a never-repeating nonce counter. |
//! | `handshake` (`kex`) | Portable client state machine: identification → `KEXINIT` → `KEX_ECDH_*` → host signature → trust decision → `NEWKEYS` → `SERVICE_REQUEST`/`EXT_INFO`/`SERVICE_ACCEPT` → diagnostic disconnect or live service handoff. |
//! | `io` (`std`) | Blocking TCP client adapter and bounded diagnostic listener. |
//! | `io::handshake` (`std` + `kex`) | Blocking driver for the handshake with one overall deadline and OS entropy. |
//!
//! The `kex` feature prefers `mlkem768x25519-sha256` (RFC 10042) with a
//! `curve25519-sha256` fallback unless hybrid is required. It supports Ed25519 host keys
//! (also RSA/SHA-2, ECDSA P-256 and explicitly configured composites with
//! the corresponding key features and provider), `aes128-gcm@openssh.com`
//! in both directions, `none`
//! compression, strict KEX and `EXT_INFO` receive. Library callers may keep
//! the protected connection after `SERVICE_ACCEPT` for `ssh-userauth` and
//! drive local or peer-initiated rekey via `handshake::ServiceTransport`.
//! `handshake::ScheduledTransport` adds opt-in time and usage triggers;
//! `io::handshake::ServiceConnection` drives them on a blocking socket.
//! `composite-44` and `composite-87` forward the key format features for
//! `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`. Neither adds a verifier or
//! changes the default host-key offer. User authentication and channel data
//! are not implemented.
//!
//! # Portability
//!
//! The parsers, the probe and the handshake state machine are `no_std` with
//! `alloc`; the `kex` providers are pure Rust. The `std` feature enables
//! `io`, which is the only place sockets, clocks, OS entropy and OS errors
//! appear.

#![no_std]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub use tatami_ssh_auth as auth;
pub use tatami_ssh_connection as connection;
pub use tatami_ssh_keys as keys;
pub use tatami_ssh_wire as wire;

pub mod ident;
pub mod initial;
pub mod observer;
pub mod packet;
pub mod probe;

#[cfg(feature = "kex")]
pub mod gcm;
#[cfg(feature = "kex")]
pub mod handshake;
#[cfg(feature = "kex")]
pub mod negotiate;
#[cfg(feature = "kex")]
pub mod transcript;

#[cfg(feature = "std")]
pub mod io;
