//! Command-line client and server programs.
//!
//! `tatami_ssh_cli` holds the `tatami` and `tatamid` programs and the
//! diagnostic modules they are thin wrappers over: [`client`] and
//! [`server`] (options, `run`, structured reports and their renderers),
//! and the [`json`] and [`text`] output helpers. Reusable host integration
//! (`trust`, `host`) and the protocol packages come from the `tatami_ssh`
//! facade, which is this crate's only in-workspace dependency; bindings and
//! key types are reached through its re-exports. It does not duplicate
//! protocol state machines that belong to lower packages.
//!
//! # Features
//!
//! Every feature forwards to the `tatami_ssh` feature of the same name. The
//! default set is `std`, `tcp`, `kex`, `quic-diag`, `rsa` and `ecdsa-p256`:
//! complete programs. `openssh-hashed-hosts` is the one opt-in feature.
//!
//! | Feature | Effect |
//! |---|---|
//! | `tcp` | Enables the `tatami_ssh_tcp` binding in the facade (`tatami_ssh::tcp`). |
//! | `quic` | Enables the `tatami_ssh_quic` binding in the facade (`tatami_ssh::quic`). |
//! | `std` | Enables the facade's `host` module, forwards `std` to any enabled binding, and with `tcp` enables `client::probe`, `server::observe` and the binaries. |
//! | `kex` | Enables the portable TCP key-exchange profile in `tatami_ssh_tcp` and `tatami_ssh_keys`, and with `std` the `client::handshake` module and the `tatami handshake` command. |
//! | `quic-diag` | Enables the host-only QUIC/TLS diagnostic backend and, with `tcp`, the `--transport quic` mode of the `tatami handshake` and `tatamid observe` commands. |
//!
//! `std` never selects a transport on its own: with `std` alone, no binding
//! is compiled. Bindings are independent; either, both or neither may be
//! enabled. Feature-gated items are referred to with plain code spans in
//! this documentation so that it builds under every feature combination.
//!
//! # Binaries
//!
//! `tatami` and `tatamid` are built only with `std,tcp`, which the default
//! features include. The
//! client offers the TCP initial-offer probe (`client::probe`) and, when
//! `kex` is also enabled, the active TCP handshake (`client::handshake`),
//! which performs key exchange, verifies the host signature against an
//! operator-supplied `SHA256:` pin or an explicit `known_hosts` file, and
//! requests `ssh-userauth` (service acceptance does not authenticate a user).
//! On Unix with `std,kex`, `client::exec` uses checked agent login to run one
//! non-PTY TCP command. The server offers the TCP diagnostic observer
//! (`server::observe`), which performs no key exchange. When `quic-diag` is
//! also enabled, both binaries accept `--transport quic` for the
//! experimental QUIC/TLS handshake diagnostic (`quic_diag`); there are no
//! separate QUIC binaries.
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

pub mod client;
pub mod json;
#[cfg(feature = "quic-diag")]
pub mod quic_diag;
pub mod server;
pub mod text;
