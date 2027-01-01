//! Experimental SSH over QUIC transport binding.
//!
//! This package owns QUIC/TLS integration, the SSH/QUIC bootstrap and
//! session-binding derivation, the enclosing record format on QUIC streams,
//! channel-to-stream association, QUIC stream scheduling and admission,
//! migration exposure, and its own driver for the shared auth and connection
//! engines.
//!
//! It does not own conventional SSH key exchange, a fabricated common
//! transport handshake, or process/PTY persistence after connection death,
//! and it does not depend on `tatami_ssh_tcp` or on the `tatami_ssh` facade.
//!
//! # Deliberately undefined
//!
//! The scaffold does not define QUIC record framing, SSH-window to QUIC-credit
//! mapping, stream association, session-binding construction, or a crypto
//! abstraction. These remain open protocol questions; see
//! `docs/tatami-ssh-design-state-checkpoint.md`. In particular:
//!
//! - QUIC stream IDs are never SSH channel numbers. An explicit association
//!   registry will live here.
//! - Stream readiness is not channel acceptance.
//! - QUIC byte and stream-count credit is accounted here, separately from the
//!   SSH window state owned by `tatami_ssh_connection`.
//! - Path migration events do not re-run authentication or replace the
//!   logical SSH session.
//!
//! # Portability
//!
//! The binding state machine is `no_std` with `alloc`. The `std` feature
//! enables `io`, which is where OS socket, QUIC/TLS stack and runtime
//! adapters will live. A QUIC/TLS stack that itself needs `std` must be
//! introduced behind an explicit backend feature that enables `std`, not
//! imported into shared code.
//!
//! # Diagnostic backend
//!
//! The `quinn-backend` feature (implies `std`; pulls `quinn-proto`, `rustls`
//! on `ring`, `rcgen`) enables `diag`, the QUIC/TLS **handshake observer**
//! experiment described in `docs/quic-observer-readiness.md` §2 column (a).
//! It completes TLS 1.3 handshakes over QUIC v1 with a generated test
//! identity and reports what was offered and negotiated. It carries no SSH
//! bytes, decides no trust beyond an explicit pin, and settles none of the
//! SSH-over-QUIC mapping questions.
//!
//! # Experiments
//!
//! The `test-util` feature exposes the round 9E experiments: `profile` (the
//! closed set of candidate binding inputs), `bootstrap` (identification
//! records up to *binding inputs ready*) and, with `quinn-backend`, the
//! in-memory harnesses in `diag`. None is part of normal builds. P-04 is
//! open: nothing here derives a session identifier from a live connection.

#![no_std]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub use tatami_ssh_auth as auth;
pub use tatami_ssh_connection as connection;
pub use tatami_ssh_keys as keys;
pub use tatami_ssh_wire as wire;

#[cfg(any(test, feature = "test-util"))]
pub mod bootstrap;
#[cfg(feature = "quinn-backend")]
pub mod diag;
#[cfg(feature = "std")]
pub mod io;
#[cfg(any(test, feature = "test-util"))]
pub mod profile;
