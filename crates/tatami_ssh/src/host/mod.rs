//! Host operating-system adapters.
//!
//! Available only with the `std` feature. Filesystem reads, interactive trust
//! prompts, process launching, PTY allocation and outbound forwarding sockets
//! belong here rather than in protocol packages. An OS-backed implementation
//! is not portable and is not presented as such.

#[cfg(all(unix, feature = "kex"))]
pub mod agent;
pub mod environment;
pub mod files;
pub mod process;
pub mod pty;
#[cfg(any(
    feature = "rsa",
    feature = "ecdsa-p256",
    feature = "composite-44",
    feature = "composite-87"
))]
pub mod signature;
