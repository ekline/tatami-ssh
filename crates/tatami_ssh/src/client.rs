//! Reusable SSH client composition.
//!
//! Reusable client composition (the shared engines assembled with a
//! selected transport binding) will live here once user authentication
//! exists. Today's diagnostic client commands (the TCP initial-offer probe
//! and the active handshake) are in `tatami_ssh_cli`.
