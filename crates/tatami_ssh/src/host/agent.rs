//! Explicit, caller-driven client for an existing Unix SSH agent
//! ([RFC 9987 §§5, 5.5–5.6](https://www.rfc-editor.org/rfc/rfc9987.html#section-5)).
//!
//! Available only on Unix with `std` and `kex`. This adapter lists candidate
//! Ed25519 and enabled composite identities and answers a [`SigningRequest`] produced by
//! [`crate::auth::PublicKeyAttempt`]. It never accesses `SSH_AUTH_SOCK` unless
//! the caller selects [`AgentSource::Environment`], never falls back from an
//! explicit path, never reads private keys, and never spawns background
//! threads.
//!
//! # Public call sequence
//!
//! 1. Select [`AgentSource::Disabled`], [`AgentSource::SocketPath`], or
//!    [`AgentSource::Environment`], and call [`UnixAgent::connect`] (or wrap an
//!    existing socket with [`UnixAgent::from_stream`]).
//! 2. Call [`UnixAgent::list_identities`] with a finite [`Instant`] deadline
//!    and let the application choose one [`AgentIdentity`].
//! 3. Use [`crate::auth::PublicKeyAttempt::new`] for Ed25519 or
//!    [`crate::auth::PublicKeyAttempt::new_composite`] with the exact scheme,
//!    complete key blob and a separate user verifier for a composite. Only
//!    after a matching server acknowledgement produces [`crate::auth::Event::Sign`],
//!    borrow the [`SigningRequest`] and call [`UnixAgent::sign`] with a
//!    deadline (optionally on a caller-managed worker thread so the SSH driver
//!    keeps running while waiting for user confirmation).
//! 4. Return the **original** [`SigningRequest`] to
//!    [`crate::auth::PublicKeyAttempt::complete_signing`] with
//!    `SignerReply::Signature(sig.as_bytes())` on success, `SignerReply::Failed`
//!    on an agent error, or `SignerReply::Declined` for a local refusal.
//!
//! # Blocking behaviour and limits
//!
//! All I/O is blocking. Connected exchanges enforce the caller's deadline
//! across every write and read, recomputing remaining time before each blocking
//! operation. [`UnixAgent::connect`] delegates to `UnixStream::connect`, whose
//! kernel connect phase is not bounded by per-exchange read/write timeouts.
//!
//! After a truncated, timed-out, malformed, or I/O-failed exchange, the
//! underlying stream is discarded so a late reply cannot satisfy another
//! request. Proposed local limits are [`MAX_MESSAGE_BYTES`] (256 KiB per
//! message body, excluding the 4-byte length prefix) and [`MAX_IDENTITIES`]
//! (256 identities per reply).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use std::ffi::{OsStr, OsString};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::auth::SigningRequest;
use crate::keys::{HostKey, PublicKeyBlob, Sha256Fingerprint, SignatureScheme};

fn supported(scheme: SignatureScheme) -> bool {
    scheme == SignatureScheme::Ed25519 || (scheme.composite().is_some() && scheme.is_enabled())
}

/// Environment variable consulted only by [`AgentSource::Environment`].
pub const ENV_AUTH_SOCK: &str = "SSH_AUTH_SOCK";

/// Proposed Tatami limit on one agent message body (excluding the 4-byte
/// big-endian length prefix), in bytes. Independent of
/// [`crate::auth::MAX_REQUEST_LEN`].
pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;

/// Proposed Tatami limit on the number of identities accepted in one
/// `SSH_AGENT_IDENTITIES_ANSWER` message.
pub const MAX_IDENTITIES: usize = 256;

#[derive(Clone, Copy, Debug)]
struct Limits {
    max_message_bytes: usize,
    max_identities: usize,
}

const DEFAULT_LIMITS: Limits = Limits {
    max_message_bytes: MAX_MESSAGE_BYTES,
    max_identities: MAX_IDENTITIES,
};

/// How to locate a local Unix SSH agent socket.
///
/// Only [`AgentSource::Environment`] reads `SSH_AUTH_SOCK`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentSource {
    /// Agent use is disabled; never consults the environment or connects.
    Disabled,
    /// Connect only to this explicit socket path; never falls back to the
    /// environment.
    SocketPath(PathBuf),
    /// Explicitly request discovery through `SSH_AUTH_SOCK` (`var_os`).
    Environment,
}

impl AgentSource {
    /// Resolves the socket path according to this policy.
    pub fn resolve(&self) -> Result<PathBuf, AgentError> {
        self.resolve_with(|name| std::env::var_os(name))
    }

    fn resolve_with(
        &self,
        lookup_env: impl FnOnce(&OsStr) -> Option<OsString>,
    ) -> Result<PathBuf, AgentError> {
        match self {
            AgentSource::Disabled => Err(AgentError::Disabled),
            AgentSource::SocketPath(path) => {
                if path.as_os_str().is_empty() {
                    Err(AgentError::MissingSocket)
                } else {
                    Ok(path.clone())
                }
            }
            AgentSource::Environment => match lookup_env(OsStr::new(ENV_AUTH_SOCK)) {
                Some(v) if !v.is_empty() => Ok(PathBuf::from(v)),
                _ => Err(AgentError::MissingSocket),
            },
        }
    }
}

/// One structurally validated identity advertised by an SSH agent.
///
/// Agent comments are untrusted metadata and are discarded rather than stored
/// or used to select keys.
#[derive(Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    scheme: SignatureScheme,
    key_blob: Box<[u8]>,
}

impl AgentIdentity {
    /// Complete canonical SSH public-key blob, including the scheme name.
    #[must_use]
    pub fn key_blob(&self) -> &[u8] {
        &self.key_blob
    }

    /// Signature scheme supported for this identity.
    #[must_use]
    pub const fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// OpenSSH `SHA256:` fingerprint of the public-key blob.
    #[must_use]
    pub fn fingerprint(&self) -> Sha256Fingerprint {
        Sha256Fingerprint::of_blob(&self.key_blob)
    }
}

impl fmt::Debug for AgentIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentIdentity")
            .field("scheme", &self.scheme())
            .field("fingerprint", &format_args!("{}", self.fingerprint()))
            .finish()
    }
}

/// Result of listing identities from an SSH agent.
///
/// Distinguishes an empty agent from one holding only unsupported key formats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityList {
    /// The agent reported zero identities.
    Empty,
    /// The agent reported one or more well-framed identities, none of which is
    /// a supported key.
    NoSupportedKeys {
        /// Total identities reported by the agent.
        total: usize,
    },
    /// One or more validated identities, preserving agent order.
    Supported {
        /// Supported identities in the order returned by the agent.
        identities: Vec<AgentIdentity>,
        /// Total identities reported by the agent (including skipped
        /// unsupported formats).
        total: usize,
    },
}

impl IdentityList {
    /// Validated identities, or an empty slice if none were supported.
    #[must_use]
    pub fn identities(&self) -> &[AgentIdentity] {
        match self {
            IdentityList::Supported { identities, .. } => identities,
            IdentityList::Empty | IdentityList::NoSupportedKeys { .. } => &[],
        }
    }

    /// Total identities advertised by the agent, including skipped formats.
    #[must_use]
    pub const fn total(&self) -> usize {
        match self {
            IdentityList::Empty => 0,
            IdentityList::NoSupportedKeys { total } | IdentityList::Supported { total, .. } => {
                *total
            }
        }
    }
}

/// Owned SSH signature blob returned by an agent, with only the outer agent
/// `string` wrapper removed.
///
/// Pass [`Self::as_bytes`] inside [`crate::auth::SignerReply::Signature`] to
/// [`crate::auth::PublicKeyAttempt::complete_signing`] for scheme and signature
/// verification. `Debug` is redacted so signature bytes are not logged.
pub struct AgentSignature(Vec<u8>);

impl AgentSignature {
    /// Complete SSH signature blob (`string algorithm || string signature`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AgentSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AgentSignature([{} bytes])", self.0.len())
    }
}

/// Failures from locating, talking to, or decoding replies from a Unix SSH
/// agent.
#[derive(Debug)]
#[non_exhaustive]
pub enum AgentError {
    /// Agent use is disabled ([`AgentSource::Disabled`]).
    Disabled,
    /// `SSH_AUTH_SOCK` was unset or empty, or an explicit path was empty.
    MissingSocket,
    /// The underlying socket was already discarded after an earlier framing,
    /// timeout, or I/O failure.
    Disconnected,
    /// The requested signature scheme is not supported by this adapter.
    UnsupportedScheme(SignatureScheme),
    /// An outgoing request or incoming reply exceeded the message-body limit.
    MessageTooLarge {
        /// Declared or required message body length, in bytes.
        len: usize,
        /// Configured limit, in bytes.
        limit: usize,
    },
    /// The agent advertised more identities than the local limit allows.
    TooManyIdentities {
        /// Count declared by the agent.
        count: usize,
        /// Configured limit.
        limit: usize,
    },
    /// A received frame had zero length, an unexpected type, malformed SSH
    /// framing, a malformed supported key blob, or trailing bytes.
    InvalidFrame,
    /// The agent returned `SSH_AGENT_FAILURE` (type 5; reason unspecified).
    /// Map this to [`crate::auth::SignerReply::Failed`], not `Declined`.
    AgentFailure,
    /// The exchange did not finish before the caller's deadline.
    TimedOut,
    /// An OS socket error, including connection failure or unexpected EOF.
    Io(io::Error),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::Disabled => f.write_str("SSH agent use is disabled"),
            AgentError::MissingSocket => f.write_str("SSH agent socket path is missing or empty"),
            AgentError::Disconnected => {
                f.write_str("SSH agent connection was closed after a previous error")
            }
            AgentError::UnsupportedScheme(s) => {
                write!(f, "SSH agent adapter does not support signature scheme {s}")
            }
            AgentError::MessageTooLarge { len, limit } => {
                write!(
                    f,
                    "SSH agent message body ({len} bytes) exceeds {limit}-byte limit"
                )
            }
            AgentError::TooManyIdentities { count, limit } => {
                write!(
                    f,
                    "SSH agent returned {count} identities, exceeding limit of {limit}"
                )
            }
            AgentError::InvalidFrame => f.write_str("malformed or unexpected SSH agent message"),
            AgentError::AgentFailure => f.write_str("SSH agent returned SSH_AGENT_FAILURE"),
            AgentError::TimedOut => f.write_str("SSH agent request timed out"),
            AgentError::Io(e) => write!(f, "SSH agent I/O error: {e}"),
        }
    }
}

impl std::error::Error for AgentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AgentError::Io(e) => Some(e),
            _ => None,
        }
    }
}

/// Blocking client for one Unix-domain SSH agent connection.
///
/// Only one request/response exchange may run at a time. On any framing,
/// timeout, or I/O error the stream is dropped so a late reply cannot be
/// misread by a subsequent call.
pub struct UnixAgent {
    stream: Option<UnixStream>,
    limits: Limits,
}

impl fmt::Debug for UnixAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixAgent")
            .field("connected", &self.stream.is_some())
            .finish()
    }
}

impl UnixAgent {
    /// Resolves `source` and opens a blocking Unix-domain socket connection.
    ///
    /// Note: `UnixStream::connect` is a blocking OS call whose connect phase
    /// is not bounded by the per-exchange [`Instant`] deadline passed to
    /// [`Self::list_identities`] and [`Self::sign`].
    pub fn connect(source: &AgentSource) -> Result<Self, AgentError> {
        let path = source.resolve()?;
        let stream = UnixStream::connect(&path).map_err(AgentError::Io)?;
        Ok(Self::from_stream(stream))
    }

    /// Adopts an already-connected Unix-domain socket.
    #[must_use]
    pub fn from_stream(stream: UnixStream) -> Self {
        Self::with_limits(stream, DEFAULT_LIMITS)
    }

    fn with_limits(stream: UnixStream, limits: Limits) -> Self {
        UnixAgent {
            stream: Some(stream),
            limits,
        }
    }

    /// Requests the agent's identity list (`SSH_AGENTC_REQUEST_IDENTITIES`)
    /// within `deadline`.
    pub fn list_identities(&mut self, deadline: Instant) -> Result<IdentityList, AgentError> {
        let frame = codec::encode_request_identities();
        let body = self.exchange(&frame, deadline)?;
        match codec::decode_identities_answer(&body, self.limits) {
            Ok(list) => Ok(list),
            Err(AgentError::AgentFailure) => Err(AgentError::AgentFailure),
            Err(e) => {
                self.stream = None;
                Err(e)
            }
        }
    }

    /// Sends one `SSH_AGENTC_SIGN_REQUEST` for `request` within `deadline`.
    ///
    /// Only the complete key blob, unchanged signing input, and zero flags
    /// are transmitted. The caller must still pass the original
    /// [`SigningRequest`] and returned [`AgentSignature`] to
    /// [`crate::auth::PublicKeyAttempt::complete_signing`] for verification.
    pub fn sign(
        &mut self,
        request: &SigningRequest,
        deadline: Instant,
    ) -> Result<AgentSignature, AgentError> {
        let scheme = request.scheme();
        if !supported(scheme) {
            return Err(AgentError::UnsupportedScheme(scheme));
        }
        let frame =
            codec::encode_sign_request(request.key_blob(), request.input(), 0, self.limits)?;
        let body = self.exchange(&frame, deadline)?;
        match codec::decode_sign_response(&body, self.limits) {
            Ok(sig) => Ok(sig),
            Err(AgentError::AgentFailure) => Err(AgentError::AgentFailure),
            Err(e) => {
                self.stream = None;
                Err(e)
            }
        }
    }

    fn exchange(&mut self, request_frame: &[u8], deadline: Instant) -> Result<Vec<u8>, AgentError> {
        let Some(stream) = self.stream.as_mut() else {
            return Err(AgentError::Disconnected);
        };
        let result = (|| {
            write_all_deadline(stream, request_frame, deadline)?;
            read_frame_deadline(stream, self.limits, deadline)
        })();
        if result.is_err() {
            // Discard the stream so a truncated, timed-out, or partial
            // exchange can never leak bytes into a later request.
            self.stream = None;
        }
        result
    }
}

fn remaining(deadline: Instant) -> Result<Duration, AgentError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(AgentError::TimedOut)
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

fn write_all_deadline(
    stream: &mut UnixStream,
    mut data: &[u8],
    deadline: Instant,
) -> Result<(), AgentError> {
    while !data.is_empty() {
        let rem = remaining(deadline)?;
        stream
            .set_write_timeout(Some(rem))
            .map_err(AgentError::Io)?;
        match stream.write(data) {
            Ok(0) => {
                return Err(AgentError::Io(io::Error::new(
                    ErrorKind::WriteZero,
                    "SSH agent closed socket during write",
                )));
            }
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if is_timeout(&e) => return Err(AgentError::TimedOut),
            Err(e) => return Err(AgentError::Io(e)),
        }
    }
    Ok(())
}

fn read_exact_deadline(
    stream: &mut UnixStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> Result<(), AgentError> {
    while !buf.is_empty() {
        let rem = remaining(deadline)?;
        stream.set_read_timeout(Some(rem)).map_err(AgentError::Io)?;
        match stream.read(buf) {
            Ok(0) => {
                return Err(AgentError::Io(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "SSH agent closed socket before completing frame",
                )));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if is_timeout(&e) => return Err(AgentError::TimedOut),
            Err(e) => return Err(AgentError::Io(e)),
        }
    }
    Ok(())
}

fn read_frame_deadline(
    stream: &mut UnixStream,
    limits: Limits,
    deadline: Instant,
) -> Result<Vec<u8>, AgentError> {
    let mut header = [0u8; 4];
    read_exact_deadline(stream, &mut header, deadline)?;
    let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| AgentError::InvalidFrame)?;
    if len == 0 {
        return Err(AgentError::InvalidFrame);
    }
    if len > limits.max_message_bytes {
        return Err(AgentError::MessageTooLarge {
            len,
            limit: limits.max_message_bytes,
        });
    }
    let mut body = vec![0u8; len];
    read_exact_deadline(stream, &mut body, deadline)?;
    Ok(body)
}

mod codec {
    use super::*;
    use crate::keys::wire::{Reader, Writer};

    // RFC 9987 §8 message numbers, kept local to the agent protocol.
    pub(super) const AGENT_FAILURE: u8 = 5;
    pub(super) const AGENTC_REQUEST_IDENTITIES: u8 = 11;
    pub(super) const AGENT_IDENTITIES_ANSWER: u8 = 12;
    pub(super) const AGENTC_SIGN_REQUEST: u8 = 13;
    pub(super) const AGENT_SIGN_RESPONSE: u8 = 14;

    pub(super) fn encode_request_identities() -> [u8; 5] {
        [0, 0, 0, 1, AGENTC_REQUEST_IDENTITIES]
    }

    pub(super) fn encode_sign_request(
        key_blob: &[u8],
        data: &[u8],
        flags: u32,
        limits: Limits,
    ) -> Result<Vec<u8>, AgentError> {
        let body_len = 1usize
            .checked_add(4)
            .and_then(|n| n.checked_add(key_blob.len()))
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(data.len()))
            .and_then(|n| n.checked_add(4))
            .ok_or(AgentError::MessageTooLarge {
                len: usize::MAX,
                limit: limits.max_message_bytes,
            })?;
        if body_len > limits.max_message_bytes {
            return Err(AgentError::MessageTooLarge {
                len: body_len,
                limit: limits.max_message_bytes,
            });
        }
        let body_len_u32 = u32::try_from(body_len).map_err(|_| AgentError::MessageTooLarge {
            len: body_len,
            limit: limits.max_message_bytes,
        })?;
        let frame_len = 4usize
            .checked_add(body_len)
            .ok_or(AgentError::MessageTooLarge {
                len: body_len,
                limit: limits.max_message_bytes,
            })?;
        let mut out = vec![0u8; frame_len];
        let mut w = Writer::new(&mut out);
        w.write_u32(body_len_u32)
            .map_err(|_| AgentError::InvalidFrame)?;
        w.write_u8(AGENTC_SIGN_REQUEST)
            .map_err(|_| AgentError::InvalidFrame)?;
        w.write_string(key_blob)
            .map_err(|_| AgentError::InvalidFrame)?;
        w.write_string(data).map_err(|_| AgentError::InvalidFrame)?;
        w.write_u32(flags).map_err(|_| AgentError::InvalidFrame)?;
        debug_assert_eq!(w.position(), frame_len);
        Ok(out)
    }

    fn validate_identity(key_blob: &[u8]) -> Result<Option<SignatureScheme>, AgentError> {
        let parsed = PublicKeyBlob::decode(key_blob).map_err(|_| AgentError::InvalidFrame)?;
        let Some(scheme) = SignatureScheme::from_name(parsed.algorithm).filter(|s| supported(*s))
        else {
            return Ok(None);
        };
        HostKey::from_blob(&parsed).map_err(|_| AgentError::InvalidFrame)?;
        Ok(Some(scheme))
    }

    pub(super) fn decode_identities_answer(
        body: &[u8],
        limits: Limits,
    ) -> Result<IdentityList, AgentError> {
        if body.is_empty() {
            return Err(AgentError::InvalidFrame);
        }
        if body.len() > limits.max_message_bytes {
            return Err(AgentError::MessageTooLarge {
                len: body.len(),
                limit: limits.max_message_bytes,
            });
        }
        let mut r = Reader::new(body);
        let msg_type = r.read_u8().map_err(|_| AgentError::InvalidFrame)?;
        if msg_type == AGENT_FAILURE {
            r.finish().map_err(|_| AgentError::InvalidFrame)?;
            return Err(AgentError::AgentFailure);
        }
        if msg_type != AGENT_IDENTITIES_ANSWER {
            return Err(AgentError::InvalidFrame);
        }
        let count_u32 = r.read_u32().map_err(|_| AgentError::InvalidFrame)?;
        let count = usize::try_from(count_u32).map_err(|_| AgentError::TooManyIdentities {
            count: usize::MAX,
            limit: limits.max_identities,
        })?;
        if count > limits.max_identities {
            return Err(AgentError::TooManyIdentities {
                count,
                limit: limits.max_identities,
            });
        }
        // Every identity pair requires at least two 4-byte string length prefixes.
        let min_bytes = count.checked_mul(8).ok_or(AgentError::InvalidFrame)?;
        if r.remaining().len() < min_bytes {
            return Err(AgentError::InvalidFrame);
        }
        if count == 0 {
            r.finish().map_err(|_| AgentError::InvalidFrame)?;
            return Ok(IdentityList::Empty);
        }

        let mut supported = Vec::with_capacity(count);
        for _ in 0..count {
            let key_blob = r.read_string().map_err(|_| AgentError::InvalidFrame)?;
            let _comment = r.read_string().map_err(|_| AgentError::InvalidFrame)?;
            if let Some(scheme) = validate_identity(key_blob)? {
                // Disjoint strings in the bounded body also bound total retained key bytes.
                supported.push(AgentIdentity {
                    scheme,
                    key_blob: key_blob.into(),
                });
            }
        }
        r.finish().map_err(|_| AgentError::InvalidFrame)?;

        if supported.is_empty() {
            Ok(IdentityList::NoSupportedKeys { total: count })
        } else {
            Ok(IdentityList::Supported {
                identities: supported,
                total: count,
            })
        }
    }

    pub(super) fn decode_sign_response(
        body: &[u8],
        limits: Limits,
    ) -> Result<AgentSignature, AgentError> {
        if body.is_empty() {
            return Err(AgentError::InvalidFrame);
        }
        if body.len() > limits.max_message_bytes {
            return Err(AgentError::MessageTooLarge {
                len: body.len(),
                limit: limits.max_message_bytes,
            });
        }
        let mut r = Reader::new(body);
        let msg_type = r.read_u8().map_err(|_| AgentError::InvalidFrame)?;
        if msg_type == AGENT_FAILURE {
            r.finish().map_err(|_| AgentError::InvalidFrame)?;
            return Err(AgentError::AgentFailure);
        }
        if msg_type != AGENT_SIGN_RESPONSE {
            return Err(AgentError::InvalidFrame);
        }
        let sig_blob = r.read_string().map_err(|_| AgentError::InvalidFrame)?;
        r.finish().map_err(|_| AgentError::InvalidFrame)?;
        Ok(AgentSignature(sig_blob.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::blob::ED25519_BLOB_LEN;
    use crate::keys::composite::Composite;
    use std::os::unix::ffi::OsStringExt as _;

    // Independent Round 9A / 9B fixture values (public key, signing input,
    // and SSH signature blob; no private key or seed).
    const USER_KEY_HEX: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
    const INPUT_HEX: &str = concat!(
        "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b",
        "1c1d1e1f3200000004746573740000000e7373682d636f6e6e656374696f6e00",
        "0000097075626c69636b6579010000000b7373682d6564323535313900000033",
        "0000000b7373682d65643235353139000000202152f8d19b791d24453242e15f",
        "2eab6cb7cffa7b6a5ed30097960e069881db12",
    );
    const SIG_BLOB_HEX: &str = concat!(
        "0000000b7373682d65643235353139000000406a1d75a637bf5ba5f99678fe04",
        "a13c45919bb7b5ea545e8ef70f668a10148dcece5042f799fa109db1023febe6",
        "20a84f158f236c4cece207a9f48d39f3126d03",
    );

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), 2 * N);
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    fn key_blob() -> [u8; ED25519_BLOB_LEN] {
        let mut out = [0u8; ED25519_BLOB_LEN];
        crate::keys::blob::encode_ed25519_blob(&hex(USER_KEY_HEX), &mut out).unwrap();
        out
    }

    fn push_ssh_string(dst: &mut Vec<u8>, bytes: &[u8]) {
        dst.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        dst.extend_from_slice(bytes);
    }

    // Offline framing fixtures only: label, key blob, signing input, signature blob.
    const COMPOSITE_SIZES: [(Composite, usize, usize, usize); 2] = [
        (Composite::MlDsa44Ed25519, 1371, 2719, 2511),
        (Composite::MlDsa87P384, 2717, 4062, 4757),
    ];

    fn composite_key(scheme: Composite) -> &'static [u8] {
        match scheme {
            Composite::MlDsa44Ed25519 => include_bytes!(
                "../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa44-ed25519.pub"
            ),
            Composite::MlDsa87P384 => include_bytes!(
                "../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa87-p384.pub"
            ),
        }
    }

    #[test]
    fn composite_identity_errors_do_not_assume_ed25519() {
        use crate::client::{IdentitySelectError, select_agent_identity};
        use alloc::string::ToString;
        let key = composite_key(Composite::MlDsa44Ed25519);
        let supported = IdentityList::Supported {
            identities: alloc::vec![AgentIdentity {
                scheme: SignatureScheme::Ed25519,
                key_blob: Box::new(key_blob()),
            }],
            total: 1,
        };
        for (list, expected, text) in [
            (
                IdentityList::Empty,
                IdentitySelectError::EmptyAgent,
                "SSH agent holds no identities",
            ),
            (
                IdentityList::NoSupportedKeys { total: 2 },
                IdentitySelectError::NoSupportedIdentities { total: 2 },
                "SSH agent holds 2 identities, none of which is a supported user key",
            ),
            (
                supported,
                IdentitySelectError::IdentityNotFound,
                "requested user key is not loaded in the SSH agent",
            ),
        ] {
            let error = select_agent_identity(&list, key).unwrap_err();
            assert_eq!(error, expected);
            assert_eq!(error.to_string(), text);
        }
    }

    #[test]
    fn composite_identities_are_whole_enabled_blobs_only() {
        for (format, len, _, _) in COMPOSITE_SIZES {
            let scheme = format.scheme();
            let key = composite_key(format);
            let mut body = vec![12, 0, 0, 0, 1];
            push_ssh_string(&mut body, key);
            push_ssh_string(&mut body, b"ssh-ed25519");
            let list = codec::decode_identities_answer(&body, DEFAULT_LIMITS).unwrap();
            assert_eq!(list.total(), 1);
            if scheme.is_enabled() {
                let [identity] = list.identities() else {
                    panic!("expected only the composite")
                };
                assert_eq!(identity.scheme(), scheme);
                assert_eq!(identity.key_blob(), key);
                assert_eq!(identity.fingerprint(), Sha256Fingerprint::of_blob(key));
            } else {
                assert!(list.identities().is_empty());
            }
            body[9..9 + len].copy_from_slice(&synthetic_blob(format, len));
            let malformed = codec::decode_identities_answer(&body, DEFAULT_LIMITS);
            if scheme.is_enabled() {
                assert!(matches!(malformed, Err(AgentError::InvalidFrame)));
            } else {
                assert_eq!(
                    malformed.unwrap(),
                    IdentityList::NoSupportedKeys { total: 1 }
                );
            }
        }
    }

    #[test]
    fn composite_sign_dispatches_once_with_exact_blob_input_and_zero_flags() {
        use crate::auth::{Error, Event, PublicKeyAttempt, SessionOrigin, SignerReply};
        use crate::keys::provider::{ProviderRejected, ProviderRequest};
        struct Verifier(SignatureScheme);
        impl crate::keys::SignatureProvider for Verifier {
            fn supports(&self, scheme: SignatureScheme) -> bool {
                scheme == self.0
            }
            fn verify(&self, _: &[u8], _: &ProviderRequest<'_>) -> Result<(), ProviderRejected> {
                panic!("agent must not verify or retry")
            }
        }
        for (format, _, _, _) in COMPOSITE_SIZES {
            let scheme = format.scheme();
            if !scheme.is_enabled() {
                continue;
            }
            let key = composite_key(format);
            let mut attempt = PublicKeyAttempt::new_composite(
                SessionOrigin::TcpExchangeHash,
                b"sid",
                "user",
                key,
                scheme,
                Box::new(Verifier(scheme)),
            )
            .unwrap();
            let mut query = vec![0; attempt.output_len().unwrap()];
            attempt.poll_output(&mut query).unwrap().unwrap();
            let mut ok = vec![60];
            push_ssh_string(&mut ok, scheme.name());
            push_ssh_string(&mut ok, key);
            let Event::Sign(request) = attempt.receive(&ok).unwrap() else {
                panic!("expected signer request")
            };
            let mut expected = vec![13];
            push_ssh_string(&mut expected, key);
            push_ssh_string(&mut expected, request.input());
            expected.extend_from_slice(&0u32.to_be_bytes());
            let (client, mut peer) = UnixStream::pair().unwrap();
            let mut agent = UnixAgent::with_limits(
                client,
                Limits {
                    max_message_bytes: expected.len() - 1,
                    ..DEFAULT_LIMITS
                },
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            assert!(
                matches!(agent.sign(&request, deadline), Err(AgentError::MessageTooLarge { len, .. }) if len == expected.len())
            );
            agent.limits = DEFAULT_LIMITS;
            peer.write_all(&[0, 0, 0, 1, 5]).unwrap();
            assert!(matches!(
                agent.sign(&request, deadline),
                Err(AgentError::AgentFailure)
            ));
            drop(agent);
            let mut frames = Vec::new();
            peer.read_to_end(&mut frames).unwrap();
            let mut only_frame = Vec::new();
            push_ssh_string(&mut only_frame, &expected);
            assert_eq!(frames, only_frame);

            // A separate agent returning a standalone Ed25519 proof cannot
            // satisfy the composite request, even with valid agent framing.
            let (client, mut peer) = UnixStream::pair().unwrap();
            let mut agent = UnixAgent::from_stream(client);
            let ed = hex::<83>(SIG_BLOB_HEX);
            let mut body = vec![14];
            push_ssh_string(&mut body, &ed);
            let mut reply = Vec::new();
            push_ssh_string(&mut reply, &body);
            peer.write_all(&reply).unwrap();
            let signature = agent.sign(&request, deadline).unwrap();
            assert_eq!(signature.as_bytes(), ed);
            assert_eq!(
                attempt.complete_signing(request, SignerReply::Signature(signature.as_bytes())),
                Err(Error::MalformedSignature)
            );
            assert!(attempt.is_finished());
            assert_eq!(attempt.output_len(), None);
        }
    }

    fn synthetic_blob(scheme: Composite, len: usize) -> Vec<u8> {
        let mut blob = Vec::new();
        push_ssh_string(&mut blob, scheme.name());
        blob.resize(len, 0xa5);
        blob
    }

    fn unknown_blob(scheme: Composite, len: usize) -> Vec<u8> {
        let mut blob = synthetic_blob(scheme, len);
        blob[4] = b'x';
        blob
    }

    #[test]
    fn large_identities_are_skipped_only_when_fully_framed() {
        for (scheme, key_len, _, _) in COMPOSITE_SIZES {
            let large = unknown_blob(scheme, key_len);
            let mut body = vec![12, 0, 0, 0, 1];
            push_ssh_string(&mut body, &large);
            push_ssh_string(&mut body, b"ignored");
            assert_eq!(
                codec::decode_identities_answer(&body, DEFAULT_LIMITS).unwrap(),
                IdentityList::NoSupportedKeys { total: 1 }
            );

            body[4] = 3;
            let ed = key_blob();
            push_ssh_string(&mut body, &ed);
            push_ssh_string(&mut body, b"");
            push_ssh_string(&mut body, &large);
            let key_end = body.len();
            push_ssh_string(&mut body, b"ignored");
            for end in [key_end - 1, key_end + 3, body.len() - 1] {
                assert!(matches!(
                    codec::decode_identities_answer(&body[..end], DEFAULT_LIMITS),
                    Err(AgentError::InvalidFrame)
                ));
            }
            let list = codec::decode_identities_answer(&body, DEFAULT_LIMITS).unwrap();
            assert_eq!(list.total(), 3);
            assert_eq!(list.identities().len(), 1);
            let identity = &list.identities()[0];
            assert_eq!(identity.scheme(), SignatureScheme::Ed25519);
            assert_eq!(identity.key_blob(), ed);
            assert_eq!(identity.fingerprint(), Sha256Fingerprint::of_blob(&ed));
        }
    }

    #[test]
    fn identity_limits_include_skipped_keys_and_comments() {
        for (scheme, key_len, _, _) in COMPOSITE_SIZES {
            let key = unknown_blob(scheme, key_len);
            let count = (MAX_MESSAGE_BYTES - 5) / (key_len + 8);
            assert!(count < MAX_IDENTITIES);
            let mut body = vec![12];
            body.extend_from_slice(&u32::try_from(count).unwrap().to_be_bytes());
            for _ in 1..count {
                push_ssh_string(&mut body, &key);
                push_ssh_string(&mut body, b"");
            }
            push_ssh_string(&mut body, &key);
            let comment_start = body.len();
            let padding = MAX_MESSAGE_BYTES - comment_start - 4;
            push_ssh_string(&mut body, &vec![0; padding]);
            assert_eq!(
                codec::decode_identities_answer(&body, DEFAULT_LIMITS).unwrap(),
                IdentityList::NoSupportedKeys { total: count }
            );
            body.truncate(comment_start);
            push_ssh_string(&mut body, &vec![0; padding + 1]);
            assert!(matches!(
                codec::decode_identities_answer(&body, DEFAULT_LIMITS),
                Err(AgentError::MessageTooLarge {
                    len: 262145,
                    limit: 262144
                })
            ));
        }

        let mut body = vec![12, 0, 0, 1, 0];
        for _ in 0..256 {
            push_ssh_string(&mut body, b"\0\0\0\x07ssh-rsa");
            push_ssh_string(&mut body, b"");
        }
        assert_eq!(
            codec::decode_identities_answer(&body, DEFAULT_LIMITS).unwrap(),
            IdentityList::NoSupportedKeys { total: 256 }
        );
        body[4] = 1;
        assert!(matches!(
            codec::decode_identities_answer(&body, DEFAULT_LIMITS),
            Err(AgentError::TooManyIdentities {
                count: 257,
                limit: 256
            })
        ));
    }

    #[test]
    fn large_sign_requests_and_replies_preserve_opaque_strings() {
        for (scheme, key_len, input_len, sig_len) in COMPOSITE_SIZES {
            let key = synthetic_blob(scheme, key_len);
            let input = vec![0x5a; input_len];
            let request_len = 13 + key_len + input_len;
            let mut expected = u32::try_from(request_len).unwrap().to_be_bytes().to_vec();
            expected.push(13);
            push_ssh_string(&mut expected, &key);
            push_ssh_string(&mut expected, &input);
            expected.extend_from_slice(&0u32.to_be_bytes());
            let limits = Limits {
                max_message_bytes: request_len,
                ..DEFAULT_LIMITS
            };
            let frame = codec::encode_sign_request(&key, &input, 0, limits).unwrap();
            assert_eq!(frame.len(), request_len + 4);
            assert!(frame == expected);
            let short = Limits {
                max_message_bytes: request_len - 1,
                ..DEFAULT_LIMITS
            };
            assert!(matches!(
                codec::encode_sign_request(&key, &input, 0, short),
                Err(AgentError::MessageTooLarge { len, .. }) if len == request_len
            ));

            let sig = synthetic_blob(scheme, sig_len);
            let mut reply = vec![14];
            push_ssh_string(&mut reply, &sig);
            assert_eq!(reply.len(), 5 + sig_len);
            let decoded = codec::decode_sign_response(&reply, DEFAULT_LIMITS).unwrap();
            assert!(decoded.as_bytes() == sig);
            let short = Limits {
                max_message_bytes: reply.len() - 1,
                ..DEFAULT_LIMITS
            };
            assert!(matches!(
                codec::decode_sign_response(&reply, short),
                Err(AgentError::MessageTooLarge { len, .. }) if len == reply.len()
            ));
            for end in [4, reply.len() - 1] {
                assert!(matches!(
                    codec::decode_sign_response(&reply[..end], DEFAULT_LIMITS),
                    Err(AgentError::InvalidFrame)
                ));
            }
            reply.push(0);
            assert!(matches!(
                codec::decode_sign_response(&reply, DEFAULT_LIMITS),
                Err(AgentError::InvalidFrame)
            ));
        }
    }

    #[test]
    fn codec_matches_independent_framing_fixtures() {
        // Identity request: 00 00 00 01 0b (5 bytes).
        let list_req = codec::encode_request_identities();
        assert_eq!(list_req, [0x00, 0x00, 0x00, 0x01, 0x0b]);

        // One Ed25519 identity, empty comment: 00 00 00 40 0c (68 bytes).
        let key = key_blob();
        let mut list_frame = Vec::new();
        list_frame.extend_from_slice(&64u32.to_be_bytes());
        list_frame.push(0x0c);
        list_frame.extend_from_slice(&1u32.to_be_bytes());
        push_ssh_string(&mut list_frame, &key);
        push_ssh_string(&mut list_frame, b"");
        assert_eq!(list_frame.len(), 68);
        assert_eq!(&list_frame[..5], &[0x00, 0x00, 0x00, 0x40, 0x0c]);
        let decoded = codec::decode_identities_answer(&list_frame[4..], DEFAULT_LIMITS).unwrap();
        assert_eq!(decoded.total(), 1);
        assert_eq!(decoded.identities().len(), 1);
        assert_eq!(decoded.identities()[0].key_blob(), &key);

        // Signing request: 00 00 00 d3 0d (215 bytes).
        let input = hex::<147>(INPUT_HEX);
        let sign_req = codec::encode_sign_request(&key, &input, 0, DEFAULT_LIMITS).unwrap();
        let mut expected_sign = Vec::new();
        expected_sign.extend_from_slice(&0xd3u32.to_be_bytes());
        expected_sign.push(0x0d);
        push_ssh_string(&mut expected_sign, &key);
        push_ssh_string(&mut expected_sign, &input);
        expected_sign.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(expected_sign.len(), 215);
        assert_eq!(&expected_sign[..5], &[0x00, 0x00, 0x00, 0xd3, 0x0d]);
        assert!(sign_req == expected_sign, "sign request framing differs");

        // Signing reply: 00 00 00 58 0e (92 bytes).
        let sig_blob = hex::<83>(SIG_BLOB_HEX);
        let mut sig_frame = Vec::new();
        sig_frame.extend_from_slice(&0x58u32.to_be_bytes());
        sig_frame.push(0x0e);
        push_ssh_string(&mut sig_frame, &sig_blob);
        assert_eq!(sig_frame.len(), 92);
        assert_eq!(&sig_frame[..5], &[0x00, 0x00, 0x00, 0x58, 0x0e]);
        let decoded_sig = codec::decode_sign_response(&sig_frame[4..], DEFAULT_LIMITS).unwrap();
        assert!(decoded_sig.as_bytes() == sig_blob, "signature blob differs");
        assert_eq!(
            std::format!("{decoded_sig:?}"),
            "AgentSignature([83 bytes])"
        );

        // Generic failure: 00 00 00 01 05 (5 bytes).
        let failure_frame = [0x00, 0x00, 0x00, 0x01, 0x05];
        assert!(matches!(
            codec::decode_identities_answer(&failure_frame[4..], DEFAULT_LIMITS),
            Err(AgentError::AgentFailure)
        ));
        assert!(matches!(
            codec::decode_sign_response(&failure_frame[4..], DEFAULT_LIMITS),
            Err(AgentError::AgentFailure)
        ));
    }

    #[test]
    fn identity_list_distinguishes_empty_unsupported_mixed_and_malformed() {
        let key = key_blob();
        // Empty list.
        assert_eq!(
            codec::decode_identities_answer(&[12, 0, 0, 0, 0], DEFAULT_LIMITS).unwrap(),
            IdentityList::Empty
        );

        // Unsupported key only (well-framed unknown format + comment).
        let mut unsupported_key = Vec::new();
        push_ssh_string(&mut unsupported_key, b"ssh-rsa");
        push_ssh_string(&mut unsupported_key, b"\x01\x00\x01");
        let mut body = vec![12, 0, 0, 0, 1];
        push_ssh_string(&mut body, &unsupported_key);
        push_ssh_string(&mut body, b"untrusted comment \x1b[31m");
        assert_eq!(
            codec::decode_identities_answer(&body, DEFAULT_LIMITS).unwrap(),
            IdentityList::NoSupportedKeys { total: 1 }
        );

        // Mixed list: unsupported key followed by valid Ed25519 preserves order
        // and yields the later Ed25519 key without retaining comments.
        let mut mixed = vec![12, 0, 0, 0, 2];
        push_ssh_string(&mut mixed, &unsupported_key);
        push_ssh_string(&mut mixed, b"skip-me-secret-comment");
        push_ssh_string(&mut mixed, &key);
        push_ssh_string(&mut mixed, b"ed25519-secret-comment");
        let list = codec::decode_identities_answer(&mixed, DEFAULT_LIMITS).unwrap();
        assert_eq!(list.total(), 2);
        assert_eq!(list.identities().len(), 1);
        assert_eq!(list.identities()[0].key_blob(), &key);
        let dbg = std::format!("{list:?}");
        assert!(!dbg.contains("secret-comment"));

        // Malformed supported Ed25519 entry is rejected.
        let mut bad_ed = Vec::new();
        push_ssh_string(&mut bad_ed, b"ssh-ed25519");
        push_ssh_string(&mut bad_ed, &[0u8; 31]);
        let mut bad_body = vec![12, 0, 0, 0, 1];
        push_ssh_string(&mut bad_body, &bad_ed);
        push_ssh_string(&mut bad_body, b"");
        assert!(matches!(
            codec::decode_identities_answer(&bad_body, DEFAULT_LIMITS),
            Err(AgentError::InvalidFrame)
        ));

        // Count/size limits, truncated pair check, wrong type, trailing bytes.
        let tiny = Limits {
            max_message_bytes: 64,
            max_identities: 1,
        };
        assert!(matches!(
            codec::decode_identities_answer(
                &mixed,
                Limits {
                    max_message_bytes: 512,
                    max_identities: 1
                }
            ),
            Err(AgentError::TooManyIdentities { count: 2, limit: 1 })
        ));
        assert!(matches!(
            codec::decode_identities_answer(&mixed, tiny),
            Err(AgentError::MessageTooLarge { limit: 64, .. })
        ));
        // Declared count=1 with fewer than 8 remaining bytes rejected up front.
        assert!(matches!(
            codec::decode_identities_answer(&[12, 0, 0, 0, 1, 0, 0, 0], DEFAULT_LIMITS),
            Err(AgentError::InvalidFrame)
        ));
        // Trailing bytes on failure, identity list, and sign response.
        assert!(matches!(
            codec::decode_identities_answer(&[5, 0], DEFAULT_LIMITS),
            Err(AgentError::InvalidFrame)
        ));
        assert!(matches!(
            codec::decode_identities_answer(&[12, 0, 0, 0, 0, 0], DEFAULT_LIMITS),
            Err(AgentError::InvalidFrame)
        ));
        assert!(matches!(
            codec::decode_identities_answer(&[14, 0, 0, 0, 0], DEFAULT_LIMITS),
            Err(AgentError::InvalidFrame)
        ));
        assert!(matches!(
            codec::decode_sign_response(&[14, 0, 0, 0, 1, b'x', 0], DEFAULT_LIMITS),
            Err(AgentError::InvalidFrame)
        ));
        assert!(matches!(
            codec::decode_sign_response(&[12, 0, 0, 0, 0], DEFAULT_LIMITS),
            Err(AgentError::InvalidFrame)
        ));
        // Outgoing sign request exceeding body limit is rejected before alloc.
        assert!(matches!(
            codec::encode_sign_request(&key, &[0u8; 32], 0, tiny),
            Err(AgentError::MessageTooLarge { limit: 64, .. })
        ));
    }

    #[test]
    fn discovery_never_consults_env_for_disabled_or_explicit_and_handles_native_paths() {
        let panic_env =
            |_: &OsStr| -> Option<OsString> { panic!("environment must not be consulted") };
        assert!(matches!(
            AgentSource::Disabled.resolve_with(panic_env),
            Err(AgentError::Disabled)
        ));
        assert!(matches!(
            AgentSource::SocketPath(PathBuf::from("/tmp/explicit.sock")).resolve_with(panic_env),
            Ok(p) if p == std::path::Path::new("/tmp/explicit.sock")
        ));
        assert!(matches!(
            AgentSource::SocketPath(PathBuf::new()).resolve_with(panic_env),
            Err(AgentError::MissingSocket)
        ));

        // Environment mode: missing, empty, UTF-8, and non-UTF-8 native paths.
        assert!(matches!(
            AgentSource::Environment.resolve_with(|name| {
                assert_eq!(name, OsStr::new(ENV_AUTH_SOCK));
                None
            }),
            Err(AgentError::MissingSocket)
        ));
        assert!(matches!(
            AgentSource::Environment.resolve_with(|_| Some(OsString::new())),
            Err(AgentError::MissingSocket)
        ));
        let non_utf8 = OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xff, b'a']);
        assert_eq!(
            AgentSource::Environment
                .resolve_with(|_| Some(non_utf8.clone()))
                .unwrap(),
            PathBuf::from(non_utf8)
        );
    }

    #[test]
    fn socket_transport_handles_fragmentation_zero_len_oversize_eof_and_timeout() {
        // Fragmented header and body on a real UnixStream::pair().
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let mut req = [0u8; 5];
            server_sock.read_exact(&mut req).unwrap();
            assert_eq!(req, [0, 0, 0, 1, 11]);
            let reply = [0, 0, 0, 5, 12, 0, 0, 0, 0];
            for byte in reply {
                server_sock.write_all(&[byte]).unwrap();
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        let mut agent = UnixAgent::from_stream(client_sock);
        let list = agent
            .list_identities(Instant::now() + Duration::from_secs(2))
            .unwrap();
        assert_eq!(list, IdentityList::Empty);
        peer.join().unwrap();

        // Zero-length frame discards stream.
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        server_sock.write_all(&0u32.to_be_bytes()).unwrap();
        let mut agent = UnixAgent::from_stream(client_sock);
        assert!(matches!(
            agent.list_identities(Instant::now() + Duration::from_secs(1)),
            Err(AgentError::InvalidFrame)
        ));
        assert!(matches!(
            agent.list_identities(Instant::now() + Duration::from_secs(1)),
            Err(AgentError::Disconnected)
        ));

        // Oversize header rejected before reading body, and stream discarded.
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        server_sock.write_all(&65u32.to_be_bytes()).unwrap();
        let mut agent = UnixAgent::with_limits(
            client_sock,
            Limits {
                max_message_bytes: 64,
                max_identities: 4,
            },
        );
        assert!(matches!(
            agent.list_identities(Instant::now() + Duration::from_secs(1)),
            Err(AgentError::MessageTooLarge { len: 65, limit: 64 })
        ));
        assert!(matches!(
            agent.list_identities(Instant::now() + Duration::from_secs(1)),
            Err(AgentError::Disconnected)
        ));

        // EOF mid-body returns Io(UnexpectedEof) and discards stream.
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        server_sock.write_all(&[0, 0, 0, 5, 12, 0]).unwrap();
        server_sock.shutdown(std::net::Shutdown::Write).unwrap();
        let mut agent = UnixAgent::from_stream(client_sock);
        let err = agent
            .list_identities(Instant::now() + Duration::from_secs(1))
            .unwrap_err();
        assert!(
            matches!(err, AgentError::Io(ref e) if e.kind() == ErrorKind::UnexpectedEof),
            "expected UnexpectedEof, got {err:?}"
        );
        assert!(matches!(
            agent.list_identities(Instant::now() + Duration::from_secs(1)),
            Err(AgentError::Disconnected)
        ));

        // Stalled peer hits deadline and discards stream so a late reply cannot
        // satisfy a subsequent call.
        let (client_sock, mut server_sock) = UnixStream::pair().unwrap();
        let mut agent = UnixAgent::from_stream(client_sock);
        assert!(matches!(
            agent.list_identities(Instant::now() + Duration::from_millis(40)),
            Err(AgentError::TimedOut)
        ));
        // Even if the peer writes a valid reply later, the stream is gone.
        let _ = server_sock.write_all(&[0, 0, 0, 5, 12, 0, 0, 0, 0]);
        assert!(matches!(
            agent.list_identities(Instant::now() + Duration::from_secs(1)),
            Err(AgentError::Disconnected)
        ));
    }
}
