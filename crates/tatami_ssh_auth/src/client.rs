use alloc::boxed::Box;
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Shared;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc as Shared;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::keys::blob::{ED25519_BLOB_LEN, ED25519_SIGNATURE_BLOB_LEN};
use crate::keys::{
    Ed25519PublicKey, Ed25519Signature, PublicKeyBlob, SignatureBlob, SignatureScheme,
};
use crate::wire::userauth::{Banner, Failure, PublicKeyOk, PublicKeyRequest, Success};
use crate::wire::{EncodeError, MessageError, Writer, algorithms, msg};

/// Local limit on the original session identifier, in octets (not a hash size).
pub const MAX_SESSION_ID_LEN: usize = 1024;
/// Local limit on the UTF-8 user name, in octets.
pub const MAX_USERNAME_LEN: usize = 256;
/// A buffer this large holds either outgoing Ed25519 payload, without framing.
pub const MAX_REQUEST_LEN: usize = 512;
/// Local limit on a complete reply, including banner text and language tag.
pub const MAX_REPLY_LEN: usize = 32 * 1024;

/// Where the driver obtained this connection's session identifier.
/// This metadata is not part of the signed bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionOrigin {
    /// First SSH exchange hash, not the hash of a later rekey (RFC 4253 §7.2).
    TcpExchangeHash,
}

/// Outcome of processing one server payload. Borrowed fields refer only to
/// the supplied payload, so the driver can keep servicing the transport.
pub enum Event<'a> {
    /// Untrusted bytes. Filter before display; the attempt has not advanced.
    Banner(Banner<'a>),
    /// The server echoed the query. Pass this request to the selected signer.
    Sign(SigningRequest),
    /// Query or signed request rejected. No automatic retry.
    Rejected(Failure<'a>),
    /// The signature was accepted but more authentication is required.
    FurtherAuthentication(Failure<'a>),
    /// The server confirmed the signed request with `USERAUTH_SUCCESS`.
    Authenticated,
}

/// Result supplied by the application for one [`SigningRequest`].
pub enum SignerReply<'a> {
    /// Complete SSH signature blob, not a raw 64-byte signature.
    Signature(&'a [u8]),
    /// The signer or user refused permission.
    Declined,
    /// The signer could not complete the operation.
    Failed,
}

/// Failures of a single public-key attempt. Peer rejection is an [`Event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Empty or oversized session identifier.
    InvalidSessionId,
    /// User name exceeds [`MAX_USERNAME_LEN`].
    UsernameTooLong,
    /// Not a valid SSH Ed25519 public-key blob.
    InvalidUserKey,
    /// Failed to construct the bounded signing input.
    Encoding(EncodeError),
    /// Peer payload exceeds [`MAX_REPLY_LEN`].
    ReplyTooLong,
    /// A reply failed wire decoding.
    MalformedReply(MessageError),
    /// Message not allowed at this point in the exchange.
    UnexpectedMessage(u8),
    /// The acknowledgement changed the algorithm or key blob.
    MismatchedKey,
    /// No matching signing request is outstanding.
    StaleSigningRequest,
    /// The signer declined this request.
    SignerDeclined,
    /// The signer reported a failure.
    SignerFailed,
    /// Not a complete `ssh-ed25519` SSH signature blob.
    MalformedSignature,
    /// The signature did not verify for this key and input.
    InvalidSignature,
    /// The attempt already ended, including by cancellation.
    Finished,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSessionId => "invalid session identifier length",
            Self::UsernameTooLong => "user name too long",
            Self::InvalidUserKey => "invalid Ed25519 user key",
            Self::Encoding(e) => return write!(f, "cannot encode signing input: {e}"),
            Self::ReplyTooLong => "authentication reply too long",
            Self::MalformedReply(e) => return write!(f, "malformed authentication reply: {e}"),
            Self::UnexpectedMessage(n) => {
                return write!(f, "unexpected authentication message {n}");
            }
            Self::MismatchedKey => "public-key acknowledgement does not match query",
            Self::StaleSigningRequest => "no matching signing request",
            Self::SignerDeclined => "signer declined",
            Self::SignerFailed => "signer failed",
            Self::MalformedSignature => "malformed Ed25519 signature blob",
            Self::InvalidSignature => "invalid Ed25519 signature",
            Self::Finished => "authentication attempt already finished",
        })
    }
}

impl core::error::Error for Error {}

struct SigningData {
    origin: SessionOrigin,
    key_blob: [u8; ED25519_BLOB_LEN],
    input: Vec<u8>,
}

/// Single-use, immutable signing request. It owns a share of the input, not
/// a borrow of the attempt. Do not log the input or the returned signature.
pub struct SigningRequest(Shared<SigningData>);

impl SigningRequest {
    /// Origin of the identifier at the start of the input.
    #[must_use]
    pub fn origin(&self) -> SessionOrigin {
        self.0.origin
    }

    /// Complete SSH public-key blob identifying the user's key.
    #[must_use]
    pub fn key_blob(&self) -> &[u8] {
        &self.0.key_blob
    }

    /// Requested signature scheme.
    #[must_use]
    pub fn scheme(&self) -> SignatureScheme {
        SignatureScheme::Ed25519
    }

    /// Exact RFC 4252 §7 signing bytes, including `string(session_id)`.
    /// Sign these bytes directly, without adding framing or a digest.
    #[must_use]
    pub fn input(&self) -> &[u8] {
        &self.0.input
    }
}

enum Phase {
    QueryReady,
    AwaitQueryReply,
    Signing,
    SignedReady([u8; ED25519_SIGNATURE_BLOB_LEN]),
    AwaitSignedReply,
    Authenticated,
    Finished,
}

/// One caller-driven Ed25519 `publickey` attempt for `ssh-connection`.
/// The caller must provide a protected, host-verified connection on which
/// `ssh-userauth` has been accepted. Service acceptance is not login.
pub struct PublicKeyAttempt {
    username: Box<str>,
    key: Ed25519PublicKey,
    data: Shared<SigningData>,
    phase: Phase,
}

fn request<'a>(username: &'a str, key_blob: &'a [u8]) -> PublicKeyRequest<'a> {
    PublicKeyRequest {
        username: username.as_bytes(),
        service: algorithms::SSH_CONNECTION,
        algorithm: SignatureScheme::Ed25519.name(),
        key_blob,
    }
}

impl PublicKeyAttempt {
    /// Prepare an unsigned query. Supply the original identifier of this
    /// connection (1..=[`MAX_SESSION_ID_LEN`] octets) and a complete SSH
    /// **user** key blob. No borrow of the transport survives construction.
    pub fn new(
        origin: SessionOrigin,
        session_id: &[u8],
        username: &str,
        key_blob: &[u8],
    ) -> Result<Self, Error> {
        if session_id.is_empty() || session_id.len() > MAX_SESSION_ID_LEN {
            return Err(Error::InvalidSessionId);
        }
        if username.len() > MAX_USERNAME_LEN {
            return Err(Error::UsernameTooLong);
        }
        let key_blob: [u8; ED25519_BLOB_LEN] =
            key_blob.try_into().map_err(|_| Error::InvalidUserKey)?;
        let blob = PublicKeyBlob::decode(&key_blob).map_err(|_| Error::InvalidUserKey)?;
        let key = Ed25519PublicKey::from_blob(&blob).map_err(|_| Error::InvalidUserKey)?;

        let mut input = vec![0; 4 + session_id.len() + MAX_REQUEST_LEN];
        let mut w = Writer::new(&mut input);
        w.write_string(session_id).map_err(Error::Encoding)?;
        request(username, &key_blob)
            .write_signed_prefix(&mut w)
            .map_err(Error::Encoding)?;
        let len = w.position();
        input.truncate(len);
        Ok(Self {
            username: username.into(),
            key,
            data: Shared::new(SigningData {
                origin,
                key_blob,
                input,
            }),
            phase: Phase::QueryReady,
        })
    }

    /// Returns `Some(n)` exactly once per ready request. This hands `out[..n]`
    /// to the driver for ordered transmission; queue it before taking a reply.
    /// On error discard the buffer contents and retry with more space. `None`
    /// means no payload is ready, including during signing and after completion.
    pub fn poll_output(&mut self, out: &mut [u8]) -> Result<Option<usize>, EncodeError> {
        let request = request(&self.username, &self.data.key_blob);
        let (len, next) = match &self.phase {
            Phase::QueryReady => (request.encode(out, None)?, Phase::AwaitQueryReply),
            Phase::SignedReady(blob) => (request.encode(out, Some(blob))?, Phase::AwaitSignedReply),
            _ => return Ok(None),
        };
        self.phase = next;
        Ok(Some(len))
    }

    /// Process one complete userauth payload, not a transport packet. A
    /// malformed or out-of-order reply terminates the attempt. Banners may
    /// interleave at any point before completion, including during signing.
    pub fn receive<'a>(&mut self, payload: &'a [u8]) -> Result<Event<'a>, Error> {
        if self.is_finished() {
            return Err(Error::Finished);
        }
        let event = self.process(payload);
        if event.is_err() {
            self.phase = Phase::Finished;
        }
        event
    }

    fn process<'a>(&mut self, payload: &'a [u8]) -> Result<Event<'a>, Error> {
        if payload.len() > MAX_REPLY_LEN {
            return Err(Error::ReplyTooLong);
        }
        match (&self.phase, payload.first().copied()) {
            (_, None) => Err(Error::MalformedReply(MessageError::Empty)),
            (_, Some(msg::USERAUTH_BANNER)) => {
                let banner = Banner::decode(payload).map_err(Error::MalformedReply)?;
                Ok(Event::Banner(banner))
            }
            (Phase::AwaitQueryReply, Some(msg::USERAUTH_PK_OK)) => {
                let ok = PublicKeyOk::decode(payload).map_err(Error::MalformedReply)?;
                if ok.algorithm != SignatureScheme::Ed25519.name()
                    || ok.key_blob != self.data.key_blob
                {
                    return Err(Error::MismatchedKey);
                }
                self.phase = Phase::Signing;
                Ok(Event::Sign(SigningRequest(Shared::clone(&self.data))))
            }
            (Phase::AwaitQueryReply | Phase::AwaitSignedReply, Some(msg::USERAUTH_FAILURE)) => {
                let failure = Failure::decode(payload).map_err(Error::MalformedReply)?;
                let signed = matches!(self.phase, Phase::AwaitSignedReply);
                self.phase = Phase::Finished;
                if signed && failure.partial_success {
                    Ok(Event::FurtherAuthentication(failure))
                } else {
                    Ok(Event::Rejected(failure))
                }
            }
            (Phase::AwaitSignedReply, Some(msg::USERAUTH_SUCCESS)) => {
                Success::decode(payload).map_err(Error::MalformedReply)?;
                self.phase = Phase::Authenticated;
                Ok(Event::Authenticated)
            }
            (_, Some(n)) => Err(Error::UnexpectedMessage(n)),
        }
    }

    /// Consume the outstanding handle. Only a verified SSH signature makes
    /// the signed request ready. Decline, signer failure and bad signatures
    /// end this attempt. A stale or unrelated handle has no effect.
    pub fn complete_signing(
        &mut self,
        request: SigningRequest,
        reply: SignerReply<'_>,
    ) -> Result<(), Error> {
        // Equal bytes are not sufficient: two attempts can use the same
        // connection, user and key. Only this attempt issued this handle.
        if !matches!(self.phase, Phase::Signing) || !Shared::ptr_eq(&self.data, &request.0) {
            return Err(Error::StaleSigningRequest);
        }
        self.phase = Phase::Finished;
        let bytes = match reply {
            SignerReply::Declined => return Err(Error::SignerDeclined),
            SignerReply::Failed => return Err(Error::SignerFailed),
            SignerReply::Signature(bytes) => bytes,
        };
        let bytes: &[u8; ED25519_SIGNATURE_BLOB_LEN] =
            bytes.try_into().map_err(|_| Error::MalformedSignature)?;
        let blob = SignatureBlob::decode(bytes).map_err(|_| Error::MalformedSignature)?;
        let signature =
            Ed25519Signature::from_blob(&blob).map_err(|_| Error::MalformedSignature)?;
        self.key
            .verify(&self.data.input, &signature)
            .map_err(|_| Error::InvalidSignature)?;
        self.phase = Phase::SignedReady(*bytes);
        Ok(())
    }

    /// End an active attempt locally, invalidating any outstanding signer
    /// handle or unsent output. This sends no message and cannot recall bytes
    /// already handed off. The driver owns transport cleanup.
    pub fn cancel(&mut self) -> Result<(), Error> {
        if self.is_finished() {
            return Err(Error::Finished);
        }
        self.phase = Phase::Finished;
        Ok(())
    }

    /// True only after the peer's well-formed success for the signed request.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        matches!(self.phase, Phase::Authenticated)
    }

    /// True for every terminal outcome, including cancellation and failure.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        matches!(self.phase, Phase::Authenticated | Phase::Finished)
    }
}
