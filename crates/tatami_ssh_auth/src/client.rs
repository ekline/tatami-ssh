use alloc::boxed::Box;
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Shared;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc as Shared;
use alloc::vec;

use core::fmt;

use crate::keys::blob::{ED25519_BLOB_LEN, ED25519_SIGNATURE_BLOB_LEN};
use crate::keys::{
    HostKey, SignatureBlob, SignatureProvider, SignatureScheme, VerifyError, composite::Composite,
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
    /// Not a valid SSH user key for the selected scheme.
    InvalidUserKey,
    /// The selected composite is disabled or lacks a capable user verifier.
    ProviderUnavailable,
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
    /// Not a complete SSH signature blob for the selected scheme.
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
            Self::InvalidUserKey => "invalid user key for selected scheme",
            Self::ProviderUnavailable => "user signature verifier unavailable",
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
            Self::MalformedSignature => "malformed SSH signature blob",
            Self::InvalidSignature => "invalid user signature",
            Self::Finished => "authentication attempt already finished",
        })
    }
}

impl core::error::Error for Error {}

struct RequestFormat {
    scheme: SignatureScheme,
    key_len: usize,
    max_signature_len: usize,
}

const ED25519: RequestFormat = RequestFormat {
    scheme: SignatureScheme::Ed25519,
    key_len: ED25519_BLOB_LEN,
    max_signature_len: ED25519_SIGNATURE_BLOB_LEN,
};

struct SigningData {
    origin: SessionOrigin,
    format: RequestFormat,
    input: Box<[u8]>,
    query_len: usize,
}

impl SigningData {
    fn new(
        origin: SessionOrigin,
        session_id: &[u8],
        username: &str,
        format: RequestFormat,
        key_blob: &[u8],
    ) -> Result<Self, Error> {
        if key_blob.len() != format.key_len {
            return Err(Error::InvalidUserKey);
        }
        // Message number, boolean and five SSH strings. TRUE and FALSE
        // occupy the same space, so the query also sizes the signed prefix.
        let overflow = Error::Encoding(EncodeError::LengthOverflow { len: usize::MAX });
        let query_len = [
            username.len(),
            algorithms::SSH_CONNECTION.len(),
            b"publickey".len(),
            format.scheme.name().len(),
            format.key_len,
        ]
        .into_iter()
        .try_fold(2usize, |n, len| n.checked_add(4)?.checked_add(len))
        .ok_or(overflow)?;
        let with_string = |len| {
            query_len
                .checked_add(4)
                .and_then(|n| n.checked_add(len))
                .ok_or(overflow)
        };
        // Prove the bound before storing data. Actual mpint lengths can vary.
        with_string(format.max_signature_len)?;
        let mut input = vec![0; with_string(session_id.len())?].into_boxed_slice();
        let mut w = Writer::new(&mut input);
        w.write_string(session_id).map_err(Error::Encoding)?;
        format
            .request(username, key_blob)
            .write_signed_prefix(&mut w)
            .map_err(Error::Encoding)?;
        debug_assert_eq!(w.position(), input.len());
        Ok(Self {
            origin,
            format,
            input,
            query_len,
        })
    }

    fn key_blob(&self) -> &[u8] {
        // The key is the final string in the immutable signed prefix.
        &self.input[self.input.len() - self.format.key_len..]
    }

    fn output_len(&self, phase: &Phase) -> Option<usize> {
        match phase {
            Phase::QueryReady => Some(self.query_len),
            Phase::SignedReady(blob) => {
                debug_assert!(blob.len() <= self.format.max_signature_len);
                Some(self.query_len + 4 + blob.len())
            }
            _ => None,
        }
    }

    fn poll_output(
        &self,
        username: &str,
        phase: &mut Phase,
        out: &mut [u8],
    ) -> Result<Option<usize>, EncodeError> {
        let request = self.format.request(username, self.key_blob());
        let (len, next) = match phase {
            Phase::QueryReady => (request.encode(out, None)?, Phase::AwaitQueryReply),
            Phase::SignedReady(blob) => (request.encode(out, Some(blob))?, Phase::AwaitSignedReply),
            _ => return Ok(None),
        };
        *phase = next;
        Ok(Some(len))
    }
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
        self.0.key_blob()
    }

    /// Requested signature scheme.
    #[must_use]
    pub fn scheme(&self) -> SignatureScheme {
        self.0.format.scheme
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
    SignedReady(Box<[u8]>),
    AwaitSignedReply,
    Authenticated,
    Finished,
}

/// One caller-driven `publickey` attempt for `ssh-connection`.
/// The caller must provide a protected, host-verified connection on which
/// `ssh-userauth` has been accepted. Service acceptance is not login.
pub struct PublicKeyAttempt {
    username: Box<str>,
    key: HostKey,
    provider: Option<Box<dyn SignatureProvider + Send>>,
    data: Shared<SigningData>,
    phase: Phase,
}

impl RequestFormat {
    fn request<'a>(&self, username: &'a str, key_blob: &'a [u8]) -> PublicKeyRequest<'a> {
        PublicKeyRequest {
            username: username.as_bytes(),
            service: algorithms::SSH_CONNECTION,
            algorithm: self.scheme.name(),
            key_blob,
        }
    }
}

impl PublicKeyAttempt {
    /// Prepare an Ed25519-only query. Supply the original identifier of this
    /// connection (1..=[`MAX_SESSION_ID_LEN`] octets) and a complete SSH
    /// **user** key blob. No borrow of the transport survives construction.
    pub fn new(
        origin: SessionOrigin,
        session_id: &[u8],
        username: &str,
        key_blob: &[u8],
    ) -> Result<Self, Error> {
        Self::prepare(origin, session_id, username, key_blob, ED25519, None)
    }

    /// Prepare a query for exactly one enabled composite user scheme.
    /// The attempt owns its verifier independently of host authentication.
    /// Use [`Self::output_len`] rather than [`MAX_REQUEST_LEN`] for buffers.
    pub fn new_composite(
        origin: SessionOrigin,
        session_id: &[u8],
        username: &str,
        key_blob: &[u8],
        scheme: SignatureScheme,
        provider: Box<dyn SignatureProvider + Send>,
    ) -> Result<Self, Error> {
        // Complete draft-04 blobs, including both possible P-384 mpint sign pads.
        let (key_len, max_signature_len) = match scheme.composite().ok_or(Error::InvalidUserKey)? {
            Composite::MlDsa44Ed25519 => (1371, 2511),
            Composite::MlDsa87P384 => (2717, 4757),
        };
        let format = RequestFormat {
            scheme,
            key_len,
            max_signature_len,
        };
        Self::prepare(
            origin,
            session_id,
            username,
            key_blob,
            format,
            Some(provider),
        )
    }

    fn prepare(
        origin: SessionOrigin,
        session_id: &[u8],
        username: &str,
        key_blob: &[u8],
        format: RequestFormat,
        provider: Option<Box<dyn SignatureProvider + Send>>,
    ) -> Result<Self, Error> {
        if session_id.is_empty() || session_id.len() > MAX_SESSION_ID_LEN {
            return Err(Error::InvalidSessionId);
        }
        if username.len() > MAX_USERNAME_LEN {
            return Err(Error::UsernameTooLong);
        }
        if key_blob.len() != format.key_len {
            return Err(Error::InvalidUserKey);
        }
        if !format.scheme.is_enabled() {
            return Err(Error::ProviderUnavailable);
        }
        let key = HostKey::parse(key_blob).map_err(|_| Error::InvalidUserKey)?;
        if key.key_type() != format.scheme.key_type() {
            return Err(Error::InvalidUserKey);
        }
        if format.scheme.needs_provider()
            && !provider.as_ref().is_some_and(|p| p.supports(format.scheme))
        {
            return Err(Error::ProviderUnavailable);
        }
        let data = SigningData::new(origin, session_id, username, format, key_blob)?;
        Ok(Self {
            username: username.into(),
            key,
            provider,
            data: Shared::new(data),
            phase: Phase::QueryReady,
        })
    }

    /// Exact payload size for the next [`Self::poll_output`], or `None` if
    /// nothing is ready. Does not allocate or advance the attempt.
    #[must_use]
    pub fn output_len(&self) -> Option<usize> {
        self.data.output_len(&self.phase)
    }

    /// Returns `Some(n)` exactly once per ready request. This hands `out[..n]`
    /// to the driver for ordered transmission; queue it before taking a reply.
    /// On error discard the buffer contents and retry with more space. `None`
    /// means no payload is ready, including during signing and after completion.
    pub fn poll_output(&mut self, out: &mut [u8]) -> Result<Option<usize>, EncodeError> {
        self.data.poll_output(&self.username, &mut self.phase, out)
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
                if ok.algorithm != self.data.format.scheme.name()
                    || ok.key_blob != self.data.key_blob()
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
        if bytes.len() > self.data.format.max_signature_len {
            return Err(Error::MalformedSignature);
        }
        let blob = SignatureBlob::decode(bytes).map_err(|_| Error::MalformedSignature)?;
        self.key
            .verify(
                request.scheme(),
                request.input(),
                &blob,
                self.provider
                    .as_deref()
                    .map(|p| p as &dyn SignatureProvider),
            )
            .map_err(|err| match err {
                VerifyError::MalformedSignature(_)
                | VerifyError::UnexpectedSignatureAlgorithm { .. }
                | VerifyError::AlgorithmMismatch { .. } => Error::MalformedSignature,
                VerifyError::ProviderUnavailable { .. } => Error::ProviderUnavailable,
                _ => Error::InvalidSignature,
            })?;
        self.phase = Phase::SignedReady(bytes.into());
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::composite::Composite::{MlDsa44Ed25519, MlDsa87P384};

    #[test]
    fn offline_request_sizes_and_retry() {
        let origin = SessionOrigin::TcpExchangeHash;
        let sid = vec![0x55; MAX_SESSION_ID_LEN];
        let user = "u".repeat(MAX_USERNAME_LEN);
        for (scheme, key_len, signature_len, query, signed, input) in [
            (MlDsa44Ed25519, 1371, 2511, 1691, 4206, 2719),
            (MlDsa87P384, 2717, 4757, 3034, 7795, 4062),
        ] {
            let format = RequestFormat {
                scheme: scheme.scheme(),
                key_len,
                max_signature_len: signature_len,
            };
            let key = vec![0xaa; key_len];
            let signature = vec![0xbb; signature_len];
            assert!(matches!(
                PublicKeyAttempt::new(origin, &sid, &user, &key),
                Err(Error::InvalidUserKey)
            ));
            let data = SigningData::new(origin, &sid, &user, format, &key).unwrap();
            assert_eq!(data.input.len(), input);
            if scheme == MlDsa87P384 {
                let mut phase = Phase::SignedReady(vec![0; 4755].into_boxed_slice());
                assert_eq!(data.output_len(&phase), Some(7793));
                assert_eq!(
                    data.poll_output(&user, &mut phase, &mut vec![0; 7793]),
                    Ok(Some(7793))
                );
            }
            assert!(data.key_blob() == key);
            let mut short = vec![0; input - 1];
            let mut w = Writer::new(&mut short);
            w.write_string(&sid).unwrap();
            assert!(matches!(
                data.format.request(&user, &key).write_signed_prefix(&mut w),
                Err(EncodeError::InsufficientCapacity { .. })
            ));

            for (mut phase, len) in [
                (Phase::QueryReady, query),
                (Phase::SignedReady(signature.as_slice().into()), signed),
            ] {
                let mut buf = vec![0; len];
                assert_eq!(data.output_len(&phase), Some(len));
                assert!(matches!(
                    data.poll_output(&user, &mut phase, &mut buf[..len - 1]),
                    Err(EncodeError::InsufficientCapacity { .. })
                ));
                assert_eq!(data.output_len(&phase), Some(len));
                assert_eq!(data.poll_output(&user, &mut phase, &mut buf), Ok(Some(len)));
                assert_eq!(data.output_len(&phase), None);
                assert_eq!(data.poll_output(&user, &mut phase, &mut buf), Ok(None));
                if len == signed {
                    assert!(data.input[4 + sid.len()..] == buf[..query]);
                    assert!(buf[query + 4..] == signature);
                } else {
                    assert!(buf[query - key_len..] == key);
                }
            }
        }
    }
}
