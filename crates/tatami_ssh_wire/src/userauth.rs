//! Client-side authentication payloads (RFC 4252 §§5–7). The caller selects
//! the method and validates keys, signatures and message ordering. No packet
//! framing or session identifier is part of a request payload.

use crate::message::{expect_message, field, finish};
use crate::{EncodeError, MessageError, NameList, Reader, Writer, msg};

/// `SSH_MSG_USERAUTH_REQUEST` for the `publickey` method (RFC 4252 §7).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKeyRequest<'a> {
    /// User name as UTF-8 bytes.
    pub username: &'a [u8],
    /// Service requested after authentication.
    pub service: &'a [u8],
    /// Public-key algorithm name.
    pub algorithm: &'a [u8],
    /// Complete SSH user public-key blob, without its outer string length.
    pub key_blob: &'a [u8],
}

impl PublicKeyRequest<'_> {
    /// Encodes a query (`None`) or signed request (`Some` with the complete
    /// SSH signature blob). Only use the returned byte count on success.
    pub fn encode(&self, out: &mut [u8], signature: Option<&[u8]>) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        if let Some(blob) = signature {
            self.write_signed_prefix(&mut w)?;
            w.write_string(blob)?;
        } else {
            self.write_prefix(&mut w, false)?;
        }
        Ok(w.position())
    }

    /// Appends the signed request from message number through key blob,
    /// including `TRUE`. For signing, write `string(session_id)` first.
    pub fn write_signed_prefix(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.write_prefix(w, true)
    }

    fn write_prefix(&self, w: &mut Writer<'_>, signed: bool) -> Result<(), EncodeError> {
        w.write_u8(msg::USERAUTH_REQUEST)?;
        w.write_string(self.username)?;
        w.write_string(self.service)?;
        w.write_string(b"publickey")?;
        w.write_bool(signed)?;
        w.write_string(self.algorithm)?;
        w.write_string(self.key_blob)
    }
}

/// `SSH_MSG_USERAUTH_FAILURE` (RFC 4252 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure<'a> {
    /// Methods that can continue, possibly empty.
    pub methods: NameList<'a>,
    /// The method succeeded but more authentication is needed.
    pub partial_success: bool,
}

impl<'a> Failure<'a> {
    /// Decodes a complete failure payload.
    pub fn decode(payload: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::USERAUTH_FAILURE)?;
        let methods = field(&mut r, "methods", Reader::read_name_list)?;
        let partial_success = field(&mut r, "partial_success", Reader::read_bool)?;
        finish(&r)?;
        Ok(Self {
            methods,
            partial_success,
        })
    }
}

/// `SSH_MSG_USERAUTH_SUCCESS` (RFC 4252 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Success;

impl Success {
    /// Decodes the single message byte, rejecting any trailing data.
    pub fn decode(payload: &[u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::USERAUTH_SUCCESS)?;
        finish(&r)?;
        Ok(Self)
    }
}

/// `SSH_MSG_USERAUTH_BANNER` (RFC 4252 §5.4). Neither field is safe to
/// display without filtering.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Banner<'a> {
    /// Untrusted message bytes, nominally UTF-8.
    pub message: &'a [u8],
    /// Untrusted language tag.
    pub language_tag: &'a [u8],
}

impl<'a> Banner<'a> {
    /// Decodes a complete banner payload without interpreting the text.
    pub fn decode(payload: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::USERAUTH_BANNER)?;
        let message = field(&mut r, "message", Reader::read_string)?;
        let language_tag = field(&mut r, "language_tag", Reader::read_string)?;
        finish(&r)?;
        Ok(Self {
            message,
            language_tag,
        })
    }
}

/// `SSH_MSG_USERAUTH_PK_OK` (RFC 4252 §7). Message 60 has this meaning
/// only when awaiting a reply to a public-key query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKeyOk<'a> {
    /// Algorithm name echoed from the query.
    pub algorithm: &'a [u8],
    /// Complete SSH public-key blob echoed from the query.
    pub key_blob: &'a [u8],
}

impl<'a> PublicKeyOk<'a> {
    /// Decodes a complete acknowledgement. The caller checks both echoes.
    pub fn decode(payload: &'a [u8]) -> Result<Self, MessageError> {
        let mut r = Reader::new(payload);
        expect_message(&mut r, msg::USERAUTH_PK_OK)?;
        let algorithm = field(&mut r, "algorithm", Reader::read_string)?;
        let key_blob = field(&mut r, "key_blob", Reader::read_string)?;
        finish(&r)?;
        Ok(Self {
            algorithm,
            key_blob,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_and_signed_request_use_exact_fields() {
        let request = PublicKeyRequest {
            username: b"u",
            service: b"s",
            algorithm: b"a",
            key_blob: b"k",
        };
        let query = b"\x32\0\0\0\x01u\0\0\0\x01s\0\0\0\x09publickey\0\0\0\0\x01a\0\0\0\x01k";
        let signed =
            b"\x32\0\0\0\x01u\0\0\0\x01s\0\0\0\x09publickey\x01\0\0\0\x01a\0\0\0\x01k\0\0\0\x02xy";
        let mut out = [0; 64];
        for (signature, expected) in [
            (None, query.as_slice()),
            (Some(b"xy".as_slice()), signed.as_slice()),
        ] {
            for n in 0..expected.len() {
                assert!(matches!(
                    request.encode(&mut out[..n], signature),
                    Err(EncodeError::InsufficientCapacity { .. })
                ));
            }
            let n = request
                .encode(&mut out[..expected.len()], signature)
                .unwrap();
            assert!(&out[..n] == expected);
        }
        let mut w = Writer::new(&mut out);
        request.write_signed_prefix(&mut w).unwrap();
        assert!(w.written() == &signed[..query.len()]);
    }

    #[test]
    fn replies_require_exact_payload_boundaries() {
        fn check(bytes: &[u8], decode: impl Fn(&[u8]) -> Result<(), MessageError>) {
            let n = bytes.len() - 1;
            for end in 0..n {
                assert!(decode(&bytes[..end]).is_err());
            }
            assert_eq!(decode(&bytes[..n]), Ok(()));
            assert_eq!(decode(bytes), Err(MessageError::TrailingBytes { count: 1 }));
            assert!(matches!(
                decode(&[0]),
                Err(MessageError::UnexpectedMessage { .. })
            ));
        }
        check(b"\x33\0\0\0\x03a,b\x01!", |p| Failure::decode(p).map(drop));
        check(b"\x34!", |p| Success::decode(p).map(drop));
        check(b"\x35\0\0\0\x01\xff\0\0\0\x02en!", |p| {
            Banner::decode(p).map(drop)
        });
        check(b"\x3c\0\0\0\x01a\0\0\0\x01k!", |p| {
            PublicKeyOk::decode(p).map(drop)
        });
        assert_eq!(msg::name(60), None);
    }

    #[test]
    fn empty_methods_are_valid_but_bad_names_and_lengths_are_not() {
        let failure = Failure::decode(b"\x33\0\0\0\0\0").unwrap();
        assert!(failure.methods.is_empty());
        assert!(!failure.partial_success);
        assert!(matches!(
            Failure::decode(b"\x33\0\0\0\x02a,\0"),
            Err(MessageError::Field {
                field: "methods",
                offset: 1,
                ..
            })
        ));
        assert!(matches!(
            PublicKeyOk::decode(b"\x3c\0\0\0\x01a\xff\xff\xff\xff"),
            Err(MessageError::Field {
                field: "key_blob",
                offset: 6,
                ..
            })
        ));
    }
}
