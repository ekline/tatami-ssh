//! Strict DER primitives for the key structures this crate reads and
//! writes: `SubjectPublicKeyInfo` (`spki`) and PKCS#1 `RSAPrivateKey`
//! (`openssh_key`). Crate-private, and not a general ASN.1 codec.
//!
//! Lengths are definite and always in the shortest form: one octet below
//! 0x80, then `0x81 nn`, then `0x82 nn nn`. Nothing longer exists here;
//! every key structure is far below 64 KiB (an 8192-bit RSA private key is
//! a few KiB).
//!
//! The writers append to a `Vec` and never build a temporary buffer.
//! Secret material is written into a buffer allocated once at its final
//! size (`header_len`, `integer_len`), so no reallocation leaves a copy
//! behind.

#[cfg(any(test, feature = "rsa"))]
use alloc::vec::Vec;

#[cfg(feature = "rsa")]
pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
#[cfg(feature = "rsa")]
pub(crate) const TAG_NULL: u8 = 0x05;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;

/// Why a [`Reader`] rejected its input. `field` is the caller's name for
/// the structure being read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    /// Input ended inside `field`.
    Truncated { field: &'static str },
    /// A tag other than the one the structure requires.
    UnexpectedTag {
        field: &'static str,
        expected: u8,
        found: u8,
    },
    /// A length that is not the minimal DER encoding (or is indefinite).
    NonCanonicalLength { field: &'static str },
    /// `count` bytes remained after `field`.
    TrailingBytes { field: &'static str, count: usize },
    /// An INTEGER that is empty, zero, negative or not minimal.
    #[cfg(feature = "rsa")]
    NonCanonicalInteger { field: &'static str },
}

/// A minimal strict DER reader for fixed key structures.
pub(crate) struct Reader<'a> {
    /// The bytes not read yet.
    pub(crate) rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Reads one TLV with tag `tag`, returning its content.
    pub(crate) fn read(&mut self, tag: u8, field: &'static str) -> Result<&'a [u8], Error> {
        let (&found, after_tag) = self.rest.split_first().ok_or(Error::Truncated { field })?;
        if found != tag {
            return Err(Error::UnexpectedTag {
                field,
                expected: tag,
                found,
            });
        }
        let (&first, mut after_len) = after_tag.split_first().ok_or(Error::Truncated { field })?;
        let len = match first {
            0..=0x7f => usize::from(first),
            0x81 => {
                let (&b, rest) = after_len.split_first().ok_or(Error::Truncated { field })?;
                if b < 0x80 {
                    return Err(Error::NonCanonicalLength { field });
                }
                after_len = rest;
                usize::from(b)
            }
            0x82 => {
                if after_len.len() < 2 {
                    return Err(Error::Truncated { field });
                }
                let (bytes, rest) = after_len.split_at(2);
                let n = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
                if n < 0x100 {
                    return Err(Error::NonCanonicalLength { field });
                }
                after_len = rest;
                n
            }
            // Indefinite (0x80) is forbidden in DER; longer forms cannot
            // describe anything that fits a key structure honestly.
            _ => return Err(Error::NonCanonicalLength { field }),
        };
        if after_len.len() < len {
            return Err(Error::Truncated { field });
        }
        let (content, rest) = after_len.split_at(len);
        self.rest = rest;
        Ok(content)
    }

    /// Reads a minimal positive INTEGER and returns its magnitude without
    /// the sign-padding zero.
    #[cfg(feature = "rsa")]
    pub(crate) fn positive_integer(&mut self, field: &'static str) -> Result<&'a [u8], Error> {
        let v = self.read(TAG_INTEGER, field)?;
        match v {
            [] => Err(Error::NonCanonicalInteger { field }),
            [b, ..] if b & 0x80 != 0 => Err(Error::NonCanonicalInteger { field }),
            [0, next, ..] if next & 0x80 == 0 => Err(Error::NonCanonicalInteger { field }),
            [0] => Err(Error::NonCanonicalInteger { field }),
            [0, rest @ ..] => Ok(rest),
            _ => Ok(v),
        }
    }

    /// Requires that `field` has been read to its end.
    pub(crate) fn finish(&self, field: &'static str) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingBytes {
                field,
                count: self.rest.len(),
            })
        }
    }
}

/// Length of the tag and length octets [`push_header`] writes for `len`
/// content octets.
#[cfg(all(feature = "rsa", feature = "openssh-key"))]
pub(crate) fn header_len(len: usize) -> usize {
    1 + match len {
        0..0x80 => 1,
        0x80..0x100 => 2,
        _ => 3,
    }
}

/// Appends `tag` and the minimal length octets for `len` content octets
/// (lengths up to 65535).
#[cfg(any(test, feature = "rsa"))]
pub(crate) fn push_header(tag: u8, len: usize, out: &mut Vec<u8>) {
    out.push(tag);
    match len {
        0..0x80 => out.push(len as u8),
        0x80..0x100 => out.extend_from_slice(&[0x81, len as u8]),
        _ => {
            debug_assert!(len <= 0xffff, "key structures are far below 64 KiB");
            out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
        }
    }
}

/// DER tag-length-value with a minimal length (lengths up to 65535).
#[cfg(any(test, feature = "rsa"))]
pub(crate) fn tlv(tag: u8, content: &[u8], out: &mut Vec<u8>) {
    push_header(tag, content.len(), out);
    out.extend_from_slice(content);
}

/// Whether the INTEGER content for `magnitude` starts with a 0x00 octet
/// that is not part of the magnitude: when the top bit is set (the value
/// would otherwise read as negative), and for the empty magnitude, which is
/// zero and still needs one content octet.
#[cfg(feature = "rsa")]
fn integer_needs_zero(magnitude: &[u8]) -> bool {
    magnitude.first().is_none_or(|b| b & 0x80 != 0)
}

/// Content length of the minimal positive INTEGER for `magnitude`
/// (no leading zero bytes; empty is zero).
#[cfg(feature = "rsa")]
fn integer_content_len(magnitude: &[u8]) -> usize {
    magnitude.len() + usize::from(integer_needs_zero(magnitude))
}

/// Number of bytes [`push_integer`] appends for `magnitude`.
#[cfg(all(feature = "rsa", feature = "openssh-key"))]
pub(crate) fn integer_len(magnitude: &[u8]) -> usize {
    let c = integer_content_len(magnitude);
    header_len(c) + c
}

/// Appends the minimal positive INTEGER for `magnitude` (no leading zero
/// bytes; empty is zero, written as `02 01 00`). The magnitude is copied
/// straight into `out`, so a secret one never passes through a temporary.
#[cfg(feature = "rsa")]
pub(crate) fn push_integer(magnitude: &[u8], out: &mut Vec<u8>) {
    push_header(TAG_INTEGER, integer_content_len(magnitude), out);
    if integer_needs_zero(magnitude) {
        out.push(0);
    }
    out.extend_from_slice(magnitude);
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIELD: &str = "field";

    fn read(der: &[u8]) -> Result<&[u8], Error> {
        Reader { rest: der }.read(TAG_SEQUENCE, FIELD)
    }

    /// `header` followed by `len` content bytes.
    fn with_content(header: &[u8], len: usize) -> Vec<u8> {
        let mut der = header.to_vec();
        der.resize(header.len() + len, 0xa5);
        der
    }

    #[test]
    fn header_is_minimal_at_each_length_form_boundary() {
        let cases: [(usize, &[u8]); 7] = [
            (0, &[0x30, 0x00]),
            (1, &[0x30, 0x01]),
            (0x7f, &[0x30, 0x7f]),
            (0x80, &[0x30, 0x81, 0x80]),
            (0xff, &[0x30, 0x81, 0xff]),
            (0x100, &[0x30, 0x82, 0x01, 0x00]),
            (0xffff, &[0x30, 0x82, 0xff, 0xff]),
        ];
        for (len, header) in cases {
            let content = alloc::vec![0xa5u8; len];
            let mut out = Vec::new();
            tlv(TAG_SEQUENCE, &content, &mut out);
            assert_eq!(out, with_content(header, len), "{len:#x}");
            #[cfg(all(feature = "rsa", feature = "openssh-key"))]
            assert_eq!(header_len(len), header.len(), "{len:#x}");

            // The reader accepts what the writer produces, and consumes it.
            let mut r = Reader { rest: &out };
            assert_eq!(r.read(TAG_SEQUENCE, FIELD), Ok(content.as_slice()));
            assert_eq!(r.finish(FIELD), Ok(()));
        }
    }

    #[test]
    fn reader_rejects_every_other_length_form() {
        const NON_CANONICAL: Result<&[u8], Error> = Err(Error::NonCanonicalLength { field: FIELD });
        // Long forms one below their first legitimate length.
        assert_eq!(
            read(&with_content(&[0x30, 0x81, 0x7f], 0x7f)),
            NON_CANONICAL
        );
        assert_eq!(
            read(&with_content(&[0x30, 0x82, 0x00, 0xff], 0xff)),
            NON_CANONICAL
        );
        assert_eq!(read(&[0x30, 0x82, 0x00, 0x00]), NON_CANONICAL);
        // Indefinite, and forms longer than two length octets.
        assert_eq!(read(&[0x30, 0x80, 0x00, 0x00]), NON_CANONICAL);
        assert_eq!(
            read(&with_content(&[0x30, 0x83, 0x01, 0x00, 0x00], 0x1_0000)),
            NON_CANONICAL
        );
        assert_eq!(read(&[0x30, 0x84, 0, 0, 0, 0]), NON_CANONICAL);
        assert_eq!(read(&[0x30, 0xff]), NON_CANONICAL);
    }

    #[test]
    fn reader_reports_truncation_tags_and_trailing_bytes() {
        const TRUNCATED: Result<&[u8], Error> = Err(Error::Truncated { field: FIELD });
        for der in [
            &[][..],
            &[0x30],
            &[0x30, 0x01],
            &[0x30, 0x81],
            &[0x30, 0x82, 0x01],
        ] {
            assert_eq!(read(der), TRUNCATED, "{der:02x?}");
        }
        assert_eq!(read(&with_content(&[0x30, 0x7f], 0x7e)), TRUNCATED);
        assert_eq!(read(&with_content(&[0x30, 0x81, 0x80], 0x7f)), TRUNCATED);
        assert_eq!(
            read(&with_content(&[0x30, 0x82, 0x01, 0x00], 0xff)),
            TRUNCATED
        );

        // The tag is checked before the length is looked at.
        assert_eq!(
            read(&[0x31, 0x80]),
            Err(Error::UnexpectedTag {
                field: FIELD,
                expected: 0x30,
                found: 0x31
            })
        );

        // A failed read consumes nothing; TLVs are read one after another.
        let mut r = Reader {
            rest: &[0x06, 0x01, 0x2a, 0x30, 0x00, 0xff],
        };
        assert!(r.read(TAG_SEQUENCE, FIELD).is_err());
        assert_eq!(r.read(TAG_OID, FIELD), Ok(&[0x2a][..]));
        assert_eq!(
            r.finish(FIELD),
            Err(Error::TrailingBytes {
                field: FIELD,
                count: 3
            })
        );
        assert_eq!(r.read(TAG_SEQUENCE, FIELD), Ok(&[][..]));
        assert_eq!(r.rest, [0xff]);
    }

    #[cfg(feature = "rsa")]
    #[test]
    fn integer_gets_a_zero_octet_only_for_a_set_top_bit_or_zero() {
        let cases: [(&[u8], &[u8]); 7] = [
            // The empty magnitude is zero: one content octet, not none.
            (&[], &[0x02, 0x01, 0x00]),
            (&[0x01], &[0x02, 0x01, 0x01]),
            (&[0x7f], &[0x02, 0x01, 0x7f]),
            (&[0x80], &[0x02, 0x02, 0x00, 0x80]),
            (&[0xff], &[0x02, 0x02, 0x00, 0xff]),
            (&[0x7f, 0xff], &[0x02, 0x02, 0x7f, 0xff]),
            (&[0x80, 0x00], &[0x02, 0x03, 0x00, 0x80, 0x00]),
        ];
        for (magnitude, der) in cases {
            let mut out = Vec::new();
            push_integer(magnitude, &mut out);
            assert_eq!(out, der, "{magnitude:02x?}");
        }

        // The zero octet counts towards the length, also across a
        // length-form boundary.
        for (len, header) in [
            (0x7e, &[0x02, 0x7f, 0x00][..]),
            (0x7f, &[0x02, 0x81, 0x80, 0x00]),
            (0xfe, &[0x02, 0x81, 0xff, 0x00]),
            (0xff, &[0x02, 0x82, 0x01, 0x00, 0x00]),
        ] {
            let magnitude = alloc::vec![0xa5u8; len];
            let mut out = Vec::new();
            push_integer(&magnitude, &mut out);
            assert_eq!(out, with_content(header, len), "{len:#x}");
            assert_eq!(
                Reader { rest: &out }.positive_integer(FIELD),
                Ok(magnitude.as_slice())
            );
        }
    }

    #[cfg(feature = "rsa")]
    #[test]
    fn reader_accepts_only_minimal_positive_integers() {
        fn integer(content: &[u8]) -> Result<Vec<u8>, Error> {
            let mut der = Vec::new();
            tlv(TAG_INTEGER, content, &mut der);
            let mut r = Reader { rest: &der };
            let magnitude = r.positive_integer(FIELD)?.to_vec();
            r.finish(FIELD).map(|()| magnitude)
        }
        // Empty, zero, negative, redundant leading zero.
        for content in [
            &[][..],
            &[0x00],
            &[0x80],
            &[0xff, 0x01],
            &[0x00, 0x00],
            &[0x00, 0x7f],
            &[0x00, 0x00, 0x80],
        ] {
            assert_eq!(
                integer(content),
                Err(Error::NonCanonicalInteger { field: FIELD }),
                "{content:02x?}"
            );
        }
        assert_eq!(integer(&[0x01]), Ok(alloc::vec![0x01]));
        assert_eq!(integer(&[0x7f, 0xff]), Ok(alloc::vec![0x7f, 0xff]));
        assert_eq!(integer(&[0x00, 0x80]), Ok(alloc::vec![0x80]));
        assert_eq!(integer(&[0x00, 0xff, 0x00]), Ok(alloc::vec![0xff, 0x00]));
        // Not an INTEGER at all.
        assert_eq!(
            Reader {
                rest: &[0x05, 0x00]
            }
            .positive_integer(FIELD),
            Err(Error::UnexpectedTag {
                field: FIELD,
                expected: 0x02,
                found: 0x05
            })
        );
    }

    /// What `openssh_key` relies on for private keys: sized with
    /// `header_len` / `integer_len`, the buffer is filled exactly and its
    /// allocation never moves.
    #[cfg(all(feature = "rsa", feature = "openssh-key"))]
    #[test]
    fn presized_buffer_is_filled_exactly_without_reallocation() {
        let parts: [&[u8]; 6] = [
            &[],
            &[0x01, 0x00, 0x01],
            &[0x7f; 0x7f],
            &[0x80; 0x7f],
            &[0xff; 0xff],
            &[0x80; 0x201],
        ];
        let body: usize = parts.iter().map(|m| integer_len(m)).sum();
        let total = header_len(body) + body;
        let mut out = Vec::<u8>::with_capacity(total);
        let allocation = out.as_ptr();
        push_header(TAG_SEQUENCE, body, &mut out);
        for m in parts {
            let before = out.len();
            push_integer(m, &mut out);
            assert_eq!(out.len() - before, integer_len(m));
        }
        assert_eq!(out.len(), total);
        assert_eq!(out.as_ptr(), allocation);

        // And it is the SEQUENCE of exactly those INTEGERs.
        let mut r = Reader { rest: &out };
        let mut ints = Reader {
            rest: r.read(TAG_SEQUENCE, FIELD).unwrap(),
        };
        assert_eq!(r.finish(FIELD), Ok(()));
        assert_eq!(ints.read(TAG_INTEGER, FIELD), Ok(&[0x00][..]));
        for m in &parts[1..] {
            assert_eq!(ints.positive_integer(FIELD), Ok(*m));
        }
        assert_eq!(ints.finish(FIELD), Ok(()));
    }
}
