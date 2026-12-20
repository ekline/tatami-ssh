//! Terminal-safe rendering of untrusted bytes.
//!
//! Peer-supplied bytes (algorithm names, identification comments, `DEBUG`
//! and `DISCONNECT` text, close reasons) must never reach a terminal or a
//! log line unescaped. [`Escaped`] is the one escaping rule shared by every
//! crate; whether, where and how much to show stays the caller's decision.
//!
//! Needs no allocation: it implements [`core::fmt::Display`].

use core::fmt::{self, Write as _};

/// Displays bytes so that the output is printable ASCII and the original
/// bytes stay recoverable.
///
/// Printable ASCII (0x20 to 0x7e) is kept, `\` is written as `\\`, and
/// every other byte as `\xNN` in lowercase hex. [`Escaped::quoted`] also
/// surrounds the text with a quote byte and writes that byte as `\` followed
/// by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Escaped<'a> {
    bytes: &'a [u8],
    quote: Option<u8>,
}

impl<'a> Escaped<'a> {
    /// `bytes` escaped, without surrounding quotes.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Escaped { bytes, quote: None }
    }

    /// `bytes` escaped and surrounded by `quote`, for example `b'"'`.
    ///
    /// `quote` should be printable ASCII other than `\`. Any other byte is
    /// still written safely, as `\xNN`, but is then not usable as a
    /// delimiter.
    #[must_use]
    pub const fn quoted(bytes: &'a [u8], quote: u8) -> Self {
        Escaped {
            bytes,
            quote: Some(quote),
        }
    }
}

fn write_byte(f: &mut fmt::Formatter<'_>, b: u8, quote: Option<u8>) -> fmt::Result {
    match b {
        b'\\' => f.write_str("\\\\"),
        0x20..=0x7e if quote == Some(b) => {
            f.write_char('\\')?;
            f.write_char(char::from(b))
        }
        0x20..=0x7e => f.write_char(char::from(b)),
        _ => write!(f, "\\x{b:02x}"),
    }
}

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The delimiters themselves go through the same rule, so a quote
        // byte that is not printable cannot reach the output raw.
        let delimiter = |f: &mut fmt::Formatter<'_>| match self.quote {
            Some(q @ 0x20..=0x7e) if q != b'\\' => f.write_char(char::from(q)),
            Some(q) => write_byte(f, q, None),
            None => Ok(()),
        };
        delimiter(f)?;
        for &b in self.bytes {
            write_byte(f, b, self.quote)?;
        }
        delimiter(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed buffer, so the tests also run without `alloc`.
    struct Buf {
        bytes: [u8; 96],
        len: usize,
    }

    impl fmt::Write for Buf {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let end = self.len + s.len();
            self.bytes
                .get_mut(self.len..end)
                .ok_or(fmt::Error)?
                .copy_from_slice(s.as_bytes());
            self.len = end;
            Ok(())
        }
    }

    fn shown(e: Escaped<'_>) -> Buf {
        let mut out = Buf {
            bytes: [0; 96],
            len: 0,
        };
        write!(out, "{e}").unwrap();
        out
    }

    #[track_caller]
    fn check(e: Escaped<'_>, expected: &str) {
        let out = shown(e);
        assert_eq!(core::str::from_utf8(&out.bytes[..out.len]), Ok(expected));
    }

    #[test]
    fn keeps_printable_ascii_and_escapes_the_rest() {
        check(Escaped::new(b""), "");
        check(Escaped::new(b"abc ~"), "abc ~");
        check(Escaped::new(b"a\r\nb"), "a\\x0d\\x0ab");
        check(Escaped::new(b"\x1b[31mred"), "\\x1b[31mred");
        check(Escaped::new(b"\xc3\xa9\x00\x7f"), "\\xc3\\xa9\\x00\\x7f");
        check(Escaped::new(b"back\\slash"), "back\\\\slash");
        // Without quoting, quote characters are ordinary text.
        check(Escaped::new(b"say \"hi\" `x`"), "say \"hi\" `x`");
    }

    #[test]
    fn quoting_escapes_only_the_chosen_quote() {
        check(Escaped::quoted(b"", b'"'), "\"\"");
        check(
            Escaped::quoted(b"say \"hi\" `x`", b'"'),
            "\"say \\\"hi\\\" `x`\"",
        );
        check(
            Escaped::quoted(b"ssh-rsa\n\x00`\\", b'`'),
            "`ssh-rsa\\x0a\\x00\\`\\\\`",
        );
    }

    #[test]
    fn every_output_byte_is_printable_ascii() {
        let all: [u8; 256] = core::array::from_fn(|i| i as u8);
        for chunk in all.chunks(16) {
            for e in [Escaped::new(chunk), Escaped::quoted(chunk, b'"')] {
                let out = shown(e);
                assert!(
                    out.bytes[..out.len]
                        .iter()
                        .all(|b| (0x20..=0x7e).contains(b))
                );
            }
        }
        // A delimiter that is not printable is escaped, never written raw.
        check(Escaped::quoted(b"a", b'\n'), "\\x0aa\\x0a");
        check(Escaped::quoted(b"a", b'\\'), "\\\\a\\\\");
    }
}
