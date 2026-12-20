//! Safe rendering of untrusted protocol bytes.
//!
//! Peer-supplied text (identification comments, `DEBUG`/`DISCONNECT`
//! messages, unknown algorithm names, prelude banners) must never reach a
//! terminal unescaped. These helpers keep printable ASCII and escape
//! everything else, so the original bytes stay recoverable from the output.

use alloc::string::{String, ToString as _};

use tatami_ssh::keys::wire::text::Escaped;

/// Escapes `bytes` for display: printable ASCII other than `\` is kept;
/// `\` becomes `\\`; everything else becomes `\xNN`.
#[must_use]
pub fn escape_bytes(bytes: &[u8]) -> String {
    Escaped::new(bytes).to_string()
}

/// Renders `bytes` as a quoted, escaped string literal.
#[must_use]
pub fn quoted(bytes: &[u8]) -> String {
    Escaped::quoted(bytes, b'"').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_and_high_bytes() {
        assert_eq!(escape_bytes(b"abc"), "abc");
        assert_eq!(escape_bytes(b"a\r\nb"), "a\\x0d\\x0ab");
        assert_eq!(escape_bytes(b"\x1b[31mred"), "\\x1b[31mred");
        assert_eq!(escape_bytes(b"\xc3\xa9"), "\\xc3\\xa9");
        assert_eq!(escape_bytes(b"back\\slash"), "back\\\\slash");
    }

    #[test]
    fn quoted_escapes_quotes() {
        assert_eq!(quoted(b"say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quoted(b""), "\"\"");
    }
}
