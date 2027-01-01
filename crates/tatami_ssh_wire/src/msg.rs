//! SSH message numbers used by this workspace.
//!
//! Values are from the IANA "SSH Protocol Parameters" registry as assigned by
//! RFC 4252 §6, RFC 4253 §12, RFC 4254 §9, RFC 5656 §7.1 and RFC 8308 §2.3.
//! Only numbers with a consumer in the workspace are listed.
//!
//! Numbers 30–49 are reserved for the negotiated key-exchange method
//! (RFC 4253 §12). `curve25519-sha256` (RFC 8731) and `mlkem768x25519-sha256`
//! (RFC 10042) use the same outer `string` layout for 30 and 31, but the
//! negotiated method determines what those strings contain (see [`crate::kex`]).
//! [`name`] uses the RFC 5656 ECDH names for diagnostics; the number alone
//! does not identify the method or even guarantee this layout.

/// `SSH_MSG_DISCONNECT` (RFC 4253 §11.1).
pub const DISCONNECT: u8 = 1;
/// `SSH_MSG_IGNORE` (RFC 4253 §11.2).
pub const IGNORE: u8 = 2;
/// `SSH_MSG_UNIMPLEMENTED` (RFC 4253 §11.4).
pub const UNIMPLEMENTED: u8 = 3;
/// `SSH_MSG_DEBUG` (RFC 4253 §11.3).
pub const DEBUG: u8 = 4;
/// `SSH_MSG_SERVICE_REQUEST` (RFC 4253 §10).
pub const SERVICE_REQUEST: u8 = 5;
/// `SSH_MSG_SERVICE_ACCEPT` (RFC 4253 §10).
pub const SERVICE_ACCEPT: u8 = 6;
/// `SSH_MSG_EXT_INFO` (RFC 8308 §2.3).
pub const EXT_INFO: u8 = 7;
/// `SSH_MSG_KEXINIT` (RFC 4253 §7.1).
pub const KEXINIT: u8 = 20;
/// `SSH_MSG_NEWKEYS` (RFC 4253 §7.3).
pub const NEWKEYS: u8 = 21;
/// Method-specific init, named `SSH_MSG_KEX_ECDH_INIT` in RFC 5656 §7.1.
pub const KEX_ECDH_INIT: u8 = 30;
/// Method-specific reply, named `SSH_MSG_KEX_ECDH_REPLY` in RFC 5656 §7.1.
pub const KEX_ECDH_REPLY: u8 = 31;
/// `SSH_MSG_USERAUTH_REQUEST` (RFC 4252 §5).
pub const USERAUTH_REQUEST: u8 = 50;
/// `SSH_MSG_USERAUTH_FAILURE` (RFC 4252 §5.1).
pub const USERAUTH_FAILURE: u8 = 51;
/// `SSH_MSG_USERAUTH_SUCCESS` (RFC 4252 §5.1).
pub const USERAUTH_SUCCESS: u8 = 52;
/// `SSH_MSG_USERAUTH_BANNER` (RFC 4252 §5.4).
pub const USERAUTH_BANNER: u8 = 53;
/// `SSH_MSG_USERAUTH_PK_OK` only in response to a `publickey` query
/// (RFC 4252 §§6–7). Other methods reuse 60, so [`name`] leaves it unnamed.
pub const USERAUTH_PK_OK: u8 = 60;
/// `SSH_MSG_CHANNEL_OPEN` (RFC 4254 §5.1).
pub const CHANNEL_OPEN: u8 = 90;
/// `SSH_MSG_CHANNEL_OPEN_CONFIRMATION` (RFC 4254 §5.1).
pub const CHANNEL_OPEN_CONFIRMATION: u8 = 91;
/// `SSH_MSG_CHANNEL_OPEN_FAILURE` (RFC 4254 §5.1).
pub const CHANNEL_OPEN_FAILURE: u8 = 92;
/// `SSH_MSG_CHANNEL_WINDOW_ADJUST` (RFC 4254 §5.2).
pub const CHANNEL_WINDOW_ADJUST: u8 = 93;
/// `SSH_MSG_CHANNEL_DATA` (RFC 4254 §5.2).
pub const CHANNEL_DATA: u8 = 94;
/// `SSH_MSG_CHANNEL_EXTENDED_DATA` (RFC 4254 §5.2).
pub const CHANNEL_EXTENDED_DATA: u8 = 95;
/// `SSH_MSG_CHANNEL_EOF` (RFC 4254 §5.3).
pub const CHANNEL_EOF: u8 = 96;
/// `SSH_MSG_CHANNEL_CLOSE` (RFC 4254 §5.3).
pub const CHANNEL_CLOSE: u8 = 97;
/// `SSH_MSG_CHANNEL_REQUEST` (RFC 4254 §5.4).
pub const CHANNEL_REQUEST: u8 = 98;
/// `SSH_MSG_CHANNEL_SUCCESS` (RFC 4254 §5.4).
pub const CHANNEL_SUCCESS: u8 = 99;
/// `SSH_MSG_CHANNEL_FAILURE` (RFC 4254 §5.4).
pub const CHANNEL_FAILURE: u8 = 100;

/// Returns `true` for message numbers in the key-exchange-method-specific
/// range 30–49 (RFC 4253 §12), whose meaning depends on the negotiated method.
#[must_use]
pub const fn is_kex_method_specific(number: u8) -> bool {
    number >= 30 && number <= 49
}

/// Best-effort human-readable name for a message number, for diagnostics.
/// Unknown numbers return `None`; callers must not treat a name as validation.
#[must_use]
pub const fn name(number: u8) -> Option<&'static str> {
    Some(match number {
        DISCONNECT => "SSH_MSG_DISCONNECT",
        IGNORE => "SSH_MSG_IGNORE",
        UNIMPLEMENTED => "SSH_MSG_UNIMPLEMENTED",
        DEBUG => "SSH_MSG_DEBUG",
        SERVICE_REQUEST => "SSH_MSG_SERVICE_REQUEST",
        SERVICE_ACCEPT => "SSH_MSG_SERVICE_ACCEPT",
        EXT_INFO => "SSH_MSG_EXT_INFO",
        KEXINIT => "SSH_MSG_KEXINIT",
        NEWKEYS => "SSH_MSG_NEWKEYS",
        KEX_ECDH_INIT => "SSH_MSG_KEX_ECDH_INIT",
        KEX_ECDH_REPLY => "SSH_MSG_KEX_ECDH_REPLY",
        USERAUTH_REQUEST => "SSH_MSG_USERAUTH_REQUEST",
        USERAUTH_FAILURE => "SSH_MSG_USERAUTH_FAILURE",
        USERAUTH_SUCCESS => "SSH_MSG_USERAUTH_SUCCESS",
        USERAUTH_BANNER => "SSH_MSG_USERAUTH_BANNER",
        CHANNEL_OPEN => "SSH_MSG_CHANNEL_OPEN",
        CHANNEL_OPEN_CONFIRMATION => "SSH_MSG_CHANNEL_OPEN_CONFIRMATION",
        CHANNEL_OPEN_FAILURE => "SSH_MSG_CHANNEL_OPEN_FAILURE",
        CHANNEL_WINDOW_ADJUST => "SSH_MSG_CHANNEL_WINDOW_ADJUST",
        CHANNEL_DATA => "SSH_MSG_CHANNEL_DATA",
        CHANNEL_EXTENDED_DATA => "SSH_MSG_CHANNEL_EXTENDED_DATA",
        CHANNEL_EOF => "SSH_MSG_CHANNEL_EOF",
        CHANNEL_CLOSE => "SSH_MSG_CHANNEL_CLOSE",
        CHANNEL_REQUEST => "SSH_MSG_CHANNEL_REQUEST",
        CHANNEL_SUCCESS => "SSH_MSG_CHANNEL_SUCCESS",
        CHANNEL_FAILURE => "SSH_MSG_CHANNEL_FAILURE",
        _ => return None,
    })
}
