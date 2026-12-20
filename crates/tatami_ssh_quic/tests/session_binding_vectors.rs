//! Offline known answers for the candidate in docs/quic-bootstrap.md §5.
//! All inputs and outputs are public fixtures, not material from a connection.

#![cfg(feature = "quinn-backend")]

use std::fmt::Write;

use ring::hkdf::{HKDF_SHA256, Prk};
use sha2::{Digest, Sha256};
use tatami_ssh_keys::blob::encode_ed25519_blob;
use tatami_ssh_wire::{Writer, ident};

const ALPN: &[u8] = b"tatami-ssh/0";
const V_C: &[u8] = b"SSH-2.0-client";
const V_S: &[u8] = b"SSH-2.0-server test";
const LABEL: &str = "EXPERIMENTAL-tatami-ssh-session-id-v0";

// RFC 8032 §7.1, TEST 1 (public key only).
const PUBLIC_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

const CONTEXT_HEX: &str = concat!(
    "0000000c746174616d692d7373682f30",
    "0000000e5353482d322e302d636c69656e74",
    "000000135353482d322e302d7365727665722074657374",
    "000000330000000b7373682d6564323535313900000020",
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
);

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn context(client: &[u8], server: &[u8]) -> Vec<u8> {
    let mut blob = [0; 51];
    assert_eq!(encode_ed25519_blob(&PUBLIC_KEY, &mut blob).unwrap(), 51);
    assert_eq!(hex(&blob), &CONTEXT_HEX[2 * (112 - 51)..], "SSH host key");

    let mut buf = [0; 585]; // Room for two 253-octet identifications.
    let mut w = Writer::new(&mut buf);
    for field in [ALPN, client, server, &blob] {
        w.write_string(field).unwrap();
    }
    w.written().to_vec()
}

// RFC 8446 §7.1 HkdfLabel for a 32-octet expansion, not SSH string framing.
fn hkdf_label(label: &str, hash: [u8; 32]) -> Vec<u8> {
    let label = format!("tls13 {label}");
    let mut info = 32u16.to_be_bytes().to_vec();
    info.push(u8::try_from(label.len()).unwrap());
    info.extend_from_slice(label.as_bytes());
    info.push(32);
    info.extend_from_slice(&hash);
    info
}

fn synthetic_sid(context: &[u8]) -> [u8; 32] {
    // RFC 8446 §7.5 starts with an existing PRK. There is no HKDF-Extract here.
    let secret: [u8; 32] = std::array::from_fn(|i| i as u8);
    let master = Prk::new_less_safe(HKDF_SHA256, &secret);
    let derive = hkdf_label(LABEL, Sha256::digest([]).into());
    let exporter = Prk::from(master.expand(&[&derive], HKDF_SHA256).unwrap());

    // A live TLS exporter API would take the context itself and hash it internally.
    let info = hkdf_label("exporter", Sha256::digest(context).into());
    let mut sid = [0; 32];
    exporter
        .expand(&[&info], HKDF_SHA256)
        .unwrap()
        .fill(&mut sid)
        .unwrap();
    sid
}

#[test]
fn published_context_digest_and_session_id() {
    let c = context(V_C, V_S);
    assert_eq!(c.len(), 112);
    assert_eq!(hex(&c), CONTEXT_HEX);
    assert_eq!(
        hex(&Sha256::digest(&c)),
        "05369c596ea01ffe61ffb484491f5c1a157a61df6cef856fb26cd7402d54f742"
    );
    assert_eq!(
        hex(&synthetic_sid(&c)),
        "c566f15312485681945e84df9178e25922078c405983cfd66a3686cc1a76811b"
    );
}

#[test]
fn exchanged_identifications() {
    let c = context(V_S, V_C);
    assert_eq!(c.len(), 112);
    assert_eq!(
        hex(&synthetic_sid(&c)),
        "04dbe4a117adfbcedcdca93cf6f4491587b1bdffd9703c8327f30e9099a21aa3"
    );
}

#[test]
fn trailing_space_in_server_comment() {
    let mut server = V_S.to_vec();
    server.push(b' ');
    let c = context(V_C, &server);
    assert_eq!(c.len(), 113);
    assert_eq!(
        hex(&synthetic_sid(&c)),
        "f0eeab22da3681af9614aec63e1ea82b6039fe93d15a426a10cf827274c305f5"
    );
}

#[test]
fn maximum_identifications_preserve_comments_and_field_boundaries() {
    fn identification(software: &[u8]) -> [u8; 253] {
        let mut comment = [b'x'; 238];
        *comment.last_mut().unwrap() = b' ';
        let mut id = [0; 253];
        let n = ident::encode(b"2.0", software, Some(&comment), &mut id).unwrap();
        assert_eq!(n, 253);
        id
    }

    let client = identification(b"client");
    let server = identification(b"server");
    let c = context(&client, &server);
    assert_eq!(c.len(), 585);
    assert_eq!(&c[..16], b"\0\0\0\x0ctatami-ssh/0");
    assert_eq!(&c[16..20], &253u32.to_be_bytes());
    assert_eq!(&c[20..273], &client);
    assert_eq!(&c[273..277], &253u32.to_be_bytes());
    assert_eq!(&c[277..530], &server);
    // Same framed key as the final 55 octets of the published context.
    assert_eq!(hex(&c[530..]), &CONTEXT_HEX[2 * (112 - 55)..]);
}
