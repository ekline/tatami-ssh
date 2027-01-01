//! Offline known answers for the candidate in docs/quic-bootstrap.md §5.
//! All inputs and outputs are public fixtures, not material from a connection.

#![cfg(feature = "quinn-backend")]

use std::fmt::Write;

use ring::hkdf::{HKDF_SHA256, Prk};
use sha2::{Digest, Sha256};
use tatami_ssh_keys::blob::encode_ed25519_blob;
use tatami_ssh_quic::profile::{Credential, Profile, ProfileError};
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
    synthetic_export(LABEL, context)
}

fn synthetic_export(label: &str, context: &[u8]) -> [u8; 32] {
    // RFC 8446 §7.5 starts with an existing PRK. There is no HKDF-Extract here.
    let secret: [u8; 32] = std::array::from_fn(|i| i as u8);
    let master = Prk::new_less_safe(HKDF_SHA256, &secret);
    let derive = hkdf_label(label, Sha256::digest([]).into());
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

// Round 9E.4: the closed set of candidates. The values below come from
// scripts/session-binding-vectors.py, which shares no code with this file.

// RFC 8032 §7.1, TEST 2 (public key only).
const OTHER_KEY: [u8; 32] = [
    0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
    0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
];

struct Known {
    profile: Profile,
    case: &'static str,
    len: usize,
    digest: &'static str,
    output: &'static str,
}

const KNOWN: &[Known] = &[
    Known {
        profile: Profile::RpkV0,
        case: "base",
        len: 112,
        digest: "05369c596ea01ffe61ffb484491f5c1a157a61df6cef856fb26cd7402d54f742",
        output: "c566f15312485681945e84df9178e25922078c405983cfd66a3686cc1a76811b",
    },
    Known {
        profile: Profile::RpkV0,
        case: "other key",
        len: 112,
        digest: "34860accd96d8053b3c65ac5bc9b902332993526250f2ab7053c61e6094845e2",
        output: "fc30d2308aabd8bf2f74cde150400fb3234f054e70848aad1f37c6a988a14d7e",
    },
    Known {
        profile: Profile::RpkV0,
        case: "swapped",
        len: 112,
        digest: "e6c443f75ad3f904c113b5240fae56045243a1efec6c598ec35a775c230b28d7",
        output: "04dbe4a117adfbcedcdca93cf6f4491587b1bdffd9703c8327f30e9099a21aa3",
    },
    Known {
        profile: Profile::RpkV0,
        case: "trailing space",
        len: 113,
        digest: "3f911df766b00987db78c7b2b0fc455daab4aaa07cb9442be65f7cf65847cd6e",
        output: "f0eeab22da3681af9614aec63e1ea82b6039fe93d15a426a10cf827274c305f5",
    },
    Known {
        profile: Profile::RpkV0,
        case: "maximum",
        len: 585,
        digest: "2938dc49d5e9ccb29c9de425bda9fe0c865bfde91c31d92313c637cb6aa6764a",
        output: "2252586f66dc2fe71aa538df025b4a8f3753dc0fc82aea6576678d7066017fdd",
    },
    Known {
        profile: Profile::PkixKeyTrial,
        case: "base",
        len: 127,
        digest: "da1940be4ed611476b4ff813d726915242adb5516588230f7c5ef9475e8e1883",
        output: "e204293cdb1cc9c63ee2d68d049f27b6c5fbc5c7bb00af2dbb41daea0c6fed58",
    },
    Known {
        profile: Profile::PkixKeyTrial,
        case: "other key",
        len: 127,
        digest: "b52015a27c9ee6c653707a9635633d4e22650e2c90b0181b3b82d4b8974b9bd4",
        output: "f95803374f1da270f28a55cc080395ef4630dfba6b565f077e5f2bc0708105af",
    },
    Known {
        profile: Profile::PkixKeyTrial,
        case: "swapped",
        len: 127,
        digest: "ee33c147e589910f1a7dddc9b96fcfce95ea4aaa7e8d2b719f8d2d2439bf0537",
        output: "40c12dc5151de8d6f8176f80acd53ab559401276e83b2adecb8c201f21fb4388",
    },
    Known {
        profile: Profile::PkixKeyTrial,
        case: "trailing space",
        len: 128,
        digest: "1372a5cc630bc0151d3aaee90c43d3e268608fa474da739f81cffaf3deabc5af",
        output: "bbeee6c517c9079f45198cbfa5a468cc214ef912efc2d5a5b91a6d898a8e65b3",
    },
    Known {
        profile: Profile::PkixKeyTrial,
        case: "maximum",
        len: 600,
        digest: "35e38c80960fb3ae5b9fc709c74d4e0334e7089612ce0447396898b709419e9c",
        output: "0525e86e1933cea692ca22fde02d24c7c8968406c185b3afaaeba6d3a0a48222",
    },
    Known {
        profile: Profile::PkixTrial,
        case: "base",
        len: 68,
        digest: "bbcfc4715dbb37d9be67962b463a5bf91832d1802f61a1101d1d18980227906a",
        output: "999765ef8479d4d5e64d466c6afbd1b34d93608794be6f9d35b0c2cb1147215f",
    },
    Known {
        profile: Profile::PkixTrial,
        case: "swapped",
        len: 68,
        digest: "aa6f422505978d4d2fe0e9b7ad6d71a6fd113af600dbbe066a6e47d330ba60e2",
        output: "5c4d4ad5cb08216fbc3e4ae2515c35b8a8a0eff704faf9508a7e4890c4f74c9b",
    },
    Known {
        profile: Profile::PkixTrial,
        case: "trailing space",
        len: 69,
        digest: "3bbf31832941660b8b6aee14a7dbdafb7b760059840ef1b47a8aa1860f758b44",
        output: "08902bb1fa4d405126446635e0cbe23be36282afa21561a1daedbded3ba1cba8",
    },
    Known {
        profile: Profile::PkixTrial,
        case: "maximum",
        len: 541,
        digest: "59cc1e1430a89fa73e2a083deace3ea40cc5de5680033012d995915f6a8812a2",
        output: "1c7a63bdaef94bc992e5976db63568b76ff9a6c8cdd9619b9d1d54c4bd840fe1",
    },
];

fn key_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut blob = [0; 51];
    let n = encode_ed25519_blob(key, &mut blob).unwrap();
    blob[..n].to_vec()
}

fn longest(software: &str) -> Vec<u8> {
    let mut id = format!("SSH-2.0-{software} ").into_bytes();
    id.resize(252, b'x');
    id.push(b' ');
    id
}

fn profile_context(p: Profile, client: &[u8], server: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let blob = key_blob(key);
    p.context(client, server, p.binds_key().then_some(&blob[..]))
        .unwrap()
}

#[test]
fn candidate_profiles_match_independent_known_answers() {
    let spaced = [V_S, b" "].concat();
    let (client, server) = (longest("client"), longest("server"));
    let mut outputs = std::collections::BTreeSet::new();
    for k in KNOWN {
        let (c, s, key) = match k.case {
            "base" => (V_C, V_S, &PUBLIC_KEY),
            "other key" => (V_C, V_S, &OTHER_KEY),
            "swapped" => (V_S, V_C, &PUBLIC_KEY),
            "trailing space" => (V_C, &spaced[..], &PUBLIC_KEY),
            "maximum" => (&client[..], &server[..], &PUBLIC_KEY),
            other => panic!("{other}"),
        };
        let context = profile_context(k.profile, c, s, key);
        let what = format!("{:?} {}", k.profile, k.case);
        assert_eq!(context.len(), k.len, "{what}");
        assert_eq!(hex(&Sha256::digest(&context)), k.digest, "{what}");
        let out = synthetic_export(k.profile.label(), &context);
        assert_eq!(out.len(), k.profile.output_len());
        assert_eq!(hex(&out), k.output, "{what}");
        assert!(outputs.insert(out), "{what} repeats another output");
    }
    assert_eq!(outputs.len(), 14);
}

#[test]
fn rpk_v0_is_the_published_control() {
    let p = Profile::RpkV0;
    assert_eq!((p.alpn(), p.label()), (ALPN, LABEL));
    assert_eq!(p.credential(), Credential::RawPublicKey);
    let c = profile_context(p, V_C, V_S, &PUBLIC_KEY);
    assert_eq!(hex(&c), CONTEXT_HEX);
    assert_eq!(c, context(V_C, V_S));
}

#[test]
fn label_and_protocol_each_separate_profiles() {
    for a in Profile::ALL {
        for b in Profile::ALL {
            if a == b {
                continue;
            }
            assert_ne!(a.alpn(), b.alpn());
            assert_ne!(a.label(), b.label());
            // Vary one input at a time: only the label, then only the ALPN.
            let c = profile_context(a, V_C, V_S, &PUBLIC_KEY);
            assert_ne!(
                synthetic_export(a.label(), &c),
                synthetic_export(b.label(), &c)
            );
            let renamed = [
                &u32::try_from(b.alpn().len()).unwrap().to_be_bytes()[..],
                b.alpn(),
                &c[4 + a.alpn().len()..],
            ]
            .concat();
            assert_ne!(
                synthetic_export(a.label(), &c),
                synthetic_export(a.label(), &renamed)
            );
        }
    }
}

#[test]
fn unsuitable_inputs_are_refused() {
    let blob = key_blob(&PUBLIC_KEY);
    let mut trailing = blob.clone();
    trailing.push(0);
    for p in [Profile::RpkV0, Profile::PkixKeyTrial] {
        for key in [None, Some(&trailing[..]), Some(&PUBLIC_KEY[..]), Some(b"")] {
            assert_eq!(p.context(V_C, V_S, key), Err(ProfileError::Key));
        }
    }
    assert_eq!(
        Profile::PkixTrial.context(V_C, V_S, Some(&blob)),
        Err(ProfileError::UnexpectedKey)
    );
    let long = [b"SSH-2.0-x ".to_vec(), vec![b'c'; 244]].concat();
    for p in Profile::ALL {
        let key = p.binds_key().then_some(&blob[..]);
        for bad in [&b""[..], b"SSH-2.0-x\r\n", b"SSH-1.99-x", &long] {
            assert_eq!(p.context(bad, V_S, key), Err(ProfileError::Identification));
            assert_eq!(p.context(V_C, bad, key), Err(ProfileError::Identification));
        }
    }
}
