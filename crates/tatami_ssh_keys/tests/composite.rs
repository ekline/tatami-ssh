use tatami_ssh_keys::composite::{Composite, CompositePublicKey, CompositeSignature};
use tatami_ssh_keys::error::KeyError;
use tatami_ssh_wire::Writer;

const ED: Composite = Composite::MlDsa44Ed25519;
const P384: Composite = Composite::MlDsa87P384;
const ED_KEY: &[u8; 1371] = include_bytes!("fixtures/composite/ssh-mldsa44-ed25519.pub");
const ED_SIG: &[u8; 2511] = include_bytes!("fixtures/composite/ssh-mldsa44-ed25519.sig");
const P_KEY: &[u8; 2717] = include_bytes!("fixtures/composite/ssh-mldsa87-p384.pub");
const P_SIG: &[u8; 4755] = include_bytes!("fixtures/composite/ssh-mldsa87-p384.sig");

fn wire(write: impl FnOnce(&mut Writer<'_>)) -> Vec<u8> {
    let mut buf = [0; 4800];
    let mut w = Writer::new(&mut buf);
    write(&mut w);
    w.written().to_vec()
}

fn blob(label: &[u8], body: &[u8]) -> Vec<u8> {
    wire(|w| {
        w.write_string(label).unwrap();
        w.write_string(body).unwrap();
    })
}

fn roundtrip_signature(scheme: Composite, bytes: &[u8]) {
    let sig = scheme.decode_signature(bytes).unwrap();
    let body = wire(|w| match sig {
        CompositeSignature::MlDsa44Ed25519 { mldsa, ed25519 } => {
            assert_eq!((scheme, mldsa.len(), ed25519.len()), (ED, 2420, 64));
            w.write_bytes(mldsa).unwrap();
            w.write_bytes(ed25519).unwrap();
        }
        CompositeSignature::MlDsa87P384 { mldsa, r, s } => {
            assert_eq!((scheme, mldsa.len()), (P384, 4627));
            w.write_bytes(mldsa).unwrap();
            w.write_mpint_positive(r).unwrap();
            w.write_mpint_positive(s).unwrap();
        }
    });
    assert!(blob(scheme.name(), &body) == bytes);
    assert_eq!(format!("{sig:?}"), "CompositeSignature(..)");
    let mut changed = bytes.to_vec();
    changed[8 + scheme.name().len()] ^= 1;
    assert!(scheme.decode_signature(&changed).is_ok()); // Not a verifier.
}

#[test]
fn draft_examples_roundtrip() {
    assert_eq!(
        include_bytes!("fixtures/composite/message.bin"),
        b"Was I sleeping, while the others suffered?"
    );
    for (scheme, key, sig) in [
        (ED, &ED_KEY[..], &ED_SIG[..]),
        (P384, &P_KEY[..], &P_SIG[..]),
    ] {
        let components = scheme.decode_public_key(key).unwrap();
        let body = wire(|w| match components {
            CompositePublicKey::MlDsa44Ed25519 { mldsa, ed25519 } => {
                assert_eq!((scheme, mldsa.len(), ed25519.len()), (ED, 1312, 32));
                w.write_bytes(mldsa).unwrap();
                w.write_bytes(ed25519).unwrap();
            }
            CompositePublicKey::MlDsa87P384 { mldsa, q } => {
                assert_eq!((scheme, mldsa.len(), q.len(), q[0]), (P384, 2592, 97, 4));
                w.write_bytes(mldsa).unwrap();
                w.write_string(q).unwrap();
            }
        });
        assert_eq!(blob(scheme.name(), &body), key);
        roundtrip_signature(scheme, sig);
    }
}

fn reject_malformed(
    scheme: Composite,
    bytes: &[u8],
    split: usize,
    accepts: impl Fn(&[u8]) -> bool,
) {
    let name = scheme.name();
    let body = &bytes[8 + name.len()..];
    for end in 0..bytes.len() {
        assert!(!accepts(&bytes[..end]), "prefix {end}");
    }
    let mut wrong = name.to_vec();
    wrong[0] ^= 1;
    for label in [&wrong[..], ED.name(), P384.name(), b"ssh-ed25519"] {
        if label != name {
            assert!(!accepts(&blob(label, body)));
        }
    }
    for offset in [0, 4 + name.len()] {
        let mut bad = bytes.to_vec();
        bad[offset..offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(!accepts(&bad));
    }
    assert!(!accepts(&[bytes, &[0]].concat()));
    for invalid in [
        &body[..split],
        &body[split..],
        &body[..body.len() - 1],
        &[body, &[0]].concat(),
    ] {
        assert!(!accepts(&blob(name, invalid)));
    }
}

#[test]
fn exact_labels_lengths_and_complete_components() {
    for (scheme, key, sig, pk_len, sig_len) in [
        (ED, &ED_KEY[..], &ED_SIG[..], 1312, 2420),
        (P384, &P_KEY[..], &P_SIG[..], 2592, 4627),
    ] {
        reject_malformed(scheme, key, pk_len, |b| scheme.decode_public_key(b).is_ok());
        reject_malformed(scheme, sig, sig_len, |b| scheme.decode_signature(b).is_ok());
    }
}

#[test]
fn p384_requires_uncompressed_point() {
    for (tag, len) in [(0, 97), (2, 97), (3, 49), (4, 96), (4, 98), (6, 97), (4, 0)] {
        let body = wire(|w| {
            w.write_bytes(&[0; 2592]).unwrap();
            w.write_string(&vec![tag; len]).unwrap();
        });
        assert!(P384.decode_public_key(&blob(P384.name(), &body)).is_err());
    }
}

fn p384_signature(integers: &[&[u8]]) -> Vec<u8> {
    let body = wire(|w| {
        w.write_bytes(&[0; 4627]).unwrap();
        for integer in integers {
            w.write_string(integer).unwrap();
        }
    });
    blob(P384.name(), &body)
}

#[test]
fn p384_requires_two_canonical_positive_scalars() {
    assert!(P384.decode_signature(&p384_signature(&[&[1]])).is_err());
    for (index, field) in ["r", "s"].into_iter().enumerate() {
        let mut pair: [&[u8]; 2] = [&[1], &[2]];
        for bad in [&[][..], &[0], &[0x80], &[0, 1], &[0, 0, 0x80], &[0x80; 48]] {
            pair[index] = bad;
            assert_eq!(
                P384.decode_signature(&p384_signature(&pair)),
                Err(KeyError::NonCanonicalInteger { field })
            );
        }
        pair[index] = &[1; 49];
        assert_eq!(
            P384.decode_signature(&p384_signature(&pair)),
            Err(KeyError::ScalarTooLong { field })
        );
    }
}

#[test]
fn p384_sign_pad_does_not_count_towards_scalar_width() {
    let mut padded = [0x80; 49];
    padded[0] = 0;
    let max = p384_signature(&[&padded, &padded]);
    assert_eq!(max.len(), 4757);
    let CompositeSignature::MlDsa87P384 { r, s, .. } = P384.decode_signature(&max).unwrap() else {
        panic!()
    };
    assert_eq!((r, s), (&padded[1..], &padded[1..]));
    roundtrip_signature(P384, &max);
    roundtrip_signature(P384, &p384_signature(&[&[1], &[0, 0x80]]));
}
