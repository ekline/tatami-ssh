#!/usr/bin/env python3
"""Independent known answers for the offline session-binding candidates.

Python standard library only; shares no code with the Rust tests. All inputs
are public and synthetic. Never feed this real TLS secrets.

    scripts/session-binding-vectors.py           print the vectors
    scripts/session-binding-vectors.py --check   compare with the Rust test
"""

import hashlib
import hmac
import pathlib
import sys

# RFC 8032 section 7.1, TEST 1 and TEST 2 public keys.
KEY_1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
KEY_2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
SECRET = bytes(range(32))  # synthetic exporter_master_secret
V_C = b"SSH-2.0-client"
V_S = b"SSH-2.0-server test"

# name: (ALPN, exporter label, context repeats the key)
PROFILES = {
    "RpkV0": (b"tatami-ssh/0", b"EXPERIMENTAL-tatami-ssh-session-id-v0", True),
    "PkixKeyTrial": (
        b"tatami-ssh-pkix-key-trial/0",
        b"EXPERIMENTAL-tatami-ssh-pkix-key-session-id-v0",
        True,
    ),
    "PkixTrial": (
        b"tatami-ssh-pkix-trial/0",
        b"EXPERIMENTAL-tatami-ssh-pkix-session-id-v0",
        False,
    ),
}


def string(data):
    return len(data).to_bytes(4, "big") + data


def blob(key):
    return string(b"ssh-ed25519") + string(key)


def expand_label(secret, label, context, length=32):
    """RFC 8446 section 7.1 HKDF-Expand-Label, one SHA-256 block."""
    label = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(label)]) + label
    info += bytes([len(context)]) + context
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:length]


def exporter(label, context):
    """RFC 8446 section 7.5, starting from the exporter secret."""
    derived = expand_label(SECRET, label, hashlib.sha256(b"").digest())
    return expand_label(derived, b"exporter", hashlib.sha256(context).digest())


def longest(software):
    ident = b"SSH-2.0-" + software + b" "
    return ident + b"x" * (252 - len(ident)) + b" "


def vectors():
    cases = [
        ("base", V_C, V_S, KEY_1),
        ("other key", V_C, V_S, KEY_2),
        ("swapped", V_S, V_C, KEY_1),
        ("trailing space", V_C, V_S + b" ", KEY_1),
        ("maximum", longest(b"client"), longest(b"server"), KEY_1),
    ]
    for name, (alpn, label, binds_key) in PROFILES.items():
        for case, client, server, key in cases:
            if key == KEY_2 and not binds_key:
                continue  # The context has no key to change.
            fields = [alpn, client, server] + ([blob(key)] if binds_key else [])
            context = b"".join(map(string, fields))
            digest = hashlib.sha256(context).hexdigest()
            yield name, case, len(context), digest, exporter(label, context).hex()


def main():
    if sys.argv[1:] == ["--check"]:
        root = pathlib.Path(__file__).resolve().parent.parent
        path = root / "crates/tatami_ssh_quic/tests/session_binding_vectors.rs"
        text = path.read_text()
        missing = [v[:2] for v in vectors() if v[3] not in text or v[4] not in text]
        if missing:
            sys.exit(f"error: not in {path.name}: {missing}")
        print("session-binding vectors match")
    elif len(sys.argv) == 1:
        for v in vectors():
            print("|".join(map(str, v)))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
