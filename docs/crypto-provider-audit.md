# Cryptographic provider and QUIC backend audit

This audit records the first TCP/QUIC provider selections (round 4), shared
host identity (round 5), and the [RSA and P-256 provider boundary](#rsa-and-ecdsa-p-256-host-keys-round-6)
(round 6). The [TCP hybrid KEX update](#tcp-hybrid-kex-w-45) records the
changes to that profile; earlier version tables and validation results are
snapshots of their respective rounds. Unmet requirements such as RFC 9142's
mandatory KEX are listed in `specification-inventory.md`.

## Method

For the original selections, the review used the crate's own manifest and source in
the local registry (`~/.cargo/registry/src/*/<crate>-<version>/Cargo.toml`)
and the resolved graph of this workspace:

```sh
cargo tree -p tatami_ssh_tcp  --features kex           -e features -f '{p} {f}'
cargo tree -p tatami_ssh_keys --features ed25519       -e features -f '{p} {f}'
cargo tree -p tatami_ssh_quic --features quinn-backend -e features -f '{p} {f}'
cargo tree -p tatami_ssh_keys --no-default-features --features known-hosts,openssh-key -e normal -f '{p} {f}'
grep -m1 rust-version ~/.cargo/registry/src/*/<crate>-<version>/Cargo.toml
```

The portable set was additionally resolved in an isolated `#![no_std]`
scratch crate (`target/audit-crypto`, not committed) to confirm that no
`std` feature, `getrandom`, `libc` or C build appears in its normal
dependency graph. Bare-metal compilation on `thumbv7em-none-eabi` runs in
CI (`scripts/check-workspace.sh`) and passed for round 6. Advisory review used the RustSec database as
known to the author at the audit date; no automated `cargo audit` run was
possible offline and none is claimed.

## First interoperability profile

| Function | Algorithm | Specification | Provider |
|---|---|---|---|
| Key exchange | `curve25519-sha256` | [RFC 8731](https://www.rfc-editor.org/rfc/rfc8731.html), [RFC 5656 §4](https://www.rfc-editor.org/rfc/rfc5656.html#section-4) | `x25519-dalek` + `sha2` |
| Host-key signature | `ssh-ed25519` | [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709.html) | `ed25519-dalek` |
| Packet protection (both directions) | `aes128-gcm@openssh.com` | [RFC 5647](https://www.rfc-editor.org/rfc/rfc5647.html) construction; negotiation per [draft-miller-sshm-aes-gcm-01 §2](https://datatracker.ietf.org/doc/html/draft-miller-sshm-aes-gcm-01) and [OpenSSH PROTOCOL §1.6](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL) | `aes-gcm` |
| Compression | `none` only, both directions, by policy (W-44) | RFC 4253 §6.2 | — |
| Strict KEX | `kex-strict-c-v00@openssh.com` marker | [draft-ietf-sshm-strict-kex-02](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-strict-kex-02) | — |
| Extension negotiation | `ext-info-c` marker, `EXT_INFO` receive only | [RFC 8308 §2](https://www.rfc-editor.org/rfc/rfc8308.html#section-2) | — |
| Host fingerprint | `SHA256:` base64 (no padding) of the complete key blob | OpenSSH `ssh-keygen -l` convention | `sha2` + `base64ct` |

### Specification revisions pinned

- **draft-ietf-sshm-strict-kex-02** (published 22 July 2026, active). Rules
  used: markers only in the initial `KEXINIT`; enable when client offers
  `kex-strict-c[-v00@openssh.com]` and server offers the *matching*
  `kex-strict-s[-v00@openssh.com]` name (standard with standard, pre-standard
  with pre-standard — never mixed); `KEXINIT` must be the first packet
  received; only KEX-specific messages, `KEXINIT` and `NEWKEYS` before the
  initial KEX completes; each permitted message accepted the expected number
  of times; sequence numbers reset to zero after `NEWKEYS` is sent and after
  it is received, per direction; no wrap before initial KEX completes. Tatami
  offers **both** names, as §3.1 recommends.
- **draft-miller-sshm-aes-gcm-01** (published 10 November 2025, expired 14 May
  2026, no `draft-ietf-sshm-aes-gcm` successor existed at the audit date).
  Rules used: AEAD names appear only in `encryption_algorithms`; when the
  selected cipher is an AEAD, MAC negotiation is skipped and the MAC lists are
  ignored; `aes128-gcm@openssh.com` is the deployed vendor name for §2.1.
  OpenSSH PROTOCOL §1.6 points to this draft as its authority.
- **RFC 5647 §§6–7** for the construction: the 4-byte `packet_length` is
  additional authenticated data and is transmitted in clear; the 12-byte
  nonce is a 4-byte fixed field followed by an 8-byte invocation counter that
  is incremented as a 64-bit integer after every packet (both fields come
  from the derived IV); the 16-byte tag follows the ciphertext; padding is
  computed over `padding_length + payload + padding` to a multiple of the
  16-byte block; minimum padding 4.

### MAC-list policy under the AEAD rule

Tatami advertises only `aes128-gcm@openssh.com` as a cipher, so the peer can
never select a non-AEAD cipher from our proposal and MAC negotiation is
always skipped by the rule above. The `mac_algorithms` lists are still
required to be non-empty name-lists by RFC 4253 §7.1. Tatami sends
`hmac-sha2-256` in both directions purely to satisfy that syntax; it does
not implement an HMAC and the handshake state machine refuses to proceed
(`NoMacImplemented`) in the impossible case that a negotiated cipher is not
an AEAD. This is recorded as W-30 and as a compatibility gap in the
inventory rather than hidden.

## Selected crates (portable set)

In the original W-29 profile, the selected crates were pure Rust, `no_std`-capable, allocation only where noted, with no
C/assembly, OS or runtime dependency in the normal graph. The only `std`
edge in `cargo tree -e features` is `semver` inside `rustc_version`, which
is a **build-script** dependency of `curve25519-dalek` (compiler version
probing) and never part of the compiled library.

| Crate | Version | Features enabled | MSRV (`rust-version`) | Transitive notes | Entropy / secrets | Why it fits |
|---|---|---|---|---|---|---|
| `x25519-dalek` | 2.0.1 | `zeroize`, `static_secrets` (defaults off) | 1.60 | `curve25519-dalek` 4.1.4 (MSRV 1.60.0; `digest`, `zeroize`), `curve25519-dalek-derive` (proc-macro), `rand_core` 0.6.4 | Ephemeral secret built from 32 caller-supplied random bytes via `StaticSecret::from`; `zeroize` on drop; `Debug` on secrets is not derived | Maintained dalek-cryptography implementation of RFC 7748 X25519 with constant-time field arithmetic; `static_secrets` is needed only because the ephemeral secret is constructed from injected bytes rather than an RNG |
| `ed25519-dalek` | 2.2.0 | `zeroize` (defaults off) | **1.81** | `ed25519` 2.2.3, `signature` 2.2.0, `sha2` | Verification only; no signing keys are created (round 5: `SigningKey::from_bytes` derives the public key of a loaded host seed for a consistency check; Tatami never signs with it) | RFC 8032 verification with the strict validation the SSH ecosystem expects; same maintained family as above |
| `sha2` | 0.10.9 | none (defaults off) | unset in manifest; RustCrypto documents 1.41 for 0.10 | `digest` 0.10.7, `block-buffer`, `crypto-common`, `cpufeatures` (no-op on `thumbv7em`) | none | SHA-256 for the exchange hash, key derivation and fingerprints |
| `aes-gcm` | 0.10.3 | `aes`, `zeroize` (defaults off; no `alloc`, no `getrandom`). `aes` 0.8.4, `ghash` 0.5.1 and `polyval` 0.6.2 are also named directly, only to enable their `zeroize` features, which `aes-gcm` does not forward | 1.56 | `aes` 0.8.4 (1.56), `ghash` 0.5.1 (1.56), `polyval`, `ctr`, `aead` 0.5.2, `universal-hash`, `subtle` | Keys and nonces are supplied by the caller; the in-place detached API is used so no plaintext copy is made by the provider. AES round keys are wiped on drop (a build-time assertion in `gcm.rs` checks this) | RFC 5116/5647 AES-128-GCM with constant-time GHASH; RustCrypto AEAD API allows detached tags and in-place operation, which the SSH packet layout needs |
| `rand_core` | 0.6.4 | none | unset (crate documents 1.56 for 0.6) | none | Defines the `RngCore`/`CryptoRng` contract that portable code accepts by injection | Version the dalek 2.x crates expect; the host adapter supplies an implementation |
| `getrandom` | 0.2.17 | none; **only in `tatami_ssh_tcp/std`** | unset (crate documents 1.36) | OS syscalls | Host entropy for the `std` adapter only | Never present in portable builds; fallible API is surfaced rather than panicking |
| `zeroize` | 1.9.0 | `zeroize_derive` (defaults off) | **1.85** (original workspace MSRV) | proc-macro | Wipes shared secrets, derived keys and ephemeral scalars on drop | Standard secret-hygiene crate |
| `subtle` | 2.6.1 | none | unset (documents 1.60) | none | Constant-time equality for fingerprint/pin and tag comparison | Avoids early-exit comparison on secret-adjacent values |
| `base64ct` | 1.8.3 | `alloc` | **1.85** | none | none | Constant-time base64 for `SHA256:` fingerprints; no `std` |

The highest declared `rust-version` in the original portable set was 1.85
(`zeroize`, `base64ct`), equal to the workspace MSRV at selection.
`Cargo.lock` pinned the versions in this table at the time of selection.

Not selected: `ring`/`aws-lc-rs` for the SSH side (C/assembly, `std`), RSA
or ECDSA crates (out of profile), `chacha20poly1305` (the profile picks one
AEAD; ChaCha20-Poly1305 is a natural second and is *not* Terrapin-safe
without strict KEX, which is one more reason to land strict KEX first),
`hmac` for SSH packets (no non-AEAD cipher to pair it with; `hmac` is used
only for hashed `known_hosts` names, inside `tatami_ssh_openssh_compat`,
see the SHA-1 boundary below).

## TCP hybrid KEX (W-45)

For the RFC 10042 client, `tatami_ssh_tcp/kex` adds one KEM alongside
`x25519-dalek`. Selecting `ClassicalOnly` changes the offer at runtime; it
is not a separate Cargo build without the KEM.

- **ML-KEM-768:** [`fips203` 0.5.0](https://docs.rs/crate/fips203/0.5.0)
  (MIT OR Apache-2.0, declared Rust 1.85) is a pure-Rust `no_std` implementation
  of [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). Defaults are off;
  only `ml-kem-768` is enabled, not `ml-kem-512`, `ml-kem-1024` or
  `default-rng`. The normal dependency graph adds `sha3` for the KEM and
  uses `rand_core` 0.6, `subtle` and `zeroize`; it does not introduce an OS
  RNG. Tatami calls `keygen_from_seed(d, z)` with fresh caller entropy and
  `try_decaps` on an exact-length ciphertext. ML-KEM's implicit rejection
  yields a secret, not a ciphertext-validity flag; agreement is authenticated
  by the host signature on `H`.
- **SSH hashing:** TCP pins [`sha2` 0.11.0](https://docs.rs/crate/sha2/0.11.0)
  (Rust 1.85, defaults off) with `zeroize` for SHA-256 state and block
  buffers that process secrets in the combiner, transcript and KDF. This is
  **not** a workspace-wide upgrade: the key/fingerprint and Ed25519 paths
  still use `sha2` 0.10. The algorithm on the wire remains SHA-256.

**Evidence and limits.** Inspect the normal dependency graph without assuming
a host build proves bare-metal support:

```sh
cargo tree --locked -p tatami_ssh_tcp --no-default-features --features kex \
  --target thumbv7em-none-eabi -e normal -f '{p} {f}'
```

The provider's README describes NIST ACVP vectors in the upstream suite
(not all shipped in the crate) and timing measurements. Neither was rerun
for this review. Tatami's [`hybrid.rs`](../crates/tatami_ssh_tcp/src/hybrid.rs)
contains an OpenSSL ML-KEM fixture and independent Python `hashlib` values
for the SSH hash and key expansion. The [OpenSSH gate](../README.md#checks)
tests protocol interoperability, not the primitive in isolation. No third-party
audit or FIPS 140 module certification was verified for `fips203` or this
integration. The fixtures do not establish constant-time behavior on every target.

## QUIC/TLS diagnostic backend (host-only)

Selected after compiling against the exact releases below (the readiness
document's `quinn-proto + rustls` candidate is now the decision, W-31):

| Crate | Version | Features enabled | MSRV | Notes |
|---|---|---|---|---|
| `quinn-proto` | 0.11.18 | `rustls-ring`, `ring` (defaults off) | **1.85** | Sans-I/O QUIC state machine; no runtime. `Connection::crypto_session().export_keying_material(out, label, context)` exposes the TLS exporter (`src/crypto.rs` trait, `src/crypto/rustls.rs` impl over `rustls::quic::Connection::export_keying_material`); `Incoming::remote_address_validated()` and `may_retry()` expose address-validation state (`src/endpoint.rs`); `HandshakeData { protocol, server_name }` exposes the **negotiated** ALPN and SNI. The **offered** ALPN list is not exposed by quinn-proto; it is observable only through a rustls `ResolvesServerCert::resolve(ClientHello)` hook on the server. Version Negotiation is handled inside the endpoint and is not surfaced as an event. |
| `rustls` | 0.23.45 | `ring`, `std`, `tls12` (defaults off) | 1.71 | `std` is required by the QUIC API surface; this is why the backend feature enables `std`. `CertificateType::RawPublicKey` and `AlwaysResolvesServerRawPublicKeys` / `AlwaysResolvesClientRawPublicKeys` exist (`src/server/handy.rs`, `src/client/handy.rs`), so RFC 7250 raw public keys are an API possibility to be proven by the experiment in this round, not assumed. |
| `rustls-pki-types` | 1.15.1 | `std` | 1.60 | Certificate/key DER types |
| `rcgen` | 0.13.2 | `ring`, `pem` (defaults off) | unset | Generates the ephemeral **test** identity; never used for production identity. Originally locked `time` 0.3.45; [updated to 0.3.55](#post-10b-remediation). |
| `ring` | 0.17.14 | none | 1.66.0 | C and assembly; needs a C compiler at build time. Confined to the `quinn-backend` feature. |

Constraints recorded: the whole backend requires `std`; it never appears in
default, `tcp`-only or portable builds (`cargo tree -p tatami_ssh_quic` without
the feature shows no crypto crates); it exists for the diagnostic handshake
experiment only and settles no SSH-over-QUIC wire question.

Round 5 signs with an SSH host key through this backend: the in-memory
PKCS#8 is passed borrowed to `rustls::crypto::ring::sign::any_eddsa_type`;
whatever copy `ring` keeps inside its key object is outside Tatami's control.
Peer raw public keys are converted by `tatami_ssh_keys::spki` (pure Rust), and
`CertificateVerify` is verified by rustls with the provider's algorithms.

## Host-identity crates (round 5)

Added behind `tatami_ssh_keys/openssh-key` (host private-key container)
and, since round 6, `tatami_ssh_openssh_compat` (hashed hostnames; reached
only through `tatami_ssh_keys/openssh-hashed-hosts`), all portable
`no_std`, all off by default. Checked against the registry manifests and
sources and the resolved graph above (W-37, W-39, W-42):

| Crate | Version | Features enabled | MSRV (`rust-version`) | Transitive notes | Entropy / secrets | Why it fits |
|---|---|---|---|---|---|---|
| `ssh-key` | 0.6.7 | `alloc` only (defaults `ecdsa`, `rand_core`, `std` off) | 1.65 (edition 2021) | `ssh-encoding` 0.2.0 (1.60), `ssh-cipher` 0.2.0 (1.60; pulls the `cipher` 0.4 traits but no cipher implementation), `pem-rfc7468` 0.7.0 (1.60), plus the already-audited `sha2`, `signature`, `subtle`, `zeroize`, `base64ct` | Decodes the private section; its Ed25519 private key type zeroizes on drop. No RNG: `rand_core` is not enabled | Maintained RustCrypto parser for `openssh-key-v1`; decode-from-bytes API keeps file access in the host layer |
| `hmac` | 0.12.1 | none (defaults off) | unset (edition 2018) | `digest` 0.10.7 (`mac`) | none (salts are public) | HMAC-SHA1 for `\|1\|salt\|hash` hostnames only (`verify_slice`, constant time); dependency of `tatami_ssh_openssh_compat` only |
| `sha1` | 0.10.7 | none (defaults off) | unset (edition 2018) | `digest`, `cpufeatures` 0.2.17 (already present via `sha2`) | none | Hash for the legacy hashed-hostname format only; dependency of `tatami_ssh_openssh_compat` only |

For the Ed25519 profile, `ssh-key` features deliberately **not** enabled (round 6 enables `ecdsa` for P-256 import): `ed25519` (would pull
`rand_core` and its own seed→public derivation check, which Tatami performs
with `ed25519-dalek` instead), `encryption` (would pull `bcrypt-pbkdf` and
AES/ChaCha implementations; `grep bcrypt Cargo.lock` finds nothing, so no
KDF can run), `std`, `ecdsa`, `rsa`, `dsa`. `getrandom` is not in the graph of
`tatami_ssh_keys --features known-hosts,openssh-key`; `check-workspace.sh`
enforces that together with the absence of `rustls`/`ring`/`quinn`, of any
`std` feature, of `hmac`/`sha1`/`ssh-key` without their features, and of
`ssh-key`/`rustls`/`ring` in the portable `kex` graph of `tatami_ssh` and
`tatami_ssh_cli`. The round 5 MSRV was 1.85.

## SHA-1 boundary (round 6)

SHA-1 appears in Tatami for exactly one purpose: matching OpenSSH hashed
host names (`|1|salt|HMAC-SHA1(salt, name)`, written by `ssh-keygen -H` /
`HashKnownHosts`) in operator `known_hosts` files. No SSH signature
(`ssh-rsa` RSA/SHA-1, `ssh-dss`), key exchange (`diffie-hellman-group*-sha1`),
MAC (`hmac-sha1*`), fingerprint, pin, SSHFP digest (type 1) or TLS
exporter/signature operation uses it.

- **Code.** `tatami_ssh_openssh_compat` (portable, `no_std`, no `alloc`,
  `forbid(unsafe_code)`) depends on `hmac` 0.12.1, `sha1` 0.10.7 and
  `base64ct` 1.x (defaults off). Its public API is only
  `matches_hashed_hostname(stored_field, lookup_name) -> Result<bool,
  HashedHostnameError>` and the error enum: it validates the whole
  `|1|salt|hash` field (canonical padded base64, 20-byte salt and digest,
  field ≤ 128 bytes, name ≤ 1024 bytes) and compares with `verify_slice`.
  No writer, digest/HMAC function, hash state or re-export.
- **Feature.** `tatami_ssh_keys/openssh-hashed-hosts` (forwarded by the
  facade's `openssh-hashed-hosts`); off by default and not part of `kex`
  or `quic-diag`. Without it, any hashed entry, including `@revoked` and
  `@cert-authority` lines, is `KnownHostsError::Unsupported` and the
  facade reports `unsupported_configuration` before connecting. Plaintext
  `known_hosts`, SHA-256 fingerprints/pins, SSHFP and all handshakes work
  without it.
- **Dependency enforcement** (`scripts/check-sha1-boundary.py`, run by
  `check-workspace.sh`, with a `--self-test` of every rule): the resolved
  graphs of both `tatami_ssh` and `tatami_ssh_cli`
  (`cargo tree -e normal --target all`) for
  `std,tcp,kex,quic-diag,openssh-hashed-hosts` and `kex,openssh-hashed-hosts`
  reach `sha1`/`sha-1`/`sha1_smol`/`sha1-asm`/`sha1-checked` only through
  the compat crate, which only `tatami_ssh_keys` reaches; for
  `std,tcp,kex,quic-diag`, `std,tcp,kex`, `kex`, `std,tcp`, `quic-diag` and
  no features, neither the compat crate nor any SHA-1 package is reachable.
  From `cargo metadata` (resolved package ids and declared package names,
  so renames do not hide edges): only `tatami_ssh_keys` depends on the
  compat crate, and no other workspace package depends directly on `hmac`
  or a SHA-1 package. Sources: the compat crate's public items are exactly
  the two above; within `tatami_ssh_keys` only `src/known_hosts.rs` names
  the compat crate (or a manifest rename of it).
- **Algorithm configuration** (tests, separate from the graph):
  `tatami_ssh_tcp/tests/algorithm_policy.rs` checks that no advertised
  KEXINIT list contains a SHA-1 or DSA name (`ssh-rsa` is refused in the
  host-key/signature list only; as a public-key blob type it stays legal
  for RSA/SHA-2), that fingerprints and pins are SHA-256 (`ssh-keygen -lf`
  fixture) and that SSHFP uses fingerprint type 2 only (a `4 1` record is
  refused). `tatami_ssh_quic/tests/tls_algorithm_policy.rs` checks that the
  provider's and every verifier's signature schemes exclude
  `RSA_PKCS1_SHA1`/`ECDSA_SHA1_Legacy`, that no `_SHA` cipher suite exists,
  and that rustls's QUIC mode refuses a configuration without TLS 1.3 (the
  diagnostic configs enable TLS 1.3 only).
- **Limit of the claim.** The bundled TLS backend (`ring`, under
  `quic-diag`) contains SHA-1 code internally (for example for legacy
  signature verification it never offers here). Dependency checks cannot
  prove the physical absence of every SHA-1 instruction in a binary; the
  enforceable boundary is the dependency graph above plus the enabled
  algorithm configuration.

Ed25519 validation split (see the next section for RSA/P-256), confirmed in `ssh-key-0.6.7/src/private.rs` and
`src/private/ed25519.rs`:

| Check | Performed by |
|---|---|
| Magic `openssh-key-v1\0`; `nkeys == 1`; KDF must be `none` when unencrypted; `checkint1 == checkint2`; outer public key equals the private section's public key (`Error::PublicKey`); the embedded `seed \|\| public` repeats that public key; padding `1, 2, 3, …`; no trailing data | `ssh-key` |
| Encrypted containers (cipher ≠ `none`) are returned opaque, undecrypted | `ssh-key`; Tatami maps them to `PrivateKeyError::Encrypted` |
| Public key is the one derived from the seed (skipped by `ssh-key` without its `ed25519` feature) | Tatami (`ed25519-dalek` `SigningKey::from_bytes`) |
| `-----BEGIN OPENSSH PRIVATE KEY-----` armor present; input ≤ 16 KiB before decoding; only `ssh-ed25519` | Tatami |
| Regular file, size bound on the opened handle; on Unix no group/other permission bits | Tatami facade (`host::files`) |

Check integers alone do not establish key consistency; the derivation check
does. The PKCS#8 form (RFC 8410 §7 prefix plus seed) is built in
`Zeroizing` memory and never written.

## RSA and ECDSA P-256 host keys (round 6)

Decision W-43. Ed25519 stays the preferred host key; RSA/SHA-2 and ECDSA
P-256 are added for interoperability, each behind an explicit feature
(`tatami_ssh_keys/{rsa,ecdsa-p256}`, facade `rsa` / `ecdsa-p256`).

**Division of labour.** The portable crates (`no_std` + `alloc`, no C/asm)
parse blobs and signatures, apply the key policy and bind verification to
the negotiated scheme; a host-supplied `tatami_ssh_keys::provider::
SignatureProvider` performs only the final check. The facade implements it
in `host::signature` with `ring` 0.17.14 — already in the graph through
rustls 0.23.45 — so there is one audited provider for TCP and QUIC. Without a
provider (for example on bare metal) the TCP client offers `ssh-ed25519`
only; a forced RSA/P-256 list is a construction error, never a silent
fallback. `scripts/check-workspace.sh` checks that the portable key graph
with both features contains no `ring`, `rustls`, `getrandom`, `rsa` or
`std` feature.

| Operation | Where | Implementation |
|---|---|---|
| `ssh-rsa` blob, strict positive minimal `mpint`s; modulus odd, 2048–8192 bits; exponent odd, ≥ 3, ≤ 4 bytes | `tatami_ssh_keys::rsa` | own code, before any provider call |
| `rsa-sha2-256` / `rsa-sha2-512` verification (PKCS#1 v1.5, not PSS) | facade `host::signature` | `ring` `RSA_PKCS1_2048_8192_SHA256/512` over raw `(n, e)` |
| RFC 8332 shortened RSA signatures | `tatami_ssh_keys::rsa` | accepted by left-padding to the modulus length; empty or longer signatures rejected; never truncated |
| `ecdsa-sha2-nistp256` blob (curve name, 65-byte uncompressed point) and signature (strict non-zero `r`, `s` ≤ 32 bytes) | `tatami_ssh_keys::ecdsa` | own code |
| P-256 point validity, `r`/`s` < n | facade `host::signature` | `ring` `ECDSA_P256_SHA256_FIXED`; no low-S rule |
| SPKI ⇄ SSH blob (rsaEncryption + `NULL`; id-ecPublicKey + prime256v1 + uncompressed point) | `tatami_ssh_keys::spki` | own strict DER; canonical re-encoding only |
| OpenSSH RSA / P-256 private key import | `tatami_ssh_keys::openssh_key` | `ssh-key` 0.6.7 parsing (feature `ecdsa` → `sec1` 0.7.3, `base16ct` 0.2.0); RSA CRT exponents `d mod (p−1)`, `d mod (q−1)` and the checks `p·q = n`, `d < n` with `crypto-bigint` 0.7.12 (no constant-time import guarantee; see the [post-10B remediation](#post-10b-remediation)) |
| TLS `CertificateVerify` with the same key (QUIC) | `tatami_ssh_quic` | rustls `any_supported_type` on `ring`: RSA-PSS or ECDSA P-256/SHA-256 in TLS 1.3 (never PKCS#1 v1.5); scheme must match the key type |

**Signature scheme binding.** The signature label must equal the negotiated
scheme and the presented `K_S` must be of that scheme's key type, both
before any cryptographic work. `ssh-rsa` (RSA/SHA-1) is not a
`SignatureScheme` value, so it can be neither offered nor accepted; as a
public-key blob name it stays legal. Client order: `ssh-ed25519`,
`ecdsa-sha2-nistp256`, `rsa-sha2-512`, `rsa-sha2-256` (OpenSSH's order for
these), overridable with `HandshakeConfig::host_key_algorithms` (current CLI:
`tatami handshake --host-key-algorithms LIST`).

**RUSTSEC-2023-0071 (`rsa` crate, Marvin timing attack, no patched
version).** Not applicable: the `rsa` crate is not a dependency (the facade
graph check fails the build if it appears). No RSA private-key operation is
network-facing through any RustCrypto code. RSA *verification* uses public
data only. RSA *signing* happens only in `ring` inside TLS (QUIC server with
an RSA host key), the provider rustls already uses. Importing an RSA key
computes the CRT exponents with `crypto-bigint`, locally and once, from a
file the operator supplies; no decryption or signing is performed there.

**Load-time checks (QUIC host keys).** `ring` validates the RSA components it
uses (`p`, `q`, `dP`, `dQ`, `qInv`, sizes; it never uses `d`) and re-derives
EC and Ed25519 public keys. The provider's public key must equal the file's
SSH blob and the canonical SPKI, and a probe message is signed with the TLS
scheme and verified against the public key, so a key that cannot produce
valid signatures is refused before any socket exists.

**Limitations.** `ring` signs only with 2048-, 3072- and 4096-bit RSA keys
with `e ≥ 65537`, so larger RSA host keys work on TCP (verification) but not
as QUIC server identities. `ssh-key` 0.6.7 expects 32-byte P-256 scalars;
OpenSSH writes a minimal `mpint`, so about one P-256 key in 256 (a 31-byte
scalar) is refused as malformed. ECDSA P-384/P-521, DSA, `sk-*` keys and
certificates remain unsupported. Point validity is left to the provider:
an off-curve P-256 key parses but can never verify.

## SSH composite verification (9D.1 B3, 2026-12-30)

**Historical offline decision (superseded by 9D.2 below):** prefer `fips204` 0.5.2 for further Rust 1.85 evaluation,
reuse strict dalek verification, and keep P-384/SHA-384 behind the existing
host provider boundary. `ml-dsa` 0.1.3 also passed the vectors but exceeds
our MSRV. Neither candidate is approved for live use. In particular, a
portable build is not evidence that verification fits a device stack.
No workspace dependency, offer, trust decision or signing path changes.

### What must verify

[SSHM draft-04 §§4.1–4.2 and 7](https://www.ietf.org/archive/id/draft-ietf-sshm-composite-sigs-04.html#section-4.2)
requires **both** checks for the same scheme, key and message. Bind both
outer SSH type strings to the expected algorithm, consume exactly the two
SSH strings in each blob and reject malformed input, missing providers or
either failure. Never retry as a standalone algorithm. Do not reuse either
component key standalone or in another composite. Provisioning and agent
policy must enforce this; a valid signature cannot establish key history.

For the original SSH message `M`, construct
`M' = ASCII("CompositeAlgorithmSignatures2025") || Label || 0x00 || SHA-512(M)`.
The SSH composite context is empty: **one** zero length octet and no
context bytes. No SSH string framing, terminators or hex encoding inside
`M'`. Use pure ML-DSA on `M'` with **`ctx = Label`**, not empty context,
HashML-DSA or a second application prehash. The classical verifier gets
`M'` directly, without the ML-DSA context parameter.

| Scheme and exact ASCII Label | Public-key payload | Signature payload | Classical check |
|---|---|---|---|
| `ssh-mldsa44-ed25519` · `COMPSIG-MLDSA44-Ed25519-SHA512` | 1312 bytes then 32 raw bytes | 2420 bytes then 64 raw bytes | Ed25519, not Ed25519ph; `M'` = 127 bytes |
| `ssh-mldsa87-p384` · `COMPSIG-MLDSA87-ECDSA-P384-SHA512` | 2592 bytes then SSH `string Q` (97-byte uncompressed SEC1 point) | 4627 bytes then SSH `mpint r`, `mpint s` | ECDSA P-384; provider hashes the 130-byte `M'` with SHA-384 |

**Peer source check, not interop.** OpenSSH 10.7 cites draft-01 for P-384.
The portable `V_10_7_P1` [Ed25519](https://github.com/openssh/openssh-portable/blob/V_10_7_P1/ssh-mldsa-eddsa.c)
and [P-384](https://github.com/openssh/openssh-portable/blob/V_10_7_P1/ssh-mldsa-ecdsa.c)
serializers and verification paths agree on these labels, empty SSH context,
ML-DSA context, nested key encoding and P-384 integer framing. No discrepancy
identified in those fields; the later live trial is recorded below.
See [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html) for component
sizes and [RFC 4251 §5](https://www.rfc-editor.org/rfc/rfc4251.html#section-5)
for SSH strings and integers.

For `ring` fixed format, require canonical positive SSH integers, remove
only required sign padding, reject magnitudes over 48 bytes and left-pad
each to 48 bytes for `r || s`. Let the provider validate the point and
scalar ranges. Neither DER nor two fixed-width fields are the SSH input.

### Candidates and build evidence

Exact direct pins, **defaults off** throughout. Licenses and Rust floors
are from published manifests unless noted. The ML-DSA releases were the
latest non-yanked versions seen in the crates.io index on the review date.

| Provider | Enabled features; license; MSRV | Maintenance and verification boundary |
|---|---|---|
| [fips204 0.5.2](https://docs.rs/fips204/0.5.2/) | `ml-dsa-44`, `ml-dsa-87` only; MIT OR Apache-2.0; 1.85 | IntegrityChain, released Dec 20 after two December fixes. `SerDes::try_from_bytes` and `Verifier::verify(message, signature, ctx)`. `no_std`, no `alloc`, no default RNG or level 65. No independent assurance inferred from the name. |
| [ml-dsa 0.1.3](https://docs.rs/ml-dsa/0.1.3/) | none; Apache-2.0 OR MIT; **1.87** | RustCrypto/signatures, released Dec 9; README explicitly warns of no independent audit. `VerifyingKey::decode`, `Signature::try_from`, `verify_with_context(message, ctx, signature)`. `no_std`, no `alloc`, `getrandom` or PKCS#8; expanded matrix cached inline. |
| `ed25519-dalek` 2.2.0 | `zeroize`; BSD-3-Clause; 1.81 | Existing maintained dalek 2.x API in `tatami_ssh_keys/src/ed25519.rs`: `verify_strict`, no relaxed verification or provider allocation. Check the curve dependency below. |
| `sha2` 0.10.9 | none; MIT OR Apache-2.0; manifest unset | Existing RustCrypto 0.10 line, not newest major API series; `Sha512` works without `std` or `alloc`. |
| [ring 0.17.14](https://docs.rs/ring/0.17.14/ring/signature/static.ECDSA_P384_SHA384_FIXED.html) | `alloc` as in the facade; Apache-2.0 AND ISC; 1.66 | Maintained 0.17 line; `UnparsedPublicKey` with `ECDSA_P384_SHA384_FIXED`. No separate P-384 or SHA-384 dependency. Native C/assembly and `getrandom` dependency even though verification needs no entropy. Host only here; not standalone SSH P-384 support. |

**Isolated builds.** A scratch workspace under ignored `target/` used
Cargo 1.85.0 `build --release --lib --locked --target thumbv7em-none-eabi`
with a `#![no_std]` re-export library for `fips204` (both levels), dalek
and `sha2`: passed, no `std`, `alloc` or `getrandom` in the normal target
graph. This did not link or execute firmware. On that target `cargo check`
rejected `ml-dsa`, `module-lattice` 0.2.7 and `ctutils` 0.4.9 at the 1.87
floor; the separate `ring` check failed in `getrandom` 0.2.17 (unsupported
target). No newer-toolchain bare-metal result or portable P-384 selection.

**Measured dependency cost.** On `x86_64-unknown-linux-gnu`, count unique
name/version pairs from scratch `cargo tree --locked --prefix none -e normal`
and `-e normal,build`, including proc macros, excluding the root. The
`ed25519-dalek` + `sha2` baseline was 19/22. Adding each independently:

| Addition | Alone normal / with build | Increment over baseline | Main extra edges |
|---|---:|---:|---|
| `fips204` | 15 / 16 | +5 / +5 | itself, `sha3` 0.10.9, `keccak` 0.1.6, `rand_core` 0.6.4 and `zeroize_derive` 1.5.0 |
| `ml-dsa` | 14 / 15 | +12 / +13 | `module-lattice`, `shake` 0.1.0, `keccak` 0.2.2, parallel `digest` 0.11 and `signature` 3 families |
| `ring` | 5 / 8 | +4 / +7 | itself, `untrusted`, `getrandom`, `libc`; `cc` toolchain |

These are not workspace deltas or binary sizes. All four supporting
`fips204` additions already appear in the workspace lock, as does `ring`;
actual feature unification and linked code cost remain unmeasured.

### Advisory review

Manually matched scratch lock package names and version ranges against
[RustSec advisory-db at 3231c62](https://github.com/RustSec/advisory-db/tree/3231c6234257742c4c9db43aa07cf9eaad7f9279/crates).
No applicable outstanding entry found for that resolution. This was not
`cargo audit`, a security proof or clearance of the workspace lock.

- [RUSTSEC-2026-0682](https://rustsec.org/advisories/RUSTSEC-2026-0682.html): possible 32-bit overflow during `fips204` verification of untrusted inputs, no known trigger; patched **≥0.5.1**. Directly relevant to verification.
- [RUSTSEC-2026-0707](https://rustsec.org/advisories/RUSTSEC-2026-0707.html): target/compiler-dependent branches on secret coefficients in private operations; patched **≥0.5.2**. Keep this floor even for public verification.
- [RUSTSEC-2025-0144](https://rustsec.org/advisories/RUSTSEC-2025-0144.html): RustCrypto `ml-dsa` signing-time decomposition leak; patched **≥0.1.0-rc.3**, covered by 0.1.3.
- `ed25519-dalek` 2.2.0 clears RUSTSEC-2022-0093. **Workspace difference:** `curve25519-dalek` 4.1.3 clears RUSTSEC-2024-0344 but is in range for [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) (on this line, nightly x86-64 AVX-512 backend; stable tests do not exercise it). Scratch resolved patched 4.1.4; 9D.2 subsequently updated both locks.
- `ring` 0.17.14 clears RUSTSEC-2025-0009 (≥0.17.12); RUSTSEC-2025-0007 was withdrawn and RUSTSEC-2025-0010 concerns pre-0.17. `sha2` clears RUSTSEC-2021-0100; both `keccak` versions clear RUSTSEC-2026-0012. RustCrypto's `cmov` 0.5.4 and `ctutils` 0.4.9 clear RUSTSEC-2026-0003 and -0385 respectively.

### Public example results and memory limits

Used only the **Public key** and signature hex dumps in the
[draft-04 examples](https://www.ietf.org/archive/id/draft-ietf-sshm-composite-sigs-04.txt),
checking offsets and outer lengths. Complete key/signature blobs were
1371/2511 and 2717/4755 bytes respectively. Both sign the same 42 ASCII
bytes `Was I sleeping, while the others suffered?` without a newline.
The P-384 example has two 48-byte magnitudes. The scratch harness used
only library cryptography, no private inputs, generation or signing.

`cargo run --release --locked` on x86-64 Linux passed for **both examples**
with each ML-DSA provider on Rust 1.100.1 and again with `fips204` on
1.85.0. Each row ran independently from the original, asserting both
component results before combining them:

| Input | ML-DSA | Classical | Composite |
|---|---|---|---|
| Published | pass | pass | pass |
| XOR 1 into first message byte, rebuild `M'` | fail | fail | fail |
| XOR 1 into first ML-DSA signature byte | fail | pass | fail |
| XOR 1 into final Ed25519 or ECDSA `s` byte | pass | fail | fail |
| ML-DSA context empty instead of Label, unchanged `M'` | fail | pass | fail |

**Measured, not stack budgets.** Rust 1.100.1 release host `size_of` in
bytes and requested worker stack KiB (last overflow → first success in a
coarse sweep, fresh process per size, key decode plus the five checks):

| Provider | Decoded ML key 44 / 87 | Decoded ML signature 44 / 87 | 44 worker KiB | 87 worker KiB |
|---|---:|---:|---:|---:|
| `fips204` | 4192 / 8288 | API takes encoded arrays 2420 / 4627 | 96 → 128 | 192 → 256 |
| `ml-dsa` | 24672 / 73824 | 5152 / 9280 | 96 → 128 | 320 → 384 |

On Rust 1.85.0 `fips204` gave 96 → 128 and **256 → 320** KiB. Dalek
key/signature objects were 192/64 bytes; the P-384 adapter used a 96-byte
fixed signature. These sizes exclude provider temporaries. The worker
includes harness copies, classical verification and runtime overhead;
requested sizes are not high-water measurements or safe minima. No heap
needed by the no-alloc provider subset by design; host allocator calls,
`ring` scratch space and peak heap were not instrumented. Budget separately
for retained wire data, concurrent sessions and caller frames. Measure on
actual targets before integration. These fixed public examples do not test
general `mpint` handling, the project parser, live SSH transcripts, rekey,
agent behavior or peer interoperability. Repeat advisory and resource
checks against the proposed integrated lock and build profiles.

### Integrated hosted verification (9D.2)

The optional `tatami_ssh` features `composite-44` and `composite-87` select
`fips204 = 0.5.2` with defaults off and only the corresponding ML-DSA level.
The former uses `ed25519-dalek` 2.2.0 strict verification; the latter uses
`ring` 0.17.14 P-384/SHA-384 fixed verification. Both use `sha2` 0.10.9.
Only `fips204` is new to the workspace lock. Portable crates validate framing
and dispatch the complete key and proof to a `SignatureProvider`; they do
not link this worker or native P-384 code. No embedded verifier is claimed.

The [production-path vectors](../crates/tatami_ssh/tests/composite_provider.rs)
pass for both draft-04 public examples with the construction above. Wrong
messages, either changed component, wrong keys or labels, incorrect ML-DSA
context, invalid points/scalars and missing or refusing providers fail.
The [live matrix](tatami-ssh-pqc-roadmap.md#9d2--tcp-interoperability)
checks both roles and protected rekey with OpenSSH 10.7p2.

**Resource observations, Linux x86-64.** Separate debug and release test
processes on Rust 1.85.0 and stable 1.101.0 all passed with a 2 MiB test
thread stack (`RUST_MIN_STACK=2097152`) for the full live path: initial host
proof, local agent-reply verification and rekey. Separate subprocesses also
passed repeated fixture verification on a 128 KiB caller stack. That smaller
size was not tested for complete SSH connections. These are tested provisions,
not measured peaks, safe minima or guarantees on other platforms.

One lazily started 4 MiB verifier thread per process serializes work. Eight
jobs may wait behind one running job. Each carries at most 2,717 key bytes,
4,757 signature bytes and a 64-byte digest (67,842 bytes for nine such sets,
excluding metadata, allocator, caller and transport storage). Saturation,
worker failure or timeout rejects verification. `provider()` caps each wait
at five seconds; `provider_with_deadline` also takes an absolute `Instant`
and cancellation flag polled at most every 10 ms while waiting. In-flight
cryptography is not preempted. Expired results are discarded. The synchronous
driver rechecks its deadline before trust or advancing a verified login.

**Integrated lock audit.** `cargo-audit` 0.23.0, RustSec `3231c62` as above,
`--no-yanked`, compared with `d595448`: upgrading `curve25519-dalek` from
4.1.3 to 4.1.4 in both locks resolves RUSTSEC-2026-0620. Neither it nor
`fips204` 0.5.2 matched a remaining advisory. No new matches. The audit
still exited 1: 12 existing workspace findings (previously 13), four in
`fuzz/protocol` (previously five). These are package matches, not a runtime
reachability assessment. Track separately; no unrelated upgrades here.

| Scope | Package | RUSTSEC-2026 identifiers |
|---|---|---|
| Both | `crypto-bigint` 0.5.5 | 0387 |
| Both | `serde_json` 1.0.151 | 0649, 0650, 0659 |
| Workspace | `quinn-proto` 0.11.18 | 0523, 0524 |
| Workspace | `rustls` 0.23.45 | 0346, 0347, 0348, 0349 |
| Workspace | `rustls-webpki` 0.103.15 | 0382 |
| Workspace | `time` 0.3.45 | 0009 |

## Secret handling rules applied

- TCP draws from the caller's `rand_core::CryptoRngCore` at **setup**, via
  fallible `try_fill_bytes` (`getrandom` in the `std` adapter). In order:
  16-byte public cookie; if offering hybrid, independent 32-byte ML-KEM
  seeds `d` and `z`; 32-byte X25519 scalar; independent 32-byte padding
  seed. That is 144 bytes when hybrid is offered (even on classical fallback),
  80 for `ClassicalOnly`. The padding generator supplies packet padding only,
  never KEX entropy. Use fresh draws and ephemeral keys for every session
  ([RFC 10042 §5](https://www.rfc-editor.org/rfc/rfc10042.html#section-5)).
- Tatami wraps the ML-KEM seeds and component secrets or uses provider types
  that zeroize on drop, including the decapsulation key and X25519 scalar.
  Encoded `K` and derived keys/IVs are also zeroized. This is not a guarantee
  that every transient compiler or provider copy is wiped.
- AES-GCM traffic keys: the AES round keys are wiped when a direction is
  replaced, retired or dropped. The GHASH key is wiped by `polyval`'s
  portable backends only; its CLMUL/PMULL backends (x86, AArch64 hosts) keep
  no wipe in 0.6.2.
- Handshake reports contain public metadata and outcomes, not seeds, private
  keys or shared secrets. Use only synthetic key material in fuzz fixtures.
- Signature verification uses `ed25519_dalek::VerifyingKey::verify_strict`.
- Host private keys (round 5): read into a zeroizing buffer reserved past
  the size bound so it never reallocates; the seed and the PKCS#8 form live
  in `Zeroizing`; `Ed25519HostPrivateKey` and `HostKeyIdentity` print only
  the public fingerprint in `Debug`; `PrivateKeyError` carries no key bytes.
  Transient copies inside `ssh-key` and `ring` are outside Tatami's control.

## QUIC dependency review

### Results (9E.0, 2026-12-31)

`cargo-audit` 0.23.0 `--no-yanked` with RustSec [`2c08579`](https://github.com/rustsec/advisory-db/commit/2c08579b19db877c22036ec4984dbabc8351daa2) (2026-12-31, 1,720 advisories), no target filter, the same database before and after. Yanked releases were therefore not checked. Compiler gates: stable 1.101.0 and Rust 1.85.0, x86-64 Linux.

| Lock | Before | After | Exit status after |
|---|---:|---:|---:|
| Workspace | 12 | 5 | 1 |
| `fuzz/protocol` | 4 | 4 | 1 |
| `fuzz/wire-core` | 0 | 0 | 0 |

All seven QUIC/TLS matches are gone and none is new. Only three locked versions changed: `quinn-proto` 0.11.18 → 0.11.19 (direct), `rustls` 0.23.45 → 0.23.46 (direct and through `quinn-proto`), `rustls-webpki` 0.103.15 → 0.103.16 (through `rustls`). Provider features are unchanged: `ring` only, no AWS-LC, Brotli or zlib. The backend stays absent from default and portable library builds. The default CLI includes it.

| RUSTSEC-2026 | Applicability to Tatami before the update |
|---|---|
| 0523 stream limits | Accepting peer-opened bidirectional streams. The shipped diagnostic advertises zero streams and never calls `accept`, but the limit bypass reached the transport. Directly relevant to the 9E stream fixtures. |
| 0524 Retry token | **Applicable.** `tatami handshake --transport quic` is a QUIC client; a malicious server or on-path observer of the Initial could abort it. |
| 0346 session `Debug` | Not reached: no custom session store, resumption disabled. |
| 0347 ECH rejection | Not reached: ECH is never configured. |
| 0348 Brotli | Not compiled: the feature is off. |
| 0349 cached group | Not reached: `Resumption::disabled()` stores nothing. Would matter to a hybrid preference with a session store. |
| 0382 distrusted intermediates | Raw keys and certificate pins do not build paths. `--root-cert` does, against the single root the operator supplies; relevant only if that root permits such a path. Tests use private roots. |

**webpki floor.** `rustls` 0.23.46 through 0.23.49 still accept webpki 0.103.14, so raising `rustls` alone leaves an affected resolution possible. `quinn-backend` therefore names `rustls-webpki` ≥0.103.16 directly, without using it. Cargo refuses 0.103.15 in any lock containing the backend, including downstream ones. Remove the entry when upstream raises its own floor.

**Residual findings**, tracked separately from this change:

| Package | RUSTSEC-2026 | Scope and next action |
|---|---|---|
| `crypto-bigint` 0.5.5 | 0387 | **Production, `openssh-key` with RSA.** Host-key import multiplies `p·q` and reduces `d` modulo `p-1` and `q-1`: secret inputs, local process, once per load. The advisory now recommends ≥0.7.9; the 0.7 line needs Rust 1.87. Needs an API port and an MSRV decision, or a different way to obtain the CRT exponents. Do before RSA host keys leave the diagnostic. |
| `serde_json` 1.0.151 | 0649, 0650, 0659 | Tests and fuzz oracles only, parsing Tatami's own output. 1.0.157 declares Rust 1.71: update both locks in the next maintenance change. |
| `time` 0.3.45 | 0009 | `rcgen` test certificates; the affected RFC 2822 parser is not called. The fix needs Rust 1.88, so it waits for an MSRV change or a new certificate generator. |

Evidence for the update alone, without the 9E harness: `make test-quic`, `test-cli`, `check-portable`, `check-msrv`, and the workspace script on both compilers. A version change is not proof that no other defect is reachable.

**Hybrid TLS provider comparison (disposable).** The `ring` provider in `rustls` 0.23.46 has X25519, P-256 and P-384 only. An isolated manifest under ignored `target/` enabled `rustls/aws_lc_rs` (`aws-lc-rs` 1.20.0, `aws-lc-sys` 0.48.0) next to the same QUIC crate, restricted to `X25519MLKEM768`. All three [9E profiles](quic-bootstrap.md#6-round-9e-results) completed; results are listed there. It built in about 16 s on this host with GCC 16.2.1 and neither CMake nor NASM. On stable its fresh lock (webpki 0.103.17) had no advisory matches. Rust 1.85.0 also passed, but only with `time` held at 0.3.45, which brings back 0009 as in the workspace. To reproduce, depend on this crate with `quinn-backend,test-util` and on `rustls` `=0.23.46` with `aws_lc_rs`, include `tests/support/mod.rs`, and set both providers to `aws_lc_rs::default_provider()` and both group lists to `X25519MLKEM768`. It compiles a second C/assembly library besides `ring`, and was not tried on macOS or other targets. Neither provider offers `SecP384r1MLKEM1024`; AWS-LC's standalone `MLKEM1024` is a different group. No provider change is made or proposed here.

### Test and fuzz JSON oracle update (2027-01-01)

`cargo-audit` 0.23.0 `--no-yanked` against refreshed RustSec [`013a20c`](https://github.com/rustsec/advisory-db/commit/013a20c60ebd033bb2a202ec0b133343eb0e54df) (`2027-01-01T10:10:19+01:00`), no target filter, same database before and after; yanked releases were not checked. Updating only `serde_json` (`1.0.151` → `1.0.157`, declared MSRV 1.71) in `Cargo.lock` and `fuzz/protocol/Cargo.lock` removed [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html), [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html) and [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html) with zero transitive churn (`fuzz/wire-core/Cargo.lock` unchanged). The 9E.0 QUIC floors (`quinn-proto` ≥0.11.19, `rustls` ≥0.23.46, `rustls-webpki` ≥0.103.16) and `ring`-only provider graph are unchanged.

| Lock | Before | After | Exit before / after | Remaining matches |
|---|---:|---:|---|---|
| Workspace (`Cargo.lock`) | 5 | 2 | 1 / 1 | `crypto-bigint` 0.5.5 (`RUSTSEC-2026-0387`), `time` 0.3.45 (`RUSTSEC-2026-0009`) |
| `fuzz/protocol/Cargo.lock` | 4 | 1 | 1 / 1 | `crypto-bigint` 0.5.5 (`RUSTSEC-2026-0387`) |
| `fuzz/wire-core/Cargo.lock` | 0 | 0 | 0 / 0 | None |

- **`crypto-bigint` 0.5.5 (`RUSTSEC-2026-0387`):** remains in `tatami_ssh_keys/openssh-key` for local RSA CRT exponent computation on secret private-key inputs; non-yanked patched releases (`≥0.7.9`) require Rust 1.87. Keep as a blocker before expanding RSA private-key use beyond the diagnostic observer.
- **`time` 0.3.45 (`RUSTSEC-2026-0009`):** pulled only by `rcgen` 0.13.2 (`tatami_ssh_quic/quinn-backend` test certificate generation); the vulnerable RFC 2822 parser is not called, and patched `≥0.3.47` requires Rust 1.88.

### Post-10B lockfile review

At `d8335f2`, cargo-audit **0.23.0** refreshed RustSec to [`4aa6f0f`](https://github.com/RustSec/advisory-db/commit/4aa6f0f063d6bc82de71ffb96c2e6ac5477029e2) (database commit 2027-01-01 20:21 UTC, 1,729 advisories). Both sides of the disposable trial below used this same checkout, `--no-fetch --no-yanked --json --file`, no filters or ignores. Unlike the [earlier audit](#test-and-fuzz-json-oracle-update-2027-01-01), a separate [live crates.io sparse-index check](dependency-monitoring.md) covered every locked registry version. These are local results, not GitHub Dependabot data or an approval.

| Lock | Packages, current → trial | Vulnerability matches, current → trial | Scanner exit, current → trial | Yank warnings on both |
|---|---:|---|---|---|
| `Cargo.lock` | 132 → 137 | 0387 and 0009 → none | 1 → 0 | `pin-project-lite` 0.2.17 and the three serde packages below |
| `fuzz/protocol/Cargo.lock` | 85 → 90 | 0387 → none | 1 → 0 | `serde`, `serde_core`, `serde_derive` 1.0.229 |
| `fuzz/wire-core/Cargo.lock` | 17 → 17 | none → none | 0 → 0 | none |

No RustSec advisory warnings. The separate index check covered 123/75/15 registry versions before and 128/80/15 after. Investigate the yanks separately; they are not additional vulnerability IDs.

- **Higher priority: [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html).** `crypto-bigint` 0.5.5 is used by [`openssh_key.rs`](../crates/tatami_ssh_keys/src/openssh_key.rs) with RSA enabled. Import checks the product and computes CRT exponents on private inputs. Do not claim constant-time behavior. No assessment here of practical exploitability. This is distinct from RSA public signature verification. Keep private RSA loading out of new server paths pending a reviewed port. RustSec's machine range starts at 0.7.6, but 0.7.6–0.7.8 are yanked. Use at least 0.7.9 (Rust 1.87) for review.
- **Lower observed exposure: [RUSTSEC-2026-0009](https://rustsec.org/advisories/RUSTSEC-2026-0009.html).** `cargo tree --locked --workspace --all-features -e features -i time` and `cargo tree --locked -p tatami_ssh_cli -e features -i time` show `time` 0.3.45 through `rcgen` 0.13.2 directly and via `yasna` 0.5.2. The optional QUIC diagnostic is enabled in the default CLI. Only `alloc` and `std` are active on `time`, **not `parsing`**. The [identity adapter](../crates/tatami_ssh_quic/src/diag/identity.rs) generates certificates; no route to the affected RFC 2822 parser from untrusted bytes was found in either graph. This is not a waiver; review again on feature changes. Fix: 0.3.47 or later (1.88 for that release).

**Disposable trial, not adopted.** Pinning `crypto-bigint` 0.7.9 (defaults off, `zeroize`) in both affected graphs added `cpubits` 0.1.1, `ctutils` 0.4.9, `cmov` 0.5.4, `num-traits` 0.2.19 and build dependency `autocfg` 1.5.2. Workspace `time` 0.3.47 also moved `time-core` to 0.1.8 and `num-conv` to 0.2.2. Wire-core's lock stayed identical. A compatible bigint requirement alone selected 0.7.12; the trial deliberately resolved 0.7.9. Changing only the compiler would not remove either finding.

Rust 1.85 rejected the proposed floor. With 1.88, porting `mul_wide` to the library's `widening_mul` and dropping the obsolete `Encoding` import fixed the importer build. Checking the protocol fuzz workspace with 1.88 also required replacing an unrelated nightly `if let` guard with a tuple match. Workspace all-target/all-feature and both fuzz checks passed on 1.88 and stable 1.101.0 after those trial-only edits. On 1.88, portable and `thumbv7em-none-eabi` checks, 112 keys tests, 11 isolated OpenSSH import tests, 282 TCP tests, 9 stock login/command tests, 28 pinned composite tests, 122 QUIC and 8 QUIC CLI tests passed. Replayed 15 private-key and 71 handshake seeds; no mutation campaign or timing-security measurement. These counts describe the isolated `d8335f2` trial, not the later fixed-MTU baseline.

**At the time of the trial:** a common 1.88 minimum would also drop 1.85 support for unaffected consumers and require CI, Makefile and documentation changes. The trial changed no tracked resolution, feature or MSRV, leaving both findings open.

### Post-10B remediation

**1 January 2027 · adopted under [W-56](decisions.md#w-56--common-rust-188-minimum).** The [failed hosted audit at `ecaa46c`](https://github.com/ekline/tatami-ssh/actions/runs/53240996016/job/164875990943) was reproduced locally before editing. Local `make audit` before and after used cargo-audit 0.23.0, RustSec [`4aa6f0f`](https://github.com/RustSec/advisory-db/commit/4aa6f0f063d6bc82de71ffb96c2e6ac5477029e2) (1,729 advisories), the same unfiltered scanner settings and a separate live sparse-index check. The advisory update (`e67a007`) cleared both IDs; the separate yank cleanup (`d9c9f27`) cleared the warnings. No advisory warnings, ignores or exceptions.

| Lock | Packages before → after | Vulnerabilities | Scanner exit | Yanks | Registry versions checked after |
|---|---:|---:|---:|---:|---:|
| `Cargo.lock` | 132 → 137 | 2 → 0 | 1 → 0 | 4 → 0 | 128 |
| `fuzz/protocol/Cargo.lock` | 85 → 90 | 1 → 0 | 1 → 0 | 3 → 0 | 80 |
| `fuzz/wire-core/Cargo.lock` | 17 → 17 | 0 → 0 | 0 → 0 | 0 → 0 | 15 |

- **RUSTSEC-2026-0387:** the optional `tatami_ssh_keys` manifest now requires `crypto-bigint` 0.7.12 (compatible 0.7 releases, defaults off, `zeroize` only). Both affected trees resolve only 0.7.12; the five new packages match the trial above. `Uint::widening_mul` returns `(low, high)`; the importer requires zero high half and an exact modulus match. Magnitudes are bounded before padding, and both halves and the nonzero divisor use zeroizing storage. The OpenSSL PKCS#1 comparison, inconsistent and oversize key tests, and embedded RSA import build passed. No constant-time guarantee, new private RSA server use or change to public verification.
- **RUSTSEC-2026-0009:** the **application lock**, not a direct requirement, selects `time` 0.3.55, `time-core` 0.1.9 and `num-conv` 0.2.2. Both `cargo tree` checks above still show only `time` features `alloc` and `std` through `rcgen` and `yasna`, not `parsing`. No provider or diagnostic feature changes.
- Both affected locks moved `serde`, `serde_core` and `serde_derive` together to 1.0.230; the workspace also moved `pin-project-lite` to 0.2.19. Wire-core stayed byte-identical. No unrelated version upgrades.

**Local acceptance at `4132f0b`, not the disposable trial.** Rust 1.88.0 and stable 1.101.0 each passed `scripts/check-workspace.sh` with required stock OpenSSH and `thumbv7em-none-eabi` (1,755 test executions each). Rust 1.88 also checked all targets in the workspace and both fuzz workspaces. The pinned nightly replayed 620 seeds across 22 targets under ASan; 60-second campaigns passed for `openssh_private_key` and `tcp_handshake`. All three lock hashes stayed fixed.

Stock OpenSSH 10.6p1 passed the [checked command and duplex rekeys](tcp-rekey.md#checked-command-evidence) under classical and mandatory hybrid KEX, including the manual, automatic and peer cases. The separate pinned 10.7p2 matrix passed 28 tests including all composite and rotation markers. The [fixed 1,200-byte regression](quic-migration.md#fixed-1200-continuity-only) passed; running the five optional discovery observations too gave 19/19 migration tests. This is transport continuity, not SSH over QUIC.

### Original task

**First 9E task, before expanding tests.** In an isolated maintenance change refresh RustSec and audit both locks. The [9D.2 snapshot](#integrated-hosted-verification-9d2) has 12 workspace and four overlapping protocol-fuzz matches, not 16 distinct findings. First patched releases on the listed lines:

| Dependency | Advisory references |
|---|---|
| `quinn-proto` 0.11.19 | [0523](https://rustsec.org/advisories/RUSTSEC-2026-0523.html), [0524](https://rustsec.org/advisories/RUSTSEC-2026-0524.html) |
| `rustls` 0.23.46 | [0346](https://rustsec.org/advisories/RUSTSEC-2026-0346.html)–[0349](https://rustsec.org/advisories/RUSTSEC-2026-0349.html) |
| `rustls-webpki` 0.103.16 | [0382](https://rustsec.org/advisories/RUSTSEC-2026-0382.html) |

Recheck current advisories before selecting versions. Review manifest lower bounds as well as locks. Record affected feature sets and dependency paths, applicability, fix, Rust 1.85 compatibility and residual risk per finding. Rerun audits and build gates; version changes alone prove neither reachability nor a clean audit. Track `crypto-bigint`, `serde_json` and `time` separately.

## Open items

The round 6 Rust 1.85, stable, bare-metal and required-OpenSSH gates passed
at `d7bb394` ([validation evidence](../README.md#checks)).
- Refresh the integrated audit before release; the [post-10B result](#post-10b-remediation) is a snapshot, not a continuing guarantee.

- `ed25519-dalek` 3.x and `x25519-dalek` 3.x exist; they were not adopted
  because they move to `rand_core` 0.9 and newer MSRVs and offer nothing the
  profile needs.
