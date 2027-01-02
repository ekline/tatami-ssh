# Specification inventory

Status through round 7B (TCP client rekey, W-46–W-47); the errata survey in §4 is separately dated. The
[provider audit](crypto-provider-audit.md) records selections for the first
interoperability profile and the hybrid update. This file records what those
profiles cover and what they do not. QUIC wire choices remain open in
`tatami-ssh-design-state-checkpoint.md` (P-04, P-06, AQ-002, AQ-006–AQ-008,
AQ-018–AQ-023).

Status meanings: **implemented** — code exists and is tested;
**implemented (profile-limited)** — code exists and is tested for exactly the
scope stated, and the specification's other requirements are not met;
**recognized** — the workspace parses or annotates the artefact without
acting on it; **planned** — targeted for a future round, not implemented;
**deferred** — nothing in the workspace depends on it yet.

## 1. Core SSH and extension specifications

| Specification | Layer / package affected | Status | Next consequence |
|---|---|---|---|
| [RFC 4250](https://www.rfc-editor.org/rfc/rfc4250.html) Assigned Numbers | `tatami_ssh_wire` (`msg` constants) | recognized: transport, service, `EXT_INFO`, key-exchange, userauth and channel (`90`–`100`) message numbers used by the codecs; the probe also recognizes the method-specific 30–49 range | Add numbers as codecs land; keep unknown numbers reportable rather than fatal. |
| [RFC 4251](https://www.rfc-editor.org/rfc/rfc4251.html) Architecture (§5 data types, §9.2 diagnostics) | `tatami_ssh_wire::{primitives,namelist,text}`; `tatami_ssh_cli::text` | implemented: byte, boolean, uint32, uint64, string, name-list, and (round 4) `mpint` — borrowed two's-complement read, minimal-encoding check, positive write; the RFC's five examples are test fixtures; negative values readable, not writable | The escaping rule is `tatami_ssh_wire::text::Escaped`; what to display stays with the caller (checkpoint §3.3, W-48). `mpint` is also used in RSA keys and ECDSA signatures. |
| [RFC 4252](https://www.rfc-editor.org/rfc/rfc4252.html) Userauth | `tatami_ssh_auth`, `tatami_ssh::client` | **implemented**: library TCP `publickey` login with an external signer ([checked policy](agent-and-key-policy.md#checked-tcp-policy)); the diagnostic still disconnects after `ssh-userauth` service acceptance without `USERAUTH_REQUEST` (W-33) | Signing uses the original TCP session ID through rekey. QUIC still needs the exporter binding (P-04). |
| [RFC 9987 §§5.5–6](https://www.rfc-editor.org/rfc/rfc9987.html#section-5.5) SSH Agent Protocol | Unix agent client outside portable `tatami_ssh_auth` | **planned** ([Round 9](agent-and-key-policy.md)): list identities and request signatures, Ed25519 first | OpenSSH `session-bind@openssh.com` and [destination restrictions](https://www.openssh.org/agent-restrict.html) are extensions, not implied by base protocol support. |
| [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253.html) Transport §4.2 identification, §6 unprotected framing, §7.1 `KEXINIT`, §11 `IGNORE`/`DEBUG`/`UNIMPLEMENTED` | `tatami_ssh_wire::ident`, `tatami_ssh_tcp::{ident,packet,probe,observer,initial}`, `tatami_ssh_wire::{kexinit,transport}` | implemented (probe, observer and handshake all use them) | Server-side KEX path for `tatamid` is not implemented. |
| RFC 4253 §§7–8 algorithm negotiation, key exchange, exchange hash, `NEWKEYS`, §7.2 key derivation, §6.2–6.4 protected packets | `tatami_ssh_tcp::{negotiate,transcript,gcm,handshake}` (`kex`), `tatami_ssh_wire::kex` | **implemented (profile-limited)**, round 4: client role only; §7.1 selection (first client choice the server lists; markers excluded), `first_kex_packet_follows` guess evaluation and one discarded packet; `H` computed with `I_C`/`I_S` verbatim (EID 4533), `session_id = first H`, §7.2 derivation (all six letters tested against a Python oracle; the AEAD consumes A–D, E/F are not derived); `NEWKEYS` both directions; protected packets with `aes128-gcm@openssh.com` only; padding ≥ 4 to the 16-byte block. **Not** implemented: server role, any non-AEAD cipher/MAC, `diffie-hellman-group*` methods. Initial handshake verified against OpenSSH_10.2p1 (`tatami_ssh_tcp/tests/openssh_handshake.rs`). | Compression is disabled by policy, including at rekey: `none` only in each direction (W-44). |
| RFC 4253 §9 key re-exchange | `tatami_ssh_tcp::handshake::{ServiceTransport,ScheduledTransport}`, `io::handshake::ServiceConnection` | **Live client (7A–7B)**: local, peer or crossed proposals after service acceptance; protected directional rollover, first session ID and service retained. Fresh signature and identical trusted host-key blob required by local policy (W-46). | Opt-in [automatic rekey](tcp-rekey.md): 1 GB or one hour follows §9 guidance. The 2^23-packet trigger, 30 s completion deadline, hard directional limits and explicit lifetime quota choice (bounded default 64 per direction) are local policy (W-47). Scripted rekey, not OpenSSH rekey evidence. The diagnostic still reports `RekeyNotSupported`. |
| RFC 4253 §10 service request, §11.1 `DISCONNECT` | `tatami_ssh_wire::transport::{ServiceRequest,ServiceAccept,Disconnect}`, `tatami_ssh_tcp::handshake` | **implemented (profile-limited)**: protected `SERVICE_REQUEST("ssh-userauth")`, `SERVICE_ACCEPT` name checked against the request (`ServiceMismatch`), protected `DISCONNECT` (reason 11 `BY_APPLICATION`, description `tatami diagnostic complete`) sent by the diagnostic on completion and on rekey refusal; server `DISCONNECT` decoded and reported in every phase | `ssh-connection` is never requested. |
| RFC 4253 §6.6 public-key/signature blob encodings | `tatami_ssh_keys::blob` | implemented (algorithm-agnostic; `ssh-ed25519` bodies in `tatami_ssh_keys::ed25519`) | RSA and P-256 bodies have feature-gated parsers (below). |
| [RFC 4254](https://www.rfc-editor.org/rfc/rfc4254.html) Connection: §§5.1–5.4, 6.5, 6.10 channels | `tatami_ssh_wire::channel`, `tatami_ssh_connection::{opening,window,engine}` | **implemented (portable engine, 10A)**: codecs and state machine for `90`–`100` (`OPEN`/`CONFIRMATION`/`FAILURE`, `WINDOW_ADJUST`, `DATA`, `EXTENDED_DATA`, `EOF`, `CLOSE`, `REQUEST` for `exec`, `exit-status`, `exit-signal` and bounded unknown requests, `SUCCESS`/`FAILURE`); payload-byte window accounting (`data.len()`) adopted for OpenSSH session compatibility ([`channel-matrix.md`](channel-matrix.md)); [checked TCP client in 10B](tcp-rekey.md#checked-command-evidence) runs one non-PTY exec and refuses unsupported globals (§4) only when a reply is due | Restricted TCP server in 10C; positive global request handling, PTY/shell (§6.2), forwarding (§7) and QUIC stream/window mapping (AQ-016, AQ-017, AQ-026–AQ-029) remain open. |
| [RFC 4256](https://www.rfc-editor.org/rfc/rfc4256.html) keyboard-interactive (optional) | `tatami_ssh_auth` | deferred | Optional method; only after `publickey` and userauth framing exist. |
| [RFC 8308](https://www.rfc-editor.org/rfc/rfc8308.html) Extension negotiation | `tatami_ssh_wire::{kexinit,ext_info}`, `tatami_ssh_tcp::{negotiate,handshake}` | **implemented (profile-limited)**, round 4: `ext-info-c` offered (configurable); `EXT_INFO` decoded when it is the first protected packet after the server's initial `NEWKEYS` (§2.4 first opportunity; rekey neither repeats the marker nor reopens this opportunity), accepted whether or not the marker was offered (as OpenSSH does); `server-sig-algs` parsed and recorded; other extensions counted by name; **nothing is enabled**. Receive-only: no `EXT_INFO` is sent. The second server opportunity (before `USERAUTH_SUCCESS`) is unreachable because userauth is not implemented. | See §2. `server-sig-algs` becomes an input to `tatami_ssh_auth` client policy. |
| [RFC 6668](https://www.rfc-editor.org/rfc/rfc6668.html) SHA-2 MACs | `tatami_ssh_tcp::negotiate` | **deferred / policy gap (W-30)**: the profile's MAC lists carry `hmac-sha2-256` only to satisfy RFC 4253 §7.1's non-empty name-list syntax; no HMAC is implemented; negotiation fails closed (`NoMacImplemented`) if a non-AEAD cipher were ever selected, which the single-cipher proposal prevents | A peer reading the MAC list literally would over-estimate support. Implement `hmac-sha2-256` (with `-etm@openssh.com` considered) before a second, non-AEAD cipher is offered. |
| [RFC 8268](https://www.rfc-editor.org/rfc/rfc8268.html) MODP groups with SHA-2; corrects RFC 4253 §8 DH public-value bounds to `1 < e,f < p-1` | `tatami_ssh_tcp` KEX; `tatami_ssh_keys` | deferred | The bounds check is mandatory for any FFC DH method if one is ever selected. |
| [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332.html) RSA with SHA-2 | `tatami_ssh_keys`, `tatami_ssh::host::signature` | implemented for RSA host keys (W-43): `ssh-rsa` blob with negotiated `rsa-sha2-512` or `rsa-sha2-256`; RSA/SHA-1 signatures refused | No user authentication. QUIC uses TLS 1.3 RSA-PSS with the same key, not SSH signature encoding. |
| [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709.html) Ed25519 / Ed448 host and user keys | `tatami_ssh_keys::{blob,ed25519}` (`ed25519`) | **implemented (profile-limited)**, round 4: `ssh-ed25519` public-key blob (§4) and signature blob (§6) decode with exact lengths; verification via `ed25519-dalek` `verify_strict`; RFC 8032 §7.1 TEST 1–3 vectors; invalid points rejected at construction. **Not** implemented: Ed448 (`ssh-ed448`), signing, user keys in userauth. | Host-key verification only; user-key use arrives with `tatami_ssh_auth`. |
| [RFC 8758](https://www.rfc-editor.org/rfc/rfc8758.html) Deprecating RC4 (`arcfour*`) | `tatami_ssh_tcp::negotiate` | satisfied trivially: the cipher list contains only `aes128-gcm@openssh.com` | Record as MUST NOT when the list grows. |
| [RFC 9142](https://www.rfc-editor.org/rfc/rfc9142.html) KEX method updates | `tatami_ssh_tcp::negotiate` | **partially met; MUST not implemented**: `curve25519-sha256` (SHOULD) implemented; `ext-info-c` (SHOULD) offered; **`diffie-hellman-group14-sha256` (MUST, §4) is NOT implemented**; `ecdh-sha2-nistp{256,384,521}` and `diffie-hellman-group16-sha512` (SHOULD) not implemented; `diffie-hellman-group1-sha1` / `rsa1024-sha1` not offered | RFC 10042 adds a method; it does not satisfy or remove the group14 MUST. No RFC 9142 conformance claim (W-29, W-45). Group14 needs an FFC provider and the RFC 8268 bounds check. |
| [RFC 5656](https://www.rfc-editor.org/rfc/rfc5656.html) §4 ECDH message structure (`KEX_ECDH_INIT` 30 / `KEX_ECDH_REPLY` 31, `K_S`, `Q_C`/`Q_S`, signature); §6 ECDSA | `tatami_ssh_wire::kex`, `tatami_ssh_tcp::transcript` | **§4 implemented (profile-limited)** as the message and exchange-hash structure used by RFC 8731 (round 4); **§6 implemented for P-256 host keys** (W-43) | P-384/P-521 host keys and `ecdh-sha2-nistp*` key exchange remain unsupported. |
| [RFC 8731](https://www.rfc-editor.org/rfc/rfc8731.html) `curve25519-sha256`, `curve448-sha512` | `tatami_ssh_tcp::transcript` (`kex`) via `x25519-dalek` | **`curve25519-sha256` implemented (profile-limited)**, round 4: 32-byte `Q_C`/`Q_S` (`ServerEphemeralLength` otherwise), all-zero shared secret aborts (§3, RFC 7748 §6.1), `K` encoded as `mpint`, SHA-256 hash; RFC 7748 §6.1 Alice/Bob vectors as fixtures. `curve448-sha512` not implemented. | Retained as the classical fallback and as the only method in `ClassicalOnly` (W-45). |
| [RFC 10042 §§2.1–2.5](https://www.rfc-editor.org/rfc/rfc10042.html#section-2) PQ/traditional hybrid SSH KEX (Informational) | `tatami_ssh_wire::kex`, `tatami_ssh_tcp::{negotiate,transcript,handshake}` (`kex`) | **Client, initial exchange and rekey:** `mlkem768x25519-sha256` (§2.3.3). Messages 30/31 carry `C_INIT`/`S_REPLY`; each share is a single SSH string, ML-KEM bytes first. The SHA-256 combined secret is encoded as a `string` in `H` and in RFC 4253 §7.2 key derivation, not as an `mpint`. | Neither `mlkem768nistp256-sha256` nor `mlkem1024nistp384-sha384` is supported. SNTRUP ([RFC 9941](https://www.rfc-editor.org/rfc/rfc9941.html)) is a different, unsupported method. No change to host signatures or TLS. |
| [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html) X25519 | `x25519-dalek` behind `tatami_ssh_tcp::transcript` | implemented by provider; §6.1 test vectors used | Provider rules in `crypto-provider-audit.md`. |
| [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) Ed25519 | `ed25519-dalek` behind `tatami_ssh_keys::ed25519` | implemented by provider (verification only); §7.1 vectors used | Same. |
| [RFC 5647](https://www.rfc-editor.org/rfc/rfc5647.html) AES-GCM for SSH (construction §§6–7) with negotiation per [draft-miller-sshm-aes-gcm-01 §2](https://datatracker.ietf.org/doc/html/draft-miller-sshm-aes-gcm-01) (expired 2026-05-14; no `draft-ietf-sshm-aes-gcm` successor existed at the audit date) and [OpenSSH `PROTOCOL` §1.6](https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL) | `tatami_ssh_tcp::{gcm,negotiate}` | **implemented (profile-limited)**, round 4: `aes128-gcm@openssh.com` only; `packet_length` as AAD in clear; 12-byte nonce = 4-byte fixed + 64-bit invocation counter incremented per packet, never reset or reused under one key; 16-byte tag; AEAD name in the cipher lists only, MAC lists ignored when an AEAD is selected. RFC 5647's own names `AEAD_AES_128_GCM` / `AEAD_AES_256_GCM` and `aes256-gcm@openssh.com` are **not** offered. | Cite the draft as expired work-in-progress, not a standard. |
| SFTP v3 = [draft-ietf-secsh-filexfer-02](https://www.openssh.com/txt/draft-ietf-secsh-filexfer-02.txt) — an expired Internet-Draft, **not** an RFC | none (would be an application on a `session` channel) | deferred | No SFTP code exists. OpenSSH implements revision 3 of this draft with its own extensions ([OpenSSH `PROTOCOL` §4](https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL)). |
| Strict KEX: [draft-ietf-sshm-strict-kex-02](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-strict-kex-02) (`kex-strict-c` / `kex-strict-s`) and the deployed pre-standard names `kex-strict-c-v00@openssh.com` / `kex-strict-s-v00@openssh.com` ([OpenSSH `PROTOCOL` §1.9](https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL)) | `tatami_ssh_wire::kexinit::{classify_kex_name,classify_strict_kex_name}`, `tatami_ssh_tcp::{negotiate,handshake}` | **implemented (profile-limited)**, round 4: both client spellings offered (§3.1 recommendation; `--no-strict-kex` disables); enabled only when the server offers the *same* spelling's server marker, never mixed; `KEXINIT` must be the first packet (a non-`KEXINIT` first packet is provisionally accepted and becomes fatal once strictness is known); only `KEXINIT`, `NEWKEYS` and 30–49 accepted before the initial exchange completes, each once; sequence numbers reset to zero per direction after `NEWKEYS` sent/received; wrap before completion fatal. Negotiated with OpenSSH 10.2 under the pre-standard name. | [Draft -03 §3](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-strict-kex-03#section-3): rekey omits local markers and preserves initial strictness. Reset each direction at every `NEWKEYS` only if strict; otherwise continue. Server role deferred. |
| `ext-info-c` / `ext-info-s` markers | `tatami_ssh_wire::kexinit`, `tatami_ssh_tcp::negotiate` | implemented: never selectable as a method (RFC 8308 §2.2); excluded before comparison on both sides | A client that sends `ext-info-c` MUST accept `EXT_INFO` at both server opportunities; the second is unreachable today. |

Note on section numbering: the task brief cited strict KEX as OpenSSH
`PROTOCOL` §1.10. In the `PROTOCOL` revision fetched for this inventory
(`$OpenBSD: PROTOCOL,v 1.60 2026/02/09`), strict KEX is §1.9 and §1.10 is
"`SSH2_MSG_EXT_INFO` during user authentication" (`ext-info-in-auth@openssh.com`).
The code comments in `kexinit.rs` say §1.10; a later doc pass should
reconcile them to the file's current numbering.

## 1a. TLS/QUIC specifications touched by the diagnostic experiment (rounds 4–6)

All rows below concern `tatami_ssh_quic::diag` (feature `quinn-backend`, W-31),
which completes QUIC/TLS handshakes and **sends no SSH byte**. None of them
settles an SSH-over-QUIC wire question.

| Specification | Layer / package affected | Status | Next consequence |
|---|---|---|---|
| [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) QUIC transport, [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) TLS for QUIC | `quinn-proto` 0.11.19 behind `tatami_ssh_quic::diag` | **diagnostic handshake only**: v1 only; Initial/Retry/address validation (§8.1) and anti-amplification inside the library; streams and DATAGRAM refused by transport parameters; ALPN mandatory (§8.1 of RFC 9001) and validated non-empty before any I/O; 0-RTT disabled | Record framing, migration and identification exist only as [9E test experiments](quic-bootstrap.md#6-round-9e-results); the SSH bootstrap is unimplemented (AQ-015, AQ-018, AQ-020–AQ-023). |
| [RFC 8446 §7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5) / [RFC 5705](https://www.rfc-editor.org/rfc/rfc5705.html) exporter | `quinn-proto` `crypto::Session::export_keying_material` | **availability shown** (`tatami_ssh_quic/tests/exporter.rs`): fails before completion, equal at both ends, differs by label, context, length and connection; the label used is explicitly experimental and output is discarded. **The SSH session-binding construction is NOT defined** (P-04, AQ-003). | Define label, context, length, transcript inputs and their relation to identification strings before any userauth over QUIC. RFC 9266's registered `tls-exporter` binding is a different fixed construction (checkpoint §4.1). |
| [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250.html) raw public keys in TLS | `rustls` 0.23 `AlwaysResolvesServerRawPublicKeys`, `PinnedRawPublicKeyVerifier` in `tatami_ssh_quic::diag::tls` | **experiment succeeded** (`tatami_ssh_quic/tests/rpk.rs`): RPK handshake completes over QUIC; `peer_identity()` holds exactly the SPKI DER; wrong SPKI pin fails; X.509-only client vs RPK server and RPK client vs X.509 server both fail (no silent downgrade); `server_certificate_type` offer recorded. SPKI pinning is not on the CLI. **Round 5:** SSH host-key mode (`--host-key` server, `SshHostKeyVerifier` client) presents an OpenSSH Ed25519 host key as a raw public key and judges it by the SSH blob with the same `known_hosts`/SSH-fingerprint policy as TCP, still verifying `CertificateVerify`; certificate peers refused (`tatami_ssh_quic/tests/host_key.rs`, `tatami_ssh_cli/tests/host_identity.rs`). | P-06 SSH-identity mapping for this diagnostic covers Ed25519 and, since round 6, RSA and P-256 (W-36, W-40, W-43); SPKI, SSH blob and certificate fingerprints of one key still differ, and only the blob is trusted (below). The SSH-over-QUIC binding (how this identity enters the session binding, P-04) remains open. |
| [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html) Ed25519 in SPKI (§4) and PKCS#8 (§7) | `tatami_ssh_keys::spki` (the one converter; `tatami_ssh_quic::diag::identity` helpers delegate to it); `tatami_ssh_keys::openssh_key` (PKCS#8) | implemented for Ed25519 only (round 5): strict SPKI ⇄ `ssh-ed25519` blob — OID 1.3.101.112, parameters absent, zero unused bits, 32-byte key validated by `ed25519-dalek`, minimal DER lengths, no trailing bytes; other algorithms rejected by name. §7 PKCS#8 built in zeroizing memory from an OpenSSH host key for the TLS provider | RSA and P-256 have separate canonical SPKI conversions (W-43); their encodings are not defined by RFC 8410. |
| [RFC 7301](https://www.rfc-editor.org/rfc/rfc7301.html) ALPN | `tatami_ssh_quic::diag::validate_alpn`; rustls | implemented for the experiment: configurable list, 1–255 bytes per entry, no default; `tatami-diag/0` used in tests; offered list recorded via `ResolvesServerCert`, negotiated via `HandshakeData` | Experimental and **unregistered**; AQ-019 / P-08 open. |
| [RFC 9221 §§3–5](https://www.rfc-editor.org/rfc/rfc9221.html#section-3) QUIC Unreliable Datagram Extension | `tatami_ssh_quic` (`datagram_receive_buffer_size(None)` in the diagnostic) | **deferred design reference** ([`quic-channel-mapping.md` §6](quic-channel-mapping.md#6-future-extensions-rfc-9221-datagram-and-one-way-channels)): disabled in the diagnostic and base reliable profile | Feasibility checkpoint within Round 16 after reliable forwarding; any later enablement requires evidence and review. Candidate: one complete `SSH_MSG_CHANNEL_DATA` (`94`, no outer 4-byte stream record length) per QUIC `DATAGRAM` frame, with reliable setup/close on stream `0` and monotonic non-reused channel numbers. |

## 2. RFC 8308 extensions, individually

Each extension has a distinct effect. Only `EXT_INFO` receipt and
`server-sig-algs` recording exist; no extension is *enabled*. The workspace
must not treat "RFC 8308 support" as a single switch.

| Extension | Defined effect (RFC 8308) | Status | Consequence for Tatami |
|---|---|---|---|
| `SSH_MSG_EXT_INFO` (7) and ordering rules (§2.3–2.5) | Client: only as the next packet after its first `NEWKEYS`. Server: next packet after its first `NEWKEYS` and/or immediately before `USERAUTH_SUCCESS`; a second message replaces the first. Unknown names MUST be ignored; values may contain any bytes. | **receive-only, first opportunity** (round 4): `tatami_ssh_wire::ext_info` lazy codec (bounded entry count); `tatami_ssh_tcp::handshake` accepts it only as the first protected packet and reports `ExtInfoSummary { received, server_sig_algs, extension_names }`; unknown names ignored by count; no `EXT_INFO` sent | Second opportunity and client-side sending arrive with userauth. Under QUIC (P-03) the "next packet" rule has no equivalent and must be mapped explicitly (AQ-002). |
| `server-sig-algs` (§3.1) | Server lists public-key algorithms accepted for `publickey` userauth. Client MAY still try others. | **recorded** (OpenSSH 10.2 lists `ssh-ed25519` among others in the interop test); not acted on | Consumed by `tatami_ssh_auth` client policy; motivates the RSA name distinction above. |
| `delay-compression` (§3.2) | Both sides send two name-lists; takes effect after `USERAUTH_SUCCESS` (server) / `SSH_MSG_NEWCOMPRESS` (8) (client). Constrains when re-exchange may start (§3.2.1). | disabled by policy (W-44) | Never advertise or activate delayed compression; receiving the extension does not enable it, including after authentication. |
| `no-flow-control` (§3.3) | Both send it, at least one with `p`; then `initial_window_size` fields are meaningless and `WINDOW_ADJUST` is ignored. **Implementations MUST refuse to open more than one simultaneous channel** while in effect. | deferred — must NOT be enabled on the observer, and must NOT be adopted unchanged as the QUIC flow-control design | The observer sends no `EXT_INFO`, so it cannot enable this. P-01 (one channel per QUIC stream, many streams) is multichannel by construction, so this extension cannot stand in for the SSH-credit-vs-QUIC-credit decision (AQ-016, contract §2.2 item 5). |
| `elevation` (§3.4) | Client requests Windows session elevation `y`/`n`/`d`; server may reply with an `elevation` global request. | deferred | Out of scope for current host adapters; keep the name in any future extension registry so it is ignored, not rejected. |

## 3. How the documents relate

| Relationship | Documents | Note |
|---|---|---|
| **Updates** RFC 4253 | RFC 6668, 8268, 8308, 8332, 8709, 8758, 9142 | List taken from the RFC 4253 errata page header ("Updated by"). |
| **Updates** RFC 4252 | RFC 8308, 8332 | From the RFC 4252 errata page header. |
| **Updates** RFC 4254 | RFC 8308 | From the RFC 4254 errata page header. |
| **Updates** RFC 4251 | RFC 8308 | From RFC 8308's own header; the RFC 4251 errata page shows no errata. |
| **Updates** RFC 4250 | RFC 8268, 9142 | From those RFCs' headers; 9142 also updates 4432 and 4462. |
| **Standalone** (no "Updates" header) | RFC 4256, 5656, 8731, 10042 | Register new names; do not change base-RFC text. |
| **Standalone** (TLS/QUIC side) | RFC 5705, 7250, 7301, 7748, 8032, 8410, 8446, 9000, 9001, 9221 | Touched by the QUIC diagnostic/experiments, the SSH crypto providers, or the [10A.4 QUIC channel design record](quic-channel-mapping.md); see §1a. |
| **Non-RFC references** | OpenSSH `PROTOCOL` (AES-GCM §1.6, strict KEX §1.9, ext-info-in-auth §1.10), draft-ietf-sshm-strict-kex-02 / -03, draft-ietf-sshm-composite-sigs-04 (active I-Ds, not RFCs), draft-miller-sshm-aes-gcm-01, draft-ietf-secsh-filexfer-02, [draft-bider-ssh-quic-05 §§6.8–6.9](https://datatracker.ietf.org/doc/html/draft-bider-ssh-quic-05#section-6.8), [draft-michel-ssh3-00](https://datatracker.ietf.org/doc/html/draft-michel-ssh3-00) (prior SSH/QUIC and HTTP/3 proposals compared in [`quic-channel-mapping.md` §7](quic-channel-mapping.md#7-comparison-with-prior-proposals); not implemented or claimed interoperable) | Cite as work in progress, comparison references or vendor documentation, never as standards. |
| **Errata** | See §4 | Corrections to published text; verified errata are the only ones treated as authoritative here. |

## 4. Errata

Fetched from rfc-editor.org on 2026-09-20 for RFC 4250, 4251, 4252, 4253,
4254, 8308 and 8332. Not fetched in this pass: RFC 4256, 5656, 6668, 8268,
8709, 8731, 8758, 9142 — their errata status is **not verified** here.
The W-45 profile update did not survey RFC 10042 errata.

### Verified (status "Verified" on rfc-editor.org)

| Erratum | RFC / section | Effect | Relevance |
|---|---|---|---|
| [EID 4533](https://www.rfc-editor.org/errata/eid4533) (Technical) | 4253 §7.1 `KEXINIT` reserved field | Unaware implementations MUST send 0, MUST NOT act on the received value, and MUST hash the actual received value. | Matches `KexInit::decode`: the field is exposed, not rejected. Any future KEX hash must use the received bytes verbatim. |
| [EID 1486](https://www.rfc-editor.org/errata/eid1486) (Editorial) | 4253 §12 | Adds `SSH_MSG_KEXDH_INIT` = 30, `SSH_MSG_KEXDH_REPLY` = 31 to the summary table. | Confirms the 30–49 range the probe treats as method-specific. |
| [EID 4721](https://www.rfc-editor.org/errata/eid4721) (Editorial) | 4253 §5.3 | Corrects overhead arithmetic (33→60 bytes; ≤14 bytes on Ethernet). | Informational only. |
| [EID 5563](https://www.rfc-editor.org/errata/eid5563) (Technical) | 4252 §8 | `SSH_MSG_USERAUTH_CHANGEREQ` → `SSH_MSG_USERAUTH_PASSWD_CHANGEREQ`. | Name to use if password auth is ever implemented. |
| [EID 6850](https://www.rfc-editor.org/errata/eid6850) (Technical) | 4254 §5.1 | Reason codes belong to `CHANNEL_OPEN_FAILURE`, not `CHANNEL_OPEN`. | Already reflected in `tatami_ssh_connection` (checkpoint §3.4). |
| [EID 8764](https://www.rfc-editor.org/errata/eid8764) (Technical, verified 2026-05-07) | 4254 §4 | If `want reply` is false the recipient MUST NOT send any response, even for unrecognised requests. | Binding rule for the future global-request engine; reply ordering depends on it. |
| [EID 3878](https://www.rfc-editor.org/errata/eid3878) (Editorial) | 4254 §5.2 | Window is decremented by the data length **including the string length field**; notes ambiguity about `EXTENDED_DATA`. | Audited in [`channel-matrix.md`](channel-matrix.md): `tatami_ssh_connection` departs deliberately from EID 3878 and uses payload-byte (`data.len()`) debit in both directions to match OpenSSH stream/session channels (§4 below); `4 + N` / `8 + N` stay as comparison models in `window.rs` tests. |

No errata are recorded for RFC 4250, 4251, 8308 or 8332.

### Not verified / held / rejected (kept separate)

| Item | Status on rfc-editor.org | Note |
|---|---|---|
| [EID 3877](https://www.rfc-editor.org/errata/eid3877) 4254 §6.10 | Held for Document Update | Clarifies that the server closes after `exit-status`. Not normative. |
| [EID 3268](https://www.rfc-editor.org/errata/eid3268) 4252 §5.1 | Held for Document Update | Wording of "aborted by a subsequent request". |
| EID 152, EID 1408 (4253 §12) | Rejected | Superseded by EID 1486. |

### Observed implementation differences (not errata)

| Observation | Source | Consequence |
|---|---|---|
| OpenSSH ≤ 7.5 disconnects on `EXT_INFO` values containing NUL bytes. | RFC 8308 §3.2.3 | Tatami does not send `delay-compression` (W-44). |
| OpenSSH `sftp-server` reverses `SSH_FXP_SYMLINK` arguments relative to the draft. | OpenSSH `PROTOCOL` §4.1 | SFTP is deferred; record for later. |
| OpenSSH sends `EXT_INFO` during userauth (`ext-info-in-auth@openssh.com`), earlier than RFC 8308 §2.4 permits. | OpenSSH `PROTOCOL` §1.10 | A future client must tolerate it if it advertises that key. |
| Strict KEX is deployed under the pre-standard `-v00@openssh.com` names; the I-D forbids mixing standard and pre-standard names across the two sides. | draft-ietf-sshm-strict-kex-02 §3.1; observed: OpenSSH 10.2 offers only `kex-strict-s-v00@openssh.com` | Implemented as pairs (round 4); Tatami offers both client spellings and the server's pre-standard marker is what gets matched today. |
| OpenSSH sends `EXT_INFO` immediately after its `NEWKEYS`, before `SERVICE_ACCEPT`. | Observed in `tatami_ssh_tcp/tests/openssh_handshake.rs` (`protected_packets_received >= 2`) | The handshake accepts `EXT_INFO` as the first protected packet even when `--no-ext-info` withheld the marker, matching OpenSSH's own tolerance. |
| OpenSSH compares raw first `kex_algorithms` tokens for the `first_kex_packet_follows` guess; Tatami skips markers to find the first *method*. | `negotiate.rs` module notes | Agrees whenever markers follow the real methods, which is how OpenSSH lists them. |
| OpenSSH stream and `session` channels debit `CHANNEL_DATA` and `CHANNEL_EXTENDED_DATA` by payload bytes (`dlen = data.len()`), excluding the 4-octet `string` length prefix added by verified EID 3878. | OpenSSH portable 10.7p2 `channels.c` (L3496–3545, L3923–4032); [`channel-matrix.md`](channel-matrix.md) | Adopted in `tatami_ssh_connection` (`10A.0`) for both directions so replenishments neither stall (`-4` bytes/msg) nor overflow (`+4` bytes/msg) against OpenSSH; [10B live command tests](tcp-rekey.md#checked-command-evidence) verified sustained duplex traffic with OpenSSH 10.6p1. |

## 5. Crypto profile status

[W-45](decisions.md#w-45--hybrid-tcp-client-kex-2026-12-05) extends the original
W-29 profile: `PreferHybrid` offers `mlkem768x25519-sha256` before
`curve25519-sha256`. `RequireHybrid` omits the classical method;
`ClassicalOnly` omits the hybrid. This changes only KEX: Ed25519 (optionally
RSA/SHA-2 or ECDSA P-256) host signatures, `aes128-gcm@openssh.com`, `none`
compression, strict KEX and `ext-info-c` are unchanged. Open gaps include
the RFC 9142 MUST (`diffie-hellman-group14-sha256`), `ecdh-sha2-nistp*`,
OpenSSH certificates, a standalone packet MAC (RFC 6668; W-30), a second
cipher, the TCP server handshake, and user authentication. Recognising a name in a `KEXINIT` is
still not support for it: the probe and observer display advertisements;
only `negotiate` selects, and only from the profile.

### Post-quantum signature objectives (not implemented)

- **Host identity first:** evaluate opt-in TCP verification of `ssh-mldsa44-ed25519`
  against the [SSHM composite-signature draft](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/)
  and OpenSSH. Both component signatures must verify. Give callers a way to
  require a composite host signature independently of `RequireHybrid` KEX.
- **Trust migration:** provision the new host key or fingerprint through a
  trusted channel before retiring classical-only trust. Include CA keys when
  adding SSH certificate support.
- **User identity:** add PQ signatures alongside RFC 4252 `publickey` login,
  with a separate user authentication policy; the current diagnostic does not log in.
