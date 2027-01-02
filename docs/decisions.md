# Workspace decisions

Protocol and architecture decisions (C-xx, P-xx, AQ-xx, D-xxx) are recorded in
`tatami-ssh-design-state-checkpoint.md` §1 and are not duplicated here. This
file records decisions about the Cargo workspace itself. Dates are the date the
decision was recorded. CLI names in dated entries are historical; see the
[README](../README.md) for current `tatami` and `tatamid` commands.

| ID | Date | Decision | Rationale / consequence |
|---|---|---|---|
| W-01 | 2026-09-20 | All seven package boundaries exist from the start as documentation-only scaffolds. | Supersedes the checkpoint §2 suggestion to create packages lazily. Lets dependency direction and feature policy be verified mechanically before code lands. Each package still gains functionality only when its first real slice is implemented. |
| W-02 | 2026-09-20 | Every library is `#![no_std]`; `std` is a feature only on `tatami_ssh_tcp`, `tatami_ssh_quic` and `tatami_ssh`. | Keeps the `std` prelude out of portable modules even in host builds. See `architecture.md` portability layers. |
| W-03 | 2026-09-20 | `tatami_ssh_wire/alloc` is the only opt-in feature among the shared protocol packages; `keys`, `auth` and `connection` require `alloc` unconditionally. | Bounded, allocation-free codecs are a real embedded need; allocation-free state machines are not a current requirement and would complicate the API. |
| W-04 | 2026-09-20 | The facade's `std` forwards to bindings via weak features (`tatami_ssh_tcp?/std`) and never selects a transport. | `std` alone compiles only the facade host modules. Transport selection is always explicit. |
| W-05 | 2026-09-20 | Client and server are modules of `tatami_ssh`, not separate crates. | Library reuse is met by public modules; a split is deferred until dependency weight or release cadence justifies it. |
| W-06 | 2026-09-20 | No common `Transport` trait, KEX abstraction, or `tatami-crypto` crate. | Matches C-07 and checkpoint §2.1. Sharing engine-driving code between bindings is a later, evidence-based refactor. |
| W-07 | 2026-09-20 | MSRV 1.85, edition 2024, resolver 3; CI checks 1.85.0 and stable; no `rust-toolchain` file. | Edition 2024 is the first available on 1.85. Contributors keep their default compiler. Compiler floor superseded by [W-56](#w-56--common-rust-188-minimum). |
| W-08 | 2026-09-20 | `Cargo.lock` is committed; `publish = false` on every package. | Reproducible CI and application builds without committing to an API surface. |
| W-09 | 2026-09-20 | Core/alloc-only verification uses `thumbv7em-none-eabi`; it is required in CI and optional locally. | A host check cannot detect transitive `std` use because `std` is always present on the host. |
| W-10 | 2026-09-20 (extended) | Tests and future interoperability harnesses live inside Cargo packages. Fuzz harnesses are real, isolated Cargo packages under `fuzz/` with their own workspaces and lockfiles, excluded from the production workspace. | A virtual workspace root is not a test package; root-level test directories would create apparent coverage with no executable harness. Isolation keeps nightly-only flags and harness dependencies (`libfuzzer-sys`, `arbitrary`, `serde_json`) out of the production graph. |
| W-11 | 2026-09-20 | The first diagnostic client is an *initial-offer probe* that sends only a client identification and never a client `KEXINIT`. | Tatami has no implemented algorithm set; advertising copied, empty or placeholder lists would be a false claim on the wire. Servers that wait for the client's proposal yield a documented partial result at the deadline. |
| W-12 | 2026-09-20 (revised) | Identification **content** syntax (`SSH-proto-software [comments]`: prefix, separators, token rules, CR/LF/NUL rejection, borrowed fields, content encoder) lives in `tatami_ssh_wire::ident` and is shared by all bindings. Identification **exchange framing** (terminator scanning, fragmented reads, server prelude lines, the 255-byte line limit measured with the observed terminator, LF-only acceptance) and the supported-version policy (`2.0`/`1.99`) stay in `tatami_ssh_tcp::ident`. Initial packet framing stays in `tatami_ssh_tcp`. | The content is what both TCP and the proposed QUIC binding must carry (the exchange hash and the QUIC session binding both need exact content bytes); the framing is not. The shared parser authorises no protocol version and imposes no length limit; QUIC must define its own record limits and placement later. Original W-12 kept everything in `tatami_ssh_tcp`. |
| W-13 | 2026-09-20 | `tatami_ssh_wire` message decoders are syntactic; recognition of `KEXINIT` marker names (`ext-info-*`, `kex-strict-*`) is a separate annotation function. | Keeps unknown names intact and prevents a report helper from becoming an accidental negotiation policy. |
| W-14 | 2026-09-20 | The probe adapter is blocking `std::net` with per-phase deadlines; no async runtime is chosen. | A runtime commitment is not needed for the probe and would leak into `io` before a provider audit. Synchronous name resolution is outside the deadlines and documented as such. |
| W-15 | 2026-09-20 | `OpeningEngine` never reuses a local channel number; cancelled numbers are tombstoned (bounded) to classify late replies. | RFC 4254 cannot withdraw an `OPEN`. Reuse must wait for a close lifecycle that defines when the peer can no longer reference a number; deferring reuse avoids ambiguity without inventing a wire extension. |
| W-16 | 2026-09-20 (revised) | Process exit statuses are about the *process*, never about an individual peer. `tatami-client`: 0 complete observation, 1 incomplete or network/protocol failure, 2 usage. `tatami-server observe`: 0 clean finite or requested stop, 1 listener/output/runtime failure (bind, accept, sink write), 2 usage or unsupported command. A malformed or timed-out peer is a `connection_observation` record, not a failure status. | Stable statuses for scripting; an observation run must not fail because one client misbehaved. Supersedes the first-round stub rule "server exits 1 for any invocation". |
| W-17 | 2026-09-20 | Packet-length cap defaults to 64 KiB (configurable), above the RFC 4253 §6.1 35 000-byte mandatory baseline. | The baseline is a floor implementations must accept, not a maximum. The cap is local policy and is enforced from the header before the body is buffered. |
| W-18 | 2026-09-20 | The server-side observer sends only a server identification (`SSH-2.0-tatami_observer_0.1.0`), never a server `KEXINIT`, host key or disconnect packet. | Mirror of W-11: no implemented algorithms means nothing honest to advertise. The observer is a diagnostic, not an SSH service, and its help text says so. |
| W-19 | 2026-09-20 | Client bytes that do not begin an `SSH-` identification end the observation as `unexpected_input` with a bounded sample (256 bytes). The client probe keeps its server-prelude support. | RFC 4253 §4.2 allows prelude lines from the server only. Treating client junk as a prelude would misclassify non-SSH traffic. |
| W-20 | 2026-09-20 | Shared pre-`KEXINIT` handling lives in `tatami_ssh_tcp::initial` (bounded `InputBuffer`, `InitialPackets`, `InitialError`); probe and observer are thin role-specific state machines over it. Both reject over-capacity input before copying. | Removes the first round's caller-drained unbounded feed. No common transport trait was introduced. |
| W-21 | 2026-09-20 | Listener: blocking sockets, one detached worker thread per admitted connection, capacity acquired before spawn, non-blocking accept polled every 25 ms, excess connections accepted and closed without a banner and counted. No async runtime. | Bounded concurrency without a runtime choice; a stop never depends on another client connecting. Defaults (127.0.0.1:2222, 32 concurrent, 5 s per connection, 128 pending records, 5 s shutdown grace) are local policy. |
| W-22 | 2026-09-20 | Records go through a bounded channel to a single sink thread. Workers `try_send` and count drops; a failing sink stops the run; a blocked sink is abandoned after the grace period. Records over 256 KiB are re-emitted truncated (`record_truncated: true`). | A wedged stdout must never hold peer sockets open or grow memory. Drop counts are reported in the final summary rather than hidden. |
| W-23 | 2026-09-20 | JSON Lines are produced by `tatami_ssh::json`, a small RFC 8259 serializer; raw bytes appear as lossy UTF-8 text plus bounded `_hex`. `serde_json` is a dev-dependency only, used by tests as an independent parser. | `tatami_ssh::text::quoted` emits `\xNN`, which is not JSON. A proper serializer with an independent parser in tests keeps records machine-readable without adding a runtime dependency to any library. |
| W-24 | 2026-09-20 | Lint policy: Clippy's default set with `-D warnings` on `--no-default-features` and `--all-features`, plus `#![warn(missing_docs)]` and `#![forbid(unsafe_code)]` in every library. No whole `pedantic`/`nursery`/`restriction` groups. Exceptions name the lint, use the narrowest scope and carry a reason. Tests may `unwrap`/`expect`; library code handling network input returns errors. | Strictness that works on the MSRV and stays reviewable; CI is never weakened to pass. |
| W-26 | 2026-09-20 | Fuzzing uses cargo-fuzz/libFuzzer on Linux x86-64 with AddressSanitizer in CI, from a dated nightly and a pinned cargo-fuzz version recorded once in `fuzz/toolchain.env`. Locally a distribution toolchain may run the same harnesses via `RUSTC_BOOTSTRAP=1` without a sanitizer; the wrapper prints the effective configuration. No root toolchain override; MSRV unchanged. | One configuration source for scripts and CI; honest reporting of what each run instrumented. |
| W-27 | 2026-09-20 | Every fuzz target has an independent oracle (reference grammar, layout decoder, hand-assembled bytes, or a state model written from the documented contract), not only crash detection and not a round trip through the same codec. Findings get a reproducer, a minimized input, an ordinary regression test on stable/MSRV and a `regression_*` seed. Panics are never caught and inputs never skipped to keep a campaign green. | An encoder and decoder can share a mistake; oracles must come from elsewhere. |
| W-28 | 2026-09-20 | Host adapters are tested deterministically through a narrow internal `Conn`/`Clock` seam with a scripted connection and virtual clock; the seam is `pub(crate)`, behind `std`, and is not a transport abstraction. Real-socket loopback tests remain the evidence for concurrency and cleanup. | Fault paths (short writes, `Interrupted`, trickle, EOF, `WriteZero`, deadline exhaustion) need exact timelines that sockets cannot provide; a public transport trait is still refused (C-07, W-06). |
| W-29 | 2026-09-20 | First TCP interoperability profile: `curve25519-sha256`, `ssh-ed25519`, `aes128-gcm@openssh.com` both directions, compression `none`, strict KEX offered under both `kex-strict-c-v00@openssh.com` and `kex-strict-c`, `ext-info-c` offered with `EXT_INFO` receive-only. Providers: `x25519-dalek` 2.0.1, `ed25519-dalek` 2.2.0, `sha2` 0.10.9, `aes-gcm` 0.10.3, `zeroize` 1.9, `subtle` 2.6, `base64ct` 1.8, `rand_core` 0.6 (injected), `getrandom` 0.2 (host only), behind `tatami_ssh_tcp/kex`, `tatami_ssh_keys/ed25519`, facade `kex`. | `crypto-provider-audit.md` records versions, features, MSRV (max 1.85 = workspace MSRV), no_std evidence and why each fits. Only implemented algorithms are advertised; the profile does not claim RFC 9142 MUSTs. Bare-metal build of the crypto features is a CI gate. |
| W-30 | 2026-09-20 | AEAD/MAC negotiation follows draft-miller-sshm-aes-gcm-01 §2 (as OpenSSH PROTOCOL §1.6 directs): AEAD names appear only in the cipher lists; when the selected cipher is an AEAD the MAC lists are ignored. Tatami's MAC lists carry `hmac-sha2-256` solely to satisfy RFC 4253's non-empty name-list syntax; no HMAC is implemented and negotiation fails closed (`NoMacImplemented`) if a non-AEAD cipher were ever selected, which our single-cipher proposal makes impossible. | Specified rather than guessed from the name; recorded as a compatibility gap in the inventory rather than hidden. |
| W-31 | 2026-09-20 | QUIC/TLS diagnostic backend: `quinn-proto` 0.11.18 (sans-I/O, no async runtime) with `rustls` 0.23.45 on `ring`, `rcgen` for ephemeral *test* identities, behind `tatami_ssh_quic/quinn-backend` which enables `std`; facade feature `quic-diag`; separate `tatami-quic-client`/`tatami-quic-server` binaries so TCP builds never pull the backend (binary split superseded by W-35; the feature boundary stands). ALPN is explicit and experimental (`tatami-diag/0` in examples), no registration or interoperability claim. 0-RTT disabled on both ends by building rustls configs directly (quinn-proto's convenience constructors enable early data). | Compiled evidence replaced the readiness note's candidate. This is a TLS/QUIC handshake observer; it sends no SSH bytes and settles no SSH-over-QUIC wire question. |
| W-32 | 2026-09-20 | Host trust for the active TCP client is an explicit operator-supplied `--host-key-sha256 SHA256:…` pin (OpenSSH-style SHA-256 of the complete public-key blob), applied by `tatami_ssh_keys::trust::PinnedSha256` through the `HostTrustPolicy` trait after the signature over the exchange hash verifies. A valid signature proves possession; the pin is the trust decision; both are reported separately and both gate `NEWKEYS`. No auto-enrollment, no `~/.ssh/known_hosts` reading. | Keeps mechanism (verification) and policy (trust) separate as C-03/§2.2 item 7 require; a known_hosts adapter can implement the same trait later (done in round 5, W-37; the pin remains an alternative, never combined with it). |
| W-33 | 2026-09-20 | `tatami-client handshake` is a short-lived initial-handshake diagnostic: it completes KEX, verifies signature and pin, exchanges protected packets, requests and receives `ssh-userauth`, sends a protected DISCONNECT and exits. It never sends `USERAUTH_REQUEST` (not even `none`), refuses a server rekey (`RekeyNotSupported`, then DISCONNECT), bounds protected packets (64), and never resets a nonce under the same key. Exit 0 only for `Completed`. | Full rekeying is required before general sessions; the diagnostic proves the transport milestone without pretending to be a client. |
| W-34 | 2026-09-20 | cargo-fuzz is installed with the **stable** toolchain and run under the pinned nightly. | cargo-fuzz 0.13.1's locked `rustix` 0.36.5 build script enables `rustc_layout_scalar_valid_range_*` attributes when it detects a nightly compiler, which 2026 nightlies reject (exit 101 in fuzz run 35544196809). cargo-fuzz inherits `RUSTUP_TOOLCHAIN` for the target builds, so building it on stable loses nothing. |
| W-35 | 2026-09-26 | One client and one server binary. The QUIC/TLS diagnostic is `tatami-client handshake --transport quic` and `tatami-server observe --transport quic`; `tatami-quic-client`/`tatami-quic-server` are removed. `--transport tcp\|quic` defaults to `tcp`, so TCP command lines are unchanged. Each transport keeps its own option set and defaults and rejects the other's options. QUIC stays behind `quic-diag` (with `tcp`, the binaries' required features); a build without it reports `--transport quic` as a usage error, mirroring `kex`. `probe` is TCP-only. | Operators want one tool per role rather than a binary per transport. The W-31 goal — TCP builds never pull `ring`/`rustls` — is kept by the feature gate, not by separate executables. This is command-line composition only; it introduces no transport abstraction (C-07, W-06), and the TCP and QUIC code paths remain separate. |
| W-36 | 2026-09-26 | The canonical host identity on every transport is the complete SSH public-key blob (`string("ssh-ed25519") \|\| string(key)`). TCP takes it from `K_S`; QUIC converts the peer's RFC 7250 SPKI to it with the one strict converter in `tatami_ssh_keys::spki` (OID 1.3.101.112, parameters absent, zero unused bits, 32-byte key validated by `ed25519-dalek`, minimal DER lengths, no trailing bytes; nothing else accepted). Both reach the same `HostTrustPolicy`; `known_hosts` compares complete blobs, not displayed fingerprints. The `SHA256:` fingerprint and the SSHFP value (4 2, SHA-256 of the blob) are derived from it. | Settles the P-06 mapping question for Ed25519: certificate DER, SPKI DER and blob hash differ, and only the blob matches what OpenSSH operators already pin and list. SSHFP is fingerprint *equivalence* for comparison with `ssh-keygen -r`, not DNS or DNSSEC trust. The QUIC backend's former prefix-only SPKI helper now delegates to the strict converter. |
| W-37 | 2026-09-26 | `known_hosts` support is a read-only, bounded, deliberately strict subset (`tatami_ssh_keys::known_hosts`, feature `known-hosts`): explicit file only; comments/blank lines; comma-separated patterns with `*`, `?`, `!` negation and `[host]:port`; `\|1\|salt\|hash` hashed names (HMAC-SHA1 via `hmac`/`sha1`, used for nothing else); `@revoked`; `@cert-authority` recorded but never trusted. The whole file is validated first: a malformed line, bad base64/blob, key-type mismatch or unknown marker (including in an `@revoked` line) is a configuration error with its line number. Limits: 1 MiB file, 16 KiB line, 10 000 entries, 256 patterns per line; glob matching is iterative and bounded. Decision over all applicable lines, in any order: applicable `@revoked` listing the key → `revoked`; applicable plain line listing it → trusted (rotation allowed); same-algorithm lines only for other keys → `key_changed`; only other algorithms → `no_key_for_algorithm`; only CA lines → `certificate_authority_only`; nothing → `unknown_host`. No prompt, enrollment or write; `~/.ssh` and system files are never read. | Stricter than OpenSSH (for example SSH-1 lines and unknown markers fail the file) so a broken revocation can never be skipped on the way to a positive match. Matching agrees with `ssh-keygen -F` on the tested plain and hashed queries. Supersedes the "no `known_hosts`" part of W-32. |
| W-38 | 2026-09-26 | The `known_hosts` lookup name is the host as typed, ASCII-lowercased, bare for port 22 and `[host]:port` otherwise, on both transports. It is bound before connecting; resolved addresses, `--server-name`/SNI and QUIC path changes never replace it, and the resolved address is not looked up in addition. Intended service convention: TCP 22 and UDP 22, which therefore share one entry; UDP 4433 stays the QUIC experiment's default port. | OpenSSH's rule (its client lowercases the name), so existing files work unchanged; same numeric port ⇒ same entry, different ports stay distinct. Keeping the logical identity separate from resolution leaves the hostname-resolution review free to change resolvers without changing trust. |
| W-39 | 2026-09-26 | OpenSSH host private keys are decoded by RustCrypto `ssh-key` 0.6.7 (`alloc` only; no `ed25519`, `encryption`, `std`, `ecdsa`, `rsa`, `dsa`), feature `tatami_ssh_keys/openssh-key`. Supported subset: unencrypted Ed25519 `openssh-key-v1`, at most 16 KiB. An encrypted key returns a specific error without any KDF (none is linked); there is no passphrase input. Tatami adds the seed→public derivation check that `ssh-key` skips without its `ed25519` feature. The PKCS#8 form (RFC 8410 §7) exists only in zeroizing memory and is loaded by the TLS provider from a borrowed buffer; no converted copy is written. Transient copies inside `ssh-key` and `ring` are outside Tatami's control. The facade reads the file bounded on the opened handle and, on Unix, refuses it if group/other bits are set; non-Unix platforms get no permission check. | A maintained parser rather than a new container implementation; its checks and gaps are listed in `crypto-provider-audit.md`. Encrypted keys, signing agents and HSMs are follow-on work, not silently approximated. |
| W-40 | 2026-09-26 | QUIC SSH host-key mode: `tatami-server observe --transport quic --host-key FILE` presents the key only as an RFC 7250 raw public key (asking for certificate presentation is a configuration error; `--host-key` excludes `--identity-dir`/`--generate-identity`). The client's `--known-hosts` / `--host-key-sha256` (SSH-blob fingerprint) require a raw public key and refuse a certificate peer; the verifier applies the preloaded shared policy (no file or DNS I/O) and still verifies TLS 1.3 `CertificateVerify` with the provider. The X.509 `--cert-sha256`/`--root-cert` modes are unchanged; exactly one trust option per run. | Proof of possession stays a provider signature check on each transport, never implied by a key match. A trusted host key over QUIC/TLS is **not** an SSH session: no SSH byte is sent and reports say `ssh_session: false`. |
| W-41 | 2026-09-26 | Trust-configuration errors are distinct from untrusted keys: an unreadable file, a malformed file or an unusable lookup name is detected before any connection and reported as `trust_configuration_error` (codes `io_error`, `malformed_configuration`, `invalid_lookup_name`); untrusted keys carry `UntrustedReason` codes after the key is seen. In JSON, on both transports, `trust_error` holds that stable code and `untrusted_reason` carries it too when no decision was made, so one field lists every structured trust-failure reason; the human message is in `outcome` (TCP) or `reason` (QUIC). Operator-supplied paths in these messages are escaped in text output. | A broken configuration must never look like "unknown host", and nothing is sent when the policy cannot be built. |
| W-42 | 2026-09-26 | SHA-1 is confined to OpenSSH hashed `known_hosts` names. The HMAC-SHA1 matcher moved from `tatami_ssh_keys` into the portable crate `tatami_ssh_openssh_compat` (`no_std`, `hmac`/`sha1` defaults off), whose only public items are `matches_hashed_hostname(stored_field, lookup_name) -> Result<bool, HashedHostnameError>` and that error (full `\|1\|salt\|hash` grammar, canonical padded base64, 20-byte salt/digest, bounded inputs, `verify_slice`; no writer, no digest/HMAC API, no re-exports). It is enabled only by `tatami_ssh_keys/openssh-hashed-hosts` (facade `openssh-hashed-hosts`), off by default and outside `kex`/`quic-diag`, and called only from `known_hosts.rs`. Without the feature any hashed entry, including `@revoked`/`@cert-authority`, fails the file as `KnownHostsError::Unsupported` (facade code `unsupported_configuration`, before connecting). `hash_hostname` was removed. `scripts/check-sha1-boundary.py` (self-tested, run by `check-workspace.sh`) checks the resolved facade graphs with the feature on (SHA-1 only via the compat crate) and off (neither reachable), allowed dependents/call sites and the public API; separate tests check that no SHA-1 SSH or TLS algorithm is enabled and that pins/SSHFP are SHA-256. | Supersedes the hashing part of W-37. Additive Cargo features cannot express "no SHA-1", so the disabled configuration is proven by inspecting its actual graph, not by `--all-features`. A hashed revocation that cannot be evaluated must not be skipped, hence an explicit error rather than ignoring the line. The claim is a dependency and configuration boundary: the bundled TLS backend (`ring`) may still contain SHA-1 code internally. |
| W-43 | 2026-09-27 | RSA/SHA-2 (`ssh-rsa` blob; `rsa-sha2-512`, `rsa-sha2-256`) and ECDSA P-256 host keys join Ed25519 behind explicit features (`tatami_ssh_keys/{rsa,ecdsa-p256}`, facade `rsa`/`ecdsa-p256`). Portable crates parse, police (RSA 2048–8192 bits, bounded odd exponent; strict mpints; P-256 uncompressed points) and bind verification to the negotiated scheme; the final check is a host `SignatureProvider`, implemented with `ring` in the facade. Without a provider only `ssh-ed25519` is offered. The same OpenSSH key serves TCP and QUIC (RFC 7250 raw public key, TLS RSA-PSS/ECDSA via rustls on `ring`); OpenSSH import converts to PKCS#1/SEC1 in memory with `crypto-bigint` for the CRT exponents and proves possession at load. The `rsa` crate is not used. | Option B of the provider review: one audited provider already in the graph, no RUSTSEC-2023-0071 exposure, no C/asm in portable crates. Cost: bare-metal builds verify only Ed25519 unless they supply a provider. See the audit section "RSA and ECDSA P-256 host keys (round 6)". |
| W-25 | 2026-09-20 | Accepted file-transfer direction (implementation deferred): SFTP v3 per `draft-ietf-secsh-filexfer-02` (an Internet-Draft, not an RFC) as the baseline, extensions only on demonstrated interoperability need; legacy SCP protocol out of scope (modern OpenSSH `scp` uses SFTP, a future acceptance target); experiment with one transfer per SSH channel per QUIC bidirectional stream within one authenticated connection, a separate metadata channel distinct from the transport control stream; confirm parent directories before each file, apply final directory timestamps/permissions after descendants, express cross-stream ordering as explicit successful-operation dependencies; bound concurrent files/memory/handles, measure per-file setup cost against a channel pool, never share session-scoped handles across sessions; benchmark ordinary/parallel SFTP over TCP and QUIC across sizes, latency and loss. | Recorded so later work starts from agreed constraints. Performance gain is a hypothesis; one stream per file is an experiment. No SFTP crate or wire change exists yet. |

## W-44 — No SSH transport compression (2026-11-20)

Tatami offers and accepts only `none` in both RFC 4253 compression lists.
This holds for both roles, initial exchange and rekey, before and after
user authentication. Do not enable `zlib`, `zlib@openssh.com`, RFC 8308
`delay-compression`, or a CLI override. A mixed offer can match `none`; if
either direction lacks `none`, the handshake fails. Diagnostics may record
any peer offer. The future SSH-over-QUIC binding must not introduce payload
compression either; the current QUIC/TLS diagnostic carries no SSH records.

When peer-controlled input and secrets share a compression context, encrypted
lengths can reveal information about the secrets. Authenticated encryption does not hide
message lengths; delaying compression until login does
not remove that channel. See [RFC 7457 §2.6](https://www.rfc-editor.org/rfc/rfc7457.html#section-2.6)
for examples of this class of attack in TLS/HTTP, not a claim of an exploit
in Tatami. This decision concerns transport compression, not opaque files an
application has already compressed. TCP enforcement and tests live in
`crates/tatami_ssh_tcp/src/negotiate.rs`.

## W-45 — Hybrid TCP client KEX (2026-12-05)

The first stage of hybrid KEX extends W-29 for the **initial TCP client exchange**.
[RFC 10042 §2.3.3](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.3.3)
defines `mlkem768x25519-sha256`, and [OpenSSH 9.9](https://www.openssh.com/txt/release-9.9)
added the method. Combining ML-KEM-768 with X25519 addresses the risk of
later decryption of recorded traffic when the hybrid is negotiated. It does
not make the host signature post-quantum.

- **Default:** `PreferHybrid` offers the hybrid first and `curve25519-sha256`
  second. This keeps classical peers reachable without a second connection.
- **No fallback:** set `HandshakeConfig::kex_policy` to `KexPolicy::RequireHybrid`
  (TCP CLI: `--require-hybrid-kex`) to offer only the hybrid. Library callers
  can instead select `ClassicalOnly` to retain W-29's single-method offer.
- **Unchanged:** extension and strict-KEX markers are not methods. Host
  signature verification and pin or `known_hosts` trust still gate `NEWKEYS`;
  packet protection, `none` compression and the diagnostic's pre-auth stop
  are unchanged. No TCP server KEX, on-wire rekey, PQ signatures or TLS/QUIC
  changes are part of this decision.

This revises the inventory's *local sequencing decision* to wait for group14
before adding a second method. [RFC 10042 §4](https://www.rfc-editor.org/rfc/rfc10042.html#section-4)
registers the hybrid as SHOULD implement; offering it first is Tatami's
policy. The [RFC 9142 §4](https://www.rfc-editor.org/rfc/rfc9142.html#section-4)
MUST for `diffie-hellman-group14-sha256` remains unmet.
RFC 10042's other two methods and SNTRUP are outside this profile. See the
[specification inventory](specification-inventory.md#5-crypto-profile-status)
and [provider review](crypto-provider-audit.md#tcp-hybrid-kex-w-45).

## W-46 — TCP rekey host continuity (round 7A)

After service handoff, require both the exact SSH public-key blob trusted at
initial KEX and a fresh valid signature over the new exchange hash under the
negotiated scheme before sending `NEWKEYS`. A fingerprint is not a substitute.
[RFC 4253 §9](https://www.rfc-editor.org/rfc/rfc4253.html#section-9) permits
key changes; Tatami deliberately binds one connection to one host key.
Even a listed rotation key requires a new connection and trust decision.
This [live library path](tcp-rekey.md) does not change W-33's diagnostic.

## W-47 — Scheduled TCP client rekey (round 7B)

Make scheduling opt-in at service handoff. Preserve W-33 and existing bounded
callers: changing keys cannot replenish an application lifetime quota.
Long-lived callers must explicitly replace or remove it. Independently bound
each directional key: wire bytes limit bulk traffic, packets limit tiny-message
traffic, and age covers idle connections. These are local policy choices,
not new wire rules or a change to W-45 or W-46.

[Reserve old-key capacity](tcp-rekey.md#limits-and-evidence) for rollover,
but check every packet against hard ceilings and the actual IV counter:
in-flight traffic can consume any fixed reserve. Use one non-renewable
completion deadline so a stalled peer cannot retain old keys indefinitely
by trickling data. The application must drive timers even when idle; timeout
retires the connection. Test blocking deadlines through W-28's private seam.

## W-48 — Structure review follow-ups (2026-12-20)

The refactor preserves wire formats, negotiated algorithms and the public
`tatami_ssh_tcp` binding API. Diagnostic imports and build commands change.

- **Command-line crate.** `tatami_ssh_cli` now holds the `tatami` and
  `tatamid` binaries, the diagnostic commands with their reports, JSON and
  text rendering, and the CLI tests. Move imports of `client::probe` and
  `server::observe` (`std,tcp`), `client::handshake` (`std,kex`), `quic_diag`
  (`quic-diag`), `json` and `text` from `tatami_ssh` to `tatami_ssh_cli`.
  The facade retains the binding re-exports and reusable `trust` and `host`
  integration. Its `client` and `server` modules are scaffolds, not
  compatibility shims. This narrows W-05 and W-35: one binary per role, in a
  separate package. The workspace gate and the SHA-1 boundary script check
  both packages as roots.
- **Build migration.** Feature names are mirrored, but the CLI has defaults
  (W-49). [Cargo features are additive](https://doc.rust-lang.org/cargo/reference/features.html):
  changing only the package name does not preserve a reduced build.

  ```sh
  cargo build -p tatami_ssh_cli
  # TCP only:
  cargo build -p tatami_ssh_cli --no-default-features --features std,tcp,kex
  ```
- **TCP handshake state.** `ClientHandshake` was one object for packet
  framing, key exchange and report facts. It is now a `Link` (per-direction
  `Clear`, `Sealed` or `Retired` keys), a `Core` shared with the live service,
  and a `Record` kept only for the report. `ServiceTransport` owns a `Session`
  whose identifier, host identity and extension summary are not optional. A
  retired direction returns an error; it cannot fall back to plaintext.
- **Shared mechanisms.** `tatami_ssh_wire::text::Escaped` is the single
  escaping rule for untrusted bytes; what to show stays the caller's choice.
  `tatami_ssh_keys` has one private DER reader and writer.
- **Lints.** `unsafe_code = "forbid"` moves to `[workspace.lints]`, which
  also covers binaries and tests. Libraries keep `#![warn(missing_docs)]`
  (W-24).
- **Test harness.** `tatami_ssh_quic::diag::inmem` needs the `test-util`
  feature. The crate enables it for its own tests.
- **Hardening found on the way.** AES round keys are wiped on drop (`aes`,
  `ghash` and `polyval` are named only for their `zeroize` features);
  `known_hosts` lookup names are lowercased in `policy_for_name`; observer
  worker slots are released on drop and accepted sockets are set blocking.

Reviewed and deliberately unchanged: the scaffold dependency edges of W-01,
the private `Conn`/`Clock` seam of W-28, the `TestIdentity` name of W-31, and
`sha2` 0.11 in the TCP crate (W-45).

## W-49 — Complete programs by default (2026-12-20)

`tatami_ssh_cli` defaults to `std`, `tcp`, `kex`, `quic-diag`, `rsa` and
`ecdsa-p256`. A plain build gives one client and one server with every
transport and host-key type. Before this, the default build produced no
binaries and each capability was a separate opt-in.

- **Libraries are unchanged.** `tatami_ssh` and the lower packages keep empty
  defaults (W-04), so portable and bare-metal builds select exactly what they
  name.
- **Hashed hostnames stay opt-in.** `openssh-hashed-hosts` enables HMAC-SHA1
  matching in `tatami_ssh_openssh_compat` (W-42), not SHA-1 SSH algorithms.
  The workspace gate checks that the default CLI graph excludes that crate
  and dedicated SHA-1 packages. A multipurpose provider can still contain
  SHA-1 code (see the [audit](crypto-provider-audit.md#sha-1-boundary-round-6)).
- **Reduced builds remain.** `--no-default-features --features std,tcp,kex`
  is TCP only, without `ring`, `rustls` or `quinn-proto` (W-31, W-35). A
  reduced binary still reports a missing capability as a usage error.

## W-50 — Library-first SSH capabilities (2026-12-20)

**Design requirement, not a claim of current parity.** Every SSH protocol
capability exposed by `tatami` or `tatamid` must have a documented public
library API. The CLI consumes those APIs; flag parsing, terminal prompts,
formatting, exit codes and process-level policy may stay in the CLI.

A Rust application must be able to [embed Tatami](architecture.md#embedding-tatami)
with `tatami_ssh` as its only direct Tatami dependency. Provide typed results,
errors, events and byte streams so callers need not depend on `tatami_ssh_cli`,
spawn an SSH binary or scrape stdio or JSON. The embedding interface must not
require process-global configuration, implicit file or environment reads,
a terminal, a background runtime or an external agent. Explicitly selected
OS login, privilege separation, remote command execution or external signing
may involve other processes.

Keep the facade roles (W-05), distinct transport drivers (W-06), blocking
adapters (W-14), private test seam (W-28), CLI split and defaults (W-48/W-49).

## W-51 — Checked TCP connections (9D.3)

**Accepted constraint.** Freeze the logical host, port, TCP transport, effective rules, trust sources and exact user blob for one connection. Apply mandatory denials before exact role grants; cap every operation at the snapshot's monotonic expiry. Retain W-46 through every rekey. Changing trust requires reconnect, not in-band enrollment. Report completed uses, not offers. This [checked contract](agent-and-key-policy.md#checked-tcp-policy) neither changes W-45 defaults nor makes low-level composition policy-enforcing.

## W-52 — QUIC binding boundary (9D.3)

**Accepted separation, not approval of P-04.** Bind SSH directly to QUIC. Separate TLS provider access, readiness checks and fixed versioned profiles from the opaque SSH identifier consumed by authentication. No TLS secrets or general exporter in SSH auth. Preserve conventional TCP derivation and the RPK v0 control. The [binding review](quic-bootstrap.md#binding-review-plan) must precede live SSH derivation, service acceptance or authentication; PKIX variants remain proposals.

## W-53 — Connection identity and mobility (9D.3)

**Accepted constraint, not migration evidence.** Path and key changes do not replace the logical endpoint, SSH identity or application channel handles. Keep transport IDs, credit and key phases inside the binding. Reachability does not confer authorization. [Migration tests](quic-migration.md) must exclude reconnect; recovery after connection loss is separate work.

## W-54 — Reuse SSH channel encodings with delivery-independent identity (10A.4)

**Accepted architectural preference.** An SSH channel is a logical association managed by RFC 4254, independent of whether a binding carries its bytes over a TCP binary packet stream, a QUIC bidirectional or unidirectional stream, or future RFC 9221 `DATAGRAM` frames. Reuse the RFC 4254 message numbers (`90`–`100`), fields (including `recipient_channel`) and RFC 4251 §5 data types directly so TCP and QUIC share the same allocator-free [`tatami_ssh_wire::channel`](../crates/tatami_ssh_wire/src/channel.rs) codecs and [`tatami_ssh_connection`](../crates/tatami_ssh_connection/) state machines without copying the RFC 4253 TCP binary packet envelope onto QUIC or depending on HTTP/3. Keep `LocalNumber` (allocated monotonically without reuse), `PeerNumber`, generation-checked `ChannelHandle` and QUIC stream IDs distinct (P-01, P-02, AQ-001, AQ-004, AQ-018).

## W-55 — Split control/data QUIC channel experiment (10A.4)

**Preferred experiment for Round 11B, not a finalized wire standard.** In the candidate QUIC channel profile ([`quic-channel-mapping.md`](quic-channel-mapping.md), [`channel-matrix.md`](channel-matrix.md)), client-initiated bidirectional stream `0` carries channel controls (`90`–`93` in the reference profile, plus `96`–`100`) alongside connection-wide state (P-03, AQ-015, AQ-026), while each accepted conventional channel uses one opener-initiated bidirectional stream bound once by an initial empty `SSH_MSG_CHANNEL_DATA` record naming the acceptor's channel number (`0` SSH window debit, permitted at `0` SSH window, generated and consumed in the QUIC binding outside `ConnectionEngine::write_data`) and carrying `94` (`DATA`) and `95` (`EXTENDED_DATA`) in sender order.

**Rationale.** Keeping `CHANNEL_OPEN` with global replies preserves the server's order between the last eligible `forwarded-tcpip` open and a successful cancellation reply. Apply the decisions in order even with asynchronous dispatch. Keeping other controls there too trades possible delay across unrelated controls for one management path independent of a particular data stream's credit. It does not impose global FIFO completion or eliminate cross-stream synchronization (AQ-027).

**Credit preference for evaluation, not adoption (P-07, AQ-016, AQ-029).** Compare dual SSH payload-byte windows plus QUIC credit in 11B.1 with the preferred [QUIC-only byte-credit candidate](quic-channel-mapping.md#5-flow-control-and-fair-scheduling) in 11B.2. For reliable channels in that candidate, send zero initial windows, ignore received values, retain packet limits, never send adjustments and ignore only otherwise valid adjustments on stream `0` for established channels. Compare a profile error instead if ignoring masks mistakes. No `ignore_windows` shortcut or RFC 8308 `no-flow-control` advertisement. Select one rule per binding version after evidence and maintainer review; never infer it from traffic. TCP windows are unchanged.

Keep the outer stream record rule (AQ-018), deferred cross-stream `EOF`/`CLOSE` ordering (AQ-027), reset/refusal cleanup (AQ-017, AQ-028), per-stream alternative and future unidirectional/RFC 9221 `DATAGRAM` profiles subject to 11B–16 evidence. The historical [design checkpoint](tatami-ssh-design-state-checkpoint.md) and the independent [P-04 binding review gate](quic-bootstrap.md#binding-review-plan) remain in force.

## W-56 — Common Rust 1.88 minimum

**2027-01-01 · Supersedes only the MSRV in W-07.** Require Rust 1.88.0 across the workspace, including crates unaffected by the [post-10B advisories](crypto-provider-audit.md#post-10b-lockfile-review). The patched RSA import dependency needs 1.87 and the selected certificate-generation dependency needs 1.88. One tested floor avoids maintaining separate compiler and lockfile policies. This ends the Rust 1.85 support promise; the compiler change alone fixes neither advisory.

CI checks 1.88.0 and stable, including embedded builds, and uses verified 1.88.0 tools for both Debian OpenSSH fixtures. Keep edition 2024, resolver 3, the separate pinned fuzz nightly and no global toolchain override.

**Proposed release policy (not a rolling bump).** During development, raise the common Rust 1.88 floor only for a concrete need. At Tatami 0.1.0, target two Rust stable minor releases behind the then-current stable. Reassess at each subsequent pre-1.0 minor release. Avoid raising the minimum in patch releases when feasible, but prioritize security. Revisit a six-month support window before 1.0.

## Package naming (2026-09-27)

All Cargo packages and Rust crate identifiers use the `tatami_ssh` prefix.
The facade is `tatami_ssh`; the supporting libraries are
`tatami_ssh_{wire,keys,auth,connection,tcp,quic,openssh_compat}`. Their directories match
their package names. The isolated harness packages are
`tatami_ssh_fuzz_wire_core` and `tatami_ssh_fuzz_protocol`. This avoids using
the unrelated `tatami` package name. Dependency versions, features and
`publish = false` are unchanged. CLI names, SSH banners, experimental ALPN,
exporter labels and repository/branding names are unchanged.
