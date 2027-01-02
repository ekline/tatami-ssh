# Workspace architecture

The TCP client library supports scheduled rekey and opt-in composite login.
QUIC carries no SSH records; the [bootstrap](quic-bootstrap.md) is a proposal.

All nine workspace libraries declare `no_std`; host adapters opt into `std`.
The original seven packages are joined by `tatami_ssh_openssh_compat` (W-42)
and `tatami_ssh_cli` (the command-line programs, split out of the facade).
All contain working code (see [Locations](#locations-and-next-implementation-slice)
below). Client TCP `publickey` authentication (Ed25519 and opt-in composites
with checked policy) and the portable RFC 4254 channel engine (`90`–`100`) are
implemented. A checked client can run one non-PTY command against OpenSSH over
TCP. Shipped QUIC remains diagnostic only.

## Portability layers

| Layer | Packages | Policy |
|---|---|---|
| No allocation required | `tatami_ssh_wire`, `tatami_ssh_openssh_compat` | Borrowed/caller-buffer codecs by default; owned helpers may use the optional `alloc` feature. `tatami_ssh_openssh_compat` (round 6) is the legacy hashed-hostname matcher, the only SHA-1 user (W-42). |
| Allocation permitted, no OS | `tatami_ssh_keys`, `tatami_ssh_auth`, `tatami_ssh_connection` | Always `no_std` with `alloc`; no `std` feature. `tatami_ssh_keys/ed25519` adds pure-Rust verification, fingerprints, strict SPKI conversion and SSHFP values; `known-hosts` (parser/policy over bytes) and `openssh-key` (private-key decoding from bytes) stay `no_std` and do no I/O. |
| Portable binding state with optional host integration | `tatami_ssh_tcp`, `tatami_ssh_quic` | Always `no_std` with `alloc`; `std` exposes `io` modules. `tatami_ssh_tcp/kex` is **portable `no_std` crypto** (pure Rust, entropy injected via `rand_core`; `getrandom` only under `std`). |
| Host-only backend | `tatami_ssh_quic/quinn-backend` | Enables `std`; pulls `quinn-proto`, `rustls`, `ring` (C/assembly), `rcgen`. Never present in default, `tcp`-only or portable builds (`check-workspace.sh` verifies both directions). |
| Application composition | `tatami_ssh` | `client` (`std,kex`: verified TCP session establishment, scheduled rekeying, caller-driven Ed25519 or opt-in composite `publickey` login returning a live `AuthenticatedTcpClient`) and `server` (documentation-only scaffold); `std` exposes `host::{agent,environment,files,process,pty}` (`files`: bounded reads of explicitly named files, owner-only private keys on Unix; `agent`: Unix + `kex` RFC 9987 client) and, with `kex` or `quic-diag`, `trust` (pin or `known_hosts` selection); `kex` = `tcp` + portable crypto + `known-hosts` + Ed25519 client authentication; `quic-diag` = `std` + `quic` + backend + `known-hosts` + `openssh-key`. |
| Command-line application | `tatami_ssh_cli` | `tatami_ssh` is the only workspace dependency; `kex` also enables `base64ct` for public identity lines. Each feature forwards to the facade feature of the same name. Portable `json`/`text` modules; `std,tcp` exposes `client::probe`, `server::observe` and the `tatami`/`tatamid` binaries; `kex` (with `std`) adds `client::handshake` and on Unix `client::exec`; `quic-diag` adds `quic_diag` and `--transport quic` to both binaries (W-35). |

`alloc` provides owned collections without requiring `std`. A final application
that uses them needs an allocator; the libraries do not install one. Passing a
library compile check does not establish an allocator, panic handler, executable
entry point, or firmware integration. [Rust alloc documentation](https://doc.rust-lang.org/alloc/).

Keep public pure APIs expressed in terms of core/alloc values. Providers supply
entropy, signing operations, time and policy as appropriate. Socket access need
not inherently require `std` on every platform, but the planned host networking,
process and PTY adapters are explicitly isolated. Embedded integration remains
possible without pretending that an OS-backed implementation is portable.

Providers were selected in round 4 after the audit in
`crypto-provider-audit.md` (W-29, W-31): a pure-Rust `no_std` set for SSH
(`x25519-dalek`, `ed25519-dalek`, `sha2`, `aes-gcm`, `zeroize`, `subtle`,
`base64ct`, `rand_core`; `getrandom` host-only) and a host-only QUIC/TLS
backend (`quinn-proto` 0.11.19, `rustls` 0.23.46 on `ring`). The backend
needs `std` beyond socket handling and therefore sits behind
`quinn-backend`, which enables `std`; it is never imported into shared
protocol code. No async runtime is used anywhere (W-14). The TLS exporter's
*availability* is demonstrated through that backend; the SSH session-binding
*construction* remains unselected (P-04). Round 5 added `hmac` 0.12.1 and
`sha1` 0.10.7 (hashed `known_hosts` names only) and RustCrypto `ssh-key`
0.6.7 (OpenSSH private-key container, `alloc` only), audited in the same
document (W-37, W-39). Round 6 confined `hmac`/`sha1` to
`tatami_ssh_openssh_compat`, reachable only through the opt-in
`openssh-hashed-hosts` feature (W-42, audit "SHA-1 boundary"). W-45 adds
`fips203` 0.5.0 (ML-KEM-768 only) to the existing portable TCP `kex` feature;
TCP uses `sha2` 0.11 with `zeroize` for hashes that process shared secrets.
Neither change selects a TLS backend.

## Dependencies

Each dependency below is a Cargo path dependency declared once in
`[workspace.dependencies]` with defaults disabled.

| Package | Depends on |
|---|---|
| `tatami_ssh_wire` | No project packages |
| `tatami_ssh_openssh_compat` | No project packages (`hmac`, `sha1`, `base64ct`) |
| `tatami_ssh_keys` | `wire`; optional `openssh_compat` (only here, only from `known_hosts.rs`) |
| `tatami_ssh_auth` | `wire`, `keys` |
| `tatami_ssh_connection` | `wire` |
| `tatami_ssh_tcp` | `wire`, `keys`, `auth`, `connection` |
| `tatami_ssh_quic` | `wire`, `keys`, `auth`, `connection` |
| `tatami_ssh` | `keys`, `auth`, `connection`; optional `tcp` and `quic` |
| `tatami_ssh_cli` | `tatami_ssh` (the facade) only |

Names in the dependency column omit the `tatami_ssh_` prefix. Bindings own their
distinct transport drivers and compose shared engines; neither shared engines
nor either binding depend on the facade. No common `Transport`/KEX interface is
introduced. Client and server remain library modules of the facade, avoiding
extra empty role-specific packages. The command-line programs and their
diagnostic modules are in `tatami_ssh_cli`, which reaches every other package
through the facade's re-exports.

## Feature behavior

Library defaults are empty. `tatami_ssh_cli` alone has a default set
(`std`, `tcp`, `kex`, `quic-diag`, `rsa`, `ecdsa-p256`), so a plain build gives
complete `tatami` and `tatamid` programs; `openssh-hashed-hosts` stays opt-in
(W-42, W-49). `tatami_ssh_wire/alloc` adds owned helpers.
In `tatami_ssh_keys`, `ed25519`, `rsa` and `ecdsa-p256` each enable
`fingerprint`; `known-hosts` and `openssh-key` enable `ed25519`, and
`openssh-hashed-hosts` implies `known-hosts`. None requires `std`. The keys, auth and
connection packages permit allocation unconditionally (and enable
`tatami_ssh_wire/alloc` themselves); `--no-default-features` is not a
no-allocation mode for them.

`tatami_ssh_cli` mirrors every facade feature by name and forwards to it;
the commands and `tatami_ssh_cli` modules named in the last column are built
from `tatami_ssh_cli` with the same feature list.

| Facade features (mirrored by `tatami_ssh_cli`) | Binding dependencies | Host modules |
|---|---|---|
| none | None | None |
| `std` | None | Facade host modules |
| `tcp` | TCP | None |
| `quic` | QUIC | None |
| `tcp,quic` | TCP and QUIC | None |
| `std,tcp` | TCP with `std` | Facade and TCP; `tatami probe`, `tatamid observe` |
| `std,quic` | QUIC with `std` | Facade and QUIC (no backend) |
| `std,tcp,quic` | Both with `std` | Facade and both bindings |
| `kex` (implies `tcp`) | TCP + `tatami_ssh_tcp/kex` + `tatami_ssh_keys/{ed25519,known-hosts}` + `tatami_ssh_auth/ed25519` | None; portable — `check-workspace.sh` checks it on `thumbv7em-none-eabi` (required in CI) and that it pulls no `ssh-key`/`rustls`/`ring` |
| `std,tcp,kex` | as above with `std` | `tatami handshake` and, on Unix, `tatami exec` (pin or `--known-hosts`) |
| `quic-diag` (implies `std,quic`) | QUIC + `tatami_ssh_quic/quinn-backend` + `tatami_ssh_keys/{known-hosts,openssh-key}` | `tatami_ssh_cli::quic_diag` (no binaries without `tcp`) |
| `std,tcp,quic-diag` | TCP with `std` + QUIC backend | `tatami probe`, `tatami handshake --transport quic`, `tatamid observe [--transport quic]` |
| `std,tcp,kex,quic-diag` | everything above | every command of both binaries (W-35) |
| `+openssh-hashed-hosts` (with any of the above) | + `tatami_ssh_keys/openssh-hashed-hosts` → `tatami_ssh_openssh_compat` (`hmac`, `sha1`) | none; `--known-hosts` accepts hashed `\|1\|` names instead of refusing them as `unsupported_configuration`. Not part of `kex` or `quic-diag` (W-42) |
| `+rsa`, `+ecdsa-p256` (imply `std,kex`) | + `tatami_ssh_keys/{rsa,ecdsa-p256}`, `tatami_ssh_quic/{rsa,ecdsa-p256}` with `quic-diag`, and `ring` for `host::signature` | `tatami handshake` offers and verifies `rsa-sha2-512`/`rsa-sha2-256`/`ecdsa-sha2-nistp256` (`--host-key-algorithms` forces a list); `tatamid observe --transport quic --host-key` accepts RSA / P-256 OpenSSH keys (W-43) |

Weak dependency feature forwarding (`tatami_ssh_tcp?/std`, `tatami_ssh_quic?/std`) ensures
that `std` does not itself select a transport. Cargo features are additive and
can be unified by other dependents, so inspect the resolved graph
(`cargo tree -e features`) when adding providers.
[Cargo feature documentation](https://doc.rust-lang.org/cargo/reference/features.html).

Libraries always use `#![no_std]`, with a gated `extern crate std` in the four
packages that permit host integration. This keeps the implicit `std` prelude
out of portable modules even in host builds. Core/alloc checks use
`thumbv7em-none-eabi`, which has no standard library, to catch accidental
transitive `std` use that a host-only check can miss. `scripts/check-workspace.sh`
skips that step with a notice when the target's `rust-std` is not installed
locally; CI installs it and requires the step.

## Embedding Tatami

**Today.** With `std,kex`, an application can pass a connected TCP socket and
its host trust policy to `tatami_ssh::tcp::io::handshake::establish_service`.
On success it gets the socket and verified transport back together. The same
module's [`ServiceConnection`](tcp-rekey.md#blocking-driver) provides a
blocking driver for that pair. The caller must drive it even when idle so
rekeying can progress. Acceptance of `ssh-userauth` is **not login**.

With `kex` alone, `tatami_ssh::auth::PublicKeyAttempt` can drive a single
Ed25519 client attempt with an application-supplied signer. With `std,kex`,
`tatami_ssh::client` (`TcpSession`, `TcpPublicKeyLogin`,
`AuthenticatedTcpClient`) composes `establish_service`, `ServiceConnection`,
the second RFC 8308 §2.4 `EXT_INFO` opportunity, and `PublicKeyAttempt` into a
live TCP Ed25519 or opt-in composite login while keeping agent discovery (`host::agent::UnixAgent`
on Unix), key selection, prompts, and worker threading under caller control.
The [OpenSSH agent login test](../crates/tatami_ssh/tests/openssh_agent_login.rs)
proves end-to-end TCP login against stock `sshd`, `ssh-agent` and `ssh-add`
with the user's private key deleted before connecting. The facade's `server`
composition remains a scaffold.

For a single command, start instead with the [checked policy and login](agent-and-key-policy.md#using-the-checked-facade). `CheckedClient::exec(command, io, deadline)` consumes that login. It opens one `session`, waits for confirmation and correlates one `exec` reply. Neither login nor `exit-status` implies exec acceptance. A server cannot open a channel or start a local process. Unsupported globals (including OpenSSH host-key advertisements) and channel requests have separate failure paths, only when a reply was requested. No new trust comes from the connection.

`CommandIo` supplies nonblocking input, ordered tagged binary output, local rekey requests and cancellation. The [example](../crates/tatami_ssh/examples/checked_exec.rs) uses bounded in-memory capture. The driver sends one EOF at end of stdin and keeps reading. Peer close may arrive without EOF or with unread output. The engine queues reciprocal close; the driver drains the data and waits for the final protected disconnect write. `CommandOutcome::exit` is an optional full `u32` status or signal record. Only `success()` with an explicit zero after clean completion means success. Errors consume the connection; there is no replay or reconnect.

In the channel layer, three responsibilities stay strictly separated ([W-54](decisions.md#w-54--reuse-ssh-channel-encodings-with-delivery-independent-identity-10a4), [W-55](decisions.md#w-55--split-controldata-quic-channel-experiment-10a4)):

- `tatami_ssh_wire::channel` owns allocator-free syntactic codecs for RFC 4254 messages `90`–`100` (including `exec`, `exit-status` and `exit-signal`). Retaining the fields and channel numbers lets a dual-transport implementation reuse reviewed parsing, routing and authorization logic. It does not make a TCP-only peer QUIC-capable.
- `tatami_ssh_connection` owns portable (`no_std` + `alloc`) protocol state: `OpeningEngine` (`90`–`92` admission, monotonic non-reused local numbers, tombstoned cancellations) and `ConnectionEngine` (`90`–`100` routing, generation-checked `ChannelHandle`s, OpenSSH-compatible payload-byte SSH windows, bounded data/stderr/control/event queues, FIFO request replies, `exec`/exit state, directional `EOF` and two-way `CLOSE`; see [`channel-matrix.md`](channel-matrix.md)). Neither knows about sockets or QUIC stream IDs.
- The transport bindings own framing and scheduling. [TCP duplex I/O](tcp-rekey.md#resumable-command-driver) retains one encrypted packet order per direction and SSH windows. The checked facade applies role, request-order and policy checks without exposing the socket. The codecs, channel state, policy decisions and scripted transcripts are reusable; TCP's shared backpressure, arrival order for exit versus output, and in-band rekey are not assumptions for QUIC. No QUIC types enter the portable engine.

The [proposed QUIC binding](quic-channel-mapping.md) places opens and global replies on stream `0` so the client can apply the last eligible forwarded open before a successful cancellation reply. Other controls share that dispatch path by choice. This preserves per-direction transmission order, not serial execution. A gap there can delay unrelated controls. The binding would generate and consume the empty `CHANNEL_DATA` association marker, synchronize start requests, data, `EOF`, `FIN`, exit and `CLOSE`, and schedule bounded queues under shared connection credit and congestion control.

11B.1 is the dual-window comparison baseline. The preferred [11B.2 candidate](quic-channel-mapping.md#5-flow-control-and-fair-scheduling) would use only QUIC byte credit for reliable channels, retaining SSH packet limits and application backpressure. This requires separating SSH window accounting from reusable state, not suppressing adjustments while still debiting SSH credit. The shipped QUIC diagnostic still opens zero streams.

Command wrappers and renderers live in `tatami_ssh_cli`. The
following [W-50](decisions.md#w-50--library-first-ssh-capabilities-2026-12-20)
goals do not imply a stable Rust API or a crates.io release.

### Three levels of use

Applications should be able to choose how much of the connection they drive.
These are intended capabilities, not proposed function signatures.

| Level | What the application can do |
|---|---|
| High-level client and server | Choose the endpoint and transport, supply trust, credentials and authorization policy, then authenticate, run a command, transfer a file or register an in-process subsystem handler. |
| Channels | Open concurrent sessions, serve a NETCONF subsystem or pass a `direct-tcpip` byte stream straight to a database client without opening a local listener. |
| Portable engines | Drive input, output, timers and events from the application's own I/O loop. Inject time, entropy, signing, trust and authorization. Keep engines `no_std` with `alloc` where needed; put OS name resolution, files and sockets in adapters. |

Channel data is binary. Preserve separate non-PTY stdout and stderr, bound
buffering and apply backpressure. Half-closing input must still allow output
and an exit status or signal to arrive. Expose cancellation and cleanup per
channel so stopping one operation need not tear down its neighbours.

Let applications supply [their own signer](agent-and-key-policy.md#9a--portable-authentication)
and [authorize a named handler](server-session-security.md#embedded-application-services)
without involving the CLI. Return typed results, errors and events alongside
byte streams. Keep blocking adapters. Future async adapters must be optional;
applications need not adopt Tokio or any other runtime.

Share application operations where their semantics agree, but retain each
transport's driver and expose what it actually negotiated. Never silently
fall back to another transport. This requires neither a universal transport
trait nor new crates. Explore a C ABI and bindings for Python, Go, JNI/Android
or Swift only after experience with Rust callers. No FFI or change to the
unsafe-code policy is proposed here.

### Planned downstream consumer test

Build a separate Rust application outside workspace feature unification.
Use only public APIs, with `tatami_ssh` as its only direct Tatami dependency.
The test harness supplies external peers; the application never launches an
SSH executable.

1. **Client:** Connect to an OpenSSH fixture over TCP, verify the host key,
   authenticate and run a non-PTY command. Collect binary stdout and stderr
   separately and check a nonzero exit status. Repeat with a wrong pin:
   reject the host before requesting any user signature.
2. **Server:** Use in-memory authorization and a named echo subsystem with
   no child launcher. Exchange binary data with an unmodified OpenSSH client.
   Refuse an unknown subsystem, `exec`, shell and forwarding.
3. **Later:** Repeat between Tatami peers over TCP and QUIC. Assert the
   selected transport and cancel one channel while another keeps progressing.

Real [Git and SSHFS](#git-server-and-sshfs-interoperability), SFTP, forwarding
and NETCONF interoperability need separate tests. Echo proves no NETCONF
conformance.

## Locations and next implementation slice

| Location | Contents |
|---|---|
| `crates/*/src/lib.rs` | Package documentation and portability gates |
| `crates/tatami_ssh_wire/src/{primitives,namelist}.rs` | Checked `Reader`/`Writer` and borrowed name lists; no `alloc` |
| `crates/tatami_ssh_wire/src/ident.rs` | Shared identification *content* syntax: borrowed parser, content encoder, version classification; `OwnedIdentification` behind `alloc` |
| `crates/tatami_ssh_wire/src/{kexinit,transport,channel}.rs` | `KEXINIT`, `DISCONNECT`/`IGNORE`/`DEBUG`/`UNIMPLEMENTED`/`SERVICE_REQUEST`/`SERVICE_ACCEPT`, and channel opening, window, data/extended-data, EOF/close and request (`exec`, `exit-status`, `exit-signal`) payload codecs |
| `crates/tatami_ssh_wire/src/text.rs` | `Escaped`: the one terminal-safe rendering of untrusted bytes, without allocation (W-48) |
| `crates/tatami_ssh_wire/src/primitives.rs` (`Mpint`) | RFC 4251 §5 `mpint`: borrowed two's-complement read, minimal-encoding check, positive-magnitude write; tested against the RFC's five examples (round 4) |
| `crates/tatami_ssh_wire/src/kex.rs` | Method-specific init/reply (30/31; shared outer layout for RFC 8731 and RFC 10042) and `NEWKEYS` codecs; syntactic only |
| `crates/tatami_ssh_wire/src/ext_info.rs` | `EXT_INFO` lazy decoder/encoder, known extension names (RFC 8308) (round 4) |
| `crates/tatami_ssh_wire/src/algorithms.rs` | Name constants for the first interoperability profile and markers (round 4) |
| `crates/tatami_ssh_keys/src/{blob,fingerprint,trust}.rs` | `PublicKeyBlob`/`SignatureBlob` codecs; `Sha256Fingerprint` (`SHA256:` base64, OpenSSH presentation); `HostTrustPolicy`, `TrustDecision`, `PinnedSha256`, `NoTrustPolicy` (round 4) |
| `crates/tatami_ssh_keys/src/ed25519.rs` (`ed25519`) | `Ed25519PublicKey`/`Ed25519Signature`/`HostKey`; verification via `ed25519-dalek` `verify_strict`; RFC 8032 §7.1 vectors (round 4) |
| `crates/tatami_ssh_keys/src/{spki,sshfp}.rs` (`ed25519`) | The one strict Ed25519 SPKI ⇄ `ssh-ed25519` blob converter; SSHFP 4/2 values over the blob, no DNS (round 5) |
| `crates/tatami_ssh_keys/src/der.rs` (private) | Strict DER reader and writer shared by `spki` and the PKCS#1 export in `openssh_key` (W-48) |
| `crates/tatami_ssh_keys/src/known_hosts.rs` (`known-hosts`) | Bounded read-only parser, `lookup_name`, bounded glob, `KnownHostsPolicy` (round 5, W-37, W-38) |
| `crates/tatami_ssh_keys/src/openssh_key.rs` (`openssh-key`) | Unencrypted Ed25519 `openssh-key-v1` decoding via `ssh-key`, derivation check, zeroizing PKCS#8 (round 5, W-39) |
| `crates/tatami_ssh_tcp/src/{ident,packet}.rs` | Identification *exchange* (terminators, prelude, 255-byte rule, version policy) over the shared syntax; initial unprotected packet framing |
| `crates/tatami_ssh_tcp/src/negotiate.rs` (`kex`) | Client proposal; RFC 4253 §7.1 negotiation; strict-KEX spelling pairing; `first_kex_packet_follows`; AEAD-implies-no-MAC rule (W-30) (round 4) |
| `crates/tatami_ssh_tcp/src/{transcript,hybrid}.rs` (`kex`) | X25519 and ML-KEM-768/X25519 client agreement, method-specific `K` encoding, exchange hash `H`, session ID and RFC 4253 §7.2 key derivation |
| `crates/tatami_ssh_tcp/src/gcm.rs` (`kex`) | `aes128-gcm@openssh.com` seal/open (RFC 5647: length as AAD, 64-bit invocation counter, never reset) (round 4) |
| `crates/tatami_ssh_tcp/src/handshake.rs` (`kex`) | Portable `ClientHandshake` state machine; scripted peer fixtures |
| `crates/tatami_ssh_tcp/src/handshake/{config,outcome,report}.rs` | `HandshakeConfig`; phases, violations and outcomes; `HandshakeReport` and its parts (W-48) |
| `crates/tatami_ssh_tcp/src/handshake/{link,engine}.rs` | Packet layer with per-direction key state; the key-exchange `Core` shared by the handshake and live rekey (W-48) |
| `crates/tatami_ssh_tcp/src/handshake/{service,schedule}.rs` | Live `ServiceTransport` and opt-in `ScheduledTransport` (W-46, W-47) |
| `crates/tatami_ssh_tcp/src/io/handshake.rs` (`std`+`kex`) | Blocking driver with connect + overall deadlines and OS entropy (round 4) |
| `crates/tatami_ssh_tcp/src/io/handshake/duplex.rs` | Resumable encrypted service I/O with one socket owner and bounded pending ciphertext |
| `crates/tatami_ssh/src/client/{command,command_driver,command_tests}.rs` | Checked command lifecycle, nonblocking I/O callbacks, policy deadline and deterministic peer tests |
| `crates/tatami_ssh_tcp/tests/openssh_handshake.rs` | Loopback OpenSSH interop; `TATAMI_REQUIRE_OPENSSH=1` requires the tools, `TATAMI_REQUIRE_OPENSSH_HYBRID=1` also requires `sshd` to accept the hybrid method |
| `crates/tatami_ssh_quic/src/diag/{mod,identity,tls,server,client,inmem,udp}.rs` (`quinn-backend`) | QUIC/TLS diagnostic handshake observer: sans-I/O `ServerCore`/`ClientCore`, recording `ResolvesServerCert`, pinned certificate and RFC 7250 raw-public-key verifiers, rcgen test identities, in-memory pair for tests (`inmem`, feature `test-util` only), UDP adapter (round 4); `HostKeyIdentity` and `SshHostKeyVerifier` for SSH host keys as raw public keys (round 5, W-40) |
| `crates/tatami_ssh_quic/tests/{inmem_handshake,loopback,exporter,rpk,host_key}.rs` | Evidence for the QUIC experiment (see `quic-observer-readiness.md`) (round 4; `host_key` round 5) |
| `crates/tatami_ssh_quic/src/{profile,bootstrap}.rs`, `src/diag/{routed,observe,control}.rs` (`test-util`) | Round 9E experiments: candidate binding inputs, identification up to binding inputs ready, addressed virtual network, recorded TLS selections, stream 0 adapter. The first two are portable; none is in normal builds |
| `crates/tatami_ssh_quic/tests/{tls_profiles,migration,identification,bootstrap,credit,session_binding_vectors}.rs`, `scripts/session-binding-vectors.py` | [Round 9E evidence](quic-bootstrap.md#6-round-9e-results) and independent offline vectors |
| `crates/tatami_ssh_cli/src/quic_diag/` (`quic-diag`) | Options, JSON Lines encoder and text reports for `--transport quic`; `--host-key` loading and SSH trust reporting (rounds 4–5) |
| `crates/tatami_ssh/src/trust.rs` (`std` + `kex` or `quic-diag`) | `TrustConfig::{Pin, KnownHostsFile}`; `prepare(host, port)` reads the file and binds the lookup name before connecting; `TrustConfigError` (round 5, W-41) |
| `crates/tatami_ssh/src/host/files.rs` (`std`) | Bounded reads on the opened handle; private keys: Unix owner-only check, zeroizing buffer (round 5) |
| `crates/tatami_ssh_cli/tests/host_identity.rs` | Real `sshd` + the QUIC observer with `--host-key` on one TCP/UDP port number, one `known_hosts` entry; skips without OpenSSH unless `TATAMI_REQUIRE_OPENSSH=1` (CI) (round 5) |
| `scripts/openssh-fixture.sh` | Reproducible loopback `sshd` with an ephemeral Ed25519 key; prints the pin and the exact handshake command (round 4) |
| `docs/crypto-provider-audit.md` | Provider versions, features, MSRV, `no_std` evidence, MAC-list policy, QUIC backend constraints (round 4) |
| `crates/tatami_ssh_tcp/src/io/seam.rs` | Internal `Conn`/`Clock` seam with a scripted connection and virtual clock for deterministic adapter tests (`std`, `pub(crate)`) |
| `crates/tatami_ssh_tcp/src/initial.rs` | Bounded `InputBuffer`; shared pre-`KEXINIT` packet handling and error codes |
| `crates/tatami_ssh_tcp/src/probe.rs` | Portable client-side initial-offer probe |
| `crates/tatami_ssh_tcp/src/observer.rs` | Portable server-side observer (no server `KEXINIT`) |
| `crates/tatami_ssh_tcp/src/io.rs` | Blocking TCP connect/read adapter with phase deadlines (`std`) |
| `crates/tatami_ssh_tcp/src/io/listener.rs` | Bounded diagnostic listener: accept loop, worker pool, record channel (`std`) |
| `crates/tatami_ssh_tcp/tests/` | Loopback fixture-peer tests for the probe adapter and the listener |
| `crates/tatami_ssh_quic/src/io.rs` | Future optional socket/runtime adapters |
| `crates/tatami_ssh_wire/src/userauth.rs` | Borrowed public-key request and server reply codecs |
| `crates/tatami_ssh_auth/src/client.rs` (`ed25519`) | One portable client attempt with external signing (9A) |
| `crates/tatami_ssh_connection/src/{opening,window,engine}.rs` | Portable RFC 4254 channel lifecycle engine (10A): opening (`90`–`92`), payload-byte SSH window and packetization accounting ([`docs/channel-matrix.md`](channel-matrix.md)), bounded data/stderr queues, FIFO request/reply correlation, `exec` and `exit-status`/`exit-signal`, directional `EOF` and two-way `CLOSE` |
| `crates/tatami_ssh_cli/src/client.rs` | `client::probe` (`std,tcp`) and `client::handshake` (`std,tcp,kex`): options, structured reports, text and JSON rendering |
| `crates/tatami_ssh_cli/src/client/exec.rs` | Unix `tatami exec` (`std,kex`): explicit CLI inputs, checked login, bounded capture and process exit mapping |
| `crates/tatami_ssh_cli/src/server.rs` | `server::observe`: listener options, JSON Lines encoder, RFC 3339 time (`std,tcp`) |
| `crates/tatami_ssh_cli/src/json.rs` | Small RFC 8259 serializer used for JSON Lines |
| `crates/tatami_ssh_cli/src/text.rs` | Escaping of untrusted bytes for terminal display (not JSON) |
| `crates/tatami_ssh_cli/src/bin/` | `tatami probe` and `tatamid observe` (`std,tcp`); `tatami handshake` on TCP and Unix `tatami exec` with `kex`; `--transport quic` for `handshake` and `observe` with `quic-diag` (W-35) |
| `crates/tatami_ssh_cli/tests/` | End-to-end binary tests; JSON validated with `serde_json` (dev-dependency only) |
| `docs/specification-inventory.md` | Which specifications touch which layer, and their status |
| `docs/openssh-cve-review.md` | Pre-release OpenSSH CVE review requirement and initial log |
| `docs/quic-observer-readiness.md` | QUIC handshake observer: backend decision, implementation corrections, what remains for an SSH-over-QUIC observer |
| `crates/tatami_ssh/src/host/` | Bounded file reads (`files`), Unix SSH agent client (`agent`, Unix + `kex`, 9B); future environment, process and PTY adapters |
| `crates/tatami_ssh/src/client.rs`, `src/client/tcp.rs` (`std,kex`) | Reusable TCP client session establishment, Ed25519 and opt-in composite `publickey` login driver, and `AuthenticatedTcpClient` (9C) |
| `crates/tatami_ssh/src/server.rs` | Documentation-only scaffold for reusable server composition |
| `crates/tatami_ssh/tests/openssh_agent_login.rs` (Unix, `std,kex`) | Live TCP login acceptance and negative tests against disposable stock OpenSSH `sshd`, `ssh-agent` and `ssh-add` with deleted user private key (9C) |
| `docs/` | Architecture, decisions, protocol checkpoint and existing Draft 00 |
| `scripts/check-workspace.sh` | Local and CI build/feature verification |
| `.github/workflows/ci.yml` | Minimum-version and stable checks |
| `fuzz/wire-core/`, `fuzz/protocol/` | Isolated libFuzzer workspaces (21 targets, committed seeds); see `docs/fuzzing.md` |
| `fuzz/toolchain.env`, `scripts/fuzz.sh`, `.github/workflows/fuzz.yml` | Pinned fuzz toolchain, wrapper and bounded CI campaigns |

### Implemented

**Wire.** `Reader`/`Writer` over borrowed slices with an atomic cursor
contract (a failed call leaves the cursor unchanged). Primitives: byte,
boolean (any nonzero decodes true, encodes 0/1), `uint32`, `uint64`, `string`
(arbitrary bytes), `name-list` (validated, iterated without allocation; empty
list valid at this layer) and, since round 4, `mpint` (borrowed
two's-complement value, minimal-encoding check, positive-magnitude writer;
negative values readable but not writable). Message decoders consume a
delimited payload, name the failing field, reject trailing bytes where the
message has no tail, and preserve unknown names and codes. `KEXINIT` parsing
is syntactic; `classify_kex_name` separately annotates `ext-info-c/s` and
both strict-KEX spellings (`kex-strict-*-v00@openssh.com`, `kex-strict-*`) as
non-methods, and `classify_strict_kex_name` yields role and spelling. Round 4
added `kex` (`KEX_ECDH_INIT`/`REPLY`, `NEWKEYS`), `ext_info` (lazy, bounded)
and the `SERVICE_REQUEST`/`SERVICE_ACCEPT` codecs; all remain syntactic
(method-specific share lengths are checked in `tatami_ssh_tcp`, not the wire codec).

**Identification (round 3 split).** `tatami_ssh_wire::ident::Identification::parse`
validates complete content without a terminator: the `SSH-` prefix, both
separators, RFC 4253 token characters, and no CR/LF/NUL anywhere; fields are
borrowed slices, absent and empty comments stay distinct, nothing is trimmed
or lossily decoded, and any syntactically valid version parses.
`tatami_ssh_wire::ident::encode` writes content only and never partially fills
the buffer. `tatami_ssh_tcp::ident` wraps that with everything TCP-specific and
applies the `2.0`/`1.99` policy (W-12 revised).

**TCP.** Identification parsing survives any read boundary, bounds prelude
lines/bytes separately from the 255-byte identification limit (measured with
the observed terminator: 254 content + LF fits, 254 + CRLF does not), accepts
LF-only terminators (reported), treats `1.99` as SSH-2 compatibility and
rejects SSH-1. Initial packet framing validates alignment, minimum size,
padding and a configurable cap (default 64 KiB, above the RFC 4253 §6.1
baseline) from the header alone, before buffering the body. The probe state
machine sends only a client identification (`SSH-2.0-tatami_0.1.0`), handles
`IGNORE`/`DEBUG`/`UNIMPLEMENTED`/`DISCONNECT`, stops at the first `KEXINIT`,
and ends with an explicit unsupported-state result on `NEWKEYS` or a
method-specific message. Deadlines are per phase (connect, read) and live
only in `io`. Name resolution is synchronous `ToSocketAddrs` and is not
covered by the deadlines; that is documented, not solved.

**Connection.** `opening::OpeningEngine` keeps local numbers, peer numbers
and generation-checked application handles distinct. Opens become channels
only on a decoded confirmation or an explicit `accept`. Local numbers are
allocated monotonically and never reused in this version; cancelled numbers
are tombstoned (bounded) so late replies are classified rather than treated
as violations. Incoming opens beyond the pending limit are refused with
`SSH_OPEN_RESOURCE_SHORTAGE`. Transport loss is a distinct event from peer
refusal and local cancellation. Window/max-packet fields are retained
verbatim with no accounting.

**TCP observer (round 2).** `initial.rs` factors the role-neutral parts out
of the probe: an `InputBuffer` that rejects over-capacity input before
copying, and `InitialPackets`, which applies the packet/byte budgets and
classifies pre-`KEXINIT` messages identically for both roles. `observer.rs`
is the server-side state machine: it emits `SSH-2.0-tatami_observer_0.1.0`
(validated for token characters and the 255-byte line limit via
`ident::build_identification`, now shared with the probe), treats any
non-`SSH-` client input as `unexpected_input` with a bounded sample, reports
`1.99` and LF-only as anomalies, and stops at the client's first `KEXINIT`
or after the identification in banner-only mode. `io/listener.rs` is the
host side: non-blocking accept polled at 25 ms, capacity acquired before a
detached worker thread is spawned, excess connections closed without a
banner and counted, one deadline per connection covering banner and reads
with the remaining time recomputed per operation, a bounded record channel
to a single sink thread with `try_send` drop accounting, and a stop policy
that lets in-flight observations finish within the grace period before
cancelling them. `StopHandle` and finite-run limits stop the loop without
another client connecting.

**Command-line crate.** `client::probe::run` returns a `Report`; `write_text` renders it
with every peer string escaped, lists in advertised order and both directions
printed separately. `server::observe::prepare` binds and returns the actual
address; `run_jsonl` writes schema-1 JSON Lines through `tatami_ssh_cli::json`, with
raw bytes as lossy text plus bounded hex and oversized records re-emitted
truncated. Exit statuses per W-16.

**Fuzzing (round 3).** libFuzzer targets in two isolated workspaces cover
every implemented parser, encoder and state machine with independent
oracles; committed seeds reach the deep states; `scripts/fuzz.sh` wraps
build/replay/run/reproduce/minimize/coverage; CI runs bounded campaigns.
Details, execution evidence and findings are in `fuzzing.md`.

**TCP client handshake (`kex`; W-29 with the staged W-45 profile).** `HandshakeConfig::kex_policy`
sets the method list in `ClientProposal`: `PreferHybrid` (default) offers
`mlkem768x25519-sha256`, then `curve25519-sha256`; `RequireHybrid` and
`ClassicalOnly` offer just the corresponding method. `negotiate` selects
the first common method in client order (RFC 4253 §7.1). It excludes markers
on both sides, pairs strict-KEX markers only within the same spelling, and
evaluates `first_kex_packet_follows` on the first real method. Host-key
algorithms are negotiated separately. `hmac-sha2-256` is listed only for
non-empty MAC-list syntax (W-30); compression stays `none` (W-44).

All entropy is drawn at setup, before the server's choice is known: a
16-byte cookie; if hybrid is offered, two independent 32-byte ML-KEM seeds
(`d`, `z`); a 32-byte X25519 scalar; then an independent 32-byte padding
seed. A draw failure aborts setup. The padding generator supplies packet
padding only. Never reuse seeds or ephemeral keys across sessions.

The negotiated method determines the share carried in messages 30 and 31:

- **RFC 8731:** the two shares are 32-byte X25519 public values; the shared
  secret `K` is encoded as a positive SSH `mpint`.
- **[RFC 10042 §2](https://www.rfc-editor.org/rfc/rfc10042.html#section-2):**
  in `SSH_MSG_KEX_HYBRID_INIT`, `C_INIT` is one SSH `string`: the 1184-byte
  ML-KEM-768 encapsulation key followed by the client's 32-byte X25519 value
  (1216 bytes).
  In `SSH_MSG_KEX_HYBRID_REPLY`, `S_REPLY` is one `string`: the 1088-byte
  ciphertext followed by the server's 32-byte X25519 value (1120 bytes).
  RFC 10042 §2.1 requires checking the whole length before decapsulation;
  a length or agreement error calls for `SSH_DISCONNECT_KEY_EXCHANGE_FAILED`,
  not a classical retry.
  `K = SHA-256(K_PQ || K_CL)` hashes two fixed 32-byte secrets, PQ first.
  Use `string(K)` in both `H` and the KDF: no trimming, sign byte or byte reversal.

Both methods reject an all-zero X25519 shared secret. `transcript` hashes the
identifications, verbatim `KEXINIT` payloads (EID 4533), host-key blob,
complete client and server shares, and method-encoded `K`. The first `H` is
the session ID; RFC 4253 §7.2 derives the two GCM keys and two IVs. `gcm`
seals and opens `aes128-gcm@openssh.com` packets with the 4-byte length as
AAD and a 64-bit invocation counter that is never reused under the same key.

`handshake::ClientHandshake` is a sans-I/O validator: it stops at
`Step::TrustDecisionRequired` after the negotiated host-key signature over `H` verifies,
and only a `Trusted` answer (from `tatami_ssh_keys::trust::HostTrustPolicy`;
the CLI uses `PinnedSha256`, W-32, or since round 5 `KnownHostsPolicy`,
W-37) lets `NEWKEYS` be sent. Under strict KEX
the server `KEXINIT` must be the first packet, only KEX messages are accepted
before the initial exchange completes, and sequence numbers reset per
direction at `NEWKEYS`. After `NEWKEYS` the diagnostic sends
`SERVICE_REQUEST("ssh-userauth")`, accepts `EXT_INFO` only as the first
protected packet (`server-sig-algs` recorded; nothing is enabled), and on
`SERVICE_ACCEPT` sends a protected `DISCONNECT` and finishes `Completed`. A
server `KEXINIT` after `NEWKEYS` yields `RekeyNotSupported`; a
`USERAUTH_REQUEST` is never sent (W-33). Pre-KEX packets/bytes and protected
packets are budgeted; reports never contain key material. `io::handshake`
drives it over a blocking socket with connect and overall deadlines and OS
entropy. See the [OpenSSH fixture](../README.md#running-the-tcp-handshake)
for interop.

**Live TCP client (`kex`, 7A–7B).** Unlike `run_handshake`, `establish_service`
returns the stream and `handshake::ServiceTransport` at service acceptance.
Its [sans-I/O loop](tcp-rekey.md#driving-the-handed-off-service) handles local,
peer and crossed proposals without repeating identification or service setup.
Each exchange uses fresh entropy and the retained signature provider. Local
policy requires the original trusted host-key blob and a new valid signature.
The first session ID and strictness persist; each direction switches keys at
its own protected `NEWKEYS`. The default 64-packet budget per direction spans
all keys, including rekey traffic. Scheduled handoff explicitly keeps,
replaces or removes this lifetime quota, never the GCM safety limits.

`handshake::ScheduledTransport` wraps the same state machine. Portable
`kex` owns policy, directional wire-byte and packet usage, and deadlines on
a caller-supplied monotonic timeline. GCM checks each seal/open, not each
I/O call. Soft thresholds, manual requests and peer starts coalesce. The
older key controls the age wake-up; a pending exchange replaces it with a
fixed completion deadline through both key changes (W-47).

With `std,kex`, `io::handshake::ServiceConnection` owns the blocking socket,
clock and entropy adapter. Its `drive` loop processes buffered input and
rekey writes, bounding I/O by the earlier of the caller deadline and the
transport wake-up. Applications must drive even when idle; `send` never
reads. Only `Busy` permits retry. See the [driver contract](tcp-rekey.md#blocking-driver).

**Keys (round 4).** `tatami_ssh_keys` owns the algorithm-agnostic public-key
and signature blob codecs (key-format name and signature-algorithm name are
separate fields, as RFC 8332 requires; `HostKey::from_blob` and
scheme-bound verification check both),
`Ed25519PublicKey::from_bytes` (invalid points rejected at construction) and
`verify_strict`, the `SHA256:` fingerprint of the complete blob (equal to
`ssh-keygen -lf`), and the trust contract:
`HostTrustPolicy::decide(&HostIdentity) -> TrustDecision`. Signature
validity and trust are separate facts. Unknown algorithms are reported with
their name. Round 6 added RSA/P-256 host-key verification (below); host
certificates remain unsupported.

**Client authentication (9A).** On a protected, host-verified connection
with `ssh-userauth` accepted, supply the original session identifier and
its origin, user name and user key. `poll_output` hands off the unsigned
query. Only a matching `PK_OK` makes `receive` yield a single-use signing
request. The driver can process banners, service rekey and enforce deadlines
while confirmation is pending. `complete_signing` checks the SSH signature
against the stored input before `poll_output` releases a signed request.
Only a subsequent `USERAUTH_SUCCESS` authenticates. Rejection and partial
success end this attempt without choosing another method.

**Unix SSH agent adapter (9B).** `tatami_ssh::host::agent` (Unix, `std` +
`kex`) implements the RFC 9987 identity-list and signing subset (Ed25519 and enabled composites) over a
Unix-domain socket (`UnixAgent::connect` with explicit `AgentSource` discovery
or `UnixAgent::from_stream`). Message bodies and identity counts are bounded
before allocation (`MAX_MESSAGE_BYTES = 256 KiB`, `MAX_IDENTITIES = 256`),
untrusted comments are discarded, per-exchange deadlines govern blocking reads
and writes (and drop the stream on failure), and callers pass the unwrapped
`AgentSignature` back to `PublicKeyAttempt::complete_signing` for verification.

**Live TCP client login (9C).** `tatami_ssh::client::tcp` (`std,kex`) composes
`establish_service`, `ServiceConnection` (`drive_until` nonterminal wake-ups,
`allow_late_ext_info` for RFC 8308 §2.4 pre-`USERAUTH_SUCCESS` `EXT_INFO`, and
`disconnect`), and `PublicKeyAttempt`. `TcpSession::connect` / `establish`
verifies the host before any user key or signer is touched;
`TcpSession::begin_publickey` binds the original TCP session ID; and
`TcpPublicKeyLogin::step` services banners and rekeys across `Busy` sends and
pending agent confirmations until `SSH_MSG_USERAUTH_SUCCESS` yields
`AuthenticatedTcpClient` with unread post-success packets preserved. Proven
against stock OpenSSH in `crates/tatami_ssh/tests/openssh_agent_login.rs` with
the user private key deleted before connecting.
(Round 5 moved SPKI conversion to `tatami_ssh_keys` and added `known_hosts`; see below.)

**Connection (round 4 fix).** `OpeningEngine::handle_open_confirmation`
now rejects a peer `sender_channel` already in use by a pending or
established channel with `Violation::DuplicatePeerNumber` before any state
change; a late confirmation for a cancelled open with such a number is
rejected and its tombstone kept. Regression tests and a strengthened
independent fuzz model cover both paths.

**QUIC diagnostic backend (round 4).** `tatami_ssh_quic::diag` (feature
`quinn-backend`, W-31) is observer (a) of `quic-observer-readiness.md`: a
QUIC v1-only `quinn-proto` endpoint with `rustls` 0.23 on `ring`, driven
sans-I/O by `ServerCore`/`ClientCore` and, for hosts, a blocking UDP loop.
It completes TLS 1.3 handshakes with an rcgen-generated Ed25519 *test*
identity, records the offered ClientHello (through a recording
`ResolvesServerCert`) and the negotiated ALPN/SNI, the source address and
its validation state (`--require-validation` answers with Retry), the
outcome, and whether the exporter is available after completion. 0-RTT and
resumption are disabled explicitly; streams and datagrams are refused at the
transport-parameter level; every datagram on the wire is a `quinn-proto`
`Transmit`. The RFC 7250 raw-public-key experiment succeeded
(`tests/rpk.rs`): server `AlwaysResolvesServerRawPublicKeys`, client
verifier pinning the SPKI SHA-256 with rustls verifying the
`CertificateVerify` signature; `peer_identity()` then holds the 44-byte
SPKI DER. The same Ed25519 key has three distinct SHA-256 fingerprints
(certificate DER, SPKI DER, `ssh-ed25519` blob). No SSH byte is sent; the
tests assert this over every captured datagram. The command-line crate adds
`tatami_ssh_cli::quic_diag` (JSON Lines schema 1, transport `quic`) and two
binaries. Nothing here defines the SSH-over-QUIC mapping.

**Host identity (round 5).** One OpenSSH Ed25519 host key, one
`known_hosts` entry, both transports (W-36–W-41). The identity is the
complete SSH blob. `tatami_ssh_keys::spki` is the only SPKI converter (the QUIC
backend delegates to it); `known_hosts` parses and validates a whole file
from bytes and binds it to one lookup name, producing an immutable
`KnownHostsPolicy` that the TCP handshake and the QUIC `SshHostKeyVerifier`
both receive through `tatami_ssh::trust::TrustConfig::prepare` before any
connection. The verifier converts the peer SPKI, applies the policy, records
the result for the report and still verifies `CertificateVerify` with the
provider; it requires raw public keys and does no file or DNS I/O.
`openssh_key` decodes the host key from bytes; the facade's `host::files`
does the bounded, permission-checked read, and `HostKeyIdentity` loads the
in-memory PKCS#8 through rustls/`ring` and checks the resulting public key
against the expected blob. File access and OS policy stay in the facade,
rustls glue in `tatami_ssh_quic`, portable parsing and decisions in
`tatami_ssh_keys`; no transport or provider abstraction was added. Evidence:
`tatami_ssh_cli/tests/host_identity.rs` (OpenSSH_10.2p1 `sshd` + Tatami QUIC, one
entry) and `tatami_ssh_quic/tests/host_key.rs` (in-memory). This is identity
continuity only: no SSH byte crosses QUIC.

**Host-key interoperability (round 6, W-42/W-43).** The TCP client and the
QUIC diagnostic now support the same SSH-blob pin or `known_hosts` entry
for Ed25519, RSA/SHA-2 and ECDSA P-256. The portable libraries parse the key,
check bounds and bind the signature to the negotiated scheme; the host
facade uses `ring` for RSA/P-256 verification. Without an injected provider,
portable TCP offers only Ed25519. SHA-1 is confined to the optional legacy
hashed-hostname matcher, never an SSH signature scheme. See the
[provider audit](crypto-provider-audit.md#rsa-and-ecdsa-p-256-host-keys-round-6)
for key-size/import limits and the [verified gates](../README.md#checks).

### Next implementation slices

The [canonical roadmap](roadmap.md) orders the remaining work. The [checked TCP contract](agent-and-key-policy.md#checked-tcp-policy) belongs at the facade; clocks, sockets and workers stay outside the portable evaluator.

All slices retain W-44: no SSH transport compression, including at rekey,
after user authentication, or in the proposed QUIC record layer.

Both [TCP composites](tatami-ssh-pqc-roadmap.md#9d2--tcp-interoperability)
passed host-only, user-only and combined logins. The combined cases include
client-requested protected rekey after login. A separate [10B stock OpenSSH
proof](tcp-rekey.md#checked-command-evidence) uses Ed25519 and three rekey
initiators under load. A second cipher and `hmac-sha2-256` require a
specified negotiation path (W-30 gap).

The 10B.4 Unix `tatami exec` profile uses the [checked TCP command](../README.md#running-one-checked-tcp-command) with explicit agent, identity and trust inputs. Required hybrid KEX, Ed25519-only keys, stdin EOF, a 30 s deadline and 1 MiB capture per stream are CLI constraints, not limits on `CommandIo`.

Next, [10B.5–10B.7](roadmap.md#configuration-and-resolution) add read-only OpenSSH inputs, native drop-ins and one-time import. Host adapters supply effective settings and provenance to the facade. Reapply mandatory policy and named trust sources for each new connection, then freeze the checked inputs (W-51). Keep file access out of portable engines. The [restricted server review](server-session-security.md) precedes any 10C command launch.

The workspace still deliberately does not define QUIC record framing, window
mapping, stream association, session-binding construction or a crypto
abstraction. Interoperability evidence is the OpenSSH tests above (one
implementation, client role only); the loopback fixtures in
`tatami_ssh_tcp/tests`, `tatami_ssh_quic/tests` and `tatami_ssh_cli/tests` are not SSH
servers.

### Git server and SSHFS interoperability

These are planned acceptance tests, not current capabilities. Use unmodified
Git and SSHFS with disposable repositories and directories. Run each workload
in these configurations as the corresponding services become available:

| SSH client | SSH server | What this proves |
|---|---|---|
| OpenSSH `ssh` | `tatamid` over TCP | Clients need no local Tatami installation. |
| `tatami` | OpenSSH `sshd` over TCP | Tatami can act as the SSH command for existing tools and servers. |
| `tatami` | `tatamid` over TCP, then QUIC | Compare application results with the same host identity, user and access policy. |

Select `tatami` with Git's `GIT_SSH_COMMAND` and SSHFS's `-o ssh_command=…`.
Test Git's automatic SSH variant detection (the `-G` probe) separately from
`GIT_SSH_VARIANT=ssh`. Exercise the arguments each tool passes, including
`-p` for non-default ports, Git's `-o SendEnv=GIT_PROTOCOL` and SSHFS's `-s`
subsystem request. Keep diagnostics off the SSH client's stdout: Git and
SFTP use it for protocol data. For QUIC runs, verify the transport actually
used and fail on fallback to TCP.

**Git hosting — after authenticated non-PTY `exec`.** Run the installed
[Git server programs](https://git-scm.com/docs/gitprotocol-pack) against a
bare repository. Clone and fetch via `git-upload-pack`, push via
`git-receive-pack`, then verify the new ref and binary content in a fresh
clone. Verify [protocol v2](https://git-scm.com/docs/gitprotocol-v2) for fetch
when policy permits `GIT_PROTOCOL=version=2`, and successful fallback when
omitted. Check stderr, EOF and nonzero exit status on failure.

Transfer enough data to require repeated flow-control updates. Over TCP,
verify SSH channel window adjustments and force a rekey mid-transfer. Over
QUIC, exercise both stream and connection flow control.

For restricted Git accounts, authorize the operation and repository before
launching a server program. Test quoted paths containing spaces and reject
malformed commands and paths outside the authorized set. Verify a read-only
key can fetch but cannot push, access an unauthorized repository or start a
shell. A push denied by SSH policy must leave all refs unchanged.

**SSHFS — with the SFTP v3 subsystem (W-25).** On a FUSE-capable runner,
mount a remote directory with [SSHFS](https://github.com/libfuse/sshfs).
List and stat entries, create directories, read and write binary data at
nonzero offsets, truncate, follow symlinks and remove entries. Check concurrent
requests, permission errors and a read-only server policy. Unmount, verify
contents on the server and remount to exclude cache-only success. Report
missing FUSE access as a skip, never a mount pass.

Test rename to a new name separately from replacement of an existing file.
Record whether replacement uses `posix-rename@openssh.com` or a workaround;
remove-then-rename is not atomic. For `fsync`, check whether SSHFS sends
`fsync@openssh.com` rather than inferring remote synchronization from a
successful local call.

Keep a mount active across TCP rekey and, once supported, QUIC path
migration. Verify an open file remains usable on the same session without
automatic reconnect. Test actual connection loss separately, including
bounded failure and cleanup. A normal SSHFS mount exercises an SFTP session;
it does not validate the separate stream-per-file experiment.

## Toolchain and publishing

The workspace requires [Rust 1.88](decisions.md#w-56--common-rust-188-minimum), with edition 2024 and resolver 3. CI checks both
1.88.0 and stable. No toolchain override file forces contributors to change their
default compiler. [Rust 2024 documentation](https://doc.rust-lang.org/edition-guide/rust-2024/index.html).

The workspace inherits the repository's Apache-2.0 license and disables package
publishing. It commits `Cargo.lock` so later application/CI dependency resolution
is reproducible. This does not commit the project to its current API surface.
