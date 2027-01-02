<p align="center">
  <img src="assets/branding/tatami-guardian-512.png" width="256" height="256" alt="Kurokuma, a waving black bear in green folding armour with a gold crescent on the helmet and 田 on the breastplate.">
</p>

# tatami-ssh
Rust-based SSH experiment

Cargo packages and Rust imports use the `tatami_ssh` prefix: the facade is
`tatami_ssh`, with libraries such as `tatami_ssh_wire` and `tatami_ssh_keys`.
The executables are `tatami` (client) and `tatamid` (server), built from the
`tatami_ssh_cli` package.

Tatami aims to be an [embeddable Rust SSH client and server](docs/architecture.md#embedding-tatami)
as well as a pair of command-line programs. Applications should be able to
open SSH channels and serve their own subsystems through public library APIs
without launching an SSH executable or parsing its output.

**CLI migration:** Update scripts to use `tatami` instead of `tatami-client` and
`tatamid` instead of `tatami-server`, including in Cargo `--bin` arguments.
The old names are not aliases. Build the binaries from `tatami_ssh_cli`, not
`tatami_ssh`. The `tatami_ssh_tcp` binding API is unchanged. For diagnostic
imports, change the `tatami_ssh::` prefix to `tatami_ssh_cli::` for
`client::probe` and `server::observe` (`std,tcp`), `client::handshake`
(`std,kex`), `quic_diag` (`quic-diag`), `json` and `text`. There are no
compatibility shims. Reusable `host` and `trust` integration stays in
`tatami_ssh` (W-48).

**One client, one server.** The default CLI includes TCP, the QUIC diagnostic
and Ed25519, RSA and ECDSA P-256 host keys (W-49). [Cargo features are
additive](https://doc.rust-lang.org/cargo/reference/features.html), so changing
only the package name does not preserve a reduced build:

```sh
cargo build -p tatami_ssh_cli
# TCP only, without the QUIC/TLS backend:
cargo build -p tatami_ssh_cli --no-default-features --features std,tcp,kex
```

Tatami offers no SHA-1 SSH algorithms. Matching OpenSSH hashed hostnames
requires `--features openssh-hashed-hosts`. The default CLI dependency graph
excludes `tatami_ssh_openssh_compat` and dedicated SHA-1 packages. This
[dependency check](docs/crypto-provider-audit.md#sha-1-boundary-round-6)
does not rule out SHA-1 code inside a multipurpose provider.

Genuine SSH over TCP, with QUIC explored as an alternate transport binding.
All libraries are `no_std`; see `docs/architecture.md` for the package layout,
portability layers and feature policy, and `docs/decisions.md` for workspace
decisions. Protocol design state lives in
`docs/tatami-ssh-design-state-checkpoint.md`.

## Developer quick start

GNU Make is optional. From the repository root, run `make` to list targets
or `make -n build` to see the underlying command.

```sh
make build                 # target/debug/{tatami,tatamid}
make test                  # workspace tests with default features
make fmt-check clippy      # check formatting and lint without editing
make test-login            # require disposable OpenSSH login and checked exec on Unix
make ci                    # scripts/check-workspace.sh
```

Use `make release` for optimized binaries. Cargo settings work as usual,
for example `make build CARGO_BUILD_JOBS=2`. `make check-msrv` uses an
installed Rust 1.88.0 via rustup. See [Checks](#checks) for OpenSSH
prerequisites and [Fuzzing](#fuzzing) for toolchain setup. For example,
`make fuzz-run TARGET=known_hosts SECONDS=60` runs a bounded campaign.

## Status

Round 6 established shared server identity over SSH/TCP and QUIC/TLS. The
TCP client library now supports [live rekey after `SERVICE_ACCEPT`](docs/tcp-rekey.md#driving-the-handed-off-service)
with classical or hybrid KEX. Either peer can initiate; crossed requests start
one exchange. The first session ID, trusted host key and service stay fixed.
Round 7B adds opt-in scheduling via portable `ServiceTransport::schedule` or
blocking `ServiceConnection::new`. Either direction triggers at 1 GB of
protected traffic, 2^23 packets or one hour by default. Keep driving even
when idle; there is no background worker. The default lifetime cap of 64
protected packets per direction spans exchanges. Choose `LifetimeQuota::Packets(n)`
or `Unlimited` explicitly for longer sessions.

- **[`tatami exec`](#running-one-checked-tcp-command)** — on Unix, authenticate
  with an explicit Ed25519 agent identity and run one non-PTY command over TCP.
- **`tatami probe`** — connects to an SSH server, sends a client
  identification, and reports the server's identification and its initial
  `KEXINIT` proposal. It does **not** send a client `KEXINIT`, perform key
  exchange, obtain a host key, or authenticate. The output describes what the
  server *advertised*, not what was negotiated.
- **`tatamid observe`** — a TCP diagnostic listener. It sends
  `SSH-2.0-tatami_observer_0.1.0`, records each connecting client's
  identification and initial `KEXINIT` proposal as JSON Lines, and closes.
  It sends **no** server `KEXINIT`, has no host key, and authenticates nobody.
  It observes early peer offers; it is **not an SSH service**.
- **`tatami handshake`** (feature `kex`) — the active SSH/TCP client.
  Its profile prefers `mlkem768x25519-sha256` ([RFC 10042 §2.3.3](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.3.3))
  and can negotiate `curve25519-sha256` with a classical peer. It verifies
  the host signature (Ed25519, optionally RSA/SHA-2 or ECDSA P-256) and checks
  a fingerprint pin or explicitly named `known_hosts` file before `NEWKEYS`.
  The CLI requests `ssh-userauth` under `aes128-gcm@openssh.com`, then
  disconnects after `SERVICE_ACCEPT`. It never authenticates a user or rekeys.
- **`tatamid observe --transport quic` / `tatami handshake
  --transport quic`** (feature `quic-diag`) — a QUIC v1 + TLS 1.3
  **handshake observer experiment** on `quinn-proto` + `rustls`, built into
  the same two binaries. It completes and reports handshakes; it carries
  **no SSH bytes** and is not SSH over QUIC. The server can present any of
  the three supported OpenSSH key types as an RFC 7250 raw public key, which
  the client judges with the same pin or `known_hosts` entry as on TCP
  ([below](#one-host-identity-across-tcp-and-quic)).

**Transport compression is disabled by policy**, not deferred. TCP offers only
`none` in both directions; a peer that requires compression fails negotiation.
This also rules out compression after login and in the future SSH-over-QUIC
binding. Compressing secrets together with peer-controlled data can leak
information through ciphertext lengths. Probe and observer reports may still
show a peer advertising `zlib`; reporting is not negotiation
([W-44](docs/decisions.md#w-44--no-ssh-transport-compression-2026-11-20)).

With `kex`, Rust applications can drive one Ed25519 `publickey` attempt via
`tatami_ssh::auth::PublicKeyAttempt` and a caller-supplied signer. With
`std,kex`, `tatami_ssh::client` composes verified TCP service establishment,
automatic rekeying, the second RFC 8308 §2.4 `EXT_INFO` opportunity, and one
live Ed25519 `publickey` login returning a live `AuthenticatedTcpClient`; on
Unix, `tatami_ssh::host::agent` pairs with it to sign through an existing SSH
agent without reading the user's private key. With `composite-44` or
`composite-87`, callers can explicitly select a [composite host key and/or
user identity](docs/agent-and-key-policy.md#9d--post-quantum-signatures). The
[scripted exchange](crates/tatami_ssh/tests/publickey.rs) tests the portable
engine and Unix agent codec, while the
[OpenSSH agent login test](crates/tatami_ssh/tests/openssh_agent_login.rs)
proves live TCP login against disposable stock `sshd`, `ssh-agent` and
`ssh-add` after deleting the user private key. The `tatami handshake` command
remains diagnostic-only and still stops at service acceptance. See the
[architecture guide](docs/architecture.md#embedding-tatami) for the public call
sequence and library boundaries.

Not implemented: interactive login, standalone RSA/ECDSA user authentication, a TCP SSH server handshake,
writing or enrolling `known_hosts` (or reading `~/.ssh` implicitly),
`@cert-authority` and host certificates, encrypted host keys, any SSH cipher
other than `aes128-gcm@openssh.com`, interactive shell/PTY, forwarding, SFTP,
and SSH over QUIC. The [Round 8A bootstrap proposal](docs/quic-bootstrap.md)
is under review. Its experimental ALPN, control stream and framing are not
implemented; session binding is the subject of Round 8B.

## Running one checked TCP command

On Unix, load your Ed25519 key into an existing SSH agent first. Replace the
account, destination and file paths below. No key conversion or separate
handshake is needed. The default build and the reduced `std,tcp,kex` build
support this command.

```sh
cargo build --locked -p tatami_ssh_cli --bin tatami
./target/debug/tatami exec --agent \
  --identity "$HOME/.ssh/id_ed25519.pub" \
  --known-hosts "$HOME/.ssh/known_hosts" \
  alice@host.example 'uname -s'

# Alternatively, name the agent socket and use an independently verified pin.
./target/debug/tatami exec --agent-socket /path/to/agent.sock \
  --identity /path/to/id_ed25519.pub --port 2222 \
  --host-key-sha256 'SHA256:REPLACE_WITH_VERIFIED_PIN' \
  alice@host.example 'uname -s'
```

- `--agent` explicitly uses `SSH_AUTH_SOCK`; `--agent-socket` never falls back
  to it. `--identity` is one OpenSSH `ssh-ed25519` public line (optional comment,
  at most 8,192 bytes including newline). The client contacts the agent only after
  host verification, selects that exact blob, and never forwards the agent.
- Specify **one** trust source. No implicit config, trust reads, prompts, enrollment
  or writes. A pin is `SHA256:` plus 43 unpadded base64 characters; it cannot
  discover revocations in files you did not select. The named `known_hosts`
  file (1 MiB maximum) is read afresh; revocations take precedence. Use an ASCII
  DNS name, IPv4 or `alice@[2001:db8::1]`. The reference host, not a resolved
  address, is lowercased and looked up bare for port 22 or as `[host]:port` for
  other ports. Hashed entries require adding `--features openssh-hashed-hosts`
  to the build. Without it the entire file is refused.
- The server must support `mlkem768x25519-sha256`, `aes128-gcm@openssh.com`,
  Ed25519 host and user signatures and public-key authentication. No classical
  fallback, alternate key or command retry. A failure does not prove the command
  did not run.
- Quote **one** UTF-8 argument (1–16,384 bytes, no NUL). Use `USER@HOST -- '-command'`
  for a leading dash. Tatami sends the argument unchanged, not as an argv list;
  the **remote shell** may interpret it. Never interpolate untrusted input.
- No PTY; stdin is immediate EOF. Agent login has a 15-second budget after host
  verification. The command has a separate 30-second deadline including rekeys
  and shutdown. Output is captured up to **1 MiB each** for stdout and stderr.
  Overflow or incomplete execution fails rather than returning a truncated success.
  On completion, **untrusted binary output goes directly to your streams**, even
  for nonzero status. Redirect it if terminal control sequences are a risk.
  Order is preserved within each stream, not across them.
- Remote status 0–255 passes through. Local usage errors return 2; runtime
  failures (including write errors), missing status, signals and larger statuses
  return 255. Both codes can also be remote statuses.

### Embedding example (different arguments and exit codes)

The [Unix example](crates/tatami_ssh/examples/checked_exec.rs) uses the public
`tatami_ssh` facade, not a system SSH client. It requires an independently
verified **Ed25519 host pin**, hybrid KEX, and an Ed25519 identity already
loaded in the explicitly named agent. Supply one OpenSSH public-key line in
`alice.pub` and use fresh output paths in a trusted directory (Linux):

```sh
cut -d ' ' -f2 alice.pub | base64 -d > alice.blob
cargo run --locked -p tatami_ssh --features std,kex --example checked_exec -- \
  host.example 22 'SHA256:REPLACE_WITH_VERIFIED_PIN' alice alice.blob \
  /path/to/agent.sock stdout.bin stderr.bin 'uname -s'
```

`CheckedClient::exec` consumes a checked login. The server typically passes
that **single command string** to a shell. Do not assemble it from untrusted
arguments. The example sends EOF, captures at most 1 MiB per binary stream
and never prints peer text. Exit codes: 0 for clean remote status zero, 1 for
any other remote result (including unknown), 2 for local or SSH failure. An
error does not mean the command didn't run. Applications can stream stdin
and output via [`CommandIo`](crates/tatami_ssh/src/client/command.rs).
Streaming CLI output and stdin with bounded backpressure are future work.

## Running the probe

```sh
cargo run -p tatami_ssh_cli --bin tatami -- \
  probe ssh.example.net --port 22

cargo run -p tatami_ssh_cli --bin tatami -- \
  probe 2001:db8::10 --port 2222 --connect-timeout 5s --read-timeout 5s

cargo run -p tatami_ssh_cli --bin tatami -- --help
```

Host and port are separate so IPv6 literals need no brackets. Exit status is
`0` for a complete observation (identification plus a clean `KEXINIT`), `1`
for a partial observation or any network/protocol failure, `2` for usage
errors. The report goes to stdout; progress and errors go to stderr. All
peer-supplied text is escaped before printing.

Because no client `KEXINIT` is sent, a server that waits for the client's
proposal before sending its own will produce a partial result at the read
deadline: the identification is still reported. OpenSSH sends its `KEXINIT`
immediately after identification, so the probe completes against it. The
server's log will show the connection closing before authentication; that is
the expected consequence of this diagnostic mode.

Observed against a real server during development (OpenSSH_10.2p1, started
locally with `sshd -D -f /dev/null -p 2299 -o ListenAddress=127.0.0.1 -h
<ephemeral-ed25519-key>`): exit 0, twelve KEX names including the
`ext-info-s` and `kex-strict-s-v00@openssh.com` markers annotated as
non-methods, `[preauth]` close in sshd's log.

## Running the observer

```sh
# Local diagnostic, finite duration and connection count.
cargo run -p tatami_ssh_cli --bin tatamid -- \
  observe --listen 127.0.0.1:2222 --timeout 5s \
  --max-concurrent 32 --max-connections 100 --run-for 10m --format jsonl

# IPv6 banner-only observation.
cargo run -p tatami_ssh_cli --bin tatamid -- \
  observe --listen '[::1]:2222' --banner-only --run-for 1m --format jsonl

# Explicit public bind, for you to run on the intended host.
cargo run -p tatami_ssh_cli --bin tatamid -- \
  observe --listen 0.0.0.0:2222 --format jsonl > observations.jsonl
```

`observe` without `--listen` binds `127.0.0.1:2222`. Without `--run-for` or
`--max-connections` it runs until interrupted. One address per process: run
separate instances for IPv4 and IPv6 rather than relying on dual-stack
wildcard behaviour. Binding port 22 needs OS privileges and must not displace
an existing SSH service; the program never edits firewall or service settings.

Defaults (all local policy, all configurable): 32 concurrent observations;
5 s per connection from acceptance, covering the banner write and all reads;
64 KiB packet-length cap; 16 packets and 256 KiB through the first `KEXINIT`;
256-byte sample of unexpected input; 128 pending records; records over 256 KiB
truncated; 5 s shutdown grace. Excess connections beyond the concurrency limit
are accepted, closed without a banner, counted as `dropped_at_capacity`, and
count toward `--max-connections`.

Output is JSON Lines on stdout (schema 1: `listener_started`,
`connection_observation`, `overload`, `listener_stopped`); diagnostics go to
stderr. Each observation carries the peer socket address, timestamps, byte
counts, the sent server identification, the parsed client identification and
anomalies, the client proposal with directional lists and marker annotations,
the last stage, a stable `outcome`/`reason`, and explicit
`key_exchange_completed: false` / `peer_authenticated: false`. Peer addresses
and banners describe where packets came from and what was sent; they do not
identify an operator or establish intent. For long runs redirect stdout to a
file and rotate it externally; nothing is kept in memory.

Exit status: 0 clean finite/requested stop; 1 listener/output/runtime failure;
2 usage error. A malformed peer is a record, not a failed process.

Because no server `KEXINIT` is sent, a client that waits for it will end with
`outcome: timeout` after the connection deadline, with its identification
recorded. `tatami probe` against the observer produces exactly that
partial exchange on both sides (tested). OpenSSH sends its `KEXINIT` right
after its identification, so it is fully observed.

Observed with a real client during development (`OpenSSH_10.2p1`, command
`ssh -F /dev/null -vv -p 2299 -o BatchMode=yes -o ConnectTimeout=5
-o ConnectionAttempts=1 -o IdentityAgent=none -o IdentitiesOnly=yes localhost`):
the client logged `remote software version tatami_observer_0.1.0`,
`SSH2_MSG_KEXINIT sent`, then `Connection closed by 127.0.0.1 port 2299` and
exited 255 (expected). The observer recorded `outcome: proposal` with the
client identification `SSH-2.0-OpenSSH_10.2`, 16 KEX names including
`ext-info-c` and `kex-strict-c-v00@openssh.com` annotated as markers, 16
server-host-key algorithm names, and 1646 bytes read.

## Running the TCP handshake

```sh
# On the SERVER, independently of any connection: obtain the pin.
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
#   256 SHA256:<43 base64 characters> comment (ED25519)

# On the client, with the SHA256: value printed above.
cargo run -p tatami_ssh_cli --bin tatami -- \
  handshake ssh.example.net --port 22 \
  --host-key-sha256 'SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8'

# Options: [--connect-timeout 10s] [--timeout 10s] [--no-ext-info]
#          [--no-strict-kex] [--require-hybrid-kex] [--json]
```

Exactly one trust source is **required**: the pin, or `--known-hosts FILE`
(read-only; see
[One host identity across TCP and QUIC](#one-host-identity-across-tcp-and-quic)).
Take the pin or entry from the server's own public key file (or another
out-of-band source); never from a scan, a previous `probe` run, or the
connection being checked. A valid signature proves the peer holds the key;
the trust source decides whether that key is the expected one. Both are
reported separately (`host_key_signature_valid`, `host_trusted`, with
`trust_source`/`trust_line` or `untrusted_reason`) and both gate `NEWKEYS`.
`untrusted_reason` lists every structured trust failure in one field: a
policy reason (`fingerprint_mismatch`, `unknown_host`, `key_changed`,
`revoked`, ...) once a key was judged, or the configuration code (`io_error`,
`malformed_configuration`, `unsupported_configuration`, `invalid_lookup_name`,
also in `trust_error`) when no decision was made; the message is in `outcome`.
`~/.ssh/known_hosts` is never read implicitly; there is no prompt and no
enrollment (`docs/decisions.md` W-32, W-37).

`HandshakeConfig::kex_policy` controls the real methods in the TCP client's `KEXINIT`:

| Policy | Methods offered in client preference order |
|---|---|
| `KexPolicy::PreferHybrid` (default) | `mlkem768x25519-sha256`, then `curve25519-sha256`. The first one also offered by the server wins. |
| `KexPolicy::RequireHybrid` (CLI: `--require-hybrid-kex`) | `mlkem768x25519-sha256` only. A classical-only peer fails negotiation before `NEWKEYS`. |
| `KexPolicy::ClassicalOnly` (library only) | `curve25519-sha256` only, retaining the original KEX profile. |

Fallback is a choice during negotiation, not a retry after a bad hybrid
reply, signature or trust decision. In `--json`, `advertised.server.kex_algorithms` is the peer's
list; `selected.kex` is the choice, not proof that the handshake completed.
Hybrid here means **ML-KEM-768 plus X25519 for SSH key exchange only**: not
the RFC's NIST-curve variants, SNTRUP, post-quantum signatures, or TLS/QUIC.

The optional `ext-info-c`, `kex-strict-c-v00@openssh.com` and `kex-strict-c`
markers follow the real methods; they cannot be selected for key exchange. For either
method, the client verifies the host's signature over the exchange hash and
checks trust before `NEWKEYS`. Packet protection remains `aes128-gcm@openssh.com`
with `none` compression. When strict KEX is negotiated, `NEWKEYS` resets
that direction's sequence number.
The CLI requests `ssh-userauth`, can receive `EXT_INFO` (`server-sig-algs`
recorded, nothing enabled), and sends a protected `DISCONNECT` after
`SERVICE_ACCEPT`. It never sends `USERAUTH_REQUEST` (not even `none`), so
`user_authenticated` is always `false`. It opens no channels and does not
rekey: a server `KEXINIT` after `NEWKEYS` ends the diagnostic with
`RekeyNotSupported`.

Exit status: `0` only for `Completed`; `1` for any other outcome (untrusted
host key, mismatched pin, unusable `known_hosts` file, negotiation failure,
protocol error, timeout, connection refused); `2` usage error. The text
report or `--json` object goes to stdout, progress to stderr; no key
material appears in either.

To try hybrid locally, use an `sshd` that supports the method (upstream
[OpenSSH ≥9.9](https://www.openssh.com/txt/release-9.9)). The fixture starts
it on loopback with an ephemeral Ed25519 host key and prints a pinned client
command. Append `--require-hybrid-kex` to that command to rule out fallback.

```sh
scripts/openssh-fixture.sh start --profile hybrid
scripts/openssh-fixture.sh pin      # SHA256:… from ssh-keygen -lf on the fixture key
scripts/openssh-fixture.sh status
scripts/openssh-fixture.sh stop     # kills sshd, deletes the key
```

`--profile hybrid` restricts the daemon to `mlkem768x25519-sha256` and fails
to start if it is unsupported. Use `--profile matching` for classical-only
KEX, `default` for the daemon's defaults, or `mismatch` for a cipher mismatch.
`start` also accepts `--port PORT`.

Historical observations with the **classical** profile against `OpenSSH_10.2p1`
(`crates/tatami_ssh_tcp/tests/openssh_handshake.rs`,
`crates/tatami_ssh_cli/tests/handshake_cli.rs`): default sshd — `Completed`, strict KEX
negotiated under `kex-strict-s-v00@openssh.com`, `EXT_INFO` with
`server-sig-algs` received, sshd log `Received disconnect …: tatami
diagnostic complete [preauth]`; wrong pin — `HostNotTrusted`, no `NEWKEYS`
sent, sshd log `Connection closed … [preauth]`; sshd restricted to exactly
the profile — `Completed`; sshd with `Ciphers=aes256-ctr` —
`NegotiationFailed(NoCommonCipher)` on our side, `no matching cipher found`
on sshd's. No authentication attempt appears in any log.

## QUIC handshake experiment

```sh
# Server: generates a self-signed Ed25519 test identity into DIR on first run
# and prints its certificate SHA-256 to stderr.
cargo run -p tatami_ssh_cli --bin tatamid -- \
  observe --transport quic --listen 127.0.0.1:4433 --alpn tatami-diag/0 \
  --identity-dir target/quic-identity --generate-identity \
  [--require-validation] [--timeout 5s] [--max-connections N] [--run-for 10m]

# Client: pins that certificate fingerprint (not an SSH host-key fingerprint).
cargo run -p tatami_ssh_cli --bin tatami -- \
  handshake 127.0.0.1 --transport quic --port 4433 --server-name localhost \
  --alpn tatami-diag/0 --cert-sha256 'SHA256:…' --exporter-probe [--json]
```

QUIC is a mode of `tatami` and `tatamid`, not a separate program.
`--transport` defaults to `tcp`. Each transport accepts only its own options
(for example `--alpn` is rejected without `--transport quic`, `--banner-only`
with it) and keeps its own defaults (QUIC: UDP port 4433,
5 s handshake deadline). The default build has every command. A reduced
build without `quic-diag` reports `--transport quic` as a usage error
(exit 2), just as a build without `kex` does for the TCP handshake.

This is **experimental**: `quinn-proto` 0.11.19 + `rustls` 0.23.46 on `ring`,
host-only, behind `tatami_ssh_quic/quinn-backend` (`docs/decisions.md` W-31). The
ALPN value has no default, is unregistered, and interoperates with nothing
else. No stream is opened, no DATAGRAM is sent, 0-RTT and resumption are
disabled, and **no SSH byte is ever sent** — tests check that neither
transport sends a STREAM frame. It reports the source address and its validation state (`--require-validation`
answers with Retry), offered vs negotiated ALPN, SNI, outcome and whether the
TLS exporter is available after completion (output discarded; not a session
binding). Records are JSON Lines (`quic_listener_started`,
`quic_handshake_observation`, `overload`, `quic_listener_stopped`). Exit
status follows the TCP tools: 0 clean/complete, 1 failure or timeout, 2
usage. What it settled and did not settle is in
`docs/quic-observer-readiness.md`. Instead of the test certificate the
server can present an SSH host key (`--host-key`, next section).

## One host identity across TCP and QUIC

The same OpenSSH Ed25519 host key can serve an OpenSSH `sshd` on TCP and the
QUIC diagnostic on UDP, and the client accepts both with one `known_hosts`
entry (round 5):

```sh
# QUIC: the key sshd uses on TCP, presented as an RFC 7250 raw public key.
cargo run -p tatami_ssh_cli --bin tatamid -- \
  observe --transport quic --listen 127.0.0.1:2222 \
  --alpn tatami-diag/0 --host-key /path/to/ssh_host_ed25519_key

# TCP (sshd on 127.0.0.1:2222) and QUIC (UDP 2222) under the same entry.
cargo run -p tatami_ssh_cli --bin tatami -- \
  handshake 127.0.0.1 --transport tcp --port 2222 \
  --known-hosts /path/to/fixture_known_hosts

cargo run -p tatami_ssh_cli --bin tatami -- \
  handshake 127.0.0.1 --transport quic --port 2222 \
  --alpn tatami-diag/0 --known-hosts /path/to/fixture_known_hosts
```

- **Identity.** The complete SSH public-key blob, on both transports. The
  QUIC client converts the server's raw public key strictly to that blob and
  applies the same policy object as TCP; TLS `CertificateVerify` (QUIC) and
  the signature over the exchange hash (TCP) are still verified. On QUIC,
  `--host-key-sha256` is the SSH fingerprint `ssh-keygen -lf` prints, not a
  certificate or SPKI hash; the SSH modes require a raw public key and refuse
  a certificate, and `--cert-sha256`/`--root-cert` are unchanged. Reports
  show the SSH fingerprint and the SSHFP value (e.g. `4 2 <hex>` for Ed25519, as `ssh-keygen
  -r` prints) as fingerprint equivalence only: no DNS lookup or DNSSEC
  validation takes place (W-36, W-40).
- **Key types (round 6).** With the `rsa` and `ecdsa-p256` features (on by
  default) the same works
  for RSA (`rsa-sha2-512` / `rsa-sha2-256`; 2048, 3072 or 4096 bits and
  `e >= 65537` for QUIC signing, 2048–8192 bits for TCP verification) and
  ECDSA P-256 host keys, with SSHFP
  algorithms 1 and 3. `tatami handshake --host-key-algorithms LIST`
  forces the TCP host-key algorithm list; `ssh-rsa` (RSA/SHA-1) is never
  offered or accepted. RSA and P-256 signatures are checked by `ring`, the
  provider rustls already uses; the portable crates stay free of C/asm
  (W-43).
- **Lookup name.** The host as typed, lowercased; `[host]:port` unless the
  port is 22 (OpenSSH's rule), bound before connecting. TCP and UDP on the
  same port number share an entry; different ports do not. The resolved
  address, `--server-name` and QUIC path changes never replace it. The
  intended convention is TCP 22 plus UDP 22; UDP 4433 is only the
  experiment's default (W-38).
- **`known_hosts` subset.** Read-only, explicit file only. Comments,
  comma-separated patterns with `*`/`?`, `!` negation, `[host]:port` and
  `@revoked`. Matching hashed `|1|` names (`ssh-keygen -H`) uses HMAC-SHA1
  in `tatami_ssh_openssh_compat` (W-42). Enable it explicitly with
  `--features openssh-hashed-hosts`. Without it, a file containing any hashed
  entry, including a hashed `@revoked` line, is refused before connecting
  (`unsupported_configuration`). An applicable revocation wins regardless of
  line order; several keys per host (rotation) are allowed; unknown hosts
  fail. Any malformed line or unknown marker (including in `@revoked`)
  rejects the whole file before connecting (`trust_configuration_error`,
  with the line number). `@cert-authority` and other-algorithm lines never
  confer trust. Limits: 1 MiB, 16 KiB per line, 10 000 entries, 256 patterns
  per line. Stricter than OpenSSH by design (W-37, W-41).
- **Host key.** Unencrypted `openssh-key-v1`, at most 16 KiB: Ed25519 or,
  with the corresponding feature, RSA or P-256. See the [provider audit](docs/crypto-provider-audit.md#rsa-and-ecdsa-p-256-host-keys-round-6)
  for the P-256 short-scalar import limitation.
  Encrypted keys are refused with a specific error and there is no
  passphrase input. On Unix the file must not be group/other-accessible
  (checked on the opened file); other platforms get no permission check.
  The key is converted in memory; no certificate or copy is written.
  `--host-key` excludes `--identity-dir`/`--generate-identity` (W-39).

This demonstrates **identity continuity**, not SSH over QUIC: a trusted host
key over QUIC/TLS is not an SSH session. No SSH byte crosses QUIC, no user is
authenticated, and the QUIC report says `ssh_session: false`. Tatami has no
TCP SSH server; OpenSSH is the TCP side.

Observed during development (`crates/tatami_ssh_cli/tests/host_identity.rs`, real
`sshd` and the QUIC observer with `--host-key` on the same TCP/UDP port number,
one entry; skips when `/usr/sbin/sshd` or `ssh-keygen` is absent, fails instead
with `TATAMI_REQUIRE_OPENSSH=1`) against
`OpenSSH_10.2p1`: both transports report the fingerprint `ssh-keygen -lf`
prints and the SSHFP value `ssh-keygen -r` prints; changed key, unknown host,
wrong port, a port-22 entry for another port, negation, revocation before and
after the positive line, a malformed file (no connection made) and replaced
server keys fail; rotation works; `ssh-keygen -H` hashed entries (and a
hashed revocation) work with `openssh-hashed-hosts` and are an explicit
`unsupported_configuration` on both transports without it; a
certificate server is refused; bad host-key files (permissions, encrypted,
a public key) and conflicting identity options are refused at startup; the
file is never modified; matching agrees with `ssh-keygen -F` on 16 plain
(and, with the feature, hashed) queries.

## Checks

`make audit` scans all three tracked Cargo locks, including both fuzz workspaces,
against fresh RustSec and crates.io yank data. It runs independently of the build;
see the [post-10B results](docs/crypto-provider-audit.md#post-10b-remediation).
See [dependency monitoring](docs/dependency-monitoring.md) and [security policy](SECURITY.md).

```sh
scripts/check-workspace.sh
```

Runs formatting, Clippy, the feature matrix (including `kex`, `std,tcp,kex`,
`quic-diag`, `tatami_ssh_keys` `known-hosts`/`openssh-key`), dependency-graph
checks (no `std`, TLS, resolver or `getrandom` crates in the portable key
graphs; no private-key or TLS crates in the portable `kex` facade), the
self-tested SHA-1 boundary check (`scripts/check-sha1-boundary.py`: dedicated
SHA-1 packages reachable only through `tatami_ssh_openssh_compat` with
`openssh-hashed-hosts`, unreachable without it), tests with and without
`openssh-hashed-hosts`, docs and (when the `thumbv7em-none-eabi` target is installed) core/alloc-only
builds, including `tatami_ssh_tcp --features kex` and `tatami_ssh_keys --features
known-hosts,openssh-key` with no standard library. CI runs it on Rust 1.88.0
and stable with `TATAMI_REQUIRE_OPENSSH=1`: missing OpenSSH tools fail the
classical interop gate. The TCP hybrid tests try the exact `KexAlgorithms`
setting on the installed `sshd`, rather than trusting its banner or default
list. Only cases needing hybrid can skip when the daemon rejects the method;
older daemons still exercise fallback and `RequireHybrid` refusal. A separate
CI job sets `TATAMI_REQUIRE_OPENSSH_HYBRID=1` so missing tools or missing
hybrid support fail that job. To request the same check locally:

```sh
TATAMI_REQUIRE_OPENSSH_HYBRID=1 cargo test --locked -p tatami_ssh_tcp \
  --features std,kex --test openssh_handshake
TATAMI_REQUIRE_OPENSSH_HYBRID=1 make test-login
```

**[Round 10B.4 binary fixture](crates/tatami_ssh_cli/tests/exec_cli.rs):** run
`TATAMI_REQUIRE_OPENSSH=1 TATAMI_REQUIRE_OPENSSH_HYBRID=1 cargo test --locked -p tatami_ssh_cli --test exec_cli -- --nocapture`
as an unprivileged Unix user. The hybrid CI job requires `10B.4 TATAMI EXEC OK`.
Add `--features openssh-hashed-hosts` before `--` to exercise hashed entries.

**[Round 10B](docs/tcp-rekey.md#checked-command-evidence):** `make test-login`
requires a non-root Unix account, stock OpenSSH tools and `/usr/bin/python3`
for a fixed, disposable loopback command helper. The command test uses
`std,kex` without composite features. It checks binary output, refusal,
early exit, and exact duplex delivery across manual, automatic and
server-initiated rekeys. [Virtual path-size tests](docs/quic-migration.md#round-10b0b-results)
are separate: no SSH commands travel over QUIC.

**[Round 10A](docs/channel-matrix.md):**
`tatami_ssh_wire` and `tatami_ssh_connection` implement portable RFC 4254
channel messages (`90`–`100`), payload-byte SSH window accounting for OpenSSH
session compatibility, bounded stdout/stderr queues, FIFO request replies,
`exec` and `exit-status`/`exit-signal`, directional `EOF` and two-way `CLOSE`.
The TCP client now uses that engine. The candidate
[QUIC channel mapping](docs/quic-channel-mapping.md) is a design proposal for
Round 11B, not implemented QUIC channels.

**[Round 9E](docs/quic-bootstrap.md#6-round-9e-results):**
In-memory QUIC experiments recorded TLS selections, exchanged SSH
identifications up to the binding review stop, measured startup credit and
kept one stream alive across client address changes. This is not an SSH login
over QUIC; the session binding (P-04) awaits independent review.

**[Round 9D.3](docs/tatami-ssh-pqc-roadmap.md#9d3--checked-tcp-policy-and-rotation):**
The [checked TCP facade](docs/agent-and-key-policy.md#checked-tcp-policy)
can require hybrid KEX and independently chosen composite host and user
signatures. Local OpenSSH 10.7p2 tests exercised both profiles, mixed roles,
trust rotation and client-requested rekey. Compatibility defaults are unchanged.

**[Round 9D.2](docs/tatami-ssh-pqc-roadmap.md#9d2--tcp-interoperability):**
The optional `tatami_ssh` features `composite-44` and `composite-87` passed
host-only, user-only and combined TCP logins with a stock OpenSSH 10.7p2
agent and server. Both combined logins rekeyed with mandatory hybrid KEX.
These features do not change default offers or enable CLI login.

**[Round 9D.0](docs/agent-and-key-policy.md#9d--post-quantum-signatures):**
The TCP library completed a stock-agent login against OpenSSH 10.6p1 with
mandatory `mlkem768x25519-sha256` and classical Ed25519 host and user
signatures. A classical-only peer failed with `NoCommonKex` before the client
contacted the agent. This is not composite authentication or a CLI login.

**Hybrid KEX validation (2026-12-05):** The Rust 1.100.0 host gate passed
923 test executions across feature sets with both OpenSSH requirements set.
Against `OpenSSH_10.6p1`, a hybrid-only server and pinned client reached
protected `SERVICE_ACCEPT` and `DISCONNECT`; a classical-only server was
refused with `RequireHybrid`, and a wrong pin stopped the client before
`NEWKEYS`. On Rust 1.85.0, the portable TCP `kex` profile passed its 121
library tests and `cargo check` for `thumbv7em-none-eabi` without `std`.

**Round 6 validation (`d7bb394`, before hybrid KEX):** [workspace CI](https://github.com/ekline/tatami-ssh/actions/runs/36355563768)
passed on stable and Rust 1.85.0, including required OpenSSH interop and
`thumbv7em-none-eabi` builds. The local workspace gate passed 895 tests on
each toolchain, with none failed or ignored. [Fuzz CI](https://github.com/ekline/tatami-ssh/actions/runs/36355563773)
passed the ASan build, seed replay and bounded campaigns for all 21 targets;
this is separate from the shorter local runs without ASan.

## Fuzzing

The 21 libFuzzer targets live in isolated workspaces under `fuzz/`. They
check KEX negotiation, handshake transcripts and GCM packets, as well as key
blobs, SPKI conversion, `known_hosts` and private-key loading. The [hybrid harness](docs/fuzzing.md#rfc-10042-negotiation-is-not-agreement)
checks the SSH protocol, not the ML-KEM primitive in isolation. See `docs/fuzzing.md` for setup, commands, oracles,
seeds, findings and CI policy. Quick start with rustup (`cargo-fuzz` is
installed with **stable** and run under the pinned nightly, W-34):

```sh
. fuzz/toolchain.env
rustup toolchain install "$FUZZ_NIGHTLY" --profile minimal --component rustfmt,clippy,llvm-tools-preview
rustup run stable cargo install cargo-fuzz --version "$CARGO_FUZZ_VERSION" --locked
scripts/fuzz.sh smoke 20
scripts/fuzz.sh run tcp_observer -- -max_total_time=300
```

Ordinary `cargo test` never depends on nightly, cargo-fuzz or the corpora.

## Next milestones

See the [canonical roadmap](docs/roadmap.md) for [checked TCP policy](docs/agent-and-key-policy.md#checked-tcp-policy), trust rotation and the QUIC review gates.

The TCP library supports opt-in composite host and user signatures. Against
OpenSSH 10.7p2, the client [requested a protected rekey](docs/tcp-rekey.md)
after login. The [checked command](#running-one-checked-tcp-command) proof
uses Ed25519 signatures. Next are explicit read-only OpenSSH settings (10B.5),
native configuration (10B.6) and import preview (10B.7), before the separately
reviewed, restricted TCP server fixture (10C).

Before any early-access sharing or public announcement, complete the
[historical OpenSSH CVE review](docs/openssh-cve-review.md) for the candidate
revision.
