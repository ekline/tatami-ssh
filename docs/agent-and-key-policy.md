# SSH agents and key policy

Round 9 aims to let an operator sign in using an existing SSH agent. The portable client attempt (9A) and Unix agent adapter (9B) are implemented; live TCP login and stock OpenSSH acceptance (9C) remain planned. Tatami does not need to run an agent, forward its socket or read the user's private key to do that.

## Today: host trust, not user login

The TCP client can reach `ssh-userauth` service acceptance, not login. The QUIC diagnostic verifies a server identity but carries no SSH records. See [workspace decisions](decisions.md) W-33 and W-36–W-43 and the [shared identity examples](../README.md#one-host-identity-across-tcp-and-quic).

TCP/22 and UDP/22 use the same OpenSSH lookup name. Operators can already select separate explicit `--known-hosts` files or fingerprint pins for each transport. Listing two matching keys in one file permits either key on either transport; it does **not** enforce separation.

## Round 9: use the operator's agent

### 9A — Portable authentication

`tatami_ssh_auth/ed25519` implements one [RFC 4252 §7](https://www.rfc-editor.org/rfc/rfc4252.html#section-7) client attempt. After host verification and service acceptance, the caller supplies the original session identifier, its origin, a user name and a user public key. Only a matching reply to the unsigned query yields a single-use signing request with the key, scheme and exact input.

An [embedding application](architecture.md#embedding-tatami) can complete, decline, fail or cancel without prompts or implicit access to `SSH_AUTH_SOCK`. While confirmation is pending, the driver continues handling transport events, rekey and deadlines. The engine verifies the returned SSH signature before releasing the signed request. Only the server's subsequent success authenticates the user. The [scripted test](../crates/tatami_ssh/tests/publickey.rs) uses no agent.

### 9B — Unix agent client

`tatami_ssh::host::agent` (Unix, `std` + `kex`) implements an explicit, caller-driven blocking client for an existing Unix SSH agent ([RFC 9987 §§5, 5.5–5.6](https://www.rfc-editor.org/rfc/rfc9987.html#section-5)) covering identity listing (types 11/12), Ed25519 signing (types 13/14, flags `0`), and `SSH_AGENT_FAILURE` (type 5).

- **Discovery:** `AgentSource::{Disabled, SocketPath, Environment}`. Only `Environment` consults `SSH_AUTH_SOCK` (`var_os`, preserving native paths); an explicit path never falls back. Callers may also wrap an existing `UnixStream` via `UnixAgent::from_stream`.
- **Limits and framing:** proposed local limits of 256 KiB per message body (`MAX_MESSAGE_BYTES`, excluding the 4-byte length prefix) and 256 identities (`MAX_IDENTITIES`). Lengths and counts are checked before allocation; trailing bytes, zero-length frames, and malformed Ed25519 blobs fail closed. Well-framed unsupported key formats are skipped while preserving agent order, and empty lists stay distinct from lists with no supported keys. Untrusted comments are discarded and never logged.
- **Blocking I/O and call sequence:** `list_identities` and `sign(&SigningRequest, deadline)` enforce a finite caller-supplied `Instant` deadline across all reads and writes (note that `UnixStream::connect` itself is a blocking OS call not bounded by per-exchange read/write timeouts). Any truncated, timed-out, malformed, or I/O-failed exchange discards the stream so a late reply cannot satisfy another request. The caller can move the owned `SigningRequest` to a worker thread to await confirmation while servicing SSH events or cancelling, then pass the original handle and `SignerReply::Signature(sig.as_bytes())` (or `SignerReply::Failed` on agent error) to `PublicKeyAttempt::complete_signing` for verification. The [scripted Unix integration tests](../crates/tatami_ssh/tests/publickey.rs) verify this flow without touching a real agent.

For later RSA support, request SHA-2 explicitly using the corresponding signature flags; never default to SHA-1. Private keys stay in the agent. Ordinary signing does not establish support for [OpenSSH destination restrictions](https://www.openssh.org/agent-restrict.html). Round 8B must [review the QUIC host proof](quic-bootstrap.md#agent-compatibility-question) separately. Never relax restrictions to obtain a signature.

### 9C — Acceptance test

Start a disposable stock OpenSSH `ssh-agent` and test `sshd`. Authorize a test Ed25519 public key and use stock `ssh-add` to load its passphrase-protected private key. Make the private-key file unreadable to the Tatami client before connecting. With only the local agent available for user signing, require successful TCP public-key authentication, not merely an identity listing, signature or service acceptance. No forwarding is needed.

Exercise a missing socket, an empty agent, a rejected signing request and a malformed response (use a controlled test peer for malformed input). Report each failure explicitly without bypassing restrictions. Repeat the login and failure cases between Tatami peers when QUIC userauth exists.

### 9D — Post-quantum signatures

After 9C, add `ssh-mldsa44-ed25519` as a distinct SSH key and signature
scheme. Track [the SSHM composite signatures draft](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/)
and record the revision tested. Evaluate Rust providers for verification,
`no_std` support, dependency cost, and the workspace MSRV. Keep shared
interfaces independent of Ed25519 key and signature sizes. Bound each
encoding and require both component signatures to verify. Do not reuse
component key material between composite and non-composite keys or across
distinct composite keys ([draft-03 §7](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs-03#section-7)).

Review authentication and agent message limits, stack usage, and QUIC
flow-control credit for composite keys and signatures. Preserve bounded
allocation and incremental reception.

Test the two roles independently against OpenSSH 10.6 or later over TCP.

- **User authentication.** Repeat 9C with a composite key held by the
  existing agent. Verify the returned signature locally and require a
  successful login. Keep caller-supplied signers usable.
- **Host authentication.** Verify a server that offers only the composite
  host key against a matching pin and a `known_hosts` entry in separate
  tests. Reject a wrong pin. For both roles, test failure of each signature
  component in turn and reject substitution of a plain Ed25519 key.

For QUIC, assess whether the TLS provider can authenticate the same host
identity with a raw public key. Test SSH user authentication separately
when the binding permits it. Record results and limitations in
[Appendix A.2](ssh-over-quic-draft-00.md#a2-implementation-experience)
of the Internet-Draft. Leave `ssh-mldsa87-p384` for a later evaluation.

## Independent later milestones

- Evaluate an optional Rust `tatami-agent` that works with stock `ssh` and `ssh-add`. Consider a portable `tatami_ssh_agent` codec crate only when implementation warrants it. Track key lifetime, locking, confirmation, destination restrictions, hardware signers and daemon startup, shutdown and socket cleanup.
- Keep agent forwarding opt-in and separate from local signing. One SSH channel per forwarded agent socket connection is a possible QUIC mapping; stream credit is not authorization.
- Treat server host-key signing through an agent or HSM as a separate capability with its own signer and policy requirements.

## Configuration and trust proposals

Follow the [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir/latest/). Prefer `$XDG_CONFIG_HOME/tatami/` (default `~/.config/tatami/`), not `tatami-ssh/`. Candidate files are `ssh_config.txtpb`, `known_hosts.txtpb` and `agent_config.txtpb`. A future local agent socket belongs under `$XDG_RUNTIME_DIR/tatami/`, for example `agent.sock`. These are proposals, not defaults, a textproto decision or permission to read files implicitly.

Preserve OpenSSH file compatibility. Future native policy could share host keys or specify sets by transport and port. An explicit endpoint-only set replaces inherited positive trust; a mismatch never retries broader trust. Host-wide revocation overrides every positive match. Choose the transport separately from authorizing its key. Test shared trust, separate keys, rejection of swapped keys, rotation and revocation even when an endpoint explicitly lists the revoked key.
