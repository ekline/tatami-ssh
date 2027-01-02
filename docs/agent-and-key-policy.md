# SSH agents and key policy

Round 9 lets an embedding Rust application sign in over TCP using an existing Unix SSH agent. The portable client attempt (9A), Unix agent adapter (9B), and live TCP Ed25519 login composition and stock OpenSSH acceptance test (9C) are implemented; 9D.2 adds opt-in composite host and user signatures over TCP. On Unix, [`tatami exec`](../README.md#running-one-checked-tcp-command) uses the checked TCP path with one explicit Ed25519 agent identity, required hybrid KEX and Ed25519 host verification. QUIC userauth remains planned. Tatami does not need to run an agent, forward its socket or read the user's private key to authenticate.

## Today: library TCP login and one checked CLI command

Library callers using `tatami_ssh::client` (`std,kex`) can verify the server, reach `ssh-userauth` service acceptance, authenticate one Ed25519 or explicitly enabled composite user identity via an external signer or `tatami_ssh::host::agent::UnixAgent`, and receive back the live `AuthenticatedTcpClient` (`ServiceConnection`). For one non-PTY command, use the [checked path](#using-the-checked-facade) instead. The `tatami handshake` CLI remains diagnostic-only and disconnects at `ssh-userauth` service acceptance. The QUIC diagnostic verifies a server identity but carries no SSH records. See [workspace decisions](decisions.md) W-33, W-36–W-43 and W-50, and the [shared identity examples](../README.md#one-host-identity-across-tcp-and-quic).

TCP/22 and UDP/22 use the same OpenSSH lookup name. Operators can already select separate explicit `--known-hosts` files or fingerprint pins for each transport. Listing two matching keys in one file permits either key on either transport; it does **not** enforce separation.

## Round 9: use the operator's agent

### 9A — Portable authentication

`tatami_ssh_auth/ed25519` implements one [RFC 4252 §7](https://www.rfc-editor.org/rfc/rfc4252.html#section-7) client attempt. After host verification and service acceptance, the caller supplies the original session identifier, its origin, a user name and a user public key. Only a matching reply to the unsigned query yields a single-use signing request with the key, scheme and exact input.

An [embedding application](architecture.md#embedding-tatami) can complete, decline, fail or cancel without prompts or implicit access to `SSH_AUTH_SOCK`. While confirmation is pending, the driver continues handling transport events, rekey and deadlines. The engine verifies the returned SSH signature before releasing the signed request. Only the server's subsequent success authenticates the user. The [scripted test](../crates/tatami_ssh/tests/publickey.rs) uses no agent.

### 9B — Unix agent client

`tatami_ssh::host::agent` (Unix, `std` + `kex`) implements an explicit, caller-driven blocking client for an existing Unix SSH agent ([RFC 9987 §§5, 5.5–5.6](https://www.rfc-editor.org/rfc/rfc9987.html#section-5)) covering identity listing (types 11/12), Ed25519 or enabled composite signing (types 13/14, flags `0`), and `SSH_AGENT_FAILURE` (type 5).

- **Discovery:** `AgentSource::{Disabled, SocketPath, Environment}`. Only `Environment` consults `SSH_AUTH_SOCK` (`var_os`, preserving native paths); an explicit path never falls back. Callers may also wrap an existing `UnixStream` via `UnixAgent::from_stream`.
- **Limits and framing:** local limits of 256 KiB per message body (`MAX_MESSAGE_BYTES`, excluding the 4-byte length prefix) and 256 identities (`MAX_IDENTITIES`). Lengths and counts are checked before allocation; trailing bytes, zero-length frames, and malformed Ed25519 blobs fail closed. Well-framed unsupported key formats are skipped while preserving agent order, and empty lists stay distinct from lists with no supported keys. Untrusted comments are discarded and never logged.
- **Blocking I/O and call sequence:** `list_identities` and `sign(&SigningRequest, deadline)` enforce a finite caller-supplied `Instant` deadline across all reads and writes (note that `UnixStream::connect` itself is a blocking OS call not bounded by per-exchange read/write timeouts). Any truncated, timed-out, malformed, or I/O-failed exchange discards the stream so a late reply cannot satisfy another request. The caller can move the owned `SigningRequest` to a worker thread to await confirmation while servicing SSH events or cancelling, then pass the original handle and `SignerReply::Signature(sig.as_bytes())` (or `SignerReply::Failed` on agent error) to `PublicKeyAttempt::complete_signing` for verification. The [scripted Unix integration tests](../crates/tatami_ssh/tests/publickey.rs) verify this flow without touching a real agent.

For later RSA support, request SHA-2 explicitly using the corresponding signature flags; never default to SHA-1. Private keys stay in the agent. Ordinary signing does not establish support for [OpenSSH destination restrictions](https://www.openssh.org/agent-restrict.html). The binding review must [consider the QUIC host proof](quic-bootstrap.md#agent-compatibility-question) separately. Never relax restrictions to obtain a signature.

### 9C — Live TCP composition and acceptance test

`tatami_ssh::client::tcp` (`std,kex`) composes `establish_service`, `ServiceConnection` (automatic rekeying, nonterminal `drive_until` wake-ups, and the second RFC 8308 §2.4 `EXT_INFO` opportunity immediately before `SSH_MSG_USERAUTH_SUCCESS`), and `PublicKeyAttempt`:

1. `TcpSession::connect` (or `establish`) captures a monotonic start timestamp before `establish_service`, checks the caller's `HostTrustPolicy`, requires `ssh-userauth` acceptance, and schedules rekeying. Host rejection fails before any user key is offered or any signer is contacted.
2. On Unix, the caller connects `UnixAgent::connect(&AgentSource::SocketPath(...))`, calls `list_identities`, and picks the expected key with `select_agent_identity`.
3. `TcpSession::begin_publickey` extracts the connection's original session ID directly from `ServiceConnection::transport()` and returns `TcpPublicKeyLogin`.
4. `TcpPublicKeyLogin::step(poll_until)` sends the unsigned query (retrying identical bytes across `Busy`/`Rekeyed` without accepting premature replies), services banners and rekeys while a worker awaits `UnixAgent::sign`, verifies the signature in `complete_signing`, arms one optional pre-`USERAUTH_SUCCESS` `EXT_INFO`, and yields `LoginProgress::Authenticated(AuthenticatedTcpClient)` preserving the live socket and any already-buffered post-success packets.

**Evidence (`crates/tatami_ssh/tests/openssh_agent_login.rs`).** Starts a disposable foreground stock `ssh-agent` and isolated loopback `sshd` (`AuthenticationMethods=publickey`, `MaxSessions=0`, `DisableForwarding=yes`, `PermitRootLogin=no`, validated with `sshd -T`). Loads a passphrase-protected Ed25519 user key via stock `ssh-add` and `SSH_ASKPASS_REQUIRE=force`, deletes both the private key and askpass helper, asserts `NotFound` before connecting, authenticates with one agent signature, corroborates `Accepted publickey` and the user key's `SHA256:` fingerprint in `sshd`'s log, and sends a clean protected `DISCONNECT`. Negative tests cover a wrong host pin (zero signer calls), missing socket, empty agent, unselected identity, unauthorized user key (rejected at query with zero sign requests), `SSH_AGENT_FAILURE` (type 5), malformed agent replies (stream discarded), and invalid signatures. Repeating these cases over QUIC awaits QUIC userauth.

### 9D — Post-quantum signatures

**9D.0 — hybrid KEX with classical Ed25519 host and user signatures.**
Before `TcpSession::connect` or `establish`, set `config.handshake.kex_policy`
on `tatami_ssh::client::TcpClientConfig` to
`tatami_ssh::tcp::negotiate::KexPolicy::RequireHybrid`. This applies to the
initial exchange and every rekey. The default remains `PreferHybrid`.

On `TcpSession`, `TcpPublicKeyLogin` or `AuthenticatedTcpClient`, use
`transport()` while the connection is open. `initial_exchange()` and
`current_exchange()` return `tatami_ssh::tcp::handshake::CompletedExchange`;
`last_rekey()` returns `None` until the first completed rekey. Read
`kex_method()` and `host_key_scheme()` from these values, not from the
proposal or the key format. Only `AuthenticatedTcpClient` reports
`user_signature_scheme()`; rekeying does not change that login result.

The disposable OpenSSH 10.6p1 tests reached `USERAUTH_SUCCESS` with both
`curve25519-sha256` (classical control) and `mlkem768x25519-sha256` (required
hybrid), each with one stock-agent signature. With the correct pin but only
classical KEX available, `RequireHybrid` returned `NoCommonKex` before client
agent setup or signing. Rekey evidence at 9D.0 was scripted. The 9D.2 combined and separate `known_hosts` cases exercised live client-requested rekey after login; the [10B automatic and peer-initiated command cases](tcp-rekey.md#checked-command-evidence) used Ed25519 signatures, not composites.

**9D.2 — opt-in TCP composites.** Enable `tatami_ssh/composite-44` for
`SignatureScheme::MlDsa44Ed25519` or `tatami_ssh/composite-87` for
`SignatureScheme::MlDsa87P384`. Both include `std,kex`. Neither changes
default offers. The [live tests](../crates/tatami_ssh/tests/openssh_agent_login.rs)
use only the facade. For a combined login:

1. Set `config.handshake.kex_policy = KexPolicy::RequireHybrid` and
   `config.handshake.host_key_algorithms = Some(HostKeyAlgorithms::new(&[scheme])?)`
   using `tatami_ssh::tcp::negotiate`. Give `TcpSession::connect` the complete
   host pin or matching `known_hosts` policy and `tatami_ssh::host::signature::provider()`.
   The provider is retained for fresh host proofs at rekey.
2. After verified handoff, enumerate the agent, use `select_agent_identity`
   with the exact expected composite blob and check `identity.scheme()`.
   Call `session.begin_composite_publickey(username, identity.key_blob(), scheme, user_provider, deadline)`
   with a **separate** boxed verifier from `provider_with_deadline(deadline, cancelled)`
   (handle `None` as unsupported). The cancellation flag is an `Arc<AtomicBool>`.
   Do not bind a long-lived host verifier to a short user login deadline.
3. Drive the same 9C loop. A matching `PK_OK` authorizes one agent request
   with the complete key, unchanged signing input and zero flags. Both
   components must verify locally before any signed request is written.
   Only server success exposes `user_signature_scheme()`. No fallback or
   component extraction. `begin_publickey` remains Ed25519-only.

The portable `PublicKeyAttempt::new_composite` takes an owned verifier;
allocate with `output_len()`, not the Ed25519-only 512-byte buffer contract.
See the [provider limits](crypto-provider-audit.md#integrated-hosted-verification-9d2)
and [six live results](tatami-ssh-pqc-roadmap.md#9d2--tcp-interoperability).
Never reuse a component key standalone or across composites. Key provisioning
must enforce this; verification cannot establish key history.

For QUIC, assess whether the TLS provider can authenticate the same host
identity with a raw public key. Test SSH user authentication separately
when the binding permits it. Record results and limitations in
[Appendix A.2](ssh-over-quic-draft-00.md#a2-implementation-experience)
of the Internet-Draft. Report the actual TLS group and server signature
separately from the SSH user signature.

### 9D.1 — advisory TCP algorithm policy

`tatami_ssh::policy` (`kex`, no I/O) reviews one exact TCP endpoint, role and algorithm at a time. Supply the effective classification and constraints separately from the ordered candidates and actual provider or signer availability. Recommended and ordinary allowed choices are eligible; prefer recommendations without promoting exceptions. Only actual deprecated use produces a structured finding. Explicit-only requires a current matching grant. No grant overrides an administrator denial, prohibition, revocation or mandatory hybrid requirement. Recognition is not capability; capability is not trust. Review each completed exchange, including each rekey, and the accepted user signature separately. No eligible match means failure. Individual assessments remain advisory. The [checked TCP facade](#checked-tcp-policy) enforces the compiled policy.

In a reviewed release adopting a hybrid-only default, move standalone `curve25519-sha256` to explicit-only. Stage standalone Ed25519 and P-256 through deprecation before explicit-only; retain Ed25519 for compatibility until a reviewed default transition. RSA/SHA-2 is not deprecated merely for being classical. Keep RSA/SHA-1 and DSA signatures prohibited. A ban on standalone small curves need not exclude a named composite; a component ban also excludes hybrids containing a small curve.

Future `~/.config/tatami/ssh_config.d/` exceptions should record exact host, endpoint, transport, role, algorithm, reason, optional expiration and source file. Expired grants confer no permission. Apply mandatory administrative policy first, report conflicting sources, and assess TLS groups, TLS signatures and PKIX independently. No file loading or account-wide enforcement is implemented here.

## Checked TCP policy

**9D.3 contract, distinct from the 9D.2 measurements above.** The checked facade takes a connection snapshot of caller-supplied rules, trust sources and the exact authorized user blob. Fix the logical reference host and TCP port before connecting. For an already-open socket the caller supplies that same reference identity. Use W-38 ASCII lowercasing and `known_hosts` spelling (bare at 22, `[host]:port` otherwise). Never substitute a resolved address, peer name or agent comment. No implicit reads or watcher: replace inputs on reconnect; cancel and close a running connection to withdraw access immediately.

- **Three independent roles.** Strict means hybrid KEX plus composite host and user signatures. Pin either enabled composite independently for each signature role. `RequireHybrid` alone constrains only KEX. Features do not expand default offers. A standalone small-curve ban can permit named hybrids; a ban inside hybrids leaves no usable TCP KEX even with P-384 signatures. Refuse that before connecting.
- **Permission.** Apply mandatory restrictions and revocations first. Preserve stable order within preference tiers. Explicit-only requires a current grant for the exact host, port, TCP transport, role and algorithm; retain source and reason. No grant promotes a candidate, extends to a component or supplies implementation, provider, signer or trust. Reject conflicting inputs, empty offers and policies that cannot be represented without widening.
- **Lifetime.** Deny exceptions when freshness is unknown. Cap every operation by the earlier of its own deadline and the snapshot's earliest applicable monotonic expiry, including waits, writes, login and requested, automatic or peer-initiated rekey. Expiry ends the checked connection; checking only after `Rekeyed` is too late. Discard late results and release no pending signed request after cancellation. An agent call already dispatched cannot be recalled.
- **Trust and rotation.** Verify the complete proof and require positive trust before agent access. Distinguish unusable mandatory data from an untrusted key. Across supplied sources a matching revocation overrides positives and pins in either order, including a portless host-wide revocation at a nondefault port. Pin-only cannot see unsupplied revocations. Distribute the new complete key out of band, overlap trusted keys on fresh connections, then retire or revoke the old one. Never enroll from the peer. Before local `NEWKEYS` on every rekey require permitted methods, a fresh proof and the exact original host blob, even if a same-scheme replacement is also trusted.
- **Login and reporting.** Check the exact user scheme and blob before the query; require matching `PK_OK`, one signing request, complete local verification and server success. No alternate identity, weaker retry or transport fallback. Rekey retains the original SID and signing input without reauthentication. Report actual KEX and host scheme per completed exchange and the user scheme only on acceptance. Emit deprecated-use findings once per actual use, not for offers, refusals or blocked-write retries. Never log secrets, SIDs, exporter output, signing inputs or live signatures.

### Using the checked facade

The [compiling example](../crates/tatami_ssh/src/client/checked.rs) uses `TcpPolicy::strict(host, port, host_scheme, user_scheme)` and `TrustSnapshot::new` with a complete-key pin. `CheckedPlan::new` checks endpoint agreement, the authorized user blob and independent host and user verifier capabilities. The host verifier lives through rekeys; the user verifier is needed only for login. Use `connect()` or `establish(stream)` for verified handoff. System DNS may block; the deadline is checked again before socket attempts.

For custom rules, `TcpPolicy::add_grant` takes an exclusive `Duration` measured from the fixed `Option<Instant>` epoch supplied to `CheckedPlan::new`. Do not reset that origin on retries. `None` cannot establish freshness. After handoff, use `CheckedSession::agent_deadline` for agent enumeration, `select_agent_identity` for exact selection and `CheckedLogin::deadline` for signing. `CheckedClient` exposes read-only transport evidence, not a mutable unchecked transport. Its consuming [`exec`](../crates/tatami_ssh/src/client/command.rs) keeps the same compiled rules, established trust and authenticated identity through rekey. A host-key advertisement does not authorize enrollment. Use prompt nonblocking callbacks and one fixed deadline for the whole command; cancellation or expiry discards the connection and never retries the command.

`CheckedPlan::on_use` receives synchronous `UseEvent` values. Initial KEX, host and accepted user selections have `rekey: None`; each completed rekey reports KEX and host with the same one-based ordinal. `finding` identifies actual deprecated uses. The advisory evaluator, direct `TcpSession` composition above and lower-level handshake, service and authentication APIs leave policy enforcement to the application.

The [local 28-test OpenSSH run](tatami-ssh-pqc-roadmap.md#9d3--checked-tcp-policy-and-rotation) exercised both strict profiles, mixed signature roles, overlap, retirement, revocation and refusal without fallback.

## Independent later milestones

- Evaluate an optional Rust `tatami-agent` that works with stock `ssh` and `ssh-add`. Consider a portable `tatami_ssh_agent` codec crate only when implementation warrants it. Track key lifetime, locking, confirmation, destination restrictions, hardware signers and daemon startup, shutdown and socket cleanup.
- Keep agent forwarding opt-in and separate from local signing. One SSH channel per forwarded agent socket connection is a possible QUIC mapping; stream credit is not authorization.
- Treat server host-key signing through an agent or HSM as a separate capability with its own signer and policy requirements.

## Configuration and trust proposals

Follow the [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir/latest/). Prefer `$XDG_CONFIG_HOME/tatami/` (default `~/.config/tatami/`), not `tatami-ssh/`. Candidate files are `ssh_config.txtpb`, `known_hosts.txtpb` and `agent_config.txtpb`. A future local agent socket belongs under `$XDG_RUNTIME_DIR/tatami/`, for example `agent.sock`. These are proposals, not defaults, a textproto decision or permission to read files implicitly.

Preserve OpenSSH file compatibility. Future native policy could share host keys or specify sets by transport and port. An explicit endpoint-only set replaces inherited positive trust; a mismatch never retries broader trust. Host-wide revocation overrides every positive match. Choose the transport separately from authorizing its key. Test shared trust, separate keys, rejection of swapped keys, rotation and revocation even when an endpoint explicitly lists the revoked key.

See [long-term configuration and transport goals](tatami-ssh-long-term-goals.md) for proposed directory-based configuration, optional PKIX authentication over QUIC, and later TLS 1.3 experiments over TCP.
