# SSH agents and key policy

Round 9 aims to let an operator sign in using an existing SSH agent. The portable client attempt is implemented; Unix agent access and live login are planned. Tatami does not need to run an agent, forward its socket or read the user's private key to do that.

## Today: host trust, not user login

The TCP client can reach `ssh-userauth` service acceptance, not login. The QUIC diagnostic verifies a server identity but carries no SSH records. See [workspace decisions](decisions.md) W-33 and W-36–W-43 and the [shared identity examples](../README.md#one-host-identity-across-tcp-and-quic).

TCP/22 and UDP/22 use the same OpenSSH lookup name. Operators can already select separate explicit `--known-hosts` files or fingerprint pins for each transport. Listing two matching keys in one file permits either key on either transport; it does **not** enforce separation.

## Round 9: use the operator's agent

### 9A — Portable authentication

`tatami_ssh_auth/ed25519` implements one [RFC 4252 §7](https://www.rfc-editor.org/rfc/rfc4252.html#section-7) client attempt. After host verification and service acceptance, the caller supplies the original session identifier, its origin, a user name and a user public key. Only a matching reply to the unsigned query yields a single-use signing request with the key, scheme and exact input.

An [embedding application](architecture.md#embedding-tatami) can complete, decline, fail or cancel without prompts or implicit access to `SSH_AUTH_SOCK`. While confirmation is pending, the driver continues handling transport events, rekey and deadlines. The engine verifies the returned SSH signature before releasing the signed request. Only the server's subsequent success authenticates the user. The [scripted test](../crates/tatami_ssh/tests/publickey.rs) uses no agent.

### 9B — Unix agent client

Discover the agent through `SSH_AUTH_SOCK`, with an explicit socket override and a way to disable agent use. Start with identity listing and signature requests ([RFC 9987 §§5.5–6](https://www.rfc-editor.org/rfc/rfc9987.html#section-5.5)) and Ed25519. For later RSA support, request SHA-2 explicitly using the corresponding signature flags; never default to SHA-1.

Bound message lengths before allocation, the number of identities considered and authentication attempts. Check the returned signature scheme and verify the signature against the requested public key and exact input before sending it. Private keys stay in the agent. Ordinary signing does not establish support for [OpenSSH destination restrictions](https://www.openssh.org/agent-restrict.html). Round 8B must [review the QUIC host proof](quic-bootstrap.md#agent-compatibility-question) separately. Never relax restrictions to obtain a signature.

### 9C — Acceptance test

Start a disposable stock OpenSSH `ssh-agent` and test `sshd`. Authorize a test Ed25519 public key and use stock `ssh-add` to load its passphrase-protected private key. Make the private-key file unreadable to the Tatami client before connecting. With only the local agent available for user signing, require successful TCP public-key authentication, not merely an identity listing, signature or service acceptance. No forwarding is needed.

Exercise a missing socket, an empty agent, a rejected signing request and a malformed response (use a controlled test peer for malformed input). Report each failure explicitly without bypassing restrictions. Repeat the login and failure cases between Tatami peers when QUIC userauth exists.

## Independent later milestones

- Evaluate an optional Rust `tatami-agent` that works with stock `ssh` and `ssh-add`. Consider a portable `tatami_ssh_agent` codec crate only when implementation warrants it. Track key lifetime, locking, confirmation, destination restrictions, hardware signers and daemon startup, shutdown and socket cleanup.
- Keep agent forwarding opt-in and separate from local signing. One SSH channel per forwarded agent socket connection is a possible QUIC mapping; stream credit is not authorization.
- Treat server host-key signing through an agent or HSM as a separate capability with its own signer and policy requirements.

## Configuration and trust proposals

Follow the [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir/latest/). Prefer `$XDG_CONFIG_HOME/tatami/` (default `~/.config/tatami/`), not `tatami-ssh/`. Candidate files are `ssh_config.txtpb`, `known_hosts.txtpb` and `agent_config.txtpb`. A future local agent socket belongs under `$XDG_RUNTIME_DIR/tatami/`, for example `agent.sock`. These are proposals, not defaults, a textproto decision or permission to read files implicitly.

Preserve OpenSSH file compatibility. Future native policy could share host keys or specify sets by transport and port. An explicit endpoint-only set replaces inherited positive trust; a mismatch never retries broader trust. Host-wide revocation overrides every positive match. Choose the transport separately from authorizing its key. Test shared trust, separate keys, rejection of swapped keys, rotation and revocation even when an endpoint explicitly lists the revoked key.
