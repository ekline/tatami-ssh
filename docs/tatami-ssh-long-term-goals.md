# Tatami SSH · Long-term configuration and transport goals

These are design questions for later work. They leave the current trust defaults, wire proposal, and Round 9 schedule unchanged.

## 1. Let administrators manage configuration one file at a time

Design the native configuration loader so that independent tools can add, rename, replace, and remove their own files without rewriting a shared file. Explore this layout under `$XDG_CONFIG_HOME/tatami/`, normally `~/.config/tatami/`. The suffix illustrates the existing textproto proposal. The format remains open.

| Candidate path | Purpose |
|---|---|
| `ssh_config.txtpb` and `ssh_config.d/*.txtpb` | User defaults and independently managed client settings |
| `known_hosts.txtpb` and `known_hosts.d/*.txtpb` | Host identities, endpoint policies, and revocations |
| `agent_config.txtpb` and `agent_config.d/*.txtpb` | Optional agent policies, if a native agent is built |

A deployment tool could write a temporary file, then rename it to `known_hosts.d/engineering.txtpb`. Removing it would withdraw only that file’s contributions on the next successful load. Renaming it within the accepted set should leave trust unchanged. Revoking a key must also defeat grants from other files.

- Merge compatible entries by logical host and endpoint. Report conflicting settings with both source paths. Avoid filename precedence for trust decisions. Preserve endpoint-specific overrides, host-wide revocation, and the [existing trust rules](agent-and-key-policy.md#configuration-and-trust-proposals).
- Define which files qualify, who may write them, how to handle symlinks, and how to bound the file count and total bytes. Build and validate a complete snapshot before publishing it. Never silently skip a malformed revocation file. Specify what new connections do after a failed reload. A single atomic rename cannot coordinate a multi-file deployment.
- Keep OpenSSH file import available. Let embedding applications supply policy explicitly. Evaluate a separate administrator-owned directory for mandatory policy, since the user controls their own configuration tree.

**First experiment.** Have two managers publish overlapping host entries. Rotate a key, rename a file, remove one grant, add a revocation in the other file, and interrupt an update. Check the effective policy and its source files after each step.

## 2. Explore PKIX server authentication for SSH over QUIC

The [QUIC diagnostic](decisions.md) already offers certificate and raw-key modes (W-40). The [SSH bootstrap proposal](quic-bootstrap.md#1-transport-and-trust-gate) requires a raw public key. Explore a separate, explicitly selected X.509 mode. Keep the raw-key profile intact. A failed certificate check must never trigger a retry with a different trust policy, or vice versa.

Evaluate two questions independently.

1. **Which server did we reach?** Validate the certificate path against configured trust anchors and verify the expected DNS name or IP address chosen before connection. Define certificate purpose, expiry, revocation, and renewal policy. A resolved address, SNI override, or migrated path must not silently change the intended identity. Start with a private test CA. See [RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6) and [RFC 9525 §6](https://www.rfc-editor.org/rfc/rfc9525.html#section-6).
2. **Which session is the user signing into?** Evaluate the [Round 8B session binding](quic-bootstrap.md#5-round-8b-session-binding-review) with the regular [TLS 1.3 exporter](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5) after verified handshake completion. Keep the identifier bound to the negotiated protocol, both SSH identifications, and the authenticated server identity. Define how the profile distinguishes certificate mode and represents the server key. For an Ed25519 leaf, first test whether its public key can supply the existing canonical SSH key blob. Keep certificate validation independent of that conversion.

The SSH userauth signature covers the session identifier ([RFC 4252 §7](https://www.rfc-editor.org/rfc/rfc4252.html#section-7)). Possession of the identifier grants no access. Require a stable identifier across QUIC migration and key updates, and a fresh one on reconnect. Start with full handshakes and no early data. Evaluate resumption and destination-restricted agents separately. A certificate-backed signer may be unable to supply the [additional SSH host proof](quic-bootstrap.md#agent-compatibility-question) required by an agent.

Start with the [PKIX experiment plan](quic-pkix-experiment.md). It separates the existing TLS tests from future SSH login evidence and tracks native X.509 use in SSH independently.

**End-to-end goal.** Demonstrate user login with a valid certificate, reject a wrong name or untrusted issuer before userauth, renew the leaf with a new key, and verify that a signature from an earlier connection cannot authenticate the new one. Record tested behavior and limitations in [the Internet-Draft’s implementation experience](ssh-over-quic-draft-00.md#a2-implementation-experience) before proposing wire changes.

## 3. Defer TLS 1.3 over TCP

Revisit only after conventional SSH-over-TCP interoperability, usable sessions, and SSH-over-QUIC are established. First identify a deployment need. Compare carrying conventional SSH inside TLS with using TLS as the TCP security layer for SSH services. The latter needs explicit framing, session binding, and protocol selection. Keep ordinary OpenSSH connections unchanged. Any experiment should require explicit opt-in and prevent silent downgrade.
