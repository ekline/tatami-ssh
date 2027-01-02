# Tatami SSH · Long-term configuration and transport goals

The [roadmap](roadmap.md) schedules these configuration proposals after the explicit Unix `tatami exec` command (10B.4). Transport experiments do not change trust defaults.

## 1. Let administrators manage configuration one file at a time

**10B.5 · Direct OpenSSH reads.** Parse a small subset in read-only mode on each invocation. Select user (`~/.ssh/config`) and system (`/etc/ssh/ssh_config`) inputs explicitly and track their sources separately. Support literal host aliases, hostname, user, port, a supported identity reference and named trust sources. Never assume a drop-in directory is active without an applicable `Include`. Reject the target if an applicable `Include`, routing, execution, authentication or trust directive is unresolved or unsupported. Never run `Match exec`, proxy commands or `ssh -G`.

**10B.6 · Native settings.** Aim for `tatami exec my-server 'uptime'`. Load deterministic drop-ins under `$XDG_CONFIG_HOME/tatami/`, normally `~/.config/tatami/`, and retain each setting’s source. Keep mandatory policy in a separate administrator-owned location. Administrator rules and revocations take precedence over user settings in every mode. The textproto layout is illustrative:

| Candidate path | Purpose |
|---|---|
| `ssh_config.txtpb` and `ssh_config.d/*.txtpb` | User defaults and independently managed client settings |
| `known_hosts.txtpb` and `known_hosts.d/*.txtpb` | Host identities, endpoint policies, and revocations |
| `agent_config.txtpb` and `agent_config.d/*.txtpb` | Optional agent policies, if a native agent is built |

Administrators can publish or replace independent drop-ins by atomic rename, or remove their own files without rewriting shared configuration. Removal withdraws only that file’s contributions on the next successful load. Renaming within the accepted set must not change trust.

- Merge compatible entries by logical host and endpoint. Report conflicting settings with both source paths. Avoid filename precedence for trust decisions. Preserve endpoint-specific overrides, host-wide revocation, and the [existing trust rules](agent-and-key-policy.md#configuration-and-trust-proposals).
- Define which files qualify, who may write them, how to handle symlinks, and how to bound the file count and total bytes. Build and validate a complete snapshot before publishing it. Never silently skip a malformed revocation file. Specify what new connections do after a failed reload. A single atomic rename cannot coordinate a multi-file deployment.

**10B.7 · Inspect and import.** Show effective settings and sources. Preview conflicts and unsupported settings before writing. On explicit request, copy supported settings once into a new user-owned file. Keep identity and trust references live. Never overwrite files, copy private keys or freeze system policy. Defer `--managed`, refresh, change tracking and merging later edits.

**Acceptance checks.** Change the OpenSSH port after import: the next direct read follows the change; the imported port stays put. Revoke a key in a named trust source: both modes must reject it on the next invocation. Test overlapping grants, rotation, rename, removal and interrupted updates across two managers, checking policy and provenance each time.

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
