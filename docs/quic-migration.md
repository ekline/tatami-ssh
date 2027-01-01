# QUIC migration test plan

**Acceptance plan; [9E results](#round-9e-results) cover the first row only.** [Roadmap](roadmap.md) order matters: test transport continuity without inventing an SSH session. Never include addresses, ports, connection IDs, stream IDs or key phases in the SID. Migration preserves a connection; loss beyond idle timeout ends it.

## Execution order

| Stage | Required observation |
|---|---|
| 9E | Extend the [virtual-clock harness](../crates/tatami_ssh_quic/src/diag/inmem.rs). Keep both endpoints, connection state and a test stream alive through path changes. Compare regular test-label exporter output in memory before and after. No SSH derivation; respect the [P-04 stop](quic-bootstrap.md#binding-review-plan). |
| 10 | Application channel handles, authenticated identities and SSH state must not depend on socket addresses, QUIC connection IDs, stream IDs or key phases. |
| 11A | After binding approval, prove unchanged SSH SID, verified host, authenticated principal and agent call count across migration and key update. A separate reconnect control must derive a fresh SID. |
| 11B | Real UDP with simultaneous channels: observe the intended new peer tuple at the server and sustained bidirectional progress with the old path disabled. |
| 11C | Run the fault matrix and opt-in Linux namespaces with veth, netem, multiple routes and optional NAT. Exercise IPv4 and IPv6 separately. Changing family or server address is a separate feasibility question. |
| 12 and 15 | Keep a shell usable and later an SSHFS file open on a real mount. Verify exact bytes and exit status or file state without reconnect. |

## Routing and prerequisites

The 9E fixture is [`routed.rs`](../crates/tatami_ssh_quic/src/diag/routed.rs); `inmem.rs` keeps its fixed addresses. At send time queue the payload, source and actual transmit destination. Route replies by destination. Preserve original tuples on queued datagrams; never deliver a reply for a disabled path on the new one. Inject loss, delay, duplication and reordering per path with virtual time and finite step budgets.

For NAT rebinding change only the external mapping without notifying the client. For deliberate migration change the existing client's local path using the selected Quinn version's `local_address_changed()` or equivalent. First require handshake confirmation, migration permission and suitable connection IDs. Two Connected events do not establish confirmation. See [RFC 9000 §8](https://www.rfc-editor.org/rfc/rfc9000.html#section-8), [§9](https://www.rfc-editor.org/rfc/rfc9000.html#section-9) and [RFC 9001 §4.1.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1.2).

## Fault matrix and pass criteria

- Change port only, IP only and both. Return to an earlier network and repeat changes. Keep or remove the old path; deliver delayed old packets. Overlap a key update and block one stream while checking independent stream and control progress.
- Test a one-way new path and failed validation while the old path works. Do not claim migration on an unusable path. Check continued delivery on the working path or terminal timeout when all paths fail. No transparent reconnect.
- Correlate validation to the specific path and matching challenge/response where observable. Record instrumentation limits; aggregate counts or a changed address alone are insufficient. Require one accepted connection, no new handshake and sustained exact bidirectional delivery without duplicate stream bytes.
- Reachability is not authorization. Follow [server session security](server-session-security.md#quic-migration-open-protocol-review): refuse unsupported source restrictions until reviewed policy covers port changes, IP changes and already-running commands.

## Round 9E results

**31 December 2026 · in memory, virtual time.** [`migration.rs`](../crates/tatami_ssh_quic/tests/migration.rs) with `quinn-proto` 0.11.19: one connection, one stream left open, a byte pattern in alternating directions, 10 ms one-way delay. Not SSH and not real UDP.

| Case | Server sees | Observed |
|---|---|---|
| Baseline | `192.0.2.10:50000` | Exact bytes both ways |
| NAT rebinding, client unaware | `192.0.2.10:51000` | Continued; client kept its connection ID |
| Deliberate, IP only, old path dead | `198.51.100.10:50000` | Continued; every client packet used a new connection ID |
| Deliberate, IP and port, one old packet 400 ms late | `198.51.100.10:52000` | Continued before and after the late packet; server stayed on the new address |
| Loss, duplication and reordering on the new path | `198.51.100.10:50000` | Exact bytes, no duplicates |
| New path works one way (upstream only) | `198.51.100.10:50000` initially, then reverts before timeout | Fresh ordered post-migration upstream delta (`> 0`), zero downstream delta, one accept; path-validation timer reverts the unvalidated tuple and both ends hit idle timeout (all-loss control on the same switch gave zero deltas in both directions and never moved the server's peer tuple) |
| New path dead, old path kept | `192.0.2.10:50000` | No progress until the host migrated back; Quinn did not return by itself |
| All paths dead | — | Idle timeout at both ends, no reconnect |

Every success kept one accepted connection, no further CRYPTO frames, the same peer key and stream, and unchanged test-label exporter output at both ends. A separate reconnect changed the output. The fixture refuses deliberate migration before `HANDSHAKE_DONE` is processed, without an unused peer connection ID, or when the server forbids it. A completed handshake followed by a stall or loss fails the scenario, and the simulator enforces sticky caps on steps, datagrams, payload bytes, same-instant events and queued in-flight packet copies (counting `Fault::Duplicate` copies against the `flight` queue cap rather than as extra sender transmits) before copying or queuing packets.

**What this does not prove.** Quinn exposes no matching of a PATH_RESPONSE to its challenge, so these are observations of continuity, not direct proof of validation. The spare connection ID check counts frames and may refuse early.

**Question for 11C.** [RFC 9000 §8.2.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2.2) makes the responder reply on the path the challenge used, while [§8.2.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2.3) lets the initiator accept a matching response arriving on any path. Quinn 0.11.19 also requires the response to come from the current remote address. With asymmetric paths or another rebinding during validation, a valid response could be ignored. The two-way fixture does not exercise this. Raise it upstream with a reproduction; add no address check in Tatami.

## Socket fixtures

Bind a fixed Linux server at `127.0.0.1:0`. Bind the first client socket at `127.0.0.2:0` to obtain `p`, then bind `127.0.0.3:p`. Keep both open while allocating `127.0.0.3:q` ephemerally. Require those exact source tuples in Linux CI. On macOS probe aliases and report missing prerequisites explicitly. Always exercise single-address port rebinding where possible. Use isolated configured IPv6 addresses for real IPv6 address changes. Keep alias provisioning and privileged namespace setup outside tests and ordinary builds.
