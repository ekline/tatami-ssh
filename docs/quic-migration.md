# QUIC migration test plan

**Proposed acceptance tests, not results.** [Roadmap](roadmap.md) order matters: test transport continuity without inventing an SSH session. Never include addresses, ports, connection IDs, stream IDs or key phases in the SID. Migration preserves a connection; loss beyond idle timeout ends it.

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

`RawSide::drive` currently queues bytes and `drive_raw` supplies fixed addresses. At send time queue the payload, source and actual transmit destination. Route replies by destination. Preserve original tuples on queued datagrams; never deliver a reply for a disabled path on the new one. Inject loss, delay, duplication and reordering per path with virtual time and finite step budgets.

For NAT rebinding change only the external mapping without notifying the client. For deliberate migration change the existing client's local path using the selected Quinn version's `local_address_changed()` or equivalent. First require handshake confirmation, migration permission and suitable connection IDs. Two Connected events do not establish confirmation. See [RFC 9000 §8](https://www.rfc-editor.org/rfc/rfc9000.html#section-8), [§9](https://www.rfc-editor.org/rfc/rfc9000.html#section-9) and [RFC 9001 §4.1.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1.2).

## Fault matrix and pass criteria

- Change port only, IP only and both. Return to an earlier network and repeat changes. Keep or remove the old path; deliver delayed old packets. Overlap a key update and block one stream while checking independent stream and control progress.
- Test a one-way new path and failed validation while the old path works. Do not claim migration on an unusable path. Check continued delivery on the working path or terminal timeout when all paths fail. No transparent reconnect.
- Correlate validation to the specific path and matching challenge/response where observable. Record instrumentation limits; aggregate counts or a changed address alone are insufficient. Require one accepted connection, no new handshake and sustained exact bidirectional delivery without duplicate stream bytes.
- Reachability is not authorization. Follow [server session security](server-session-security.md#quic-migration-open-protocol-review): refuse unsupported source restrictions until reviewed policy covers port changes, IP changes and already-running commands.

## Socket fixtures

Bind a fixed Linux server at `127.0.0.1:0`. Bind the first client socket at `127.0.0.2:0` to obtain `p`, then bind `127.0.0.3:p`. Keep both open while allocating `127.0.0.3:q` ephemerally. Require those exact source tuples in Linux CI. On macOS probe aliases and report missing prerequisites explicitly. Always exercise single-address port rebinding where possible. Use isolated configured IPv6 addresses for real IPv6 address changes. Keep alias provisioning and privileged namespace setup outside tests and ordinary builds.
