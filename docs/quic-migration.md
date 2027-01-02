# QUIC migration test plan

**Acceptance plan, with separate [9E continuity](#round-9e-results) and [10B.0b packetization](#round-10b0b-results) results.** [Roadmap](roadmap.md) order matters: test transport continuity without inventing an SSH session. Never include addresses, ports, connection IDs, stream IDs or key phases in the SID. Migration preserves a connection; loss beyond idle timeout ends it.

## Execution order

| Stage | Required observation |
|---|---|
| 9E | Extend the [virtual-clock harness](../crates/tatami_ssh_quic/src/diag/inmem.rs). Keep both endpoints, connection state and a test stream alive through path changes. Compare regular test-label exporter output in memory before and after. No SSH derivation; respect the [P-04 stop](quic-bootstrap.md#binding-review-plan). |
| 10 | Application channel handles, authenticated identities and SSH state must not depend on socket addresses, QUIC connection IDs, stream IDs or key phases. |
| 10B.0b | Keep one open stream across smaller and larger virtual IPv4 paths with outgoing UDP payloads capped at 1,200 octets. Require exact ordered test bytes without reconnect. No channel mapping or adaptive discovery required. |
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

## Round 10B.0b results

**1 January 2027 · IPv4, virtual time, `quinn-proto` 0.11.19.** [Draft §8.3.1, Maximum packet size](ssh-over-quic-draft-00.md#831-maximum-packet-size) counts the data string, not the stream record or a UDP payload. A reliable record can span many packets and be repacketized after loss. Neither advertised SSH maximum changes with the route. The [test](../crates/tatami_ssh_quic/tests/migration/mtu.rs) exercises transport packetization, **not** negotiation or enforcement of those maxima.

**Post-10B clarification agreed 1 January 2027.** The continuity baseline uses a fixed **1,200-octet UDP payload ceiling** at both endpoints for the connection lifetime. It assumes each working path can carry that payload in both directions. Adaptive MTU discovery is optional, not an acceptance gate or a selected performance default.

Run `CARGO_TARGET_DIR=target/10b-migration cargo test --locked -p tatami_ssh_quic --all-features --test migration mtu:: -- --nocapture --test-threads=1` for the baseline and link boundary test. Add `--ignored` after `--` to run only the five Quinn discovery observations.

The [routed link](../crates/tatami_ssh_quic/src/diag/routed.rs) never fragments. With GSO off, it charges each full transmit once and silently drops anything over that route's directional ceiling. A live-route attempt consumes its fault slot even when oversize; a budget overrun does not. An independent boundary test delivered a 1,252-byte transmit twice under duplication and rejected 1,253 whole under the same schedule. Drops consume no flight slots. Arrival uses the original tuples, not the current route.

- Minimal headers: IP MTUs `1500 → 1280 → 1500` give UDP payload ceilings **`1472 → 1252 → 1472`** for IPv4 (subtract 20 + 8), `1452 → 1232 → 1452` for IPv6 (subtract 40 + 8, no extensions). These are **before** QUIC overhead. Every working path permits 1,200. IPv6 was not run here.
- The test server grants one bidirectional stream. Fixed Quinn endpoint seeds stabilize packet-number skips, not TLS keys. The 10 ms one-way delay, five-second idle timeout and default network caps remain: 20,000 steps, 20,000 sends, 8 MiB UDP payload, 100,000 events and 2,048 simultaneous copies. The shipping diagnostic still disables discovery, streams and DATAGRAMs.
- A four-byte big-endian length precedes opaque patterns of `9 + 32768` or `13 + 32768` bytes: **32,781 or 32,785** bytes on the stream. In both out-and-back runs, on each cut the client had generated the full next record, Quinn had accepted **4,996** bytes, and the server had read and checked **4,096**. The link dropped the transmission carrying the next 900 bytes. The client moved IP only, disabled the old route and submitted the rest without replaying the accepted prefix.

The client moved from `192.0.2.10:50000` (A) to `198.51.100.10:50000` (B) and back. Up is client → server. Tables show **count / maximum UDP payload bytes** on the named tuple, grouped by send epoch, including handshake traffic on the first path and the injected loss before each move. A dash means none. The STREAM column is a subset of endpoint deliveries, not an application byte count.

### Fixed 1,200: continuity only

With discovery disabled, `fixed_1200_preserves_stream_continuity_mid_record` checked every transmit in both directions, including the handshake and disabled routes. No probes, no payload over 1,200 and no oversize drops. In addition to the two injected losses below, one 1,200-byte server transmit to the disabled tuple was lost at each move.

| Path / ceiling | Direction | Attempted | Dropped | Delivered | Delivered with STREAM |
|---|---|---:|---:|---:|---:|
| A / 1472 | Up | 101 / 1200 | 1 / 945 | 100 / 1200 | 91 / 1200 |
| A / 1472 | Down | 70 / 1200 | — | 70 / 1200 | 58 / 1200 |
| B / 1252 | Up | 95 / 1200 | 1 / 945 | 94 / 1200 | 87 / 1200 |
| B / 1252 | Down | 72 / 1200 | — | 72 / 1200 | 58 / 1200 |
| A again / 1472 | Up | 91 / 1200 | — | 91 / 1200 | 83 / 1200 |
| A again / 1472 | Down | 69 / 1200 | — | 69 / 1200 | 58 / 1200 |

Both interrupted records finished in **30 ms** of virtual time after the move. Each phase took about **208 ms** including two more records each way and 50 ms to settle. Ordered reads matched **295,045 bytes up / 196,698 down** on the original stream. One accepted connection, no refused reconnect, no additional received CRYPTO frames, unchanged peer key and matching unchanged test exporters. This shows stream continuity, not MTU adaptation, SSH channel operation or relative performance.

### Out and back with loss

**Optional Quinn discovery observation.** Both test endpoints enabled discovery with an upper bound of 1,472. Before the first move both directions delivered STREAM-bearing datagrams larger than 1,252. This precondition and the controls below apply only to the discovery experiment.

| Path / ceiling | Direction | Attempted | Dropped | Delivered | Delivered with STREAM |
|---|---|---:|---:|---:|---:|
| A / 1472 | Up | 90 / 1472 | 1 / 943 | 89 / 1472 | 75 / 1472 |
| A / 1472 | Down | 60 / 1472 | — | 60 / 1472 | 46 / 1472 |
| B / 1252 | Up | 153 / 1472 | 54 / 1472 | 99 / 1200 | 88 / 1200 |
| B / 1252 | Down | 87 / 1336 | 8 / 1336 | 79 / 1233 | 58 / 1200 |
| A again / 1472 | Up | 93 / 1200 | — | 93 / 1200 | 83 / 1200 |
| A again / 1472 | Down | 61 / 1472 | — | 61 / 1472 | 46 / 1472 |

On B, **53 oversized upstream STREAM transmits** were lost; the 54th drop was the injected loss before returning. The client reported one black hole and reduced its estimate to 1,200. The server started a new path: all eight oversized downstream drops were probes. Its estimate reached 1,233, but the largest delivered STREAM transmit in that epoch was only 1,200. Each switch also lost one 1,200-byte server transmit addressed to the **disabled** tuple, excluded from the active rows. On return only the server grew back to 1,472 during observation; the client stayed at 1,200. No probe sequence, exact convergence or immediate increase is required.

The interrupted records completed in about **153 ms** on B and **30 ms** back on A. Including two additional full records **each way** and a 50 ms settling interval, the phases took about 372 ms and 230 ms respectively (five-second bound per phase). The receiver compared every ordered byte, including after the last record: **295,045 up / 196,698 down** overall. One accept, no refused reconnect, no additional received CRYPTO frames, the original open stream and peer key, and equal unchanged in-memory test-label exporters at both ends. No exporter bytes are logged.

### Controls and limits of the evidence

Pairs below are **up / down**. The positive controls also require exact fresh records in both directions on the same connection. Port-only, client-unaware NAT rebinding remains a separate [9E control](#round-9e-results).

| Control | Largest attempted | Largest delivered with STREAM | Result |
|---|---:|---:|---|
| A unchanged, both ceilings 1252 | 1472 / 1472 | 1200 / 1200 | 44 / 59 oversize losses; both recovered without an address change |
| New IP B, both ceilings still 1472 | 1472 / 1472 | 1472 / 1472 | No active-route drops on B; interrupted record completed in 30 ms |
| A, only upstream 1252 | 1472 / 1472 | 1200 / 1472 | 44 / 0 oversize losses; only the client counted a black hole |
| A, only downstream 1252 | 1472 / 1472 | 1472 / 1200 | 0 / 59 oversize losses; only the server counted a black hole |
| B at 1252, old upstream transmission delayed an extra 2 s instead of lost | 1472 / 1336 | 1200 / 1233 | 53 oversized STREAM losses up, 9 probe losses down. Fresh records before and after the old packet actually arrived from A; no duplicate bytes or return to A |
| After each asymmetric case, both ceilings zero | 1200 / 1472 or 1472 / 1200 | — | All 31 / 35 or 35 / 26 attempts dropped. Zero fresh bytes, both peers timed out within 10 s, no reconnect |

These are observed sizes and counts, not constants for other Quinn releases or networks. The link counts copies handed to the endpoint, not successful decryption or unique application delivery. Classification uses changes in Quinn's transmitted STREAM and PLPMTUD-probe counters around one unsegmented `poll_transmit`; STREAM can include retransmissions. Aggregate loss counters do not identify a tuple or prove validation. Only ordered reads establish application progress. The fixture shows packetization adaptation to silent virtual drops, **not** matching of challenges and responses, kernel PMTU discovery, ICMP handling, live SSH identity, authentication or mapped channel behavior.

## Remaining path-size work

| Owner | Evidence still required |
|---|---|
| 11B.0–11B.2 | Model then repeat the fixed 1,200 mid-record cuts on authenticated reliable channels with actual mapped DATA and stderr, a second active channel, dual windows (11B.1) and QUIC-only byte credit (11B.2). Require exact ordered bytes without reconnect. Preserve SID, verified host and user identities, authentication count, channel IDs, stream associations and both directional SSH maxima. Verify record boundaries, credit, control progress, final bytes, EOF, FIN, exit and close. Include [real UDP loopback migration](#socket-fixtures) of the reliable baseline in 11B.2. Aliases establish address changes, not MTU changes. |
| 11C | Before choosing a performance default, compare fixed 1,200 with Quinn discovery on moves to smaller and larger paths. Measure silent loss, recovery time, bulk throughput and CPU cost on ordinary networks and, where available, jumbo-frame networks. Use opt-in isolated Linux network namespaces and veth links with distinct MTUs. Run IPv4 and IPv6 separately with loss, a return path and key update. Capture sizes at the link with offloads disabled or accounted for. Separate silent drops from ICMP feedback. Use teardown guards; never change host routes or host interface MTUs. |
| 16, after reliable forwarding | Feasibility and review only: verify with real RFC 9221 DATAGRAMs that the entire encoded message (`9 + N`) fits the current QUIC DATAGRAM payload budget at send time, including after migration. |

### Future DATAGRAM size checks

One whole `SSH_MSG_CHANNEL_DATA` per DATAGRAM Data field, **no** stream prefix or association marker. Let `D` be the currently usable Data-field bytes after all limits and overhead. The peer's `max_datagram_frame_size` includes frame overhead; it is not `D`. In Quinn 0.11.19 [`Datagrams::max_size()`](https://docs.rs/quinn-proto/0.11.19/quinn_proto/struct.Datagrams.html#method.max_size) gives a send-payload bound after accounting for packet and frame overhead and the peer limit. Do not subtract that overhead twice. Also check local support and buffer limits; `send` can still refuse `TooLarge`.

Unsupported or `D < 9` cannot carry even empty DATA. Otherwise **`N ≤ min(M, D − 9)`** for recipient maximum `M`. The [executable model](../crates/tatami_ssh_quic/tests/datagram_size.rs) checks `D = 8, 9, 10`, exact fit, one over, smaller `M`, a valid zero-length payload, a queued message invalidated by migration, authorization and stale recipients, and a simulated backend size refusal. Recheck at submission and surface oversize locally: no splitting, truncation or silent reliable fallback. This uses the DATA codec, not live DATAGRAM I/O. Quinn can discard already-submitted queued datagrams on path shrink; acceptance is not delivery. No DATAGRAM feature in 10B.

## Socket fixtures

Bind a fixed Linux server at `127.0.0.1:0`. Bind the first client socket at `127.0.0.2:0` to obtain `p`, then bind `127.0.0.3:p`. Keep both open while allocating `127.0.0.3:q` ephemerally. Require those exact source tuples in Linux CI. On macOS probe aliases and report missing prerequisites explicitly. Always exercise single-address port rebinding where possible. Use isolated configured IPv6 addresses for real IPv6 address changes. Keep alias provisioning and privileged namespace setup outside tests and ordinary builds.
