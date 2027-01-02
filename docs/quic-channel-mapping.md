# SSH channel mapping over QUIC

**Round 10A.4 · experimental design record · 1 January 2027.** This note records the preferred experimental mapping from [RFC 4254](https://www.rfc-editor.org/rfc/rfc4254.html#section-5) channels onto direct QUIC ([RFC 9000 §§2–4](https://www.rfc-editor.org/rfc/rfc9000.html#section-2)), together with its cross-stream ordering obligations, flow-control comparison, future unreliable/unidirectional extensions and Round 11B validation matrix. It pairs with [`channel-matrix.md`](channel-matrix.md) (field classifications and the OpenSSH payload-byte window decision) and [`quic-bootstrap.md`](quic-bootstrap.md) (pre-authentication stream-0 bootstrap and the open P-04 session-binding gate).

**Status: design record, not implementation evidence.** The shipped QUIC diagnostic opens zero streams and sends no SSH bytes; the [9E in-memory harness](quic-bootstrap.md#6-round-9e-results) stops at binding inputs ready pending independent P-04 review. Nothing here claims IETF adoption, code-point registration or interoperability with another QUIC SSH implementation.

## 1. Carrier split and shared codecs

An SSH channel is a logical association negotiated by SSH, not a transport stream. Its channel type and the agreed transport binding determine delivery properties ([W-54](decisions.md#w-54--reuse-ssh-channel-encodings-with-delivery-independent-identity-10a4), [W-55](decisions.md#w-55--split-controldata-quic-channel-experiment-10a4)). The mapping reuses RFC 4254 message numbers (`90`–`100`), fields and [RFC 4251 §5](https://www.rfc-editor.org/rfc/rfc4251.html#section-5) data types directly over QUIC v1 without HTTP/3 and without copying the RFC 4253 TCP binary packet envelope (padding, sequence numbers, MAC or second AEAD). Local SSH numbers, peer SSH numbers, generation-checked `ChannelHandle`s and QUIC stream IDs remain four distinct namespaces.

| Carrier in the proposed profile | Contents |
|---|---|
| Client-initiated bidirectional stream `0` | [Bootstrap identification and service selection](quic-bootstrap.md#2-finding-the-control-stream), user authentication, connection-wide messages, global requests/replies, and all **channel control**: `CHANNEL_OPEN`, `OPEN_CONFIRMATION`, `OPEN_FAILURE` (`90`–`92`), `WINDOW_ADJUST` (`93`) sent only in the 11B.1 baseline, `EOF` (`96`), `CLOSE` (`97`), `REQUEST` (`98`), `SUCCESS` (`99`) and `FAILURE` (`100`). |
| One dedicated bidirectional data stream per accepted conventional channel | An initial empty `CHANNEL_DATA` association record sent by the SSH channel opener, followed only by `CHANNEL_DATA` (`94`) and `CHANNEL_EXTENDED_DATA` (`95`). Every message retains its `recipient_channel` field; normal data and extended data (including `stderr` type `1`) share the stream direction so sender write order is preserved. |
| Future reliable one-way channel | A unidirectional QUIC stream initiated by the data sender; requires an explicit sender-authorization and readiness rule whenever the data sender did not initiate `CHANNEL_OPEN`. Disabled (`initial_max_streams_uni = 0`) in the base profile. |
| Future unreliable datagram channel | Exactly one complete `CHANNEL_DATA` (`94`) message per [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html#section-3) `DATAGRAM` frame, omitting the outer stream record length. Reliable opening, requests and close stay on stream `0`; no channel data stream or association marker exists. |

### Why share the wire codecs while adding explicit binding rules

A dual-transport implementation can reuse reviewed SSH parsers, channel management and authorization checks. In Tatami, candidates include the borrowed [`tatami_ssh_wire::channel`](../crates/tatami_ssh_wire/src/channel.rs) codecs, their tests and parts of the portable [`ConnectionEngine`](../crates/tatami_ssh_connection/src/engine.rs). This can reduce refactoring, but does not establish a security improvement or require other implementations to adopt Tatami's architecture. Review the binding and all assumptions about a single message order. Keeping `recipient_channel` on data records costs four octets per data message (`9`-octet `DATA` header, `13`-octet `EXTENDED_DATA` header), in exchange for uniform wire codecs, self-identifying `DATAGRAM` frames, and an explicit cross-check against stream misrouting.

Because controls (`90`–`92`, `96`–`100`, plus `93` in the baseline) and data (`94`, `95`) travel on different QUIC streams in this experiment, the QUIC binding adds four processing rules that do **not** exist on a single ordered TCP byte stream:

1. **Explicit stream-to-channel association** via the opener's first empty `CHANNEL_DATA` record (never stream creation order or an ID formula).
2. **Per-stream message restriction:** `94` and `95` are rejected on stream `0`; `90`–`93` and `96`–`100` are rejected on channel data streams.
3. **Cross-stream ordering buffer** in the QUIC binding so early `EOF`, `exit-status` or `CLOSE` on stream `0` does not discard or reject in-flight bytes still arriving on the channel's data stream.
4. **Fair connection-credit scheduling** so bulk channel data streams cannot starve stream `0`.

### Why put management on stream 0?

A client sends `cancel-tcpip-forward` with `want_reply = true`. [RFC 4254 §7.1](https://www.rfc-editor.org/rfc/rfc4254.html#section-7.1) allows opens to arrive until the reply. The server orders its last eligible `CHANNEL_OPEN` for `forwarded-tcpip` **before** `SSH_MSG_REQUEST_SUCCESS` on the server-to-client half of stream `0`. The client checks the open under the still-active forwarding authorization before applying cancellation, even if it dispatches the channel work asynchronously. This needs no extra wire fence. Without a requested reply there is no such boundary.

This motivates keeping opens with global replies. Keeping all other controls there is a separate choice: one dispatch path can operate when a particular data stream has exhausted its own credit. [RFC 4254 §4](https://www.rfc-editor.org/rfc/rfc4254.html#section-4) preserves global reply order and reply order within a channel, not across distinct channels. One order per direction lets implementers reuse TCP parsing, authorization and request tracking, reducing the amount of security-critical code that needs to change. Loss can delay unrelated controls in that direction. Execution need not be serial, and opposite-direction operations can race. Start requests, data and termination still need the synchronization in [§4](#4-cross-stream-ordering-and-failure-matrix-for-11b).

For comparison, keep opens and global operations on stream `0` but carry other controls on the channel's own bidirectional stream (see the [earlier placement analysis](tatami-ssh-design-state-checkpoint.md#32-opening-placement-remains-a-real-design-fork)). This could reduce synchronization at the cost of delaying management behind that channel's data.

## 2. Reliable stream association rule

1. **Prerequisites.** No channel stream may be opened before `SSH_MSG_USERAUTH_SUCCESS` is processed ([`quic-bootstrap.md` §6](quic-bootstrap.md#6-beyond-service-acceptance)). Channel admission happens on stream `0` via `CHANNEL_OPEN` and `CHANNEL_OPEN_CONFIRMATION`. QUIC stream credit (`MAX_STREAMS`) never authorizes an SSH channel or command.
2. **Prompt opener initiation.** Once the **SSH channel opener** (client or server) receives `CHANNEL_OPEN_CONFIRMATION`, it promptly opens a fresh bidirectional QUIC stream as QUIC stream credit permits, even when it has zero application stdin/input bytes to send. Because confirmation already completed on stream `0`, the acceptor has already allocated its local channel number and the opener knows it, so association adds zero extra round trips after confirmation.
3. **Association marker.** The first complete record written by the opener on that bidirectional stream MUST be an empty `SSH_MSG_CHANNEL_DATA` (`data` length `0`) naming the **acceptor's** channel number (`recipient_channel`).
4. **Acceptor validation and one-time binding.** On reading the first record of an unassociated peer-initiated bidirectional stream (other than stream `0`), the acceptor MUST verify that:
   - the record is a syntactically valid empty `SSH_MSG_CHANNEL_DATA` (`data.is_empty()`);
   - `recipient_channel` names a live local channel in the *accepted, awaiting stream association* state;
   - the channel's negotiated type uses a reliable bidirectional data stream; and
   - the QUIC stream initiator matches the SSH peer that sent `CHANNEL_OPEN` for that channel.
   On success, both directions of that QUIC stream are immutably bound to the `(local_number, peer_number, ChannelHandle)` tuple. No reciprocal marker, confirmation message, new SSH message number or non-SSH stream preamble is sent. All subsequent records in each direction MUST carry `94` (`DATA`) or `95` (`EXTENDED_DATA`) addressed to that direction's `recipient_channel`. Connection migration and QUIC 1-RTT key updates leave the binding unchanged ([W-53](decisions.md#w-53--connection-identity-and-mobility-9d3)).
5. **Zero SSH window cost and engine boundary.** Position alone gives the first record its association meaning. It consumes QUIC stream/connection byte credit (`13` stream octets with the `4`-octet record length), produces zero application events and, in the dual-window baseline, is permitted even at zero SSH credit and debits no SSH window bytes. An empty `CHANNEL_DATA` arriving *after* association is an ordinary zero-length data message (never rebinding the stream). In [`ConnectionEngine::write_data`](../crates/tatami_ssh_connection/src/engine.rs), an empty application write remains a deliberate no-op (`Ok(0)`, zero wire messages); the planned Round 11B binding would generate and consume the association marker directly via `tatami_ssh_wire::channel::ChannelData` before ordinary data dispatch. The marker must never occupy an engine receive slot or surface as stdin, stdout or `EOF`.

## 3. Verified byte examples and independent bounds

Client opens local channel `7` (`0x00000007`) on stream `0`; server confirms on stream `0` with `recipient_channel = 7` and `sender_channel = 23` (`0x00000017`). Client then opens its next available bidirectional QUIC stream — `4` in this example (stream `0` is control; `4` is incidental and never computed from `7` or `23`). For the first reliable experiment, each message on a reliable channel stream reuses [§3 of `quic-bootstrap.md`](quic-bootstrap.md#3-record-boundary-and-identification)'s four-octet big-endian record length prefix (`uint32 L` excluding the prefix itself; provisional under AQ-018).

| Direction and meaning | Hexadecimal octets |
|---|---|
| Client → server on stream `4`, association marker for `23` (`13` octets) | `00 00 00 09  5e 00 00 00 17 00 00 00 00` |
| Server → client on stream `4`, stdout `"hi"` for `7` (`15` octets) | `00 00 00 0b  5e 00 00 00 07 00 00 00 02 68 69` |
| Server → client on stream `4`, stderr `"!"` for `7` (`18` octets) | `00 00 00 0e  5f 00 00 00 07 00 00 00 01 00 00 00 01 21` |
| Future RFC 9221 `DATAGRAM` payload, recipient `23`, data `00 ff` (`11` octets) | `5e 00 00 00 17 00 00 00 02 00 ff` |

### Layer breakdown

- **Enclosing stream record envelope (reliable streams only, provisional AQ-018):** leading `4`-octet `uint32` length (`00 00 00 09`, `00 00 00 0b`, `00 00 00 0e`). Absent in RFC 9221 `DATAGRAM` frames, whose frame boundary already delimits one message.
- **SSH channel message header:** `1`-octet message number (`0x5e` = `94` `CHANNEL_DATA`; `0x5f` = `95` `CHANNEL_EXTENDED_DATA`), `4`-octet `recipient_channel` (`0x17` or `0x07`), and for `95` the `4`-octet `data_type_code` (`0x01` = `SSH_EXTENDED_DATA_STDERR`).
- **SSH `string` field ([RFC 4251 §5](https://www.rfc-editor.org/rfc/rfc4251.html#section-5)):** `4`-octet byte count (`0`, `2`, `1`, `2`) followed by those exact payload bytes (`""`, `"hi"`, `"!"`, `00 ff`).

### Maximum packet size (AQ-029)

[Draft §8.3.1](ssh-over-quic-draft-00.md#831-maximum-packet-size) explicitly interprets the [RFC 4254 §§5.1–5.2](https://www.rfc-editor.org/rfc/rfc4254.html#section-5.1) maximum `M` as a bound on the data octets `N`, not the encoded length `L`. `OPEN` sets the limit towards the opener; `OPEN_CONFIRMATION` sets it towards the confirmer. Both reliable credit experiments retain these limits. Count the string length in `H`, not `N`:

| Quantity (octets) | `DATA` | `EXTENDED_DATA` |
|---|---:|---:|
| Fixed header `H` | 9 | 13 |
| Message `L = H + N` at `N = 32,768` | 32,777 | 32,781 |
| Reliable record `4 + L` | 32,781 | 32,785 |
| Largest `N` for a 32,768-octet encoded message budget with ample credit and `M` | 32,759 | 32,755 |

Check the prefix against the channel record limit first, not the control ceiling. Read only the fixed header for the indicated type, then check recipient, phase, `N ≤ M`, SSH credit where applicable, `L = H + N` and local capacity before collecting data. Use checked arithmetic and conversions. The [wire tests](../crates/tatami_ssh_wire/src/channel.rs) check the four byte examples, these lengths and incremental reception with split and coalesced records. Repeat against the mapped decoder in 11B; no single read, frame or initial QUIC credit grant need hold an entire record.

Reliable stream bytes may span packets and be repacketized after loss. Per-path packetization and DPLPMTUD belong below SSH ([RFC 9000 §14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14), [RFC 8899 §6.3](https://www.rfc-editor.org/rfc/rfc8899.html#section-6.3)). A smaller path changes neither advertised `M`. Only the [future unreliable carrier](#6-future-extensions-rfc-9221-datagram-and-one-way-channels) additionally requires a complete message to fit in one `DATAGRAM` frame on the current path.

## 4. Cross-stream ordering and failure matrix (for 11B)

QUIC orders bytes only within one direction of one stream ([RFC 9000 §2.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.2)). Packets carrying stream `0` can arrive ahead of retransmitted packets carrying the final output chunk on stream `4`:

```mermaid
sequenceDiagram
    participant S as Server
    participant C as Client
    Note over C,S: Channel (C:7, S:23) associated on stream 4
    S->>C: Stream 4 — DATA("hi") [lost in first UDP packet, retransmitted]
    S->>C: Stream 0 — REQUEST(7, "exit-status", 0), EOF(7), CLOSE(7)
    Note over C: Stream 0 arrives first! Record exit=0, peer_eof_ctrl, peer_close_ctrl
    Note over C: Keep stream 0 moving for other channels; wait for stream 4 FIN
    S->>C: Stream 4 — retransmitted DATA("hi") + QUIC FIN at record boundary
    Note over C: Deliver "hi" -> drain -> apply PeerEof -> send reciprocal CLOSE(23) -> retire
```

### Per-step binding state trace for the overtaking sequence

| Step | Event observed at client | Stream-4 state | Deferred control state for `(C:7, S:23)` | Action on shared `ConnectionEngine` |
|---|---|---|---|---|
| 1 | Marker sent on stream `4` after `OPEN_CONFIRMATION` | `Associated`, `rx_fin = false` | None | `Established` already active |
| 2 | Stream `0` delivers `REQUEST("exit-status", 0)` | `Associated`, `rx_fin = false` | `exit = Status(0)` | `handle_request` records `ProcessExit::Status(0)` (never implies output ended) |
| 3 | Stream `0` delivers `EOF(7)` then `CLOSE(7)` before stream-4 retransmit | `Associated`, `rx_fin = false` | `eof_seen = true`, `close_seen = true` (bounded drain deadline armed) | **Deferred:** do not call `handle_eof` or `handle_close` yet, or later stream-4 `DATA("hi")` would be rejected as `DataAfterEof` / `UnknownRecipient` |
| 4 | Stream `4` delivers complete `DATA("hi")` record and clean QUIC `FIN` at record boundary | `Associated`, `rx_fin = true`, partial bytes = `0` | Drain ready | Call `handle_data("hi")`, then `handle_eof`, then `handle_close` (queuing reciprocal `CLOSE(23)` once); application reads `"hi"`, `ProcessExit(0)`, `PeerEof` and `Closed` in order |

### Ordering and error cases to test in Round 11B

| Observation | Required behavior / 11B experiment rule |
|---|---|
| `OPEN` confirmed on stream `0`, opener's QUIC stream credit delayed, server already has output | Distinguish `AcceptedAwaitingStream` from `Associated` in the binding. Server queues bounded initial output (or backpressures the producer) under a finite association deadline until the opener's marker arrives; client opens the stream as soon as `MAX_STREAMS` arrives without needing stdin. Bound unassociated streams and pending channels independently. |
| Stream `0` request arrives before stream-4 marker, or data arrives before `exec`/`shell`/`subsystem` | Never stall the stream-0 parser waiting for another stream. Keep per-channel request reply FIFO on stream `0`. Gate data exposure and execution on authorization and operation state: `exec`/`shell`/`subsystem` start the workload once; `window-change` and `signal` require a started session; `exit-status`/`exit-signal` record termination metadata independently; apply [forwarding decisions in stream order](#why-put-management-on-stream-0) even if workers finish out of order (AQ-027). |
| Marker split across `STREAM` reads or coalesced with the first `DATA`/`EXTENDED_DATA` | Decode the 13-octet marker incrementally, bind once, and immediately decode coalesced `94`/`95` records in order. Test wrong `recipient_channel`, wrong stream initiator or unidirectional stream, non-empty first `DATA`, unknown/pending/cancelled/retired channel numbers, second marker attempting duplicate association for an already-associated channel, EOF mid-record (truncation) and `RESET_STREAM`. Treat structural/control-invariant violations on stream `0` or bogus markers for non-existent/already-bound channels as connection-fatal protocol errors unless a narrow race (e.g. stream reset of a locally cancelled channel) is explicitly channel-local. |
| `CHANNEL_EOF` on stream `0` precedes final stream-4 output, or stream-4 `FIN` arrives before `CHANNEL_EOF` | Track `stream0_eof` and `data_stream_fin_at_boundary` separately per direction. Orderly SSH `EOF` requires **both** explicit `CHANNEL_EOF` on stream `0` and clean QUIC `FIN` at a complete record boundary on the data stream, delivering all queued bytes before exposing `EOF`. `FIN` alone without `CHANNEL_EOF` (when not closing) is an incomplete half-close, not a synthetic `CHANNEL_EOF`. Reverse-direction data and stream-0 control requests remain legal after one direction reaches `EOF`. |
| Early `exit-status`/`exit-signal` or early `CHANNEL_CLOSE` on stream `0` | Store `ProcessExit` separately from request replies and data `EOF`; never synthesize `Status(0)` when absent. Defer detaching the data-stream mapping and calling `ConnectionEngine::handle_close` until the data stream reaches clean `FIN` (or an abortive reset / bounded drain deadline), while continuing to service unrelated channels and stream `0`. |
| `CLOSE` without `EOF`, simultaneous `CLOSE`, or cancellation before association | RFC 4254 §5.3 permits `CLOSE` without prior `EOF`. On sending `CLOSE`, finish the local data-stream send half after any already-accepted data records (or never open one if unassociated) and send `CHANNEL_CLOSE` once; never require both peers to wait for the other to `FIN` first. Bound post-`CLOSE` draining; reject or discard any late association for a closed/cancelled channel without reviving it. |
| `RESET_STREAM`, `STOP_SENDING`, control-stream failure or QUIC connection loss | Map `RESET_STREAM` / `STOP_SENDING` / mid-record `FIN` on a data stream to an explicit channel-direction abort or truncation error — never a clean `EOF`. Any failure, `FIN`, `RESET_STREAM` or `STOP_SENDING` on control stream `0`, or QUIC connection loss, terminates the entire SSH session (`TransportLost`). Verified path migration does not. |

On outbound send, all accepted data records for a direction MUST be queued onto that channel's reliable data stream before sending QUIC `FIN` on that stream and `CHANNEL_EOF` on stream `0`. In Round 11B's delayed-`EOF` test, force the final output record to block on additional QUIC stream/connection credit while `EOF`/`CLOSE` are already queued, verifying complete delivery and testing the symmetric two-way case without deadlock. If any future request requires an exact byte-offset synchronization point inside a data stream, require a concrete failing trace and compare per-stream control placement before adding wire offsets or extra acknowledgements.

## 5. Flow control and fair scheduling

**One rule per binding version.** These are explicitly selected experimental fixtures, not two default interoperable modes. Never infer a rule from a numeric window or from seeing or not seeing an adjustment. The [draft candidate](ssh-over-quic-draft-00.md#85-flow-control-scheduling-future-carriers-and-prior-proposals) needs implementation evidence and maintainer review before adoption. Neither fixture changes SSH/TCP or defines credit for unreliable channels.

| Reliable-channel decision | 11B.1 comparison baseline | 11B.2 preferred candidate to evaluate |
|---|---|---|
| Byte credit for sending and receiving | Enforce SSH windows ([payload-byte accounting](channel-matrix.md#2-window-debit-unit-audit)) **and** QUIC credit. | Use QUIC stream and connection credit only. No SSH window debit or replenishment. |
| `initial window size` in `OPEN` and `OPEN_CONFIRMATION` | Advertise and enforce directional SSH credit. | Keep both RFC 4254 fields. Send zero to expose unintended reliance on positive credit. Ignore received values, including nonzero ones. |
| `CHANNEL_WINDOW_ADJUST` (`93`) | Send on stream `0` after consumption or discard; check `uint32` overflow on receipt. | Never send. Ignore an otherwise valid adjustment on stream `0` for an established channel. No arithmetic, overflow check, credit change, writer wakeup, mode switch or reply. |
| Other limits | Enforce SSH `maximum packet size`, record limits, QUIC `MAX_STREAM_DATA`/`MAX_DATA`, stream count (`MAX_STREAMS`) and bounded application queues. | Same limits. QUIC credit is necessary but not sufficient for a write. |

Validate framing, message length, placement, phase and recipient **before** ignoring an adjustment. Apply ordinary error handling to invalid input. Bounded diagnostic counters may record ignored messages. Following [RFC 9413](https://www.rfc-editor.org/rfc/rfc9413.html), specify the exception narrowly and investigate whether it masks sender mistakes. A profile error for a prohibited adjustment is an alternative to review, not a runtime choice. [RFC 8308 §3.3](https://www.rfc-editor.org/rfc/rfc8308.html#section-3.3) also ignores initial values and adjustments, but does not prohibit sending adjustments and allows only one simultaneous channel. Do not advertise `no-flow-control` here.

**Shared capacity.** A gap on one data stream does not by itself block another stream. Loss of a packet carrying stream `0` data can delay unrelated controls in that direction. A packet can carry bytes from multiple streams, and losing it can affect each. All share congestion control and connection credit. Reserve send and receive capacity and fair scheduling for stream `0`; isolation is not a guarantee of progress when connection credit is exhausted.

**Engine dispatch staging for 11B.** `ConnectionEngine` currently exposes a single outgoing FIFO (`peek_outgoing` / `encode_outgoing` / `pop_outgoing`). On TCP all packets share one byte stream, so a single FIFO is natural. On QUIC, if stream `4` has `0` QUIC `MAX_STREAM_DATA` credit while stream `0` and stream `8` have credit, waiting forever on a stream-4 `Data` record at the head of a single FIFO would strand stream `0` and stream `8`. Round 11B.0 will evaluate bounded per-stream outgoing staging (or fair per-carrier cursors) that preserves per-direction order, stable short-write retries, data-before-`EOF`/`CLOSE` dependencies, and byte accounting until the QUIC stream accepts the bytes, without complicating TCP's single-FIFO path.

### Evidence before adoption

In 10B and 10C, retain TCP's RFC 4254 windows and OpenSSH accounting. Track reusable parsers, state, policy checks and tests, and record assumptions about ordered delivery and SSH credit. Keep QUIC types out of the portable engine. Neither a large fixed SSH window nor suppressing outbound adjustments while debiting an internal SSH window tests the candidate.

Run the **same deterministic workloads** in 11B.1 and 11B.2. For each, check queue high-water marks against byte and message limits, exact ordered delivery without duplication, control progress and bounded drain on close. These are test plans, not observations.

| Controlled condition | Evidence to record |
|---|---|
| Delay a byte range on stream `0`, keeping data streams healthy. Exhaust the baseline SSH window with the next adjustment queued behind the gap. | With adequate QUIC credit and local capacity, measure whether candidate data continues while baseline data waits. Release the gap and verify recovery and ordered controls. |
| Stall one data stream, then separately exhaust connection credit, lose a packet carrying several streams and slow the application consumer. | Distinguish per-stream blocking, shared credit, loss recovery and local backpressure. Check unrelated traffic where credit permits. A blocked writer must stay blocked until actual QUIC credit **and** local capacity permit progress. |
| Vary both initial fields between zero and nonzero. Inject repeated valid adjustments including `2^32 − 1` for an established channel. | In the candidate, verify zero on send, no effect on receipt, no overflow path or wakeup, and no outgoing adjustment after reading or discarding. Verify packet limits independently. Check whether ignoring hides a faulty sender. |
| Inject malformed record and message lengths, an unknown or pending recipient, and an adjustment on a data stream. | Verify ordinary errors, not ignored adjustments. Compare a separately specified profile-error alternative before choosing the receiver rule. |

In 11C measure control latency, channel establishment time, bulk throughput and interactive response under loss. Model forwarding cancellation with and without a requested reply, delayed workers and in-flight opens in memory before live forwarding in 16. If practical, compare the alternative with opens and global operations still on stream `0` but other controls per channel. Report measured variants separately from design analysis.

## 6. Future extensions: RFC 9221 DATAGRAM and one-way channels

- **Unreliable datagram channels ([RFC 9221 §§3–5](https://www.rfc-editor.org/rfc/rfc9221.html#section-3)).** QUIC `DATAGRAM` frames belong to the connection as a whole and carry no stream ID. Each `DATAGRAM` frame's payload is **one complete `SSH_MSG_CHANNEL_DATA` (`94`)** (`byte 94 || uint32 recipient_channel || string data`, `9 + N` octets, no outer 4-byte stream record length), preserving exact datagram boundaries including zero-length payloads (`9` octets). Stream coalescing or partial writes MUST NOT be used. Reliable opening (`90`–`92`), configuration requests and `EOF`/`CLOSE` (`96`–`97`) remain on stream `0`.
  - Requires negotiated QUIC `max_datagram_frame_size` in the sending direction plus explicit SSH channel-type and local-policy agreement; an existing reliable channel never switches to lossy delivery. No channel type name or code point is assigned here.
  - Because `ChannelHandle` generations do not appear on the wire and late UDP datagrams can arrive reordered after close, endpoints using datagram channels SHOULD allocate **monotonic, non-reused local channel numbers** for the life of the connection (matching `OpeningEngine`'s existing monotonic `u32` counter and refusing opens on exhaustion rather than wrapping). Unknown, unconfirmed, wrong-direction, oversize or closed-channel datagrams are dropped without reviving state. Note the confirmation race: when the acceptor sends `OPEN_CONFIRMATION` on stream `0` and immediately sends a reverse `DATAGRAM`, that `DATAGRAM` can arrive before stream `0`'s confirmation; the opener drops premature datagrams (or bounds a tiny authenticated staging slot only if justified), avoiding a second context ID unless evidence shows a need.
  - `EOF` or `CLOSE` on stream `0` cuts off receiver admission immediately; unlike reliable streams, there is no `FIN` or delivery guarantee for earlier datagrams in flight. Size sends against the peer's `max_datagram_frame_size`, QUIC header overhead, current path MTU (re-evaluated after migration) and the `9`-octet `CHANNEL_DATA` header, rejecting oversize datagrams rather than fragmenting them into stream writes. Bound receiver queues, protect stream `0` under congestion, permit drops under pressure, and evaluate whether any SSH window counter applies to lossy datagrams separately.
- **Reliable one-way channels.** If a future workload needs unidirectional QUIC streams, specify which SSH role may initiate them, require an explicit association header naming `recipient_channel`, and define readiness when the data sender is the `CHANNEL_OPEN` acceptor. Keep unidirectional streams disabled until a concrete consumer exists.

## 7. Comparison with prior proposals

| Proposal | Transport and channel model | Tradeoffs relative to Tatami's experiment |
|---|---|---|
| [draft-bider-ssh-quic-05 §§6.8–6.9](https://datatracker.ietf.org/doc/html/draft-bider-ssh-quic-05#section-6.8) | Opens each channel on its own stream. Its [channel formats](https://www.ietf.org/archive/id/draft-bider-ssh-quic-05.html#section-6.8) remove SSH window flow control, initial window fields and stream-implied channel numbers, retaining maximum packet size. QUIC stream closure replaces `CHANNEL_CLOSE`. | Per-stream control avoids cross-stream `EOF`/`CLOSE`-vs-data races and stream-0 head-of-line delay among unrelated channels, at the cost of bespoke non-TLS outer framing, cross-stream races with global requests (such as `cancel-tcpip-forward` vs in-flight `forwarded-tcpip` `OPEN`s, AQ-027), and stream-specific message codecs. |
| [draft-michel-ssh3-00](https://datatracker.ietf.org/doc/html/draft-michel-ssh3-00) | Builds remote sessions over **HTTP/3** extended `CONNECT`, URLs, HTTP headers/auth and HTTP/3 streams/datagrams rather than RFC 4252/4254 wire messages. | Leverages HTTP/3 ecosystems and proxies, but replaces the SSH wire protocol, `known_hosts` raw-key continuity and RFC 4254 codecs; outside Tatami's goal of genuine SSH semantics over direct QUIC ([W-52](decisions.md#w-52--quic-binding-boundary-9d3)). |
| **Tatami 10A.4 candidate** | Direct QUIC v1 + TLS 1.3; reuses unmodified RFC 4254 message codecs (`tatami_ssh_wire::channel`); retains channel numbers and initial window fields, keeps controls (`90`–`92`, `96`–`100`, plus `93` in the baseline) ordered per direction with globals on stream `0` and puts `94`/`95` after an empty `CHANNEL_DATA` marker on one bidirectional stream per channel. | Zero HTTP/3 dependency, identical codecs across TCP and QUIC, and natural ordering between global forwarding state and `CHANNEL_OPEN` on stream `0`. Costs `4` recipient bytes per data message, stream-0 control head-of-line coupling, and an explicit per-channel deferred-control layer for `EOF`/`CLOSE` vs data stream `FIN` — all targeted for measurement in Round 11B. |
