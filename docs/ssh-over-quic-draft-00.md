# SSH over QUIC: Design and Implementation Experience from Tatami

## 1. Abstract

The Secure Shell (SSH) protocols defined in [RFC4251], [RFC4252], [RFC4253], and [RFC4254] were designed around a reliable, ordered byte-stream transport, conventionally TCP. QUIC [RFC9000] provides a secure, multiplexed transport with independent streams, connection migration, and other properties that are potentially useful for long-lived interactive SSH sessions.

This document describes Tatami, an implementation and architectural exploration of binding SSH to QUIC. The goal is to investigate how the externally meaningful semantics of SSH can be retained while replacing transport mechanisms that are naturally supplied by QUIC. Particular attention is given to SSH authentication, server identity, SSH channel semantics, QUIC stream multiplexing, connection migration, and the relationship between SSH and QUIC security mechanisms.

Tatami is intended to provide genuine SSH interoperability over conventional TCP while exploring QUIC as an alternative transport binding. The work is implementation-driven: protocol choices are evaluated through implementation and interoperability experience rather than assuming that an existing SSH-over-QUIC design is necessarily the appropriate architecture.

This document is informational. It describes the Tatami approach, implementation experience, design rationale, and lessons learned. It does not propose HTTP/3 as an SSH transport and does not require HTTP/3.

## 2. Introduction

SSH is widely used for interactive login, remote command execution, forwarding, file transfer, and other secure remote-access applications. The SSH architecture separates the application-level Connection Protocol from the underlying transport and authentication mechanisms, but the standardized transport protocol defined by [RFC4253] assumes a reliable, ordered byte stream.

QUIC [RFC9000] provides a different transport model. In addition to reliable delivery, QUIC provides independently flow-controlled streams, connection-level flow control, connection identifiers, path validation, connection migration, and integration with TLS 1.3 [RFC9001]. These properties are potentially valuable for SSH, particularly for multiplexed connections and long-lived interactive sessions that move between network paths.

Tatami-rs is an implementation project intended to explore this design space.

The central design question is not whether SSH packets can simply be placed inside QUIC. Rather, it is:

> How can the semantics of SSH be preserved while making appropriate use of the transport mechanisms that QUIC already provides?

This distinction is important. Some mechanisms in the SSH transport protocol exist because SSH was originally designed to operate over a TCP byte stream. QUIC provides mechanisms with different properties and semantics, and duplicating those mechanisms merely to preserve the historical SSH wire representation may unnecessarily discard the benefits of QUIC.

Tatami therefore investigates a QUIC-native binding in which SSH semantics remain visible at the application protocol boundary while suitable transport functions are provided directly by QUIC.

The project also maintains a conventional SSH-over-TCP implementation. TCP mode is intended to remain ordinary SSH rather than becoming a compatibility layer for the QUIC design. In particular, a long-term goal is interoperability between Tatami's TCP implementation and unmodified conventional SSH implementations.

The work is deliberately implementation-driven. Some aspects of the binding are straightforward mappings of existing SSH semantics onto QUIC. Other aspects require new protocol definitions or careful analysis because SSH and QUIC have different notions of connection establishment, cryptographic state, flow control, stream termination, and channel multiplexing.

This document records the design as it develops and the experience obtained from implementing and testing it. Where the design remains unresolved, that fact is stated explicitly rather than presenting a provisional implementation choice as a settled protocol requirement.

### 2.1. Scope

The primary scope of this work is:

* SSH over QUIC using QUIC and TLS 1.3 as the underlying secure transport;
* preservation of SSH user authentication semantics, including the use of existing SSH public-key authentication where practical;
* preservation of SSH Connection Protocol semantics where they remain meaningful;
* use of QUIC's native multiplexing and flow-control mechanisms where appropriate;
* investigation of QUIC connection migration and NAT rebinding for long-lived SSH sessions;
* interoperability and implementation experience;
* comparison with previous SSH-over-QUIC work.

The work also considers how SSH transport-layer concepts such as the exchange hash, session identifier, key exchange, rekeying, and `SSH_MSG_NEWKEYS` relate to a QUIC/TLS transport.

### 2.2. Non-Goals

The following are not goals of the Tatami project:

* replacing SSH with a new SSH-like remote-access protocol;
* defining SSH over HTTP/3;
* requiring HTTP/3 or an HTTP intermediary;
* introducing a new user authentication system unrelated to SSH;
* defining application-level session resurrection after a QUIC connection has actually terminated;
* reproducing every TCP-era SSH transport mechanism inside QUIC solely for byte-for-byte compatibility;
* asserting that the Tatami wire protocol is necessarily the protocol that should ultimately be standardized by the IETF.

The last point is particularly important. The purpose of this document is to record an implementation and architectural exploration and to make its results available to future protocol work.

## 3. Goals and Design Principles

Tatami follows several principles throughout the design.

### 3.1. SSH remains SSH

QUIC is treated as an alternate transport binding for SSH rather than as the foundation of a new remote-access protocol.

The SSH concepts that remain externally meaningful should therefore retain their semantics. In particular, the design seeks to preserve the distinction between:

* server identity and trust; and
* user authentication.

Existing SSH mechanisms such as `known_hosts` and `authorized_keys` are important reference points for this goal.

### 3.2. Use QUIC where QUIC provides the appropriate mechanism

The binding should make use of QUIC's native properties rather than treating QUIC as merely an encrypted replacement for TCP.

In particular, the design investigates:

* QUIC native streams for SSH channel multiplexing;
* QUIC stream and connection flow control;
* QUIC connection identifiers and connection migration;
* TLS 1.3 as the cryptographic foundation of QUIC;
* TLS exporter mechanisms where an SSH-specific cryptographic binding is required.

The guiding principle is:

> Preserve SSH's externally meaningful semantics; replace underlying transport mechanisms with native QUIC mechanisms where QUIC provides an appropriate equivalent.

This principle is inspired in part by the architectural transition from HTTP/2 to HTTP/3, but Tatami operates directly over QUIC v1 without HTTP/3 and does not depend upon or attempt to reproduce HTTP/3's wire framing. Where SSH channel and request semantics are retained, reusing [RFC 4254](https://www.rfc-editor.org/rfc/rfc4254.html#section-5) message encodings lets both TCP and QUIC share one syntactic decoder while omitting the RFC 4253 TCP binary packet envelope on QUIC.

### 3.3. Minimize new cryptographic mechanisms

The design prefers established mechanisms defined by SSH, TLS, and QUIC specifications over a parallel cryptographic protocol.

QUIC already uses TLS 1.3 [RFC9001]. Consequently, the design investigates which functions traditionally performed by SSH key exchange and packet protection can be supplied by QUIC/TLS, and what SSH-specific binding is still necessary.

### 3.4. Preserve conventional SSH/TCP interoperability

An objective of this binding is to limit the changes needed to add QUIC alongside TCP in an existing SSH implementation. Retaining SSH Connection Protocol message encodings and channel identifiers lets implementors reuse parsers, channel management and authorization checks. Limiting changes to reviewed code can narrow the scope of regression testing and security review. This is a design objective, not a measured security improvement.

Implementors still need to review the new transport binding and every assumption that depends on receiving all SSH messages in one order. This document does not prescribe an internal architecture. A TCP-only peer cannot speak this binding unchanged, and the QUIC rules do not change conventional SSH/TCP behavior.

### 3.5. Treat mobility and session persistence separately

A primary motivation for QUIC is its ability to maintain a connection while the network path changes.

Tatami therefore distinguishes:

* **transport mobility:** maintaining the same QUIC connection across network-path changes; and
* **application/session persistence:** preserving an application workload after the transport connection has actually terminated.

The first is a primary Tatami objective. The second is deliberately outside the initial protocol scope. Existing mechanisms such as terminal multiplexers can provide application persistence independently of SSH transport.

Thus:

> QUIC migration handles mobility; terminal multiplexers handle disconnection.

### 3.6. Implementation experience is part of the result

The Tatami design is expected to evolve as implementation and interoperability testing expose constraints or ambiguities.

A protocol choice documented in this document may therefore be:

* a settled design decision;
* a strong candidate;
* an experimental hypothesis; or
* an open question.

These categories should not be conflated.

## 4. Terminology

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in BCP 14 when, and only when, they appear in all capitals.

The following terminology is used in this document.

**SSH connection**

An SSH protocol connection as defined by the SSH architecture and Connection Protocol. In the conventional SSH transport, an SSH connection is carried over a single reliable byte-stream transport connection.

**SSH channel**

A logical SSH channel as defined by [RFC4254], such as a session channel, forwarding channel, or other channel type.

**QUIC connection**

A QUIC connection as defined by [RFC9000]. A QUIC connection may survive changes to its network path through QUIC connection migration.

**QUIC stream**

A QUIC bidirectional or unidirectional stream belonging to a QUIC connection.

**SSH-over-QUIC binding**

The protocol binding defined or explored by Tatami that carries SSH semantics using a QUIC connection.

**SSH control stream**

Client-initiated bidirectional QUIC stream `0`, dedicated for the lifetime of the connection to bootstrap identification, service selection, user authentication, connection-level SSH messages, global requests/replies, and — in the candidate split channel profile (Section 8) — channel opening, requests and replies, directional `EOF` and `CLOSE`. The comparison baseline also sends window adjustments here (Section 8.5).

**SSH channel data stream**

A dedicated QUIC stream associated with an accepted SSH channel to carry `SSH_MSG_CHANNEL_DATA` and `SSH_MSG_CHANNEL_EXTENDED_DATA` after an initial empty `SSH_MSG_CHANNEL_DATA` association record from the channel opener (Section 8.2).

**Session binding**

The cryptographic or protocol association that identifies the SSH session established over a particular QUIC/TLS connection and provides the context required by SSH operations such as user authentication.

**Connection migration**

Continuation of the same QUIC connection after a change in the client's or server's network path, as defined by [RFC9000].

**NAT rebinding**

A change in the network-layer address and/or UDP source port observed for a QUIC endpoint while the underlying QUIC connection remains established.

**Resumption**

Establishment of a new QUIC connection using TLS resumption state. Resumption is distinct from QUIC connection migration and does not, by itself, imply continuation of an existing SSH connection.

## 5. Relationship to SSH and QUIC

Tatami is based on the observation that SSH and QUIC provide overlapping but non-identical protocol functions.

The conventional SSH stack can be represented approximately as:

```text
SSH Connection Protocol
        │
SSH Authentication Protocol
        │
SSH Transport Protocol
        │
TCP
```

The Tatami QUIC architecture instead investigates:

```text
SSH Connection Protocol
        │
SSH Authentication Protocol
        │
SSH/QUIC binding
        │
QUIC
        │
TLS 1.3
        │
UDP/IP
```

The important difference is that the SSH transport layer is not assumed to retain every mechanism defined for the TCP binding.

[RFC4253] combines several functions in one protocol layer, including:

* identification exchange;
* algorithm negotiation;
* key exchange;
* server host-key authentication;
* derivation of transport encryption and integrity keys;
* packet framing;
* rekeying; and
* transport-level error handling.

QUIC and TLS already provide mechanisms corresponding to some of these functions. The Tatami design therefore analyzes each SSH transport function separately rather than assuming that the entire RFC 4253 transport protocol should simply be encapsulated within QUIC.

This produces three broad categories.

### 5.1. SSH semantics retained

Some SSH semantics remain useful regardless of the underlying transport:

| Semantic area | Retained SSH behavior | Portable status and open QUIC binding questions |
|---|---|---|
| User authentication ([RFC 4252](https://www.rfc-editor.org/rfc/rfc4252.html)) | `publickey` queries and signatures over an opaque session identifier; explicit principal and key policy. | Tested on TCP against OpenSSH; QUIC awaits independent review of the session-binding construction (§5.3, P-04). |
| Service selection ([RFC 4253 §10](https://www.rfc-editor.org/rfc/rfc4253.html#section-10)) | `SERVICE_REQUEST` / `SERVICE_ACCEPT` (`ssh-userauth`). | Tested on TCP; proposed for QUIC stream 0 (§7.3), blocked at the P-04 stop. |
| Channel opening and numbering ([RFC 4254 §5.1](https://www.rfc-editor.org/rfc/rfc4254.html#section-5.1)) | Explicit `OPEN` / `CONFIRMATION` / `FAILURE`, independent local and peer `uint32` namespaces, refusal reason codes. | Tested in memory (`tatami_ssh_connection`); Section 8 proposes `OPEN`/replies on stream `0` and opener-initiated stream association via an empty `CHANNEL_DATA` record (P-01, AQ-026, AQ-028, Round 11B). |
| Channel data, extended data and windows ([RFC 4254 §5.2](https://www.rfc-editor.org/rfc/rfc4254.html#section-5.2)) | Binary `DATA` and `EXTENDED_DATA` (`stderr`) share directional order and packet limits. | The [portable engine](channel-matrix.md) tests SSH payload-byte debit (`data.len()`, not EID 3878's `4 + N`) in memory. Section 8.5 compares that window plus QUIC credit (11B.1 baseline) with QUIC-only byte credit (11B.2 preferred candidate, untested). Retaining fields (P-07) does not settle credit or packetization (AQ-016, AQ-029). |
| Channel requests and process exit ([RFC 4254 §§5.4, 6.5, 6.10](https://www.rfc-editor.org/rfc/rfc4254.html#section-5.4)) | Per-channel FIFO `SUCCESS` / `FAILURE` replies when `want_reply` is true; explicit `exec`, `exit-status` and `exit-signal` without exit synthesis. | Tested in memory (`tatami_ssh_connection`); Section 8 places requests/replies on stream `0` and specifies cross-stream ordering against data streams (AQ-027, Round 11B). |
| Directional `EOF` and two-way `CLOSE` ([RFC 4254 §5.3](https://www.rfc-editor.org/rfc/rfc4254.html#section-5.3)) | `EOF` ends one data direction while opposite data and control messages continue; two-way `CLOSE` retires the channel. | Tested in memory (`tatami_ssh_connection`); Section 8.4 coordinates stream-`0` `EOF`/`CLOSE` with clean QUIC `FIN` or resets on the channel data stream (§6.6, AQ-017, Round 11B). |
| Global requests and disconnect ([RFC 4254 §4](https://www.rfc-editor.org/rfc/rfc4254.html#section-4), [RFC 4253 §11.1](https://www.rfc-editor.org/rfc/rfc4253.html#section-11.1)) | Connection-wide requests with ordered replies; clean termination reasons. | `DISCONNECT` tested on TCP; global requests share stream `0` ordering with `CHANNEL_OPEN` in Section 8 (P-03, AQ-027). |

Reusing unmodified RFC 4254 message layouts (`90`–`100`) gives implementors one syntactic codec across TCP and QUIC, while the split QUIC carrier adds explicit binding rules for stream association, per-carrier message filtering, cross-stream `EOF`/`CLOSE` deferral and connection-credit scheduling (Section 8).

### 5.2. Functions supplied by QUIC/TLS

Some transport functions are naturally supplied by QUIC and TLS. Examples include:

* authenticated cryptographic transport;
* packet protection;
* reliable delivery;
* stream multiplexing;
* transport flow control;
* connection identifiers;
* path validation; and
* connection migration.

The precise correspondence between these functions and SSH mechanisms is analyzed later rather than assumed to be exact.

#### 5.2.1. Traffic key updates

In SSH over TCP, either endpoint can initiate a new key exchange (Section 9 of [RFC4253]). This exchange replaces the packet protection keys. It does not change the session identifier, which is the exchange hash from the first key exchange.

In the proposed QUIC binding, updates to 1-RTT packet protection keys use the QUIC key update procedure (Section 6 of [RFC9001]). Endpoints do not exchange `SSH_MSG_KEXINIT` or `SSH_MSG_NEWKEYS` on SSH streams to perform such an update. A key phase change does not establish a new SSH session binding, repeat user authentication, or change an open channel. The construction of the initial binding is a separate question (Section 5.3).

The two mechanisms have different security properties. An SSH key re-exchange using ephemeral Diffie–Hellman contributes fresh key agreement material. A QUIC key update derives the next traffic secret from the current one; it does not perform another Diffie–Hellman exchange or reauthenticate the server.

### 5.3. Functions requiring an SSH/QUIC binding

Other functions require an explicit protocol binding because SSH semantics depend on information that is not represented in QUIC alone.

A particularly important example is the SSH session identifier.

In conventional SSH, the session identifier is derived from the initial SSH key exchange and is based on the SSH exchange hash. SSH user authentication signatures incorporate this session identifier.

A QUIC connection does not perform the RFC 4253 key exchange and therefore does not naturally produce the same SSH exchange hash.

Tatami consequently investigates an SSH/QUIC-specific session-binding construction based on the established TLS/QUIC security context. A regular [TLS 1.3 exporter (RFC 8446 §7.5)](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5) with an SSH-specific context is a leading candidate, but the exact construction remains subject to protocol analysis and implementation testing.

The binding must also explicitly account for the SSH identification exchange. The fact that the RFC 4253 exchange hash includes the client and server identification strings means that simply discarding those strings would change an important part of the SSH security model.

The [RPK candidate and public vectors](quic-bootstrap.md#derivation-and-encoding) use ordered SSH strings. Selected ALPN identifies the agreed profile, not an offer. Exact client and server identifications bind application bytes outside the TLS transcript; fixed role order prevents ambiguity. The canonical SSH host blob makes the authenticated raw key explicit in SSH form. Record headers are framing, not identity. Local trust paths and aliases need not agree, and addresses, connection IDs and key phases can change during one session.

The [certificate trials](quic-pkix-experiment.md#which-bytes-belong-in-the-exporter-context) compare repeating the authenticated leaf key for SSH identity continuity with omitting it: the full handshake already commits to the credential through server Finished, and omission avoids requiring an SSH encoding for every TLS key. Neither selects a particular service among names on a shared certificate. Agreement on that service and proof of binding agreement remain open.

An ALPN registration would identify a wire protocol. Exporter-label registration is a separate consideration for purpose separation; a new exporter purpose needs its own label and specification. Experimental identifiers imply neither registration.

The resulting architecture is therefore:

```text
                 QUIC connection
                       │
              ┌────────┴────────┐
              │                 │
       TLS 1.3 security    SSH/QUIC binding
              │                 │
              │          SSH session identity
              │                 │
              └────────┬────────┘
                       │
                SSH authentication
                       │
                 SSH connection
                       │
              ┌────────┴────────┐
              │                 │
          SSH channel       SSH channel
              │                 │
        QUIC stream       QUIC stream
```

This diagram represents the architectural direction under investigation; later sections define which elements are normative and which remain experimental.

## 6. Architectural Model

### 6.1. Overview

The Tatami QUIC architecture consists of an SSH protocol binding operating over a single QUIC connection.

The current architectural model uses QUIC's native stream multiplexing rather than representing the entire SSH connection as one QUIC byte stream.

A strong working hypothesis is:

```text
                     QUIC connection
                           │
          ┌────────────────┼────────────────┐
          │                │                │
   SSH control stream   SSH channel      SSH channel
                        stream A         stream B
          │                │                │
   identification         data             data
   + connection-
   level semantics
```

This architecture is analogous in spirit to the use of dedicated control and application streams in HTTP/3, but it is not intended to reproduce HTTP/3's protocol or wire format.

### 6.2. SSH control stream

Section 7 reserves client-initiated bidirectional stream `0` for the lifetime of the connection. Its ID identifies the role without a type prefix. The bootstrap grammar covers only identification and service selection. The proposed binding keeps user authentication and connection management on this stream and, after authentication, carries global requests and replies and channel management there (Section 8).

**Why a common control stream?** Some operations depend on the order in which a peer observes messages about different objects. Under [RFC 4254 §7.1](https://www.rfc-editor.org/rfc/rfc4254.html#section-7.1), a client cancelling a remote port forwarding can still receive channel opens until it receives the reply. Consider a connection accepted just before cancellation:

```text
Client → server   GLOBAL_REQUEST "cancel-tcpip-forward", want reply = true
Server → client   CHANNEL_OPEN "forwarded-tcpip" (last eligible connection)
Server → client   REQUEST_SUCCESS (cancellation succeeded)
```

The last two messages travel in the same direction on stream `0`. The client must evaluate the open under the forwarding authorization in effect before cancellation, then apply the successful reply. It must preserve that decision order even if it dispatches the work asynchronously. No extra wire marker is needed to identify earlier opens. With no reply requested there is no such observable boundary.

This example motivates placing opens with global replies. Putting **other** channel controls there is a further choice: one dispatch path can continue managing a channel even when that channel's data stream has exhausted its own credit. Stream `0` preserves transmission order **per direction**, not a total order in both directions. [RFC 4254 §4](https://www.rfc-editor.org/rfc/rfc4254.html#section-4) requires ordered replies to global requests and within each channel, but permits replies for distinct channels out of order. Neither serial execution nor FIFO completion across channels is required.

A gap in one data stream does not itself prevent delivery on another stream. Conversely, loss of a packet carrying stream `0` data can delay subsequent management messages for unrelated channels in that direction. All streams share connection credit and congestion control; a lost packet can carry bytes from several streams and affect each. The split still requires synchronization of start requests, data, `EOF`, `FIN`, exit status and `CLOSE` (Section 8.4).

### 6.3. SSH channel streams

The proposed mapping gives each accepted conventional SSH channel one bidirectional QUIC data stream. Channel identity remains independent of the stream ID.

The mapping must nevertheless preserve SSH channel semantics, including:

* channel opening;
* channel numbering;
* initial channel parameters;
* channel data;
* extended data;
* channel requests;
* end-of-file;
* channel close; and
* channel-specific flow-control behavior.

It is not assumed that the SSH/TCP binary packet envelope is copied onto QUIC. Instead, Section 8 proposes reusing the RFC 4254 message encodings directly: stream `0` carries channel lifecycle and request messages (`90`–`92`, `96`–`100`, plus `93` in the comparison baseline), while one dedicated bidirectional data stream per accepted conventional channel carries an initial empty `CHANNEL_DATA` association record followed by `CHANNEL_DATA` (`94`) and `CHANNEL_EXTENDED_DATA` (`95`). See also the [channel protocol matrix](channel-matrix.md) and [QUIC channel mapping record](quic-channel-mapping.md).

### 6.4. Connection-level SSH semantics

Not every SSH message belongs to a particular channel.

The binding therefore needs a separate representation for connection-level SSH semantics, including global requests and their responses.

The control-stream model provides a natural candidate for this purpose.

This separation is important because a QUIC stream associated with one SSH channel should not have to carry unrelated connection-level protocol messages merely because conventional SSH represents all channels on one transport packet stream.

### 6.5. Flow control

SSH [RFC4254] provides per-channel flow control using channel windows and `SSH_MSG_CHANNEL_WINDOW_ADJUST`. QUIC independently provides stream-level and connection-level flow control.

With both mechanisms active, a missing range on stream `0` can delay a window adjustment and stall an otherwise healthy channel data stream. Section 8.5 proposes testing QUIC-only byte flow control against this dual-window baseline. The question is whether removing that dependency improves progress without compromising bounded buffering. Neither design removes the SSH maximum packet size, local backpressure or separate stream-count and channel admission checks (Section 7.4).

### 6.6. Stream termination

SSH defines distinct concepts for channel EOF and channel close. QUIC provides FIN, RESET_STREAM, and STOP_SENDING, which have related but not identical meanings.

Tatami therefore does not assume that:

```text
SSH EOF   == QUIC FIN
SSH CLOSE == QUIC RESET
```

Section 8.4 defines the proposed coordination between stream-`0` `CHANNEL_EOF`/`CHANNEL_CLOSE` and the channel data stream's clean `FIN`, `RESET_STREAM` and `STOP_SENDING` signals.

### 6.7. Network-path changes

One of the principal motivations for using QUIC is connection migration.

A Tatami SSH connection should be able to remain an SSH connection when the underlying QUIC path changes, subject to the normal requirements and limitations of QUIC connection migration.

Conceptually:

```text
             same SSH connection
                      │
             same QUIC connection
                      │
             ┌────────┴────────┐
             │                 │
          network A         network B
             │                 │
             └──── migration ─┘
```

Migration should not require SSH user reauthentication or creation of a new SSH channel.

This is distinct from connection loss. If the QUIC connection terminates, Tatami does not initially define a mechanism for a newly established connection to resurrect the previous SSH connection or PTY.

### 6.8. Resumption

TLS/QUIC resumption is also distinct from migration.

A resumed connection is a new QUIC connection. It therefore does not automatically represent continuation of an earlier SSH connection.

Tatami may investigate the performance and security implications of QUIC/TLS resumption, but SSH-session recovery following connection loss is outside the initial scope.

### 6.9. TCP architecture

The TCP implementation follows the conventional SSH architecture independently of the QUIC binding:

```text
SSH
 │
SSH Transport
 │
TCP
```

The TCP implementation should not require QUIC stream concepts, QUIC connection identifiers, or QUIC migration semantics.

This separation is intentional. It permits interoperability testing against conventional SSH implementations and prevents experimental QUIC-specific design decisions from becoming accidental requirements on the ordinary SSH/TCP protocol.

## 7. Connection Bootstrap

**Provisional, Round 8A.3.** This section specifies the [experimental profile under review](quic-bootstrap.md). Requirements here are proposals; [Appendix A.2](#a2-implementation-experience) reports what has been measured. The identification exchange has been exercised in memory up to the binding inputs. Service selection and everything after it have not.

### 7.1. Transport prerequisites

Use QUIC v1 with a full TLS 1.3 handshake, without HTTP/3, resumption or 0-RTT. The configurable default UDP/22 is assigned to SSH, not evidence of a standardized QUIC binding. Require exact experimental ALPN `tatami-ssh/0`, distinct from `tatami-diag/0`. No other agreement mechanism is defined. Absent agreement fails with TLS `no_application_protocol` (QUIC `0x0178`), not an application error ([RFC 9001 §8.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-8.1)). The identifier is unregistered; register before deployment and distinguish incompatible revisions. The TLS exporter label is a separate name with a separate registry and is also unregistered.

Negotiate `RawPublicKey` via TLS `server_certificate_type` without X.509 fallback ([RFC 7250](https://www.rfc-editor.org/rfc/rfc7250.html)). Before sending SSH bytes, the client completes TLS, verifies server proof of possession and applies its SSH fingerprint or `known_hosts` policy to the converted SSH host-key blob. Start testing with Ed25519; multi-key selection and a minimum interoperable profile remain open. Shared trust does not imply recommending RSA key reuse across signature schemes. There is no SSH key exchange, `NEWKEYS` or transport compression.

### 7.2. Control stream and records

The client makes bidirectional stream 0 visible by writing its identification. No type prefix is needed. Both directions stay open for the session; unexpected termination ends it. For this experimental profile, the server SHOULD initially permit the client to initiate exactly one bidirectional stream. The client MUST reserve stream 0 for control traffic for the lifetime of the connection. The client SHOULD initially grant no server-initiated bidirectional streams. Both endpoints SHOULD initially grant no unidirectional streams. The server can reply on stream 0 without opening a stream. A server starting at zero MUST grant the first slot without waiting for identification.

Each endpoint SHOULD grant its peer at least 4,096 octets of initial flow-control credit on the control stream and at least that much initial connection-level credit.

The base exchange uses at most 278 octets per direction: 257 for the framed identification and 21 for the framed service message. The recommended credit leaves room for future bootstrap messages without an intervening credit update. For comparison, HTTP/3 recommends at least 1,024 octets per unidirectional stream and sufficient credit to avoid blocking its control stream ([RFC 9114 Sections 6.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2) and [6.2.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1)).

Smaller initial grants are valid. Endpoints MUST support incremental reception of control records and MUST NOT assume that an entire record fits within the available credit. Endpoints SHOULD replenish stream and connection credit to keep control traffic moving. An endpoint MUST NOT wait for data that its own limits prevent the peer from sending.

The 4,096-octet recommendation is Tatami's design choice, not an HTTP/3 parameter. In-memory measurements found no reason to raise it (Appendix A.2). Even with zero initial grants, endpoints must allow progress through `MAX_STREAMS`, `MAX_STREAM_DATA` and `MAX_DATA` updates as applicable. The absolute bootstrap deadline includes waiting for stream 0 ([RFC 9308 §4.4](https://www.rfc-editor.org/rfc/rfc9308.html#section-4.4)).

Each record starts with a four-octet network-order payload length, independent of QUIC frame boundaries. The first payload per direction is the exact SSH identification content, including any comments, limited to 253 octets. Unlike the line exchange in [RFC 4253 §4.2](https://www.rfc-editor.org/rfc/rfc4253.html#section-4.2), there is no terminator or prelude. Only `2.0` is accepted. Subsequent records contain one SSH message number and its ordinary fields. Check the state-specific length before buffering the body; the proposed control payload ceiling is 65,536 octets.

### 7.3. Service selection

Two possible application flights are `V_C` then `SSH_MSG_SERVICE_REQUEST` and `V_S` then `SSH_MSG_SERVICE_ACCEPT`. Each service payload is 17 octets for `ssh-userauth` ([RFC 4253 §10](https://www.rfc-editor.org/rfc/rfc4253.html#section-10)). The request carries no identity, credentials or proof. Sending it without waiting for `V_S` or local binding derivation can save one application RTT; neither coalescing nor pipelining is required.

After verifying client Finished, the server validates `V_C` and promptly sends `V_S` even if the request is delayed. It derives its binding before processing the request, then commits acceptance of the exact available service to ordered output before handoff. No acknowledgement of `V_S` is needed. The client validates `V_S`, derives its binding and validates the matching acceptance before handoff. It sends no user authentication request until then and until any required host proof verifies. Acceptance proves neither user identity nor binding agreement.

Process each direction in order, not by read boundaries or inferred peer timing. Keep a bounded suffix under backpressure; apply no authentication effects before handoff. Discard pending data and close on malformed or out-of-phase records when processed, or on timeout (proposed application error `0x01`). The base grammar admits no other bootstrap messages.

Implementation stops at binding inputs ready pending independent binding review (§5.3). A separate SSH host proof for agent use is a review question, not a record in this grammar. Channel opening, window mapping and cross-stream ordering remain open.

### 7.4. Stream limits and user authentication

For the proposed later channel profile, the server SHOULD defer additional bidirectional stream credit until SSH user authentication succeeds. Acceptance of the authentication service, a failed method and partial success are not successful authentication ([RFC 4252 §5.1](https://www.rfc-editor.org/rfc/rfc4252.html#section-5.1)).

After success the server SHOULD promptly grant sufficient credit for operations permitted by local policy. It MUST NOT wait for `STREAMS_BLOCKED` before granting credit needed for progress. QUIC `MAX_STREAMS` and `SSH_MSG_USERAUTH_SUCCESS` can arrive in either order ([RFC 9000 §19.11](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.11)).

The client MUST NOT initiate a channel data stream until it has processed `SSH_MSG_USERAUTH_SUCCESS`, received `SSH_MSG_CHANNEL_OPEN_CONFIRMATION` for the channel it opened (Section 8.2), and has sufficient QUIC stream credit. None of those conditions implies the others. Stream credit does not authorize a channel or an operation on it. Each endpoint MUST enforce SSH admission policy independently.

## 8. Post-Authentication Channel Mapping (Experimental Proposal)

**Experimental candidate, Round 10A.4.** This section specifies the preferred experimental mapping of [RFC 4254](https://www.rfc-editor.org/rfc/rfc4254.html#section-5) channels onto direct QUIC ([RFC 9000 §§2–4](https://www.rfc-editor.org/rfc/rfc9000.html#section-2)) after Section 7 bootstrap and RFC 4252 user authentication complete. No QUIC channel code is wired yet: live QUIC session derivation and authentication remain gated on independent review of the session-binding construction (§5.3), and the rules below are scheduled for deterministic and loopback testing in Round 11B. No IETF adoption, code-point registration or interoperability with another QUIC SSH implementation is claimed.

### 8.1. Logical channels and QUIC carriers

An SSH channel is a logical association established and managed using RFC 4254, distinct from its underlying QUIC carrier. Endpoints reuse RFC 4254 message numbers (`90`–`100`), fields and [RFC 4251 §5](https://www.rfc-editor.org/rfc/rfc4251.html#section-5) data encodings directly without RFC 4253 TCP binary packet framing or HTTP/3. Local SSH channel numbers, peer SSH channel numbers, local application handles and QUIC stream IDs remain separate namespaces.

| Carrier in the proposed profile | Contents |
|---|---|
| Client-initiated bidirectional stream `0` | Section 7 bootstrap, user authentication, connection-wide messages, global requests/replies, and channel controls: `CHANNEL_OPEN`, `OPEN_CONFIRMATION`, `OPEN_FAILURE` (`90`–`92`), `WINDOW_ADJUST` (`93`) sent only in the comparison baseline (Section 8.5), `EOF` (`96`), `CLOSE` (`97`), `REQUEST` (`98`), `SUCCESS` (`99`) and `FAILURE` (`100`). |
| One dedicated bidirectional data stream per accepted conventional channel | An initial empty `CHANNEL_DATA` (`94`) association record from the SSH channel opener, followed only by `CHANNEL_DATA` (`94`) and `CHANNEL_EXTENDED_DATA` (`95`). Every message retains `recipient_channel`; normal data and extended data (including `stderr` type `1`) share the sending direction to preserve sender order. |
| Future reliable one-way channel | A unidirectional QUIC stream initiated by the data sender; requires a separate sender-authorization and readiness rule when the sender did not initiate `CHANNEL_OPEN`. Disabled (`initial_max_streams_uni = 0`) in this base profile. |
| Future unreliable datagram channel | Exactly one complete `CHANNEL_DATA` (`94`) message per [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html#section-3) `DATAGRAM` frame, without the outer stream record length. Reliable setup and teardown remain on stream `0`; no channel data stream or association record is used. |

Reusing RFC 4254 message encodings lets an implementation share one allocator-free syntactic decoder across TCP and QUIC, while enforcing four QUIC-specific binding rules: (1) explicit first-record stream association, (2) carrier filtering (`94`–`95` forbidden on stream `0`; `90`–`93` and `96`–`100` forbidden on data streams), (3) per-channel deferred control application when stream `0` overtakes a data stream, and (4) fair connection-credit scheduling for stream `0`.

### 8.2. Reliable stream association

1. **Opening on stream `0`.** `SSH_MSG_CHANNEL_OPEN` and its `SSH_MSG_CHANNEL_OPEN_CONFIRMATION` or `SSH_MSG_CHANNEL_OPEN_FAILURE` reply travel on stream `0`, preserving order with global messages sent in the same direction (Section 6.2). Refused opens never allocate a data stream.
2. **Opener-initiated data stream.** Once the **SSH channel opener** (client or server) receives `OPEN_CONFIRMATION`, it promptly opens a fresh bidirectional QUIC stream as QUIC stream credit permits, even when it has no application stdin or payload bytes ready. Because confirmation already assigned both SSH channel numbers, association requires no additional round trip. Endpoints MUST NOT infer association from QUIC stream creation order or from an arithmetic mapping between stream IDs and SSH channel numbers.
3. **Empty `CHANNEL_DATA` association record.** The first complete record sent by the opener on that bidirectional stream MUST be an empty `SSH_MSG_CHANNEL_DATA` (`data` length `0`) naming the **acceptor's** SSH channel number (`recipient_channel`).
4. **Validation and immutable binding.** Upon decoding the first record on a newly accepted nonzero bidirectional stream, the acceptor MUST verify that it is an empty `SSH_MSG_CHANNEL_DATA` whose `recipient_channel` identifies a local channel that is accepted, still awaiting stream association, of a reliable bidirectional channel type, and opened by that QUIC stream's initiator. On match, both directions of the QUIC stream are bound once to that SSH channel. No reciprocal marker, extra acknowledgement, new SSH message number or non-SSH stream header is used. Subsequent records in each direction MUST carry `94` or `95` naming that direction's `recipient_channel`. Connection migration and QUIC key updates leave the association unchanged.
5. **Credit and empty-message semantics.** Position alone gives the first record its association role. It consumes QUIC stream and connection credit and emits no application data or `EOF` event. In the dual-window baseline it is permitted at zero SSH credit and consumes none. An empty `CHANNEL_DATA` after association never rebinds the stream. (By contrast, in a future RFC 9221 `DATAGRAM` channel, an empty `CHANNEL_DATA` carries a genuine zero-length application datagram.)

### 8.3. Byte example and independent bounds

Suppose the client opens local channel `7` (`0x00000007`) and the server confirms on stream `0` with `recipient_channel = 7` and `sender_channel = 23` (`0x00000017`). The client opens bidirectional QUIC stream `4` (`4` is incidental; stream `0` is control). Reusing Section 7.2's provisional four-octet big-endian record length prefix (`uint32 L`, excluding the four-octet prefix itself) on reliable channel streams yields:

| Meaning | Octets in hexadecimal |
|---|---|
| Client → server on stream `4`, first record for `23` (`13` octets) | `00 00 00 09  5e 00 00 00 17 00 00 00 00` |
| Server → client on stream `4`, ordinary output `"hi"` for `7` (`15` octets) | `00 00 00 0b  5e 00 00 00 07 00 00 00 02 68 69` |
| Server → client on stream `4`, stderr `"!"` for `7` (`18` octets) | `00 00 00 0e  5f 00 00 00 07 00 00 00 01 00 00 00 01 21` |
| Separate future `DATAGRAM` frame payload, recipient `23`, bytes `00 ff` (`11` octets) | `5e 00 00 00 17 00 00 00 02 00 ff` |

In the three stream records, the first four octets (`00 00 00 09`, `00 00 00 0b`, `00 00 00 0e`) are the provisional outer stream record envelope; `5e` (`94`) or `5f` (`95`), the four-octet `recipient_channel` (`0x17` or `0x07`), and for `5f` the four-octet `data_type_code` (`0x01` = `SSH_EXTENDED_DATA_STDERR`) precede the data string. The string's four-octet length completes the fixed header; that length and the payload octets together encode the RFC 4251 `string`. The `DATAGRAM` example omits the outer four-octet stream record prefix because the QUIC `DATAGRAM` frame itself delimits one complete `SSH_MSG_CHANNEL_DATA`.

Let `N` be the number of data octets and `H` the fixed SSH message header size **including** the four-octet string length (`9` for `DATA`, `13` for `EXTENDED_DATA`). The stream record occupies `4 + L` octets. Receivers MUST decode incrementally:

1. Check `L` against a bounded channel record payload limit before reading the message. The 65,536-octet ceiling in Section 7.2 applies only to control records.
2. Read the message number, reject an invalid type or `L < H`, then read only the remainder of that type's fixed header.
3. Before allocating space for or collecting the data body, check the recipient and channel phase (including association), `N ≤ M` for the recipient's advertised maximum `M`, any applicable SSH window (Section 8.5), exact equality `L = H + N` and local receive capacity. Use checked arithmetic and checked integer conversions throughout.

Receivers MUST NOT require a record to fit in a single read, QUIC `STREAM` frame or initial flow-control grant. Replenish QUIC stream and connection credit as needed for bounded incremental reception.

#### 8.3.1. Maximum packet size

The maximum packet size fields of `SSH_MSG_CHANNEL_OPEN` and `SSH_MSG_CHANNEL_OPEN_CONFIRMATION` retain their function as directional limits on the size of individual channel data messages. For this specification, the maximum packet size specifies the maximum number of octets in the data string of an `SSH_MSG_CHANNEL_DATA` or `SSH_MSG_CHANNEL_EXTENDED_DATA` message, excluding the string length field and other message framing.

Each endpoint advertises the limit it is prepared to receive. The opener's value limits data sent to the opener. The confirmer's value limits data sent to the confirmer. A sender MUST respect the recipient's limit and the applicable record and transport limits. An endpoint MUST NOT advertise a maximum larger than it can receive for every permitted data message type after accounting for framing.

For channels carried over reliable QUIC streams, the maximum packet size is independent of the path MTU and the maximum QUIC datagram size. A single SSH channel data message can be carried in multiple QUIC packets.

An endpoint MAY limit the UDP payload size of its outgoing QUIC datagrams to 1,200 octets for the lifetime of the connection. When larger datagrams are used, the QUIC transport handles path MTU discovery and packetization in accordance with [RFC 9000 §14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14). Changes in path MTU do not alter either endpoint’s advertised SSH channel maximum packet size.

**Conditional future work (RFC 9221).** At send time, including after migration, the sender MUST additionally ensure that the entire encoded message fits within the current QUIC DATAGRAM payload budget. For Section 8.5 this is `9 + N` octets, not just the `N` data octets. The sender MUST NOT split a message across DATAGRAM frames.

### 8.4. Cross-stream ordering, termination and error handling

A QUIC stream orders bytes only within a single sending direction. Control messages on stream `0` (`REQUEST`, `EOF`, `CLOSE`) can therefore arrive ahead of retransmitted data records on the channel's data stream:

- **Delayed stream credit or early server output.** Distinguish *accepted, awaiting association* from *associated*. If the server produces output or a request before the client's association marker arrives (for example while the client awaits `MAX_STREAMS`), buffer or backpressure within explicit per-channel and connection bounds under a finite association deadline; never require client stdin bytes before server output can flow once associated.
- **Requests versus data and marker arrival.** Never block the stream-`0` parser waiting for a channel data stream. Maintain per-channel FIFO replies on stream `0` and enforce authorization and state prerequisites (`exec`/`shell`/`subsystem` start once; `window-change` and `signal` require an active session; `exit-status` and `exit-signal` record process termination separately from reply success and data completion, never synthesizing exit status `0`).
- **Marker framing and invalid associations.** Decode split or coalesced markers incrementally, consuming the empty marker once before delivering following `94`/`95` records in order. Reject mismatched `recipient_channel`, wrong stream initiator or stream class, non-empty initial payload, unknown/pending/cancelled/retired recipients, or duplicate association for an already-bound channel.
- **Directional `EOF` and early `exit-status` or `CLOSE`.** Record stream-`0` `CHANNEL_EOF` and data-stream clean QUIC `FIN` (at a complete record boundary) independently per direction. Expose orderly SSH `EOF` to the application only after both have arrived and all preceding queued data bytes on that direction are drained; a QUIC `FIN` alone is not a substitute for `CHANNEL_EOF`, and reverse data plus stream-`0` control messages remain valid after one direction reaches `EOF`. When `exit-status` or `CHANNEL_CLOSE` arrives on stream `0` before the data stream's final bytes, retain the exit status and defer retiring the data-stream mapping until the data stream drains to clean `FIN` (or aborts/expires), while continuing to process other channels.
- **`CLOSE` without `EOF`, simultaneous `CLOSE` and aborts.** RFC 4254 §5.3 permits `CHANNEL_CLOSE` without `CHANNEL_EOF`. Senders MUST queue all accepted outbound data on the data stream before finishing that send direction, send reciprocal `CHANNEL_CLOSE` at most once without waiting for the peer to finish first, and neither wait forever for an unassociated stream nor revive a closed/cancelled channel on a late marker. `RESET_STREAM`, `STOP_SENDING` or mid-record `FIN` on a data stream MUST be surfaced as an abort or truncation rather than a clean `EOF`. Failure or closure of stream `0`, or QUIC connection loss, terminates the SSH session; validated path migration does not.

### 8.5. Flow control, scheduling, future carriers and prior proposals

**Status and scope.** The following requirements describe the preferred candidate to evaluate in 11B.2, not an adopted or implemented standard. Select the experiment explicitly before opening channels. A final binding version should specify **one** rule, not two default interoperable modes. Endpoints MUST NOT infer or change the rule from a window value or from the presence or absence of adjustments. Adoption requires implementation evidence and maintainer review.

**Comparison baseline (11B.1).** Enforce SSH directional windows and QUIC stream and connection credit together. Send `SSH_MSG_CHANNEL_WINDOW_ADJUST` on stream `0`. As on Tatami's conventional SSH path, debit payload bytes for `DATA` and `EXTENDED_DATA` to match OpenSSH session accounting, rather than the `4 + N` reading of [verified erratum 3878](https://www.rfc-editor.org/rfc/inline-errata/rfc4254.html#eid3878).

**Candidate rule (11B.2, reliable QUIC streams only).** This rule does not apply to SSH/TCP, the comparison baseline or future unreliable channels.

1. Endpoints MUST use QUIC stream and connection flow control and MUST NOT use an SSH channel window to determine whether channel data may be sent or received.
2. The `initial window size` fields in `SSH_MSG_CHANNEL_OPEN` and `SSH_MSG_CHANNEL_OPEN_CONFIRMATION` retain their RFC 4254 encoding. Senders MUST set both fields to zero; receivers MUST ignore their values. Zero is a canonical encoding proposed to expose accidental dependencies on positive credit, not a negotiation signal. The `maximum packet size` fields remain in effect.
3. An endpoint MUST NOT send `SSH_MSG_CHANNEL_WINDOW_ADJUST`. On stream `0`, it MUST ignore an otherwise valid adjustment for an established channel using this rule. Receipt MUST NOT change send credit, release a blocked writer or change the flow-control rule.

**Validation precedes ignoring.** Check record framing, message length, stream placement, channel phase and recipient under the ordinary error rules. Malformed or misplaced messages and unknown recipients do not qualify. For a valid ignored adjustment, perform no addition or window-overflow calculation and send no response. Bounded diagnostic counters are permissible. A redundant adjustment cannot authorize data. Test whether ignoring it hides implementation errors; treating it as a profile error remains an alternative for review, not a receiver option within this experiment. This explicit distinction follows the protocol maintenance approach of [RFC 9413](https://www.rfc-editor.org/rfc/rfc9413.html).

[RFC 8308 §3.3](https://www.rfc-editor.org/rfc/rfc8308.html#section-3.3) likewise ignores initial values and adjustments, but makes sending adjustments unnecessary rather than prohibiting them and permits only one simultaneous channel. Do not advertise `no-flow-control` for this binding.

**Scheduling and connection credit.** In both experiments, senders MUST reserve connection credit and schedule stream `0` fairly. Bound per-stream staging so a blocked data stream does not occupy the only send queue. QUIC credit does not override local queue limits or authorize a channel.

**Future RFC 9221 `DATAGRAM` and one-way channels.** For a future explicitly negotiated unreliable channel over [RFC 9221 §§3–5](https://www.rfc-editor.org/rfc/rfc9221.html#section-3), each `DATAGRAM` frame carries one complete `SSH_MSG_CHANNEL_DATA` (`9 + N` octets, no outer 4-octet stream record length), preserving message boundaries including empty datagrams (`N = 0`). Reliable open and close stay on stream `0`, existing reliable channels never switch to lossy delivery, and endpoints SHOULD allocate monotonic non-reused local channel numbers so late or retired-channel datagrams are dropped unambiguously without a second context ID. `EOF`/`CLOSE` cuts off receiver admission without guaranteeing delivery of in-flight datagrams, and senders MUST respect `max_datagram_frame_size`, path MTU (rechecked after migration) and the `9`-octet SSH header without splitting a datagram across writes. Unidirectional streams remain disabled until a concrete one-way channel profile specifies initiator authorization and readiness.

**Prior proposals.** [Bider -05 §§6.8–6.9](https://www.ietf.org/archive/id/draft-bider-ssh-quic-05.html#section-6.8) also removes SSH channel flow control, but opens the channel on its own stream and omits channel numbers and initial window fields. The candidate retains those fields for existing SSH parsers and orders opens with global replies on stream `0`. Unlike [SSH3 -00](https://datatracker.ietf.org/doc/html/draft-michel-ssh3-00), it runs directly over QUIC v1 and TLS 1.3 without HTTP/3 extended `CONNECT`. A separate placement comparison could retain opens and global operations on stream `0` while moving other controls to their channel streams.

## Appendix A. Implementation Status and Evidence (2026-09-20, updated 2027-01-01)

The matrix preserves the round 5 snapshot (2026-09-26). See [A.2](#a2-implementation-experience) for subsequent results. It is a status report inside an Informational draft intended for the Independent Submission Stream; nothing here has been adopted, reviewed or accepted by any IETF working group, and no interoperability with any implementation other than OpenSSH (Tatami TCP client only) is claimed. Terms: **decided** refers to a workspace decision (`W-nn`) or checkpoint entry (`P-nn`, `AQ-nnn`) in the project's ledgers; **open** means no wire behaviour has been selected.

> Subsequent implementation: round 6 extended host identity to RSA/SHA-2
> and ECDSA P-256. Tatami also rules out SSH transport compression on either
> binding (W-44). The matrix below is the round 5 snapshot, not the live
> support list; see the [implementation checkpoint](tatami-ssh-design-state-checkpoint.md).

### A.1. Mechanism matrix

| Mechanism | TCP behaviour ([RFC 4253](https://www.rfc-editor.org/rfc/rfc4253.html) unless noted) | Proposed QUIC mapping | Decision / open ID | Implementation state | Test evidence |
|---|---|---|---|---|---|
| Identification exchange | `SSH-2.0-…` lines both ways; server prelude lines; 255-byte limit; `1.99` compatibility (§4.2) | Retain strings; placement (control stream vs first bytes) and canonical encoding for the binding **open** | P-05, AQ-020–AQ-023; W-12 | TCP: implemented (probe, observer, handshake). QUIC: not started; the diagnostic handshake sends none. | `tatami_ssh_tcp/tests/ident_characterization.rs`; `tatami_ssh_quic/tests/inmem_handshake.rs` |
| Algorithm negotiation | `KEXINIT` name-lists, first client choice the server lists (§7.1); markers never selected ([RFC 8308 §2.2](https://www.rfc-editor.org/rfc/rfc8308.html#section-2.2)) | Supplied by TLS 1.3 for keys and protection; SSH-level negotiation of what remains (services, extensions) **open** | AQ-002, AQ-006–AQ-008 | TCP: implemented for one profile (`curve25519-sha256`, `ssh-ed25519`, `aes128-gcm@openssh.com`, `none`); RFC 9142 MUST (`diffie-hellman-group14-sha256`) not implemented. | `tatami_ssh_tcp/src/negotiate.rs` tests; `openssh_handshake.rs::sshd_outside_the_profile_fails_negotiation_cleanly` |
| KEX, exchange hash, session id | `KEX_ECDH_INIT`/`REPLY` ([RFC 5656 §4](https://www.rfc-editor.org/rfc/rfc5656.html#section-4), [RFC 8731](https://www.rfc-editor.org/rfc/rfc8731.html)); `H` over `V_C,V_S,I_C,I_S,K_S,Q_C,Q_S,K`; `session_id = H` (§7.2, §8) | Not performed over QUIC; replaced by TLS key establishment plus an exporter-derived identifier (§5.3 of this document) | P-04, AQ-003 | TCP: implemented (client). QUIC: no KEX by design; see "Session binding". | `tatami_ssh_tcp/src/transcript.rs` (RFC 7748 §6.1 vectors, Python oracle); `openssh_handshake.rs::default_sshd_completes_the_profile_handshake` |
| Host identity and trust | Host-key blob `K_S` signed over `H`; trust policy external (`known_hosts`) | TLS server identity as a raw public key ([RFC 7250](https://www.rfc-editor.org/rfc/rfc7250.html)) carrying the SSH host key; SPKI converted strictly to the SSH blob and judged by the same `known_hosts`/fingerprint policy as TCP (**decided for Ed25519 in the diagnostic**); other algorithms, host certificates and use in the session binding **open** | P-06, C-03; W-32, W-36–W-41 | TCP: `ssh-ed25519` verification + operator pin or read-only `known_hosts` subset. QUIC diagnostic: OpenSSH Ed25519 host key served as a raw public key; client uses the same pin or entry, still verifies `CertificateVerify`. One entry accepts both transports; no SSH byte over QUIC. | `tatami_ssh_keys` tests; `openssh_handshake.rs::wrong_pin_stops_before_newkeys_against_sshd`; `tatami_ssh_quic/tests/{rpk,host_key}.rs`; `tatami_ssh_cli/tests/host_identity.rs` (OpenSSH_10.2p1 `sshd` + Tatami QUIC) |
| Packet protection | Binary packet, AEAD with length as AAD ([RFC 5647](https://www.rfc-editor.org/rfc/rfc5647.html)); per-direction keys (§6.2–6.4, §7.2) | Supplied by QUIC packet protection ([RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html)); SSH records on streams need only framing, **record rule open** | P-02, AQ-018 | TCP: `aes128-gcm@openssh.com` both directions, 64-bit invocation counter never reset. QUIC: nothing SSH-specific. | `tatami_ssh_tcp/src/gcm.rs` tests (Python `cryptography` oracle); interop tests above |
| Strict KEX | [draft-ietf-sshm-strict-kex-02](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-strict-kex-02): markers in initial `KEXINIT`, `KEXINIT` first, sequence reset at `NEWKEYS` | Not applicable as such: there is no SSH KEX over QUIC. Whether QUIC's handshake and record protection give an equivalent guarantee against handshake-prefix manipulation is part of the C-02 equivalence argument, not asserted here | C-02 | TCP: implemented, both client spellings offered; negotiated with OpenSSH 10.2 under `kex-strict-s-v00@openssh.com`. | `handshake.rs::strict_mode_*` tests; interop tests |
| `EXT_INFO` | Next packet after `NEWKEYS` and/or before `USERAUTH_SUCCESS` ([RFC 8308 §2.3–2.5](https://www.rfc-editor.org/rfc/rfc8308.html#section-2.3)) | "Next packet" has no QUIC equivalent; placement on the control stream **open** | AQ-002 | TCP: receive-only at the first opportunity; `server-sig-algs` recorded; nothing enabled. | `handshake.rs::protected_phase_message_rules`; interop test asserts `server-sig-algs` |
| Service negotiation | `SERVICE_REQUEST`/`SERVICE_ACCEPT` (§10) | Retained semantics (§5.1); carrier **open** (control stream candidate) | P-03 | TCP: `ssh-userauth` requested and accepted, protected. `ssh-connection` never requested. | interop tests (`service_accepted == "ssh-userauth"`) |
| Disconnect | `DISCONNECT` reason/description (§11.1) | Retained "to the extent appropriate" (§5.1); relation to CONNECTION_CLOSE **open** | AQ-017 (adjacent) | TCP: protected `DISCONNECT` sent on completion and on rekey refusal; server `DISCONNECT` decoded. QUIC: application CONNECTION_CLOSE only, no SSH content. | `handshake.rs::disconnect_*`; sshd log `Received disconnect … tatami diagnostic complete` |
| Rekeying | `KEXINIT` after `NEWKEYS` (§9) | Supplied by QUIC key update ([RFC 9001 §6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6)); SSH-visible effect **open** | AQ-008 | TCP: **not implemented**; a server re-exchange request ends the diagnostic (`RekeyNotSupported`). | `handshake.rs::rekey_request_after_newkeys_sends_disconnect` |
| Channel opening | `CHANNEL_OPEN`/`CONFIRMATION`/`FAILURE` ([RFC 4254 §5.1](https://www.rfc-editor.org/rfc/rfc4254.html#section-5.1)) | One channel per bidirectional stream (**provisional**); placement of the opening exchange and association **open** | P-01, AQ-026, AQ-001, AQ-004 | Codecs and a transport-independent opening engine implemented (distinct local/peer numbers, tombstoned cancellations, duplicate peer numbers rejected). Not wired to either transport. | `tatami_ssh_connection/src/opening.rs` tests; fuzz target `channel_opening` |
| Data and window | `DATA`/`EXTENDED_DATA`/`WINDOW_ADJUST`; debit includes the string length field ([EID 3878](https://www.rfc-editor.org/errata/eid3878)) | SSH credit vs QUIC stream/connection credit **open**; separate credit domains required | P-07, AQ-016, AQ-029 | **Not implemented** on either transport; fields retained verbatim in the opening codecs. | — |
| EOF and close | `EOF`, `CLOSE` (§5.3) | Not assumed equal to FIN/RESET_STREAM/STOP_SENDING (§6.6 of this document) | AQ-017, AQ-028 | **Not implemented.** | — |
| Control stream and bootstrap | — (single ordered byte stream) | Dedicated bidirectional stream candidate (§6.2 of this document) | P-03, AQ-015 | **Not started.** | — |
| Session binding / exporter | `session_id = H` from the initial KEX | [RFC 8446 §7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5) exporter with SSH-specific label/context; not the fixed [RFC 9266](https://www.rfc-editor.org/rfc/rfc9266.html) `tls-exporter` binding | P-04, AQ-003, AQ-024 | **Availability shown** through quinn-proto/rustls (fails before completion; equal both ends; separated by label, context, length, connection). **Construction not defined.** | `tatami_ssh_quic/tests/exporter.rs` |
| ALPN and versioning | — | ALPN required by [RFC 9001 §8.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-8.1); value configurable, **experimental, unregistered** | P-08, AQ-019 | Diagnostic handshake requires an explicit ALPN (`tatami-diag/0` in tests); offered and negotiated values reported separately. | `tatami_ssh_quic/tests/loopback.rs::wrong_alpn_over_loopback` (alert 120) |
| Address validation | — | Retry/token inside the QUIC implementation; validation ≠ identity | — | Diagnostic server can require Retry; accepted connections report `peer_address_validated`, `validation_method`. | `loopback.rs::require_validation_sends_retry_and_reports_validated_peer` |
| Connection loss vs migration | TCP loss ends the SSH connection | Migration keeps the SSH connection (§6.7); loss ends it, no resurrection (C-04) | AQ-028 (streams), C-04 | **Open**; migration not exercised (quinn-proto 0.11 has no migration event; only coarse address change). | — |

### A.2. Implementation experience

Concrete findings from round 4 that bear on the design text:

- **AEAD ciphers and the MAC lists.** With `aes128-gcm@openssh.com`, MAC negotiation is skipped and the MAC name-lists are ignored ([draft-miller-sshm-aes-gcm-01 §2](https://datatracker.ietf.org/doc/html/draft-miller-sshm-aes-gcm-01), an expired individual draft that [OpenSSH `PROTOCOL` §1.6](https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL) names as its authority). The lists must still be non-empty (RFC 4253 §7.1), so an implementation that offers only AEADs advertises a MAC it may not implement. Tatami records this as a gap rather than hiding it (W-30). A QUIC binding has no such list and no such gap.
- **Strict-KEX spellings.** The standard names `kex-strict-c`/`kex-strict-s` and the deployed `-v00@openssh.com` names must be matched within one spelling, never across. OpenSSH 10.2 offers only the pre-standard server name; a client should offer both (draft §3.1). Under QUIC this whole mechanism is absent, which is itself a data point for §5.2.
- **Exporter behaviour.** Through quinn-proto's `crypto::Session::export_keying_material`, exporting before the handshake completes fails without touching the buffer; after completion both ends agree and any change of label, context or requested length, or a fresh connection, changes the output. This confirms the *mechanism* P-04 needs; it says nothing about which label, context or transcript inputs the SSH binding should use.
- **Raw public keys.** rustls 0.23 completes an RFC 7250 handshake over QUIC with the server presenting only the SPKI and the client pinning its SHA-256 while still verifying `CertificateVerify`. The SPKI DER (44 bytes for Ed25519, [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html) prefix), the `ssh-ed25519` blob (51 bytes) and an X.509 certificate of the same key have three different SHA-256 fingerprints although all render as `SHA256:…`. "Familiar host-key trust" therefore requires a defined, algorithm-validated conversion, not a hash of whatever TLS presents (checkpoint §4).
- **One host identity across transports (round 5).** With the strict SPKI→blob conversion, an OpenSSH `sshd` on TCP port P and Tatami's QUIC diagnostic on UDP port P using the same Ed25519 key are accepted by one `known_hosts` entry `[host]:P` and report the same `SHA256:` fingerprint and SSHFP value (`ssh-keygen -lf`/`-r`); changed, revoked, negated, unknown and wrong-port cases fail on both. OpenSSH's lookup rule (lowercased name, brackets only for ports other than 22) means TCP 22 and UDP 22 share an entry, which is the intended convention. Proof of possession remains transport-specific (signature over `H`; TLS `CertificateVerify`). This is identity continuity, not an SSH session over QUIC.
- **Offered vs negotiated ALPN.** quinn-proto exposes only the negotiated ALPN and SNI (`HandshakeData`). The offered list is visible only through a rustls `ResolvesServerCert` hook, and an ALPN mismatch fails inside `Endpoint::accept` before a connection exists — so a server that wants to learn what clients *offer* must capture it at that hook, and its records must allow "failed before a connection existed".
- **0-RTT is on by default in convenience paths.** quinn-proto's `ServerConfig::with_single_cert` sets `max_early_data_size = u32::MAX` and its client constructors set `enable_early_data = true`. A binding that has not analysed replay must build its TLS configuration explicitly (Tatami: early data 0, no tickets, resumption disabled). This is a requirement to state in the eventual bootstrap section, not an implementation detail.
- **Validation is three facts.** QUIC address validation (Retry token or NEW_TOKEN), the Retry mechanism itself, and TLS peer identity are independent; a report or a policy that collapses them is wrong. quinn-proto sends NEW_TOKEN frames only with its optional `bloom` feature.

#### Current evidence — 1 January 2027

**Portable SSH channels (in memory).** [`tatami_ssh_wire::channel`](../crates/tatami_ssh_wire/src/channel.rs) and [`tatami_ssh_connection`](../crates/tatami_ssh_connection/) implement messages `90`–`100` (`OPEN`/`CONFIRMATION`/`FAILURE`, `WINDOW_ADJUST`, `DATA`, `EXTENDED_DATA`, `EOF`, `CLOSE`, `REQUEST` for `exec`, `exit-status`, `exit-signal` and bounded unknown requests, `SUCCESS`/`FAILURE`). Two in-memory peers opened concurrent `session` channels with asymmetric local and peer numbers, stalled one channel at a full receive queue while another completed, resumed with binary stdin and interleaved stdout/stderr, delivered a nonzero exit status without synthesis, and completed two-way `CLOSE` teardown within bounded byte, message and request caps. Both directions debit payload bytes (`data.len()`) for OpenSSH session compatibility rather than verified EID 3878's `4 + N` ([`channel-matrix.md`](channel-matrix.md)); the `7bcf100` CI and 22-target ASan fuzz runs passed on stable and Rust 1.85.0. These in-memory results are separate from the subsequent TCP proof. The Section 8 QUIC mapping is still unimplemented.

**10B, SSH/TCP only.** A checked client ran a single non-PTY `exec` against OpenSSH 10.6p1 with Ed25519 host and user signatures. [Live tests](tcp-rekey.md#checked-command-evidence) checked exact binary stdin, stdout and stderr through manual, automatic and server-initiated rekeys on separate connections. The [protected receive tests](channel-matrix.md#receive-capacity-versus-outbound-packetization-aq-029) delivered 32,768 data octets in both message types.

**10B, QUIC transport only.** In a [virtual IPv4 network](quic-migration.md#round-10b0b-results), one existing stream delivered 295,045 bytes upstream and 196,698 downstream across UDP payload ceilings of 1,472, 1,252 and 1,472 octets. The length-prefixed test patterns were sized like Section 8.3 records, not mapped SSH messages. This tests repacketization, not live network MTU discovery, path validation, SSH authentication or channel operation.

**SSH/TCP.** The [six login cases](tatami-ssh-pqc-roadmap.md#9d2--tcp-interoperability) used OpenSSH portable 10.7p2 and [composite signatures draft-04](https://www.ietf.org/archive/id/draft-ietf-sshm-composite-sigs-04.html). Although the peer cited draft-01 for P-384, no alternate encoding was needed. Each of `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` succeeded as host signature only, user signature only (other role `ssh-ed25519`), and in both roles with distinct keys. Every initial exchange and tested rekey negotiated `mlkem768x25519-sha256`. Earlier OpenSSH 10.6p1 logins used Ed25519 in both roles with classical or required hybrid KEX.

The [hosted verifiers](crypto-provider-audit.md#integrated-hosted-verification-9d2) used `fips204` 0.5.2 and `sha2` 0.10.9 with `ed25519-dalek` 2.2.0 or `ring` 0.17.14 (P-384/SHA-384). Both components had to verify. Each pinned case used one stock-agent setup and one signature after removal of the user private-key file, with server acceptance checked against the user and fingerprint. Both combined cases and two additional `known_hosts` cases (composite host, Ed25519 user) completed client-requested protected rekey after login: fresh host proof, identical full host blob, original SID, unchanged user scheme and no further signing. A [mixed-role TCP login](tatami-ssh-pqc-roadmap.md#9d3--checked-tcp-policy-and-rotation) with an `ssh-mldsa44-ed25519` host and an `ssh-mldsa87-p384` user also completed a client-requested rekey without another agent signature. These tests did not exercise automatic or peer-initiated rekey under command load.

**QUIC experiments, in memory.** Tatami at both ends, `quinn-proto` 0.11.19, `rustls` 0.23.46, virtual time ([full results](quic-bootstrap.md#6-round-9e-results)).

- *TLS.* Raw Ed25519 keys under `tatami-ssh/0` and private-CA Ed25519 leaves under two trial ALPNs completed with X25519, P-256 and P-384 on `ring`, with an Ed25519 `CertificateVerify`. Regular exporter outputs agreed under a test-only label. `ring` offers no hybrid group. In a separate disposable build with AWS-LC, all three completed with only `X25519MLKEM768` allowed. X.509 revocation was not checked.
- *Bootstrap.* Both ends obtained identical exact identifications and server key over stream 0 and stopped there. No identifier was derived.
- *Startup credit.* Generic records matching maximum composite requests total 6,183 (ML-DSA-44/Ed25519) or 11,115 octets (ML-DSA-87/P-384) towards the server and 1,686 or 3,029 octets towards the client. With 4,096 octets of initial stream and connection credit, the `quinn-proto` 0.11.19 fixture (reading 512-octet chunks) sent zero update frames towards the client and blocked then resumed with `1` `MAX_DATA` + `1` `MAX_STREAM_DATA` frame (ML-DSA-44) or `2` + `2` frames (ML-DSA-87) towards the server; those frame counts are implementation-specific observations rather than wire requirements ([RFC 9000 §4.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.2)). Progress continued with windows as small as 64 octets, and incomplete records triggered no early effects across mid-body stalls.
- *Migration.* One connection and stream survived NAT rebinding, an IP change and an IP-and-port change with the old path dead, with exact delivery and unchanged exporter output. On a one-way new path, post-migration deltas proved fresh ordered upstream arrival and zero downstream arrival before path-validation fallback and idle timeout (contrasted with zero deltas in both directions on an all-loss switch); loss of all paths also ended in timeout without reconnect. The implementation does not expose which PATH_RESPONSE matched, so observed continuity is reported separately from direct proof of path validation.
- *Vectors.* Fourteen [offline vectors](../scripts/session-binding-vectors.py) for three candidate bindings match an independent implementation. The original RPK example is unchanged. Vectors are not approval of a construction.

**QUIC/TLS.** The historical Ed25519 RPK result above does not extend to SSH composites. Outstanding experiments, not failed handshakes:

- A hybrid TLS group in the shipped provider, and any run with `SecP384r1MLKEM1024`. No composite RPK mapping or same-key result is established.
- Independent review of the session binding, a second implementation, and agreement between unrelated peers.
- Signed SSH user authentication, including ordinary agent login and separate destination-restriction review. Exporter agreement is not an SSH SID or a login.
- Control progress while channels consume credit, QUIC key updates, real UDP paths, IPv6 and asymmetric paths. TCP rekey is not evidence for these.

### A.3. Constraints from the next use cases (directions, not support)

None of the following is implemented. They are recorded so that the channel, flow-control and stream sections are written against concrete workloads.

| Use case | SSH mechanism ([RFC 4254](https://www.rfc-editor.org/rfc/rfc4254.html)) | Constraint on the QUIC binding |
|---|---|---|
| Local TCP forwarding; SOCKS5 `CONNECT` front end | One `direct-tcpip` channel per forwarded connection (§7.2) | Under Section 8, `OPEN`/confirmation/close on stream `0` and one opener-initiated bidirectional data stream associated by an empty `CHANNEL_DATA` record; SOCKS resolution and the originator address remain opening parameters, never the QUIC peer address (checkpoint §3.3). |
| Remote forwarding | `tcpip-forward` / `cancel-tcpip-forward` global requests (§7.1) authorise a listener; each accepted connection is a `forwarded-tcpip` open | Listener lifetime and connection lifetime are distinct objects. Placing `CHANNEL_OPEN` on stream `0` (Section 8.1) orders server-sent `forwarded-tcpip` opens in the same sending direction as the server's `cancel-tcpip-forward` reply (AQ-027); a fence or generation rule is still required if per-stream opening is compared in 11B. |
| UDP forwarding (future) | No standard SSH mechanism | Feasibility checkpoint within Round 16 after reliable forwarding; any later enablement requires evidence and review. Candidate (Sections 8.3.1 and 8.5): one complete `SSH_MSG_CHANNEL_DATA` (`9 + N` octets, no stream length prefix) per [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html) `DATAGRAM` frame, reliable management on stream `0`, monotonic non-reused channel numbers, MTU-aware sizing and explicit loss/cutoff semantics; **not** one stream per UDP flow. |
| SFTP | SFTP v3 per [draft-ietf-secsh-filexfer-02](https://www.openssh.com/txt/draft-ietf-secsh-filexfer-02.txt) on a `session` channel `subsystem` request; no legacy SCP protocol (W-25) | Experiment: one transfer per channel per stream inside one authenticated connection; parent directories confirmed before their files; final directory metadata after descendants; cross-stream ordering expressed as explicit dependencies; bounded per-file concurrency, memory and handles; handle and session ownership explicit and never shared across sessions. Performance gain is a hypothesis to measure. |

Two cautions carry over unchanged. First, one channel per bidirectional stream remains **provisional** (P-01): the stream provides ordered delivery per direction only, and messages on different streams have no order relative to each other, so any dependency between a channel and connection-level state (authentication completion, forwarding authorisation, X11 permission) needs an explicit ordering rule (AQ-027). Second, the receiver behavior of [RFC 8308 §3.3](https://www.rfc-editor.org/rfc/rfc8308.html#section-3.3) is precedent, but its `no-flow-control` extension prohibits multiple simultaneous channels. The proposed multichannel rule in Section 8.5 still requires evidence and review (AQ-016).