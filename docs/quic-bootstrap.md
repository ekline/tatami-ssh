# SSH over QUIC: connection bootstrap

**Round 8B.2 · experimental proposal under review.** This is a candidate wire profile, not an accepted specification, registered protocol or implementation claim. Bootstrap ends at acceptance of `ssh-userauth`, **not** user authentication. [Section 5](#5-round-8b-session-binding-review) proposes how to derive the identifier needed for that path; the §4 implementation stop remains in force.

**Evidence today.** The [round 9E experiments](#6-round-9e-results) exchange identifications in memory and stop at binding inputs ready. The shipped [QUIC handshake observer](quic-observer-readiness.md) demonstrates QUIC v1, TLS 1.3, ALPN negotiation, raw server keys, shared SSH trust decisions and availability of the regular TLS exporter. It opens no application stream and sends no SSH bytes. Its example ALPN `tatami-diag/0`, UDP 4433 default and discarded exporter probe do not bootstrap SSH. The [workspace decisions](decisions.md) on identification (W-12), identity (W-36–W-43) and compression (W-44) remain in force. Everything below about the new wire profile is proposed.

[Future PKIX authentication](tatami-ssh-long-term-goals.md#2-explore-pkix-server-authentication-for-ssh-over-quic) is a separate research question. The profile below still requires a raw public key. See the [PKIX experiment plan](quic-pkix-experiment.md) for the separate certificate trial and its evidence requirements.

## Binding review plan

**The 9E plan as set beforehand; see the [results](#6-round-9e-results).** After [dependency triage](crypto-provider-audit.md#quic-dependency-review), test direct SSH over QUIC with the existing Quinn/rustls/ring family. Keep these boundaries distinct:

1. **Provider adapter.** For each full handshake record actual TLS group, `CertificateVerify` scheme, credential type, validated identity and regular exporter availability separately. Compare [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) `X25519MLKEM768` and `SecP384r1MLKEM1024` where supported. Separate unsupported, untested and failed cases. TCP composites prove nothing about TLS.
2. **Versioned profile.** Fix credential requirements, label, ordered fields, canonical encoding, output length and failure rules together. Select exactly one profile before connecting. Preserve the [RPK v0 example](#public-synthetic-example) unchanged. Compare [PKIX with and without a repeated leaf key](quic-pkix-experiment.md#which-bytes-belong-in-the-exporter-context) using distinct experimental ALPNs and labels for incompatible trials. Test wrong names and invalid chains. No caller-defined fields, early exporter, 0-RTT, resumption, fallback or weaker trust retry.
3. **Readiness.** Enforce §1 independently of provider availability. Exercise test-only client-opened stream 0, bounded records, exact identifications, partial I/O, ordering and fatal errors. Stop at **binding inputs ready** pending independent P-04 review: no dummy SID, live SSH derivation, service acceptance or userauth. Compare regular [RFC 8446 §7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5) outputs only in memory under a test-only label, including [migration](quic-migration.md). Use synthetic offline vectors for proposed bindings.
4. **Authentication boundary.** After approval pass an opaque SID, never TLS secrets or general exporter access. Only RPK v0 fixes 32 bytes here; do not bake that size into shared code. Each future exporter purpose needs its own reviewed label and specification. Resolve service identity with shared certificates, destination-restricted agent proofs and how peers demonstrate agreement before relying on them.

### Incremental credit experiment

Use generic test records, not live authentication. Start with 4,096 bytes each of stream and connection credit; reduce each independently, fragment records and account cumulatively for identification, service and query bytes. With a 256-byte username the [signed payload maxima](tatami-ssh-pqc-roadmap.md#9d1--offline-infrastructure) are 4,206 and 7,795 bytes, or 4,210 and 7,799 with the proposed prefix. Check both with 32- and 1,024-byte SIDs: only signing input length changes. Consume into bounded storage and return credit before the full record arrives or both sides can stall. Require control progress under channel pressure. Maximum fixtures alone do not justify increasing startup credit.

## 1. Transport and trust gate

- Use QUIC v1 directly over UDP, without HTTP/3. Default to configurable port **22**. [IANA assigns UDP/22 to SSH](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?page=1); that does not standardize this binding.
- Offer and require exactly `tatami-ssh/0` (experimental ALPN bytes, no trailing NUL). Register an ALPN identifier before deployment and use a different identifier for incompatible wire revisions. [RFC 9001 §8.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-8.1) permits another authenticated agreement mechanism; this profile defines none. Without agreement, fail with TLS `no_application_protocol` (QUIC crypto error `0x0178`), not the post-handshake application failure `0x01`. Never infer the protocol from port, SNI or SSH-looking bytes, reinterpret a diagnostic connection or silently retry another transport. See [RFC 7301 §§3, 6](https://www.rfc-editor.org/rfc/rfc7301.html#section-3).
- Require a full TLS 1.3 handshake. Disable 0-RTT and session resumption at both ends; do not issue or use resumption tickets. Only use 1-RTT application data after local handshake completion, not merely when keys become available. The server gates processing on verifying the client Finished; this does **not** authenticate an SSH user. Handshake completion and QUIC handshake confirmation are distinct ([RFC 9001 §4.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1)).
- Before connecting, prepare exactly one policy: a read-only `known_hosts` lookup or an SSH SHA-256 fingerprint pin. Bind the ASCII-lowercased logical host, bare for port 22 and `[host]:port` otherwise. Never substitute SNI, a resolved address or a migrated path. The client offers only `RawPublicKey` in TLS `server_certificate_type`; require the server to select it. Reject omission or X.509 fallback. Strictly convert its DER SubjectPublicKeyInfo to the complete SSH public-key blob. Match that blob or its SSH fingerprint, **not** a hash of the DER. Require both policy acceptance and successful TLS proof of possession (`CertificateVerify`) and Finished verification before the client sends any SSH bytes. QUIC address validation proves neither. See [RFC 7250 §§3–4](https://www.rfc-editor.org/rfc/rfc7250.html#section-3) and [RFC 8446 §4.4](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4).
- QUIC/TLS supplies key establishment and packet protection. No SSH `KEXINIT`, method exchange, `NEWKEYS`, binary packet padding, SSH MAC or second encryption layer. No SSH transport compression at any stage.

**Key selection.** Start testing with Ed25519. How to select among multiple host keys and which key profile all endpoints must support remain open. Shared identity and trust policy are not a recommendation to reuse one RSA private key across schemes: SSH RSA/SHA-2 uses RSASSA-PKCS1-v1_5 ([RFC 8332 §3](https://www.rfc-editor.org/rfc/rfc8332.html#section-3)), whereas TLS 1.3 RSA `CertificateVerify` uses RSASSA-PSS ([RFC 8446 §4.4.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.3)). [RFC 8017 §6](https://www.rfc-editor.org/rfc/rfc8017.html#section-6) recommends using a given RSA key pair in only one scheme.

## 2. Finding the control stream

Reserve **stream ID 0**, the first client-initiated bidirectional stream, exclusively for SSH control for the life of the connection. Identify it by ID, not callback order. Offset zero in **each direction** starts a record length; there is no stream-type prefix. Keep both directions open through service acceptance and beyond. Never replace a failed control stream. No other application stream is allowed during this bootstrap.

As soon as credit permits, the client opens stream 0 and **writes its identification**, driving output without waiting for server application data or sending FIN. Allocating a local handle need not notify the peer. The client can immediately follow with the service request. The server sends its identification promptly after validating the client's, **without waiting for the request**. This also lets a client wait for the server identification before requesting service.

| Layout | Benefit | Cost and disposition |
|---|---|---|
| Fixed bidirectional stream 0 | One lifetime, deterministic demultiplexing, no preface or duplicate-role negotiation | Reserves the first client slot permanently; server cannot send first. Preferred for this single-purpose ALPN. |
| Explicitly typed streams | Flexible creation order and room for new stream roles | Needs a bounded prefix parser, duplicate/unknown-type rules and admission limits before the role is known. Still an option for later non-control streams. |
| Two unidirectional control streams | Both peers can send immediately and independently | Needs a slot and send credit in each direction, two recognition rules and paired failure handling. A bidirectional stream already has independent byte order per direction. |

### Recommended initial stream counts

| Advertiser | Parameter | Recommended value | Peer may initiate |
|---|---|---:|---|
| Server | `initial_max_streams_bidi` | 1 | Client control stream 0 only |
| Client | `initial_max_streams_bidi` | 0 | No server-initiated bidirectional streams |
| Both | `initial_max_streams_uni` | 0 | No unidirectional streams |

These are recommendations, not peer conformance checks. The server replies on stream 0 without opening a stream. If the server starts at zero, it must grant the first bidirectional slot with `MAX_STREAMS` without waiting for `V_C`. A larger grant does not permit additional SSH streams before full user authentication. Bound pre-authentication memory, stream state and pending work independently of peer grants.

A local open blocked for lack of credit is not a connection error. A peer exceeding the advertised QUIC stream count causes a transport `STREAM_LIMIT_ERROR`. Within granted credit, using a wrong stream during bootstrap is instead an SSH profile violation: close as in §4. See [RFC 9000 §4.6](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.6), [§21.8](https://www.rfc-editor.org/rfc/rfc9000.html#section-21.8) and [RFC 9308 §4.5](https://www.rfc-editor.org/rfc/rfc9308.html#section-4.5).

### Recommended startup credit

The base exchange needs at most **257 + 21 = 278 stream octets per direction**: `4 + 253` for identification and `4 + 1 + 4 + 12` for the service message. Recommend **at least 4,096 octets** of initial control-stream and connection-level credit in each direction to leave room for future bootstrap messages without an intervening update. This is not a peer minimum, permission to send additional records or a change to the separate 65,536-octet control payload ceiling.

The precedent is HTTP/3's recommendation of at least 1,024 octets per unidirectional stream and sufficient credit to avoid blocking control traffic ([RFC 9114 §6.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2) and [§6.2.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1)). The 4,096-octet value for this bidirectional control stream is Tatami's recommendation, not HTTP/3's.

| Advertiser | Transport parameter | Suggested initial grant |
|---|---|---:|

| Server | `initial_max_stream_data_bidi_remote` (client opens) | ≥ 4,096 |
| Client | `initial_max_stream_data_bidi_local` (client opens) | ≥ 4,096 |
| Both | `initial_max_data` | ≥ 4,096 |

`local` and `remote` are relative to the **advertiser**, not the sender of the bytes. Smaller or zero initial byte grants are valid. Both sides must grant stream and connection credit initially or via `MAX_STREAM_DATA` and `MAX_DATA` without first requiring the bytes they block. In particular, if the server grants zero initial stream data, the client needs a way to make stream 0 visible without payload (e.g. an empty STREAM frame without FIN) before the server can raise its limit. Do not assume an ordinary stream API exposes that option; prefer positive initial credit. Consume incrementally and replenish credit even for a partial header or body; waiting for a complete record can deadlock a small window. Bound transport and application buffers, keep driving credit updates and enforce the absolute deadline in §4 even while waiting to open stream 0. See [RFC 9308 §4.4](https://www.rfc-editor.org/rfc/rfc9308.html#section-4.4).

Later budget an extra client bidirectional slot for control in addition to channel concurrency. A dedicated stream does not reserve connection credit. Later scheduling must keep control traffic moving even when channels stall. See [RFC 9000 §§2–4](https://www.rfc-editor.org/rfc/rfc9000.html#section-2) and [§18.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2).

## 3. Record boundary and identification

QUIC delivers ordered bytes **within each stream direction**. A STREAM frame, UDP datagram, read or write may contain part of a record or several records. None is a record boundary ([RFC 9000 §2.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.2)).

| Property | A. SSH `uint32` length | B. QUIC variable-length integer |
|---|---|---|
| Prefix and range | Always 4 octets, big-endian; through 2^32 − 1 | 1, 2, 4 or 8 octets; through 2^62 − 1 |
| Cost here | 4 bytes for every record | 1 byte for a 17-byte service payload, 2 for a 253-byte identification, 4 for 65,536 bytes |
| Incremental parser | Collect exactly four bytes; reuse SSH integer decoding | Inspect high two bits, collect the indicated width, mask and decode; may reuse a QUIC codec if exposed |
| Canonical form | One encoding per length | [RFC 9000 §16](https://www.rfc-editor.org/rfc/rfc9000.html#section-16) generally permits wider encodings. This application would have to require shortest form or handle aliases. |
| Growth | Plenty of headroom under a small application cap | Larger range but no reason to admit larger allocations; no built-in record typing either |

**Recommend A.** The extra three bytes on a service message buy a fixed parser independent of the QUIC backend and the same layout as an [RFC 4251 §5](https://www.rfc-editor.org/rfc/rfc4251.html#section-5) `string`. Neither envelope by itself defines extensibility. Future message types need negotiated semantics, not a larger length field.

```text
uint32  N             number of payload octets, excluding this field
byte[N] payload       exactly one identification OR exactly one SSH message
```

The proposed **65,536-octet control payload ceiling** is a local design choice: bound per-record buffering and parsing work while leaving room for larger future control messages. It is neither a QUIC limit nor an inherited SSH/TCP packet size, and does not require preallocating 64 KiB. Apply tighter state limits **first**: identification `1..253` inclusive before syntax checks; the only successful service request and acceptance each require **exactly 17**. Neither length zero nor a sentinel for streaming is legal. A decoder needs only four header bytes and at most 253 payload bytes of scratch space during bootstrap. Check the unsigned length against the current state before conversion, addition, allocation or waiting for the body. Use checked sizes, bound any queued input and outstanding work, and consume one exact body before interpreting the next header in the new state. Retain partial input; never scan forward for a plausible boundary. Hand off any unread suffix at the service boundary without interpreting it as another bootstrap record.

### First record in each direction

The first payload is raw `SSH-2.0-softwareversion[ SP comments]` content, **not** a message number, nested string or line. Use [`tatami_ssh_wire::ident`](../crates/tatami_ssh_wire/src/ident.rs) for both encoding and parsing. Require the exact protocol token `2.0` in addition to syntax validation. Reject CR, LF and NUL anywhere. Preserve the exact sent and received content as `V_C` and `V_S` in client/server order, excluding the prefix length. Do not trim spaces, normalize, re-encode comments or conflate an absent comment with a trailing space. Treat comments as untrusted bytes, not display-ready text.

Compared with [RFC 4253 §4.2](https://www.rfc-editor.org/rfc/rfc4253.html#section-4.2), keep the content and the **253-octet** budget of a 255-octet line minus CRLF. The explicit length replaces CRLF; no LF-only variant or server prelude lines are needed because ALPN selects a binary protocol, not a human-readable TCP greeting. No SSH-1 compatibility negotiation or `1.99` exception ([§5.1](https://www.rfc-editor.org/rfc/rfc4253.html#section-5.1)). ALPN identifies the binding, not the two SSH implementations.

Position gives the first record its type. A tag could support alternative first records, but would add another discriminator with no choice to make here. After identification, dispatch only by SSH message number and state, never by testing for `SSH-`. In particular, `S` is also byte 83, a possible later SSH message number. Another identification during bootstrap fails the expected service grammar; it never restarts negotiation.

### Normal records

Keep the ordinary SSH message byte and all message-specific fields. For [RFC 4253 §10](https://www.rfc-editor.org/rfc/rfc4253.html#section-10), the payload is `byte 5` (`SSH_MSG_SERVICE_REQUEST`) or `byte 6` (`SSH_MSG_SERVICE_ACCEPT`) followed by the SSH `string` `ssh-userauth`. Check the inner length, exact case-sensitive name and full consumption. Example request in hex; acceptance changes only `05` to `06`:

```text
00 00 00 11  05  00 00 00 0c  73 73 68 2d 75 73 65 72 61 75 74 68
```

## 4. Bootstrap state machine

**Pipeline transmission, not trust decisions.** The client can send the two records of the first flight without an intervening response. The server can likewise return both records in one flight. This can save one application RTT compared with waiting for `V_S` before requesting service. The diagram shows two **possible** application flights after TLS, not required coalescing, packet boundaries or a requirement to wait for the whole flight.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    Note over C,S: Full TLS handshake and exact ALPN, no early data
    Note over C: Complete TLS and verify server identity and trust
    C->>S: Flight 1 on stream 0 — V_C then SERVICE_REQUEST ssh-userauth
    Note over S: Verify client Finished before processing SSH
    Note over S: Validate V_C and queue V_S immediately
    Note over S: Derive binding, then process request
    S->>C: Flight 2 on stream 0 — V_S then SERVICE_ACCEPT ssh-userauth
    Note over S: Hand off after committing acceptance to ordered output
    Note over C: Validate V_S, derive binding, then validate acceptance
    Note over C,S: Service selected, user not authenticated
```

### Sender obligations

- **Client:** after §1 succeeds, send `V_C` first. Send exactly one request for `ssh-userauth`, either immediately or after receiving `V_S`. This selects a service; it carries no user identity, credentials or proof and needs no derived binding. Do not send `SSH_MSG_USERAUTH_REQUEST` until local binding derivation succeeds, the matching acceptance is validated and any required host proof is verified.
- **Server:** send `V_S` promptly after validating `V_C`, even if no request has arrived. Never wait for acknowledgement of `V_S`. Queue acceptance only after successful local derivation and validation of the exact request for an available service. Do not delay `V_S` to fill a flight.

### Receiver transitions

| Local gate | Client | Server |
|---|---|---|
| Transport ready | Complete TLS, check ALPN and server trust. | Check ALPN and verify client Finished before processing SSH. |
| Identification | Validate `V_S` after sending `V_C`. | Validate `V_C` and send `V_S` on stream 0. |
| Binding inputs ready | Use authenticated context and exact `V_C`, `V_S` to derive locally before acting on acceptance. | Derive locally from the same role-ordered inputs before processing the request. |
| Service | Require an outstanding request and validate the matching acceptance. | Require the exact request and service availability; queue matching acceptance. |
| Handoff | Only after successful derivation and validated acceptance. | Only after committing the whole acceptance to ordered output ahead of any later records, not on peer acknowledgement. |

**Implementation stop: binding inputs ready.** Derivation and the remaining transitions await review of the §5 candidate; they are not a working service path. No dummy binding, diagnostic substitute or authentication bypass. Service acceptance is neither authentication nor evidence that both endpoints derived the same identifier.

QUIC orders bytes within each direction, not across directions. Decode in order and apply each record only when its local gate permits. Preserve the unsent suffix on short writes. Retain a bounded unread suffix when blocked, stop reading when storage or output capacity is exhausted, and resume buffered work before reading more. Do not infer when the peer saw a response from read boundaries, callbacks or acknowledgements. No authentication effects before handoff. On failure discard pending input and output.

For identical bytes and local prerequisites, changing read sizes must not change the outcome:

| Input or event | Expected local result |
|---|---|
| Split four-byte header | Retain the partial header; check length once complete, before collecting the body. |
| `V_C` + request in one read | Validate `V_C`, send `V_S`, derive, then process the request once. |
| `V_S` + acceptance in one read | Validate `V_S`, derive, then check acceptance against the outstanding request. |
| Request followed by a userauth suffix | A sender that skipped the wait violated its obligations. The receiver cannot infer this from coalescing. Commit acceptance before handing the suffix to userauth, exactly as for separate reads. |
| Binding fails with bytes buffered | Discard them and close; no service or authentication effects. |
| Client delays request until `V_S` | Server sends `V_S` independently and processes the later request under the same deadline. |

### Bootstrap message policy

After identification and before handoff, the base grammar is closed. Unlike [RFC 4253 §§10–11](https://www.rfc-editor.org/rfc/rfc4253.html#section-10), it uses QUIC connection close for termination and does not import generic SSH transport messages. The table applies **when processing a record**, not to an unread suffix destined for another state. `Close` means terminate bootstrap as below.

| SSH message | Proposed bootstrap treatment and receiver action |
|---|---|
| `SERVICE_REQUEST` / `SERVICE_ACCEPT` | Retain §10 fields. Accept only the exact service, role and state above. Close on mismatch or unavailable service. |
| `DISCONNECT` | Replaced by QUIC close. Close on receipt; send no SSH reply. |
| `IGNORE` / `DEBUG` | Forbidden, not skipped or displayed. Close. |
| `UNIMPLEMENTED` | Forbidden. Close; do not generate it. There is no global SSH packet sequence number to quote as required by §11.4. QUIC packet numbers and stream offsets are not substitutes. |
| `EXT_INFO` | No bootstrap negotiation point. Close; later extension rules remain open. |
| `KEXINIT` / `NEWKEYS` / KEX method messages | Replaced by QUIC/TLS key establishment and updates. Close. |
| Unknown or other out-of-phase types | Close rather than skip or answer with `UNIMPLEMENTED`. |

### Failure and time bounds

- Bound transport establishment separately. At local handshake completion start a single monotonic bootstrap deadline (suggested local default **10 seconds**, configurable, subject to an earlier caller deadline). Include waiting for stream 0, trust work still pending, binding and blocked writes. Never renew it on fragments, keepalives or progress; wake even without reads. A QUIC idle timer alone does not bound a trickling peer.
- Fail on a wrong stream, invalid length or syntax, unsupported version, duplicate identification, wrong service, trailing fields **inside** a record, or a malformed or out-of-phase record when processed. A following record sharing the same read is not a trailing field.
- Treat premature EOF, FIN even at a record boundary, `RESET_STREAM` or `STOP_SENDING` on control as terminal while the session is live. A partial header or body at EOF is truncation. Connection loss also ends the session. Never reopen control, transfer it to another stream or retain a partial login.
- Leave TLS alerts and QUIC transport violations to their respective layers. For a local bootstrap failure after establishment, discard pending SSH state and close the whole connection with a QUIC application `CONNECTION_CLOSE` when possible ([RFC 9000 §10.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2)). Propose application error `0x01` for bootstrap failure, local to this experimental ALPN, **not** a QUIC transport code. Keep detailed reasons local and bounded; never depend on delivery of a final SSH record or echo untrusted input.

## 5. Round 8B: session binding review

SSH user authentication needs a session identifier. TCP retains the first SSH exchange hash ([RFC 4253 §7.2](https://www.rfc-editor.org/rfc/rfc4253.html#section-7.2)). QUIC has no SSH key exchange. This candidate supplies the identifier without reproducing that hash, deriving SSH traffic keys or authenticating the user.

**Candidate for review only.** P-04 remains open. This is neither a standard nor an implemented Tatami feature.

### Derivation and encoding

```text
C = string(ALPN) || string(V_C) || string(V_S) || string(K_S)
SID = TLS-Exporter("EXPERIMENTAL-tatami-ssh-session-id-v0", C, 32)
```

Both endpoints concatenate the four [RFC 4251 §5](https://www.rfc-editor.org/rfc/rfc4251.html#section-5) binary strings in the order shown, independent of arrival order. Each `string` is a four-octet unsigned big-endian byte count followed by exactly that many octets. There is no outer wrapper around `C`.

- `ALPN` is the selected value `tatami-ssh/0`, without TLS list framing. Both ALPN and the exporter label are ASCII without a trailing NUL. The label is for private experimentation under [RFC 5705 §4](https://www.rfc-editor.org/rfc/rfc5705.html#section-4), distinct from the diagnostic probe. Track exporter-label registration separately from ALPN registration for publication.
- `V_C` and `V_S` are the exact validated §3 identification payloads, client then server, including all comments and spaces. Never reconstruct them from parsed fields. Include neither CRLF nor a record header in the payload; encode each length once.
- `K_S` is the complete canonical SSH public-key blob for the raw server key authenticated on this connection. The server uses the key it actually presented; the client converts the authenticated SPKI as in §1. For Ed25519, wrap `string("ssh-ed25519") || string(32-byte public key)` in **one** outer SSH string ([RFC 8709 §4](https://www.rfc-editor.org/rfc/rfc8709.html#section-4)). Exclude DER, textual key lines, fingerprints, trust-source details and local aliases. Require an unambiguous canonical mapping before extending this candidate beyond Ed25519.

Use this connection's **regular** TLS 1.3 exporter with the negotiated cipher suite's hash ([RFC 8446 §7.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.1) and [§7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5)). Pass `C` itself, not its digest. TLS hashes the context and supplies its internal label prefix. Never use the early exporter. This is not the [RFC 9266 §2](https://www.rfc-editor.org/rfc/rfc9266.html#section-2) `tls-exporter` channel binding.

The regular exporter secret covers the transcript through server Finished, including ALPN and server key material, but predates the SSH identifications. Including both identifications binds those later bytes. Repeating ALPN and `K_S` makes the SSH profile and key representation explicit at the cost of requiring canonical encoding. Neither repeated field independently authenticates the peer.

### Lifetime and use in user authentication

Apply §§1 and 4: complete the handshake, agree on ALPN, require client acceptance of server identity and trust, and require the server to verify client Finished. Each endpoint derives locally once both identifications are fixed and it has validated the peer's. The client may pipeline its service request; the server processes the request and the client acts on acceptance only after their respective local derivations succeed. Missing inputs or exporter failure take the §4 failure path, with no placeholder, alternate label or fallback.

Keep one SID across all streams, migration and QUIC key updates. Exclude addresses, connection IDs and key phases. Derive anew on reconnect. Pass only the 32 SID octets to the SSH engine, never TLS secrets or an exporter handle. Never log live SIDs or exporter values. There is no standalone SID record.

For [RFC 4252 §7](https://www.rfc-editor.org/rfc/rfc4252.html#section-7), the user's `publickey` signature covers these bytes in order:

```text
00 00 00 20 || SID || 0x32
|| string(user name) || string(service name) || string("publickey")
|| 0x01 || string(public key algorithm name) || string(user public-key blob)
```

The first four octets (hex) encode the length of the 32-byte SID. Neither that prefix nor the SID is sent as a request field. The request begins with `0x32` (decimal 50, `SSH_MSG_USERAUTH_REQUEST`); `0x01` is the signature-present boolean. The user public key is distinct in role from the server host key `K_S`. Exclude the signature field and QUIC framing from the signed input.

No separate confirmation message is proposed for this public-key path. Service acceptance does not prove agreement. Verifying the user signature against the server's local SID tests agreement at the server; the client receives no separate server-signed confirmation. Revisit this before adding methods without a session-bound signature.

### Public synthetic example

These public test data check serialization and exporter calculation, not a handshake or a way to obtain live secrets. Use the [RFC 8032 §7.1 TEST 1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1) public key, ALPN `tatami-ssh/0`, `V_C` = `SSH-2.0-client` and `V_S` = `SSH-2.0-server test`. The four encoded fields concatenate to 112 octets; the final field contains a 51-octet blob. Ignore line breaks in this hex encoding of `C`:

```text
0000000c746174616d692d7373682f30
0000000e5353482d322e302d636c69656e74
000000135353482d322e302d7365727665722074657374
000000330000000b7373682d6564323535313900000020
d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
```

For this fixture only, use SHA-256 and the synthetic 32-byte `exporter_master_secret` containing `0x00, 0x01, …, 0x1f` in order. Start directly at RFC 8446 §7.5 with that secret and the exact label above, not at the handshake key schedule. The digest below checks serialization only.

```text
SHA-256(C)
05369c596ea01ffe61ffb484491f5c1a157a61df6cef856fb26cd7402d54f742
SID
c566f15312485681945e84df9178e25922078c405983cfd66a3686cc1a76811b
SID if only V_C and V_S are exchanged (incorrect role order)
04dbe4a117adfbcedcdca93cf6f4491587b1bdffd9703c8327f30e9099a21aa3
SID if only V_S gains one trailing 0x20 (length 20, C length 113)
f0eeab22da3681af9614aec63e1ea82b6039fe93d15a426a10cf827274c305f5
```

Each mutation starts from the original fixture, not the preceding variant. Swapping identical strings would not change `C`. These checks do not authorize alternative live profiles.

**Review evidence.** The [Round 8B.3 offline test](../crates/tatami_ssh_quic/tests/session_binding_vectors.rs) reproduces the public 112-octet `C`, its SHA-256 digest and all three SIDs (baseline, exchanged identifications, and a trailing space in `V_S`). It also checks serialization of two 253-octet identifications, not enforcement of the limit. This is not a QUIC login. Security review, reproduction by a second implementation and interoperability with an independent peer are still required.

Plan tests for different valid host keys, identification length enforcement, rejection of wrong ALPN before derivation, freshness on reconnect and stability across migration and key updates. The [Round 8B.1 SSH-pin test](../crates/tatami_ssh_quic/tests/host_key.rs) demonstrates only peer agreement and reconnect freshness under a diagnostic label with an SSH pin, not this construction.

### Agent compatibility question

[Round 9](agent-and-key-policy.md) targets ordinary signing with an existing agent. That does not establish compatibility with [OpenSSH destination restrictions](https://www.openssh.org/agent-restrict.html). Require evidence of signing authorization with an unmodified agent before claiming restricted-key support. Never silently relax constraints.

OpenSSH's [`session-bind@openssh.com`](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.agent) lets an agent check a host-key signature over a session identifier without knowing the socket type. [The agent](https://github.com/openssh/openssh-portable/blob/master/ssh-agent.c) verifies the **raw identifier octets**, not the SSH `string` length prefix used to carry them. TLS `CertificateVerify` signs a TLS context and transcript hash, not this identifier. Neither that TLS proof nor an SSH host proof is the user's authentication signature.

**Candidate for review, not part of the base grammar:** the server could produce an SSH signature using the same host key authenticated by TLS, over the **raw 32 octets of its locally derived, connection-specific SID**, without an SSH string length prefix. Never sign a peer-supplied SID. Put domain separation in the derivation, not a prefix on the signed bytes. Derive the identifier independently of this signature. The client must verify the proof locally against its own identifier and the authenticated host key before using it with the agent. If local policy requires a proof that the profile cannot supply or the client cannot verify, fail that path without relaxing restrictions.

**Round 8B key-policy question:** evaluate Ed25519 first. Separate TCP and QUIC RSA keys alone do not resolve cross-scheme use. Even a QUIC-only RSA key could sign TLS `CertificateVerify` with PSS ([RFC 8446 §4.4.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.3)) and the candidate SSH proof with PKCS#1 v1.5 ([RFC 8332 §3](https://www.rfc-editor.org/rfc/rfc8332.html#section-3)). Review that combination against [RFC 8017 §6](https://www.rfc-editor.org/rfc/rfc8017.html#section-6) before selecting a key profile.

A separately specified proof record could follow `V_S` and precede `SERVICE_ACCEPT` in the same server flight. Keep the acceptance payload at 17 octets. **Do not send an unsolicited proof in this profile.** Round 8B must verify whether the proposed server host signature, all proof fields and framing fit alongside the maximum base exchange within the client's recommended initial stream and connection grants. At 4,096 octets, that leaves `4,096 − 278 = 3,818` octets for the complete proof record if no other data consumes credit. It also costs another server signature before user authentication; a TLS-only signer may not support SSH signatures at all. Round 8B must evaluate signer availability, mandatory versus negotiated use, signaling, downgrade resistance, encoding and size limits before defining any record.

**Separate end-to-end review, not a compatibility claim:** require an authorization test with an unmodified OpenSSH `ssh-agent` and a disposable destination-restricted key. Check actual authorization of a userauth signing request, not just a successful session-bind response. Expect signing for a valid proof and allowed destination; require refusal or safe local failure for a mismatched host or session, a denied destination, or unavailable proof. Test forwarded agent chains and host-bound userauth separately.

## 6. Beyond service acceptance

### Stream limits and user authentication

**Proposal for the later channel profile.** Bootstrap ends at service acceptance. The §4 implementation stop at binding inputs ready remains in force pending review of §5.

The server should defer additional client bidirectional slots until **full** authentication. Neither `SERVICE_ACCEPT`, a failed method nor partial multi-factor success triggers the grant ([RFC 4252 §5.1](https://www.rfc-editor.org/rfc/rfc4252.html#section-5.1)). On success, promptly grant enough slots for operations allowed by policy. Never wait for `STREAMS_BLOCKED` to grant credit needed for progress. The server can queue QUIC `MAX_STREAMS` (bidirectional frame type `0x12`, not an SSH message) alongside `SSH_MSG_USERAUTH_SUCCESS`. Either can arrive first. No extra acknowledgement is required, but waiting for the other condition can still add latency.

The client must **both** process `SSH_MSG_USERAUTH_SUCCESS` **and** have a free bidirectional slot before initiating a channel stream. Neither implies the other. Stream counts govern opening streams; byte credit governs sending bytes. Neither authorizes a channel or an operation such as running a shell. Each endpoint must separately enforce SSH admission policy and bound pending opens.

**Counting example.** With only stream 0 ever opened, ten client channel slots require a cumulative limit of **11**, not a delta of 10. Client bidirectional IDs are 0, 4, 8, …, 40. Reserve the control slot when sizing concurrency: a limit kept at 1 leaves no client channel stream. After one channel stream fully retires, raising the limit to 12 permits ID 44. Closing never recycles an ID. The effective wire limit cannot decrease; tighter policy can restrict admissions and future grants, not revoke credit already advertised. See [RFC 9000 §2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.1) and [§19.11](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.11).

The client may grant server-initiated slots when enabling remote forwarding or other approved features. Cancellation cannot recall that credit. Ordering opens relative to authorization and cancellation remains unresolved, as do OPEN placement and SSH-window mapping.

### Planned tests for the later profile

| Case | Expected local action |
|---|---|
| Credit before success | Client records credit but waits for authenticated success before opening. |
| Success before credit | Client waits for a slot; server grants proactively without a blocked notification. |
| Partial authentication | Server withholds additional slots; client continues authentication on stream 0. |
| Excess initial credit | Accept the grant, not extra bootstrap streams. Close on a wrong stream under §4. |
| Zero initial slots | Server grants the first slot without waiting for identification; client opens stream 0 within the deadline. |
| Replenishment | After a channel retires, grant the next cumulative slot if policy permits; keep stream 0 open. |
| Channel denied despite credit | Enforce SSH refusal; do not start the requested operation. |

### Other open mapping questions

- Keep stream 0 available for global requests and ordered replies ([RFC 4254 §4](https://www.rfc-editor.org/rfc/rfc4254.html#section-4)). Future capabilities need explicit advertisement, timing and downgrade rules: [RFC 8308 §2](https://www.rfc-editor.org/rfc/rfc8308.html#section-2) relies on SSH KEX milestones absent here. Do not insert unsolicited `EXT_INFO` into this sequence.
- A later channel profile could reuse the envelope around ordinary SSH channel messages on one bidirectional stream per channel. QUIC stream IDs are not SSH channel numbers; opening a stream does not grant permission. **Open:** where OPEN and its replies travel, association and admission, channel record limits, SSH windows versus QUIC credit, EOF/close semantics and ordering across streams. In particular, control-stream reply order alone cannot settle dependencies with a channel on another stream.
- [QUIC migration](https://www.rfc-editor.org/rfc/rfc9000.html#section-9) may change paths and connection IDs, not the logical host, stream 0 or binding. [QUIC key updates](https://www.rfc-editor.org/rfc/rfc9001.html#section-6) change 1-RTT protection without SSH reauthentication or a new binding. They are not a fresh SSH key agreement. A new connection starts over; no session resurrection.

## 6. Round 9E results

**31 December 2026 · in-memory experiments, P-04 still open.** Tatami at both ends on `quinn-proto` 0.11.19 and `rustls` 0.23.46, virtual time, no sockets, behind `test-util`. No session identifier was derived from a live connection; no service, authentication or channel message was processed. The diagnostic CLI still opens no stream.

### TLS selections

One profile and one group per attempt, no retry ([`tls_profiles.rs`](../crates/tatami_ssh_quic/tests/tls_profiles.rs)). Quinn hides the negotiated group, so a delegating wrapper records which shared secret each side computed. Each side also offered only that group.

| | RPK v0 | PKIX with key | PKIX without key |
|---|---|---|---|
| Selected ALPN, both ends | `tatami-ssh/0` | `tatami-ssh-pkix-key-trial/0` | `tatami-ssh-pkix-trial/0` |
| Credential seen by the client | Raw Ed25519 key | X.509 Ed25519 leaf | X.509 Ed25519 leaf |
| Identity decision | SSH pin or `known_hosts` | Private root, name, time, purpose | Same |
| Chain signature | None | Ed25519 | Ed25519 |
| Verified `CertificateVerify` | Ed25519 | Ed25519 | Ed25519 |
| X25519, P-256, P-384 on `ring` | Completed | Completed | Completed |
| `X25519MLKEM768` on `ring` | Unsupported, explicit error | Same | Same |
| `X25519MLKEM768` on [AWS-LC](crypto-provider-audit.md#results-9e0-2026-12-31), disposable | Completed | Completed | Completed |
| `SecP384r1MLKEM1024` | Unsupported by both providers | Same | Same |
| Regular exporter agreement | Yes | Yes | Yes |

Revocation was **not checked** for X.509. Exporter comparisons used a separate test label and stayed in memory; label, context and a fresh connection each changed the output. On the shipped `ring` provider, restricting `kx_groups` to `X25519MLKEM768` (or `0x11ed`) fails locally at `rustls` configuration time (`no kx groups configured`) before any handshake begins; on `ring`, wire negotiation refusal without fallback was shown between disjoint classical groups (`X25519` versus `secp384r1`). Only the separate disposable [AWS-LC comparison](crypto-provider-audit.md#results-9e0-2026-12-31) exercised a hybrid-only client against a classical-only (`X25519` or `ring`) peer on the wire, failing without fallback; that build is not part of the shipped dependency graph. Composite SSH keys as TLS credentials remain untested.

### Identification exchange

[`bootstrap.rs`](../crates/tatami_ssh_quic/src/bootstrap.rs) is a portable state machine; [`control.rs`](../crates/tatami_ssh_quic/src/diag/control.rs) connects it to stream 0. Both ends reached identical inputs: profile, exact `V_C`, exact `V_S` and the authenticated server key.

- A blocked first stream waits; an independent later grant releases it. Every split point, single-byte reads and 1-, 3- and 5-byte windows gave the same result.
- Up to 512 bytes after the identification are kept and never interpreted. A coalesced service request produced only `V_S`. When trailing input fills all 512 suffix bytes (`room() == 0`), the stream-0 adapter stops reading and `routed::read` returns `Open` on filling its allowance without delaying readiness for a hypothetical future `FIN`: any ordered bytes or ordered `FIN` beyond byte 512 remain preserved unread in `RecvStream(0)` immediately behind `suffix()` for the post-handoff consumer, whereas a `FIN` before the 512-byte cap fails immediately with `Finished` and an abortive `RESET_STREAM` is surfaced immediately even at zero room via `received_reset()`.
- Lengths 0 and 254 and above, other versions, CR/LF/NUL, FIN (mid-record or at a boundary), `RESET_STREAM`, `STOP_SENDING`, any other stream within spare credit, connection loss, a trickling peer and a stalled write all ended the attempt. Local failures close with `0x01` and a fixed reason.
- Unmet preconditions (Finished, trust, ALPN, credential type, canonical key) prevent the exchange from starting.

The server cannot observe the client's trust decision; its own precondition covers only what it can verify.

### Startup credit

Generic records of realistic size under a separate ALPN ([`credit.rs`](../crates/tatami_ssh_quic/tests/credit.rs)), cumulative over identification, service, query and signed request, and their replies:

| Scheme | To server (bytes) | To server at 4,096/4,096 (`MAX_DATA` / `MAX_STREAM_DATA` frames, blocked) | To client (bytes) | To client at 4,096/4,096 (`MAX_DATA` / `MAX_STREAM_DATA` frames, blocked) |
|---|---:|---|---:|---|
| ML-DSA-44/Ed25519 | 6,183 | 1 / 1, blocked then resumed | 1,686 | 0 / 0, unblocked |
| ML-DSA-87/P-384 | 11,115 | 2 / 2, blocked then resumed | 3,029 | 0 / 0, unblocked |

Stream and connection limits were varied separately down to 64 bytes; when both limits bound (`stream == connection`), both `MAX_DATA` and `MAX_STREAM_DATA` advanced. The sender never had more unread bytes outstanding than the tighter limit, and the receiver held at most the one current record. Credit arrived before a large record was complete in every constrained case. Reading a 1,024-byte body prefix of a 7,795-byte record and pausing across a blocked interval triggered zero partial effects, held at most 1,024 body bytes, completed the single record on resumption, and timed out without spinning when kept paused. Request sizes do not change with a 32- or 1,024-byte session identifier; only the signing input does.

**Keep 4,096.** It covers everything up to and including the largest query, and every reply measured here (`1,686` and `3,029` bytes fit without updates). The `1 / 1` and `2 / 2` frame counts towards the server are `quinn-proto` 0.11.19 fixture observations with 512-byte chunk reads (distinguishing `MAX_DATA` / `MAX_STREAM_DATA` frames from credit increments): [RFC 9000 §4.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.2) leaves the timing and size of flow-control grants to each implementation. Keeping control moving while channels consume connection credit is untested and belongs to 11B.

### Exporter candidates

[`profile.rs`](../crates/tatami_ssh_quic/src/profile.rs) is a closed set; callers choose a profile, never a label or field. Offline values use the synthetic secret of §5 and match [a standard-library Python implementation](../scripts/session-binding-vectors.py) (run it to print all 14 vectors). RPK v0 is unchanged.

| Profile | Label | `C` octets | SHA-256(`C`) | Synthetic output |
|---|---|---:|---|---|
| RPK v0 | `EXPERIMENTAL-tatami-ssh-session-id-v0` | 112 | `05369c59…`, see §5 | `c566f153…`, see §5 |
| PKIX with key | `EXPERIMENTAL-tatami-ssh-pkix-key-session-id-v0` | 127 | `da1940be4ed611476b4ff813d726915242adb5516588230f7c5ef9475e8e1883` | `e204293cdb1cc9c63ee2d68d049f27b6c5fbc5c7bb00af2dbb41daea0c6fed58` |
| PKIX without key | `EXPERIMENTAL-tatami-ssh-pkix-session-id-v0` | 68 | `bbcfc4715dbb37d9be67962b463a5bf91832d1802f61a1101d1d18980227906a` | `999765ef8479d4d5e64d466c6afbd1b34d93608794be6f9d35b0c2cb1147215f` |

| Question | Assessment |
|---|---|
| What does the regular exporter already cover? | The transcript through server Finished: offered and selected ALPN, SNI if sent, the credential and `CertificateVerify`. |
| What do the identifications add? | They follow the handshake, so only the context can bind them. Required in every candidate. |
| Why repeat ALPN? | Redundant with the transcript. Four octets plus the name make the profile explicit and separate vectors even if a label were reused. |
| Why repeat the key? | Makes the SSH form of the identity explicit. Costs one canonical SSH encoding for every future TLS key type; none exists for composites today. Adds no authentication. |
| What is left out? | Addresses, connection IDs, key phases, local aliases, trust anchors and built chains: they change, are local, or the peers cannot agree on them. |
| Which name was meant? | Not bound. The server does not learn the client's reference name; SNI is absent for IP names. If a shared certificate needs it, a new versioned profile must carry the name to the server, have it checked against the server's own list, and encode that exact value on both sides. |
| Do both ends agree? | Known to the server only when it verifies a user signature over its own SID. Password-like methods would need a separate confirmation step first. |
| Agent destination restrictions? | Unresolved. They need an SSH host signature over the SID; TLS `CertificateVerify` is not one. Restricted agents must keep refusing. |
| Other exporter uses? | One reviewed label per purpose. Never reuse the SID label or output. |

### Recommendation for P-04 review

Review **RPK v0 as written** for raw keys, and **PKIX without a repeated key** for certificates. Drop PKIX with key unless review finds a requirement for an explicit SSH key field. Passing vectors do not approve either.

Still missing: independent cryptographic review; a second implementation and peer; a decision on service identity and restricted agents; a supported hybrid TLS provider for deployments that require one; behaviour with larger credentials and chains. ALPN registration and [exporter-label registration](https://www.rfc-editor.org/rfc/rfc5705.html#section-4) are separate steps, and nothing is registered. The SID length belongs to the profile: shared code should receive opaque bytes.
