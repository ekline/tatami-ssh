# TCP rekey: scope and acceptance criteria

**Rounds 7A–7B:** the TCP client library supports repeated key exchange on the same protected stream after `ssh-userauth` acceptance. Scheduling is opt-in at handoff. Either endpoint can initiate; crossed proposals complete one exchange. `tatami handshake` and `run_handshake` remain short diagnostics: they disconnect at acceptance and report `RekeyNotSupported` for a pre-handoff rekey request. Service acceptance is not login.

## Driving the handed-off service

With portable `kex`, drive `ClientHandshake::step_until_service` until `None`, then call `into_service`. With `std,kex`, `establish_service` returns the blocking `TcpStream` with its original timeouts and a `ServiceTransport`. Both preserve unread input. Choose scheduling at acceptance, before starting any rekey.

**Migrating from 7A.** Doing nothing keeps the bounded API: `request_rekey()`, `step(rng)`, `feed(bytes)` and `send(payload)` with caller-owned I/O and deadlines, manual or peer initiation only. `HandshakeConfig::max_protected_packets` defaults to **64 per direction over the connection**, not per key. This also bounds initial negotiation, before scheduling is available. At scheduled handoff choose explicitly:

- `LifetimeQuota::Keep` retains that limit, including any caller-supplied cap.
- `LifetimeQuota::Packets(n)` replaces it with a positive per-direction total, not an additional allowance. Neither existing total may exceed `n`.
- `LifetimeQuota::Unlimited` removes only the lifetime quota. Use this for a long-lived connection without an application packet cap; hard key limits still apply.

Totals include protected negotiation, control and rekey packets. Neither rekey nor strict sequence resets replenish them. Even a scheduled exchange can fail if the quota runs out mid-exchange.

### Blocking driver

This `std,kex` example takes a connected socket, configured trust policy and an absolute application deadline for the live phase. Establishment has its own `HandshakeIo` timeout. Capture `started` **before** establishment so both initial keys age conservatively. Give the driver exclusive use of the untouched pair; it sets socket timeouts.

```rust
use std::{net::TcpStream, time::Instant};
use tatami_ssh_keys::trust::HostTrustPolicy;
use tatami_ssh_tcp::{
    handshake::{HandshakeConfig, LifetimeQuota, RekeyPolicy},
    io::handshake::{establish_service, HandshakeIo, ServiceConnection, ServiceEvent},
};

fn receive_until(stream: TcpStream, trust: &dyn HostTrustPolicy,
                 deadline: Instant, mut deliver: impl FnMut(Vec<u8>))
    -> Result<(), Box<dyn std::error::Error>>
{
    let started = Instant::now();
    let pair = establish_service(stream, HandshakeConfig::default(), trust,
                                 None, &HandshakeIo::default())
        .map_err(|end| end.label())?;
    let mut live = ServiceConnection::new(pair, started, RekeyPolicy::default(),
                                          LifetimeQuota::Unlimited)?;
    loop {
        match live.drive(deadline)? {
            ServiceEvent::Payload(bytes) => deliver(bytes),
            ServiceEvent::Rekeyed => continue,
        }
    }
}
```

**No background worker.** Call `drive` even when idle or send-only, and again after handling each event: more input may be buffered. `drive` blocks until a payload, completed rekey or error. `request_rekey()` only arms a request; drive immediately. `send(payload, deadline)` writes a whole service message (including its message number), never reads. On success never resend, even if the packet crossed a threshold; drive promptly if `is_rekeying()`. Only `ServiceIoError::Busy` leaves a send unaccepted: retain it unchanged, deliver in-flight payloads in order through `Rekeyed`, then retry.

Keep the same absolute `Instant` across calls for one operation. Each blocking attempt uses the earlier of that deadline and the transport wake-up, rechecking after interruptions and short I/O. An age wake-up starts work, **not** a fatal read timeout. Do not use `next_wakeup()` as a polling deadline: caller expiry (`ServiceIoError::TimedOut`) and exchange expiry (`ServiceIoError::Schedule(ScheduleError::TimedOut)`) both discard socket and keys. Subsequent operations return `Closed`.

When waiting on an external event alongside SSH traffic (such as an SSH agent confirmation or cancellation token during user authentication), call `ServiceConnection::drive_until(poll_until, deadline)`. It drains buffered packets, finishes any sealed packet write (bounded by `deadline`), honors any earlier rekey wake-up, and returns `Ok(DriveOutcome::Idle)` if `poll_until` arrives while waiting for fresh socket reads — keeping the connection healthy while `deadline` remains the hard terminal bound. `ServiceConnection::disconnect(deadline)` seals and writes a final protected `DISCONNECT` (`BY_APPLICATION`) and shuts down the socket.

### Resumable command driver

`CheckedClient::exec` consumes the authenticated socket internally. A [nonblocking service owner](../crates/tatami_ssh_tcp/src/io/handshake/duplex.rs) retains the same scheduler, buffered input, clock origin and keys. The checked API exposes neither an unrestricted sender nor that owner. A poll attempts at most one socket write, one transport step and one read of up to 8,192 bytes. Idle is not timeout. There is no helper thread. Existing blocking methods are unchanged.

A pre-acceptance `Busy` leaves the front intent intact. Acceptance seals once, including a threshold-crossing send. Resume only the ciphertext suffix after short writes. At most one service packet and the initial two-packet rekey flight can be outstanding; never splice another packet into a partial write. In-flight service data can still arrive before the peer proposal. [Local queue pressure](channel-matrix.md#4-checked-tcp-session-10b) holds one complete inbound message until capacity changes. Later TCP data, control and rekey cannot pass it; a long stall can end the operation.

The earlier of the fixed operation deadline and monotonic policy expiry covers OPEN through disconnect, including rekeys, retries and output drain. The scheduler also enforces its own completion limit. The driver checks cancellation around callbacks and polls, backing off for at most 1 ms on idle. Scheduling delay, synchronous verification and caller code are outside that sleep bound: `CommandIo` and `on_use` must return promptly. Stalls use `WouldBlock`; broken pipes, timeouts, cancellation, expiry and ambiguous writes drop the connection without replay.

### Portable driver

With `kex` (`no_std + alloc`), supply nondecreasing `Duration` offsets from one monotonic origin. Sample `initial_at` before the handshake and `now` at handoff. Scheduling evaluates existing usage and age immediately.

```rust
use core::time::Duration;
use tatami_ssh_tcp::handshake::{
    LifetimeQuota, RekeyPolicy, ScheduleError, ScheduledTransport, ServiceTransport,
};

fn schedule(service: ServiceTransport, initial_at: Duration, now: Duration)
    -> Result<ScheduledTransport, ScheduleError>
{
    service.schedule(RekeyPolicy::default(), LifetimeQuota::Packets(1_000_000),
                     initial_at, now)
}
```

- Drive `step(now, rng)` with fresh time and a cryptographic RNG until `ServiceStep::NeedInput`. Deliver `Payload` once; step again after it and `Rekeyed`. Read at most `room()` and call `feed(now, bytes)` only for received bytes.
- Write every `Write(bytes)` and successful `send(now, payload)` exactly once in order. One peer start can produce two packets in one write. Finish the sealed suffix before stepping, even if a timer fires mid-write. Drive promptly after `request_rekey(now)` or a send that arms rekey. Only `ScheduleError::Service(ServiceError::Busy)` permits retry after `Rekeyed`.
- Bound waits by the earlier of your operation deadline and `next_wakeup()` (an **absolute offset**). Even without socket activity, call `tick(now)` at wake-up, including during partial writes. It checks deadlines and arms requests without I/O; resume stepping as soon as writes drain. Backwards time or deadline overflow gives `InvalidTime`. On EOF, timeout or any terminal failure discard stream and transport together. `disconnect(now)` consumes the transport and returns the final packet to write.

## Keep the connection, replace the traffic keys

- **Connection.** Keep the original identification strings, first exchange hash as session ID, accepted service, extension state and initial strict-KEX decision. Do not repeat banners, service negotiation, initial markers or the first `EXT_INFO` opportunity. Later peer markers cannot change strictness. For [RFC 8308 §2.4](https://datatracker.ietf.org/doc/html/rfc8308#section-2.4)'s second `EXT_INFO` opportunity, `allow_late_ext_info()` (on `ServiceTransport`, `ScheduledTransport` and `ServiceConnection`) opens a one-shot window only while awaiting a signed `ssh-userauth` reply: one validated `EXT_INFO` is accepted, `SSH_MSG_USERAUTH_SUCCESS` must follow immediately, and the new summary replaces any earlier `EXT_INFO`. A rekey alone never opens this window, and once `USERAUTH_SUCCESS` arrives it cannot be reopened.
- **Trust.** Before local `NEWKEYS`, require a fresh signature verified by the retained provider under the negotiated scheme and the exact original trusted SSH public-key blob, not a fingerprint. [RFC 4253 §9](https://www.rfc-editor.org/rfc/rfc4253.html#section-9) permits key changes; **Tatami local policy (W-46)** requires a new connection even for a listed rotation key.
- **Exchange.** Preserve `PreferHybrid`, `RequireHybrid` or `ClassicalOnly`; never retry a failure with a downgrade. Generate a fresh cookie, X25519 scalar and, for hybrid, ML-KEM-768 key material independently of padding. Hash the exact new proposals and fresh shares. Use the new `K` (hybrid SSH `string`, classical `mpint`) and `H` with the first session ID for derivation. Compression stays `none` (W-44).
- **Ordering.** Deliver in-flight service messages once, in order, until peer `KEXINIT`, even after local `KEXINIT`. A second peer proposal during the exchange is fatal.
- **Wrong guess.** With `first_kex_packet_follows` set and a wrong guess, [RFC 4253 §7.1](https://www.rfc-editor.org/rfc/rfc4253.html#section-7.1) specifies the **next packet**, not the next method reply. After packet checks and accounting, discard a method packet (30–49) or `IGNORE`/`DEBUG`/`UNIMPLEMENTED` without decoding its body. Those generic messages remain fatal during [strict initial KEX](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-strict-kex-03#section-3.2), not on rekey. As local policy, Tatami keeps `DISCONNECT` terminal and rejects duplicate proposals, premature `NEWKEYS`, service data and unsupported messages even in this slot.
- **Direction.** Protect KEX packets through `NEWKEYS` with the active AES-128-GCM keys. Switch outbound after sealing local `NEWKEYS`, inbound after authenticating and consuming peer `NEWKEYS`. Only [strict KEX](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-strict-kex-03#section-3.3) resets that direction's SSH sequence number, on both initial exchange and rekey. Each new GCM counter starts from its new IV, never reset under an old key.

## Limits and evidence

**Soft policy (W-47).** `RekeyPolicy::default()` triggers when either key reaches `max_bytes = 1_000_000_000`, `max_packets = 2^23` or `max_age = 3600 s`, whichever comes first. The byte and age choices follow [RFC 4253 §9](https://www.rfc-editor.org/rfc/rfc4253.html#section-9). The packet trigger limits small-message workloads to half the local hard packet budget before scheduling. These are local choices, not limits mandated by [RFC 4344 §3](https://www.rfc-editor.org/rfc/rfc4344.html#section-3) or [RFC 5647](https://www.rfc-editor.org/rfc/rfc5647.html); the wire profile remains `aes128-gcm@openssh.com`.

**Completion.** Automatic, manual and peer starts coalesce. One `completion_timeout` (default **30 s**) starts when a local request becomes pending or peer initiation is processed, before the first blocking rekey write. It replaces the age wake-up until both directions finish. Duplicate triggers, partial progress, `IGNORE` and one-sided rollover never extend it. If the new outbound key has already aged out at peer rollover, fail rather than indefinitely delaying a pending send.

**Accounting.** `sent()` and `received()` expose `KeyUsage` from initial installation, including `EXT_INFO` and service negotiation. Count each sealed or authenticated packet once, including internally consumed `IGNORE`/`DEBUG` and KEX. Charge the full protected wire size (4-byte length + padded body + 16-byte tag), not payload length or I/O calls. Partial reads, short writes and backpressure do not add charges. Each `NEWKEYS` belongs to the old key; reset only that direction's usage and installation time at its switch, not both at `Rekeyed`.

**Hard bounds.** Per directional key, allow at most **2^31 protected wire bytes** and **2^24 packets**. These local ceilings bound bulk data and invocation count separately, well below SSH sequence wrap for one key. Actual GCM capacity may be smaller: `u64::MAX - current_counter` invocations remain because the last value is never used. SSH sequence numbers are not nonce budgets. Validate framing and check capacity before cryptographic use, including internal writes and inbound KEX. Never resume on an exhausted key.

**Reserve.** All four policy fields must be positive. For `W = max_packet_length + 4 + 16`, require `max_bytes + 5 × W ≤ 2^31` and `max_packets + 5 ≤ 2^24`. Budget one maximum threshold-crossing packet plus `KEXINIT`, a possible wrong guess, a method packet (including hybrid) and `NEWKEYS`. This is headroom, not a guarantee: the peer may have unbounded in-flight traffic. Fewer than five remaining invocations can force early rekey; insufficient capacity for mandatory traffic or a fresh unused key below reserve fails closed. Per-packet checks remain authoritative throughout.

**Scripted evidence (test assertions).** `handshake/rekey_tests.rs` sets a 16-packet trigger and checks **128 ordered service payloads each way and eight automatic rekeys** on one connection in each strict and non-strict run. The independent peer checks ciphertext across changes; tests check the original session ID, host blob, extensions and uninterrupted service, split old-key `NEWKEYS` followed by buffered new-key data, sequence state and busy/retry. Separate cases cover one-way thresholds, control-only bursts, quotas, exhaustion and hybrid rollover (`hybrid_rekey_tests.rs`).

In `io/handshake.rs` the virtual clock starts live I/O at 2 ms: idle age produces one `KEXINIT` at 10 ms and silence expires at 16 ms. A request at 2 ms expires at 8 ms despite a stalled first write, interruptions or trickled reads. An earlier caller deadline wins. These are synthetic timelines, not wall-clock measurements.

**OpenSSH:** the [10.7p2 matrix](tatami-ssh-pqc-roadmap.md#9d2--tcp-interoperability) demonstrates client-requested protected rekey after login for both combined composite rows and both separate composite-host/Ed25519-user `known_hosts` cases. These are not automatic or peer-initiated rekeys under load. OpenSSH 10.2p1's [`ssh_packet_need_rekeying`](https://github.com/openssh/openssh-portable/blob/V_10_2_P1/packet.c) skips automatic rekey before authentication even with a small `RekeyLimit`. The following live evidence is post-authentication and separate from that matrix.

### Checked command evidence

Linux, non-root loopback, stock OpenSSH 10.6p1, `std,kex`, Ed25519 host and user signatures. Both runs passed independently: `make test-login` pinned `curve25519-sha256` for the command proof; `TATAMI_REQUIRE_OPENSSH_HYBRID=1 make test-login` pinned `mlkem768x25519-sha256`. No fallback. The [fixture](../crates/tatami_ssh/tests/openssh_agent_login/command.rs) uses fresh connections, an isolated agent and an exact pinned host. The key forces a fixed Python helper; no PTY, user rc, forwarding or interpretation of the supplied command by the helper. `sshd -T` checks the separate one-session profile.

| Rekey during exec | Bytes verified **per stream** (stdin, stdout, stderr) | First post-start KEXINIT in server log |
|---|---:|---|
| Explicit client request | 6,291,593 | Received |
| Client automatic threshold 1,572,864 protected bytes | 1,048,713 | Received |
| Server `RekeyLimit=1572864` | 1,048,713 | Sent |

Each case recorded one authentication, one command start, both `NEWKEYS` directions, and exactly five `on_use` events: initial KEX and host, user, then rekey KEX and host before the final stdin bytes. Effective client socket buffers were 16,384 send / 65,536 receive. Both sinks stalled and accepted at most 1,021 bytes per call. Stdout echoed the input; stderr inverted each byte. All three finished with status zero.

Separate cases checked empty stdin and binary output, a trailing-space mismatch (126), early exit (37), and the unchanged `MaxSessions=0` login-only control (one authentication, open refused, zero starts). Stock CI requires the `10B.3 CHECKED EXEC OK` marker. These are local results, not evidence of composite command execution, a Tatami server, a shell or QUIC authentication.

**Scripted checks, separate from stock interop.** The [command tests](../crates/tatami_ssh/src/client/command_tests.rs) inject `hostkeys-00@openssh.com` immediately before the session confirmation. With `want_reply` clear, there is no response, trust update or key-use report. An unsupported global request asking for a reply gets exactly one `REQUEST_FAILURE` (82), not an answer to `exec`. The client sends no global requests, so unsolicited global replies (81/82) are protocol errors, distinct from channel replies (99/100).

For 1,024 stdout bytes consumed one byte per callback, incoming DATA records of **1, 32 and 1,024 bytes** produced **1,024, 2 and 1** `WINDOW_ADJUST` messages respectively. All three returned exactly 1,024 bytes of credit. The counts describe this scripted drain schedule, not a grant policy or a live throughput measurement. No tuning was applied.

## What this unlocks for QUIC and services

The reusable result for `tatami_ssh_auth` is an authenticated **server** identity and a stable, transport-specific session binding, not a shared rekey state machine. SSH over QUIC should use QUIC's 1-RTT key update ([RFC 9001 §6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6)); it should neither replay SSH KEX on a stream nor treat a key phase change as a new login. Unlike a fresh SSH Diffie–Hellman exchange, a QUIC key update derives the next traffic secret from the current one. Do not claim identical recovery properties.

The QUIC draft can specify that distinction now. The control stream, record boundaries, exporter binding and channel/stream association still need a reviewed wire proposal before implementation. The TCP command is a control for future Tatami QUIC work, not evidence for the binding. An interactive shell needs PTY and channel lifecycle support; modern `scp` normally uses the SFTP subsystem, so it follows SFTP v3, not a legacy SCP wire protocol (W-25).
