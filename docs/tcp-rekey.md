# TCP rekey: scope and acceptance criteria

**Round 7A:** the TCP client library supports repeated key exchange on the same protected stream after `ssh-userauth` acceptance. Either endpoint can initiate; crossed proposals complete one exchange. `tatami handshake` and `run_handshake` remain short diagnostics: they disconnect at acceptance and report `RekeyNotSupported` for a pre-handoff rekey request. Service acceptance is not login.

## Driving the handed-off service

1. **Service handoff.** `tatami_ssh_tcp::io::handshake::establish_service` (`std,kex`) returns the connected `TcpStream` with its original timeouts and a non-cloneable `ServiceTransport`. With portable `kex`, drive `ClientHandshake::step_until_service` until `None`, then call `into_service`. Both paths retain unread input.
2. **Live rekey.** Call `request_rekey()` for a local start; duplicate requests coalesce. For peer initiation just keep stepping. `step(&mut dyn CryptoRngCore)` draws fresh entropy only when an exchange starts. It replaces `receive()` because peer `KEXINIT` can require a write **before another read**.

Rust example with caller-supplied I/O helpers. The driver owns both stream and transport. `read_nonempty_until` reads at most the given count and errors on EOF; `write_all_until` advances through the unsent suffix on short writes. Both enforce the same absolute deadline on every I/O attempt. Propagating an error drops both objects.

```rust
use tatami_ssh_tcp::handshake::ServiceStep;

transport.request_rekey()?; // omit for a peer-initiated exchange
loop {
    check_deadline(deadline)?;
    match transport.step(rng)? {
        ServiceStep::Write(bytes) => write_all_until(&mut stream, &bytes, deadline)?,
        ServiceStep::NeedInput => {
            let bytes = read_nonempty_until(&mut stream, transport.room(), deadline)?;
            transport.feed(&bytes)?;
        }
        ServiceStep::Payload(bytes) => deliver(bytes)?,
        ServiceStep::Rekeyed => notify_rekeyed(),
    }
}
```

Step again after every event, including `Rekeyed`: the next packet may already be buffered. `send(&[u8])` takes a service payload including its message number, never KEX packets. Write the returned `Vec<u8>` in order, exactly once; never reseal. While `is_rekeying()` is true, keep new sends pending. `ServiceError::Busy` consumes neither payload nor packet budget; retry after `Rekeyed`. `disconnect()` consumes the transport and returns the final packet to write.

`step`, `request_rekey`, `send`, `feed` and `disconnect` use `ServiceError`. Only `Busy` is recoverable. On `Entropy`, `HostKeyChanged`, `Transport(HandshakeOutcome)`, EOF, timeout or unrecoverable I/O error, discard transport and stream together. Never retry with stale keys.

## Keep the connection, replace the traffic keys

- **Connection.** Keep the original identification strings, first exchange hash as session ID, accepted service, extension state and initial strict-KEX decision. Do not repeat banners, service negotiation, initial markers or the first `EXT_INFO` opportunity. Later peer markers cannot change strictness.
- **Trust.** Before local `NEWKEYS`, require a fresh signature verified by the retained provider under the negotiated scheme and the exact original trusted SSH public-key blob, not a fingerprint. [RFC 4253 §9](https://www.rfc-editor.org/rfc/rfc4253.html#section-9) permits key changes; **Tatami local policy (W-46)** requires a new connection even for a listed rotation key.
- **Exchange.** Preserve `PreferHybrid`, `RequireHybrid` or `ClassicalOnly`; never retry a failure with a downgrade. Generate a fresh cookie, X25519 scalar and, for hybrid, ML-KEM-768 key material independently of padding. Hash the exact new proposals and fresh shares. Use the new `K` (hybrid SSH `string`, classical `mpint`) and `H` with the first session ID for derivation. Compression stays `none` (W-44).
- **Ordering.** Deliver in-flight service messages once, in order, until peer `KEXINIT`, even after local `KEXINIT`. Then enforce [RFC 4253 §7.1](https://www.rfc-editor.org/rfc/rfc4253.html#section-7.1), including discarding one wrong guess. A second peer proposal during the exchange is fatal.
- **Direction.** Protect KEX packets through `NEWKEYS` with the active AES-128-GCM keys. Switch outbound after sealing local `NEWKEYS`, inbound after authenticating and consuming peer `NEWKEYS`. Only [strict KEX](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-strict-kex-03#section-3) resets that direction's SSH sequence number. Each new GCM counter starts from its new IV, never reset under an old key.

## Limits and evidence

`max_protected_packets` remains **connection-wide, default 64 per direction**, including service negotiation and rekey packets. Neither key changes nor sequence resets replenish it. Exhaustion, bad tags, invalid signatures and phase errors are terminal.

**Step 3 (7B):** add per-key directional byte and packet accounting, monotonic time triggers and driver scheduling with completion deadlines. Use injectable thresholds (RFC 4253 §9 recommends 1 GB or 1 hour) and reserve enough old-key capacity to finish KEX safely.

**Scripted peer criteria:** independently derive keys and check ciphertext both ways before and after local, peer, crossed and repeated exchanges. Split old-key `NEWKEYS` and coalesce its tail with new-key data. Check strict/non-strict sequence state explicitly, stale-key rejection, method changes, trust failures and backpressure.

**OpenSSH:** initial handshake and handoff interoperability do not prove rekey. OpenSSH 10.2p1's [`ssh_packet_need_rekeying`](https://github.com/openssh/openssh-portable/blob/V_10_2_P1/packet.c) skips automatic rekey before authentication, even with a small `RekeyLimit`. After public-key login and `exec` exist, force each initiator separately and check server logs, command bytes and exit status across the change.

## What this unlocks for QUIC and services

The reusable result for `tatami_ssh_auth` is an authenticated **server** identity and a stable, transport-specific session binding, not a shared rekey state machine. SSH over QUIC should use QUIC's 1-RTT key update ([RFC 9001 §6](https://www.rfc-editor.org/rfc/rfc9001.html#section-6)); it should neither replay SSH KEX on a stream nor treat a key phase change as a new login. Unlike a fresh SSH Diffie–Hellman exchange, a QUIC key update derives the next traffic secret from the current one. Do not claim identical recovery properties.

The QUIC draft can specify that distinction now. The control stream, record boundaries, exporter binding and channel/stream association still need a reviewed wire proposal before implementation. The first service test should be one non-interactive `exec` with separate stdout/stderr and an exit status against OpenSSH on TCP, then Tatami on QUIC. An interactive shell needs PTY and channel lifecycle support; modern `scp` normally uses the SFTP subsystem, so it follows SFTP v3, not a legacy SCP wire protocol (W-25).
