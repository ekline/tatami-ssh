# Tatami SSH roadmap

**Canonical sequence · 1 January 2027.** The [TCP matrix](tatami-ssh-pqc-roadmap.md#9d2--tcp-interoperability) records measured 9D.2 results; the [9D.3 rehearsal](tatami-ssh-pqc-roadmap.md#9d3--checked-tcp-policy-and-rotation) records checked login, rekey and rotation results. The [decision ledger](decisions.md) records architectural constraints. The rows below are acceptance targets, not claims of completion. The [9E results](quic-bootstrap.md#6-round-9e-results) cover TLS selections, identification, credit and [in-memory migration](quic-migration.md#round-9e-results); the [10A channel matrix](channel-matrix.md) records the shared portable RFC 4254 channel engine and payload-byte window decision. QUIC has no SSH login; the shipped command is diagnostic only.

## Acceptance targets

| Round | Evidence required |
|---|---|
| 9D.3 | Enforce [checked TCP policy](agent-and-key-policy.md#checked-tcp-policy) across login and rekey. Rehearse overlap, retirement, revocation and refusal for both composites. Review default changes separately. |
| 9E | **First**, isolate [dependency maintenance](crypto-provider-audit.md#quic-dependency-review). Then test [provider feasibility, control bootstrap and exporter profiles](quic-bootstrap.md#binding-review-plan) and [in-memory migration](quic-migration.md). Stop at binding inputs ready pending independent P-04 review. |
| 10A | Extend the shared RFC 4254 engine after opening ([`channel-matrix.md`](channel-matrix.md)): data and extended data, requests, windows, bounded backpressure, EOF and close. Keep stream IDs and QUIC credit in the binding. |
| 10B | **Next.** Carry the checked TCP client's policy expiry and restrictions into channel sends; it currently exposes only drive, rekey and disconnect. Do not expose its mutable transport. Library and thin CLI run one non-PTY command against stock `sshd`. Check stdin, separate stdout/stderr, nonzero exit, EOF/close and [rekey](tcp-rekey.md) under sustained traffic in both directions. |
| 10C | Stock OpenSSH client to Tatami TCP server. Apply [launch safeguards](server-session-security.md) first: loopback, dedicated unprivileged same-account fixture, explicit authorization, one allowed command, safe environment, descriptor cleanup and teardown. |
| 11A | Only after binding approval, prove signed QUIC login between Tatami peers and continuity of session and user identity. |
| 11B | Dedicated control stream and one bidirectional stream per channel. Preserve stdout/stderr framing; exercise simultaneous channels, blocked streams, resets and real UDP migration. |
| 11C | Run the migration, NAT rebinding, loss, path change, key update and authorization matrix. Complete the first technical internal draft. |
| 12 | PTY, shell, resize, signals and teardown; keep the interactive shell usable across a network change. |
| 13 | Configuration, resolver and CLI usability: implement managed directories, provenance, trust, endpoint and identity selection. |
| 14 | Actual [Git clone, fetch and push](architecture.md#git-server-and-sshfs-interoperability) with OpenSSH in both TCP roles and Tatami peers over TCP and QUIC. |
| 15 | SFTP v3 and real SSHFS mounts; verify an open file across migration. |
| 16 | Local and remote forwarding and SOCKS5. Evaluate opt-in agent forwarding separately. |
| 17 | Production privilege separation, account integration, resource limits, Linux/macOS validation and release preparation. |

The [historical OpenSSH security review](openssh-cve-review.md) must be complete for the candidate revision before early access or public announcement.

## Interfaces before file loading

During 9D.3–10 define caller-supplied interfaces under W-38 and W-50. Configuration produces effective rules, endpoint, trust and identity inputs with provenance or explicit conflicts; mandatory administration and host-wide revocations take precedence. The resolver takes a separately fixed reference host and port, deadlines and cancellation, returning address candidates, never a replacement identity. Review A/AAAA racing, caching, search domains and split DNS outside the portable core.

Defer loading to 13. The [configuration proposals](tatami-ssh-long-term-goals.md) cover XDG under `~/.config/tatami/` by default, candidate textproto files, `ssh_config.d/` and `known_hosts.d/` with atomic add, rename and removal. No implicit reads.

## Internal draft checkpoints

Update the [working draft](ssh-over-quic-draft-00.md) alongside evidence: 9E bootstrap, exporter extensibility, vectors and separate ALPN and exporter-label registration questions; 10 retained SSH semantics; 11A authentication; 11B mapping, ordering and errors; 11C mobility and security considerations. Later add workload experience, compare prior proposals including Bider and seek Independent Stream editorial review. No publication decision.

## Deferred scope

Add TCP KEX such as `mlkem1024nistp384-sha384` only for a target policy, and extra classical algorithms only for demonstrated peer need. Defer production PKIX, SSH certificates and CAs, SSHFP/DNSSEC, a native agent, HSM integration, UDP forwarding, resumption and session recovery. [TLS 1.3 over TCP](tatami-ssh-long-term-goals.md#3-defer-tls-13-over-tcp) is a later experiment after the main goals, not a change to conventional SSH/TCP session derivation.
