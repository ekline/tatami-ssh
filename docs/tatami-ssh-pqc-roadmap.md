# Tatami SSH · Accelerating post-quantum migration

**Roadmap proposal · 30 December 2026 · reviewed at [9ebde15](https://github.com/ekline/tatami-ssh/tree/9ebde155650aac4c5a59f1a44763e912223ed9c6)**

The [canonical roadmap](roadmap.md) now owns sequencing. This note preserves the dated migration rationale, measurements and TCP constraints. The [checked policy contract](agent-and-key-policy.md#checked-tcp-policy) is separate from the interoperability baseline.

## What changed

The [joint statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) prioritizes rapid migration away from smaller prime-field curves, explicitly including Ed25519 and P-256. It places DSA, deprecated DH groups, and pairing-based systems in its most urgent group. Those three are absent from Tatami’s current negotiated TCP profile. Traditional DSA and ML-DSA are different algorithms.

The [NIST transition schedule](https://csrc.nist.gov/projects/crypto-transitions) deprecates smaller curves now. After 31 December 2027 it disallows the specified standalone uses apart from legacy processing. A fresh SSH login creates new signatures. RSA and larger classical curves enter deprecation after 2028, with general disallowance of quantum-vulnerable public-key algorithms planned after 2032. Use these dates for planning. Tatami has no stated National Security Systems deployment requirement. A claim of CNSA or FIPS conformance would require separate assessment.

**The distinction that matters for Tatami.** The [detailed NIST tables](https://csrc.nist.gov/projects/crypto-transitions/timelines) allow a disallowed signer to remain in a dual signature with another component approved for signature generation. They also describe conditions for approved hybrid key establishment. Keep the ML-DSA-44/Ed25519 and ML-KEM-768/X25519 interoperability paths. Do not infer approval of any specific wire construction, provider, or build. The statement names Ed25519. Treat standalone X25519 as a migration priority under its broader curve category.

## TCP evidence and original tasks

### 9D.0 · First Zed task

**Local evidence (OpenSSH 10.6p1).** `openssh_agent_login` passed the classical control and required hybrid login with one Ed25519 agent signature each, and rejected a classical-only peer under `RequireHybrid` with `NoCommonKex` and zero client agent setups or signatures. Both successful logins used Ed25519 host keys. The [facade reports completed exchanges and user signatures](agent-and-key-policy.md#9d--post-quantum-signatures). Rekey coverage uses the independent scripted peer. The Debian CI job requires both the handshake suite and a separate unprivileged login run.

1. Preserve the classical test in `crates/tatami_ssh/tests/openssh_agent_login.rs`. It deliberately selects `KexPolicy::ClassicalOnly`. The existing hybrid handshake command in `.github/workflows/ci.yml` runs `openssh_handshake`. These two tests separately prove different capabilities.
2. Parameterize the disposable fixture and add a required hybrid login test using `HandshakeConfig::kex_policy = KexPolicy::RequireHybrid`. Require the negotiated method `mlkem768x25519-sha256`, trusted host, one agent signature, absent private key file, and server success. Keep the login account unprivileged. Run it in a capable CI environment and fail on a skipped required test. Preserve the earlier OpenSSH job.
3. Carry the selected KEX method and host signature scheme through the verified handoff. Expose typed, read-only results through `tatami_ssh`, including the user scheme after success. Distinguish initial exchange from subsequent rekeys. Record what was used, independent of what the client offered. Never log private data, session identifiers, or signatures.
4. Require a classical-only peer to fail before any signer call. Exercise successful hybrid rekey and refusal of a classical-only rekey with the existing scripted transport harness. The current TCP engine already passes the KEX policy into rekey. Preserve the original session identifier and host continuity. Leave the global default unchanged in this step.
5. Report the live test as **hybrid KEX with classical host and user signatures**. Stop after this checkpoint for review. Preserve the diagnostic CLI, portable builds, and existing tests.

### 9D.1 · Offline infrastructure

The [advisory policy](agent-and-key-policy.md#9d1--advisory-tcp-algorithm-policy) separates role-specific permission, availability, and actual use. No offer changes: plan explicit-only standalone Curve25519 alongside a future mandatory hybrid default, and staged deprecation before explicit-only Ed25519/P-256. Keep user Ed25519 until a replacement works. Review defaults separately. The checked path enforces policy at initial negotiation and rekey.

**9D.0 baseline:** [Debian CI on 14b355f](https://github.com/ekline/tatami-ssh/actions/runs/52901783200/job/163778047156) ran 10 handshake and 6 login-fixture tests with OpenSSH 10.0p2. This is separate from the local 10.6p1 evidence above.

**9D.1 evidence, offline only.** [Draft-04 public examples](../crates/tatami_ssh_keys/tests/fixtures/composite/README.md) round-trip through the borrowed structural decoders. Sizes in bytes measured with the request encoder, a 256-byte username and a 1024-byte original SID. No packet framing in the request columns. The P-384 example signature is 4755 bytes; the upper bound pads both 48-byte magnitudes for the SSH sign bit.

| Draft scheme | Public blob | Signature max | Query | Signed max | Signing input | Base64 key / line | Hybrid reply payload / initial packet |
|---|---:|---:|---:|---:|---:|---:|---:|
| `ssh-mldsa44-ed25519` | 1371 | 2511 | 1691 | 4206 | 2719 | 1828 / 1861 | 5015 / 5024 |
| `ssh-mldsa87-p384` | 2717 | 4757 | 3034 | 7795 | 4062 | 3624 / 3654 | 8607 / 8616 |

`host.example` lines exclude the newline and fit the existing 16 KiB line / 1 MiB file limits. Fingerprints cover complete blobs. Unknown keys remain opaque; neither live host parsing nor user selection accepts them. Synthetic replies use a 1120-byte server share, fit the default 64 KiB TCP packet limit and decode incrementally in 257-byte reads. The 256 KiB agent body limit can bind before the 256-identity count. The live Ed25519 `MAX_REQUEST_LEN` remains 512; use `output_len()` for exact ready sizes. Pending sends retain only the encoded payload across backpressure.

### 9D.2 · TCP interoperability

The [pinned CI job at 87718ff](https://github.com/ekline/tatami-ssh/actions/runs/52925391296/job/163855166595) ran 19 tests with zero skips.

**Local acceptance passed** on Linux with a single checksum-pinned OpenSSH portable 10.7p2 installation, including `sshd`, both daemon helpers, key generation, `ssh-add` and the stock agent. The peer cited draft-01 for P-384; both schemes worked with the [draft-04](https://www.ietf.org/archive/id/draft-ietf-sshm-composite-sigs-04.html) encoding and no alternate representation. Every row negotiated only `mlkem768x25519-sha256`.

| Host signature | User signature | Login | Live protected rekey in pinned row |
|---|---|---|---|
| `ssh-mldsa44-ed25519` | `ssh-ed25519` | pass | not requested |
| `ssh-ed25519` | `ssh-mldsa44-ed25519` | pass | not requested |
| `ssh-mldsa44-ed25519` | `ssh-mldsa44-ed25519` | pass | pass |
| `ssh-mldsa87-p384` | `ssh-ed25519` | pass | not requested |
| `ssh-ed25519` | `ssh-mldsa87-p384` | pass | not requested |
| `ssh-mldsa87-p384` | `ssh-mldsa87-p384` | pass | pass |

Each row verified the full host pin, selected the exact user identity after deleting its encrypted private file, used one client agent setup and one signature, checked server acceptance for that username and fingerprint, and disconnected. Separate matching `known_hosts` logins also rekeyed. Rekey required a fresh host proof with the same complete host key, original session ID, unchanged user scheme and no further agent call.

No common host scheme, wrong pin, revoked full key and component-only trust failed before agent access. Unauthorized queries made zero signing calls. Scripted tests separately reject corrupt proofs and changed rekey hosts without publishing failed exchanges. Published-vector tests exercise real component verification; synthetic maximum lengths are capacity tests only.

To reproduce as an eligible non-root Linux account with a C toolchain, curl, OpenSSL and zlib development files, run `scripts/build-openssh-composite.sh target/openssh-9d2` once with a fresh prefix, then `make test-login-composite`. The pinned job checks Cargo success and requires six 9D.2 markers plus two strict 9D.3 markers; the Debian hybrid job stays separate. See [facade usage](agent-and-key-policy.md#9d--post-quantum-signatures) and the [provider audit](crypto-provider-audit.md#integrated-hosted-verification-9d2).

**9D.2 limits.** Both explicit profiles still use X25519 in KEX. No standalone P-384, SSHFP assignment, SPKI mapping, certificate support or QUIC result is implied. The [historical CVE review](openssh-cve-review.md) remains open before early access or public announcement.

### 9D.3 · Checked TCP policy and rotation

**31 December 2026 · local and CI evidence.** `make test-login-composite` passed 28 tests with none ignored on both stable 1.101.0 and Rust 1.85.0 against OpenSSH 10.7p2. The [baseline CI run](https://github.com/ekline/tatami-ssh/actions/runs/52925391296) covers 9D.2 only. For 9D.3 itself ([787d3f9](https://github.com/ekline/tatami-ssh/tree/787d3f98a443c8c9b0925a47f5944120c7f92d9d)) all four jobs of [CI 53047310759](https://github.com/ekline/tatami-ssh/actions/runs/53047310759) passed, including the [28-test rotation job](https://github.com/ekline/tatami-ssh/actions/runs/53047310759/job/164260952528).

The [checked facade](agent-and-key-policy.md#checked-tcp-policy) negotiated `mlkem768x25519-sha256` with `ssh-mldsa44-ed25519` in both signature roles, `ssh-mldsa87-p384` in both roles, and a 44 host with an 87 user. Each strict login checked the host fingerprint, selected the exact user key from a mixed inventory, made one agent setup and one signing call, and matched the server's acceptance by username and fingerprint. Client-requested protected rekey preserved the original session identifier and accepted user scheme without signing again. A scoped Ed25519 user exception also worked. Deprecated host findings tracked completed exchanges, not unused offers.

At a fixed logical host and nondefault port per family, fresh connections exercised overlapping trust, retirement and portless revocation overriding a pin and positive entry in either source order. Strict KEX and host mismatches returned `NoCommonKex` and `NoCommonHostKey` before agent access. A missing authorized identity never selected the remaining Ed25519 key; a rejected query caused no signing call. A real signature held past grant expiry produced no server acceptance.

Scripted peers separately exercised exact proposals, automatic and peer-initiated rekeys, same-scheme host replacement refusal and expiry before exchange publication. Sustained command traffic is not covered. Compatibility defaults are unchanged.

### 9D.1–9D.3 · Implementation constraints

- **Version the evidence.** [OpenSSH 10.7](https://www.openssh.org/txt/release-10.7) supports both composites and cites draft-01 for the P-384 addition. The [SSHM draft reviewed here](https://www.ietf.org/archive/id/draft-ietf-sshm-composite-sigs-04.html) is revision 04. Test exact encodings with published vectors and a pinned capable peer. Record actual tool and draft versions. Version strings alone cannot establish interoperability.
- **Check sizes end to end.** Keep bounded, scheme-specific storage and the live inventory distinct from offline formats. Check agent enumeration, public-key blobs, pins, known-host lines, the signed request, host verification during rekey, stack use, and fragmentation. Use established implementations. Require both component signatures and prohibit reuse of component keys.
- **Separate compatibility from requirements.** Retain the existing preference mode for interoperability and make any classical selection visible. For sensitive deployments, require hybrid KEX from the first exchange onward. Require both composite roles as soon as supported. Reject missing capabilities before connection where known. Do not reconnect with a weaker policy or treat a plain component key as the same identity. If a deployment forbids small curves in any component, require an explicit allowlist for all three roles and report when no common profile exists.
- **Migrate trust deliberately.** Distribute the new composite host pin through an authenticated channel before enforcing it. Test coexistence, a required composite identity, and retirement of old keys. Retain host-wide revocations across managed files and transports. Apply the same policy to future server offers and user authorization. Avoid permanent exceptions for legacy peers.
- **Keep scope focused.** A P-384-only path can help a specific legacy deployment, but adds little to the long-term target on its own. Avoid expanding classical methods solely for algorithm count. The statement gives no reason to put an AES rewrite ahead of authentication. Keep the separate historical OpenSSH CVE review before early access or announcement.

## QUIC and the Internet-Draft

The [binding review](quic-bootstrap.md#binding-review-plan) covers independent TLS provider evidence, exporter profiles and incremental credit tests. See [Appendix A.2](ssh-over-quic-draft-00.md#a2-implementation-experience) for transport-specific results and open experiments. No TCP result establishes TLS support.
