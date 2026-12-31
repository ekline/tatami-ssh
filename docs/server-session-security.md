# Server session security

**Round 8C.1 — proposed implementation policy, not current functionality or wire requirements.** [Round 9](agent-and-key-policy.md) covers client signing. The server separately authorizes process launch.

## First milestone: one authenticated command

Bind the disposable fixture only to loopback on an unprivileged TCP port. Refuse root and elevated credentials, including retained privileges. Use a dedicated unprivileged account, disposable host keys and explicit test user public keys. Read no implicit home-directory configuration. Commands share the daemon's UID and can access that account's resources, including readable keys. This offers no same-user isolation and is unsuitable for production.

Keep four decisions separate:

1. **Server identity.** The client verifies the fixture's host key.
2. **User authentication.** Verify the session-bound signature against an authorized key. Neither TLS completion nor `ssh-userauth` acceptance authorizes a process.
3. **Account eligibility.** Resolve the requested account locally. Accept only the fixture's own OS account.
4. **Request authorization.** Enforce local policy and key restrictions; reject keys with unsupported restrictions. Permit one non-PTY `session` channel per connection and one authorized `exec`. Deny `shell`, PTY, subsystems, forwarding and client environment requests.

### Launch and teardown

For unrestricted [`exec` (RFC 4254 §6)](https://www.rfc-editor.org/rfc/rfc4254.html#section-6), run the account's configured shell under user credentials, passing `-c` and one intact command string. Reject embedded NUL; never split on whitespace. Denying `shell` does not restrict `exec`. Future `shell` requests use login-shell semantics. Reserve the channel during launch: only one start may succeed.

For later [restricted Git or SFTP accounts](architecture.md#git-server-and-sshfs-interoperability), dispatch only approved operations and repositories or subsystems. Never fall back to unrestricted execution or interpolate client strings into privileged commands. [ForceCommand](https://man.openbsd.org/sshd_config#ForceCommand) alone does not disable forwarding. Consider a narrow, validated `GIT_PROTOCOL` exception for Git.

Build a fresh environment with `HOME`, `USER`, `LOGNAME` and `SHELL` from trusted account data and an administrator-controlled `PATH`. Set the working directory under user credentials. Inherit no daemon credentials, loader variables, shell startup overrides or agent sockets. Allow only intended descriptors (initially standard input, output and error). Exclude listeners, transport sockets, broker IPC and key files. Never pass a shared QUIC UDP socket to a child.

If requested, reply with success only after the target starts, not merely the launcher. Keep stdout and stderr separate with bounded buffers and backpressure. Input EOF ends stdin, not the process. Drain output, send EOF, report exit status or signal and close the channel.

On failed launch, cancellation or disconnect, close pipes, terminate jobs and reap children. Bound waits and escalate stalled cleanup. Process groups cannot contain every descendant reliably.

## Production milestone: separate privileges

Treat pre-authentication input and authenticated user processes as untrusted. These are security responsibilities, not four required binaries.

| Role | Authority and limits |
|---|---|
| Small supervisor | Own listeners, cap worker counts and recover abandoned sessions. |
| Unprivileged transport worker | Parse network traffic and relay bounded I/O. Hold no long-term host keys or authority to choose a UID. |
| Trusted authentication and authorization broker | Independently verify login proof against trusted connection state, resolve accounts and enforce policy. Allow host signing only for validated handshake inputs, never arbitrary bytes. |
| Per-session launcher | Consume one authorized launch, establish the OS session and start only the approved operation. |

Never trust a worker's “authenticated” IPC flag. Bind each launch grant to the connection, session channel, authenticated account, key restrictions and permitted operation. Reject reuse across sessions. Bound channels, pending launches and processes per account and globally.

Before user code, establish login context, limits, supplementary groups, GID and UID. Verify irreversible privilege removal. Fail closed on setup failure. Close every opened session on all exit paths. Prefer a freshly executed helper over complex post-fork [Rust `pre_exec`](https://doc.rust-lang.org/std/os/unix/process/trait.CommandExt.html#tymethod.pre_exec) work. Keep OS adapters behind `std`, portable engines OS-independent and unsafe code forbidden workspace-wide.

- **Linux:** Resolve accounts through NSS. Require [PAM account](https://man7.org/linux/man-pages/man3/pam_acct_mgmt.3.html) and session processing even for public-key login. Sandbox workers separately from normal user privileges. Ordinary shells need no mandatory chroot; consider confinement for restricted services. A chroot alone is not a sandbox.
- **macOS:** Integrate Open Directory, service access controls, PAM and launchd sessions. Test [Remote Login](https://support.apple.com/guide/mac-help/allow-a-remote-computer-to-access-your-mac-mchlp1066/mac) policy and privacy permissions natively. Assume neither Apple's SSH access list nor Full Disk Access applies automatically. Windows is out of scope.

## Embedded application services

An [embedded SSH server](architecture.md#embedding-tatami) can map an authenticated SSH identity to an application principal and explicitly authorize one named in-process subsystem handler. Unlike OS login, this needs no Unix account per principal, PAM login, PTY, shell or child process. The handler runs with the host process's authority; it is not a sandbox. Deny unregistered operations and forwarding, with no shell fallback. Any access to an OS account still requires all the login and launch checks above.

## QUIC migration: open protocol review

The [migration test plan](quic-migration.md) separates transport continuity from authorization. A successful path test cannot clear a login restriction.

Keep logical identity stable across [migration (RFC 9000 §9)](https://www.rfc-editor.org/rfc/rfc9000.html#section-9). Evaluate `authorized_keys` `from=` and other source restrictions separately. NAT port rebinding is not an IP change; path validation does not authorize a new address. Refuse address-restricted QUIC logins until policy specifies how to handle both cases, including running commands.

## Planned acceptance tests

| Milestone / scope | Stimulus and observable result |
|---|---|
| Fixture / portable | Denied key or account: no launch request. Duplicate start, even while pending: no second launch. |
| Fixture / Linux and macOS | Stock OpenSSH over TCP: preserve command quoting, separate stdout/stderr and return nonzero status. Denials and duplicates create no extra child. |
| Fixture / Linux and macOS | Inject hostile environment values and sentinel descriptors. Child sees only allowed entries. |
| Fixture / Linux and macOS | Disconnect during blocked output: bounded buffers, child reaped, session resources released. |
| Production / native OS | Failed privilege drop or OS denial: no user code runs; opened sessions close. |
| QUIC / policy and peers | Initially refuse `from=` logins. Once supported, test port rebinding and IP migration separately: identity stays fixed; a disallowed IP cannot start commands. |

Repeat applicable cases with Tatami peers over QUIC when available.
