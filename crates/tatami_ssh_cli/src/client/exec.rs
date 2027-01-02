//! One explicit checked TCP command. No implicit configuration or enrollment.

use alloc::boxed::Box;
use alloc::vec::Vec;
use base64ct::{Base64, Encoding as _};
use std::ffi::OsString;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use tatami_ssh::auth::{MAX_USERNAME_LEN, SignerReply};
use tatami_ssh::client::checked::{
    CheckedClient, CheckedPlan, CheckedProgress, CheckedSession, CommandError, CommandIo,
    OutputStream,
};
use tatami_ssh::connection::engine::ProcessExit;
use tatami_ssh::host::agent::{AgentSource, UnixAgent};
use tatami_ssh::host::files::read_bounded;
use tatami_ssh::keys::blob::{ED25519_BLOB_LEN, PublicKeyBlob};
use tatami_ssh::keys::known_hosts::{KnownHostsError, Limits};
use tatami_ssh::keys::{Ed25519PublicKey, Sha256Fingerprint, SignatureScheme::Ed25519};
use tatami_ssh::policy::{
    Candidate, Class, Requirements, Selection, TcpPolicy, TrustError, TrustSnapshot,
};
use tatami_ssh::tcp::negotiate::KexMethod;

/// Command-specific usage, also included in the main help.
pub const HELP: &str = "\
Usage: tatami exec (--agent | --agent-socket PATH) --identity FILE
                   (--known-hosts FILE | --host-key-sha256 SHA256:...)
                   [--port PORT] USER@HOST [--] 'COMMAND'

Unix TCP only. Use --agent for SSH_AUTH_SOCK or name the socket explicitly.
Load the matching private key in that agent first. FILE for --identity is one
OpenSSH ssh-ed25519 public key line (at most 8192 bytes including newline).
Requires mlkem768x25519-sha256 and Ed25519 host and user keys; no fallback.
Only the supplied host pin or known_hosts file (1 MiB maximum) is consulted.
Hashed names require --features openssh-hashed-hosts. No prompts or writes.
Use a DNS name, IPv4 or [IPv6]; default port 22. Quote one UTF-8 argument
(1–16384 bytes, no NUL); use -- before a leading dash. The remote shell may
interpret it. No PTY; stdin is EOF. The command deadline is 30 seconds.
Untrusted stdout and stderr (up to 1 MiB each) are written directly after
capture, ordered within each stream only. Overflow fails, never truncates.
Remote status 0–255 is returned unchanged. Local usage errors return 2;
runtime failures, missing status, signals and larger statuses return 255.
These overlap remote codes. A failed command may have run; no retries.
";

#[cfg(test)]
mod tests;

const MAX_COMMAND: usize = 16_384;
const MAX_IDENTITY: usize = 8192;
const MAX_STREAM: usize = 1 << 20;
const BAD_TARGET: &str = "expected USER@HOST (bracket IPv6 and use --port separately)";
const BAD_KEY: &str = "expected one OpenSSH ssh-ed25519 public key line";
type Result<T> = core::result::Result<T, &'static str>;

enum Trust<'a> {
    Pin(Sha256Fingerprint),
    File(&'a Path),
}

struct Options<'a> {
    user: &'a str,
    host: &'a str,
    port: u16,
    agent: AgentSource,
    identity: &'a Path,
    trust: Trust<'a>,
    command: &'a str,
}

fn target(text: &str) -> Result<(&str, &str)> {
    let (user, host) = text.split_once('@').ok_or(BAD_TARGET)?;
    if user.is_empty()
        || user.len() > MAX_USERNAME_LEN
        || user
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == ':')
    {
        return Err(BAD_TARGET);
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>().map_err(|_| BAD_TARGET)?;
        return Ok((user, ip));
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok((user, host));
    }
    // Keep the reference spelling (including a DNS root dot), not the resolver's address.
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.len() > 253
        || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(BAD_TARGET);
    }
    Ok((user, host))
}

fn parse(args: &[OsString]) -> Result<Option<Options<'_>>> {
    let mut it = args.iter();
    let mut port = None;
    let mut identity = None;
    let mut trust = None;
    let mut agent = None;
    let (user, host) = loop {
        let arg = it.next().and_then(|s| s.to_str()).ok_or(BAD_TARGET)?;
        let mut value = || {
            it.next()
                .filter(|v| !v.is_empty())
                .ok_or("missing option value")
        };
        match arg {
            "--help" | "-h" => return Ok(None),
            "--agent" if agent.is_none() => agent = Some(AgentSource::Environment),
            "--agent-socket" if agent.is_none() => {
                agent = Some(AgentSource::SocketPath(value()?.into()))
            }
            "--identity" if identity.is_none() => identity = Some(Path::new(value()?)),
            "--known-hosts" if trust.is_none() => trust = Some(Trust::File(Path::new(value()?))),
            "--host-key-sha256" if trust.is_none() => {
                let pin = value()?.to_str().and_then(|s| Sha256Fingerprint::parse(s).ok())
                    .ok_or("invalid --host-key-sha256; expected SHA256: and 43 unpadded base64 characters")?;
                trust = Some(Trust::Pin(pin));
            }
            "--port" if port.is_none() => {
                port = Some(
                    value()?
                        .to_str()
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<u16>().ok())
                        .filter(|p| *p != 0)
                        .ok_or("invalid port; expected 1–65535")?,
                );
            }
            _ if arg.starts_with('-') => return Err("unknown, conflicting or repeated option"),
            _ => break target(arg)?,
        }
    };
    let command = match it.as_slice() {
        [dash, arg] if dash == "--" => arg,
        [arg] if !arg.as_encoded_bytes().starts_with(b"-") => arg,
        _ => return Err("expected one command argument; use -- before a leading dash"),
    };
    let command = command
        .to_str()
        .filter(|s| (1..=MAX_COMMAND).contains(&s.len()) && !s.contains('\0'))
        .ok_or("expected 1–16384 UTF-8 command bytes without NUL")?;
    Ok(Some(Options {
        user,
        host,
        port: port.unwrap_or(22),
        command,
        agent: agent.ok_or("specify --agent or --agent-socket")?,
        identity: identity.ok_or("specify --identity")?,
        trust: trust.ok_or("specify --known-hosts or --host-key-sha256")?,
    }))
}

fn public_key(line: &[u8]) -> Result<[u8; ED25519_BLOB_LEN]> {
    let line = line
        .strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line);
    if line.iter().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(BAD_KEY);
    }
    let mut fields = line
        .split(|b| matches!(b, b' ' | b'\t'))
        .filter(|s| !s.is_empty());
    if fields.next() != Some(b"ssh-ed25519".as_slice()) {
        return Err(BAD_KEY);
    }
    let mut key = [0; ED25519_BLOB_LEN];
    let decoded = Base64::decode(fields.next().ok_or(BAD_KEY)?, &mut key).map_err(|_| BAD_KEY)?;
    let blob = PublicKeyBlob::decode(decoded).map_err(|_| BAD_KEY)?;
    Ed25519PublicKey::from_blob(&blob).map_err(|_| BAD_KEY)?;
    Ok(key)
}

impl Options<'_> {
    fn trust_snapshot(&self) -> Result<TrustSnapshot> {
        match self.trust {
            Trust::Pin(pin) => TrustSnapshot::new(self.host, self.port, &[pin], &[]),
            Trust::File(path) => {
                let bytes = read_bounded(path, Limits::default().max_file_bytes)
                    .map_err(|_| "cannot read known_hosts within 1 MiB")?;
                // One explicit source. Its provenance label need not encode a native path.
                TrustSnapshot::new(self.host, self.port, &[], &[("--known-hosts", &bytes)])
            }
        }
        .map_err(|e| match e {
            TrustError::KnownHosts {
                error: KnownHostsError::Unsupported { .. },
                ..
            } => "hashed known_hosts entries require --features openssh-hashed-hosts",
            _ => "invalid host trust configuration",
        })
    }

    fn login(&self) -> Result<Box<CheckedClient>> {
        let line = read_bounded(self.identity, MAX_IDENTITY)
            .map_err(|_| "cannot read public identity within 8192 bytes")?;
        let key = public_key(&line)?;
        let policy = TcpPolicy::new(
            self.host,
            self.port,
            Requirements {
                require_hybrid: true,
                ..Requirements::default()
            },
            [
                (
                    Selection::Kex(KexMethod::MlKem768X25519),
                    Class::Recommended,
                ),
                (Selection::Host(Ed25519), Class::Deprecated),
                (Selection::User(Ed25519), Class::Deprecated),
            ]
            .map(|(s, c)| {
                Candidate::new(
                    s,
                    c,
                    "tatami exec",
                    "explicit OpenSSH interoperability profile",
                )
            }),
        )
        .map_err(|_| "invalid TCP policy")?;
        let plan = CheckedPlan::new(&policy, self.trust_snapshot()?, &key, None, None, None)
            .map_err(|_| "cannot prepare checked TCP login")?;
        let session = plan
            .connect()
            .map_err(|_| "connection, hybrid negotiation or Ed25519 host verification failed")?;
        authenticate(session, self.user, &key, &self.agent)
    }
}

// Requiring a verified session here keeps even agent discovery behind host trust.
fn authenticate(
    session: CheckedSession,
    user: &str,
    key: &[u8],
    source: &AgentSource,
) -> Result<Box<CheckedClient>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let until = session
        .agent_deadline(deadline)
        .map_err(|_| "agent deadline expired")?;
    let mut agent = UnixAgent::connect(source).map_err(
        |_| "cannot connect to the selected agent (check SSH_AUTH_SOCK or --agent-socket)",
    )?;
    let list = agent
        .list_identities(until)
        .map_err(|_| "cannot list agent identities")?;
    let selected = session
        .select_agent_identity(&list)
        .map_err(|_| "selected Ed25519 identity unavailable in agent")?;
    let mut login = session
        .begin_publickey(user, selected.key_blob(), deadline)
        .map_err(|_| "cannot start authentication")?;
    loop {
        match login
            .step(deadline)
            .map_err(|_| "public-key authentication failed")?
        {
            CheckedProgress::Idle | CheckedProgress::Banner { .. } => continue,
            CheckedProgress::Sign(req) => {
                if req.scheme() != Ed25519 || req.key_blob() != key {
                    return Err("unexpected signing request");
                }
                let proof = agent
                    .sign(&req, login.deadline())
                    .map_err(|_| "agent signing failed")?;
                login
                    .complete_signing(req, SignerReply::Signature(proof.as_bytes()))
                    .map_err(|_| "agent signature verification failed")?;
            }
            CheckedProgress::Authenticated(client) => return Ok(client),
        }
    }
}

#[derive(Default)]
struct Capture {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl CommandIo for Capture {
    fn read_stdin(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }

    fn write_output(&mut self, stream: OutputStream, bytes: &[u8]) -> io::Result<usize> {
        let dst = match stream {
            OutputStream::Stdout => &mut self.stdout,
            OutputStream::Stderr => &mut self.stderr,
        };
        if bytes.len() > MAX_STREAM - dst.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        dst.extend_from_slice(bytes);
        Ok(bytes.len())
    }
}

fn finish(
    output: Capture,
    exit: Option<ProcessExit>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<u8> {
    let out = stdout
        .write_all(&output.stdout)
        .and_then(|()| stdout.flush());
    let err = stderr
        .write_all(&output.stderr)
        .and_then(|()| stderr.flush());
    out.and(err)
        .map_err(|_| "cannot write or flush command output")?;
    match exit {
        Some(ProcessExit::Status(code)) => {
            u8::try_from(code).map_err(|_| "remote exit status exceeds 255")
        }
        Some(ProcessExit::Signal { .. }) => Err("remote process signalled"),
        None => Err("missing remote exit status"),
    }
}

fn execute(options: Options<'_>) -> Result<u8> {
    let client = options.login()?;
    let mut capture = Capture {
        stdout: Vec::with_capacity(MAX_STREAM),
        stderr: Vec::with_capacity(MAX_STREAM),
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let outcome = client
        .exec(options.command, &mut capture, deadline)
        .map_err(|e| match e {
            CommandError::TimedOut => "command deadline exceeded",
            CommandError::Io(err) if err.kind() == io::ErrorKind::FileTooLarge => {
                "command output exceeds 1 MiB per stream"
            }
            _ => "command failed or incomplete; it may have run",
        })?;
    finish(
        capture,
        outcome.exit,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

/// Execute arguments following `tatami exec`, without the diagnostic banners.
pub fn run(args: &[OsString]) -> ExitCode {
    let result = match parse(args) {
        Err(msg) => {
            let _ = writeln!(io::stderr(), "tatami exec: {msg}; see --help");
            return ExitCode::from(2);
        }
        Ok(None) => {
            let mut out = io::stdout().lock();
            out.write_all(HELP.as_bytes())
                .and_then(|()| out.flush())
                .map(|()| 0)
                .map_err(|_| "cannot write help")
        }
        Ok(Some(options)) => execute(options),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            let _ = writeln!(io::stderr(), "tatami exec: {msg}");
            ExitCode::from(255)
        }
    }
}
