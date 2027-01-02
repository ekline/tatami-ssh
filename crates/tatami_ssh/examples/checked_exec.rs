//! One non-PTY command, no stdin. Use a trusted directory and an independently
//! verified Ed25519 host pin. For a single OpenSSH Ed25519 public key (Linux):
//!
//! ```text
//! cut -d ' ' -f2 alice.pub | base64 -d > alice.blob
//! cargo run -p tatami_ssh --features std,kex --example checked_exec -- \
//!   host.example 22 SHA256:... alice alice.blob /path/to/agent.sock out.bin err.bin 'uname -s'
//! ```
//!
//! The server typically passes the single command string to a shell. Never build
//! it from untrusted arguments. Treat both output files as untrusted binary data.
//! Exit 0 means clean success, 1 a nonzero status (any u32), signal or missing
//! status, and 2 a local or SSH failure. A failed operation may have run remotely.

use std::process::ExitCode;

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("checked_exec requires a Unix agent socket");
    ExitCode::from(2)
}

#[cfg(unix)]
fn main() -> ExitCode {
    unix::run().unwrap_or_else(|message| {
        eprintln!("{message}");
        ExitCode::from(2)
    })
}

#[cfg(unix)]
mod unix {
    use super::ExitCode;
    use std::error::Error;
    use std::ffi::OsStr;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::{Duration, Instant};
    use tatami_ssh::auth::SignerReply;
    use tatami_ssh::client::checked::{
        CheckedClient, CheckedPlan, CheckedProgress, CommandIo, OutputStream,
    };
    use tatami_ssh::connection::engine::ProcessExit;
    use tatami_ssh::host::agent::{AgentSource, UnixAgent};
    use tatami_ssh::keys::{Sha256Fingerprint, SignatureScheme::Ed25519, blob::ED25519_BLOB_LEN};
    use tatami_ssh::policy::{Candidate, Class, Requirements, Selection, TcpPolicy, TrustSnapshot};
    use tatami_ssh::tcp::negotiate::KexMethod;

    const LIMIT: usize = 1024 * 1024; // Per stream; fail rather than truncate.

    struct Capture {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    }

    impl CommandIo for Capture {
        fn read_stdin(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }

        fn write_output(&mut self, stream: OutputStream, bytes: &[u8]) -> io::Result<usize> {
            let dst = match stream {
                OutputStream::Stdout => &mut self.stdout,
                OutputStream::Stderr => &mut self.stderr,
            };
            if bytes.len() > LIMIT - dst.len() {
                return Err(io::Error::other("output limit exceeded"));
            }
            dst.extend_from_slice(bytes);
            Ok(bytes.len())
        }
    }

    fn login(
        host: &str,
        port: u16,
        pin: Sha256Fingerprint,
        user: &str,
        key: &[u8],
        socket: &OsStr,
    ) -> Result<Box<CheckedClient>, Box<dyn Error>> {
        let policy = TcpPolicy::new(
            host,
            port,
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
            .map(|(s, c)| Candidate::new(s, c, "checked_exec", "OpenSSH interoperability")),
        )?;
        let trust = TrustSnapshot::new(host, port, &[pin], &[])?;
        let session = CheckedPlan::new(&policy, trust, key, None, None, None)?.connect()?;

        // Only contact the agent after the server has proved its pinned identity.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut agent = UnixAgent::connect(&AgentSource::SocketPath(socket.into()))?;
        let list = agent.list_identities(session.agent_deadline(deadline)?)?;
        let id = session.select_agent_identity(&list)?;
        if id.scheme() != Ed25519 || id.key_blob() != key {
            return Err("unexpected agent identity".into());
        }
        let mut login = session.begin_publickey(user, key, deadline)?;
        loop {
            match login.step(deadline)? {
                CheckedProgress::Idle | CheckedProgress::Banner { .. } => continue,
                CheckedProgress::Sign(req) => {
                    if req.scheme() != Ed25519 || req.key_blob() != key {
                        return Err("unexpected signing request".into());
                    }
                    let proof = agent.sign(&req, login.deadline())?;
                    login.complete_signing(req, SignerReply::Signature(proof.as_bytes()))?;
                }
                CheckedProgress::Authenticated(client) => return Ok(client),
            }
        }
    }

    pub fn run() -> Result<ExitCode, &'static str> {
        const USAGE: &str = "usage: checked_exec HOST PORT SHA256:PIN USER KEY_BLOB AGENT_SOCKET STDOUT_FILE STDERR_FILE 'COMMAND'";
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let [host, port, pin, user, key, socket, out, err, command] = args.as_slice() else {
            return Err(USAGE);
        };
        if args.iter().any(|arg| arg.is_empty()) || out == err {
            return Err(USAGE);
        }
        let host = host.to_str().ok_or(USAGE)?;
        let port = port.to_str().ok_or(USAGE)?.parse().map_err(|_| USAGE)?;
        let pin =
            Sha256Fingerprint::parse(pin.to_str().ok_or(USAGE)?).map_err(|_| "invalid pin")?;
        let user = user.to_str().ok_or(USAGE)?;
        let command = command.to_str().ok_or(USAGE)?;
        let mut blob = [0; ED25519_BLOB_LEN];
        let mut file = File::open(key).map_err(|_| "cannot open public key")?;
        file.read_exact(&mut blob).map_err(|_| "short public key")?;
        if file.read(&mut [0]).map_err(|_| "cannot read public key")? != 0 {
            return Err("expected exactly one binary Ed25519 public-key blob");
        }

        // Never print peer-controlled banners, error details or signal strings.
        let client =
            login(host, port, pin, user, &blob, socket).map_err(|_| "checked login failed")?;
        let mut output = OpenOptions::new();
        output.write(true).create_new(true).mode(0o600);
        let mut stdout = output.open(out).map_err(|_| "cannot create stdout file")?;
        let mut stderr = output.open(err).map_err(|_| "cannot create stderr file")?;
        let mut capture = Capture {
            stdout: Vec::with_capacity(LIMIT),
            stderr: Vec::with_capacity(LIMIT),
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let outcome = client
            .exec(command, &mut capture, deadline)
            .map_err(|_| "exec or capture failed")?;
        stdout
            .write_all(&capture.stdout)
            .map_err(|_| "cannot write stdout")?;
        stderr
            .write_all(&capture.stderr)
            .map_err(|_| "cannot write stderr")?;
        if outcome.success() {
            return Ok(ExitCode::SUCCESS);
        }
        match outcome.exit {
            Some(ProcessExit::Status(code)) => eprintln!("remote status: {code}"),
            Some(ProcessExit::Signal { .. }) => eprintln!("remote process signalled"),
            None => eprintln!("remote exit unknown"),
        }
        Ok(ExitCode::FAILURE)
    }
}
