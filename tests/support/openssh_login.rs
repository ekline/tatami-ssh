//! Disposable OpenSSH login fixture (`sshd`, `ssh-agent`, `ssh-add`,
//! `ssh-keygen`) for classical and hybrid login acceptance tests.
//!
//! Separate from `tests/support/openssh.rs`, which enforces `DenyUsers=*` for
//! diagnostic-only tests. All directories, sockets, temporary keys, askpass
//! helpers, and child processes are owned by RAII drop guards, never touch the
//! operator's `$HOME` or running `ssh-agent`, and never mutate process-global
//! environment variables.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufRead, BufReader, ErrorKind, Read as _, Write as _};
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
pub const SSH_AGENT: &str = "/usr/bin/ssh-agent";
pub const SSH_ADD: &str = "/usr/bin/ssh-add";

const SSHD_CANDIDATES: &[&str] = &["/usr/sbin/sshd", "/usr/bin/sshd"];
const ID_BIN: &str = "/usr/bin/id";

const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

// Only the parent ends are nonblocking. Unlike blocking pipe readers, these
// never need to wait for EOF from a descriptor inherited by another process.
fn capture_stream() -> io::Result<(UnixStream, Stdio)> {
    let (reader, writer) = UnixStream::pair()?;
    reader.set_nonblocking(true)?;
    Ok((reader, Stdio::from(OwnedFd::from(writer))))
}

fn drain(stream: &mut UnixStream, bytes: &mut Vec<u8>) -> io::Result<()> {
    let mut buf = [0; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                // Bound memory and polling latency even for a continuous writer.
                if bytes.len() + n > 1024 * 1024 {
                    return Err(io::Error::other("fixture command output exceeded 1 MiB"));
                }
                bytes.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

// Never format the command: ssh-keygen arguments include the passphrase.
fn run_short(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    run_short_with_stdin(command, Stdio::null(), timeout)
}

pub(crate) fn run_short_with_stdin(
    command: &mut Command,
    stdin: Stdio,
    timeout: Duration,
) -> io::Result<Output> {
    let (mut out, stdout_fd) = capture_stream()?;
    let (mut err, stderr_fd) = capture_stream()?;
    let deadline = Instant::now() + timeout;
    let mut child = command
        .stdin(stdin)
        .stdout(stdout_fd)
        .stderr(stderr_fd)
        .spawn()?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let result = (|| loop {
        // Check exit before draining so the final writes are always collected.
        let status = child.try_wait()?;
        drain(&mut out, &mut stdout)?;
        drain(&mut err, &mut stderr)?;
        if let Some(status) = status {
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                format!("fixture command timed out after {timeout:?}"),
            ));
        }
        thread::sleep(remaining.min(Duration::from_millis(5)));
    })();
    if result.is_err() {
        let _ = child.kill();
        child.wait()?;
    }
    result
}

#[test]
fn short_command_captures_both_streams() {
    let out = run_short(
        Command::new("/bin/sh")
            .env_clear()
            .args(["-c", "printf '%0262144d' 0; printf '%0262144d' 1 >&2"]),
        COMMAND_TIMEOUT,
    )
    .unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, vec![b'0'; 262144]);
    assert_eq!(out.stderr.len(), 262144);
    assert_eq!(out.stderr.last(), Some(&b'1'));
}

#[test]
fn short_command_times_out() {
    let start = Instant::now();
    let error = run_short(
        Command::new("/bin/sh")
            .env_clear()
            .args(["-c", "exec /bin/sleep 10", "not-for-logs"]),
        Duration::from_millis(100),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(!error.to_string().contains("not-for-logs"));
    assert!(start.elapsed() < Duration::from_secs(5));
}

fn is_executable(path: &str) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

// Explicit opt-in to a trusted test build, never PATH discovery or a partial
// fallback to system tools. Freeze the selection for the entire test binary.
struct Installation {
    root: PathBuf,
    sshd: String,
}

fn installation() -> Option<&'static Installation> {
    static INSTALL: OnceLock<Option<Installation>> = OnceLock::new();
    INSTALL
        .get_or_init(|| {
            let root = PathBuf::from(std::env::var_os("TATAMI_OPENSSH_PREFIX")?);
            assert!(root.is_absolute(), "TATAMI_OPENSSH_PREFIX must be absolute");
            let root = root.canonicalize().expect("resolve TATAMI_OPENSSH_PREFIX");
            let tools = [
                "bin/ssh",
                "bin/ssh-keygen",
                "bin/ssh-agent",
                "bin/ssh-add",
                "sbin/sshd",
                "libexec/sshd-session",
                "libexec/sshd-auth",
            ];
            for tool in tools {
                let path = root.join(tool);
                assert_eq!(
                    path.canonicalize()
                        .unwrap_or_else(|e| panic!("{tool}: {e}")),
                    path,
                    "unexpected symlink in {tool}"
                );
                assert!(
                    is_executable(path.to_str().expect("UTF-8 prefix")),
                    "not executable: {tool}"
                );
            }
            // Compare the fixed tool list, not arbitrary paths supplied by a manifest.
            let hashes = run_short(
                Command::new("/usr/bin/sha256sum")
                    .env_clear()
                    .current_dir(&root)
                    .args(tools),
                COMMAND_TIMEOUT,
            )
            .expect("hash pinned OpenSSH tools");
            assert!(
                hashes.status.success()
                    && hashes.stdout
                        == fs::read(root.join("openssh-10.7p2.sha256")).expect(
                            "missing build manifest; use scripts/build-openssh-composite.sh"
                        ),
                "OpenSSH installation does not match its build manifest"
            );
            for (tool, version) in [
                ("sbin/sshd", "OpenSSH_10.7p2,"),
                ("libexec/sshd-session", "OpenSSH_10.7p2,"),
                ("libexec/sshd-auth", "OpenSSH_10.7,"),
                ("bin/ssh-agent", "OpenSSH_10.7,"),
            ] {
                let out = run_short(
                    Command::new(root.join(tool)).env_clear().arg("-V"),
                    COMMAND_TIMEOUT,
                )
                .expect("probe OpenSSH version");
                assert!(
                    out.status.success() && out.stderr.starts_with(version.as_bytes()),
                    "unexpected {tool} version; expected {version}"
                );
            }
            let sshd = root.join("sbin/sshd").to_str().unwrap().to_owned();
            Some(Installation { root, sshd })
        })
        .as_ref()
}

pub(crate) fn client_tool(system: &str) -> PathBuf {
    match installation() {
        Some(install) => install.root.join(system.strip_prefix("/usr/").unwrap()),
        None => PathBuf::from(system),
    }
}

pub fn find_sshd() -> Option<&'static str> {
    if let Some(install) = installation() {
        return Some(&install.sshd);
    }
    SSHD_CANDIDATES.iter().copied().find(|p| is_executable(p))
}

/// Eligible unprivileged OS account running the current test process.
pub struct TestAccount {
    pub username: String,
    pub uid: u32,
}

fn current_unprivileged_account() -> Result<TestAccount, String> {
    if !is_executable(ID_BIN) {
        return Err(format!("{ID_BIN} is not executable"));
    }
    let uid_out = run_short(
        Command::new(ID_BIN)
            .env_clear()
            .arg("-u")
            .env("LC_ALL", "C"),
        COMMAND_TIMEOUT,
    )
    .map_err(|e| format!("failed to run `{ID_BIN} -u`: {e}"))?;
    if !uid_out.status.success() {
        return Err(format!("`{ID_BIN} -u` exited with {}", uid_out.status));
    }
    let uid: u32 = String::from_utf8_lossy(&uid_out.stdout)
        .trim()
        .parse()
        .map_err(|e| format!("cannot parse UID: {e}"))?;
    if uid == 0 {
        return Err(String::from(
            "running as root (UID 0); login fixture requires an unprivileged test account",
        ));
    }

    let name_out = run_short(
        Command::new(ID_BIN)
            .env_clear()
            .arg("-un")
            .env("LC_ALL", "C"),
        COMMAND_TIMEOUT,
    )
    .map_err(|e| format!("failed to run `{ID_BIN} -un`: {e}"))?;
    if !name_out.status.success() {
        return Err(format!("`{ID_BIN} -un` exited with {}", name_out.status));
    }
    let username = String::from_utf8(name_out.stdout)
        .map_err(|_| String::from("account name is not valid UTF-8"))?
        .trim()
        .to_string();
    if username.is_empty()
        || username.bytes().any(|b| {
            b <= b' ' || b == 0x7f || matches!(b, b'*' | b'?' | b',' | b'!' | b':' | b'\\' | b'$')
        })
    {
        return Err(format!("unsuitable test account name {username:?}"));
    }
    Ok(TestAccount { username, uid })
}

/// Requirements follow daemon capability, not the client's KEX policy.
#[derive(Clone, Copy)]
pub enum ServerKex {
    ClassicalOnly,
    HybridOnly,
}

impl ServerKex {
    fn method(self) -> &'static str {
        match self {
            Self::ClassicalOnly => "curve25519-sha256",
            Self::HybridOnly => "mlkem768x25519-sha256",
        }
    }

    fn unavailable(self, why: &str) {
        let flag = match self {
            Self::ClassicalOnly => "TATAMI_REQUIRE_OPENSSH",
            Self::HybridOnly => "TATAMI_REQUIRE_OPENSSH_HYBRID",
        };
        assert!(installation().is_none(), "pinned OpenSSH: {why}");
        assert!(std::env::var_os(flag).is_none(), "{why} ({flag} is set)");
        eprintln!("SKIP {why}");
    }
}

pub fn prerequisites(test: &str, kex: ServerKex) -> Option<(&'static str, TestAccount)> {
    let skip_or_fail = |why: String| -> Option<(&'static str, TestAccount)> {
        kex.unavailable(&format!("{test}: {why}"));
        None
    };

    let Some(sshd) = find_sshd() else {
        return skip_or_fail(String::from("sshd is not executable"));
    };
    for bin in [SSH_KEYGEN, SSH_AGENT, SSH_ADD] {
        if !is_executable(client_tool(bin).to_str().unwrap()) {
            return skip_or_fail(format!("{bin} is not executable"));
        }
    }
    match current_unprivileged_account() {
        Ok(acct) => Some((sshd, acct)),
        Err(why) => skip_or_fail(why),
    }
}

/// Short, exclusively claimed `0700` temporary directory. Never deletes a
/// pre-existing directory; removes its own contents on drop.
pub struct PrivateDir {
    path: PathBuf,
}

impl PrivateDir {
    pub fn claim(prefix: &str) -> Self {
        let pid = std::process::id();
        for n in 0..512u32 {
            // Keep path short so Unix domain sockets fit well inside SUN_PATH.
            let candidate = std::env::temp_dir().join(format!("{prefix}-{pid}-{n}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Self { path: candidate },
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => panic!(
                    "cannot create private fixture dir {}: {e}",
                    candidate.display()
                ),
            }
        }
        panic!("exhausted candidate private directories for {prefix}");
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Ed25519,
    MlDsa44Ed25519,
    MlDsa87P384,
}

impl KeyAlgorithm {
    pub fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::MlDsa44Ed25519 => "ssh-mldsa44-ed25519",
            Self::MlDsa87P384 => "ssh-mldsa87-p384",
        }
    }
}

/// Older system peers may support just one scheme. A pinned installation or
/// mandatory job must never turn missing capabilities into passing rows.
#[cfg(any(feature = "composite-44", feature = "composite-87"))]
pub fn composite_available(algorithm: KeyAlgorithm) -> bool {
    let ssh = client_tool("/usr/bin/ssh");
    let usable = run_short(
        Command::new(ssh).env_clear().args(["-Q", "key"]),
        COMMAND_TIMEOUT,
    )
    .is_ok_and(|out| {
        out.status.success()
            && String::from_utf8_lossy(&out.stdout)
                .lines()
                .any(|key| key == algorithm.name())
    });
    if !usable {
        assert!(
            installation().is_none() && !composite_required(),
            "OpenSSH lacks {}",
            algorithm.name()
        );
        eprintln!("SKIP OpenSSH lacks {}", algorithm.name());
    }
    usable
}

pub fn composite_required() -> bool {
    std::env::var_os("TATAMI_REQUIRE_OPENSSH_COMPOSITE").as_deref()
        == Some(std::ffi::OsStr::new("1"))
}

/// Public portion of a generated keypair.
pub struct PublicIdentity {
    pub pub_line: String,
    pub pub_b64: String,
    pub fingerprint: String,
}

/// Generates an Ed25519 keypair at `private_path` with `passphrase` and
/// derives its `SHA256:` fingerprint independently via `ssh-keygen -lf`.
pub fn generate_ed25519_key(
    home_dir: &Path,
    private_path: &Path,
    passphrase: &str,
    comment: &str,
) -> PublicIdentity {
    generate_key(
        home_dir,
        private_path,
        passphrase,
        comment,
        KeyAlgorithm::Ed25519,
    )
}

pub fn generate_key(
    home_dir: &Path,
    private_path: &Path,
    passphrase: &str,
    comment: &str,
    algorithm: KeyAlgorithm,
) -> PublicIdentity {
    let key_type = algorithm.name().strip_prefix("ssh-").unwrap();
    let out = run_short(
        Command::new(client_tool(SSH_KEYGEN))
            .env_clear()
            .env("HOME", home_dir)
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .args(["-q", "-t", key_type, "-N", passphrase, "-C", comment, "-f"])
            .arg(private_path),
        COMMAND_TIMEOUT,
    )
    .expect("run ssh-keygen");
    assert!(
        out.status.success(),
        "ssh-keygen failed for {key_type} ({})",
        out.status
    );

    let mut pub_path = private_path.as_os_str().to_owned();
    pub_path.push(".pub");
    let pub_line = fs::read_to_string(&pub_path).expect("read generated .pub file");
    let mut parts = pub_line.split_whitespace();
    let alg = parts.next().expect("key type in .pub");
    assert_eq!(alg, algorithm.name());
    let pub_b64 = parts.next().expect("base64 blob in .pub").to_string();

    let fp_out = run_short(
        Command::new(client_tool(SSH_KEYGEN))
            .env_clear()
            .env("HOME", home_dir)
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .arg("-lf")
            .arg(&pub_path),
        COMMAND_TIMEOUT,
    )
    .expect("run ssh-keygen -lf");
    assert!(fp_out.status.success(), "ssh-keygen -lf failed");
    let fp_text = String::from_utf8_lossy(&fp_out.stdout);
    let fingerprint = fp_text
        .split_whitespace()
        .find(|t| t.starts_with("SHA256:"))
        .expect("SHA256: fingerprint from ssh-keygen -lf")
        .to_string();

    PublicIdentity {
        pub_line,
        pub_b64,
        fingerprint,
    }
}

struct LogBuffer {
    state: Mutex<(Vec<String>, bool)>,
    changed: Condvar,
}

impl LogBuffer {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((Vec::new(), false)),
            changed: Condvar::new(),
        })
    }

    fn push(&self, line: String) {
        let mut guard = self.state.lock().unwrap();
        guard.0.push(line);
        self.changed.notify_all();
    }

    fn mark_eof(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.1 = true;
        self.changed.notify_all();
    }

    fn text(&self) -> String {
        self.state.lock().unwrap().0.join("\n")
    }

    /// Blocks on the condition variable (no sleep polling) until `predicate`
    /// holds on the accumulated lines, EOF is reached, or `deadline` elapses.
    fn wait_until(
        &self,
        deadline: Instant,
        predicate: impl Fn(&[String]) -> bool,
    ) -> (bool, String) {
        let mut guard = self.state.lock().unwrap();
        loop {
            if predicate(&guard.0) {
                return (true, guard.0.join("\n"));
            }
            if guard.1 {
                return (false, guard.0.join("\n"));
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return (false, guard.0.join("\n"));
            };
            if rem.is_zero() {
                return (false, guard.0.join("\n"));
            }
            let (next, _) = self.changed.wait_timeout(guard, rem).unwrap();
            guard = next;
        }
    }
}

fn spawn_line_reader(
    stream: impl std::io::Read + Send + 'static,
    sink: Arc<LogBuffer>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            sink.push(line);
        }
        sink.mark_eof();
    })
}

/// Foreground disposable `ssh-agent -D -a <socket>` owned by a drop guard.
pub struct DisposableAgent {
    child: Child,
    socket_path: PathBuf,
    stdout_reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
    _stderr_log: Arc<LogBuffer>,
}

impl DisposableAgent {
    pub fn start(home_dir: &Path, socket_path: PathBuf) -> Self {
        let mut child = Command::new(client_tool(SSH_AGENT))
            .env_clear()
            .env("HOME", home_dir)
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .arg("-D")
            .arg("-a")
            .arg(&socket_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ssh-agent -D");

        let stdout_log = LogBuffer::new();
        let stderr_log = LogBuffer::new();
        let stdout_reader =
            spawn_line_reader(child.stdout.take().unwrap(), Arc::clone(&stdout_log));
        let stderr_reader =
            spawn_line_reader(child.stderr.take().unwrap(), Arc::clone(&stderr_log));

        let mut agent = Self {
            child,
            socket_path,
            stdout_reader: Some(stdout_reader),
            stderr_reader: Some(stderr_reader),
            _stderr_log: Arc::clone(&stderr_log),
        };

        // `ssh-agent -D` prints `SSH_AUTH_SOCK=...` to stdout only after
        // binding and listening on `-a <socket_path>`. Wait via Condvar.
        let deadline = Instant::now() + Duration::from_secs(10);
        let (ready, out_text) = stdout_log.wait_until(deadline, |lines| {
            lines.iter().any(|l| l.contains("SSH_AUTH_SOCK="))
        });
        if !ready {
            let status = agent.child.try_wait().ok().flatten();
            panic!(
                "ssh-agent did not become ready (status {status:?}); stdout: {out_text:?}; stderr: {:?}",
                stderr_log.text()
            );
        }
        assert!(
            agent.socket_path.exists(),
            "ssh-agent reported ready but socket {} is missing",
            agent.socket_path.display()
        );
        agent
    }

    #[cfg(any(feature = "composite-44", feature = "composite-87"))]
    pub fn remove_identity(&self, home: &Path, public_key: &Path) {
        let out = run_short(
            Command::new(client_tool(SSH_ADD))
                .env_clear()
                .env("HOME", home)
                .env("SSH_AUTH_SOCK", &self.socket_path)
                .args(["-d"])
                .arg(public_key),
            COMMAND_TIMEOUT,
        )
        .expect("remove disposable agent identity");
        assert!(out.status.success(), "ssh-add -d failed: {}", out.status);
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Loads a passphrase-protected private key via `ssh-add` and an isolated
    /// `0700` askpass script (`SSH_ASKPASS_REQUIRE=force`), then deletes both
    /// the askpass helper and the private key file and asserts both are gone.
    pub fn load_and_delete_private_key(
        &self,
        home_dir: &Path,
        private_key_path: &Path,
        passphrase: &str,
    ) {
        assert!(
            !passphrase.is_empty(),
            "user test key must use a nonempty passphrase"
        );
        let askpass_path = home_dir.join("askpass.sh");
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(&askpass_path)
                .expect("create askpass helper");
            // Passphrase is fixed alphanumeric ASCII created by the fixture.
            assert!(
                passphrase
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "fixture passphrase must be safe ASCII"
            );
            writeln!(f, "#!/bin/sh\nprintf '%s\\n' '{passphrase}'").expect("write askpass helper");
            f.sync_all().expect("sync askpass helper");
        }

        let add_out = run_short(
            Command::new(client_tool(SSH_ADD))
                .env_clear()
                .env("HOME", home_dir)
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C")
                .env("SSH_AUTH_SOCK", &self.socket_path)
                .env("SSH_ASKPASS", &askpass_path)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .arg(private_key_path),
            COMMAND_TIMEOUT,
        );

        // Always remove sensitive files before asserting command status.
        fs::remove_file(&askpass_path).expect("delete askpass helper");
        fs::remove_file(private_key_path).expect("delete user private key");

        let add_out = add_out.expect("run ssh-add");
        assert!(
            add_out.status.success(),
            "ssh-add failed ({})",
            add_out.status
        );
        assert!(
            matches!(
                fs::metadata(&askpass_path),
                Err(ref e) if e.kind() == ErrorKind::NotFound
            ),
            "askpass helper must be absent"
        );
        assert!(
            matches!(
                fs::metadata(private_key_path),
                Err(ref e) if e.kind() == ErrorKind::NotFound
            ),
            "user private key must be absent before Tatami connects"
        );
    }
}

impl Drop for DisposableAgent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(h) = self.stdout_reader.take() {
            let _ = h.join();
        }
        if let Some(h) = self.stderr_reader.take() {
            let _ = h.join();
        }
    }
}

fn sshd_config_value<'a>(config: &'a str, directive: &str) -> Option<&'a str> {
    config.lines().find_map(|line| {
        let (name, value) = line.trim().split_once(char::is_whitespace)?;
        name.eq_ignore_ascii_case(directive)
            .then(|| value.trim_start())
    })
}

fn server_defaults(sshd: &str, home_dir: &Path, host_key: &Path) -> String {
    let out = run_short(
        Command::new(sshd)
            .env_clear()
            .env("HOME", home_dir)
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .args(["-T", "-f", "/dev/null", "-h"])
            .arg(host_key),
        COMMAND_TIMEOUT,
    )
    .expect("probe sshd -T");
    assert!(
        out.status.success(),
        "sshd -T probe failed ({}): {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("UTF-8 sshd defaults")
}

const PYTHON: &str = "/usr/bin/python3";

// No shell expansion of the original command, no subprocesses, and a hard
// lifetime even if the client stops reading or never sends channel EOF.
const COMMAND_HELPER: &str = r#"import os, signal, sys
signal.alarm(60)
command = os.environb.get(b'SSH_ORIGINAL_COMMAND')
out, err = sys.stdout.buffer, sys.stderr.buffer
if command == b'tatami-10b binary':
    if os.read(0, 1):
        sys.exit(125)
    out.write(b'\x00out\xff\r\n')
    err.write(b'\xfeerr\x00\n')
elif command == b'tatami-10b duplex':
    invert = bytes(reversed(range(256)))
    while True:
        data = os.read(0, 16384)
        if not data:
            break
        # A paced producer may stall before Python fills its output buffers.
        out.write(data)
        out.flush()
        err.write(data.translate(invert))
        err.flush()
elif command in (b'tatami-10b early', b'--tatami-10b  exit 37 '):
    expected = b'X' if command == b'tatami-10b early' else b''
    if os.read(0, 1) != expected:
        sys.exit(125)
    out.write(b'early\x00')
    err.write(b'tail\xff')
    sys.exit(37)
else:
    err.write(b'command refused\n')
    sys.exit(126)
"#;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sessions {
    LoginOnly,
    FixedCommand { rekey_limit: Option<u64> },
}

// std has no portable buffer-size setters. Pass only a duplicate of the
// pre-handshake socket as fd 0; the helper never reads or writes the stream.
#[cfg(not(any(feature = "composite-44", feature = "composite-87")))]
pub fn limit_socket_buffers(stream: &std::net::TcpStream) {
    let out = run_short_with_stdin(
        Command::new(PYTHON).env_clear().args([
            "-I",
            "-S",
            "-c",
            r#"
import socket
s = socket.socket(fileno=0)
for option, size in [(socket.SO_SNDBUF, 8192), (socket.SO_RCVBUF, 32768)]:
    s.setsockopt(socket.SOL_SOCKET, option, size)
    actual = s.getsockopt(socket.SOL_SOCKET, option)
    if not 0 < actual <= 2 * size:
        raise RuntimeError('unexpected socket buffer size: %d' % actual)
    print(actual)
"#,
        ]),
        Stdio::from(OwnedFd::from(stream.try_clone().unwrap())),
        COMMAND_TIMEOUT,
    )
    .expect("configure small client socket buffers");
    assert!(
        out.status.success(),
        "setsockopt: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sizes = String::from_utf8(out.stdout).unwrap();
    let mut sizes = sizes.lines();
    eprintln!(
        "10B.2 duplex SO_SNDBUF={} SO_RCVBUF={}",
        sizes.next().unwrap(),
        sizes.next().unwrap()
    );
}

/// Foreground test-only `sshd` bound to `127.0.0.1:<port>`, permitting only
/// `publickey` login for the single unprivileged test account against an
/// isolated `AuthorizedKeysFile`. Only `start_command` allows a session.
pub struct LoginSshd {
    child: Child,
    pub port: u16,
    log: Arc<LogBuffer>,
    stderr_reader: Option<JoinHandle<()>>,
}

impl LoginSshd {
    pub fn start(
        sshd: &str,
        home_dir: &Path,
        host_key: &Path,
        authorized_keys: &Path,
        username: &str,
        kex: ServerKex,
    ) -> Option<Self> {
        Self::start_with_algorithms(
            sshd,
            home_dir,
            host_key,
            authorized_keys,
            username,
            (kex, None),
            (KeyAlgorithm::Ed25519, KeyAlgorithm::Ed25519),
        )
    }

    /// Pin host and user independently. Rotation can reuse a previous fixture's
    /// loopback port; never silently move to a different endpoint on failure.
    pub fn start_with_algorithms(
        sshd: &str,
        home_dir: &Path,
        host_key: &Path,
        authorized_keys: &Path,
        username: &str,
        (kex, fixed_port): (ServerKex, Option<u16>),
        (host, user): (KeyAlgorithm, KeyAlgorithm),
    ) -> Option<Self> {
        Self::launch(
            sshd,
            home_dir,
            host_key,
            (authorized_keys, Sessions::LoginOnly),
            username,
            (kex, fixed_port),
            (host, user),
        )
    }

    pub fn start_command(
        sshd: &str,
        home_dir: &Path,
        host_key: &Path,
        identity: &PublicIdentity,
        username: &str,
        kex: ServerKex,
        rekey_limit: Option<u64>,
    ) -> Option<Self> {
        if !is_executable(PYTHON) {
            kex.unavailable("10B.3: /usr/bin/python3 is not executable");
            return None;
        }
        let helper = home_dir.join("command.py");
        // sshd invokes the account shell with the *fixed* command. Never
        // interpolate a TMPDIR containing shell or authorized_keys syntax.
        assert!(
            helper.is_absolute()
                && helper
                    .as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(b)),
            "unsafe command fixture path"
        );
        let create = |path: &Path| {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .unwrap()
        };
        create(&helper)
            .write_all(COMMAND_HELPER.as_bytes())
            .unwrap();
        let keys = home_dir.join("authorized_keys");
        writeln!(
            create(&keys),
            "restrict,command=\"{PYTHON} -I -S {}\" ssh-ed25519 {}",
            helper.display(),
            identity.pub_b64
        )
        .unwrap();
        Self::launch(
            sshd,
            home_dir,
            host_key,
            (&keys, Sessions::FixedCommand { rekey_limit }),
            username,
            (kex, None),
            (KeyAlgorithm::Ed25519, KeyAlgorithm::Ed25519),
        )
    }

    fn launch(
        sshd: &str,
        home_dir: &Path,
        host_key: &Path,
        (authorized_keys, sessions): (&Path, Sessions),
        username: &str,
        (kex, fixed_port): (ServerKex, Option<u16>),
        (host, user): (KeyAlgorithm, KeyAlgorithm),
    ) -> Option<Self> {
        let max_sessions = match sessions {
            Sessions::LoginOnly => "0",
            Sessions::FixedCommand { .. } => "1",
        };
        if let Some(install) = installation() {
            assert_eq!(sshd, install.sshd, "mixed OpenSSH installations");
        }
        assert!(
            authorized_keys.is_absolute(),
            "AuthorizedKeysFile must be absolute"
        );
        let defaults = server_defaults(sshd, home_dir, host_key);
        let penalties = sshd_config_value(&defaults, "PerSourcePenalties").is_some();
        // The portable test build omits PAM entirely, including its -T entry.
        let pam = installation().is_none() || sshd_config_value(&defaults, "UsePAM").is_some();

        let mut last_err = String::new();
        for _ in 0..5 {
            let port = fixed_port.unwrap_or_else(|| {
                TcpListener::bind("127.0.0.1:0")
                    .expect("reserve loopback port")
                    .local_addr()
                    .unwrap()
                    .port()
            });

            let mut common_args: Vec<String> = vec![
                String::from("-f"),
                String::from("/dev/null"),
                String::from("-p"),
                port.to_string(),
                String::from("-h"),
                host_key.display().to_string(),
                String::from("-o"),
                String::from("ListenAddress=127.0.0.1"),
                String::from("-o"),
                format!("HostKeyAlgorithms={}", host.name()),
                String::from("-o"),
                format!("PubkeyAcceptedAlgorithms={}", user.name()),
                String::from("-o"),
                String::from("PidFile=none"),
                String::from("-o"),
                String::from("LogLevel=VERBOSE"),
                String::from("-o"),
                String::from("StrictModes=no"),
                String::from("-o"),
                String::from("PermitRootLogin=no"),
                String::from("-o"),
                format!("MaxSessions={max_sessions}"),
                String::from("-o"),
                String::from("DisableForwarding=yes"),
                String::from("-o"),
                String::from("PubkeyAuthentication=yes"),
                String::from("-o"),
                String::from("PasswordAuthentication=no"),
                String::from("-o"),
                String::from("KbdInteractiveAuthentication=no"),
                String::from("-o"),
                String::from("HostbasedAuthentication=no"),
                String::from("-o"),
                String::from("AuthenticationMethods=publickey"),
                String::from("-o"),
                format!("KexAlgorithms={}", kex.method()),
                String::from("-o"),
                format!("AllowUsers={username}"),
                String::from("-o"),
                format!("AuthorizedKeysFile={}", authorized_keys.display()),
            ];
            if let Sessions::FixedCommand { rekey_limit } = sessions {
                for setting in [
                    "PermitUserRC=no",
                    "PermitTTY=no",
                    "PermitUserEnvironment=no",
                    // Observe message direction without enabling debug logging in the session child.
                    "LogVerbose=kex.c:*:*",
                ] {
                    common_args.extend([String::from("-o"), String::from(setting)]);
                }
                if let Some(limit) = rekey_limit {
                    common_args.extend([String::from("-o"), format!("RekeyLimit={limit}")]);
                }
            }
            if pam {
                common_args.extend([String::from("-o"), String::from("UsePAM=no")]);
            }
            if penalties {
                common_args.push(String::from("-o"));
                common_args.push(String::from("PerSourcePenalties=no"));
            }

            // Validate effective configuration with `sshd -T` using the same
            // arguments before launching the daemon.
            let check_out = run_short(
                Command::new(sshd)
                    .env_clear()
                    .env("HOME", home_dir)
                    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                    .env("LC_ALL", "C")
                    .arg("-T")
                    .args(&common_args),
                COMMAND_TIMEOUT,
            )
            .expect("run sshd -T validation");
            if !check_out.status.success() && matches!(kex, ServerKex::HybridOnly) {
                let rejection = format!("Unsupported KEX algorithm \"{}\"", kex.method());
                if String::from_utf8_lossy(&check_out.stderr).contains(&rejection) {
                    kex.unavailable(&format!("hybrid login: sshd: {rejection}"));
                    return None;
                }
            }
            assert!(
                check_out.status.success(),
                "sshd -T rejected login fixture config ({}): {}",
                check_out.status,
                String::from_utf8_lossy(&check_out.stderr)
            );
            let effective = String::from_utf8_lossy(&check_out.stdout);
            assert_eq!(
                sshd_config_value(&effective, "kexalgorithms"),
                Some(kex.method())
            );
            let listen = format!("127.0.0.1:{port}");
            assert_eq!(
                sshd_config_value(&effective, "listenaddress"),
                Some(listen.as_str())
            );
            assert_eq!(
                sshd_config_value(&effective, "hostkey"),
                Some(host_key.to_str().expect("UTF-8 path"))
            );
            assert_eq!(sshd_config_value(&effective, "usepam"), pam.then_some("no"));
            assert_eq!(
                sshd_config_value(&effective, "HostKeyAlgorithms"),
                Some(host.name())
            );
            assert_eq!(
                sshd_config_value(&effective, "PubkeyAcceptedAlgorithms"),
                Some(user.name())
            );
            if let Some(install) = installation() {
                for (directive, helper) in [
                    ("SshdSessionPath", "sshd-session"),
                    ("SshdAuthPath", "sshd-auth"),
                ] {
                    let path = install.root.join("libexec").join(helper);
                    assert_eq!(
                        sshd_config_value(&effective, directive),
                        path.to_str(),
                        "wrong {directive}; rebuild at the final prefix"
                    );
                }
            }
            assert_eq!(
                sshd_config_value(&effective, "hostbasedauthentication"),
                Some("no")
            );
            assert_eq!(sshd_config_value(&effective, "permitrootlogin"), Some("no"));
            assert_eq!(
                sshd_config_value(&effective, "maxsessions"),
                Some(max_sessions)
            );
            if let Sessions::FixedCommand { rekey_limit } = sessions {
                let limit = format!("{} 0", rekey_limit.unwrap_or(0));
                assert_eq!(
                    sshd_config_value(&effective, "rekeylimit"),
                    Some(limit.as_str())
                );
                for directive in ["permituserrc", "permittty", "permituserenvironment"] {
                    assert_eq!(
                        sshd_config_value(&effective, directive),
                        Some("no"),
                        "{directive}"
                    );
                }
            }
            assert_eq!(
                sshd_config_value(&effective, "disableforwarding"),
                Some("yes")
            );
            assert_eq!(
                sshd_config_value(&effective, "pubkeyauthentication"),
                Some("yes")
            );
            assert_eq!(
                sshd_config_value(&effective, "passwordauthentication"),
                Some("no")
            );
            assert_eq!(
                sshd_config_value(&effective, "kbdinteractiveauthentication"),
                Some("no")
            );
            assert_eq!(
                sshd_config_value(&effective, "authenticationmethods"),
                Some("publickey")
            );
            assert_eq!(sshd_config_value(&effective, "allowusers"), Some(username));
            assert_eq!(
                sshd_config_value(&effective, "authorizedkeysfile"),
                Some(authorized_keys.to_str().expect("UTF-8 path"))
            );

            let mut child = Command::new(sshd)
                .env_clear()
                .env("HOME", home_dir)
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .env("LC_ALL", "C")
                .args(["-D", "-e"])
                .args(&common_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn sshd -D -e");

            let log = LogBuffer::new();
            let stderr_reader = spawn_line_reader(child.stderr.take().unwrap(), Arc::clone(&log));
            let mut daemon = Self {
                child,
                port,
                log: Arc::clone(&log),
                stderr_reader: Some(stderr_reader),
            };

            let deadline = Instant::now() + Duration::from_secs(15);
            let (listening, text) = log.wait_until(deadline, |lines| {
                lines.iter().any(|l| l.contains("Server listening on"))
            });
            if listening {
                return Some(daemon);
            }
            let status = daemon.child.try_wait().ok().flatten();
            if fixed_port.is_none() && text.contains("Address already in use") {
                last_err = text;
                continue;
            }
            panic!("sshd failed to start listening (status {status:?}):\n{text}");
        }
        panic!("sshd could not bind an ephemeral loopback port after 5 attempts:\n{last_err}");
    }

    pub fn wait_for_log(&self, needle: &str, timeout: Duration) -> (bool, String) {
        self.wait_for_log_count(needle, 1, timeout)
    }

    pub fn wait_for_log_count(
        &self,
        needle: &str,
        count: usize,
        timeout: Duration,
    ) -> (bool, String) {
        self.log.wait_until(Instant::now() + timeout, |lines| {
            lines
                .iter()
                .filter(|l| l.contains(needle))
                .take(count)
                .count()
                == count
        })
    }

    #[cfg(not(any(feature = "composite-44", feature = "composite-87")))]
    pub fn assert_command_rekey(&self, server_initiated: bool) {
        const START: &str = "Starting session:";
        const SENT: &str = "SSH2_MSG_KEXINIT sent";
        const RECEIVED: &str = "SSH2_MSG_KEXINIT received";
        const NEW_OUT: &str = "SSH2_MSG_NEWKEYS sent";
        const NEW_IN: &str = "SSH2_MSG_NEWKEYS received";
        // The initial KEX has the same messages. Only consider the exchange
        // after exec started, and allow the stderr reader to catch up.
        let (_, log) = self
            .log
            .wait_until(Instant::now() + Duration::from_secs(5), |lines| {
                lines
                    .iter()
                    .skip_while(|line| !line.contains(START))
                    .any(|line| line.contains(NEW_IN))
            });
        let proposals = if server_initiated {
            [SENT, RECEIVED]
        } else {
            [RECEIVED, SENT]
        };
        let expected = [proposals[0], proposals[1], NEW_OUT, NEW_IN];
        let observed: Vec<_> = log
            .lines()
            .skip_while(|line| !line.contains(START))
            .filter_map(|line| expected.iter().copied().find(|msg| line.contains(msg)))
            .collect();
        assert_eq!(observed, expected, "sshd post-exec rekey trace");
        eprintln!("10B.3 sshd: {}", observed.join(", "));
    }

    #[cfg(any(feature = "composite-44", feature = "composite-87"))]
    pub fn wait_for_preauth_close(&self, count: usize) -> String {
        let (closed, text) =
            self.log
                .wait_until(Instant::now() + Duration::from_secs(5), |lines| {
                    lines
                        .iter()
                        .filter(|line| {
                            line.contains("[preauth]")
                                && (line.contains("Connection closed")
                                    || line.contains("Connection reset"))
                        })
                        .count()
                        >= count
                });
        assert!(closed, "sshd did not confirm preauth close {count}: {text}");
        text
    }

    pub fn log_text(&self) -> String {
        self.log.text()
    }
}

impl Drop for LoginSshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(h) = self.stderr_reader.take() {
            let _ = h.join();
        }
    }
}

// Peer capability check only; Tatami interop is tested by the caller.
#[test]
fn pinned_composite_peer_capabilities() {
    let Some(install) = installation() else {
        eprintln!("SKIP composite peer check: TATAMI_OPENSSH_PREFIX is unset");
        return;
    };
    let kex = ServerKex::HybridOnly;
    let (sshd, account) = prerequisites("composite peer", kex).unwrap();
    use KeyAlgorithm::{Ed25519, MlDsa44Ed25519, MlDsa87P384};
    for composite in [MlDsa44Ed25519, MlDsa87P384] {
        for (host, user) in [
            (composite, Ed25519),
            (Ed25519, composite),
            (composite, composite),
        ] {
            let dir = PrivateDir::claim("t9d2");
            let home = dir.path();
            let host_path = home.join("host");
            let user_path = home.join("user");
            let host_key = generate_key(home, &host_path, "", "host", host);
            let pass = "disposable-9d2";
            let user_key = generate_key(home, &user_path, pass, "user", user);
            let agent = DisposableAgent::start(home, home.join("a.s"));
            agent.load_and_delete_private_key(home, &user_path, pass);
            let server = LoginSshd::start_with_algorithms(
                sshd,
                home,
                &host_path,
                &home.join("user.pub"),
                &account.username,
                (kex, None),
                (host, user),
            )
            .unwrap();
            let known = home.join("known_hosts");
            fs::write(
                &known,
                format!("[127.0.0.1]:{} {}", server.port, host_key.pub_line),
            )
            .unwrap();
            // MaxSessions=0 intentionally rejects the session after authentication.
            // Request a subsystem, never a shell or command, and check the server log.
            let out = run_short(
                Command::new(install.root.join("bin/ssh"))
                    .env_clear()
                    .env("HOME", home)
                    .env("SSH_AUTH_SOCK", agent.socket_path())
                    .args([
                        "-F",
                        "/dev/null",
                        "-T",
                        "-s",
                        "-oBatchMode=yes",
                        "-oIdentitiesOnly=yes",
                        "-oStrictHostKeyChecking=yes",
                        "-oGlobalKnownHostsFile=/dev/null",
                        "-oPreferredAuthentications=publickey",
                    ])
                    .arg(format!("-oUserKnownHostsFile={}", known.display()))
                    .arg(format!("-oKexAlgorithms={}", kex.method()))
                    .arg(format!("-oHostKeyAlgorithms={}", host.name()))
                    .arg(format!("-oPubkeyAcceptedAlgorithms={}", user.name()))
                    .arg("-i")
                    .arg(home.join("user.pub"))
                    .arg("-p")
                    .arg(server.port.to_string())
                    .args(["127.0.0.1", "fixture"]),
                COMMAND_TIMEOUT,
            )
            .expect("run pinned ssh");
            let (accepted, log) = server.wait_for_log("Accepted publickey", Duration::from_secs(2));
            assert!(
                accepted && log.contains(&user_key.fingerprint) && !out.status.success(),
                "host={host:?} user={user:?}: {}; {log}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// Flips one Base64 character of a `SHA256:` fingerprint so it remains
/// syntactically valid but mismatches.
pub fn flip_pin(pin: &str) -> String {
    let mut chars: Vec<char> = pin.chars().collect();
    let idx = 10;
    chars[idx] = if chars[idx] == 'A' { 'B' } else { 'A' };
    let out: String = chars.into_iter().collect();
    assert_ne!(out, pin);
    out
}
