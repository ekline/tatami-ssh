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
use std::sync::{Arc, Condvar, Mutex};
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
    let (mut out, stdout_fd) = capture_stream()?;
    let (mut err, stderr_fd) = capture_stream()?;
    let deadline = Instant::now() + timeout;
    let mut child = command
        .stdin(Stdio::null())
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

pub fn find_sshd() -> Option<&'static str> {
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
        if !is_executable(bin) {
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

/// Public portion of a generated Ed25519 keypair.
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
    let out = run_short(
        Command::new(SSH_KEYGEN)
            .env_clear()
            .env("HOME", home_dir)
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .args(["-q", "-t", "ed25519", "-N", passphrase, "-C", comment, "-f"])
            .arg(private_path),
        COMMAND_TIMEOUT,
    )
    .expect("run ssh-keygen");
    assert!(out.status.success(), "ssh-keygen failed ({})", out.status);

    let pub_path = private_path.with_extension("pub");
    let pub_line = fs::read_to_string(&pub_path).expect("read generated .pub file");
    let mut parts = pub_line.split_whitespace();
    let alg = parts.next().expect("key type in .pub");
    assert_eq!(alg, "ssh-ed25519");
    let pub_b64 = parts.next().expect("base64 blob in .pub").to_string();

    let fp_out = run_short(
        Command::new(SSH_KEYGEN)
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
        let mut child = Command::new(SSH_AGENT)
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
            Command::new(SSH_ADD)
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

fn supports_per_source_penalties(sshd: &str, home_dir: &Path, host_key: &Path) -> bool {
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
    let text = String::from_utf8_lossy(&out.stdout);
    sshd_config_value(&text, "PerSourcePenalties").is_some()
}

/// Foreground test-only `sshd` bound to `127.0.0.1:<port>`, permitting only
/// `publickey` login for the single unprivileged test account against an
/// isolated `AuthorizedKeysFile`, with `MaxSessions=0`,
/// `DisableForwarding=yes`, and `PermitRootLogin=no`.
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
        assert!(
            authorized_keys.is_absolute(),
            "AuthorizedKeysFile must be absolute"
        );
        let penalties = supports_per_source_penalties(sshd, home_dir, host_key);

        let mut last_err = String::new();
        for _ in 0..5 {
            let port = TcpListener::bind("127.0.0.1:0")
                .expect("reserve loopback port")
                .local_addr()
                .unwrap()
                .port();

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
                String::from("UsePAM=no"),
                String::from("-o"),
                String::from("PidFile=none"),
                String::from("-o"),
                String::from("LogLevel=VERBOSE"),
                String::from("-o"),
                String::from("StrictModes=no"),
                String::from("-o"),
                String::from("PermitRootLogin=no"),
                String::from("-o"),
                String::from("MaxSessions=0"),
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
            assert_eq!(sshd_config_value(&effective, "usepam"), Some("no"));
            assert_eq!(
                sshd_config_value(&effective, "hostbasedauthentication"),
                Some("no")
            );
            assert_eq!(sshd_config_value(&effective, "permitrootlogin"), Some("no"));
            assert_eq!(sshd_config_value(&effective, "maxsessions"), Some("0"));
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
            if text.contains("Address already in use") {
                last_err = text;
                continue;
            }
            panic!("sshd failed to start listening (status {status:?}):\n{text}");
        }
        panic!("sshd could not bind an ephemeral loopback port after 5 attempts:\n{last_err}");
    }

    pub fn wait_for_log(&self, needle: &str, timeout: Duration) -> (bool, String) {
        self.log.wait_until(Instant::now() + timeout, |lines| {
            lines.iter().any(|l| l.contains(needle))
        })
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
