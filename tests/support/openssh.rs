//! Standard-library-only OpenSSH support for workspace integration tests.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const SSHD: &str = "/usr/sbin/sshd";
pub const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";

fn is_executable(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// `true` when both binaries exist; otherwise prints why the test skips.
pub fn available(test: &str, required: bool) -> bool {
    for bin in [SSHD, SSH_KEYGEN] {
        if !is_executable(bin) {
            assert!(
                !required && std::env::var_os("TATAMI_REQUIRE_OPENSSH").is_none(),
                "{test}: {bin} is not executable but OpenSSH interoperability is required"
            );
            eprintln!(
                "SKIP {test}: {bin} is not executable; OpenSSH interoperability not exercised"
            );
            return false;
        }
    }
    true
}

pub fn sshd_config_value<'a>(config: &'a str, directive: &str) -> Option<&'a str> {
    config.lines().find_map(|line| {
        let (name, value) = line.trim().split_once(char::is_whitespace)?;
        name.eq_ignore_ascii_case(directive)
            .then(|| value.trim_start())
    })
}

/// A fresh directory under the workspace `target/` (not `/tmp`, which is
/// wiped between commands in some environments). Distinct from the
/// directory `scripts/openssh-fixture.sh` uses.
pub fn scratch_dir(suite: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("target")
        });
    let dir = target.join(suite).join(format!(
        "{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

pub fn generate_key(path: &Path, type_args: &[&str]) -> String {
    let st = Command::new(SSH_KEYGEN)
        .args(["-q", "-N", "", "-C", "tatami-fixture"])
        .args(type_args)
        .arg("-f")
        .arg(path)
        .status()
        .unwrap();
    assert!(st.success(), "ssh-keygen failed: {st}");
    // The operator's independent fingerprint source.
    let output = Command::new(SSH_KEYGEN)
        .arg("-lf")
        .arg(path.with_extension("pub"))
        .output()
        .expect("run ssh-keygen -l");
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    text.split_whitespace()
        .find(|tok| tok.starts_with("SHA256:"))
        .expect("SHA256: token in ssh-keygen -l output")
        .to_string()
}

pub fn configuration(key: &Path, options: &[&str]) -> String {
    let config = Command::new(SSHD)
        .args(["-T", "-f", "/dev/null", "-h"])
        .arg(key)
        .args(options.iter().flat_map(|&opt| ["-o", opt]))
        .output()
        .expect("query sshd configuration");
    assert!(
        config.status.success(),
        "sshd configuration query failed ({}):\n{}",
        config.status,
        String::from_utf8_lossy(&config.stderr)
    );
    String::from_utf8_lossy(&config.stdout).into_owned()
}

pub struct Daemon {
    child: Child,
    pub port: u16,
    pub command_line: String,
    log: Arc<Mutex<Vec<String>>>,
    reader: Option<JoinHandle<()>>,
}

impl Daemon {
    pub fn start(
        keys: &[&Path],
        port: u16,
        options: &[&str],
        max_startups: u16,
        supports_penalties: bool,
    ) -> Result<Self, String> {
        let mut args: Vec<String> = [
            "-D",
            "-e",
            "-f",
            "/dev/null",
            "-o",
            "ListenAddress=127.0.0.1",
            "-o",
            "UsePAM=no",
            "-o",
            "PidFile=none",
            "-o",
            "LogLevel=VERBOSE",
            "-o",
            &format!("MaxStartups={max_startups}"),
            "-o",
            "DenyUsers=*",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        args.extend(["-p".into(), port.to_string()]);
        for k in keys {
            args.push("-h".into());
            args.push(k.display().to_string());
        }
        if supports_penalties {
            args.extend(["-o".into(), "PerSourcePenalties=no".into()]);
        }
        for option in options {
            args.extend(["-o".into(), option.to_string()]);
        }
        let command_line = format!("{SSHD} {}", args.join(" "));
        let mut child = Command::new(SSHD)
            .env("LC_ALL", "C")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sshd");
        let stderr = child.stderr.take().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&log);
        let reader = thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                sink.lock().unwrap().push(line);
            }
        });

        let mut sshd = Self {
            child,
            port,
            command_line,
            log,
            reader: Some(reader),
        };
        sshd.wait_for_listening()?;
        Ok(sshd)
    }

    /// Bounded polling for sshd's own readiness line; no probe connection
    /// is made, so the log stays about the test's connection only.
    fn wait_for_listening(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if self.log_text().contains("Server listening on") {
                return Ok(());
            }
            if let Ok(Some(status)) = self.child.try_wait() {
                if let Some(reader) = self.reader.take() {
                    let _ = reader.join();
                }
                return Err(format!("({status})\n{}", self.log_text()));
            }
            assert!(
                Instant::now() < deadline,
                "sshd did not report listening:\n{}",
                self.log_text()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn log_text(&self) -> String {
        self.log.lock().unwrap().join("\n")
    }

    /// Waits (bounded) until the log contains `needle`; sshd-session logs
    /// the connection close slightly after our socket is shut down.
    pub fn wait_for_log(&self, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = self.log_text();
            if text.contains(needle) || Instant::now() >= deadline {
                return text;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
