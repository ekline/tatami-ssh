//! Single-key loopback fixture shared by the CLI and transport tests.

pub mod openssh;

use openssh::{Daemon, configuration, generate_key, scratch_dir, sshd_config_value};
use std::net::TcpListener;
use std::path::PathBuf;

pub struct Sshd {
    pub daemon: Daemon,
    pub pin: String,
    pub config: String,
    _dir: Scratch,
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Sshd {
    // The CLI inspects the configured offer. TCP probes defaults only so that
    // an unsupported hybrid method is reported by daemon startup, not -T.
    pub fn start_retrying(
        suite: &str,
        options: &[&str],
        probe_options: &[&str],
    ) -> Result<Self, String> {
        let dir = Scratch(scratch_dir(suite));
        let key = dir.0.join("hostkey");
        let pin = generate_key(&key, &["-t", "ed25519"]);
        let config = configuration(&key, probe_options);
        let penalties = sshd_config_value(&config, "PerSourcePenalties").is_some();
        let mut last = String::new();
        for _ in 0..5 {
            let port = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            match Daemon::start(&[&key], port, options, 10, penalties) {
                Ok(daemon) => {
                    return Ok(Self {
                        daemon,
                        pin,
                        config,
                        _dir: dir,
                    });
                }
                Err(log) if log.contains("Address already in use") => last = log,
                Err(log) => return Err(log),
            }
        }
        Err(format!(
            "sshd could not bind an ephemeral port after 5 attempts:\n{last}"
        ))
    }
}

pub fn assert_no_authentication_attempt(log: &str) {
    for forbidden in [
        "Accepted ",
        "Failed ",
        "Invalid user",
        "userauth_request",
        "Postponed",
    ] {
        assert!(
            !log.contains(forbidden),
            "log shows an authentication attempt ({forbidden}):\n{log}"
        );
    }
}

/// Flips one character of a `SHA256:` pin so it still parses but differs.
pub fn flip_pin(pin: &str) -> String {
    let mut chars: Vec<char> = pin.chars().collect();
    let idx = 10;
    chars[idx] = if chars[idx] == 'A' { 'B' } else { 'A' };
    let flipped: String = chars.into_iter().collect();
    assert_ne!(flipped, pin);
    flipped
}
