//! Round 10B.4: exercise the installed-program interface, not the client API.

#![cfg(all(unix, feature = "std", feature = "tcp", feature = "kex"))]

// The shared fixture also has feature gates for facade-only composite tests.
#[allow(unexpected_cfgs)]
#[path = "../../../tests/support/openssh_login.rs"]
pub mod openssh_login;

use base64ct::{Base64, Encoding as _};
use openssh_login::{
    DisposableAgent, LoginSshd, PrivateDir, SSH_KEYGEN, ServerKex, client_tool, flip_pin,
    generate_ed25519_key, prerequisites, run_short_with_stdin,
};
use std::fs;
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Output};
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(20);
const BINARY: &str = "tatami-10b binary";
const KNOWN: &str = "known_hosts";

fn client(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tatami"));
    cmd.env_clear()
        .current_dir(home)
        .env("HOME", home)
        .arg("exec");
    cmd
}

fn run(cmd: &mut Command, code: i32) -> Output {
    let home = cmd.get_current_dir().unwrap().to_owned();
    let known = home.join(KNOWN);
    let snapshot = || {
        known
            .try_exists()
            .unwrap()
            .then(|| fs::read(&known).unwrap())
    };
    let before = snapshot();
    // The CLI must send immediate EOF even when local stdin has data and stays open.
    let (reader, mut writer) = io::pipe().unwrap();
    writer.write_all(b"not for the peer").unwrap();
    let out = run_short_with_stdin(cmd, reader.into(), TIMEOUT).unwrap();
    drop(writer);
    assert!(snapshot() == before, "trust file changed");
    assert!(!home.join(".ssh/known_hosts").try_exists().unwrap());
    assert_eq!(out.status.code(), Some(code), "unexpected CLI exit");
    if matches!(code, 2 | 255) {
        assert!(out.stdout.is_empty() && !out.stderr.is_empty());
    }
    out
}

fn no_contact(agent: &UnixListener) {
    assert_eq!(agent.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

fn check_usage(home: &Path, socket: &Path, agent: &UnixListener) {
    // Run even without OpenSSH. Give the parser usable local files and live
    // endpoints so accidentally continuing past an error is observable.
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    tcp.set_nonblocking(true).unwrap();
    let port = tcp.local_addr().unwrap().port().to_string();
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBUtYrV+0vHQidVi7Z+g6dLICWIXPgHvi2hkEv+kUcPg\n";
    fs::write(home.join("test.pub"), key).unwrap();
    fs::write(home.join(KNOWN), format!("[127.0.0.1]:{port} {key}")).unwrap();
    let check = |opts: &[&str], tail: &[&str], code| {
        let out = run(
            client(home)
                .env("SSH_AUTH_SOCK", socket)
                .args(["--port", &port])
                .args(opts)
                .args(tail),
            code,
        );
        assert_eq!(tcp.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        no_contact(agent);
        out
    };
    let opts = ["--agent", "--identity", "test.pub", "--known-hosts", KNOWN];
    let target = "test@127.0.0.1";
    let help = check(&opts, &["--help", target, BINARY], 0);
    let text = std::str::from_utf8(&help.stdout).unwrap();
    for word in [
        "tatami exec",
        "--agent-socket",
        "--identity",
        "--known-hosts",
        "--host-key-sha256",
    ] {
        assert!(text.contains(word), "missing {word} in help");
    }
    for invalid in [
        &opts[1..], // no agent source
        &["--agent", "--known-hosts", KNOWN],
        &opts[..3], // no trust source
        &[
            "--agent",
            "--identity",
            "test.pub",
            "--host-key-sha256",
            "SHA256:bad",
        ],
    ] {
        check(invalid, &[target, BINARY], 2);
    }
    for tail in [
        &["--agent-socket", socket.to_str().unwrap(), target, BINARY][..],
        &[
            "--host-key-sha256",
            "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8",
            target,
            BINARY,
        ],
        &["--unknown", target, BINARY],
        &["127.0.0.1", BINARY],
        &[target],
        &[target, "--"],
        &[target, "tatami-10b", "binary"],
        &[target, "--", BINARY, "extra"],
    ] {
        check(&opts, tail, 2);
    }
    for command in ["", "-bad", &"x".repeat(16_385)] {
        check(&opts, &[target, command], 2);
    }
    let identity = home.join("test.pub");
    let mut oversized = format!("{} ", key.trim_end()).into_bytes();
    oversized.resize(8193, b'x');
    for bytes in [b"invalid private material".to_vec(), oversized] {
        fs::write(&identity, bytes).unwrap();
        let out = check(&opts, &[target, "do-not-echo"], 255);
        let diagnostic = std::str::from_utf8(&out.stderr).unwrap();
        assert!(!diagnostic.contains("do-not-echo") && !diagnostic.contains("private material"));
    }
    fs::write(&identity, key).unwrap();
    fs::write(home.join(KNOWN), b"@revoked missing-key\n").unwrap();
    check(&opts, &[target, BINARY], 255);
    fs::remove_file(home.join(KNOWN)).unwrap();
    check(&opts, &[target, BINARY], 255);
}

// Offer one valid but different Ed25519 identity. The only legal exchange is
// REQUEST_IDENTITIES / IDENTITIES_ANSWER followed by EOF, not a sign or retry.
fn list_only(agent: &UnixListener, other: &str) {
    let deadline = Instant::now() + TIMEOUT;
    let mut stream = loop {
        match agent.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("expected agent connection: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut request = [0; 5];
    stream.read_exact(&mut request).unwrap();
    assert_eq!(request, [0, 0, 0, 1, 11]);
    let key = Base64::decode_vec(other).unwrap();
    let mut reply = vec![12, 0, 0, 0, 1];
    reply.extend_from_slice(&(key.len() as u32).to_be_bytes());
    reply.extend_from_slice(&key);
    reply.extend_from_slice(&0u32.to_be_bytes()); // empty comment
    stream
        .write_all(&(reply.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&reply).unwrap();
    assert_eq!(
        stream.read(&mut request).unwrap(),
        0,
        "unexpected agent request"
    );
}

#[test]
fn tatami_exec_with_stock_openssh() {
    let dir = PrivateDir::claim("t10b4");
    let home = dir.path();
    let socket = home.join("trap");
    let trap = UnixListener::bind(&socket).unwrap();
    trap.set_nonblocking(true).unwrap();
    check_usage(home, &socket, &trap);

    let classical = ServerKex::ClassicalOnly;
    let hybrid = ServerKex::HybridOnly;
    let required = if std::env::var_os("TATAMI_REQUIRE_OPENSSH_HYBRID").is_some() {
        hybrid
    } else {
        classical
    };
    let Some((sshd, account)) = prerequisites("10B.4", required) else {
        return;
    };
    let host_path = home.join("host");
    let host = generate_ed25519_key(home, &host_path, "", "host");
    let agent = DisposableAgent::start(home, home.join("a.s"));
    let load = |name| {
        let path = home.join(name);
        let pass = "disposable-10b4";
        let key = generate_ed25519_key(home, &path, pass, name);
        agent.load_and_delete_private_key(home, &path, pass);
        key
    };
    let other = load("other");
    let user = load("user");
    let target = format!("{}@127.0.0.1", account.username);
    let request = |port: u16, options: &[&str]| {
        assert_ne!(port, 22);
        let mut cmd = client(home);
        cmd.args(options).args([
            "--identity",
            "user.pub",
            "--port",
            &port.to_string(),
            &target,
        ]);
        cmd
    };
    let pinned = ["--agent", "--host-key-sha256", &host.fingerprint];
    let file = ["--agent", "--known-hosts", KNOWN];
    let reject = |port, options: &[&str]| {
        let out = run(
            request(port, options)
                .env("SSH_AUTH_SOCK", &socket)
                .arg(BINARY),
            255,
        );
        no_contact(&trap);
        out
    };

    // Even older peers must exercise the no-downgrade case. This daemon
    // retains MaxSessions=0; only the hybrid daemon gets the fixed helper.
    let legacy = LoginSshd::start(
        sshd,
        home,
        &host_path,
        &home.join("user.pub"),
        &account.username,
        classical,
    )
    .unwrap();
    reject(legacy.port, &pinned);
    assert!(
        legacy
            .wait_for_log("Connection from 127.0.0.1", Duration::from_secs(5))
            .0
    );
    drop(legacy);
    let Some(peer) = LoginSshd::start_command(
        sshd,
        home,
        &host_path,
        &user,
        &account.username,
        hybrid,
        None,
    ) else {
        return;
    };
    let port = peer.port;
    let known = home.join(KNOWN);
    let entry = format!("[127.0.0.1]:{port} {}", host.pub_line);
    reject(
        port,
        &["--agent", "--host-key-sha256", &flip_pin(&host.fingerprint)],
    );
    // The same key at the default port does not trust this endpoint.
    fs::write(&known, format!("127.0.0.1 {}", host.pub_line)).unwrap();
    reject(port, &file);
    fs::write(&known, format!("{entry}@revoked {entry}")).unwrap();
    reject(port, &file);
    run(request(port, &pinned).arg(BINARY), 255); // no SSH_AUTH_SOCK
    run(
        request(
            port,
            &[
                "--agent-socket",
                "missing.sock",
                "--host-key-sha256",
                &host.fingerprint,
            ],
        )
        .env("SSH_AUTH_SOCK", &socket)
        .arg(BINARY),
        255,
    );
    no_contact(&trap);
    thread::scope(|scope| {
        scope.spawn(|| list_only(&trap, &other.pub_b64));
        run(
            request(port, &pinned)
                .env("SSH_AUTH_SOCK", &socket)
                .arg(BINARY),
            255,
        );
    });
    no_contact(&trap);
    assert!(!peer.log_text().contains("Accepted publickey"));

    let binary = |opts: &[&str]| {
        let out = run(
            request(port, opts)
                .env("SSH_AUTH_SOCK", agent.socket_path())
                .arg(BINARY),
            0,
        );
        assert_eq!(out.stdout, b"\x00out\xff\r\n");
        assert_eq!(out.stderr, b"\xfeerr\x00\n");
    };
    // A pin consults neither the revoked file above nor implicit trust files.
    // A maximal public line with a comment still selects the exact same blob.
    let mut line = format!("ssh-ed25519 {} ", user.pub_b64).into_bytes();
    line.resize(8191, b'x');
    line.push(b'\n');
    fs::write(home.join("user.pub"), line).unwrap();
    binary(&pinned);
    fs::write(&known, &entry).unwrap();
    let explicit = [
        "--agent-socket",
        agent.socket_path().to_str().unwrap(),
        "--known-hosts",
        KNOWN,
    ];
    let out = run(
        request(port, &explicit)
            .env("SSH_AUTH_SOCK", &socket)
            .args(["--", "--tatami-10b  exit 37 "]),
        37,
    );
    no_contact(&trap);
    assert_eq!(out.stdout, b"early\x00");
    assert_eq!(out.stderr, b"tail\xff");
    // A single trailing space must reach SSH_ORIGINAL_COMMAND intact.
    let out = run(
        request(port, &file)
            .env("SSH_AUTH_SOCK", agent.socket_path())
            .arg(format!("{BINARY} ")),
        126,
    );
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"command refused\n");

    let hashed = run_short_with_stdin(
        Command::new(client_tool(SSH_KEYGEN))
            .env_clear()
            .env("HOME", home)
            .args(["-q", "-H", "-f"])
            .arg(&known),
        std::process::Stdio::null(),
        TIMEOUT,
    )
    .unwrap();
    assert!(hashed.status.success() && fs::read(&known).unwrap().starts_with(b"|1|"));
    #[cfg(feature = "openssh-hashed-hosts")]
    binary(&file);
    #[cfg(not(feature = "openssh-hashed-hosts"))]
    assert!(
        std::str::from_utf8(&reject(port, &file).stderr)
            .unwrap()
            .contains("--features openssh-hashed-hosts")
    );

    let expected = 3 + usize::from(cfg!(feature = "openssh-hashed-hosts"));
    let (started, log) =
        peer.wait_for_log_count("Starting session:", expected, Duration::from_secs(5));
    assert!(started, "missing command sessions: {log}");
    let accepted = format!(
        "Accepted publickey for {} from 127.0.0.1 ",
        account.username
    );
    assert_eq!(log.matches("Accepted publickey").count(), expected);
    assert_eq!(
        log.lines()
            .filter(|line| line.contains(&accepted) && line.contains(&user.fingerprint))
            .count(),
        expected
    );
    assert_eq!(
        log.matches("Starting session: forced-command (key-option)")
            .count(),
        expected
    );
    assert_eq!(log.matches("Starting session:").count(), expected);
    eprintln!("10B.4 TATAMI EXEC OK");
}
