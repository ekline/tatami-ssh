//! End-to-end tests for the `tatami-client` and `tatami-server` binaries.
//!
//! Only compiled with `std,tcp`, which is when the binaries exist. The
//! peer fixtures use loopback; nothing external is contacted.

#![cfg(all(feature = "std", feature = "tcp"))]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};
use std::thread;

use tatami_ssh_tcp::packet::encode_initial_packet;
use tatami_ssh_tcp::wire::Writer;

const CLIENT: &str = env!("CARGO_BIN_EXE_tatami-client");
const SERVER: &str = env!("CARGO_BIN_EXE_tatami-server");

fn client(args: &[&str]) -> Output {
    Command::new(CLIENT).args(args).output().unwrap()
}

fn server(args: &[&str]) -> Output {
    Command::new(SERVER).args(args).output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exit code")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn kexinit_packet(kex: &str, ciphers: [&str; 2], compression_s2c: &str) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let mut w = Writer::new(&mut buf);
    w.write_u8(20).unwrap();
    w.write_bytes(&[1; 16]).unwrap();
    w.write_string(kex.as_bytes()).unwrap();
    w.write_string(b"ssh-ed25519").unwrap();
    for cipher in ciphers {
        w.write_string(cipher.as_bytes()).unwrap();
    }
    w.write_string(b"hmac-sha2-256").unwrap();
    w.write_string(b"hmac-sha2-512").unwrap();
    w.write_string(b"none").unwrap();
    w.write_string(compression_s2c.as_bytes()).unwrap();
    w.write_string(b"").unwrap();
    w.write_string(b"").unwrap();
    w.write_bool(false).unwrap();
    w.write_u32(0).unwrap();
    let payload = w.written().to_vec();
    let mut out = vec![0u8; 600];
    let n = encode_initial_packet(&payload, 0, &mut out).unwrap();
    out.truncate(n);
    out
}

fn read_line(s: &mut TcpStream) {
    let mut b = [0u8; 1];
    let mut got = Vec::new();
    while !got.ends_with(b"\n") {
        s.read_exact(&mut b).unwrap();
        got.push(b[0]);
    }
}

fn fixture_peer<F: FnOnce(TcpStream) + Send + 'static>(script: F) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        script(s);
    });
    (port, h)
}

#[test]
fn client_help_and_version() {
    let o = client(&["--help"]);
    assert_eq!(code(&o), 0);
    assert!(stdout(&o).contains("tatami-client probe HOST"));

    let o = client(&["--version"]);
    assert_eq!(code(&o), 0);
    assert_eq!(
        stdout(&o).trim(),
        format!("tatami-client {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn client_usage_errors_exit_2() {
    for args in [
        &[][..],
        &["probe"],
        &["probe", "h", "--port", "0"],
        &["probe", "h", "--port", "99999"],
        &["probe", "h", "--read-timeout", "0s"],
        &["probe", "h", "--connect-timeout", "soon"],
        &["probe", "h", "--nope"],
        &["frobnicate", "h"],
    ] {
        let o = client(args);
        assert_eq!(code(&o), 2, "args {args:?}: {}", stderr(&o));
        assert!(stdout(&o).is_empty(), "usage errors must not write stdout");
        assert!(stderr(&o).contains("Usage:"));
    }
}

#[test]
fn require_hybrid_kex_is_only_a_tcp_handshake_option() {
    for (bin, args) in [
        (CLIENT, &["probe", "127.0.0.1"][..]),
        (
            SERVER,
            &["observe", "--listen", "127.0.0.1:0", "--run-for", "100ms"],
        ),
        #[cfg(feature = "quic-diag")]
        (CLIENT, &["handshake", "127.0.0.1", "--transport", "quic"]),
        #[cfg(feature = "quic-diag")]
        (SERVER, &["observe", "--transport", "quic"]),
    ] {
        let o = Command::new(bin)
            .args(args)
            .arg("--require-hybrid-kex")
            .output()
            .unwrap();
        let err = stderr(&o);
        assert_eq!(code(&o), 2, "{bin} {args:?}: {err}");
        assert!(o.stdout.is_empty());
        assert!(
            err.lines()
                .next()
                .unwrap()
                .contains("unknown option \"--require-hybrid-kex\""),
            "{err}"
        );
    }
}

#[cfg(feature = "kex")]
#[test]
fn handshake_reports_kex_offers_and_policy_selection_separately() {
    use serde_json::{Value, json};

    const HYBRID: &str = "mlkem768x25519-sha256";
    const CLASSICAL: &str = "curve25519-sha256";
    let both = format!("{CLASSICAL},{HYBRID}"); // The peer prefers classical.
    for (server_offer, require, selected) in [
        (both.as_str(), false, Some(HYBRID)),
        (CLASSICAL, false, Some(CLASSICAL)),
        (both.as_str(), true, Some(HYBRID)),
        (CLASSICAL, true, None),
    ] {
        let packet = kexinit_packet(server_offer, ["aes128-gcm@openssh.com"; 2], "none");
        let (port, peer) = fixture_peer(move |mut s| {
            s.write_all(b"SSH-2.0-OfferFixture\r\n").unwrap();
            s.write_all(&packet).unwrap();
            // Stop after negotiation. Drain the client's output so it sees EOF, not a reset.
            s.shutdown(std::net::Shutdown::Write).unwrap();
            std::io::copy(&mut s, &mut std::io::sink()).unwrap();
        });
        let port = port.to_string();
        let mut args = vec![
            "handshake",
            "127.0.0.1",
            "--port",
            &port,
            "--host-key-sha256",
            "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8",
            "--json",
        ];
        if require {
            args.push("--require-hybrid-kex");
        }
        let o = client(&args);
        assert_eq!(code(&o), 1, "{args:?}: {}", stderr(&o));
        let v: Value = serde_json::from_slice(&o.stdout).expect("handshake JSON");
        let mut client_offer = vec![HYBRID];
        if !require {
            client_offer.push(CLASSICAL);
        }
        client_offer.extend(["ext-info-c", "kex-strict-c-v00@openssh.com", "kex-strict-c"]);
        assert_eq!(
            v["advertised"]["client"]["kex_algorithms"],
            json!(client_offer)
        );
        assert_eq!(
            v["advertised"]["server"]["kex_algorithms"],
            json!(server_offer.split(',').collect::<Vec<_>>())
        );
        if let Some(method) = selected {
            assert_eq!(v["selected"]["kex"], method);
            assert_eq!(v["outcome_code"], "eof");
            assert!(v["negotiation_error_code"].is_null());
        } else {
            assert_eq!(v.get("selected"), Some(&Value::Null));
            assert_eq!(v["outcome_code"], "negotiation_failed");
            assert_eq!(v["negotiation_error_code"], "no_common_kex");
        }
        assert_eq!(v["key_exchange_completed"], false);
        peer.join().unwrap();
    }
}

#[test]
fn client_complete_observation_exits_0() {
    let (port, peer) = fixture_peer(|mut s| {
        read_line(&mut s);
        s.write_all(b"Banner \x1b[31mred\x1b[0m\r\nSSH-2.0-Fixture_2 c\"omment\r\n")
            .unwrap();
        s.write_all(&kexinit_packet(
            "mlkem768x25519-sha256,curve25519-sha256,ext-info-s",
            ["aes128-ctr", "aes256-ctr"],
            "zlib",
        ))
        .unwrap();
    });
    let o = client(&[
        "probe",
        "127.0.0.1",
        "--port",
        &port.to_string(),
        "--read-timeout",
        "5s",
    ]);
    peer.join().unwrap();
    let out = stdout(&o);
    assert_eq!(code(&o), 0, "stdout:\n{out}\nstderr:\n{}", stderr(&o));
    assert!(out.contains("Server identification: SSH-2.0-Fixture_2 c\"omment"));
    assert!(out.contains("comments: \"c\\\"omment\""));
    assert!(out.contains("pre-identification line: \"Banner \\x1b[31mred\\x1b[0m\""));
    assert!(
        !out.contains('\x1b'),
        "escape sequences must not reach stdout"
    );
    assert!(out.contains("Observation: complete"));
    assert!(out.contains("KEX algorithms, in advertised order: [mlkem768x25519-sha256, curve25519-sha256, ext-info-s]"));
    assert!(out.contains("ext-info-s: server extension-negotiation marker"));
    assert!(out.contains("Ciphers client->server: [aes128-ctr]"));
    assert!(out.contains("Ciphers server->client: [aes256-ctr]"));
    assert!(out.contains("Compression server->client: [zlib]"));
    assert!(out.contains("Key exchange: not performed"));
    assert!(out.contains("Server public key / fingerprint: not obtained"));
    assert!(!out.to_lowercase().contains("negotiated"));
}

#[test]
fn client_partial_observation_exits_1() {
    let (port, peer) = fixture_peer(|mut s| {
        read_line(&mut s);
        s.write_all(b"SSH-2.0-OnlyIdent\r\n").unwrap();
        let mut sink = [0u8; 8];
        let _ = s.read(&mut sink); // wait for client to close
    });
    let o = client(&[
        "probe",
        "127.0.0.1",
        "--port",
        &port.to_string(),
        "--read-timeout",
        "300ms",
    ]);
    peer.join().unwrap();
    let out = stdout(&o);
    assert_eq!(code(&o), 1, "{out}");
    assert!(out.contains("Server identification: SSH-2.0-OnlyIdent"));
    assert!(out.contains("Observation: incomplete; deadline passed while awaiting server KEXINIT"));
    assert!(!out.contains("Initial server proposal"));
    assert!(stderr(&o).contains("observation incomplete"));
}

#[test]
fn client_connect_failure_exits_1() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let o = client(&[
        "probe",
        "127.0.0.1",
        "--port",
        &port.to_string(),
        "--connect-timeout",
        "2s",
    ]);
    assert_eq!(code(&o), 1);
    assert!(stdout(&o).contains("Connected to: (not connected)"));
    assert!(stdout(&o).contains("Observation: not connected"));
}

#[test]
fn client_disconnect_exits_1() {
    let (port, peer) = fixture_peer(|mut s| {
        read_line(&mut s);
        s.write_all(b"SSH-2.0-Refuser\r\n").unwrap();
        let payload = [
            1, 0, 0, 0, 12, 0, 0, 0, 4, b'b', b'u', b's', b'y', 0, 0, 0, 0,
        ];
        let mut out = [0u8; 64];
        let n = encode_initial_packet(&payload, 0, &mut out).unwrap();
        s.write_all(&out[..n]).unwrap();
    });
    let o = client(&["probe", "127.0.0.1", "--port", &port.to_string()]);
    peer.join().unwrap();
    assert_eq!(code(&o), 1);
    assert!(stdout(&o).contains(
        "Observation: server disconnected; reason 12 (SSH_DISCONNECT_TOO_MANY_CONNECTIONS): \"busy\""
    ));
}

#[test]
fn server_help_version_and_unsupported_commands() {
    let o = server(&["--help"]);
    assert_eq!(code(&o), 0);
    assert!(stdout(&o).contains("not an SSH service"));

    let o = server(&["--version"]);
    assert_eq!(code(&o), 0);
    assert_eq!(
        stdout(&o).trim(),
        format!("tatami-server {}", env!("CARGO_PKG_VERSION"))
    );

    // No command, unsupported commands and unknown options are usage errors
    // and must not open a listener.
    let o = server(&[]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("no SSH service is implemented"));
    assert!(stdout(&o).is_empty());

    let o = server(&["serve"]);
    assert_eq!(code(&o), 2);

    let o = server(&["--listen", "0.0.0.0:22"]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("unknown option"));
}
