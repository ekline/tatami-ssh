use super::*;
use alloc::{format, vec};
use std::os::unix::ffi::OsStringExt;

const KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIBUtYrV+0vHQidVi7Z+g6dLICWIXPgHvi2hkEv+kUcPg";
const PIN: &str = "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8";

fn args(tail: &[&str]) -> Vec<OsString> {
    ["--agent", "--identity", "id.pub", "--host-key-sha256", PIN]
        .iter()
        .chain(tail)
        .map(OsString::from)
        .collect()
}

#[test]
fn reference_host_and_port_are_separate() {
    for (endpoint, host) in [
        ("user@ExAmPle.net", "ExAmPle.net"),
        ("user@localhost", "localhost"),
        ("user@a-b.test.", "a-b.test."),
        ("user@192.0.2.9", "192.0.2.9"),
        ("user@[2001:db8::1]", "2001:db8::1"),
    ] {
        let input = args(&[endpoint, "true"]);
        let opt = parse(&input).unwrap().unwrap();
        assert_eq!((opt.user, opt.host, opt.port), ("user", host, 22));
        let trust = opt.trust_snapshot().unwrap();
        assert_eq!(trust.host(), host.to_ascii_lowercase());
        assert_eq!(trust.port(), 22);
        assert_eq!(trust.source_names().len(), 0);
    }
    for bad in [
        "host",
        "@host",
        "u@",
        "u@@h",
        "u@h:22",
        "u@::1",
        "u@[::1]:22",
        "u@[h]",
        "u@[127.0.0.1]",
        "u@[]",
        "u@[::1",
        "u@host name",
        "u@-host",
        "u@a..b",
        "u@*.host",
        "u@127.1",
        "u@999.0.0.1",
        "u\0@host",
        "u@a/b",
        "u@h,other",
    ] {
        assert!(target(bad).is_err(), "{bad:?}");
    }
    assert!(target(&format!("{}@h", "a".repeat(MAX_USERNAME_LEN + 1))).is_err());
    for bad in ["0", "65536", "22:23", "", "-1", "+22", " 22"] {
        assert!(parse(&args(&["--port", bad, "u@h", "true"])).is_err());
    }
    for port in ["1", "65535"] {
        let input = args(&["--port", port, "u@h", "true"]);
        assert_eq!(
            parse(&input).unwrap().unwrap().port,
            port.parse::<u16>().unwrap()
        );
    }
}

#[test]
fn native_paths_and_exact_command() {
    let path = OsString::from_vec(vec![b'.', b'/', 0xff]);
    let input = [
        "--agent-socket".into(),
        path.clone(),
        "--identity".into(),
        path.clone(),
        "--known-hosts".into(),
        path.clone(),
        "u@h".into(),
        "--".into(),
        "--help  'a b' \t".into(),
    ];
    let opt = parse(&input).unwrap().unwrap();
    assert_eq!(opt.identity, Path::new(&path));
    assert!(matches!(opt.trust, Trust::File(p) if p == Path::new(&path)));
    assert_eq!(opt.agent, AgentSource::SocketPath(path.into()));
    assert_eq!(opt.command, "--help  'a b' \t");
    let mut input = args(&["u@h", "  'a'\n  "]);
    assert_eq!(parse(&input).unwrap().unwrap().command, "  'a'\n  ");
    *input.last_mut().unwrap() = OsString::from_vec(vec![0xff]);
    assert!(parse(&input).is_err());
}

#[test]
fn command_limit_is_in_utf8_bytes() {
    let full = "é".repeat(MAX_COMMAND / 2);
    let input = args(&["u@h", &full]);
    assert_eq!(parse(&input).unwrap().unwrap().command, full);
    for bad in ["", "-v", "a\0b", &format!("{full}!")] {
        assert!(parse(&args(&["u@h", bad])).is_err());
    }
}

#[test]
fn no_duplicate_or_conflicting_options() {
    for extra in [
        &["--identity", "id.pub"][..],
        &["--agent"],
        &["--agent-socket", "sock"],
        &["--known-hosts", "known"],
        &["--host-key-sha256", PIN],
        &["--port", "22", "--port", "22"],
        &["--transport", "quic"],
    ] {
        let mut input = args(extra);
        input.extend([OsString::from("u@h"), OsString::from("true")]);
        assert!(parse(&input).is_err());
    }
}

#[test]
fn one_complete_ed25519_line_only() {
    let key = Base64::decode_vec(KEY).unwrap();
    for comment in ["", "\n", "\tname and comment\r\n"] {
        let line = format!("ssh-ed25519\t{KEY}{comment}");
        assert_eq!(public_key(line.as_bytes()).unwrap().as_slice(), key);
    }
    for line in [
        "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
        format!("restrict ssh-ed25519 {KEY}"),
        format!("ssh-rsa {KEY}"),
        format!("ssh-ed25519-cert-v01@openssh.com {KEY}"),
        format!("ssh-ed25519 {KEY}\nssh-ed25519 {KEY}"),
        format!("ssh-ed25519 {KEY} \0comment"),
        format!("ssh-ed25519 {KEY}="),
        format!("ssh-ed25519 {KEY}\n\n"),
        "ssh-ed25519 ????".into(),
    ] {
        assert!(public_key(line.as_bytes()).is_err());
    }
    let mut wrong_algorithm = key.clone();
    wrong_algorithm[4] ^= 1;
    let mut wrong_length = key.clone();
    wrong_length[18] = 31;
    let mut trailing = key.clone();
    trailing.push(0);
    for blob in [&wrong_algorithm[..], &wrong_length, &key[..50], &trailing] {
        let line = format!("ssh-ed25519 {}", Base64::encode_string(blob));
        assert!(public_key(line.as_bytes()).is_err());
    }
}

#[test]
fn stream_caps_are_independent_and_overflow_is_atomic() {
    let mut capture = Capture::default();
    assert_eq!(capture.read_stdin(&mut [1]).unwrap(), 0);
    let prefix = vec![0xff; MAX_STREAM - 1];
    for stream in [OutputStream::Stdout, OutputStream::Stderr] {
        assert_eq!(capture.write_output(stream, &prefix).unwrap(), prefix.len());
        assert!(capture.write_output(stream, &[1, 2]).is_err());
        assert_eq!(capture.write_output(stream, &[0]).unwrap(), 1);
        assert!(capture.write_output(stream, &[3]).is_err());
    }
    for bytes in [capture.stdout, capture.stderr] {
        assert_eq!(bytes.len(), MAX_STREAM);
        assert_eq!(bytes.last(), Some(&0));
    }
}

#[test]
fn exit_mapping_and_binary_delivery() {
    for code in [0, 2, 23, 255, 256] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut capture = Capture::default();
        capture.write_output(OutputStream::Stdout, b"a\0").unwrap();
        capture
            .write_output(OutputStream::Stderr, b"\x80\n")
            .unwrap();
        capture.write_output(OutputStream::Stdout, b"\xff").unwrap();
        let result = finish(capture, Some(ProcessExit::Status(code)), &mut out, &mut err);
        assert_eq!(result.ok(), u8::try_from(code).ok());
        assert_eq!(out, b"a\0\xff");
        assert_eq!(err, b"\x80\n");
    }
    let signal = ProcessExit::Signal {
        signal_name: b"untrusted".to_vec(),
        core_dumped: false,
        error_message: b"peer text".to_vec(),
        language_tag: vec![],
    };
    for exit in [None, Some(signal)] {
        let msg = finish(Capture::default(), exit, &mut io::sink(), &mut io::sink()).unwrap_err();
        assert!(!msg.contains("peer text") && !msg.contains("untrusted"));
    }
}

#[test]
fn local_output_failure_overrides_remote_success() {
    struct FlushFails;
    impl Write for FlushFails {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    let capture = Capture {
        stdout: vec![1],
        stderr: vec![2],
    };
    let mut err = Vec::new();
    assert!(
        finish(
            capture,
            Some(ProcessExit::Status(0)),
            &mut &mut [][..],
            &mut err
        )
        .is_err()
    );
    assert_eq!(err, [2]);
    assert!(
        finish(
            Capture::default(),
            Some(ProcessExit::Status(0)),
            &mut io::sink(),
            &mut FlushFails
        )
        .is_err()
    );
}
