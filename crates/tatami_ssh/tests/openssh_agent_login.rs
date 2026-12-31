//! Classical and hybrid KEX with live Ed25519 TCP user authentication against a
//! disposable stock OpenSSH `sshd` and `ssh-agent` using only the `tatami_ssh`
//! public facade, with the user's private key file deleted before connecting.

#![cfg(all(unix, feature = "std", feature = "kex"))]

#[path = "../../../tests/support/openssh_login.rs"]
mod openssh_login;

use std::fs::OpenOptions;
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding as _};
use openssh_login::{
    DisposableAgent, LoginSshd, PrivateDir, PublicIdentity, ServerKex, flip_pin,
    generate_ed25519_key, prerequisites,
};

use tatami_ssh::auth::{Error as AuthError, SignerReply, SigningRequest};
use tatami_ssh::client::{
    AuthenticatedTcpClient, EstablishError, IdentitySelectError, LoginError, LoginProgress,
    TcpClientConfig, TcpSession, select_agent_identity,
};
use tatami_ssh::host::agent::{AgentError, AgentSource, IdentityList, UnixAgent};
use tatami_ssh::keys::trust::{PinnedSha256, UntrustedReason};
use tatami_ssh::keys::{Sha256Fingerprint, SignatureScheme};
use tatami_ssh::tcp::handshake::{HandshakeConfig, HandshakeOutcome, ScheduledTransport};
use tatami_ssh::tcp::io::handshake::{HandshakeEnd, HandshakeIo};
use tatami_ssh::tcp::negotiate::{KexMethod, KexPolicy, NegotiationError};

const DISPOSABLE_PASSPHRASE: &str = "tatami-9c-disposable-test-passphrase-42";

fn client_config(kex_policy: KexPolicy) -> TcpClientConfig {
    TcpClientConfig {
        handshake: HandshakeConfig {
            kex_policy,
            ..HandshakeConfig::default()
        },
        io: HandshakeIo {
            connect_timeout: Duration::from_secs(5),
            overall_timeout: Duration::from_secs(10),
            read_chunk: 4096,
        },
        ..TcpClientConfig::default()
    }
}

struct RunningFixture {
    dir: PrivateDir,
    username: String,
    host_pin: Sha256Fingerprint,
    user_pub: PublicIdentity,
    user_key_blob: Vec<u8>,
    user_priv_path: std::path::PathBuf,
    agent: DisposableAgent,
    sshd: LoginSshd,
    server_kex: ServerKex,
}

impl RunningFixture {
    fn setup(test_name: &str, server_kex: ServerKex) -> Option<Self> {
        let (sshd_bin, account) = prerequisites(test_name, server_kex)?;
        assert_ne!(account.uid, 0, "fixture must not run as root");
        let dir = PrivateDir::claim("t9c");

        let host_key_path = dir.path().join("host_ed25519");
        let host_pub = generate_ed25519_key(dir.path(), &host_key_path, "", "tatami-9c-host");
        let host_pin: Sha256Fingerprint = host_pub.fingerprint.parse().expect("parse host pin");

        let user_priv_path = dir.path().join("user_ed25519");
        let user_pub = generate_ed25519_key(
            dir.path(),
            &user_priv_path,
            DISPOSABLE_PASSPHRASE,
            "tatami-9c-user",
        );
        let user_key_blob = Base64::decode_vec(&user_pub.pub_b64).expect("decode user .pub blob");

        let agent_sock = dir.path().join("a.s");
        let agent = DisposableAgent::start(dir.path(), agent_sock);
        agent.load_and_delete_private_key(dir.path(), &user_priv_path, DISPOSABLE_PASSPHRASE);

        let auth_keys_path = dir.path().join("authorized_keys");
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&auth_keys_path)
                .expect("create authorized_keys");
            f.write_all(user_pub.pub_line.as_bytes())
                .expect("write authorized_keys");
            f.sync_all().expect("sync authorized_keys");
        }

        let sshd = LoginSshd::start(
            sshd_bin,
            dir.path(),
            &host_key_path,
            &auth_keys_path,
            &account.username,
            server_kex,
        )?;

        Some(Self {
            dir,
            username: account.username,
            host_pin,
            user_pub,
            user_key_blob,
            user_priv_path,
            agent,
            sshd,
            server_kex,
        })
    }

    fn assert_initial_exchange(&self, transport: &ScheduledTransport) {
        let expected = match self.server_kex {
            ServerKex::ClassicalOnly => KexMethod::Curve25519,
            ServerKex::HybridOnly => KexMethod::MlKem768X25519,
        };
        let initial = transport.initial_exchange();
        assert_eq!(initial.kex_method(), expected);
        assert_eq!(initial.host_key_scheme(), SignatureScheme::Ed25519);
        assert_eq!(transport.host_identity().sha256, self.host_pin);
        assert!(transport.last_rekey().is_none());
        assert_eq!(transport.current_exchange(), initial);
    }
}

type WorkerOutcome = (SigningRequest, Result<Vec<u8>, SignerFailure>);

/// Drives `TcpPublicKeyLogin` to completion using a caller-supplied signing
/// closure invoked on a short-lived worker thread so the main loop continues
/// servicing transport traffic with nonterminal wake-ups.
fn drive_with_worker_signer<F>(
    session: TcpSession,
    username: &str,
    key_blob: &[u8],
    deadline: Instant,
    sign_fn: F,
) -> Result<AuthenticatedTcpClient, LoginError>
where
    F: FnOnce(&SigningRequest, Instant) -> Result<Vec<u8>, SignerFailure> + Send + 'static,
{
    let mut login = session.begin_publickey(username, key_blob, deadline)?;
    let mut worker: Option<std::sync::mpsc::Receiver<WorkerOutcome>> = None;
    let mut sign_fn = Some(sign_fn);

    loop {
        if let Some(rx) = &worker {
            if let Ok((req, outcome)) = rx.try_recv() {
                worker = None;
                let reply = match &outcome {
                    Ok(sig_blob) => SignerReply::Signature(sig_blob),
                    Err(SignerFailure::Failed) => SignerReply::Failed,
                    Err(SignerFailure::Declined) => SignerReply::Declined,
                };
                login.complete_signing(req, reply)?;
            }
        }

        let poll_until = if worker.is_some() {
            (Instant::now() + Duration::from_millis(20)).min(deadline)
        } else {
            deadline
        };

        match login.step(poll_until)? {
            LoginProgress::Banner { .. } | LoginProgress::Idle => continue,
            LoginProgress::Sign(req) => {
                let f = sign_fn
                    .take()
                    .expect("at most one signing request per attempt");
                let (tx, rx) = std::sync::mpsc::channel();
                thread::spawn(move || {
                    let res = f(&req, deadline);
                    let _ = tx.send((req, res));
                });
                worker = Some(rx);
            }
            LoginProgress::Authenticated(client) => return Ok(client),
        }
    }
}

enum SignerFailure {
    Failed,
    #[allow(dead_code)]
    Declined,
}

#[derive(Default)]
struct AttemptCounts {
    agent_setups: usize,
    signer_calls: Arc<AtomicUsize>,
}

fn login_with_stock_agent(
    fx: &RunningFixture,
    pin: Sha256Fingerprint,
    cfg: &TcpClientConfig,
    counts: &mut AttemptCounts,
) -> Result<AuthenticatedTcpClient, EstablishError> {
    // Private key was deleted before connecting.
    assert!(
        matches!(
            std::fs::metadata(&fx.user_priv_path),
            Err(ref e) if e.kind() == ErrorKind::NotFound
        ),
        "user private key file must already be deleted before Tatami connects"
    );

    let deadline = Instant::now() + Duration::from_secs(10);

    // 1. Establish verified ssh-userauth session against real OpenSSH sshd.
    let session = TcpSession::connect("127.0.0.1", fx.sshd.port, &PinnedSha256(pin), None, cfg)?;
    fx.assert_initial_exchange(session.transport().expect("live verified TCP transport"));

    // 2. Only after verified service acceptance, connect to the disposable
    // stock ssh-agent by explicit socket path, list identities, and select the
    // exact expected user Ed25519 key blob.
    counts.agent_setups += 1;
    let source = AgentSource::SocketPath(fx.agent.socket_path().to_path_buf());
    let mut agent = UnixAgent::connect(&source).expect("connect to disposable ssh-agent");
    let identities = agent
        .list_identities(deadline)
        .expect("list identities from disposable ssh-agent");
    assert_eq!(identities.total(), 1);
    let selected = select_agent_identity(&identities, &fx.user_key_blob)
        .expect("select expected Ed25519 identity");
    assert_eq!(selected.scheme(), SignatureScheme::Ed25519);
    assert!(selected.key_blob() == fx.user_key_blob.as_slice());

    // 3. Drive authentication using exactly one signature from stock ssh-agent.
    let signer_calls = Arc::clone(&counts.signer_calls);

    let client = drive_with_worker_signer(
        session,
        &fx.username,
        selected.key_blob(),
        deadline,
        move |req, dl| {
            signer_calls.fetch_add(1, Ordering::SeqCst);
            agent
                .sign(req, dl)
                .map(|sig| sig.as_bytes().to_vec())
                .map_err(|_| SignerFailure::Failed)
        },
    )
    .expect("authenticate over TCP with stock ssh-agent");

    Ok(client)
}

#[test]
fn tcp_login_succeeds_with_stock_openssh_agent_and_deleted_private_key() {
    let Some(fx) = RunningFixture::setup(
        "tcp_login_succeeds_with_stock_openssh_agent_and_deleted_private_key",
        ServerKex::ClassicalOnly,
    ) else {
        return;
    };
    assert_stock_agent_login(&fx, KexPolicy::ClassicalOnly);
}

#[test]
fn require_hybrid_login_with_stock_openssh_agent() {
    let Some(fx) = RunningFixture::setup(
        "require_hybrid_login_with_stock_openssh_agent",
        ServerKex::HybridOnly,
    ) else {
        return;
    };
    assert_stock_agent_login(&fx, KexPolicy::RequireHybrid);
    eprintln!("9D.0 HYBRID LOGIN OK");
}

fn assert_stock_agent_login(fx: &RunningFixture, policy: KexPolicy) {
    let mut counts = AttemptCounts::default();
    let client = login_with_stock_agent(fx, fx.host_pin, &client_config(policy), &mut counts)
        .expect("establish verified ssh-userauth TCP session");
    assert_eq!(counts.agent_setups, 1);
    assert_eq!(
        counts.signer_calls.load(Ordering::SeqCst),
        1,
        "exactly one agent signature must be requested"
    );
    let transport = client
        .transport()
        .expect("authenticated TCP transport remains live");
    fx.assert_initial_exchange(transport);
    assert_eq!(client.user_signature_scheme(), SignatureScheme::Ed25519);
    // Review completed facts only; this advisory model does not alter offers.
    use tatami_ssh::policy::{Class, Constraints, DeprecatedUse, Grant, Selection};
    let exchange = transport.current_exchange();
    for selection in [
        Selection::Kex(exchange.kex_method()),
        Selection::Host(exchange.host_key_scheme()),
        Selection::User(client.user_signature_scheme()),
    ] {
        let candidate = Grant {
            host: "127.0.0.1",
            port: fx.sshd.port,
            selection,
        };
        let constraints = Constraints {
            require_hybrid: policy == KexPolicy::RequireHybrid,
            ..Constraints::default()
        };
        let (class, finding) = match selection {
            Selection::Kex(KexMethod::MlKem768X25519) => (Class::Recommended, None),
            Selection::Kex(KexMethod::Curve25519) => (Class::Allowed, None),
            _ => (Class::Deprecated, Some(DeprecatedUse(selection))),
        };
        assert_eq!(
            constraints.assess(Some(candidate), class, &[], true, true),
            Ok(finding)
        );
    }
    assert!(
        !fx.user_priv_path
            .try_exists()
            .expect("check private key absence")
    );

    // 4. Close the authenticated connection cleanly without opening a channel.
    client
        .disconnect(Instant::now() + Duration::from_secs(5))
        .expect("send clean protected DISCONNECT");

    // 5. Corroborate in sshd's log that the intended user and Ed25519 key
    // fingerprint were accepted.
    let expected_log = format!("Accepted publickey for {} from 127.0.0.1 ", fx.username);
    let (found, log) = fx.sshd.wait_for_log(&expected_log, Duration::from_secs(5));
    assert!(
        found
            && log.lines().any(|line| {
                line.contains(&expected_log)
                    && line
                        .split_whitespace()
                        .any(|word| word == fx.user_pub.fingerprint)
            }),
        "sshd did not accept the expected username and key on the same log entry"
    );
}

#[test]
fn require_hybrid_rejects_classical_only_peer_before_agent_setup() {
    let Some(fx) = RunningFixture::setup(
        "require_hybrid_rejects_classical_only_peer_before_agent_setup",
        ServerKex::ClassicalOnly,
    ) else {
        return;
    };
    let mut counts = AttemptCounts::default();
    let result = login_with_stock_agent(
        &fx,
        fx.host_pin,
        &client_config(KexPolicy::RequireHybrid),
        &mut counts,
    );
    assert_eq!(counts.agent_setups, 0);
    assert_eq!(counts.signer_calls.load(Ordering::SeqCst), 0);
    assert!(
        matches!(
            result,
            Err(EstablishError::Handshake(HandshakeEnd::Finished(
                HandshakeOutcome::NegotiationFailed(NegotiationError::NoCommonKex)
            )))
        ),
        "expected NoCommonKex before userauth"
    );
}

#[test]
fn negative_cases_reject_cleanly_without_fallback_or_premature_signing() {
    let Some(fx) = RunningFixture::setup(
        "negative_cases_reject_cleanly_without_fallback_or_premature_signing",
        ServerKex::ClassicalOnly,
    ) else {
        return;
    };
    let cfg = client_config(KexPolicy::ClassicalOnly);

    // ---- Case 1: Wrong host pin fails handshake before any userauth or signing ----
    let wrong_pin: Sha256Fingerprint = flip_pin(&fx.host_pin.to_string()).parse().unwrap();
    let mut counts = AttemptCounts::default();
    let establish_res = login_with_stock_agent(&fx, wrong_pin, &cfg, &mut counts);
    assert_eq!(counts.agent_setups, 0);
    assert_eq!(counts.signer_calls.load(Ordering::SeqCst), 0);
    assert!(
        matches!(
            establish_res,
            Err(EstablishError::Handshake(HandshakeEnd::Finished(
                HandshakeOutcome::HostNotTrusted {
                    reason: UntrustedReason::FingerprintMismatch
                }
            )))
        ),
        "expected FingerprintMismatch before userauth"
    );

    // ---- Case 2: Missing socket, empty agent, and no selected identity ----
    let session = TcpSession::connect(
        "127.0.0.1",
        fx.sshd.port,
        &PinnedSha256(fx.host_pin),
        None,
        &cfg,
    )
    .expect("establish session for local agent checks");
    let deadline = Instant::now() + Duration::from_secs(10);

    // 2a. Missing socket path.
    let missing_sock = fx.dir.path().join("nonexistent-agent.sock");
    let missing_err = UnixAgent::connect(&AgentSource::SocketPath(missing_sock)).unwrap_err();
    assert!(
        matches!(missing_err, AgentError::Io(ref e) if e.kind() == ErrorKind::NotFound),
        "expected NotFound for missing socket, got {missing_err:?}"
    );

    // 2b. Empty agent over controlled Unix socket.
    let (c_empty, mut s_empty) = UnixStream::pair().unwrap();
    let t_empty = thread::spawn(move || {
        let mut req = [0u8; 5];
        s_empty.read_exact(&mut req).unwrap();
        s_empty.write_all(&[0, 0, 0, 5, 12, 0, 0, 0, 0]).unwrap();
    });
    let mut empty_agent = UnixAgent::from_stream(c_empty);
    let empty_list = empty_agent.list_identities(deadline).unwrap();
    t_empty.join().unwrap();
    assert_eq!(empty_list, IdentityList::Empty);
    assert_eq!(
        select_agent_identity(&empty_list, &fx.user_key_blob),
        Err(IdentitySelectError::EmptyAgent)
    );

    // 2c. Non-matching identity in agent -> IdentityNotFound.
    let other_priv = fx.dir.path().join("other_ed25519");
    let other_pub = generate_ed25519_key(fx.dir.path(), &other_priv, "", "other-key");
    std::fs::remove_file(&other_priv).unwrap();
    let other_blob = Base64::decode_vec(&other_pub.pub_b64).unwrap();
    let loaded_list = UnixAgent::connect(&AgentSource::SocketPath(
        fx.agent.socket_path().to_path_buf(),
    ))
    .unwrap()
    .list_identities(deadline)
    .unwrap();
    assert_eq!(
        select_agent_identity(&loaded_list, &other_blob),
        Err(IdentitySelectError::IdentityNotFound)
    );
    session.disconnect(deadline).unwrap();

    // ---- Case 3: Unauthorized user key -> server rejects query, 0 sign requests ----
    let session = TcpSession::connect(
        "127.0.0.1",
        fx.sshd.port,
        &PinnedSha256(fx.host_pin),
        None,
        &cfg,
    )
    .expect("establish session for unauthorized key test");
    static UNAUTH_SIGNS: AtomicUsize = AtomicUsize::new(0);
    UNAUTH_SIGNS.store(0, Ordering::SeqCst);
    let unauth_res = drive_with_worker_signer(
        session,
        &fx.username,
        &other_blob,
        Instant::now() + Duration::from_secs(10),
        |_req, _dl| {
            UNAUTH_SIGNS.fetch_add(1, Ordering::SeqCst);
            Err(SignerFailure::Failed)
        },
    );
    assert_eq!(
        UNAUTH_SIGNS.load(Ordering::SeqCst),
        0,
        "unauthorized key must be rejected at query without requesting a signature"
    );
    assert!(
        matches!(unauth_res, Err(LoginError::Rejected { .. })),
        "expected LoginError::Rejected for unauthorized key"
    );

    // ---- Case 4: Agent returns failure type 5 after real sshd PK_OK ----
    let session = TcpSession::connect(
        "127.0.0.1",
        fx.sshd.port,
        &PinnedSha256(fx.host_pin),
        None,
        &cfg,
    )
    .expect("establish session for agent failure type 5 test");
    let dl = Instant::now() + Duration::from_secs(10);
    let mut login = session
        .begin_publickey(&fx.username, &fx.user_key_blob, dl)
        .unwrap();
    let req = loop {
        match login.step(dl).expect("await PK_OK from sshd") {
            LoginProgress::Banner { .. } | LoginProgress::Idle => continue,
            LoginProgress::Sign(r) => break r,
            LoginProgress::Authenticated(_) => panic!("cannot authenticate before signing"),
        }
    };
    let (c_fail, mut s_fail) = UnixStream::pair().unwrap();
    let t_fail = thread::spawn(move || {
        let mut hdr = [0u8; 4];
        s_fail.read_exact(&mut hdr).unwrap();
        let len = u32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len];
        s_fail.read_exact(&mut body).unwrap();
        assert_eq!(body[0], 13);
        s_fail.write_all(&[0, 0, 0, 1, 5]).unwrap();
    });
    let mut fail_agent = UnixAgent::from_stream(c_fail);
    assert!(matches!(
        fail_agent.sign(&req, dl),
        Err(AgentError::AgentFailure)
    ));
    t_fail.join().unwrap();
    let complete_err = login
        .complete_signing(req, SignerReply::Failed)
        .unwrap_err();
    assert!(matches!(complete_err, LoginError::SignerFailed));

    // ---- Case 5a: Malformed agent response discards agent stream, emits no packet ----
    let session = TcpSession::connect(
        "127.0.0.1",
        fx.sshd.port,
        &PinnedSha256(fx.host_pin),
        None,
        &cfg,
    )
    .expect("establish session for malformed agent frame test");
    let dl = Instant::now() + Duration::from_secs(10);
    let mut login = session
        .begin_publickey(&fx.username, &fx.user_key_blob, dl)
        .unwrap();
    let req = loop {
        match login.step(dl).expect("await PK_OK from sshd") {
            LoginProgress::Banner { .. } | LoginProgress::Idle => continue,
            LoginProgress::Sign(r) => break r,
            LoginProgress::Authenticated(_) => panic!("cannot authenticate before signing"),
        }
    };
    let (c_bad, mut s_bad) = UnixStream::pair().unwrap();
    let t_bad = thread::spawn(move || {
        let mut hdr = [0u8; 4];
        s_bad.read_exact(&mut hdr).unwrap();
        let len = u32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len];
        s_bad.read_exact(&mut body).unwrap();
        // Type 14 with truncated string length prefix (body len 2).
        s_bad.write_all(&[0, 0, 0, 2, 14, 0]).unwrap();
    });
    let mut bad_agent = UnixAgent::from_stream(c_bad);
    assert!(matches!(
        bad_agent.sign(&req, dl),
        Err(AgentError::InvalidFrame)
    ));
    t_bad.join().unwrap();
    // Stream was discarded on malformed frame.
    assert!(matches!(
        bad_agent.list_identities(dl),
        Err(AgentError::Disconnected)
    ));
    assert!(matches!(
        login.complete_signing(req, SignerReply::Failed),
        Err(LoginError::SignerFailed)
    ));

    // ---- Case 5b: Invalid Ed25519 signature rejected locally before sending ----
    let session = TcpSession::connect(
        "127.0.0.1",
        fx.sshd.port,
        &PinnedSha256(fx.host_pin),
        None,
        &cfg,
    )
    .expect("establish session for invalid signature test");
    let dl = Instant::now() + Duration::from_secs(10);
    let mut login = session
        .begin_publickey(&fx.username, &fx.user_key_blob, dl)
        .unwrap();
    let req = loop {
        match login.step(dl).expect("await PK_OK from sshd") {
            LoginProgress::Banner { .. } | LoginProgress::Idle => continue,
            LoginProgress::Sign(r) => break r,
            LoginProgress::Authenticated(_) => panic!("cannot authenticate before signing"),
        }
    };
    let (c_invsig, mut s_invsig) = UnixStream::pair().unwrap();
    let t_invsig = thread::spawn(move || {
        let mut hdr = [0u8; 4];
        s_invsig.read_exact(&mut hdr).unwrap();
        let len = u32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len];
        s_invsig.read_exact(&mut body).unwrap();
        // Well-framed 83-byte ssh-ed25519 signature blob with all-zero signature bytes.
        let mut sig_blob = Vec::with_capacity(83);
        sig_blob.extend_from_slice(&11u32.to_be_bytes());
        sig_blob.extend_from_slice(b"ssh-ed25519");
        sig_blob.extend_from_slice(&64u32.to_be_bytes());
        sig_blob.extend_from_slice(&[0u8; 64]);
        let mut frame = Vec::with_capacity(92);
        frame.extend_from_slice(&88u32.to_be_bytes());
        frame.push(14);
        frame.extend_from_slice(&83u32.to_be_bytes());
        frame.extend_from_slice(&sig_blob);
        s_invsig.write_all(&frame).unwrap();
    });
    let mut invsig_agent = UnixAgent::from_stream(c_invsig);
    let bad_sig = invsig_agent.sign(&req, dl).unwrap();
    t_invsig.join().unwrap();
    assert!(matches!(
        login.complete_signing(req, SignerReply::Signature(bad_sig.as_bytes())),
        Err(LoginError::Auth(AuthError::InvalidSignature))
    ));

    // Confirm none of the negative cases ever reached Accepted in sshd's log.
    let log = fx.sshd.log_text();
    assert!(
        !log.contains("Accepted publickey"),
        "no negative case may authenticate"
    );
}
