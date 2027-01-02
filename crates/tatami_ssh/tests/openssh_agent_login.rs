//! Classical and hybrid KEX with live Ed25519 and composite authentication against a
//! disposable stock OpenSSH `sshd` and `ssh-agent` using only the `tatami_ssh`
//! public facade, with the user's private key file deleted before connecting.

#![cfg(all(unix, feature = "std", feature = "kex"))]

// The stock proof runs with std,kex; keep the pinned composite matrix separate.
#[cfg(not(any(feature = "composite-44", feature = "composite-87")))]
#[path = "openssh_agent_login/command.rs"]
mod command;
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
    DisposableAgent, KeyAlgorithm, LoginSshd, PrivateDir, PublicIdentity, ServerKex, Sessions,
    flip_pin, generate_ed25519_key, generate_key, prerequisites,
};

use tatami_ssh::auth::{Error as AuthError, SignerReply, SigningRequest};
use tatami_ssh::client::{
    AuthenticatedTcpClient, EstablishError, IdentitySelectError, LoginError, LoginProgress,
    TcpClientConfig, TcpSession, select_agent_identity,
};
use tatami_ssh::host::agent::{AgentError, AgentSource, IdentityList, UnixAgent};
use tatami_ssh::keys::trust::{PinnedSha256, UntrustedReason};
use tatami_ssh::keys::{HostTrustPolicy, Sha256Fingerprint, SignatureScheme};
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
    host_blob: Vec<u8>,
    host_scheme: SignatureScheme,
    user_scheme: SignatureScheme,
    user_pub: PublicIdentity,
    user_key_blob: Vec<u8>,
    user_priv_path: std::path::PathBuf,
    agent: DisposableAgent,
    sshd: LoginSshd,
    server_kex: ServerKex,
}

impl RunningFixture {
    fn setup(test_name: &str, server_kex: ServerKex) -> Option<Self> {
        Self::with_keys(
            test_name,
            server_kex,
            KeyAlgorithm::Ed25519,
            KeyAlgorithm::Ed25519,
            false,
        )
    }

    fn with_keys(
        test_name: &str,
        server_kex: ServerKex,
        host: KeyAlgorithm,
        user: KeyAlgorithm,
        ed_first: bool,
    ) -> Option<Self> {
        Self::start(
            test_name,
            server_kex,
            host,
            user,
            ed_first,
            Sessions::LoginOnly,
        )
    }

    fn start(
        test_name: &str,
        server_kex: ServerKex,
        host: KeyAlgorithm,
        user: KeyAlgorithm,
        ed_first: bool,
        sessions: Sessions,
    ) -> Option<Self> {
        let (sshd_bin, account) = prerequisites(test_name, server_kex)?;
        assert_ne!(account.uid, 0, "fixture must not run as root");
        let dir = PrivateDir::claim("t9c");

        let host_key_path = dir.path().join("host");
        let host_pub = generate_key(dir.path(), &host_key_path, "", "tatami-host", host);
        let host_blob = Base64::decode_vec(&host_pub.pub_b64).expect("decode host public key");
        let host_pin: Sha256Fingerprint = host_pub.fingerprint.parse().expect("parse host pin");

        assert_eq!(Sha256Fingerprint::of_blob(&host_blob), host_pin);
        let user_priv_path = dir.path().join("user");
        let user_pub = generate_key(
            dir.path(),
            &user_priv_path,
            DISPOSABLE_PASSPHRASE,
            "tatami-user",
            user,
        );
        let user_key_blob = Base64::decode_vec(&user_pub.pub_b64).expect("decode user .pub blob");

        let agent_sock = dir.path().join("a.s");
        let agent = DisposableAgent::start(dir.path(), agent_sock);
        if ed_first {
            let ed = dir.path().join("other_ed25519");
            generate_ed25519_key(dir.path(), &ed, DISPOSABLE_PASSPHRASE, "first-not-selected");
            agent.load_and_delete_private_key(dir.path(), &ed, DISPOSABLE_PASSPHRASE);
        }
        agent.load_and_delete_private_key(dir.path(), &user_priv_path, DISPOSABLE_PASSPHRASE);

        let auth_keys_path = dir.path().join("authorized_keys");
        if sessions == Sessions::LoginOnly {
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

        let sshd = if let Sessions::FixedCommand { rekey_limit } = sessions {
            assert_eq!((host, user), (KeyAlgorithm::Ed25519, KeyAlgorithm::Ed25519));
            LoginSshd::start_command(
                sshd_bin,
                dir.path(),
                &host_key_path,
                &user_pub,
                &account.username,
                server_kex,
                rekey_limit,
            )
        } else if (host, user) == (KeyAlgorithm::Ed25519, KeyAlgorithm::Ed25519) {
            LoginSshd::start(
                sshd_bin,
                dir.path(),
                &host_key_path,
                &auth_keys_path,
                &account.username,
                server_kex,
            )
        } else {
            LoginSshd::start_with_algorithms(
                sshd_bin,
                dir.path(),
                &host_key_path,
                &auth_keys_path,
                &account.username,
                (server_kex, None),
                (host, user),
            )
        }?;

        Some(Self {
            dir,
            username: account.username,
            host_pin,
            host_blob,
            host_scheme: SignatureScheme::from_name(host.name().as_bytes()).unwrap(),
            user_scheme: SignatureScheme::from_name(user.name().as_bytes()).unwrap(),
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
        assert_eq!(initial.host_key_scheme(), self.host_scheme);
        self.assert_host(transport);
        assert!(transport.last_rekey().is_none());
        assert_eq!(transport.current_exchange(), initial);
    }

    fn assert_host(&self, transport: &ScheduledTransport) {
        let identity = transport.host_identity();
        assert_eq!(identity.sha256, self.host_pin);
        assert_eq!(identity.algorithm, self.host_scheme.name());
        assert!(identity.blob == self.host_blob);
        assert_eq!(transport.service(), b"ssh-userauth");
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
    scheme: SignatureScheme,
    deadline: Instant,
    sign_fn: F,
) -> Result<AuthenticatedTcpClient, LoginError>
where
    F: FnOnce(&SigningRequest, Instant) -> Result<Vec<u8>, SignerFailure> + Send + 'static,
{
    let sid = *session.transport().unwrap().session_id().as_bytes();
    let mut login = match scheme {
        SignatureScheme::Ed25519 => session.begin_publickey(username, key_blob, deadline)?,
        #[cfg(any(feature = "composite-44", feature = "composite-87"))]
        SignatureScheme::MlDsa44Ed25519 | SignatureScheme::MlDsa87P384 => session
            .begin_composite_publickey(
                username,
                key_blob,
                scheme,
                tatami_ssh::host::signature::provider_with_deadline(
                    deadline,
                    Arc::new(std::sync::atomic::AtomicBool::new(false)),
                )
                .expect("user signature provider"),
                deadline,
            )?,
        _ => panic!("unsupported fixture user scheme {scheme:?}"),
    };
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
                assert_eq!(
                    req.origin(),
                    tatami_ssh::auth::SessionOrigin::TcpExchangeHash
                );
                assert_eq!(req.scheme(), scheme);
                assert!(req.key_blob() == key_blob);
                // Never put the session ID or the signed request in panic output.
                let mut input = tatami_ssh::keys::wire::Reader::new(req.input());
                assert!(input.read_string().unwrap() == sid);
                assert_eq!(input.read_u8().unwrap(), 50); // SSH_MSG_USERAUTH_REQUEST
                assert!(input.read_string().unwrap() == username.as_bytes());
                assert!(input.read_string().unwrap() == b"ssh-connection");
                assert!(input.read_string().unwrap() == b"publickey");
                assert!(input.read_bool().unwrap());
                assert!(input.read_string().unwrap() == scheme.name());
                assert!(input.read_string().unwrap() == key_blob);
                input.finish().unwrap();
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
            LoginProgress::Authenticated(client) => {
                assert!(client.transport().unwrap().session_id().as_bytes() == &sid);
                return Ok(client);
            }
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

#[derive(Debug)]
enum AttemptError {
    Establish(EstablishError),
    Login(LoginError),
}

fn login_with_stock_agent(
    fx: &RunningFixture,
    trust: &dyn HostTrustPolicy,
    cfg: &TcpClientConfig,
    counts: &mut AttemptCounts,
) -> Result<AuthenticatedTcpClient, AttemptError> {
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
    #[cfg(any(feature = "composite-44", feature = "composite-87"))]
    let provider = cfg
        .handshake
        .host_key_algorithms
        .as_ref()
        .filter(|list| list.as_slice().iter().any(|s| s.composite().is_some()))
        .and_then(|_| tatami_ssh::host::signature::provider());
    #[cfg(not(any(feature = "composite-44", feature = "composite-87")))]
    let provider = None;
    let session = TcpSession::connect("127.0.0.1", fx.sshd.port, trust, provider, cfg)
        .map_err(AttemptError::Establish)?;
    fx.assert_initial_exchange(session.transport().expect("live verified TCP transport"));

    // 2. Only after verified service acceptance, connect to the disposable
    // stock ssh-agent by explicit socket path, list identities, and select the
    // exact expected user key blob.
    counts.agent_setups += 1;
    let source = AgentSource::SocketPath(fx.agent.socket_path().to_path_buf());
    let mut agent = UnixAgent::connect(&source).expect("connect to disposable ssh-agent");
    let identities = agent
        .list_identities(deadline)
        .expect("list identities from disposable ssh-agent");
    assert_eq!(identities.total(), 1);
    let selected =
        select_agent_identity(&identities, &fx.user_key_blob).expect("select expected identity");
    assert_eq!(selected.scheme(), fx.user_scheme);
    assert_eq!(selected.fingerprint().to_string(), fx.user_pub.fingerprint);
    assert!(selected.key_blob() == fx.user_key_blob.as_slice());

    // 3. Drive authentication using exactly one signature from stock ssh-agent.
    let signer_calls = Arc::clone(&counts.signer_calls);

    drive_with_worker_signer(
        session,
        &fx.username,
        selected.key_blob(),
        selected.scheme(),
        deadline,
        move |req, dl| {
            signer_calls.fetch_add(1, Ordering::SeqCst);
            agent
                .sign(req, dl)
                .map(|sig| sig.as_bytes().to_vec())
                .map_err(|_| SignerFailure::Failed)
        },
    )
    .map_err(AttemptError::Login)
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
    let client = login_with_stock_agent(
        fx,
        &PinnedSha256(fx.host_pin),
        &client_config(policy),
        &mut counts,
    )
    .unwrap_or_else(|err| match err {
        AttemptError::Establish(e) => panic!("establish verified session: {e}"),
        AttemptError::Login(e) => panic!("stock agent login: {e}"),
    });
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
    disconnect_and_check_log(fx, client);
}

fn disconnect_and_check_log(fx: &RunningFixture, client: AuthenticatedTcpClient) {
    assert!(
        !fx.user_priv_path
            .try_exists()
            .expect("check private key absence")
    );

    // 4. Close the authenticated connection cleanly without opening a channel.
    client
        .disconnect(Instant::now() + Duration::from_secs(5))
        .expect("send clean protected DISCONNECT");

    // 5. Corroborate in sshd's log that the intended user and full key
    // fingerprint were accepted.
    assert_single_auth_log(fx, "Accepted");
}

fn assert_single_auth_log(fx: &RunningFixture, outcome: &str) {
    let expected_log = format!("{outcome} publickey for {} from 127.0.0.1 ", fx.username);
    let (found, log) = fx.sshd.wait_for_log(&expected_log, Duration::from_secs(5));
    assert!(
        found
            && log.lines().any(|line| {
                line.contains(&expected_log)
                    && line
                        .split_whitespace()
                        .any(|word| word == fx.user_pub.fingerprint)
            }),
        "sshd did not log {outcome} for the expected username and key on the same entry"
    );
    assert_eq!(
        log.matches(&expected_log).count(),
        1,
        "unexpected authentication retry"
    );
}

#[cfg(not(any(feature = "composite-44", feature = "composite-87")))]
#[test]
fn mandatory_composite_job_requires_a_composite_feature() {
    assert!(
        !openssh_login::composite_required(),
        "enable composite-44 or composite-87 for mandatory 9D.2 tests"
    );
}

#[cfg(any(feature = "composite-44", feature = "composite-87"))]
mod composite {
    use super::*;
    use openssh_login::{composite_available, composite_required};
    use tatami_ssh::keys::composite::CompositePublicKey;
    use tatami_ssh::keys::known_hosts::{KnownHosts, KnownHostsPolicy, Limits};
    use tatami_ssh::keys::wire::Writer;
    use tatami_ssh::tcp::io::handshake::ServiceEvent;
    use tatami_ssh::tcp::negotiate::HostKeyAlgorithms;

    #[derive(Clone, Copy)]
    enum Role {
        Host,
        User,
        Combined,
    }

    fn composite_key(scheme: SignatureScheme) -> Option<KeyAlgorithm> {
        let key = match scheme {
            SignatureScheme::MlDsa44Ed25519 => KeyAlgorithm::MlDsa44Ed25519,
            SignatureScheme::MlDsa87P384 => KeyAlgorithm::MlDsa87P384,
            _ => unreachable!(),
        };
        composite_available(key).then_some(key)
    }

    fn fixture(scheme: SignatureScheme, role: Role) -> Option<RunningFixture> {
        let key = composite_key(scheme)?;
        let (host, user) = match role {
            Role::Host => (key, KeyAlgorithm::Ed25519),
            Role::User => (KeyAlgorithm::Ed25519, key),
            Role::Combined => (key, key),
        };
        let fx = RunningFixture::with_keys("9D.2", ServerKex::HybridOnly, host, user, false);
        assert!(
            fx.is_some() || !composite_required(),
            "mandatory 9D.2 peer unavailable for {scheme}"
        );
        let fx = fx?;
        assert_eq!(
            fx.host_scheme,
            if matches!(role, Role::User) {
                SignatureScheme::Ed25519
            } else {
                scheme
            }
        );
        assert_eq!(
            fx.user_scheme,
            if matches!(role, Role::Host) {
                SignatureScheme::Ed25519
            } else {
                scheme
            }
        );
        Some(fx)
    }

    fn config(host: SignatureScheme) -> TcpClientConfig {
        let mut cfg = client_config(KexPolicy::RequireHybrid);
        cfg.handshake.host_key_algorithms = Some(HostKeyAlgorithms::new(&[host]).unwrap());
        cfg
    }

    fn known_hosts(fx: &RunningFixture, revoked: bool, blob: &[u8]) -> KnownHostsPolicy {
        let parsed = tatami_ssh::keys::PublicKeyBlob::decode(blob).unwrap();
        let algorithm = std::str::from_utf8(parsed.algorithm).unwrap();
        let line = format!(
            "[127.0.0.1]:{} {algorithm} {}\n",
            fx.sshd.port,
            Base64::encode_string(blob)
        );
        // Revocation must override even a matching plain entry.
        let text = if revoked {
            format!("{line}@revoked {line}")
        } else {
            line
        };
        KnownHosts::parse(text.as_bytes(), &Limits::default())
            .unwrap()
            .policy_for("127.0.0.1", fx.sshd.port)
            .unwrap()
    }

    fn rekey(client: &mut AuthenticatedTcpClient, fx: &RunningFixture) {
        let transport = client.transport().unwrap();
        let initial = transport.initial_exchange();
        let sid = *transport.session_id().as_bytes();
        client.request_rekey().expect("request protected rekey");
        drive_rekey(|deadline| client.drive(deadline).expect("drive protected rekey"));
        let transport = client.transport().unwrap();
        assert!(
            transport.session_id().as_bytes() == &sid,
            "session ID changed on rekey"
        );
        assert_eq!(transport.initial_exchange(), initial);
        assert_rekey(transport, fx);
        assert_eq!(client.user_signature_scheme(), fx.user_scheme);
    }

    fn drive_rekey(mut drive: impl FnMut(Instant) -> ServiceEvent) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(Instant::now() < deadline, "rekey deadline");
            match drive(deadline) {
                ServiceEvent::Rekeyed => break,
                // OpenSSH may announce additional host keys after authentication.
                ServiceEvent::Payload(payload) => {
                    let mut request = tatami_ssh::keys::wire::Reader::new(&payload);
                    assert_eq!(request.read_u8().unwrap(), 80); // SSH_MSG_GLOBAL_REQUEST
                    assert!(request.read_string().unwrap() == b"hostkeys-00@openssh.com");
                    assert!(!request.read_bool().unwrap());
                }
            }
        }
    }

    fn assert_rekey(transport: &ScheduledTransport, fx: &RunningFixture) {
        assert!(!transport.is_rekeying());
        let last = transport.last_rekey().expect("completed rekey metadata");
        assert_eq!(last.kex_method(), KexMethod::MlKem768X25519);
        assert_eq!(last.host_key_scheme(), fx.host_scheme);
        assert_eq!(transport.current_exchange(), last);
        fx.assert_host(transport);
    }

    fn success(fx: &RunningFixture, trust: &dyn HostTrustPolicy, do_rekey: bool) {
        let mut counts = AttemptCounts::default();
        let mut client = login_with_stock_agent(fx, trust, &config(fx.host_scheme), &mut counts)
            .unwrap_or_else(|err| match err {
                AttemptError::Establish(e) => panic!("9D.2 handshake: {e}"),
                AttemptError::Login(e) => panic!("9D.2 login: {e}"),
            });
        fx.assert_initial_exchange(client.transport().unwrap());
        assert_eq!(client.user_signature_scheme(), fx.user_scheme);
        assert_eq!(counts.agent_setups, 1);
        assert_eq!(counts.signer_calls.load(Ordering::SeqCst), 1);
        if do_rekey {
            rekey(&mut client, fx);
        }
        disconnect_and_check_log(fx, client);
        assert_eq!(counts.agent_setups, 1);
        assert_eq!(counts.signer_calls.load(Ordering::SeqCst), 1);
    }

    fn pinned(scheme: SignatureScheme, role: Role, marker: &str) {
        let Some(fx) = fixture(scheme, role) else {
            return;
        };
        success(
            &fx,
            &PinnedSha256(fx.host_pin),
            matches!(role, Role::Combined),
        );
        eprintln!("{marker}");
    }

    fn matching_known_hosts(scheme: SignatureScheme) {
        // Isolate full-key trust and host continuity from composite userauth.
        let Some(fx) = fixture(scheme, Role::Host) else {
            return;
        };
        success(&fx, &known_hosts(&fx, false, &fx.host_blob), true);
    }

    // Re-encode the actual classical half as a standalone SSH key, not an
    // unrelated key or a truncated composite that the parser would reject.
    fn classical_component(fx: &RunningFixture) -> Vec<u8> {
        let mut buf = [0; 160];
        let mut writer = Writer::new(&mut buf);
        match fx
            .host_scheme
            .composite()
            .unwrap()
            .decode_public_key(&fx.host_blob)
            .unwrap()
        {
            CompositePublicKey::MlDsa44Ed25519 { ed25519, .. } => {
                writer.write_string(b"ssh-ed25519").unwrap();
                writer.write_string(ed25519).unwrap();
            }
            CompositePublicKey::MlDsa87P384 { q, .. } => {
                writer.write_string(b"ecdsa-sha2-nistp384").unwrap();
                writer.write_string(b"nistp384").unwrap();
                writer.write_string(q).unwrap();
            }
        }
        writer.written().to_vec()
    }

    fn host_rejections(scheme: SignatureScheme) {
        let Some(classical) = fixture(scheme, Role::User) else {
            return;
        };
        let mut counts = AttemptCounts::default();
        let result = login_with_stock_agent(
            &classical,
            &PinnedSha256(classical.host_pin),
            &config(scheme),
            &mut counts,
        );
        assert!(matches!(
            result,
            Err(AttemptError::Establish(EstablishError::Handshake(
                HandshakeEnd::Finished(HandshakeOutcome::NegotiationFailed(
                    NegotiationError::NoCommonHostKey
                ))
            )))
        ));
        assert_eq!(counts.agent_setups, 0);
        assert_eq!(counts.signer_calls.load(Ordering::SeqCst), 0);
        drop(classical);

        let Some(fx) = fixture(scheme, Role::Host) else {
            return;
        };
        let reject = |host, trust: &dyn HostTrustPolicy, expected| {
            let mut counts = AttemptCounts::default();
            let result = login_with_stock_agent(&fx, trust, &config(host), &mut counts);
            assert_eq!(counts.agent_setups, 0);
            assert_eq!(counts.signer_calls.load(Ordering::SeqCst), 0);
            let Err(AttemptError::Establish(EstablishError::Handshake(HandshakeEnd::Finished(
                actual,
            )))) = result
            else {
                panic!("expected host rejection before userauth");
            };
            assert!(
                actual == expected,
                "unexpected handshake outcome; expected {expected:?}"
            );
        };
        let pin = PinnedSha256(fx.host_pin);
        reject(
            SignatureScheme::Ed25519,
            &pin,
            HandshakeOutcome::NegotiationFailed(NegotiationError::NoCommonHostKey),
        );
        let wrong = PinnedSha256(flip_pin(&fx.host_pin.to_string()).parse().unwrap());
        reject(
            scheme,
            &wrong,
            HandshakeOutcome::HostNotTrusted {
                reason: UntrustedReason::FingerprintMismatch,
            },
        );
        reject(
            scheme,
            &known_hosts(&fx, true, &fx.host_blob),
            HandshakeOutcome::HostNotTrusted {
                reason: UntrustedReason::Revoked { line: 2 },
            },
        );
        let component = classical_component(&fx);
        reject(
            scheme,
            &known_hosts(&fx, false, &component),
            HandshakeOutcome::HostNotTrusted {
                reason: UntrustedReason::NoKeyForAlgorithm,
            },
        );
        reject(
            scheme,
            &PinnedSha256(Sha256Fingerprint::of_blob(&component)),
            HandshakeOutcome::HostNotTrusted {
                reason: UntrustedReason::FingerprintMismatch,
            },
        );

        assert!(!fx.sshd.log_text().contains("publickey for"));
    }

    fn query_rejection(scheme: SignatureScheme) {
        let Some(fx) = fixture(scheme, Role::Combined) else {
            return;
        };
        let pin = PinnedSha256(fx.host_pin);
        // Keep the real agent and selected composite intact. Withdraw only the
        // server authorization so refusal must occur at the unsigned query.
        std::fs::write(fx.dir.path().join("authorized_keys"), b"").unwrap();
        let mut counts = AttemptCounts::default();
        let result = login_with_stock_agent(&fx, &pin, &config(scheme), &mut counts);
        assert!(matches!(
            result,
            Err(AttemptError::Login(LoginError::Rejected { .. }))
        ));
        assert_eq!(counts.agent_setups, 1);
        assert_eq!(counts.signer_calls.load(Ordering::SeqCst), 0);
        assert_single_auth_log(&fx, "Failed");
        let log = fx.sshd.log_text();
        assert!(!log.contains("Accepted publickey"));
        assert!(!log.contains("Postponed publickey"));
    }

    mod checked {
        use super::*;
        use std::net::TcpStream;
        use std::sync::Mutex;
        use tatami_ssh::client::checked::{CheckedError, CheckedPlan, CheckedProgress, UseEvent};
        use tatami_ssh::host::signature::provider;
        use tatami_ssh::policy::{
            Candidate, Class, Denial, DeprecatedUse, Grant, PolicyError, Requirements, Selection,
            TcpPolicy, TrustSnapshot,
        };

        const HOST: &str = "rotation.example";
        const HYBRID: Selection = Selection::Kex(KexMethod::MlKem768X25519);
        const ED: SignatureScheme = SignatureScheme::Ed25519;

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Action {
            Login,
            WrongUser,
            Cancel,
            Timeout,
            InvalidSignature,
            MissingIdentity,
            RejectedQuery,
        }

        #[derive(Default)]
        struct Attempt {
            setups: usize,
            signs: usize,
            events: Arc<Mutex<Vec<UseEvent>>>,
        }

        impl Attempt {
            fn run(
                &mut self,
                fx: &RunningFixture,
                policy: &TcpPolicy,
                trust: TrustSnapshot,
                action: Action,
            ) -> Result<(), CheckedError> {
                let events = Arc::clone(&self.events);
                let plan = CheckedPlan::new(
                    policy,
                    trust,
                    &fx.user_key_blob,
                    provider(),
                    provider(),
                    Some(Instant::now()),
                )?
                .on_use(move |event| events.lock().unwrap().push(event));
                // The caller resolves the logical reference name, not the checked session.
                let stream = TcpStream::connect_timeout(
                    &([127, 0, 0, 1], fx.sshd.port).into(),
                    Duration::from_secs(5),
                )
                .unwrap();
                let session = plan.establish(stream)?;
                let transport = session.transport().unwrap();
                fx.assert_initial_exchange(transport);
                let sid = *transport.session_id().as_bytes();
                let initial = transport.initial_exchange();

                assert!(!fx.user_priv_path.exists());
                let list_deadline =
                    session.agent_deadline(Instant::now() + Duration::from_secs(10))?;
                self.setups += 1;
                let mut agent =
                    UnixAgent::connect(&AgentSource::SocketPath(fx.agent.socket_path().into()))
                        .unwrap();
                let list = agent.list_identities(list_deadline).unwrap();
                let mixed = fx.user_scheme != ED && action != Action::MissingIdentity;
                assert_eq!(list.total(), if mixed { 2 } else { 1 });
                assert_eq!(list.identities().len(), list.total());
                let first = &list.identities()[0];
                assert_eq!(first.scheme(), ED);
                let selected = session.select_agent_identity(&list)?;
                assert_eq!(selected.scheme(), fx.user_scheme);
                assert_eq!(selected.fingerprint().to_string(), fx.user_pub.fingerprint);
                assert!(selected.key_blob() == fx.user_key_blob);
                let deadline = Instant::now()
                    + Duration::from_secs(if action == Action::Timeout { 2 } else { 10 });
                let mut login = if action == Action::WrongUser || fx.user_scheme == ED {
                    session.begin_publickey(&fx.username, first.key_blob(), deadline)?
                } else {
                    session.begin_composite_publickey(
                        &fx.username,
                        selected.key_blob(),
                        selected.scheme(),
                        deadline,
                    )?
                };
                assert_eq!(login.deadline(), deadline);
                let mut client = loop {
                    match login.step(deadline)? {
                        CheckedProgress::Idle | CheckedProgress::Banner { .. } => continue,
                        CheckedProgress::Sign(req) => {
                            assert!(!matches!(
                                action,
                                Action::RejectedQuery | Action::WrongUser | Action::MissingIdentity
                            ));
                            assert_eq!(self.signs, 0, "second signing request");
                            assert_eq!(req.scheme(), fx.user_scheme);
                            assert!(req.key_blob() == fx.user_key_blob);
                            assert!(
                                tatami_ssh::keys::wire::Reader::new(req.input())
                                    .read_string()
                                    .unwrap()
                                    == sid
                            );
                            self.signs += 1;
                            let mut signature =
                                agent.sign(&req, deadline).unwrap().as_bytes().to_vec();
                            // Hold the genuine result outside the login until it is too late.
                            match action {
                                Action::Cancel => login.cancel().expect("cancel pending signing"),
                                Action::Timeout => thread::sleep(
                                    deadline.saturating_duration_since(Instant::now()),
                                ),
                                Action::InvalidSignature => *signature.last_mut().unwrap() ^= 1,
                                _ => {}
                            }
                            login.complete_signing(req, SignerReply::Signature(&signature))?;
                            assert!(
                                action == Action::Login,
                                "accepted stale or invalid signature"
                            );
                        }
                        CheckedProgress::Authenticated(client) => break client,
                    }
                };
                assert!(action == Action::Login);
                assert_eq!((self.setups, self.signs), (1, 1));
                assert_eq!(client.user_signature_scheme(), fx.user_scheme);
                fx.assert_initial_exchange(client.transport().unwrap());
                assert!(client.transport().unwrap().session_id().as_bytes() == &sid);
                client.request_rekey()?;
                drive_rekey(|until| client.drive(until).expect("checked protected rekey"));
                let transport = client.transport().unwrap();
                assert!(transport.session_id().as_bytes() == &sid);
                assert_eq!(transport.initial_exchange(), initial);
                assert_rekey(transport, fx);
                assert_eq!(client.user_signature_scheme(), fx.user_scheme);
                client.disconnect(Instant::now() + Duration::from_secs(5))?;
                assert_single_auth_log(fx, "Accepted");
                Ok(())
            }

            fn check_events(
                &self,
                fx: &RunningFixture,
                authenticated: bool,
                deprecated: Option<Selection>,
            ) {
                let host = Selection::Host(fx.host_scheme);
                let mut expected = vec![(HYBRID, None), (host, None)];
                if authenticated {
                    expected.extend([
                        (Selection::User(fx.user_scheme), None),
                        (HYBRID, Some(1)),
                        (host, Some(1)),
                    ]);
                }
                let events = self.events.lock().unwrap();
                assert_eq!(events.len(), expected.len());
                for (event, (selection, rekey)) in events.iter().zip(expected) {
                    assert_eq!((event.selection, event.rekey), (selection, rekey));
                    assert_eq!(
                        event.finding,
                        (deprecated == Some(selection)).then_some(DeprecatedUse(selection))
                    );
                }
            }
        }

        fn pins(fx: &RunningFixture, keys: &[Sha256Fingerprint]) -> TrustSnapshot {
            TrustSnapshot::new(HOST, fx.sshd.port, keys, &[]).unwrap()
        }

        fn strict(fx: &RunningFixture) -> TcpPolicy {
            TcpPolicy::strict(HOST, fx.sshd.port, fx.user_scheme, fx.user_scheme).unwrap()
        }

        fn refuse(
            fx: &RunningFixture,
            policy: &TcpPolicy,
            trust: TrustSnapshot,
            expected: HandshakeOutcome,
        ) {
            let mut attempt = Attempt::default();
            let result = attempt.run(fx, policy, trust, Action::Login);
            assert_eq!((attempt.setups, attempt.signs), (0, 0));
            assert!(attempt.events.lock().unwrap().is_empty());
            let Err(CheckedError::Establish(EstablishError::Handshake(HandshakeEnd::Finished(
                actual,
            )))) = result
            else {
                panic!("expected checked handshake refusal, got {result:?}");
            };
            assert!(actual == expected, "expected {expected:?}, got {actual:?}");
        }

        fn candidate(selection: Selection, class: Class) -> Candidate {
            Candidate::new(selection, class, "managed", "rotation rehearsal")
        }

        fn compatibility(fx: &RunningFixture) -> TcpPolicy {
            TcpPolicy::new(
                HOST,
                fx.sshd.port,
                Requirements::default(),
                [
                    candidate(HYBRID, Class::Recommended),
                    candidate(Selection::Kex(KexMethod::Curve25519), Class::Deprecated),
                    candidate(Selection::Host(ED), Class::Deprecated),
                    candidate(Selection::User(fx.user_scheme), Class::ExplicitOnly),
                ],
            )
            .unwrap()
        }

        fn granted(fx: &RunningFixture) -> TcpPolicy {
            let mut policy = compatibility(fx);
            let selection = Selection::User(fx.user_scheme);
            let grant = Grant {
                host: HOST,
                port: fx.sshd.port,
                selection,
            };
            let add = |p: &mut TcpPolicy, g, duration| {
                p.add_grant(g, duration, "operator", "temporary migration")
            };
            assert_eq!(
                add(
                    &mut policy,
                    Grant {
                        host: "127.0.0.1",
                        ..grant
                    },
                    Duration::from_secs(60)
                ),
                Err(PolicyError::GrantMismatch(selection))
            );
            let mut expired = policy.clone();
            add(&mut expired, grant, Duration::ZERO).unwrap();
            for (p, expected) in [
                (
                    &policy,
                    PolicyError::Denied(selection, Denial::GrantRequired),
                ),
                (&expired, PolicyError::Expired(selection)),
            ] {
                assert!(
                    matches!(CheckedPlan::new(p, pins(fx, &[fx.host_pin]), &fx.user_key_blob, provider(), provider(), Some(Instant::now())), Err(CheckedError::Policy(reason)) if reason == expected)
                );
            }
            add(&mut policy, grant, Duration::from_secs(60)).unwrap();
            policy
        }

        fn fixture(
            host: KeyAlgorithm,
            user: KeyAlgorithm,
            kex: ServerKex,
        ) -> Option<RunningFixture> {
            let fx = RunningFixture::with_keys("9D.3", kex, host, user, true);
            assert!(
                fx.is_some() || !composite_required(),
                "mandatory 9D.3 fixture unavailable"
            );
            fx
        }

        pub(super) fn rotation(scheme: SignatureScheme, marker: &str) {
            let Some(key) = composite_key(scheme) else {
                return;
            };
            let Some(mut fx) = fixture(KeyAlgorithm::Ed25519, key, ServerKex::HybridOnly) else {
                return;
            };
            let port = fx.sshd.port;
            let strict = strict(&fx);
            let old = fx.host_pin;
            let legacy = pins(&fx, &[old]);
            refuse(
                &fx,
                &strict,
                legacy.clone(),
                HandshakeOutcome::NegotiationFailed(NegotiationError::NoCommonHostKey),
            );

            // Provision out of band, before the replacement daemon ever listens.
            let path = fx.dir.path().join("next_host");
            let next = generate_key(fx.dir.path(), &path, "", "replacement", key);
            let pin = next.fingerprint.parse().unwrap();
            let positive = format!("[{HOST}]:{port} {}", next.pub_line);
            let managed = ("managed", positive.as_bytes());
            let overlap = TrustSnapshot::new(HOST, port, &[old], &[managed]).unwrap();
            let retired = TrustSnapshot::new(HOST, port, &[], &[managed]).unwrap();
            let compatible = granted(&fx);
            let mut attempt = Attempt::default();
            attempt
                .run(&fx, &compatible, overlap.clone(), Action::Login)
                .unwrap();
            attempt.check_events(&fx, true, Some(Selection::Host(ED)));
            refuse(
                &fx,
                &compatible,
                retired.clone(),
                HandshakeOutcome::HostNotTrusted {
                    reason: UntrustedReason::NoKeyForAlgorithm,
                },
            );

            drop(fx.sshd);
            fx.sshd = LoginSshd::start_with_algorithms(
                openssh_login::find_sshd().unwrap(),
                fx.dir.path(),
                &path,
                &fx.dir.path().join("authorized_keys"),
                &fx.username,
                (fx.server_kex, Some(port)),
                (key, key),
            )
            .expect("restart on original port");
            assert_eq!(fx.sshd.port, port);
            fx.host_scheme = scheme;
            fx.host_blob = Base64::decode_vec(&next.pub_b64).unwrap();
            fx.host_pin = pin;
            assert_eq!(Sha256Fingerprint::of_blob(&fx.host_blob), pin);
            assert_ne!(old, pin);
            refuse(
                &fx,
                &strict,
                legacy,
                HandshakeOutcome::HostNotTrusted {
                    reason: UntrustedReason::FingerprintMismatch,
                },
            );
            let revoked = format!("@revoked {HOST} {}", next.pub_line);
            let admin = ("admin", revoked.as_bytes());
            for files in [[managed, admin], [admin, managed]] {
                let trust = TrustSnapshot::new(HOST, port, &[pin], &files).unwrap();
                refuse(
                    &fx,
                    &strict,
                    trust,
                    HandshakeOutcome::HostNotTrusted {
                        reason: UntrustedReason::Revoked { line: 1 },
                    },
                );
            }
            // Verify both overlap and retirement against the actual new host.
            let mut attempt = Attempt::default();
            assert!(matches!(
                attempt.run(&fx, &strict, overlap, Action::WrongUser),
                Err(CheckedError::UserMismatch)
            ));
            assert_eq!((attempt.setups, attempt.signs), (1, 0));
            attempt.check_events(&fx, false, None);
            let mut attempt = Attempt::default();
            attempt.run(&fx, &strict, retired, Action::Login).unwrap();
            attempt.check_events(&fx, true, None);
            eprintln!("{marker}");
        }

        pub(super) fn no_hybrid(scheme: SignatureScheme) {
            let Some(key) = composite_key(scheme) else {
                return;
            };
            let Some(fx) = fixture(key, key, ServerKex::ClassicalOnly) else {
                return;
            };
            refuse(
                &fx,
                &strict(&fx),
                pins(&fx, &[fx.host_pin]),
                HandshakeOutcome::NegotiationFailed(NegotiationError::NoCommonKex),
            );
            assert!(!fx.sshd.log_text().contains("publickey for"));
        }

        fn local_denials(fx: &RunningFixture) {
            let host = Selection::Host(fx.host_scheme);
            let user = Selection::User(fx.user_scheme);
            let trust = pins(fx, &[fx.host_pin]);
            let check = |policy: &TcpPolicy, hp, up, expected| {
                let result =
                    CheckedPlan::new(policy, trust.clone(), &fx.user_key_blob, hp, up, None);
                assert!(
                    matches!(result, Err(CheckedError::Policy(reason)) if reason == expected),
                    "expected {expected:?}"
                );
            };
            check(
                &strict(fx),
                None,
                provider(),
                PolicyError::Unavailable(host),
            );
            check(
                &strict(fx),
                provider(),
                None,
                PolicyError::Unavailable(user),
            );
            for (admin_denied, revoked, exclude_small_components, selection, denial) in [
                (true, false, false, user, Denial::Prohibited),
                (false, true, false, user, Denial::Revoked),
                (false, false, true, HYBRID, Denial::Prohibited),
            ] {
                let rule = Candidate {
                    admin_denied,
                    revoked,
                    ..candidate(user, Class::Recommended)
                };
                let policy = TcpPolicy::new(
                    HOST,
                    fx.sshd.port,
                    Requirements {
                        exclude_small_components,
                        ..Requirements::default()
                    },
                    [
                        candidate(HYBRID, Class::Recommended),
                        candidate(host, Class::Recommended),
                        rule,
                    ],
                )
                .unwrap();
                check(
                    &policy,
                    provider(),
                    provider(),
                    PolicyError::Denied(selection, denial),
                );
            }
            assert!(!fx.sshd.log_text().contains("Connection from"));
        }

        pub(super) fn user_refusals(scheme: SignatureScheme) {
            let Some(key) = composite_key(scheme) else {
                return;
            };
            let Some(fx) = fixture(key, key, ServerKex::HybridOnly) else {
                return;
            };
            local_denials(&fx);
            let policy = strict(&fx);
            let trust = pins(&fx, &[fx.host_pin]);
            // A rejected query must not produce a deprecated user finding.
            let migration = TcpPolicy::new(
                HOST,
                fx.sshd.port,
                Requirements::default(),
                [
                    candidate(HYBRID, Class::Recommended),
                    candidate(Selection::Host(scheme), Class::Recommended),
                    candidate(Selection::User(scheme), Class::Deprecated),
                ],
            )
            .unwrap();
            let mut failed_queries = 0;
            for (i, action) in [
                Action::Cancel,
                Action::Timeout,
                Action::InvalidSignature,
                Action::RejectedQuery,
                Action::MissingIdentity,
            ]
            .into_iter()
            .enumerate()
            {
                if action == Action::RejectedQuery {
                    std::fs::write(fx.dir.path().join("authorized_keys"), b"").unwrap();
                } else if action == Action::MissingIdentity {
                    fx.agent
                        .remove_identity(fx.dir.path(), &fx.dir.path().join("user.pub"));
                }
                let active = if action == Action::RejectedQuery {
                    &migration
                } else {
                    &policy
                };
                let mut attempt = Attempt::default();
                let err = attempt.run(&fx, active, trust.clone(), action).unwrap_err();
                let signs = match (action, &err) {
                    (Action::Cancel, CheckedError::Login(LoginError::Cancelled))
                    | (Action::Timeout, CheckedError::Login(LoginError::TimedOut))
                    | (
                        Action::InvalidSignature,
                        CheckedError::Login(LoginError::Auth(AuthError::InvalidSignature)),
                    ) => 1,
                    (Action::RejectedQuery, CheckedError::Login(LoginError::Rejected { .. }))
                    | (
                        Action::MissingIdentity,
                        CheckedError::Identity(IdentitySelectError::IdentityNotFound),
                    ) => 0,
                    _ => panic!("unexpected checked refusal: {err:?}"),
                };
                assert_eq!((attempt.setups, attempt.signs), (1, signs));
                attempt.check_events(&fx, false, None);
                let log = fx.sshd.wait_for_preauth_close(i + 1);
                assert_eq!(log.matches("Connection from 127.0.0.1 ").count(), i + 1);
                assert!(!log.contains("Accepted publickey"));
                if action == Action::RejectedQuery {
                    failed_queries += 1;
                    assert_single_auth_log(&fx, "Failed");
                }
                assert_eq!(log.matches("Failed publickey").count(), failed_queries);
            }
        }

        #[cfg(all(feature = "composite-44", feature = "composite-87"))]
        #[test]
        fn independently_pinned_roles() {
            let host = SignatureScheme::MlDsa44Ed25519;
            let user = SignatureScheme::MlDsa87P384;
            let (Some(h), Some(u)) = (composite_key(host), composite_key(user)) else {
                return;
            };
            let Some(fx) = fixture(h, u, ServerKex::HybridOnly) else {
                return;
            };
            let policy = TcpPolicy::strict(HOST, fx.sshd.port, host, user).unwrap();
            let mut attempt = Attempt::default();
            attempt
                .run(&fx, &policy, pins(&fx, &[fx.host_pin]), Action::Login)
                .unwrap();
            attempt.check_events(&fx, true, None);
        }

        #[test]
        fn grant_expiry_discards_pending_signature() {
            let Some(fx) = RunningFixture::setup("9D.3 expiry", ServerKex::HybridOnly) else {
                return;
            };
            let host = "127.0.0.1";
            let port = fx.sshd.port;
            let trust = TrustSnapshot::new(host, port, &[fx.host_pin], &[]).unwrap();
            let selection = Selection::User(ED);
            let mut rules = TcpPolicy::new(
                host,
                port,
                Requirements::default(),
                [
                    candidate(HYBRID, Class::Recommended),
                    candidate(Selection::Host(ED), Class::Allowed),
                    candidate(selection, Class::ExplicitOnly),
                ],
            )
            .unwrap();
            let ttl = Duration::from_secs(3);
            rules
                .add_grant(
                    Grant {
                        host,
                        port,
                        selection,
                    },
                    ttl,
                    "test",
                    "short-lived login",
                )
                .unwrap();
            let epoch = Instant::now();
            let plan = CheckedPlan::new(&rules, trust, &fx.user_key_blob, None, None, Some(epoch))
                .unwrap();
            assert_eq!(plan.expires_at(), Some(epoch + ttl));
            let session = plan.connect().unwrap();
            let caller = epoch + Duration::from_secs(30);
            let mut agent =
                UnixAgent::connect(&AgentSource::SocketPath(fx.agent.socket_path().into()))
                    .unwrap();
            let list = agent
                .list_identities(session.agent_deadline(caller).unwrap())
                .unwrap();
            let key = session.select_agent_identity(&list).unwrap();
            let mut login = session
                .begin_publickey(&fx.username, key.key_blob(), caller)
                .unwrap();
            assert_eq!(login.deadline(), epoch + ttl);
            let req = loop {
                match login.step(caller).unwrap() {
                    CheckedProgress::Sign(req) => break req,
                    CheckedProgress::Authenticated(_) => panic!("premature login"),
                    _ => continue,
                }
            };
            let proof = agent.sign(&req, login.deadline()).unwrap();
            thread::sleep(login.deadline().saturating_duration_since(Instant::now()));
            assert!(matches!(
                login.complete_signing(req, SignerReply::Signature(proof.as_bytes())),
                Err(CheckedError::Expired)
            ));
            assert!(matches!(login.step(caller), Err(CheckedError::Expired)));
            assert!(
                !fx.sshd
                    .wait_for_preauth_close(1)
                    .contains("Accepted publickey")
            );
        }

        #[test]
        fn historical_ed25519_login() {
            let Some(fx) = RunningFixture::setup("9D.3 historical", ServerKex::HybridOnly) else {
                return;
            };
            let mut attempt = Attempt::default();
            attempt
                .run(&fx, &granted(&fx), pins(&fx, &[fx.host_pin]), Action::Login)
                .unwrap();
            attempt.check_events(&fx, true, Some(Selection::Host(ED)));
        }
    }

    macro_rules! rows {
        ($module:ident, $scheme:ident, $number:literal) => {
            mod $module {
                use super::*;
                const SCHEME: SignatureScheme = SignatureScheme::$scheme;
                #[test]
                fn host() {
                    pinned(SCHEME, Role::Host, concat!("9D.2 OK ", $number, " host"));
                }
                #[test]
                fn user() {
                    pinned(SCHEME, Role::User, concat!("9D.2 OK ", $number, " user"));
                }
                #[test]
                fn combined() {
                    pinned(
                        SCHEME,
                        Role::Combined,
                        concat!("9D.2 OK ", $number, " combined"),
                    );
                }
                #[test]
                fn known_hosts_login() {
                    matching_known_hosts(SCHEME);
                }
                #[test]
                fn host_rejected_before_agent() {
                    host_rejections(SCHEME);
                }
                #[test]
                fn query_rejected_without_retry() {
                    query_rejection(SCHEME);
                }
                #[test]
                fn checked_strict_rotation() {
                    checked::rotation(SCHEME, concat!("9D.3 OK ", $number, " strict"));
                }
                #[test]
                fn checked_requires_hybrid_before_agent() {
                    checked::no_hybrid(SCHEME);
                }
                #[test]
                fn checked_user_refusals() {
                    checked::user_refusals(SCHEME);
                }
            }
        };
    }
    #[cfg(feature = "composite-44")]
    rows!(mldsa44, MlDsa44Ed25519, "44");
    #[cfg(feature = "composite-87")]
    rows!(mldsa87, MlDsa87P384, "87");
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
        &PinnedSha256(fx.host_pin),
        &client_config(KexPolicy::RequireHybrid),
        &mut counts,
    );
    assert_eq!(counts.agent_setups, 0);
    assert_eq!(counts.signer_calls.load(Ordering::SeqCst), 0);
    assert!(
        matches!(
            result,
            Err(AttemptError::Establish(EstablishError::Handshake(
                HandshakeEnd::Finished(HandshakeOutcome::NegotiationFailed(
                    NegotiationError::NoCommonKex
                ))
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
    let establish_res = login_with_stock_agent(&fx, &PinnedSha256(wrong_pin), &cfg, &mut counts);
    assert_eq!(counts.agent_setups, 0);
    assert_eq!(counts.signer_calls.load(Ordering::SeqCst), 0);
    assert!(
        matches!(
            establish_res,
            Err(AttemptError::Establish(EstablishError::Handshake(
                HandshakeEnd::Finished(HandshakeOutcome::HostNotTrusted {
                    reason: UntrustedReason::FingerprintMismatch
                })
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
        SignatureScheme::Ed25519,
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
