//! Shared setup for the round 9E experiments: one selected profile, real TLS
//! configurations with recorded selections, and the routed network.
#![allow(dead_code)] // Each test target uses a subset.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tatami_ssh_keys::trust::PinnedSha256;
use tatami_ssh_quic::diag::identity::{HostKeyIdentity, ServerIdentity, TestIdentity, TestRoot};
use tatami_ssh_quic::diag::observe::{self, Observed, ObservedSlot};
use tatami_ssh_quic::diag::quinn_proto::{Connection, TransportConfig, VarInt};
use tatami_ssh_quic::diag::routed::{Budget, Network, Setup};
use tatami_ssh_quic::diag::rustls::{NamedGroup, crypto::CryptoProvider};
use tatami_ssh_quic::diag::tls::{
    ClientTrust, IdentitySlot, ServerIdentityMode, SshHostTrust, hello_slot, identity_slot,
    provider, testing,
};
use tatami_ssh_quic::diag::{ConfigError, transport_config};
use tatami_ssh_quic::keys::Sha256Fingerprint;
use tatami_ssh_quic::profile::Profile;

pub const IDLE: Duration = Duration::from_secs(5);
pub const LATENCY: Duration = Duration::from_millis(10);

/// Only ever used to compare the two ends of live connections in memory. It
/// belongs to no profile.
pub const TEST_LABEL: &[u8] = b"EXPERIMENTAL-tatami-ssh-exporter-comparison-only";
pub const TEST_CONTEXT: &[u8] = b"round 9E fixed context";

pub fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

pub fn server_addr() -> SocketAddr {
    addr("203.0.113.1:22")
}

pub fn home() -> SocketAddr {
    addr("192.0.2.10:50000")
}

/// Server side of one attempt.
pub struct Server {
    pub identity: ServerIdentity,
    pub mode: ServerIdentityMode,
    pub alpn: Vec<Vec<u8>>,
    pub provider: CryptoProvider,
    pub groups: Option<Vec<NamedGroup>>,
}

/// Client side of one attempt.
pub struct Client {
    pub trust: ClientTrust,
    pub name: &'static str,
    pub alpn: Vec<Vec<u8>>,
    pub provider: CryptoProvider,
    pub groups: Option<Vec<NamedGroup>>,
}

/// A matching pair for one profile, with the server's SSH blob.
pub fn matching(profile: Profile) -> (Client, Server, Vec<u8>) {
    let names = ["localhost".to_string()];
    let (trust, identity, mode, blob) = if profile == Profile::RpkV0 {
        let id = TestIdentity::generate_ed25519(&names).unwrap();
        let blob = id.ssh_ed25519_blob();
        let host = HostKeyIdentity::from_pkcs8(id.private_key().secret_der(), &blob).unwrap();
        (
            ssh_pin(&blob),
            host.into(),
            ServerIdentityMode::RawPublicKeyRecording,
            blob,
        )
    } else {
        let root = TestRoot::generate_ed25519("9E root").unwrap();
        let id = TestIdentity::generate_ed25519_issued_by(&names, &root).unwrap();
        let blob = id.ssh_ed25519_blob();
        (
            ClientTrust::RootCertificate(root.certificate_der().to_vec()),
            id.into(),
            ServerIdentityMode::Certificate,
            blob,
        )
    };
    let alpn = vec![profile.alpn().to_vec()];
    let ring = Arc::unwrap_or_clone(provider());
    (
        Client {
            trust,
            name: "localhost",
            alpn: alpn.clone(),
            provider: ring.clone(),
            groups: None,
        },
        Server {
            identity,
            mode,
            alpn,
            provider: ring,
            groups: None,
        },
        blob,
    )
}

pub fn ssh_pin(blob: &[u8]) -> ClientTrust {
    ssh_trust(
        PinnedSha256(Sha256Fingerprint::of_blob(blob)),
        "pinned_fingerprint",
    )
}

pub fn ssh_trust(
    policy: impl tatami_ssh_keys::trust::SharedHostTrustPolicy + 'static,
    source: &'static str,
) -> ClientTrust {
    ClientTrust::SshHostKey(SshHostTrust {
        policy: Arc::new(policy),
        source,
        lookup_name: None,
    })
}

/// Zero-stream transport settings with `change` applied. The shipped
/// diagnostic configuration itself is not modified.
pub fn transport(change: impl FnOnce(&mut TransportConfig)) -> Arc<TransportConfig> {
    let mut t = transport_config(IDLE).unwrap();
    change(Arc::get_mut(&mut t).unwrap());
    t
}

/// The server grants exactly one client-initiated bidirectional stream.
pub fn one_stream() -> Arc<TransportConfig> {
    transport(|t| {
        t.max_concurrent_bidi_streams(VarInt::from_u32(1));
    })
}

/// One attempt's network and what each TLS stack completed.
pub struct Attempt {
    pub net: Network,
    pub client: ObservedSlot,
    pub server: ObservedSlot,
    pub identity: IdentitySlot,
}

impl Attempt {
    pub fn client_seen(&self) -> Observed {
        self.client.lock().unwrap().clone()
    }

    pub fn server_seen(&self) -> Observed {
        self.server.lock().unwrap().clone()
    }
}

pub struct Options {
    pub client: Arc<TransportConfig>,
    pub server: Arc<TransportConfig>,
    pub endpoint_seeds: Option<[[u8; 32]; 2]>,
    pub allow_migration: bool,
    pub budget: Budget,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            client: transport(|_| {}),
            server: one_stream(),
            endpoint_seeds: None,
            allow_migration: true,
            budget: Budget::default(),
        }
    }
}

pub fn attempt(client: &Client, server: &Server, o: Options) -> Result<Attempt, ConfigError> {
    let (seen_c, seen_s) = (ObservedSlot::default(), ObservedSlot::default());
    let identity = identity_slot();
    let c = testing::client(
        observe::provider(client.provider.clone(), client.groups.as_deref(), &seen_c),
        &client.trust,
        &client.alpn,
        identity.clone(),
        |v| observe::verifier(v, &seen_c),
    )?;
    let s = testing::server(
        observe::provider(server.provider.clone(), server.groups.as_deref(), &seen_s),
        &server.identity,
        &server.alpn,
        hello_slot(),
        server.mode,
    )?;
    let net = Network::new(Setup {
        client: (c, o.client),
        server: (s, o.server),
        endpoint_seeds: o.endpoint_seeds,
        server_name: client.name,
        allow_migration: o.allow_migration,
        server_addr: server_addr(),
        client_addr: home(),
        latency: LATENCY,
        budget: o.budget,
    })?;
    Ok(Attempt {
        net,
        client: seen_c,
        server: seen_s,
        identity,
    })
}

/// Regular exporter output for in-memory comparison. Callers must compare
/// with `==` inside a plain `assert!`, so a failure prints no bytes.
pub fn export(conn: &Connection, label: &[u8], context: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    let result = conn
        .crypto_session()
        .export_keying_material(&mut out, label, context);
    assert!(result.is_ok(), "exporter unavailable");
    out
}

/// Both ends agree under the test label; returns the common value.
pub fn agreed_export(net: &mut Network) -> [u8; 32] {
    let a = export(net.client.conn(), TEST_LABEL, TEST_CONTEXT);
    let b = export(net.server.conn(), TEST_LABEL, TEST_CONTEXT);
    assert!(a == b, "peers disagree on exporter output");
    a
}
