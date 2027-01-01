//! Round 9E.1: which TLS selections and identity decisions actually happen
//! under each candidate profile. Every attempt offers one profile, makes one
//! full TLS 1.3 handshake and is never retried.
//!
//! Evidence is per connection: the group whose shared secret was computed, the
//! `CertificateVerify` scheme that verified, and the verifier's own decision.
//! Revocation is not checked for X.509: no revocation data is configured.

#![cfg(feature = "quinn-backend")]

mod support;

use base64ct::{Base64, Encoding as _};
use tatami_ssh_keys::known_hosts::{KnownHosts, Limits};
use tatami_ssh_quic::diag::control::{selected_alpn, server_credential};
use tatami_ssh_quic::diag::identity::{LeafDefect, TestIdentity, TestRoot};
use tatami_ssh_quic::diag::routed::Stop;
use tatami_ssh_quic::diag::rustls::{NamedGroup, SignatureScheme};
use tatami_ssh_quic::diag::tls::{ClientTrust, ServerIdentityMode, provider};
use tatami_ssh_quic::profile::{Credential, Profile};

use support::{
    Client, Options, Server, TEST_CONTEXT, TEST_LABEL, agreed_export, attempt, export, matching,
    ssh_trust,
};

const CLASSICAL: [NamedGroup; 3] = [
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

fn issued(names: &[&str], defect: Option<LeafDefect>) -> (Client, Server) {
    let (mut client, mut server, _) = matching(Profile::PkixTrial);
    let root = TestRoot::generate_ed25519("9E root").unwrap();
    let names: Vec<_> = names.iter().map(ToString::to_string).collect();
    let id = match defect {
        None => TestIdentity::generate_ed25519_issued_by(&names, &root),
        Some(d) => TestIdentity::generate_defective_issued_by(&names, &root, d),
    };
    server.identity = id.unwrap().into();
    client.trust = ClientTrust::RootCertificate(root.certificate_der().to_vec());
    (client, server)
}

/// Runs a handshake that must fail and returns the first reported reason.
fn refusal(client: &Client, server: &Server) -> (String, support::Attempt) {
    let mut a = attempt(client, server, Options::default()).unwrap();
    let reason = match a.net.handshake() {
        Err(Stop::ClientLost(e) | Stop::ServerLost(e)) => e.to_string(),
        other => panic!("expected a refused handshake, got {other:?}"),
    };
    assert!(!a.net.client.connected(), "client completed: {reason}");
    let stream = a.net.client.conn().stats().frame_tx.stream;
    assert_eq!(stream, 0, "application data before trust");
    (reason, a)
}

#[test]
fn each_profile_records_its_actual_selections_and_exporter() {
    for profile in Profile::ALL {
        for group in CLASSICAL {
            let (mut client, mut server, blob) = matching(profile);
            client.groups = Some(vec![group]);
            server.groups = Some(vec![group]);
            let mut a = attempt(&client, &server, Options::default()).unwrap();
            a.net.handshake().unwrap();

            // Completed, not merely offered; one group on each side.
            assert_eq!(a.client_seen().completed_groups, [group]);
            assert_eq!(a.server_seen().completed_groups, [group]);
            assert_eq!(
                a.client_seen().certificate_verify,
                Some(SignatureScheme::ED25519)
            );
            assert!(a.client_seen().identity_accepted);

            let alpn = Some(profile.alpn().to_vec());
            assert_eq!(selected_alpn(a.net.client.conn()), alpn);
            assert_eq!(selected_alpn(a.net.server.conn()), alpn);
            assert_eq!(
                server_credential(a.net.client.conn()),
                Some((profile.credential(), blob))
            );
            let judged = a.identity.lock().unwrap().clone();
            assert_eq!(judged.is_some(), profile == Profile::RpkV0);
            assert!(judged.is_none_or(|j| j.is_trusted()));

            for side in [&mut a.net.client, &mut a.net.server] {
                assert!(side.connected());
                assert!(!side.conn().has_0rtt() && !side.conn().accepted_0rtt());
            }

            let common = agreed_export(&mut a.net);
            let conn = a.net.client.conn();
            assert!(export(conn, b"EXPERIMENTAL-other", TEST_CONTEXT) != common);
            assert!(export(conn, TEST_LABEL, b"other context") != common);
            // The same credential on a fresh connection.
            let mut again = attempt(&client, &server, Options::default()).unwrap();
            again.net.handshake().unwrap();
            assert!(agreed_export(&mut again.net) != common, "repeated output");
        }
    }
}

#[test]
fn default_provider_selects_x25519_and_has_no_hybrid_group() {
    let names: Vec<_> = provider().kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(names, CLASSICAL);

    let (client, server, _) = matching(Profile::RpkV0);
    let mut a = attempt(&client, &server, Options::default()).unwrap();
    a.net.handshake().unwrap();
    assert_eq!(a.client_seen().completed_groups, [NamedGroup::X25519]);

    // RFC 10024 groups; the second has no rustls name in this release.
    for hybrid in [NamedGroup::X25519MLKEM768, NamedGroup::from(0x11ed)] {
        let (mut client, server, _) = matching(Profile::RpkV0);
        client.groups = Some(vec![hybrid]);
        let e = attempt(&client, &server, Options::default())
            .err()
            .expect("an unavailable group must be an explicit error");
        assert!(e.to_string().contains("no kx groups"), "{e}");
    }
}

#[test]
fn no_common_group_fails_without_a_fallback() {
    let (mut client, mut server, _) = matching(Profile::RpkV0);
    client.groups = Some(vec![NamedGroup::X25519]);
    server.groups = Some(vec![NamedGroup::secp384r1]);
    let (_, a) = refusal(&client, &server);
    assert!(a.client_seen().completed_groups.is_empty());
    assert!(a.server_seen().completed_groups.is_empty());
}

#[test]
fn raw_keys_require_positive_ssh_trust_for_the_configured_endpoint() {
    let (mut client, server, blob) = matching(Profile::RpkV0);
    let (_, _, other) = matching(Profile::RpkV0);
    let line =
        |host: &str, key: &[u8]| format!("{host} ssh-ed25519 {}\n", Base64::encode_string(key));
    // TLS is given "localhost" and the route is 203.0.113.1: neither may
    // stand in for the configured name.
    let known = |text: &str| {
        let kh = KnownHosts::parse(text.as_bytes(), &Limits::default()).unwrap();
        ssh_trust(kh.policy_for("Box.Example", 2222).unwrap(), "known_hosts")
    };
    let good = line("[box.example]:2222", &blob);

    client.trust = known(&good);
    let mut a = attempt(&client, &server, Options::default()).unwrap();
    a.net.handshake().unwrap();
    assert!(a.client_seen().identity_accepted);

    let revoked = format!(
        "{good}@revoked * ssh-ed25519 {}\n",
        Base64::encode_string(&blob)
    );
    for text in [
        line("[box.example]:2222", &other),
        line("box.example", &blob),
        line("localhost,203.0.113.1,[203.0.113.1]:22", &blob),
        revoked,
    ] {
        client.trust = known(&text);
        let (reason, a) = refusal(&client, &server);
        assert!(reason.contains("not trusted"), "{reason}");
        assert!(!a.client_seen().identity_accepted);
    }
    client.trust = support::ssh_pin(&other);
    assert!(refusal(&client, &server).0.contains("not trusted"));
}

#[test]
fn issued_leaves_match_dns_and_ip_names() {
    for (names, reference) in [
        (["ssh.example"], "ssh.example"),
        (["192.0.2.44"], "192.0.2.44"),
        (["2001:db8::44"], "2001:db8::44"),
    ] {
        let (mut client, server) = issued(&names, None);
        client.name = reference;
        let mut a = attempt(&client, &server, Options::default()).unwrap();
        a.net.handshake().unwrap();
        assert!(a.client_seen().identity_accepted, "{reference}");
        assert_eq!(
            server_credential(a.net.client.conn()).unwrap().0,
            Credential::X509
        );
    }
}

#[test]
fn x509_refusals_are_precise() {
    let wrong_name = |names: &[&str], reference| {
        let (mut client, server) = issued(names, None);
        client.name = reference;
        (client, server)
    };
    let trusting = |root: &TestRoot| {
        let (mut client, server) = issued(&["localhost"], None);
        client.trust = ClientTrust::RootCertificate(root.certificate_der().to_vec());
        (client, server)
    };
    let unknown = trusting(&TestRoot::generate_ed25519("another root").unwrap());
    // Same issuer name, different key: the name must not be enough.
    let forged = trusting(&TestRoot::generate_ed25519("9E root").unwrap());
    for (case, (client, server), expected) in [
        (
            "DNS",
            wrong_name(&["localhost"], "other.example"),
            "not valid for name",
        ),
        (
            "IP",
            wrong_name(&["192.0.2.44"], "192.0.2.45"),
            "not valid for name",
        ),
        // A DNS-only leaf never satisfies an IP reference, and vice versa.
        (
            "IP/DNS",
            wrong_name(&["localhost"], "203.0.113.1"),
            "not valid for name",
        ),
        (
            "DNS/IP",
            wrong_name(&["203.0.113.1"], "localhost"),
            "not valid for name",
        ),
        ("issuer", unknown, "UnknownIssuer"),
        ("forged", forged, "BadSignature"),
        (
            "expired",
            issued(&["localhost"], Some(LeafDefect::Expired)),
            "expired",
        ),
        (
            "early",
            issued(&["localhost"], Some(LeafDefect::NotYetValid)),
            "not valid yet",
        ),
        (
            "purpose",
            issued(&["localhost"], Some(LeafDefect::ClientPurpose)),
            "extended key usage",
        ),
    ] {
        let (reason, a) = refusal(&client, &server);
        assert!(
            reason.to_lowercase().contains(&expected.to_lowercase()),
            "{case}: {reason}"
        );
        assert!(!a.client_seen().identity_accepted, "{case}");
        assert_eq!(a.client_seen().certificate_verify, None, "{case}");
    }
}

#[test]
fn one_key_has_the_same_ssh_form_in_both_credentials() {
    let id = TestIdentity::generate_ed25519(&["localhost".to_string()]).unwrap();
    let mut forms = Vec::new();
    for (trust, mode) in [
        (
            support::ssh_pin(&id.ssh_ed25519_blob()),
            ServerIdentityMode::RawPublicKeyRecording,
        ),
        (
            ClientTrust::PinnedCertificateSha256(id.certificate_sha256_fingerprint()),
            ServerIdentityMode::Certificate,
        ),
    ] {
        let (mut client, mut server, _) = matching(Profile::RpkV0);
        client.trust = trust;
        server.identity = id.clone().into();
        server.mode = mode;
        let mut a = attempt(&client, &server, Options::default()).unwrap();
        a.net.handshake().unwrap();
        forms.push(server_credential(a.net.client.conn()).unwrap());
    }
    let blob = id.ssh_ed25519_blob();
    assert_eq!(
        forms,
        [
            (Credential::RawPublicKey, blob.clone()),
            (Credential::X509, blob)
        ]
    );
}

#[test]
fn a_certificate_pin_is_not_chain_validation() {
    // Expired, for another name and from a root the client never sees.
    let (mut client, mut server) = issued(&["localhost"], None);
    let root = TestRoot::generate_ed25519("unrelated").unwrap();
    let names = ["other.example".to_string()];
    let id =
        TestIdentity::generate_defective_issued_by(&names, &root, LeafDefect::Expired).unwrap();
    client.trust = ClientTrust::PinnedCertificateSha256(id.certificate_sha256_fingerprint());
    server.identity = id.into();
    let mut a = attempt(&client, &server, Options::default()).unwrap();
    a.net.handshake().unwrap();
}

#[test]
fn credential_mode_and_protocol_mismatches_fail_separately() {
    // Same ALPN and key, so only the credential mode differs.
    let id = TestIdentity::generate_ed25519(&["localhost".to_string()]).unwrap();
    for (trust, mode) in [
        (
            support::ssh_pin(&id.ssh_ed25519_blob()),
            ServerIdentityMode::Certificate,
        ),
        (
            ClientTrust::PinnedCertificateSha256(id.certificate_sha256_fingerprint()),
            ServerIdentityMode::RawPublicKeyRecording,
        ),
    ] {
        let (mut client, mut server, _) = matching(Profile::RpkV0);
        client.trust = trust;
        server.identity = id.clone().into();
        server.mode = mode;
        let (reason, a) = refusal(&client, &server);
        assert!(!reason.contains("error 120"), "{reason}");
        assert!(!a.client_seen().identity_accepted);
    }

    // Matching credentials, different protocol: alert 120.
    for (profile, other) in [
        (Profile::RpkV0, Profile::PkixTrial),
        (Profile::PkixTrial, Profile::PkixKeyTrial),
        (Profile::PkixKeyTrial, Profile::RpkV0),
    ] {
        let (client, mut server, _) = matching(profile);
        server.alpn = vec![other.alpn().to_vec()];
        let (reason, _) = refusal(&client, &server);
        assert!(reason.contains("error 120"), "{reason}");
    }
}
