//! Per-connection TLS observations for experiments (`test-util` only).
//!
//! quinn-proto reports the negotiated group only behind a private feature.
//! The wrappers here delegate every operation to the real implementation and
//! record which key exchange *completed* and which `CertificateVerify` scheme
//! *verified*. Offers prove neither. They are meaningful only together with a
//! completed handshake. No key material is recorded.

use std::boxed::Box;
use std::sync::{Arc, Mutex};
use std::vec::Vec;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error, NamedGroup, ProtocolVersion, SignatureScheme,
};

/// What one endpoint's TLS stack completed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Observed {
    /// Groups whose shared secret was computed, in order.
    pub completed_groups: Vec<NamedGroup>,
    /// Scheme of a `CertificateVerify` that verified (client only).
    pub certificate_verify: Option<SignatureScheme>,
    /// The identity decision returned success (client only).
    pub identity_accepted: bool,
}

/// Shared slot written by the wrappers of one connection.
pub type ObservedSlot = Arc<Mutex<Observed>>;

/// `base` with recording key exchange, restricted to `only` when given. The
/// result may have no groups at all; rustls refuses such a configuration.
///
/// Leaks one small allocation per group: rustls wants `'static` groups.
#[must_use]
pub fn provider(
    base: CryptoProvider,
    only: Option<&[NamedGroup]>,
    slot: &ObservedSlot,
) -> Arc<CryptoProvider> {
    let kx_groups = base
        .kx_groups
        .iter()
        .filter(|g| only.is_none_or(|names| names.contains(&g.name())))
        .map(|&inner| {
            let group: &'static dyn SupportedKxGroup = Box::leak(Box::new(Group {
                inner,
                slot: slot.clone(),
            }));
            group
        })
        .collect();
    Arc::new(CryptoProvider { kx_groups, ..base })
}

/// Wraps `inner`, recording its successful decisions.
#[must_use]
pub fn verifier(
    inner: Arc<dyn ServerCertVerifier>,
    slot: &ObservedSlot,
) -> Arc<dyn ServerCertVerifier> {
    Arc::new(Verifier {
        inner,
        slot: slot.clone(),
    })
}

#[derive(Debug)]
struct Group {
    inner: &'static dyn SupportedKxGroup,
    slot: ObservedSlot,
}

fn completed(slot: &ObservedSlot, group: NamedGroup) {
    slot.lock().unwrap().completed_groups.push(group);
}

impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(Active {
            inner: self.inner.start()?,
            slot: self.slot.clone(),
        }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let result = self.inner.start_and_complete(peer)?;
        completed(&self.slot, result.group);
        Ok(result)
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.inner.usable_for_version(version)
    }
}

struct Active {
    inner: Box<dyn ActiveKeyExchange>,
    slot: ObservedSlot,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let group = self.inner.group();
        let secret = self.inner.complete(peer)?;
        completed(&self.slot, group);
        Ok(secret)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.inner.hybrid_component()
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        // The server chose the classical component alone; never report it as
        // the hybrid group.
        let component = self.inner.hybrid_component().map(|(group, _)| group);
        let secret = self.inner.complete_hybrid_component(peer)?;
        if let Some(group) = component {
            completed(&self.slot, group);
        }
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        self.inner.pub_key()
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}

#[derive(Debug)]
struct Verifier {
    inner: Arc<dyn ServerCertVerifier>,
    slot: ObservedSlot,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let ok = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        self.slot.lock().unwrap().identity_accepted = true;
        Ok(ok)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let ok = self.inner.verify_tls13_signature(message, cert, dss)?;
        self.slot.lock().unwrap().certificate_verify = Some(dss.scheme);
        Ok(ok)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}
