//! Adapter between quinn-proto and [`crate::bootstrap`] (`test-util` only):
//! transport facts, admission of control stream 0, and bounded reads and
//! writes. It stops at binding inputs ready.

use std::vec::Vec;

use quinn_proto::crypto::rustls::HandshakeData;
use quinn_proto::{Connection, Dir, StreamId, VarInt, WriteError};
use rustls::pki_types::CertificateDer;

use super::routed::{ReadEnd, read};
use crate::bootstrap::{BindingInputs, CLOSE_BOOTSTRAP, Exchange, Failure, Role};
use crate::keys::spki;
use crate::profile::Credential;

/// Largest single read, independent of what the peer sent.
pub const MAX_READ: usize = 256;

/// ALPN selected by TLS on either end.
#[must_use]
pub fn selected_alpn(conn: &Connection) -> Option<Vec<u8>> {
    let data = conn.crypto_session().handshake_data()?;
    data.downcast::<HandshakeData>().ok()?.protocol
}

/// Client only: the form of the server's credential and its key as a
/// canonical SSH blob. `None` before completion, or when the key has no
/// unambiguous SSH form.
#[must_use]
pub fn server_credential(conn: &Connection) -> Option<(Credential, Vec<u8>)> {
    let identity = conn.crypto_session().peer_identity()?;
    let chain = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    let leaf = chain.first()?;
    let (credential, der) = match rustls::server::ParsedCertificate::try_from(leaf) {
        Ok(cert) => (
            Credential::X509,
            cert.subject_public_key_info().as_ref().to_vec(),
        ),
        Err(_) if chain.len() == 1 => (Credential::RawPublicKey, leaf.to_vec()),
        Err(_) => return None,
    };
    Some((credential, spki::spki_to_ssh_blob(&der).ok()?))
}

/// Drives one [`Exchange`] over stream 0.
pub struct Control {
    exchange: Exchange,
    role: Role,
    id: Option<StreamId>,
}

impl Control {
    /// Starts driving. The exchange already checked the transport.
    #[must_use]
    pub fn new(exchange: Exchange, role: Role) -> Self {
        Control {
            exchange,
            role,
            id: None,
        }
    }

    /// The exchange, for inspection.
    #[must_use]
    pub fn exchange(&self) -> &Exchange {
        &self.exchange
    }

    /// Does all work possible at `now`. A terminal failure is repeated.
    ///
    /// Reading stops once [`Exchange::room`] reaches zero (the peer's
    /// identification plus [`crate::bootstrap::MAX_SUFFIX`] uninterpreted
    /// trailing bytes). At that boundary [`read`] fills its allowance and
    /// returns [`ReadEnd::Open`], so any ordered bytes or ordered `FIN` beyond
    /// [`crate::bootstrap::MAX_SUFFIX`] remain preserved unread in
    /// `RecvStream(0)` immediately behind [`Exchange::suffix`] for the
    /// post-handoff consumer, without delaying readiness to wait for a future
    /// `FIN`. By contrast, an abortive `RESET_STREAM` discards buffered stream
    /// data in QUIC immediately and is surfaced here via `received_reset()`
    /// even when `room() == 0`.
    pub fn poll(
        &mut self,
        conn: &mut Connection,
        now: core::time::Duration,
    ) -> Result<Option<BindingInputs>, Failure> {
        self.exchange.check_time(now)?;
        if conn.is_closed() {
            return Err(self.exchange.fail(Failure::Lost));
        }
        self.admit(conn)?;
        let Some(id) = self.id else {
            return Ok(None); // Waiting for a stream slot or for the client.
        };
        self.write(conn, id)?;
        let mut buf = Vec::with_capacity(MAX_READ);
        while self.exchange.room() > 0 {
            buf.clear();
            let end = read(conn, id, self.exchange.room().min(MAX_READ), &mut buf);
            let taken = self.exchange.receive(&buf)?;
            debug_assert_eq!(taken, buf.len(), "read no more than there is room for");
            match end {
                ReadEnd::Finished => return Err(self.exchange.received_fin()),
                ReadEnd::Reset => return Err(self.exchange.fail(Failure::Reset)),
                ReadEnd::Open if buf.is_empty() => break,
                ReadEnd::Open => {}
            }
        }
        if matches!(conn.recv_stream(id).received_reset(), Ok(Some(_))) {
            return Err(self.exchange.fail(Failure::Reset));
        }
        // Validating the client's record releases the server's.
        self.write(conn, id)?;
        self.exchange.binding_inputs()
    }

    /// Closes the connection after a local failure. The reason phrase is
    /// fixed: it never echoes peer input.
    pub fn close(&self, conn: &mut Connection, now: std::time::Instant) {
        conn.close(
            now,
            VarInt::from_u32(CLOSE_BOOTSTRAP),
            (&b"bootstrap failed"[..]).into(),
        );
    }

    fn admit(&mut self, conn: &mut Connection) -> Result<(), Failure> {
        let zero = StreamId::from(VarInt::from_u32(0));
        while let Some(id) = conn.streams().accept(Dir::Bi) {
            if self.role != Role::Server || id != zero || self.id.is_some() {
                return Err(self.exchange.fail(Failure::WrongStream));
            }
            self.id = Some(id);
        }
        if conn.streams().accept(Dir::Uni).is_some() {
            return Err(self.exchange.fail(Failure::WrongStream));
        }
        if self.role == Role::Client && self.id.is_none() {
            // `None` is a lack of credit, not an error.
            self.id = conn.streams().open(Dir::Bi);
            if self.id.is_some_and(|id| id != zero) {
                return Err(self.exchange.fail(Failure::WrongStream));
            }
        }
        Ok(())
    }

    fn write(&mut self, conn: &mut Connection, id: StreamId) -> Result<(), Failure> {
        let mut stream = conn.send_stream(id);
        if !matches!(stream.stopped(), Ok(None)) {
            return Err(self.exchange.fail(Failure::Stopped));
        }
        while !self.exchange.output().is_empty() {
            match stream.write(self.exchange.output()) {
                Ok(n) => self.exchange.wrote(n),
                Err(WriteError::Blocked) => break,
                Err(WriteError::Stopped(_) | WriteError::ClosedStream) => {
                    return Err(self.exchange.fail(Failure::Stopped));
                }
            }
        }
        Ok(())
    }
}
