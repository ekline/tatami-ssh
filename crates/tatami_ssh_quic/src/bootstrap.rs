//! Identification exchange up to **binding inputs ready**, without I/O or a
//! clock (`docs/quic-bootstrap.md` §§3–4; experiment, not a login path).
//!
//! [`Exchange`] owns one direction of input and one of output on the control
//! stream. It accepts bytes in any split, never allocates from a peer-supplied
//! length, and stops at [`BindingInputs`]. Bytes after the identification are
//! kept, up to [`MAX_SUFFIX`], and never interpreted: P-04 is open, so there is
//! no derivation, service exchange or authentication to hand them to.
//!
//! Times are durations on a monotonic timeline chosen by the caller.

use alloc::{boxed::Box, vec::Vec};
use core::time::Duration;

use crate::profile::{
    Credential, IdentificationError, MAX_IDENTIFICATION, Profile, check_identification,
};

/// Bytes kept, uninterpreted, after the peer's identification.
pub const MAX_SUFFIX: usize = 512;

/// Suggested local limit from handshake completion to the end of bootstrap.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Application close code proposed for a local bootstrap failure.
pub const CLOSE_BOOTSTRAP: u32 = 0x01;

/// Which end of the connection this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Opens the control stream and identifies first.
    Client,
    /// Identifies after validating the client.
    Server,
}

/// What the transport adapter established before any SSH byte.
#[derive(Clone, Debug)]
pub struct Transport {
    /// Local handshake completion: the peer's Finished was verified.
    pub finished_verified: bool,
    /// Client: the server's proof and identity were accepted. Server: always
    /// `true`, because a server cannot observe the client's decision.
    pub server_trusted: bool,
    /// Negotiated ALPN.
    pub alpn: Vec<u8>,
    /// Credential type actually presented by the server.
    pub credential: Credential,
    /// Canonical SSH blob of the server key authenticated on this connection.
    pub server_key: Vec<u8>,
}

/// Terminal bootstrap failure. Carries no peer input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The transport does not satisfy the selected profile.
    Precondition(&'static str),
    /// Our own identification is unusable.
    LocalIdentification,
    /// The peer's record length is outside `1..=253`.
    Length,
    /// The peer's identification is malformed.
    Syntax,
    /// The peer's protocol version is not `2.0`.
    Version,
    /// The deadline passed.
    Deadline,
    /// Input ended inside a record.
    Truncated,
    /// The control stream ended at a record boundary.
    Finished,
    /// The peer reset the control stream.
    Reset,
    /// The peer stopped reading the control stream.
    Stopped,
    /// A stream other than control stream 0 was used.
    WrongStream,
    /// The connection ended.
    Lost,
}

/// Everything a reviewed derivation would need, fixed and validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingInputs {
    /// Selected profile.
    pub profile: Profile,
    /// Exact client identification.
    pub client: Vec<u8>,
    /// Exact server identification.
    pub server: Vec<u8>,
    /// Canonical SSH blob of the authenticated server key.
    pub server_key: Vec<u8>,
}

/// Incremental decoder for one `uint32 length || identification` record.
struct Reader {
    header: [u8; 4],
    header_len: usize,
    body: Box<[u8; MAX_IDENTIFICATION]>,
    body_len: usize,
    done: bool,
}

impl Reader {
    fn new() -> Self {
        Reader {
            header: [0; 4],
            header_len: 0,
            body: Box::new([0; MAX_IDENTIFICATION]),
            body_len: 0,
            done: false,
        }
    }

    /// Consumes a prefix of `input`; stops at the end of the record.
    fn push(&mut self, input: &[u8]) -> Result<usize, Failure> {
        if self.done {
            return Ok(0);
        }
        let mut rest = input;
        let n = rest.len().min(4 - self.header_len);
        self.header[self.header_len..][..n].copy_from_slice(&rest[..n]);
        self.header_len += n;
        rest = &rest[n..];
        if self.header_len < 4 {
            return Ok(input.len());
        }
        // Check the unsigned length before using it for anything.
        let want = u32::from_be_bytes(self.header);
        if want == 0 || want > MAX_IDENTIFICATION as u32 {
            return Err(Failure::Length);
        }
        let want = want as usize;
        let n = rest.len().min(want - self.body_len);
        self.body[self.body_len..][..n].copy_from_slice(&rest[..n]);
        self.body_len += n;
        rest = &rest[n..];
        if self.body_len == want {
            check_identification(&self.body[..want]).map_err(|e| match e {
                IdentificationError::Length => Failure::Length,
                IdentificationError::Syntax => Failure::Syntax,
                IdentificationError::Version => Failure::Version,
            })?;
            self.done = true;
        }
        Ok(input.len() - rest.len())
    }
}

/// One endpoint's identification exchange.
pub struct Exchange {
    profile: Profile,
    role: Role,
    server_key: Vec<u8>,
    ours: Vec<u8>,
    output: Vec<u8>,
    written: usize,
    reader: Reader,
    suffix: Vec<u8>,
    deadline: Duration,
    failed: Option<Failure>,
}

impl Exchange {
    /// Checks the transport against `profile` and starts the single deadline:
    /// `completed_at + timeout`, or `caller_deadline` if earlier.
    pub fn new(
        profile: Profile,
        role: Role,
        transport: Transport,
        identification: &[u8],
        completed_at: Duration,
        timeout: Duration,
        caller_deadline: Option<Duration>,
    ) -> Result<Self, Failure> {
        if !transport.finished_verified {
            return Err(Failure::Precondition("handshake is not complete"));
        }
        if !transport.server_trusted {
            return Err(Failure::Precondition("server is not trusted"));
        }
        if transport.alpn != profile.alpn() {
            return Err(Failure::Precondition("unexpected application protocol"));
        }
        if transport.credential != profile.credential() {
            return Err(Failure::Precondition("unexpected credential type"));
        }
        let canonical = crate::keys::HostKey::parse(&transport.server_key)
            .is_ok_and(|k| k.to_blob() == transport.server_key);
        if !canonical {
            return Err(Failure::Precondition("server key is not canonical"));
        }
        check_identification(identification).map_err(|_| Failure::LocalIdentification)?;
        let deadline = completed_at.saturating_add(timeout);
        let mut output = Vec::with_capacity(4 + identification.len());
        output.extend_from_slice(&(identification.len() as u32).to_be_bytes());
        output.extend_from_slice(identification);
        Ok(Exchange {
            profile,
            role,
            server_key: transport.server_key,
            ours: identification.to_vec(),
            output,
            written: 0,
            reader: Reader::new(),
            suffix: Vec::new(),
            deadline: caller_deadline.map_or(deadline, |c| c.min(deadline)),
            failed: None,
        })
    }

    /// Absolute deadline. Progress never moves it.
    #[must_use]
    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Fails once `now` reaches the deadline.
    pub fn check_time(&mut self, now: Duration) -> Result<(), Failure> {
        self.live()?;
        if now >= self.deadline {
            return Err(self.fail(Failure::Deadline));
        }
        Ok(())
    }

    /// Bytes to write now. A server has none until the client is validated.
    #[must_use]
    pub fn output(&self) -> &[u8] {
        if self.failed.is_some() || (self.role == Role::Server && !self.reader.done) {
            return &[];
        }
        &self.output[self.written..]
    }

    /// Records a possibly short write of [`Self::output`].
    pub fn wrote(&mut self, n: usize) {
        assert!(n <= self.output().len(), "wrote more than was offered");
        self.written += n;
    }

    /// Input this exchange can still store. Zero means stop reading.
    #[must_use]
    pub fn room(&self) -> usize {
        match (self.failed, self.reader.done) {
            (Some(_), _) => 0,
            (None, false) => 4 + MAX_IDENTIFICATION - self.reader.header_len - self.reader.body_len,
            (None, true) => MAX_SUFFIX - self.suffix.len(),
        }
    }

    /// Accepts ordered input and returns how much was taken. The rest must be
    /// offered again when there is [`Self::room`].
    pub fn receive(&mut self, input: &[u8]) -> Result<usize, Failure> {
        self.live()?;
        let used = match self.reader.push(input) {
            Ok(n) => n,
            Err(e) => return Err(self.fail(e)),
        };
        let mut taken = used;
        if self.reader.done {
            let rest = &input[used..];
            let n = rest.len().min(MAX_SUFFIX - self.suffix.len());
            self.suffix.extend_from_slice(&rest[..n]);
            taken += n;
        }
        Ok(taken)
    }

    /// The peer finished its direction, which is never valid here.
    pub fn received_fin(&mut self) -> Failure {
        let partial = !self.reader.done && self.reader.header_len > 0;
        self.fail(if partial {
            Failure::Truncated
        } else {
            Failure::Finished
        })
    }

    /// Records a terminal failure and discards pending input and output. The
    /// first failure is kept.
    pub fn fail(&mut self, failure: Failure) -> Failure {
        self.suffix.clear();
        *self.failed.get_or_insert(failure)
    }

    /// Uninterpreted bytes after the peer's identification.
    #[must_use]
    pub fn suffix(&self) -> &[u8] {
        &self.suffix
    }

    /// The stop point: both identifications fixed and ours fully written.
    pub fn binding_inputs(&self) -> Result<Option<BindingInputs>, Failure> {
        self.live()?;
        if !self.reader.done || self.written < self.output.len() {
            return Ok(None);
        }
        let peer = self.reader.body[..self.reader.body_len].to_vec();
        let (client, server) = match self.role {
            Role::Client => (self.ours.clone(), peer),
            Role::Server => (peer, self.ours.clone()),
        };
        Ok(Some(BindingInputs {
            profile: self.profile,
            client,
            server,
            server_key: self.server_key.clone(),
        }))
    }

    fn live(&self) -> Result<(), Failure> {
        self.failed.map_or(Ok(()), Err)
    }
}
