use alloc::collections::VecDeque;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use super::*;
use crate::keys::blob;
use crate::keys::wire::ext_info::ExtInfo;
use crate::tcp::handshake::{
    ExtInfoSummary, HandshakeOutcome, Phase, ProtocolViolation, ScheduleError, ServiceError,
};

// Independent Round 9A / 9B Ed25519 userauth vectors (`test`, SID `00..=1f`).
const USER_KEY: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
const QUERY: &str = concat!(
    "3200000004746573740000000e7373682d636f6e6e656374696f6e0000000970",
    "75626c69636b6579000000000b7373682d65643235353139000000330000000b",
    "7373682d65643235353139000000202152f8d19b791d24453242e15f2eab6cb7",
    "cffa7b6a5ed30097960e069881db12",
);
const PK_OK: &str = concat!(
    "3c0000000b7373682d65643235353139000000330000000b7373682d65643235",
    "353139000000202152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097",
    "960e069881db12",
);
const INPUT: &str = concat!(
    "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b",
    "1c1d1e1f3200000004746573740000000e7373682d636f6e6e656374696f6e00",
    "0000097075626c69636b6579010000000b7373682d6564323535313900000033",
    "0000000b7373682d65643235353139000000202152f8d19b791d24453242e15f",
    "2eab6cb7cffa7b6a5ed30097960e069881db12",
);
const SIGNED: &str = concat!(
    "3200000004746573740000000e7373682d636f6e6e656374696f6e0000000970",
    "75626c69636b6579010000000b7373682d65643235353139000000330000000b",
    "7373682d65643235353139000000202152f8d19b791d24453242e15f2eab6cb7",
    "cffa7b6a5ed30097960e069881db12000000530000000b7373682d6564323535",
    "3139000000406a1d75a637bf5ba5f99678fe04a13c45919bb7b5ea545e8ef70f",
    "668a10148dcece5042f799fa109db1023febe620a84f158f236c4cece207a9f4",
    "8d39f3126d03",
);

fn hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn session_id() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}

fn user_key_blob() -> [u8; blob::ED25519_BLOB_LEN] {
    let mut out = [0u8; blob::ED25519_BLOB_LEN];
    blob::encode_ed25519_blob(&hex(USER_KEY), &mut out).unwrap();
    out
}

fn signature_blob() -> [u8; 83] {
    hex::<198>(SIGNED)[115..].try_into().unwrap()
}

#[derive(Clone)]
struct ControlledClock {
    now: Rc<Cell<Instant>>,
}

impl ControlledClock {
    fn new() -> Self {
        Self {
            now: Rc::new(Cell::new(Instant::now())),
        }
    }

    fn advance(&self, delta: Duration) {
        self.now.set(self.now.get() + delta);
    }
}

impl MonotonicClock for ControlledClock {
    fn now(&self) -> Instant {
        self.now.get()
    }
}

enum ScriptStep {
    Packet(Vec<u8>),
    Rekeyed,
    Advance(Duration),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LateWindow {
    Closed,
    Armed,
    MustPrecedeSuccess(ExtInfoSummary),
    Done,
}

struct ScriptedDriver {
    clock: ControlledClock,
    session_id: [u8; 32],
    ext_info: ExtInfoSummary,
    busy: bool,
    busy_payload: Option<Vec<u8>>,
    late_window: LateWindow,
    late_armed_count: usize,
    rekey_count: usize,
    sent: Vec<Vec<u8>>,
    writes: Rc<Cell<usize>>,
    buffered: VecDeque<ScriptStep>,
    after_write: VecDeque<(usize, ScriptStep)>,
    inbound: VecDeque<ScriptStep>,
}

impl ScriptedDriver {
    fn new(clock: ControlledClock, early_ext: Option<ExtInfoSummary>) -> Self {
        Self {
            clock,
            session_id: session_id(),
            ext_info: early_ext.unwrap_or_default(),
            busy: false,
            busy_payload: None,
            late_window: LateWindow::Closed,
            late_armed_count: 0,
            rekey_count: 0,
            sent: Vec::new(),
            writes: Rc::default(),
            buffered: VecDeque::new(),
            after_write: VecDeque::new(),
            inbound: VecDeque::new(),
        }
    }

    fn reply_after_write(&mut self, write: usize, bytes: &[u8]) {
        self.after_write
            .push_back((write, ScriptStep::Packet(bytes.to_vec())));
    }

    fn push_packet(&mut self, bytes: &[u8]) {
        self.inbound.push_back(ScriptStep::Packet(bytes.to_vec()));
    }

    fn push_rekeyed(&mut self) {
        self.inbound.push_back(ScriptStep::Rekeyed);
    }

    fn push_advance(&mut self, delta: Duration) {
        self.inbound.push_back(ScriptStep::Advance(delta));
    }
}

impl DriverConn for ScriptedDriver {
    fn send(&mut self, payload: &[u8], deadline: Instant) -> Result<(), ServiceIoError> {
        if self.clock.now() >= deadline {
            return Err(ServiceIoError::TimedOut);
        }
        if self.busy {
            self.busy_payload = Some(payload.to_vec());
            return Err(ServiceIoError::Busy);
        }
        self.sent.push(payload.to_vec());
        self.writes.set(self.sent.len());
        while self
            .after_write
            .front()
            .is_some_and(|(n, _)| *n == self.sent.len())
        {
            self.buffered
                .push_back(self.after_write.pop_front().unwrap().1);
        }
        Ok(())
    }

    fn allow_late_ext_info(&mut self) -> Result<(), ServiceIoError> {
        if matches!(
            self.late_window,
            LateWindow::MustPrecedeSuccess(_) | LateWindow::Done
        ) {
            return Err(ServiceIoError::Schedule(ScheduleError::Service(
                ServiceError::Transport(HandshakeOutcome::UnexpectedMessage {
                    number: msg::EXT_INFO,
                    phase: Phase::Established,
                }),
            )));
        }
        self.late_window = LateWindow::Armed;
        self.late_armed_count += 1;
        Ok(())
    }

    fn drive_until(
        &mut self,
        poll_until: Instant,
        deadline: Instant,
    ) -> Result<DriveOutcome, ServiceIoError> {
        loop {
            if self.clock.now() >= deadline {
                return Err(ServiceIoError::TimedOut);
            }
            // An expired poll can drain a previous read, but cannot start a new one.
            let step = self.buffered.pop_front().or_else(|| {
                if self.clock.now() < poll_until {
                    self.inbound.pop_front()
                } else {
                    None
                }
            });
            let Some(step) = step else {
                let target = poll_until.min(deadline);
                if target > self.clock.now() {
                    self.clock.now.set(target);
                }
                if self.clock.now() >= deadline {
                    return Err(ServiceIoError::TimedOut);
                }
                return Ok(DriveOutcome::Idle);
            };
            match step {
                ScriptStep::Advance(d) => {
                    self.clock.advance(d);
                    if self.clock.now() >= deadline {
                        return Err(ServiceIoError::TimedOut);
                    }
                    if self.clock.now() >= poll_until {
                        return Ok(DriveOutcome::Idle);
                    }
                }
                ScriptStep::Rekeyed => {
                    self.busy = false;
                    self.rekey_count += 1;
                    return Ok(DriveOutcome::Event(ServiceEvent::Rekeyed));
                }
                ScriptStep::Packet(p) => {
                    let number = *p.first().expect("non-empty packet");
                    if matches!(self.late_window, LateWindow::MustPrecedeSuccess(_)) {
                        if number != msg::USERAUTH_SUCCESS || p.len() != 1 {
                            return Err(ServiceIoError::Schedule(ScheduleError::Service(
                                ServiceError::Transport(HandshakeOutcome::UnexpectedMessage {
                                    number,
                                    phase: Phase::Established,
                                }),
                            )));
                        }
                        if let LateWindow::MustPrecedeSuccess(summary) =
                            core::mem::replace(&mut self.late_window, LateWindow::Done)
                        {
                            self.ext_info = summary;
                        }
                        return Ok(DriveOutcome::Event(ServiceEvent::Payload(p)));
                    }
                    if number == msg::EXT_INFO {
                        if self.late_window != LateWindow::Armed {
                            return Err(ServiceIoError::Schedule(ScheduleError::Service(
                                ServiceError::Transport(HandshakeOutcome::UnexpectedMessage {
                                    number,
                                    phase: Phase::Established,
                                }),
                            )));
                        }
                        let ext = ExtInfo::decode(&p).map_err(|error| {
                            ServiceIoError::Schedule(ScheduleError::Service(
                                ServiceError::Transport(HandshakeOutcome::ProtocolError(
                                    ProtocolViolation::Message {
                                        number: msg::EXT_INFO,
                                        error,
                                    },
                                )),
                            ))
                        })?;
                        ext.validate(64).map_err(|e| {
                            ServiceIoError::Schedule(ScheduleError::Service(
                                ServiceError::Transport(HandshakeOutcome::ProtocolError(
                                    ProtocolViolation::ExtInfo(e),
                                )),
                            ))
                        })?;
                        let extension_names = ext
                            .extensions()
                            .filter_map(Result::ok)
                            .map(|(n, _)| String::from_utf8_lossy(n).into_owned())
                            .collect();
                        let server_sig_algs = match ext.server_sig_algs() {
                            None => None,
                            Some(Ok(list)) => Some(
                                list.iter()
                                    .map(|n| String::from_utf8_lossy(n).into_owned())
                                    .collect(),
                            ),
                            Some(Err(e)) => {
                                return Err(ServiceIoError::Schedule(ScheduleError::Service(
                                    ServiceError::Transport(HandshakeOutcome::ProtocolError(
                                        ProtocolViolation::ExtInfo(e),
                                    )),
                                )));
                            }
                        };
                        self.late_window = LateWindow::MustPrecedeSuccess(ExtInfoSummary {
                            received: true,
                            server_sig_algs,
                            extension_names,
                        });
                        continue;
                    }
                    if p == [msg::USERAUTH_SUCCESS] {
                        self.late_window = LateWindow::Done;
                    } else if self.late_window == LateWindow::Armed
                        && number != msg::USERAUTH_BANNER
                    {
                        self.late_window = LateWindow::Closed;
                    }
                    return Ok(DriveOutcome::Event(ServiceEvent::Payload(p)));
                }
            }
        }
    }
}

fn new_core(
    clock: ControlledClock,
    driver: ScriptedDriver,
    timeout: Duration,
) -> LoginCore<ScriptedDriver, ControlledClock> {
    let attempt = PublicKeyAttempt::new(
        SessionOrigin::TcpExchangeHash,
        &driver.session_id,
        "test",
        &user_key_blob(),
    )
    .unwrap();
    let deadline = clock.now() + timeout;
    LoginCore::new(driver, clock, attempt, deadline)
}

fn push_string(dst: &mut Vec<u8>, s: &[u8]) {
    dst.extend_from_slice(&u32::try_from(s.len()).unwrap().to_be_bytes());
    dst.extend_from_slice(s);
}

fn ext_info_bytes(sig_algs: &[u8], extra: Option<(&[u8], &[u8])>) -> Vec<u8> {
    let count: u32 = if extra.is_some() { 2 } else { 1 };
    let mut out = alloc::vec![msg::EXT_INFO];
    out.extend_from_slice(&count.to_be_bytes());
    push_string(&mut out, b"server-sig-algs");
    push_string(&mut out, sig_algs);
    if let Some((k, v)) = extra {
        push_string(&mut out, k);
        push_string(&mut out, v);
    }
    out
}

#[test]
fn buffered_pk_ok_at_handoff_is_rejected_before_query() {
    let clock = ControlledClock::new();
    let mut driver = ScriptedDriver::new(clock.clone(), None);
    driver
        .buffered
        .push_back(ScriptStep::Packet(hex::<71>(PK_OK).to_vec()));
    let writes = driver.writes.clone();
    let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
    assert!(matches!(
        core.step(clock.now() + Duration::from_secs(1)),
        Err(LoginError::Auth(crate::auth::Error::UnexpectedMessage(
            msg::USERAUTH_PK_OK
        )))
    ));
    assert_eq!(writes.get(), 0);
}

#[test]
fn buffered_success_with_pk_ok_cannot_count_as_signed_reply() {
    for immediate in [false, true] {
        let clock = ControlledClock::new();
        let mut driver = ScriptedDriver::new(clock.clone(), None);
        driver.reply_after_write(1, &hex::<71>(PK_OK));
        driver.reply_after_write(1, &[msg::USERAUTH_SUCCESS]);
        let writes = driver.writes.clone();
        let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
        let poll = clock.now() + Duration::from_secs(1);
        let Ok(CoreProgress::Sign(req)) = core.step(poll) else {
            panic!("expected Sign")
        };
        if immediate {
            core.complete_signing(req, SignerReply::Signature(&signature_blob()))
                .unwrap();
        }
        assert!(matches!(
            core.step(poll),
            Err(LoginError::Auth(crate::auth::Error::UnexpectedMessage(
                msg::USERAUTH_SUCCESS
            )))
        ));
        assert_eq!(writes.get(), 1);
        assert!(core.connection.is_none());
    }
}

#[test]
fn buffered_banner_and_rekey_preserve_pending_sends() {
    let clock = ControlledClock::new();
    let mut driver = ScriptedDriver::new(clock.clone(), None);
    driver
        .buffered
        .push_back(ScriptStep::Packet(b"\x35\0\0\0\x02hi\0\0\0\0".to_vec()));
    driver.reply_after_write(1, &hex::<71>(PK_OK));
    driver.reply_after_write(2, &[msg::USERAUTH_SUCCESS]);
    let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
    let poll = clock.now() + Duration::from_secs(1);
    assert!(matches!(core.step(poll), Ok(CoreProgress::Banner { .. })));
    assert!(core.connection.as_ref().unwrap().sent.is_empty());
    let Ok(CoreProgress::Sign(req)) = core.step(poll) else {
        panic!("expected Sign")
    };
    assert!(req.input() == hex::<147>(INPUT));
    core.connection
        .as_mut()
        .unwrap()
        .buffered
        .push_back(ScriptStep::Rekeyed);
    core.complete_signing(req, SignerReply::Signature(&signature_blob()))
        .unwrap();
    let Ok(CoreProgress::Authenticated(conn, SignatureScheme::Ed25519)) = core.step(poll) else {
        panic!("expected success")
    };
    assert_eq!(conn.rekey_count, 1);
    assert_eq!(conn.late_armed_count, 1);
    assert_eq!(conn.sent.len(), 2);
    assert!(conn.sent[0] == hex::<111>(QUERY));
    assert!(conn.sent[1] == hex::<198>(SIGNED));
}

#[test]
fn offline_composite_staging_retries_the_same_payload_after_busy() {
    use crate::keys::composite::Composite::{MlDsa44Ed25519, MlDsa87P384};
    use crate::keys::wire::userauth::PublicKeyRequest;

    for (scheme, key_len, sig_len, query, signed) in [
        (MlDsa44Ed25519, 1371, 2511, 1691, 4206),
        (MlDsa87P384, 2717, 4757, 3034, 7795),
    ] {
        let key = alloc::vec![0xaa; key_len];
        let sig = alloc::vec![0xbb; sig_len];
        let request = PublicKeyRequest {
            username: &[b'u'; crate::auth::MAX_USERNAME_LEN],
            service: algorithms::SSH_CONNECTION,
            algorithm: scheme.name(),
            key_blob: &key,
        };
        for (kind, signature, len) in [
            (OutgoingKind::Query, None, query),
            (OutgoingKind::Signed, Some(sig.as_slice()), signed),
        ] {
            let encode = |out: &mut [u8]| request.encode(out, signature).map(Some);
            assert!(matches!(
                PendingOut::stage(kind, len - 1, encode),
                Err(EncodeError::InsufficientCapacity { .. })
            ));
            let pending = PendingOut::stage(kind, len, encode).unwrap().unwrap();
            assert_eq!(pending.buf.len(), len);
            let expected = pending.buf.clone();
            let clock = ControlledClock::new();
            let mut driver = ScriptedDriver::new(clock.clone(), None);
            driver.busy = true;
            driver.push_packet(b"\x35\0\0\0\x04wait\0\0\0\x02en");
            driver.push_rekeyed();
            let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
            // Exercise only the pending-write machinery, not key selection or signing.
            core.pending_out = Some(pending);
            let poll = clock.now() + Duration::from_secs(1);
            assert!(matches!(core.step(poll), Ok(CoreProgress::Banner { .. })));
            assert!(core.pending_out.as_ref().unwrap().buf == expected);
            assert!(core.connection.as_ref().unwrap().sent.is_empty());
            assert!(matches!(core.step(poll), Ok(CoreProgress::Idle)));
            assert!(core.pending_out.is_none());
            let driver = core.connection.as_ref().unwrap();
            assert_eq!(driver.rekey_count, 1);
            assert_eq!(driver.sent.len(), 1);
            assert!(driver.busy_payload.as_deref() == Some(expected.as_ref()));
            assert!(driver.sent[0].as_slice() == expected.as_ref());
            assert_eq!(
                driver.late_armed_count,
                usize::from(kind == OutgoingKind::Signed)
            );
        }
    }
}

#[cfg(any(feature = "composite-44", feature = "composite-87"))]
mod composite {
    use super::*;
    use crate::keys::provider::{ProviderRejected, ProviderRequest};

    type Core = LoginCore<ScriptedDriver, ControlledClock>;

    #[derive(Clone, Copy)]
    struct Fixture {
        scheme: SignatureScheme,
        key: &'static [u8],
        signature: &'static [u8],
    }

    const CASES: &[Fixture] = &[
        #[cfg(feature = "composite-44")]
        Fixture {
            scheme: SignatureScheme::MlDsa44Ed25519,
            key: include_bytes!(
                "../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa44-ed25519.pub"
            ),
            signature: include_bytes!(
                "../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa44-ed25519.sig"
            ),
        },
        #[cfg(feature = "composite-87")]
        Fixture {
            scheme: SignatureScheme::MlDsa87P384,
            key: include_bytes!(
                "../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa87-p384.pub"
            ),
            signature: include_bytes!(
                "../../../tatami_ssh_keys/tests/fixtures/composite/ssh-mldsa87-p384.sig"
            ),
        },
    ];

    impl Fixture {
        fn fields(self, out: &mut Vec<u8>) {
            push_string(out, self.scheme.name());
            push_string(out, self.key);
        }

        fn prefix(self, signed: bool) -> Vec<u8> {
            let mut out = alloc::vec![msg::USERAUTH_REQUEST];
            for value in [b"test".as_slice(), b"ssh-connection", b"publickey"] {
                push_string(&mut out, value);
            }
            out.push(u8::from(signed));
            self.fields(&mut out);
            out
        }

        fn input(self) -> Vec<u8> {
            let mut out = Vec::new();
            push_string(&mut out, &session_id());
            out.extend(self.prefix(true));
            out
        }

        fn core(self) -> Core {
            let clock = ControlledClock::new();
            let mut driver = ScriptedDriver::new(clock.clone(), None);
            let mut ok = alloc::vec![msg::USERAUTH_PK_OK];
            self.fields(&mut ok);
            driver.reply_after_write(1, &ok);
            let attempt = PublicKeyAttempt::new_composite(
                SessionOrigin::TcpExchangeHash,
                &driver.session_id,
                "test",
                self.key,
                self.scheme,
                Box::new(self),
            )
            .unwrap();
            let deadline = clock.now() + Duration::from_secs(10);
            LoginCore::new(driver, clock, attempt, deadline)
        }

        fn sign_request(self, core: &mut Core) -> SigningRequest {
            let Ok(CoreProgress::Sign(req)) = poll(core) else {
                panic!("expected composite signing request")
            };
            let conn = core.connection.as_ref().unwrap();
            assert_eq!(conn.sent.len(), 1);
            assert!(conn.sent[0] == self.prefix(false));
            assert_eq!(req.scheme(), self.scheme);
            assert!(req.key_blob() == self.key);
            assert!(req.input() == self.input());
            req
        }
    }

    // The published proof covers a different message. Match the fixture and
    // the exact SSH signing input independently, without logging either.
    impl SignatureProvider for Fixture {
        fn supports(&self, scheme: SignatureScheme) -> bool {
            scheme == self.scheme
        }

        fn verify(
            &self,
            message: &[u8],
            request: &ProviderRequest<'_>,
        ) -> Result<(), ProviderRejected> {
            let ProviderRequest::Composite {
                scheme,
                key,
                signature,
            } = *request
            else {
                panic!("expected composite verification")
            };
            assert_eq!(scheme.scheme(), self.scheme);
            assert!(key == self.key);
            assert!(message == self.input());
            if signature == self.signature {
                Ok(())
            } else {
                Err(ProviderRejected)
            }
        }
    }

    fn poll(core: &mut Core) -> Result<CoreProgress<ScriptedDriver>, LoginError> {
        core.step(core.clock.now() + Duration::from_millis(50))
    }

    fn banner_then_rekey(core: &mut Core) {
        let conn = core.connection.as_mut().unwrap();
        conn.push_packet(b"\x35\0\0\0\x04wait\0\0\0\x02en");
        conn.push_rekeyed();
        assert!(
            matches!(poll(core), Ok(CoreProgress::Banner { message, language_tag })
            if message == b"wait" && language_tag == b"en")
        );
    }

    fn hold_busy(core: &mut Core, expected: &[u8], writes: usize) {
        core.connection.as_mut().unwrap().busy = true;
        banner_then_rekey(core);
        let conn = core.connection.as_ref().unwrap();
        assert_eq!(conn.sent.len(), writes);
        assert_eq!(conn.late_armed_count, 0);
        assert!(conn.busy_payload.as_deref() == Some(expected));
        assert!(core.pending_out.as_ref().unwrap().buf.as_ref() == expected);
    }

    #[test]
    fn busy_retries_and_pending_signer_rekey_preserve_input_and_handoff() {
        for &case in CASES {
            let mut core = case.core();
            hold_busy(&mut core, &case.prefix(false), 0);
            let req = case.sign_request(&mut core);
            banner_then_rekey(&mut core);
            let mut observed = Vec::new();
            let until = core.clock.now() + Duration::from_millis(50);
            let result = core.step_observing(until, |conn| observed.push(conn.rekey_count));
            assert!(matches!(result, Ok(CoreProgress::Idle)));
            assert_eq!(observed, [2]);
            let conn = core.connection.as_mut().unwrap();
            assert_eq!(conn.rekey_count, 2);
            assert_eq!(conn.sent.len(), 1);
            assert!(req.input() == case.input());
            let next = b"\x50\0\0\0\x0efirst-postauth";
            conn.reply_after_write(2, &ext_info_bytes(case.scheme.name(), None));
            conn.reply_after_write(2, &[msg::USERAUTH_SUCCESS]);
            conn.reply_after_write(2, next);
            core.complete_signing(req, SignerReply::Signature(case.signature))
                .unwrap();
            let mut signed = case.prefix(true);
            push_string(&mut signed, case.signature);
            hold_busy(&mut core, &signed, 1);
            let Ok(CoreProgress::Authenticated(mut conn, scheme)) = poll(&mut core) else {
                panic!("expected composite login")
            };
            assert_eq!(scheme, case.scheme);
            assert_eq!(conn.rekey_count, 3);
            assert_eq!(conn.sent.len(), 2);
            assert!(conn.sent[1] == signed);
            assert_eq!(conn.late_armed_count, 1);
            assert!(conn.ext_info.received);
            assert!(
                matches!(conn.ext_info.server_sig_algs.as_deref(), Some([name]) if name.as_bytes() == case.scheme.name())
            );
            let now = core.clock.now();
            assert!(
                matches!(conn.drive_until(now, core.deadline), Ok(DriveOutcome::Event(ServiceEvent::Payload(p))) if p == next)
            );
            assert!(matches!(
                conn.drive_until(now, core.deadline),
                Ok(DriveOutcome::Idle)
            ));
        }
    }

    #[test]
    fn cancellation_discards_late_signature() {
        for &case in CASES {
            let mut core = case.core();
            let req = case.sign_request(&mut core);
            let writes = core.connection.as_ref().unwrap().writes.clone();
            core.cancel().unwrap();
            assert!(matches!(
                core.complete_signing(req, SignerReply::Signature(case.signature)),
                Err(LoginError::Cancelled)
            ));
            assert!(matches!(poll(&mut core), Err(LoginError::Cancelled)));
            assert_query_only(&core, &writes);
        }
    }

    #[test]
    fn success_before_signed_write_is_rejected() {
        for &case in CASES {
            for busy in [false, true] {
                let mut core = case.core();
                let conn = core.connection.as_mut().unwrap();
                let writes = conn.writes.clone();
                if !busy {
                    conn.reply_after_write(1, &[msg::USERAUTH_SUCCESS]);
                }
                let req = case.sign_request(&mut core);
                if busy {
                    let conn = core.connection.as_mut().unwrap();
                    conn.busy = true;
                    conn.push_packet(&[msg::USERAUTH_SUCCESS]);
                }
                core.complete_signing(req, SignerReply::Signature(case.signature))
                    .unwrap();
                assert!(matches!(
                    poll(&mut core),
                    Err(LoginError::Auth(crate::auth::Error::UnexpectedMessage(
                        msg::USERAUTH_SUCCESS
                    )))
                ));
                assert_query_only(&core, &writes);
            }
        }
    }

    #[test]
    fn invalid_refused_or_failed_signing_never_writes() {
        for &case in CASES {
            let mut bad = case.signature.to_vec();
            *bad.last_mut().unwrap() ^= 1;
            check_signer_failures(&bad, || {
                let mut core = case.core();
                let req = case.sign_request(&mut core);
                (core, req)
            });
        }
    }

    #[cfg(unix)]
    #[test]
    fn agent_failure_never_writes_signed_request() {
        use crate::host::agent::{AgentError, UnixAgent};
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        for &case in CASES {
            let mut core = case.core();
            let req = case.sign_request(&mut core);
            let writes = core.connection.as_ref().unwrap().writes.clone();
            let (client, mut peer) = UnixStream::pair().unwrap();
            peer.write_all(&[0, 0, 0, 1, 5]).unwrap(); // SSH_AGENT_FAILURE
            let mut agent = UnixAgent::from_stream(client);
            assert!(matches!(
                agent.sign(&req, core.deadline),
                Err(AgentError::AgentFailure)
            ));
            assert!(matches!(
                core.complete_signing(req, SignerReply::Failed),
                Err(LoginError::SignerFailed)
            ));
            assert_query_only(&core, &writes);
        }
    }
}

#[test]
fn busy_at_query_or_signed_request_retries_identical_bytes_once_and_rejects_premature_reply() {
    // 1. Busy on initial unsigned query + banner in flight + Rekeyed -> sends
    // identical 111-byte query once;Busy on signed request + Rekeyed -> sends
    // identical 198-byte signed request once and arms late EXT_INFO only after send.
    let clock = ControlledClock::new();
    let mut driver = ScriptedDriver::new(clock.clone(), None);
    driver.busy = true;
    driver.push_packet(b"\x35\0\0\0\x04wait\0\0\0\x02en");
    driver.push_rekeyed();
    driver.push_packet(&hex::<71>(PK_OK));

    let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
    let poll = clock.now() + Duration::from_secs(1);

    // First step hits Busy, delivers the in-flight banner while keeping the
    // unsent query buffered.
    let Ok(CoreProgress::Banner { message, .. }) = core.step(poll) else {
        panic!("expected banner while query is busy");
    };
    assert_eq!(message, b"wait");
    assert!(core.connection.as_ref().unwrap().sent.is_empty());

    // Next step processes Rekeyed, transmits the unchanged query once, and
    // delivers PK_OK -> Sign.
    let Ok(CoreProgress::Sign(req)) = core.step(poll) else {
        panic!("expected Sign after Rekeyed");
    };
    assert_eq!(core.connection.as_ref().unwrap().sent.len(), 1);
    assert!(core.connection.as_ref().unwrap().sent[0] == hex::<111>(QUERY));
    assert!(req.input() == hex::<147>(INPUT));

    // Now force Busy for the signed request too.
    core.connection.as_mut().unwrap().busy = true;
    core.connection.as_mut().unwrap().push_rekeyed();
    core.connection.as_mut().unwrap().push_packet(&[0x34]);
    core.complete_signing(req, SignerReply::Signature(&signature_blob()))
        .unwrap();
    // Late EXT_INFO must NOT be armed before the signed request is sent.
    assert_eq!(core.connection.as_ref().unwrap().late_armed_count, 0);

    let Ok(CoreProgress::Authenticated(conn, SignatureScheme::Ed25519)) = core.step(poll) else {
        panic!("expected Authenticated after second Rekeyed");
    };
    assert_eq!(conn.rekey_count, 2);
    assert_eq!(conn.late_armed_count, 1);
    assert_eq!(conn.sent.len(), 2);
    assert!(conn.sent[0] == hex::<111>(QUERY));
    assert!(conn.sent[1] == hex::<198>(SIGNED));

    // 2. Premature PK_OK arriving while the query is still unsent (Busy) is rejected!
    let clock = ControlledClock::new();
    let mut driver = ScriptedDriver::new(clock.clone(), None);
    driver.busy = true;
    driver.push_packet(&hex::<71>(PK_OK));
    let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
    assert!(matches!(
        core.step(clock.now() + Duration::from_secs(1)),
        Err(LoginError::Auth(crate::auth::Error::UnexpectedMessage(60)))
    ));
    assert!(core.connection.is_none());

    // 3. Premature USERAUTH_SUCCESS arriving while the signed request is still
    // unsent (Busy) is rejected!
    let clock = ControlledClock::new();
    let mut driver = ScriptedDriver::new(clock.clone(), None);
    driver.push_packet(&hex::<71>(PK_OK));
    let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
    let Ok(CoreProgress::Sign(req)) = core.step(clock.now() + Duration::from_secs(1)) else {
        panic!("expected Sign");
    };
    core.complete_signing(req, SignerReply::Signature(&signature_blob()))
        .unwrap();
    core.connection.as_mut().unwrap().busy = true;
    core.connection.as_mut().unwrap().push_packet(&[0x34]);
    assert!(matches!(
        core.step(clock.now() + Duration::from_secs(1)),
        Err(LoginError::Auth(crate::auth::Error::UnexpectedMessage(52)))
    ));
    assert!(core.connection.is_none());
}

#[test]
fn confirmation_held_while_banner_and_rekey_arrive_uses_original_sid_and_one_signature() {
    let clock = ControlledClock::new();
    let mut driver = ScriptedDriver::new(clock.clone(), None);
    driver.push_packet(&hex::<71>(PK_OK));
    let mut core = new_core(clock.clone(), driver, Duration::from_secs(30));

    let Ok(CoreProgress::Sign(req)) = core.step(clock.now() + Duration::from_millis(50)) else {
        panic!("expected Sign");
    };

    // Move `SigningRequest` to a worker thread waiting on a confirmation gate.
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        release_rx.recv().unwrap();
        assert!(req.input() == hex::<147>(INPUT));
        done_tx.send((req, signature_blob())).unwrap();
    });

    // While confirmation is held, a banner and a full rekey arrive, followed by
    // an idle poll wake-up.
    {
        let conn = core.connection.as_mut().unwrap();
        conn.push_packet(b"\x35\0\0\0\x06notice\0\0\0\0");
        conn.push_rekeyed();
    }
    let Ok(CoreProgress::Banner { message, .. }) =
        core.step(clock.now() + Duration::from_millis(50))
    else {
        panic!("expected Banner during pending confirmation");
    };
    assert_eq!(message, b"notice");

    // Next step processes Rekeyed and hits the nonterminal poll wake-up (`Idle`)
    // without closing the connection or changing the session ID.
    assert!(matches!(
        core.step(clock.now() + Duration::from_millis(50)),
        Ok(CoreProgress::Idle)
    ));
    assert_eq!(core.connection.as_ref().unwrap().rekey_count, 1);
    assert_eq!(core.connection.as_ref().unwrap().session_id, session_id());
    assert!(done_rx.try_recv().is_err());

    // Release confirmation: exactly one signature over the original session ID
    // completes login.
    release_tx.send(()).unwrap();
    let (req, sig) = done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    worker.join().unwrap();
    core.complete_signing(req, SignerReply::Signature(&sig))
        .unwrap();
    core.connection.as_mut().unwrap().push_packet(&[0x34]);

    let Ok(CoreProgress::Authenticated(conn, SignatureScheme::Ed25519)) =
        core.step(clock.now() + Duration::from_millis(50))
    else {
        panic!("expected Authenticated");
    };
    assert_eq!(conn.sent.len(), 2);
    assert!(conn.sent[1] == hex::<198>(SIGNED));
}

fn assert_query_only(core: &LoginCore<ScriptedDriver, ControlledClock>, writes: &Cell<usize>) {
    assert!(core.connection.is_none());
    assert!(core.pending_out.is_none());
    assert_eq!(writes.get(), 1);
}

fn check_signer_failures(
    bad_sig: &[u8],
    signing: impl Fn() -> (LoginCore<ScriptedDriver, ControlledClock>, SigningRequest),
) {
    for (reply, check) in [
        (
            SignerReply::Declined,
            (|e: &LoginError| matches!(e, LoginError::SignerDeclined)) as fn(&LoginError) -> bool,
        ),
        (SignerReply::Failed, |e| {
            matches!(e, LoginError::SignerFailed)
        }),
        (SignerReply::Signature(bad_sig), |e| {
            matches!(e, LoginError::Auth(crate::auth::Error::InvalidSignature))
        }),
    ] {
        let (mut core, req) = signing();
        let writes = core.connection.as_ref().unwrap().writes.clone();
        let err = core.complete_signing(req, reply).unwrap_err();
        assert!(check(&err), "unexpected signer error");
        assert_query_only(&core, &writes);
    }
}

#[test]
fn cancellation_expiry_bad_signature_rejection_and_partial_success_are_distinct() {
    // 1. Cancellation + late valid signature completion cannot emit a packet.
    let clock = ControlledClock::new();
    let mut driver = ScriptedDriver::new(clock.clone(), None);
    driver.push_packet(&hex::<71>(PK_OK));
    let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
    let Ok(CoreProgress::Sign(req)) = core.step(clock.now() + Duration::from_millis(10)) else {
        panic!("expected Sign");
    };
    core.cancel().unwrap();
    assert!(core.connection.is_none());
    assert!(matches!(
        core.complete_signing(req, SignerReply::Signature(&signature_blob())),
        Err(LoginError::Cancelled)
    ));
    assert!(matches!(
        core.step(clock.now() + Duration::from_millis(10)),
        Err(LoginError::Cancelled)
    ));

    // 2. Expiry while confirmation is pending -> TimedOut, discards connection.
    let clock = ControlledClock::new();
    let mut driver = ScriptedDriver::new(clock.clone(), None);
    driver.push_packet(&hex::<71>(PK_OK));
    let mut core = new_core(clock.clone(), driver, Duration::from_secs(5));
    let Ok(CoreProgress::Sign(req)) = core.step(clock.now() + Duration::from_secs(1)) else {
        panic!("expected Sign");
    };
    clock.advance(Duration::from_secs(5));
    assert!(matches!(
        core.complete_signing(req, SignerReply::Signature(&signature_blob())),
        Err(LoginError::TimedOut)
    ));
    assert!(core.connection.is_none());

    // 3. Expiry during transport wait -> TimedOut.
    let clock = ControlledClock::new();
    let mut driver = ScriptedDriver::new(clock.clone(), None);
    driver.push_advance(Duration::from_secs(5));
    let mut core = new_core(clock.clone(), driver, Duration::from_secs(5));
    assert!(matches!(
        core.step(clock.now() + Duration::from_secs(5)),
        Err(LoginError::TimedOut)
    ));
    assert!(core.connection.is_none());

    // 4. SignerDeclined, SignerFailed, and bad signature are distinct and emit
    // only the initial query (1 packet), never a signed payload.
    let mut bad_sig = signature_blob();
    bad_sig[82] ^= 1;
    check_signer_failures(&bad_sig, || {
        let clock = ControlledClock::new();
        let mut driver = ScriptedDriver::new(clock.clone(), None);
        driver.push_packet(&hex::<71>(PK_OK));
        let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
        let Ok(CoreProgress::Sign(req)) = core.step(clock.now() + Duration::from_secs(1)) else {
            panic!("expected Sign");
        };
        (core, req)
    });

    // 5. Rejected (`partial_success = false`) vs FurtherAuthentication (`true`).
    for partial in [false, true] {
        let clock = ControlledClock::new();
        let mut driver = ScriptedDriver::new(clock.clone(), None);
        driver.push_packet(&hex::<71>(PK_OK));
        let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
        let Ok(CoreProgress::Sign(req)) = core.step(clock.now() + Duration::from_secs(1)) else {
            panic!("expected Sign");
        };
        core.complete_signing(req, SignerReply::Signature(&signature_blob()))
            .unwrap();
        let mut fail = b"\x33\0\0\0\x14keyboard-interactive\0".to_vec();
        fail[25] = u8::from(partial);
        core.connection.as_mut().unwrap().push_packet(&fail);
        let err = match core.step(clock.now() + Duration::from_secs(1)) {
            Err(e) => e,
            Ok(_) => panic!("expected rejection or partial success"),
        };
        if partial {
            assert!(
                matches!(&err, LoginError::FurtherAuthentication { methods } if methods == &[String::from("keyboard-interactive")]),
                "{err:?}"
            );
        } else {
            assert!(
                matches!(&err, LoginError::Rejected { methods } if methods == &[String::from("keyboard-interactive")]),
                "{err:?}"
            );
        }
        assert!(core.connection.is_none());
    }
}

#[test]
fn early_late_both_and_neither_ext_info_succeed_while_invalid_placements_fail() {
    let early = ExtInfoSummary {
        received: true,
        server_sig_algs: Some(alloc::vec![String::from("ssh-ed25519")]),
        extension_names: alloc::vec![String::from("server-sig-algs")],
    };
    let late_wire = ext_info_bytes(
        b"ssh-ed25519,rsa-sha2-512",
        Some((b"ping@openssh.com", b"0")),
    );

    // Legal combinations: neither, early-only, late-only, both (late replaces early).
    for (has_early, has_late) in [(false, false), (true, false), (false, true), (true, true)] {
        let clock = ControlledClock::new();
        let mut driver = ScriptedDriver::new(clock.clone(), has_early.then(|| early.clone()));
        driver.push_packet(&hex::<71>(PK_OK));
        let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
        let Ok(CoreProgress::Sign(req)) = core.step(clock.now() + Duration::from_secs(1)) else {
            panic!("expected Sign");
        };
        core.complete_signing(req, SignerReply::Signature(&signature_blob()))
            .unwrap();
        if has_late {
            core.connection.as_mut().unwrap().push_packet(&late_wire);
        }
        core.connection.as_mut().unwrap().push_packet(&[0x34]);
        let Ok(CoreProgress::Authenticated(conn, SignatureScheme::Ed25519)) =
            core.step(clock.now() + Duration::from_secs(1))
        else {
            panic!("expected Authenticated for ({has_early}, {has_late})");
        };
        match (has_early, has_late) {
            (false, false) => assert!(!conn.ext_info.received),
            (true, false) => assert_eq!(conn.ext_info, early),
            (_, true) => {
                assert!(conn.ext_info.received);
                assert_eq!(
                    conn.ext_info.server_sig_algs.as_deref(),
                    Some(&[String::from("ssh-ed25519"), String::from("rsa-sha2-512")][..])
                );
                assert_eq!(
                    conn.ext_info.extension_names,
                    [
                        String::from("server-sig-algs"),
                        String::from("ping@openssh.com")
                    ]
                );
            }
        }
    }

    // Invalid placements: before PK_OK, duplicate late EXT_INFO, late EXT_INFO
    // followed by banner/failure, and malformed late EXT_INFO all fail.
    let clock = ControlledClock::new();
    let mut before_pk_ok = ScriptedDriver::new(clock.clone(), None);
    before_pk_ok.push_packet(&late_wire);
    let mut core = new_core(clock.clone(), before_pk_ok, Duration::from_secs(10));
    assert!(matches!(
        core.step(clock.now() + Duration::from_secs(1)),
        Err(LoginError::Transport(_))
    ));

    for bad_seq in [
        alloc::vec![late_wire.clone(), late_wire.clone()],
        alloc::vec![late_wire.clone(), b"\x35\0\0\0\0\0\0\0\0".to_vec()],
        alloc::vec![late_wire.clone(), b"\x33\0\0\0\0\0".to_vec()],
        alloc::vec![alloc::vec![msg::EXT_INFO, 0, 1]],
    ] {
        let clock = ControlledClock::new();
        let mut driver = ScriptedDriver::new(clock.clone(), None);
        driver.push_packet(&hex::<71>(PK_OK));
        let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
        let Ok(CoreProgress::Sign(req)) = core.step(clock.now() + Duration::from_secs(1)) else {
            panic!("expected Sign");
        };
        core.complete_signing(req, SignerReply::Signature(&signature_blob()))
            .unwrap();
        for pkt in bad_seq {
            core.connection.as_mut().unwrap().push_packet(&pkt);
        }
        assert!(matches!(
            core.step(clock.now() + Duration::from_secs(1)),
            Err(LoginError::Transport(_))
        ));
        assert!(core.connection.is_none());
    }
}

#[test]
fn success_and_following_protected_packet_in_one_batch_preserves_next_packet() {
    let clock = ControlledClock::new();
    let mut driver = ScriptedDriver::new(clock.clone(), None);
    driver.push_packet(&hex::<71>(PK_OK));
    let mut core = new_core(clock.clone(), driver, Duration::from_secs(10));
    let Ok(CoreProgress::Sign(req)) = core.step(clock.now() + Duration::from_secs(1)) else {
        panic!("expected Sign");
    };
    core.complete_signing(req, SignerReply::Signature(&signature_blob()))
        .unwrap();

    // Queue USERAUTH_SUCCESS and a subsequent post-auth packet together.
    let next_packet = b"\x50\0\0\0\x0efirst-postauth".to_vec();
    {
        let conn = core.connection.as_mut().unwrap();
        conn.reply_after_write(2, &[0x34]);
        conn.reply_after_write(2, &next_packet);
    }
    let deadline = core.deadline;
    let Ok(CoreProgress::Authenticated(mut conn, SignatureScheme::Ed25519)) =
        core.step(clock.now() + Duration::from_secs(1))
    else {
        panic!("expected Authenticated");
    };

    // The returned live connection delivers the already-buffered packet once.
    assert_eq!(
        conn.drive_until(clock.now(), deadline).unwrap(),
        DriveOutcome::Event(ServiceEvent::Payload(next_packet))
    );
    assert_eq!(
        conn.drive_until(clock.now() + Duration::from_millis(10), deadline)
            .unwrap(),
        DriveOutcome::Idle
    );
}
