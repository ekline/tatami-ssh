//! Round 9E.3 A, over QUIC in memory: verified RPK transport, control stream
//! 0, and exact identifications up to **binding inputs ready**. Nothing is
//! derived, requested or authenticated here, and the exporter is not called.

#![cfg(feature = "quinn-backend")]

mod support;

use std::sync::Arc;
use std::time::Duration;

use tatami_ssh_quic::bootstrap::{
    BindingInputs, CLOSE_BOOTSTRAP, DEFAULT_TIMEOUT, Exchange, Failure, MAX_SUFFIX, Role, Transport,
};
use tatami_ssh_quic::diag::control::{Control, selected_alpn, server_credential};
use tatami_ssh_quic::diag::quinn_proto::{
    ConnectionError, Dir, Side, StreamId, TransportConfig, VarInt,
};
use tatami_ssh_quic::diag::routed::{Network, ReadEnd, Stop, read};
use tatami_ssh_quic::profile::{Credential, Profile};

use support::{Attempt, Options, attempt, matching, one_stream, transport};

const V_C: &[u8] = b"SSH-2.0-client  with  spaces ";
const V_S: &[u8] = b"SSH-2.0-server";

fn zero() -> StreamId {
    StreamId::new(Side::Client, Dir::Bi, 0)
}

struct Fixture {
    a: Attempt,
    server_key: Vec<u8>,
}

impl Fixture {
    fn new(client: Arc<TransportConfig>, server: Arc<TransportConfig>) -> Self {
        let (c, s, server_key) = matching(Profile::RpkV0);
        let options = Options {
            client,
            server,
            ..Options::default()
        };
        Fixture {
            a: attempt(&c, &s, options).unwrap(),
            server_key,
        }
    }

    /// Runs until `role` completed its handshake; its bootstrap clock starts
    /// at that instant.
    fn control(&mut self, role: Role, timeout: Duration) -> Control {
        let net = &mut self.a.net;
        net.run(None, |n| match role {
            Role::Client => n.client.connected(),
            Role::Server => n.server.connected(),
        })
        .unwrap();
        let now = net.elapsed();
        let (ours, server_trusted, (credential, server_key)) = match role {
            Role::Client => (
                V_C,
                self.a.client.lock().unwrap().identity_accepted,
                server_credential(net.client.conn()).unwrap(),
            ),
            // The server cannot learn the client's decision. It uses the one
            // key it is configured to present on this connection.
            Role::Server => (
                V_S,
                true,
                (Credential::RawPublicKey, self.server_key.clone()),
            ),
        };
        let conn = match role {
            Role::Client => net.client.conn(),
            Role::Server => net.server.conn(),
        };
        let transport = Transport {
            finished_verified: !conn.is_handshaking(),
            server_trusted,
            alpn: selected_alpn(conn).unwrap(),
            credential,
            server_key,
        };
        let exchange =
            Exchange::new(Profile::RpkV0, role, transport, ours, now, timeout, None).unwrap();
        Control::new(exchange, role)
    }

    /// Polls both ends until each is ready.
    fn both(&mut self) -> (BindingInputs, BindingInputs) {
        // The client completes first and does not wait for the server.
        let mut c = self.control(Role::Client, DEFAULT_TIMEOUT);
        let started = self.a.net.elapsed();
        assert_eq!(c.exchange().deadline(), started + DEFAULT_TIMEOUT);
        c.poll(self.a.net.client.conn(), started).unwrap();
        let mut s = self.control(Role::Server, DEFAULT_TIMEOUT);
        let mut ready = (None, None);
        self.a
            .net
            .run(None, |n| {
                let now = n.elapsed();
                ready.0 = c.poll(n.client.conn(), now).unwrap();
                ready.1 = s.poll(n.server.conn(), now).unwrap();
                ready.0.is_some() && ready.1.is_some()
            })
            .unwrap();
        (ready.0.unwrap(), ready.1.unwrap())
    }

    /// Runs only the server's side against raw client behaviour and returns
    /// its failure. `act` is called once stream 0 exists.
    fn refuse(mut self, act: impl FnOnce(&mut Network)) -> Failure {
        let mut s = self.control(Role::Server, DEFAULT_TIMEOUT);
        let net = &mut self.a.net;
        assert_eq!(net.client.conn().streams().open(Dir::Bi), Some(zero()));
        act(net);
        let mut failure = None;
        net.run(None, |n| {
            let now = n.elapsed();
            match s.poll(n.server.conn(), now) {
                Ok(ready) => assert_eq!(ready, None),
                Err(e) => failure = Some(e),
            }
            failure.is_some()
        })
        .unwrap();
        let now = net.now();
        s.close(net.server.conn(), now);
        // The client sees the proposed code and a fixed reason, no input.
        let Err(Stop::ClientLost(ConnectionError::ApplicationClosed(close))) =
            net.run(None, |_| false)
        else {
            panic!("client did not see an application close")
        };
        assert_eq!(close.error_code, VarInt::from_u32(CLOSE_BOOTSTRAP));
        assert_eq!(&close.reason[..], b"bootstrap failed");
        failure.unwrap()
    }
}

fn default() -> Fixture {
    Fixture::new(transport(|_| {}), one_stream())
}

fn send(net: &mut Network, bytes: &[u8]) {
    let n = net.client.conn().send_stream(zero()).write(bytes).unwrap();
    assert_eq!(n, bytes.len());
}

fn record(payload: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out
}

#[test]
fn both_ends_reach_the_same_binding_inputs_and_stop() {
    let mut f = default();
    let (c, s) = f.both();
    assert_eq!(c, s);
    assert_eq!((&c.client[..], &c.server[..]), (V_C, V_S));
    assert_eq!(c.server_key, f.server_key);
    // Encodable, but only ever compared as public bytes.
    let context = |i: &BindingInputs| {
        i.profile
            .context(&i.client, &i.server, Some(&i.server_key))
            .unwrap()
    };
    assert_eq!(context(&c), context(&s));

    // Exactly the two records crossed; stream 0 is open in both directions
    // and nobody can open anything else.
    f.a.net.wait(Duration::from_millis(200)).unwrap();
    let net = &mut f.a.net;
    for side in [&mut net.client, &mut net.server] {
        let conn = side.conn();
        assert_eq!(conn.send_stream(zero()).stopped(), Ok(None));
        assert_eq!(conn.streams().send_streams(), 1);
        assert_eq!(conn.streams().open(Dir::Bi), None);
        assert_eq!(conn.streams().open(Dir::Uni), None);
        assert_eq!(conn.stats().frame_rx.stream, 1);
        assert!(!conn.is_closed());
    }
}

#[test]
fn client_waits_for_an_independent_stream_grant() {
    let mut f = Fixture::new(transport(|_| {}), transport(|_| {}));
    let mut c = f.control(Role::Client, DEFAULT_TIMEOUT);
    let mut s = f.control(Role::Server, DEFAULT_TIMEOUT);
    let net = &mut f.a.net;
    let blocked_until = net.elapsed() + Duration::from_secs(1);
    let mut ready = (None, None);
    let mut step = |n: &mut Network| {
        let now = n.elapsed();
        ready.0 = c.poll(n.client.conn(), now).unwrap();
        ready.1 = s.poll(n.server.conn(), now).unwrap();
        ready.0.is_some() && ready.1.is_some()
    };
    // No slot is a blocked local operation, not an error.
    assert_eq!(net.run(Some(blocked_until), &mut step), Err(Stop::Deadline));
    assert_eq!(net.client.conn().stats().frame_tx.stream, 0);
    net.server
        .conn()
        .set_max_concurrent_streams(Dir::Bi, VarInt::from_u32(1));
    net.run(None, step).unwrap();
    assert_eq!(ready.0, ready.1);
}

#[test]
fn tiny_windows_split_records_without_changing_the_result() {
    let window = |n: u32, streams: u32| {
        transport(|t| {
            t.stream_receive_window(VarInt::from_u32(n))
                .max_concurrent_bidi_streams(VarInt::from_u32(streams));
        })
    };
    for n in [1, 3, 5] {
        let mut f = Fixture::new(window(n, 0), window(n, 1));
        let (c, s) = f.both();
        assert_eq!(c, s);
        assert_eq!((&c.client[..], &c.server[..]), (V_C, V_S));
        let frames = f.a.net.server.conn().stats().frame_rx.stream;
        assert!(frames as usize > V_C.len() / n as usize, "{frames}");
    }
}

#[test]
fn bytes_after_the_identification_are_kept_and_not_processed() {
    let mut f = default();
    let mut s = f.control(Role::Server, DEFAULT_TIMEOUT);
    let net = &mut f.a.net;
    net.client.conn().streams().open(Dir::Bi).unwrap();
    let request = b"\0\0\0\x11\x05\0\0\0\x0cssh-userauth";
    send(net, &[&record(V_C)[..], request].concat());
    net.run(None, |n| {
        let now = n.elapsed();
        s.poll(n.server.conn(), now).unwrap().is_some()
    })
    .unwrap();
    assert_eq!(s.exchange().suffix(), request);
    net.wait(Duration::from_millis(200)).unwrap();
    let mut answer = Vec::new();
    read(net.client.conn(), zero(), 4_096, &mut answer);
    assert_eq!(answer, record(V_S), "only V_S, no acceptance");
}

#[test]
fn suffix_capacity_boundary_preserves_fin_or_extra_bytes_and_surfaces_reset() {
    // 1. One byte below MAX_SUFFIX + FIN: room() > 0 sees FIN immediately.
    let short_suffix: Vec<u8> = (0..MAX_SUFFIX - 1).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        default().refuse(|n| {
            send(n, &[&record(V_C)[..], &short_suffix].concat());
            n.client.conn().send_stream(zero()).finish().unwrap();
        }),
        Failure::Finished
    );

    // 2. Exact MAX_SUFFIX + FIN: read fills its allowance and returns Open; at
    // zero room Control stops reading and reaches readiness without waiting,
    // preserving the ordered FIN on stream 0 immediately behind suffix().
    let full_suffix: Vec<u8> = (0..MAX_SUFFIX).map(|i| (i % 251) as u8).collect();
    {
        let mut f = default();
        let mut s = f.control(Role::Server, DEFAULT_TIMEOUT);
        let net = &mut f.a.net;
        net.client.conn().streams().open(Dir::Bi).unwrap();
        send(net, &[&record(V_C)[..], &full_suffix].concat());
        net.client.conn().send_stream(zero()).finish().unwrap();
        let mut ready = None;
        net.run(None, |n| {
            let now = n.elapsed();
            ready = s.poll(n.server.conn(), now).unwrap();
            ready.is_some()
        })
        .unwrap();
        assert_eq!(ready.unwrap().client, V_C);
        assert_eq!(s.exchange().room(), 0);
        assert_eq!(s.exchange().suffix(), &full_suffix[..]);
        // At handoff, the next read on stream 0 observes the preserved FIN with
        // zero additional bytes.
        let mut tail = Vec::new();
        assert_eq!(
            read(net.server.conn(), zero(), 64, &mut tail),
            ReadEnd::Finished
        );
        assert!(tail.is_empty());
    }

    // 3. More data past MAX_SUFFIX and no FIN: readiness is declared
    // immediately with a 512-byte uninterpreted suffix, and the remaining
    // ordered bytes stay unread on stream 0 for the post-handoff consumer.
    {
        let extra: Vec<u8> = (0..88).map(|i| 0x80 | i as u8).collect();
        let mut f = default();
        let mut s = f.control(Role::Server, DEFAULT_TIMEOUT);
        let net = &mut f.a.net;
        net.client.conn().streams().open(Dir::Bi).unwrap();
        send(net, &[&record(V_C)[..], &full_suffix, &extra].concat());
        let mut ready = None;
        net.run(None, |n| {
            let now = n.elapsed();
            ready = s.poll(n.server.conn(), now).unwrap();
            ready.is_some()
        })
        .unwrap();
        assert_eq!(ready.unwrap().client, V_C);
        assert_eq!(s.exchange().room(), 0);
        assert_eq!(s.exchange().suffix(), &full_suffix[..]);
        let mut tail = Vec::new();
        assert_eq!(
            read(net.server.conn(), zero(), 256, &mut tail),
            ReadEnd::Open
        );
        assert_eq!(tail, extra);
    }

    // 4. Abortive RESET_STREAM after filling MAX_SUFFIX (while server output is
    // blocked so bootstrap is still live at room() == 0) is surfaced as Reset.
    {
        let client_tiny = transport(|t| {
            t.stream_receive_window(VarInt::from_u32(4));
        });
        let mut f = Fixture::new(client_tiny, one_stream());
        let mut s = f.control(Role::Server, DEFAULT_TIMEOUT);
        let net = &mut f.a.net;
        net.client.conn().streams().open(Dir::Bi).unwrap();
        send(net, &[&record(V_C)[..], &full_suffix].concat());
        net.run(None, |n| {
            let now = n.elapsed();
            assert_eq!(s.poll(n.server.conn(), now), Ok(None));
            s.exchange().room() == 0
        })
        .unwrap();
        assert_eq!(s.exchange().suffix().len(), MAX_SUFFIX);
        net.client
            .conn()
            .send_stream(zero())
            .reset(9u32.into())
            .unwrap();
        let mut failure = None;
        net.run(None, |n| {
            let now = n.elapsed();
            failure = s.poll(n.server.conn(), now).err();
            failure.is_some()
        })
        .unwrap();
        assert_eq!(failure, Some(Failure::Reset));
        assert!(s.exchange().suffix().is_empty());
    }
}

#[test]
fn malformed_input_closes_with_the_proposed_code() {
    for (input, expected) in [
        (0u32.to_be_bytes().to_vec(), Failure::Length),
        (254u32.to_be_bytes().to_vec(), Failure::Length),
        (record(b"SSH-1.99-old"), Failure::Version),
        (record(b"SSH-2.0-x\r\n"), Failure::Syntax),
        (record(b"SSH-2.0-x\0"), Failure::Syntax),
    ] {
        assert_eq!(default().refuse(|n| send(n, &input)), expected);
    }
}

#[test]
fn ending_control_in_any_way_is_terminal() {
    let finish = |bytes: Vec<u8>| {
        move |n: &mut Network| {
            send(n, &bytes);
            n.client.conn().send_stream(zero()).finish().unwrap();
        }
    };
    let half = record(V_C)[..9].to_vec();
    assert_eq!(default().refuse(finish(half)), Failure::Truncated);
    assert_eq!(default().refuse(finish(record(V_C))), Failure::Finished);
    assert_eq!(
        default().refuse(|n| {
            send(n, &record(V_C)[..9]);
            n.client
                .conn()
                .send_stream(zero())
                .reset(7u32.into())
                .unwrap();
        }),
        Failure::Reset
    );
    assert_eq!(
        default().refuse(|n| {
            send(n, &record(V_C)[..9]);
            n.client
                .conn()
                .recv_stream(zero())
                .stop(7u32.into())
                .unwrap();
        }),
        Failure::Stopped
    );
}

#[test]
fn only_stream_zero_is_admitted_whatever_the_credit() {
    let generous = || {
        transport(|t| {
            t.max_concurrent_bidi_streams(VarInt::from_u32(4))
                .max_concurrent_uni_streams(VarInt::from_u32(4));
        })
    };
    for dir in [Dir::Bi, Dir::Uni] {
        let f = Fixture::new(transport(|_| {}), generous());
        let failure = f.refuse(|n| {
            let other = n.client.conn().streams().open(dir).unwrap();
            assert_ne!(other, zero());
            n.client.conn().send_stream(other).write(b"x").unwrap();
        });
        assert_eq!(failure, Failure::WrongStream, "{dir}");
    }
}

#[test]
fn trickling_cannot_extend_the_deadline() {
    let mut f = default();
    let mut s = f.control(Role::Server, DEFAULT_TIMEOUT);
    let deadline = s.exchange().deadline();
    let net = &mut f.a.net;
    net.client.conn().streams().open(Dir::Bi).unwrap();
    let mut failure = None;
    for b in record(V_C) {
        send(net, &[b]);
        let end = (net.elapsed() + Duration::from_millis(700)).min(deadline);
        let r = net.run(Some(end), |n| {
            let now = n.elapsed();
            failure = s.poll(n.server.conn(), now).err();
            failure.is_some()
        });
        if r.is_ok() {
            break;
        }
        assert_eq!(r, Err(Stop::Deadline));
    }
    assert_eq!(failure, Some(Failure::Deadline));
    assert_eq!(net.elapsed(), deadline);
    // The peer was still sending; QUIC's idle timer would not have fired.
    assert!(!net.server.conn().is_closed());
}

#[test]
fn a_stalled_write_ends_at_the_local_deadline() {
    // The server grants a slot and 16 bytes, then never reads.
    let server = transport(|t| {
        t.max_concurrent_bidi_streams(VarInt::from_u32(1))
            .stream_receive_window(VarInt::from_u32(16));
    });
    let mut f = Fixture::new(transport(|_| {}), server);
    let timeout = Duration::from_secs(2);
    let mut c = f.control(Role::Client, timeout);
    let deadline = c.exchange().deadline();
    let mut failure = None;
    f.a.net
        .run(Some(deadline), |n| {
            let now = n.elapsed();
            failure = c.poll(n.client.conn(), now).err();
            failure.is_some()
        })
        .unwrap();
    assert_eq!(failure, Some(Failure::Deadline));
    assert_eq!(f.a.net.elapsed(), deadline);
}

#[test]
fn connection_loss_ends_the_exchange() {
    let mut f = default();
    let mut s = f.control(Role::Server, DEFAULT_TIMEOUT);
    let net = &mut f.a.net;
    let now = net.now();
    net.client.conn().close(now, 0u32.into(), (&b""[..]).into());
    net.wait(Duration::from_millis(100)).unwrap();
    let now = net.elapsed();
    assert_eq!(s.poll(net.server.conn(), now), Err(Failure::Lost));
}
