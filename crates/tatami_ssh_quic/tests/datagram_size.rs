//! Round 16 feasibility model only. No DATAGRAM negotiation, queue or I/O.

#![cfg(feature = "quinn-backend")]

use tatami_ssh_quic::diag::quinn_proto::SendDatagramError;
use tatami_ssh_quic::wire::channel::ChannelData;

#[derive(Clone, Copy)]
struct Target {
    recipient: u32,
    authorized: bool,
    maximum: u32,
    // Data field only, not max_datagram_frame_size or the UDP payload ceiling.
    usable: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Unauthorized,
    Stale,
    Unsupported,
    TooLarge,
    Blocked,
}

fn check(target: Target, msg: ChannelData<'_>) -> Result<(), Refusal> {
    if !target.authorized {
        return Err(Refusal::Unauthorized);
    }
    if target.recipient != msg.recipient_channel {
        return Err(Refusal::Stale);
    }
    let d = target.usable.ok_or(Refusal::Unsupported)?;
    let room = d.checked_sub(9).ok_or(Refusal::TooLarge)?;
    let n = u32::try_from(msg.data.len()).map_err(|_| Refusal::TooLarge)?;
    if msg.data.len() > room || n > target.maximum {
        return Err(Refusal::TooLarge);
    }
    Ok(())
}

fn send(
    target: Target,
    msg: ChannelData<'_>,
    backend: impl FnOnce(&[u8]) -> Result<(), SendDatagramError>,
) -> Result<(), Refusal> {
    check(target, msg)?;
    let mut bytes = vec![0; 9 + msg.data.len()];
    assert_eq!(msg.encode(&mut bytes).unwrap(), bytes.len());
    backend(&bytes).map_err(|e| match e {
        SendDatagramError::TooLarge => Refusal::TooLarge,
        SendDatagramError::Blocked(_) => Refusal::Blocked,
        SendDatagramError::Disabled | SendDatagramError::UnsupportedByPeer => Refusal::Unsupported,
    })
}

#[test]
fn one_whole_data_message_including_an_empty_datagram() {
    for (usable, maximum, n, result) in [
        (None, 1, 0, Err(Refusal::Unsupported)),
        (Some(8), 1, 0, Err(Refusal::TooLarge)),
        (Some(9), 0, 0, Ok(())),
        (Some(9), 1, 1, Err(Refusal::TooLarge)),
        (Some(10), 1, 1, Ok(())),
        (Some(10), 2, 2, Err(Refusal::TooLarge)),
        (Some(1200), 32768, 1191, Ok(())),
        (Some(1200), 32768, 1192, Err(Refusal::TooLarge)),
        (Some(1200), 20, 20, Ok(())),
        (Some(1200), 20, 21, Err(Refusal::TooLarge)),
    ] {
        let target = Target {
            recipient: 7,
            authorized: true,
            maximum,
            usable,
        };
        let msg = ChannelData {
            recipient_channel: 7,
            data: &vec![0xa5; n],
        };
        let mut called = false;
        assert_eq!(
            send(target, msg, |bytes| {
                called = true;
                assert_eq!(bytes.len(), 9 + n);
                assert_eq!(ChannelData::decode(bytes).unwrap(), msg);
                Ok(())
            }),
            result
        );
        assert_eq!(called, result.is_ok());
    }
}

#[test]
fn recheck_queued_message_and_surface_backend_refusal() {
    let original = Target {
        recipient: 7,
        authorized: true,
        maximum: 32768,
        usable: Some(1300),
    };
    let queued = ChannelData {
        recipient_channel: 7,
        data: &[42; 1291],
    };
    check(original, queued).unwrap();
    for (now, error) in [
        (
            Target {
                usable: Some(1200),
                ..original
            },
            Refusal::TooLarge,
        ),
        (
            Target {
                recipient: 8,
                ..original
            },
            Refusal::Stale,
        ),
        (
            Target {
                authorized: false,
                ..original
            },
            Refusal::Unauthorized,
        ),
    ] {
        assert_eq!(send(now, queued, |_| panic!("must not submit")), Err(error));
    }
    assert_eq!(
        send(original, queued, |bytes| {
            assert_eq!(ChannelData::decode(bytes).unwrap(), queued);
            Err(SendDatagramError::TooLarge)
        }),
        Err(Refusal::TooLarge)
    );
}
