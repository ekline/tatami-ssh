#!/usr/bin/env python3
"""Deterministic seed generator for fuzz/protocol/fuzz_targets/channel_session.rs."""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent / "channel_session"


def u8(x: int) -> bytes:
    return bytes([x & 0xFF])


def u32be(x: int) -> bytes:
    return (x & 0xFFFFFFFF).to_bytes(4, "big")


def write(name: str, data: bytes) -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    (ROOT / name).write_bytes(data)


def main() -> None:
    # Mode A (b0 < 0x80): header [b0, b1, b2], then ops (op % 23).
    hdr_a = u8(0x25) + u8(0x48) + u8(0x29)

    # 1. Open -> peer confirm -> exec -> success -> data + stderr -> read -> exit-status -> eof -> close
    write(
        "open_confirm_data_stderr_exit_eof_close",
        hdr_a
        + (u8(0) + u8(0x04) + u8(7))  # Open session, cap credit
        + u8(22)  # Drain outgoing
        + (u8(13) + u8(0x41) + u8(0) + u8(3) + u8(5))  # PeerConfirm rc=0, sc=3
        + (u8(7) + u8(0) + u8(1) + u8(8))  # send_exec want_reply=true
        + u8(22)
        + (u8(18) + u8(0) + u8(0))  # PeerSuccess rc=0
        + (u8(15) + u8(0x00) + u8(0) + u8(6))  # PeerData 6 bytes
        + (u8(15) + u8(0x80) + u8(0) + u8(5))  # PeerExtendedData stderr 5 bytes
        + (u8(5) + u8(0) + u8(4))  # read_chunk 4
        + (u8(5) + u8(0) + u8(16))  # read_chunk 16
        + (u8(17) + u8(0x04) + u8(0) + u32be(23))  # Peer exit-status 23
        + (u8(16) + u8(0) + u8(0))  # PeerEof
        + (u8(11) + u8(0))  # send_eof
        + (u8(16) + u8(1) + u8(0))  # PeerClose -> reciprocal Close & retire
        + u8(22),
    )

    # 2. Late-confirmed cancelled open auto-closes without exposing usable handle.
    write(
        "late_confirmed_cancelled_open_auto_closes",
        hdr_a
        + (u8(0) + u8(0x04) + u8(4))  # Open local 0
        + u8(21)  # PopOne
        + (u8(1) + u8(0))  # Cancel handle 0 -> tombstoned
        + (u8(13) + u8(0x41) + u8(0) + u8(9) + u8(4))  # PeerConfirm cancelled local 0, peer 9
        + (u8(15) + u8(0x00) + u8(0) + u8(3))  # In-flight peer data absorbed within window
        + (u8(16) + u8(1) + u8(0))  # Peer reciprocal close retires closing_late
        + u8(22),
    )

    # 3. Empty DATA("") flood + window overflow rejected cleanly.
    write(
        "empty_data_flood_and_window_overflow",
        (u8(0x11) + u8(0x01) + u8(0x11))
        + (u8(0) + u8(0x04) + u8(3))
        + (u8(13) + u8(0x41) + u8(0) + u8(1) + u8(3))
        + (u8(15) + u8(0x40) + u8(0)) * 6  # Empty DATA("") messages hit queue message cap
        + (u8(14) + u8(0x04) + u8(0))  # WindowAdjust u32::MAX overflow
        + u8(22),
    )

    # 4. Incoming exec + pipelined unknown request preserve FIFO reply order.
    write(
        "fifo_requests_exec_and_unsupported_pipelined",
        hdr_a
        + (u8(13) + u8(0x40) + u8(2) + u8(4))  # PeerOpen session peer_number=2
        + (u8(2) + u8(0) + u8(0x01) + u8(5))  # Accept
        + (u8(17) + u8(0x10) + u8(0))  # Peer exec want_reply=true
        + (u8(17) + u8(0x1C) + u8(0) + b"opaque")  # Peer unknown want_reply=true behind exec
        + (u8(17) + u8(0x0C) + u8(0) + b"noreply")  # Peer unknown want_reply=false
        + (u8(9) + u8(0) + u8(1))  # accept_exec -> flushes SUCCESS then FAILURE in FIFO
        + (u8(17) + u8(0x10) + u8(0))  # Second peer exec auto-refused!
        + u8(22),
    )

    # 5. Peer-first close with unread data, plus crossed close with outstanding request.
    write(
        "peer_first_close_unread_and_crossed_close",
        hdr_a
        + (u8(0) + u8(0x04) + u8(5))
        + (u8(0) + u8(0x04) + u8(5))
        + (u8(13) + u8(0x41) + u8(0) + u8(10) + u8(5))
        + (u8(13) + u8(0x41) + u8(1) + u8(11) + u8(5))
        + (u8(15) + u8(0x00) + u8(0) + u8(6))  # Data on ch 0
        + (u8(16) + u8(1) + u8(0))  # PeerClose on ch 0 without EOF while data buffered!
        + (u8(5) + u8(0) + u8(16))  # Drain buffered data -> retires ch 0
        + (u8(8) + u8(1) + u8(1))  # Outgoing custom request want_reply=true on ch 1
        + (u8(12) + u8(1))  # Local close on ch 1
        + (u8(16) + u8(1) + u8(1))  # Crossed PeerClose on ch 1
        + u8(22),
    )

    # 6. Transport loss mid-transfer & raw mutated payloads.
    write(
        "transport_lost_and_raw_payloads",
        hdr_a
        + (u8(0) + u8(0x04) + u8(4))
        + (u8(13) + u8(0x41) + u8(0) + u8(2) + u8(4))
        + (u8(4) + u8(0) + u8(0) + u8(10))
        + (u8(19) + u8(6) + b"\x62\x00\x00\x00\x00\xff")
        + (u8(19) + u8(5) + b"\x5e\x00\x00\x00\x09")
        + u8(20),
    )

    # Mode B (b0 >= 0x80): two-peer wired conservation under asymmetric limits.
    hdr_b = u8(0xA6) + u8(0x53) + u8(0x2A)

    # 7. Two channels: channel 0 stalls while channel 1 transfers & closes, then channel 0 resumes.
    write(
        "two_peer_stalled_channel_and_resumption",
        hdr_b
        + (u8(0) + u8(0) + u8(12) + u8(6) + u8(14) + u8(7) + u8(0))  # Open pair 0
        + (u8(0) + u8(1) + u8(16) + u8(8) + u8(16) + u8(8) + u8(0))  # Open pair 1 (B->A)
        + (u8(6) + u8(0) + u8(1) + u8(0))  # Exec on pair 0
        + (u8(7) + u8(1) + u8(0))  # Accept exec
        + (u8(1) + u8(0) + u8(0) + u8(20) + u8(0))  # Fill pair 0 A->B
        + (u8(1) + u8(0) + u8(1) + u8(12) + u8(0))  # Stderr on pair 0
        + (u8(2) + u8(1) + u8(0) + u8(18) + u8(0))  # Pair 1 B->A data while pair 0 stalled
        + (u8(4) + u8(1) + u8(10) + u8(0))  # Read pair 1
        + (u8(4) + u8(1) + u8(10) + u8(0))
        + (u8(3) + u8(0) + u8(5) + u8(0)) * 5  # Fragmented reads resume pair 0
        + (u8(8) + u8(0) + u8(19) + u8(0))  # Nonzero exit-status 19
        + (u8(9) + u8(0) + u8(0) + u8(0))  # EOF A->B
        + (u8(9) + u8(0) + u8(1) + u8(0))  # EOF B->A
        + (u8(10) + u8(0) + u8(1) + u8(0)),  # Close B->A
    )

    # 8. Two-peer discard_data, refused exec and crossed closes.
    write(
        "two_peer_discard_refused_exec_and_crossed_close",
        (u8(0x95) + u8(0x2C) + u8(0x13))
        + (u8(0) + u8(0) + u8(10) + u8(4) + u8(10) + u8(4) + u8(0))
        + (u8(6) + u8(0) + u8(1) + u8(0))
        + (u8(7) + u8(0) + u8(0))  # Refuse exec
        + (u8(1) + u8(0) + u8(0) + u8(10) + u8(0))
        + (u8(5) + u8(0) + u8(4) + u8(0) + u8(0))  # Discard 4 bytes on B -> grants WINDOW_ADJUST
        + (u8(1) + u8(0) + u8(1) + u8(6) + u8(0))
        + (u8(10) + u8(0) + u8(0) + u8(1))  # Local close A without immediate pump
        + (u8(10) + u8(0) + u8(1) + u8(0)),  # Crossed close B + pump
    )

    # 9. One admission slot, one tombstone. Selector 0x61 uses a local
    # recipient index and a small explicit peer number (0x61 % 3 == 1).
    write(
        "late_confirmation_after_slot_reuse",
        bytes([0, 15, 1, 0, 6, 3, 21, 1, 0, 0, 6, 3, 21])
        + bytes([13, 0x61, 0, 3, 3, 22])
        + bytes([16, 3]) + u32be(0),
    )

    # Tight mode: two receive entries, two event slots. A trailing 2
    # pumps the wire but delays event harvesting; 1 stalls the writer.
    tight = bytes([0xE6, 0, 1])
    pair = bytes([0, 0, 7, 7, 7, 7, 0])
    normal = bytes([1, 0, 0, 0, 0])
    stderr = bytes([1, 0, 1, 0, 0])
    read_one = bytes([3, 0, 0, 0])
    write("alternating_stream_retry", tight + pair + normal + stderr + normal + read_one)
    write(
        "competing_channel_retry",
        tight + pair * 2 + normal + stderr + bytes([1, 1, 0, 0, 0]) + read_one,
    )
    write(
        "stalled_event_consumer_and_writer",
        tight + pair + bytes([1, 0, 0, 0, 2]) + bytes([3, 0, 0, 2])
        + bytes([1, 0, 1, 0, 2]) + bytes([3, 0, 0, 2])
        + bytes([1, 0, 0, 0, 2]) + bytes([11, 1, 11, 0]),
    )


if __name__ == "__main__":
    main()
    print(f"wrote {len(list(ROOT.iterdir()))} channel_session seeds")
