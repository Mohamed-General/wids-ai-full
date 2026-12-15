"""Protocol tests for the LD2420 frame layer.

Test vectors come from the vendor protocol notes as transcribed in the ESPHome
``ld2420`` component, so a passing test means byte-exact compatibility with a
known-good implementation.
"""

from __future__ import annotations

import struct

import pytest

from radar.protocol import (
    CMD_DISABLE_CONFIG,
    CMD_ENABLE_CONFIG,
    CMD_READ_FIRMWARE,
    CMD_WRITE_GATE_PARAM,
    ENERGY_FOOTER,
    ENERGY_FRAME_SIZE,
    ENERGY_HEADER,
    SYSTEM_MODE_ENERGY,
    SYSTEM_MODE_SIMPLE,
    FrameBuffer,
    build_command,
    disable_config,
    enable_config,
    parse_ack,
    parse_energy_frame,
    parse_simple_report,
    read_firmware_version,
    set_gate_limits,
    set_gate_threshold,
    set_system_mode,
)


def make_energy_frame(
    presence: int = 1,
    distance_cm: int = 210,
    gates: tuple[int, ...] = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16),
) -> bytes:
    body = bytes([presence]) + distance_cm.to_bytes(2, "little") + struct.pack("<16H", *gates)
    assert len(body) == 35
    return ENERGY_HEADER + len(body).to_bytes(2, "little") + body + ENERGY_FOOTER


# ---------------------------------------------------------------------------
# building: byte-exact vectors
# ---------------------------------------------------------------------------
def test_disable_config_matches_vendor_vector() -> None:
    assert disable_config() == bytes.fromhex("FDFCFBFA 0200 FE00 04030201")


def test_enable_config_matches_vendor_vector() -> None:
    assert enable_config() == bytes.fromhex("FDFCFBFA 0400 FF00 0200 04030201")


def test_simple_mode_matches_vendor_vector() -> None:
    assert set_system_mode(SYSTEM_MODE_SIMPLE) == bytes.fromhex("FDFCFBFA 0800 1200 0000 6400 0000 04030201")


def test_energy_mode_replaces_the_mode_word() -> None:
    frame = set_system_mode(SYSTEM_MODE_ENERGY)
    assert frame[10:12] == struct.pack("<H", 0x0004)
    assert len(frame) == 18


def test_gate_threshold_matches_vendor_vector() -> None:
    # FD FC FB FA 0E 00 07 00 10 00 60 EA 00 00 20 00 60 EA 00 00 04 03 02 01
    assert set_gate_threshold(0, 60000, 60000) == bytes.fromhex(
        "FDFCFBFA 0E00 0700 1000 60EA0000 2000 60EA0000 04030201"
    )


def test_gate_threshold_uses_per_gate_registers() -> None:
    frame = set_gate_threshold(5, 250, 200)
    body = frame[8:-4]
    move_reg, move_value, still_reg, still_value = struct.unpack("<HIHI", body)
    assert (move_reg, move_value) == (0x0010 + 5, 250)
    assert (still_reg, still_value) == (0x0020 + 5, 200)


def test_gate_limits_encode_three_register_pairs() -> None:
    frame = set_gate_limits(min_gate=1, max_gate=12, timeout_s=120)
    assert frame[6:8] == struct.pack("<H", CMD_WRITE_GATE_PARAM)
    assert frame[4:6] == struct.pack("<H", 18 + 2)  # writes carry no error word
    assert struct.unpack("<HIHIHI", frame[8:-4]) == (0x0000, 1, 0x0001, 12, 0x0004, 120)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"min_gate": 5, "max_gate": 2, "timeout_s": 10}, "invalid gate window"),
        ({"min_gate": 0, "max_gate": 16, "timeout_s": 10}, "invalid gate window"),
        ({"min_gate": 0, "max_gate": 5, "timeout_s": -1}, "timeout out of range"),
    ],
)
def test_gate_limits_validation(kwargs: dict[str, int], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        set_gate_limits(**kwargs)


def test_build_command_rejects_out_of_range_values() -> None:
    with pytest.raises(ValueError, match="command out of range"):
        build_command(0x10000)
    with pytest.raises(ValueError, match="too long"):
        build_command(0x0001, b"\x00" * 101)


# ---------------------------------------------------------------------------
# parsing command replies
# ---------------------------------------------------------------------------
def test_parse_ack_of_enable_config_reply() -> None:
    raw = bytes.fromhex("FDFCFBFA 0600 FF 01 0000 0200 04030201")
    ack = parse_ack(raw)
    assert ack.command == CMD_ENABLE_CONFIG
    assert ack.status == 1
    assert ack.error == 0
    assert ack.ok
    assert ack.data == b"\x02\x00"


def test_parse_ack_reports_module_error() -> None:
    raw = bytes.fromhex("FDFCFBFA 0600 0700 0100 0200 04030201")
    ack = parse_ack(raw)
    assert ack.command == CMD_WRITE_GATE_PARAM
    assert ack.status == 0
    assert ack.error == 1
    assert not ack.ok
    assert ack.data == b"\x02\x00"


def test_parse_ack_rejects_truncated_or_mislabelled_frames() -> None:
    with pytest.raises(ValueError, match="not a command reply frame"):
        parse_ack(b"\xfd\xfc\xfb\xfa\x02\x00\xfe")
    with pytest.raises(ValueError, match="length mismatch"):
        parse_ack(bytes.fromhex("FDFCFBFA 0800 FE00 01 0000 04030201"))


# ---------------------------------------------------------------------------
# parsing energy reports
# ---------------------------------------------------------------------------
def test_parse_energy_frame_round_trip() -> None:
    frame = parse_energy_frame(make_energy_frame(presence=1, distance_cm=210))
    assert frame.present
    assert frame.presence_raw == 1
    assert frame.distance_cm == 210
    assert frame.gates == tuple(range(1, 17))


def test_parse_energy_frame_zero_presence_means_absent() -> None:
    assert not parse_energy_frame(make_energy_frame(presence=0, distance_cm=0, gates=(0,) * 16)).present


def test_energy_frame_size_is_45_bytes() -> None:
    assert ENERGY_FRAME_SIZE == 45
    assert len(make_energy_frame()) == 45


def test_parse_energy_frame_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="expected 45 bytes"):
        parse_energy_frame(b"\x00" * 44)
    bad = make_energy_frame()[:-4] + b"\x00\x00\x00\x00"
    with pytest.raises(ValueError, match="bad energy frame delimiters"):
        parse_energy_frame(bad)


# ---------------------------------------------------------------------------
# stream reassembly
# ---------------------------------------------------------------------------
def test_frame_buffer_splits_two_frames_in_one_chunk() -> None:
    buffer = FrameBuffer()
    frames = buffer.feed(disable_config() + enable_config())
    assert frames == [disable_config(), enable_config()]
    assert buffer.dropped_bytes == 0
    assert buffer.pending == 0


def test_frame_buffer_waits_for_complete_frames() -> None:
    buffer = FrameBuffer()
    data = make_energy_frame()
    assert buffer.feed(data[:20]) == []
    assert 0 < buffer.pending < ENERGY_FRAME_SIZE
    assert buffer.feed(data[20:]) == [data]


def test_frame_buffer_resynchronises_after_garbage() -> None:
    buffer = FrameBuffer()
    frames = buffer.feed(b"\x00\x11\x22" + make_energy_frame())
    assert len(frames) == 1
    assert buffer.dropped_bytes == 3


def test_frame_buffer_recovers_after_a_corrupt_footer() -> None:
    buffer = FrameBuffer()
    corrupt = bytearray(disable_config())
    corrupt[-1] = 0x00
    good = make_energy_frame()
    frames = buffer.feed(bytes(corrupt) + good)
    assert frames == [good]
    assert buffer.dropped_bytes > 0


def test_frame_buffer_keeps_a_partial_header_for_the_next_feed() -> None:
    buffer = FrameBuffer()
    assert buffer.feed(b"\xf1\xf2\xf3") == []
    assert buffer.pending == 3
    frame = make_energy_frame()
    assert buffer.feed(frame[3:]) == [frame]


def test_frame_buffer_rejects_non_bytes() -> None:
    with pytest.raises(TypeError):
        FrameBuffer().feed("not bytes")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# simple (legacy) mode
# ---------------------------------------------------------------------------
def test_parse_simple_report_variants() -> None:
    assert parse_simple_report("ON 123\r\n") == (True, 123)
    assert parse_simple_report("OFF") == (False, None)
    assert parse_simple_report("Range 45") == (False, 45)


# ---------------------------------------------------------------------------
# firmware read
# ---------------------------------------------------------------------------
def test_read_firmware_version_uses_the_documented_command() -> None:
    frame = read_firmware_version()
    assert frame[6:8] == struct.pack("<H", CMD_READ_FIRMWARE)
    assert frame.endswith(b"\x04\x03\x02\x01")
    assert frame[4:6] == struct.pack("<H", 2)


def test_disable_config_constant_matches_encoder() -> None:
    assert disable_config()[6:8] == struct.pack("<H", CMD_DISABLE_CONFIG)
