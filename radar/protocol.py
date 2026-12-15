"""HLK-LD2420 (24 GHz) UART protocol: frame building and parsing.

Pure Python and dependency-free, so the whole protocol layer is unit-testable
without the sensor attached.

Frame layouts, little-endian (verified against the ESPHome ``ld2420``
component, which is the reference implementation used in production):

    command / reply
        FD FC FB FA | length u16 | command u16 | data... | 04 03 02 01
        ``length`` counts the command word plus data, i.e. ``len(data) + 2``.

    energy report (16 gates, 45 bytes total)
        F1 F2 F3 F4 | length u16 | presence u8 | distance u16
                    | 16 x u16 gate energy | F8 F7 F6 F5
        ``length`` is 35 for a full report (1 + 2 + 16 * 2).

Notes:
    * ``presence`` is exposed raw. Firmware revisions differ in whether it is a
      boolean or a bit field, so :class:`EnergyFrame.present` treats any
      non-zero value as presence and the raw byte stays available.
    * Debug output mode uses a different framing and is deliberately not parsed;
      the module must stay in simple or energy mode.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

FRAME_HEADER = b"\xfd\xfc\xfb\xfa"
FRAME_FOOTER = b"\x04\x03\x02\x01"

ENERGY_HEADER = b"\xf1\xf2\xf3\xf4"
ENERGY_FOOTER = b"\xf8\xf7\xf6\xf5"
ENERGY_PAYLOAD_LENGTH = 35
ENERGY_FRAME_SIZE = 4 + 2 + ENERGY_PAYLOAD_LENGTH + 4  # 45 bytes

GATE_COUNT = 16
GATE_SPACING_CM = 70  # distance resolution of the LD2420, per the datasheet

# --- command words -----------------------------------------------------------
CMD_ENABLE_CONFIG = 0x00FF
CMD_DISABLE_CONFIG = 0x00FE
CMD_READ_FIRMWARE = 0x0000
CMD_RESTART = 0x0068
CMD_WRITE_GATE_PARAM = 0x0007
CMD_READ_GATE_PARAM = 0x0008
CMD_WRITE_SYSTEM_PARAM = 0x0012

# --- registers written through CMD_WRITE_GATE_PARAM --------------------------
REG_MIN_GATE = 0x0000
REG_MAX_GATE = 0x0001
REG_TIMEOUT = 0x0004
REG_MOVE_THRESHOLD_BASE = 0x0010
REG_STILL_THRESHOLD_BASE = 0x0020

# --- values for the system-mode register (CMD_WRITE_SYSTEM_PARAM) ------------
SYSTEM_MODE_DEBUG = 0x0000
SYSTEM_MODE_ENERGY = 0x0004
SYSTEM_MODE_SIMPLE = 0x0064

MAX_COMMAND_DATA = 0x64  # the module rejects longer writes


@dataclass(frozen=True)
class AckReply:
    """Reply to a command frame."""

    command: int
    status: int
    error: int
    data: bytes

    @property
    def ok(self) -> bool:
        return self.error == 0


@dataclass(frozen=True)
class EnergyFrame:
    """One 16-gate energy report."""

    presence_raw: int
    distance_cm: int
    gates: tuple[int, ...]

    @property
    def present(self) -> bool:
        return self.presence_raw != 0


# ---------------------------------------------------------------------------
# building
# ---------------------------------------------------------------------------
def build_command(command: int, data: bytes = b"") -> bytes:
    """Wrap ``command`` and ``data`` in an LD2420 command frame."""
    if not 0 <= command <= 0xFFFF:
        raise ValueError(f"command out of range: {command!r}")
    if len(data) > MAX_COMMAND_DATA:
        raise ValueError(f"command data too long: {len(data)} bytes")
    payload = struct.pack("<H", command) + data
    return FRAME_HEADER + struct.pack("<H", len(payload)) + payload + FRAME_FOOTER


def enable_config(protocol_version: int = 2) -> bytes:
    """Enter configuration mode (required before any write)."""
    return build_command(CMD_ENABLE_CONFIG, struct.pack("<H", protocol_version))


def disable_config() -> bytes:
    """Leave configuration mode; the module persists pending writes."""
    return build_command(CMD_DISABLE_CONFIG)


def read_firmware_version() -> bytes:
    return build_command(CMD_READ_FIRMWARE)


def restart() -> bytes:
    """Restart the module (no reply)."""
    return build_command(CMD_RESTART)


def set_system_mode(mode: int) -> bytes:
    """Select the reporting mode: simple (0x64), energy (0x04) or debug (0x00)."""
    return build_command(CMD_WRITE_SYSTEM_PARAM, struct.pack("<HHH", 0x0000, mode, 0x0000))


def set_gate_limits(min_gate: int, max_gate: int, timeout_s: int) -> bytes:
    """Set the active gate window and the presence hold time.

    ``min_gate``/``max_gate`` are gate indices 0..15 (each gate is
    :data:`GATE_SPACING_CM` wide). ``timeout_s`` is how long the module keeps
    reporting presence after the target disappears.
    """
    if not 0 <= min_gate <= max_gate < GATE_COUNT:
        raise ValueError(f"invalid gate window: {min_gate}..{max_gate}")
    if not 0 <= timeout_s <= 0xFFFFFFFF:
        raise ValueError(f"timeout out of range: {timeout_s!r}")
    data = struct.pack(
        "<HIHIHI",
        REG_MIN_GATE,
        min_gate,
        REG_MAX_GATE,
        max_gate,
        REG_TIMEOUT,
        timeout_s,
    )
    return build_command(CMD_WRITE_GATE_PARAM, data)


def set_gate_threshold(gate: int, move: int, still: int) -> bytes:
    """Set the moving and stationary energy thresholds for one gate."""
    if not 0 <= gate < GATE_COUNT:
        raise ValueError(f"gate out of range: {gate!r}")
    for name, value in (("move", move), ("still", still)):
        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(f"{name} threshold out of range: {value!r}")
    data = struct.pack(
        "<HIHI",
        REG_MOVE_THRESHOLD_BASE + gate,
        move,
        REG_STILL_THRESHOLD_BASE + gate,
        still,
    )
    return build_command(CMD_WRITE_GATE_PARAM, data)


# ---------------------------------------------------------------------------
# parsing
# ---------------------------------------------------------------------------
def parse_ack(raw: bytes) -> AckReply:
    """Parse a command reply frame.

    Reply layout: header(4) length(2) command(1) status(1) error(2) data...
    footer(4). Only the command's low byte is echoed back, so ``command`` here
    is 0..255; every LD2420 command word fits in that range. The counted
    ``length`` covers command, status, error word and data — a minimal
    "disable config" reply therefore has ``length`` 4.

    Example, from the vendor protocol notes::

        FD FC FB FA 06 00 FF 01 00 00 02 00 04 03 02 01
        -> command 0xFF, status 1, error 0, data 02 00
    """
    if len(raw) < 14 or not raw.startswith(FRAME_HEADER) or not raw.endswith(FRAME_FOOTER):
        raise ValueError(f"not a command reply frame: {raw.hex(' ')}")
    length = int.from_bytes(raw[4:6], "little")
    if length < 4 or length + 10 != len(raw):
        raise ValueError(f"length mismatch: field={length} actual={len(raw)}")
    return AckReply(
        command=raw[6],
        status=raw[7],
        error=int.from_bytes(raw[8:10], "little"),
        data=raw[10:-4],
    )


def parse_energy_frame(raw: bytes) -> EnergyFrame:
    """Parse a full 16-gate energy report."""
    if len(raw) != ENERGY_FRAME_SIZE:
        raise ValueError(f"expected {ENERGY_FRAME_SIZE} bytes, got {len(raw)}")
    if not raw.startswith(ENERGY_HEADER) or not raw.endswith(ENERGY_FOOTER):
        raise ValueError(f"bad energy frame delimiters: {raw[:4].hex(' ')} .. {raw[-4:].hex(' ')}")
    if int.from_bytes(raw[4:6], "little") != ENERGY_PAYLOAD_LENGTH:
        raise ValueError("unexpected energy payload length")
    distance_cm = int.from_bytes(raw[7:9], "little")
    gates = struct.unpack_from("<16H", raw, 9)
    return EnergyFrame(presence_raw=raw[6], distance_cm=distance_cm, gates=gates)


def parse_simple_report(line: str) -> tuple[bool, int | None]:
    """Parse a simple-mode text report, e.g. ``ON 123`` or ``OFF``.

    Only firmware older than v1.5.4 uses this mode; it is supported so an
    unconfigured module still produces readings.
    """
    text = line.strip().upper()
    present = "ON" in text
    digits = ""
    for char in text:
        if char.isdigit():
            digits += char
        elif digits:
            break
    distance = int(digits) if digits else None
    return present, distance


class FrameBuffer:
    """Reassemble LD2420 frames from an arbitrary byte stream.

    Serial reads return arbitrary chunk boundaries, and a bad byte shifts the
    stream out of sync. The buffer scans for known headers, validates the
    footer, and drops a single byte on failure so resynchronisation is possible
    without throwing away a good frame that follows.
    """

    def __init__(self, max_size: int = 4096) -> None:
        self._buffer = bytearray()
        self._max_size = max_size
        self.dropped_bytes = 0

    @property
    def pending(self) -> int:
        """Number of buffered bytes that do not yet form a complete frame."""
        return len(self._buffer)

    def feed(self, chunk: bytes) -> list[bytes]:
        """Add ``chunk`` and return every complete frame now available."""
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError("chunk must be bytes-like")
        self._buffer.extend(chunk)
        frames: list[bytes] = []

        while True:
            start = self._find_header()
            if start is None:
                # Keep a tail shorter than the longest header so a split header
                # can still be recognised on the next feed.
                excess = len(self._buffer) - (len(FRAME_HEADER) - 1)
                if excess > 0:
                    self._discard(excess)
                break
            if start > 0:
                self._discard(start)

            if self._buffer.startswith(ENERGY_HEADER):
                if len(self._buffer) < ENERGY_FRAME_SIZE:
                    break
                candidate = bytes(self._buffer[:ENERGY_FRAME_SIZE])
                if candidate[-4:] != ENERGY_FOOTER:
                    self._discard(1)
                    continue
                frames.append(candidate)
                del self._buffer[:ENERGY_FRAME_SIZE]
                continue

            if len(self._buffer) < 6:
                break
            length = int.from_bytes(self._buffer[4:6], "little")
            total = 10 + length
            if length < 2 or length > MAX_COMMAND_DATA + 2 or total > self._max_size:
                self._discard(1)
                continue
            if len(self._buffer) < total:
                break
            candidate = bytes(self._buffer[:total])
            if candidate[-4:] != FRAME_FOOTER:
                self._discard(1)
                continue
            frames.append(candidate)
            del self._buffer[:total]

        return frames

    def _find_header(self) -> int | None:
        positions = [
            (self._buffer.find(header), header)
            for header in (FRAME_HEADER, ENERGY_HEADER)
        ]
        positions = [(index, header) for index, header in positions if index >= 0]
        if not positions:
            return None
        return min(positions)[0]

    def _discard(self, count: int) -> None:
        """Drop bytes that cannot start a frame and count them as lost."""
        del self._buffer[:count]
        self.dropped_bytes += count
