"""Serial layer tests against a fake port (no hardware, no pyserial needed)."""

from __future__ import annotations

import struct
import types

import pytest

from radar import serial_source
from radar.protocol import (
    CMD_DISABLE_CONFIG,
    CMD_ENABLE_CONFIG,
    CMD_READ_FIRMWARE,
    CMD_WRITE_GATE_PARAM,
    CMD_WRITE_SYSTEM_PARAM,
    ENERGY_FOOTER,
    ENERGY_HEADER,
    SYSTEM_MODE_ENERGY,
    disable_config,
    enable_config,
    read_firmware_version,
    set_gate_limits,
    set_system_mode,
)


def reply(command: int, error: int = 0, data: bytes = b"", status: int = 1) -> bytes:
    """Build a command reply exactly as the module formats it."""
    body = bytes([command, status]) + struct.pack("<H", error) + data
    return b"\xfd\xfc\xfb\xfa" + struct.pack("<H", len(body)) + body + b"\x04\x03\x02\x01"


def energy_frame(presence: int = 1, distance_cm: int = 210) -> bytes:
    body = bytes([presence]) + struct.pack("<H", distance_cm) + struct.pack("<16H", *range(16))
    return ENERGY_HEADER + struct.pack("<H", len(body)) + body + ENERGY_FOOTER


class FakeSerial:
    """Minimal pyserial stand-in that answers commands like the module does."""

    def __init__(self, port: str, baudrate: int, timeout: float = 0.1) -> None:
        self.port = port
        self.baudrate = baudrate
        self.timeout = timeout
        self.written = bytearray()
        self.pending = bytearray()
        self.closed = False

    def reset_input_buffer(self) -> None:
        self.pending.clear()

    def write(self, payload: bytes) -> int:
        self.written.extend(payload)
        command = int.from_bytes(payload[6:8], "little")
        if command == CMD_ENABLE_CONFIG:
            self.pending.extend(reply(0xFF, data=b"\x02\x00"))
        elif command == CMD_READ_FIRMWARE:
            self.pending.extend(reply(0x00, data=b"\x08\x00v1.5.4"))
        elif command == CMD_WRITE_GATE_PARAM:
            self.pending.extend(reply(0x07))
        elif command == CMD_WRITE_SYSTEM_PARAM:
            self.pending.extend(reply(0x12))
        elif command == CMD_DISABLE_CONFIG:
            self.pending.extend(reply(0xFE, status=0))
        return len(payload)

    def flush(self) -> None:
        return None

    def read(self, size: int) -> bytes:
        if not self.pending:
            return b""
        chunk = bytes(self.pending[:size])
        del self.pending[:size]
        return chunk

    def close(self) -> None:
        self.closed = True


def _fake_module(created: list[FakeSerial]) -> types.SimpleNamespace:
    def factory(port: str, baudrate: int, timeout: float = 0.1) -> FakeSerial:
        instance = FakeSerial(port, baudrate, timeout)
        created.append(instance)
        return instance

    module = types.SimpleNamespace()
    module.Serial = factory
    module.SerialException = OSError
    return module


@pytest.fixture
def source(monkeypatch: pytest.MonkeyPatch) -> serial_source.RadarSerialSource:
    created: list[FakeSerial] = []
    module = _fake_module(created)
    monkeypatch.setattr(serial_source, "_import_serial", lambda: module)
    radar = serial_source.RadarSerialSource("COM_TEST")
    radar.open()
    assert len(created) == 1
    yield radar
    radar.close()


def _port(source: serial_source.RadarSerialSource) -> FakeSerial:
    assert source._serial is not None
    return source._serial


def test_open_uses_the_radar_baud_rate(source: serial_source.RadarSerialSource) -> None:
    port = _port(source)
    assert port.baudrate == 256000
    assert port.port == "COM_TEST"


def test_configure_runs_the_vendor_sequence(source: serial_source.RadarSerialSource) -> None:
    info = source.configure(min_gate=1, max_gate=8, timeout_s=30)

    expected = b"".join(
        [
            enable_config(),
            read_firmware_version(),
            set_gate_limits(1, 8, 30),
            set_system_mode(SYSTEM_MODE_ENERGY),
            disable_config(),
        ]
    )
    assert bytes(_port(source).written) == expected
    assert info["firmware"] == "v1.5.4"
    assert info["max_gate"] == 8
    assert info["mode"] == "energy"


def test_configure_fails_loudly_when_the_module_is_silent(
    source: serial_source.RadarSerialSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(FakeSerial, "write", lambda self, payload: len(payload))
    with pytest.raises(RuntimeError, match="did not acknowledge config mode"):
        source.configure()


def test_readings_parse_energy_frames(source: serial_source.RadarSerialSource) -> None:
    port = _port(source)
    port.pending.extend(energy_frame(presence=1, distance_cm=140))

    generator = source.readings()
    reading = next(generator)
    generator.close()

    assert reading.present is True
    assert reading.distance_cm == 140
    assert reading.gates == tuple(range(16))
    assert reading.source == "serial:COM_TEST"
    assert port.closed is True


def test_readings_skip_non_energy_frames(source: serial_source.RadarSerialSource) -> None:
    _port(source).pending.extend(reply(0x07) + energy_frame(presence=0, distance_cm=0))

    generator = source.readings()
    reading = next(generator)
    generator.close()

    assert reading.present is False
    assert reading.distance_cm == 0


def test_missing_pyserial_raises_a_readable_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> object:
        raise RuntimeError(serial_source._MISSING_PYSERIAL)

    monkeypatch.setattr(serial_source, "_import_serial", boom)
    with pytest.raises(RuntimeError, match="pyserial is required"):
        next(serial_source.RadarSerialSource("COM_TEST").readings())
