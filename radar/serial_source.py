"""Live readings from an LD2420 over a serial port.

The sensor is a 3.3 V UART device streaming 45-byte energy frames at 256000
baud. Two deployment options work with this module:

1. **USB-UART bridge firmware** (``firmware/ld2420_bridge``): the ESP32 passes
   UART0 <-> UART2 bytes straight through, so the PC speaks the protocol
   directly and all logic stays in Python. Set the port to the ESP32's COM port.
2. **USB-TTL adapter** wired to the sensor's TX/RX, bypassing the ESP32.

``pyserial`` is imported lazily: importing :mod:`radar` must work on a machine
without it (simulation, tests, CI).
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from typing import Any

from radar.presence import RadarReading
from radar.protocol import (
    CMD_DISABLE_CONFIG,
    CMD_ENABLE_CONFIG,
    CMD_READ_FIRMWARE,
    CMD_WRITE_GATE_PARAM,
    CMD_WRITE_SYSTEM_PARAM,
    SYSTEM_MODE_ENERGY,
    AckReply,
    EnergyFrame,
    FrameBuffer,
    enable_config,
    disable_config,
    parse_ack,
    parse_energy_frame,
    read_firmware_version,
    restart,
    set_gate_limits,
    set_system_mode,
)

DEFAULT_BAUD = 256000

_MISSING_PYSERIAL = (
    "pyserial is required for live radar readings. Install it with "
    "'.\\.venv\\Scripts\\python.exe -m pip install pyserial'."
)


def _import_serial() -> Any:
    try:
        import serial  # noqa: PLC0415 - optional dependency, imported on demand
    except ModuleNotFoundError as exc:  # pragma: no cover - depends on the machine
        raise RuntimeError(_MISSING_PYSERIAL) from exc
    return serial


class RadarSerialSource:
    """Blocking reader that turns an LD2420 byte stream into readings."""

    def __init__(
        self,
        port: str,
        baudrate: int = DEFAULT_BAUD,
        source: str | None = None,
        reconnect_delay_s: float = 2.0,
    ) -> None:
        self.port = port
        self.baudrate = baudrate
        self.source = source or f"serial:{port}"
        self.reconnect_delay_s = reconnect_delay_s
        self._serial: Any = None
        self._buffer = FrameBuffer()

    # -- lifecycle ---------------------------------------------------------
    def open(self) -> None:
        """Open the port. Raises RuntimeError with a readable message on failure."""
        serial = _import_serial()
        try:
            self._serial = serial.Serial(self.port, self.baudrate, timeout=0.1)
        except Exception as exc:  # serial.SerialException, OSError, ...
            raise RuntimeError(f"cannot open {self.port} at {self.baudrate} baud: {exc}") from exc
        self._serial.reset_input_buffer()
        self._buffer = FrameBuffer()

    def close(self) -> None:
        if self._serial is not None:
            try:
                self._serial.close()
            finally:
                self._serial = None

    def __enter__(self) -> RadarSerialSource:
        self.open()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- low level ---------------------------------------------------------
    def _write(self, payload: bytes) -> None:
        if self._serial is None:
            raise RuntimeError("serial port is not open")
        self._serial.write(payload)
        self._serial.flush()

    def _poll_frames(self, timeout_s: float) -> Iterator[bytes]:
        """Yield frames read from the port until ``timeout_s`` elapses."""
        if self._serial is None:
            raise RuntimeError("serial port is not open")
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            chunk = self._serial.read(64)
            if not chunk:
                continue
            yield from self._buffer.feed(chunk)

    def wait_ack(self, command: int, timeout_s: float = 1.5) -> AckReply | None:
        """Wait for the reply to ``command``; ``None`` on timeout."""
        expected = command & 0xFF  # replies echo the command's low byte only
        for frame in self._poll_frames(timeout_s):
            if frame.startswith(b"\xfd\xfc\xfb\xfa"):
                ack = parse_ack(frame)
                if ack.command == expected:
                    return ack
        return None

    # -- configuration -----------------------------------------------------
    def configure(
        self,
        min_gate: int = 1,
        max_gate: int = 12,
        timeout_s: int = 120,
    ) -> dict[str, Any]:
        """Put the module into energy-reporting mode with the given gate window.

        The sequence mirrors the vendor tool: enable config, write the gate
        window and hold time, select the system mode, disable config (which is
        what commits the values to NVM).

        Returns a small status dictionary; raises RuntimeError if the module
        does not acknowledge the first command, which almost always means wrong
        wiring, wrong baud rate or 3.3 V/5 V confusion. Firmware older than
        v1.5.4 only reports in simple (text) mode and must be upgraded with the
        vendor tool — energy mode is required here.
        """
        self._write(enable_config())
        ack = self.wait_ack(CMD_ENABLE_CONFIG)
        if ack is None or not ack.ok:
            raise RuntimeError(
                f"LD2420 did not acknowledge config mode on {self.port} "
                f"({'timeout' if ack is None else f'error {ack.error}'}) — check TX/RX wiring and baud rate"
            )

        firmware = None
        self._write(read_firmware_version())
        version_ack = self.wait_ack(CMD_READ_FIRMWARE)
        if version_ack is not None:
            firmware = _extract_version(version_ack.data)

        self._write(set_gate_limits(min_gate, max_gate, timeout_s))
        self.wait_ack(CMD_WRITE_GATE_PARAM)

        self._write(set_system_mode(SYSTEM_MODE_ENERGY))
        self.wait_ack(CMD_WRITE_SYSTEM_PARAM)

        self._write(disable_config())
        self.wait_ack(CMD_DISABLE_CONFIG, timeout_s=0.5)
        time.sleep(0.2)  # let the module start streaming before the first read
        self._buffer = FrameBuffer()
        return {
            "port": self.port,
            "firmware": firmware,
            "min_gate": min_gate,
            "max_gate": max_gate,
            "timeout_s": timeout_s,
            "mode": "energy",
        }

    def reset(self) -> None:
        """Ask the module to restart (it does not reply)."""
        self._write(restart())

    # -- readings ----------------------------------------------------------
    def _open_with_retry(self, attempts: int = 30) -> None:
        for attempt in range(1, attempts + 1):
            try:
                self.open()
                return
            except RuntimeError as exc:
                if attempt == attempts:
                    raise
                print(f"[radar] {exc}; retry {attempt}/{attempts - 1} in {self.reconnect_delay_s}s")
                time.sleep(self.reconnect_delay_s)

    def readings(self) -> Iterator[RadarReading]:
        """Yield readings forever, reconnecting after a dropped port.

        The generator owns the port: closing it (or breaking out of the loop)
        releases it.
        """
        serial = _import_serial()
        try:
            if self._serial is None:
                self._open_with_retry()
            while True:
                try:
                    for frame in self._poll_frames(1.0):
                        if frame.startswith(b"\xf1\xf2\xf3\xf4"):
                            yield self._to_reading(parse_energy_frame(frame))
                except (serial.SerialException, OSError) as exc:
                    print(f"[radar] serial error on {self.port}: {exc}; reconnecting")
                    self.close()
                    time.sleep(self.reconnect_delay_s)
                    self._open_with_retry()
        finally:
            self.close()

    def _to_reading(self, frame: EnergyFrame) -> RadarReading:
        return RadarReading(
            ts=round(time.time(), 3),
            present=frame.present,
            distance_cm=min(frame.distance_cm, 16 * 70),
            gates=frame.gates,
            presence_raw=frame.presence_raw,
            source=self.source,
        )


def _extract_version(data: bytes) -> str | None:
    """Pull the ``vX.Y.Z`` string out of a firmware-version reply payload."""
    start = data.find(b"v")
    if start < 0:
        return None
    version = bytearray()
    for byte in data[start:]:
        if 32 <= byte < 127:
            version.append(byte)
        else:
            break
    return version.decode("ascii") or None
