"""Monitor an LD2420 human-presence radar.

Examples:
    # no hardware needed: replay a synthetic scenario
    .\\.venv\\Scripts\\python.exe scripts\\radar_monitor.py --sim walk_by
    .\\.venv\\Scripts\\python.exe scripts\\radar_monitor.py --sim sit_still --duration 60

    # live sensor on the ESP32 USB-UART bridge (256000 baud)
    .\\.venv\\Scripts\\python.exe scripts\\radar_monitor.py --port COM17 --configure
    .\\.venv\\Scripts\\python.exe scripts\\radar_monitor.py --port COM17 --jsonl logs\\radar.jsonl

Events are debounced by :class:`radar.presence.PresenceTracker`; raw samples are
only printed in verbose mode. With ``--jsonl`` every sample and every event is
appended for later replay, dashboard use or report correlation.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from radar.presence import PresenceEvent, PresenceTracker, RadarReading  # noqa: E402
from radar.recorder import JsonlRecorder  # noqa: E402
from radar.simulator import SCENARIOS, simulate  # noqa: E402


def _clock(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def _render_event(event: PresenceEvent) -> str:
    if event.kind == "enter":
        return f"{_clock(event.ts)}  ENTER  {event.distance_cm:4d} cm  {event.zone}"
    if event.kind == "exit":
        return f"{_clock(event.ts)}  EXIT   {event.distance_cm:4d} cm  {event.zone}  dwell {event.dwell_s:6.1f}s"
    return f"{_clock(event.ts)}  DWELL  {event.distance_cm:4d} cm  {event.zone}  {event.dwell_s:6.1f}s"


def consume(
    readings: Iterable[RadarReading],
    tracker: PresenceTracker,
    recorder: JsonlRecorder | None,
    verbose: bool,
    limit: int | None = None,
) -> dict[str, float]:
    """Feed readings through the tracker; print and record what happens."""
    samples = 0
    present_samples = 0
    events = 0
    longest_dwell = 0.0
    try:
        for reading in readings:
            samples += 1
            present_samples += int(reading.present)
            if recorder is not None:
                recorder.write(reading)
            for event in tracker.update(reading):
                events += 1
                longest_dwell = max(longest_dwell, event.dwell_s)
                if recorder is not None:
                    recorder.write(event)
                print(_render_event(event))
            if verbose and reading.ts % 1.0 < 0.15:
                print(
                    f"{_clock(reading.ts)}  sample present={int(reading.present)} "
                    f"dist={reading.distance_cm:4d}cm gates={max(reading.gates) if reading.gates else 0}"
                )
            if limit is not None and samples >= limit:
                break
    except KeyboardInterrupt:
        print("\nstopped by user")
    finally:
        if recorder is not None:
            recorder.close()
    return {
        "samples": samples,
        "present_ratio": (present_samples / samples) if samples else 0.0,
        "events": events,
        "longest_dwell_s": longest_dwell,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Monitor an LD2420 presence radar.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--port", help="serial port of the ESP32 bridge, e.g. COM17")
    source.add_argument("--sim", choices=SCENARIOS, help="synthetic scenario, no hardware")
    parser.add_argument("--baud", type=int, default=256000, help="UART baud rate (default 256000)")
    parser.add_argument("--duration", type=float, default=30.0, help="simulation length in seconds")
    parser.add_argument("--configure", action="store_true", help="send the gate-window configuration before reading")
    parser.add_argument("--min-gate", type=int, default=1, help="first active gate (default 1)")
    parser.add_argument("--max-gate", type=int, default=12, help="last active gate (default 12)")
    parser.add_argument("--timeout", type=int, default=120, help="presence hold time in seconds (default 120)")
    parser.add_argument("--jsonl", type=Path, help="append samples and events to this file")
    parser.add_argument("--verbose", action="store_true", help="print one raw sample per second")
    args = parser.parse_args(argv)

    tracker = PresenceTracker()
    recorder = JsonlRecorder(args.jsonl) if args.jsonl else None

    if args.sim:
        print(f"simulating '{args.sim}' for {args.duration:.0f}s (no hardware)")
        readings: Iterable[RadarReading] = simulate(args.sim, duration_s=args.duration)
    else:
        from radar.serial_source import RadarSerialSource  # noqa: PLC0415 - optional pyserial

        radar = RadarSerialSource(args.port, baudrate=args.baud)
        if args.configure:
            radar.open()
            info = radar.configure(min_gate=args.min_gate, max_gate=args.max_gate, timeout_s=args.timeout)
            print(f"configured: {info}")
        print(f"reading {args.port} at {args.baud} baud (Ctrl+C to stop)")
        readings = radar.readings()

    summary = consume(readings, tracker, recorder, verbose=args.verbose)
    print(
        f"\nsamples {summary['samples']:.0f} | presence {summary['present_ratio'] * 100:.1f}% "
        f"| events {summary['events']:.0f} | longest dwell {summary['longest_dwell_s']:.1f}s"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
