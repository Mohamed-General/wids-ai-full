"""Live monitor: classify a monitor-mode interface and raise alerts in real time.

Pipeline::

    wlan0 (monitor) -> TShark stream -> RandomForest -> 5s windows
        -> console + POST /api/alerts -> (optional) AI report

This is the Kali-side entry point. The capture interface must already be in
monitor mode and tuned to a channel; the script never changes interface state.

Examples::

    sudo .venv/bin/python scripts/live_monitor.py --iface wlan0

    sudo .venv/bin/python scripts/live_monitor.py --iface wlan0 \
        --post --analyze --api http://127.0.0.1:8000

Stop with Ctrl-C. Alerts are printed and, with ``--post``, stored in SQLite.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

import httpx
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

from config.settings import get_settings
from detection.features import CLASS_NAMES
from detection.live import LiveError, run_live, subtype_summary
from detection.model import DetectorBundle
from detection.windows import WindowAlert

SOURCE = "live"


def _post(client: httpx.Client, payload: dict[str, object], *, analyze: bool) -> str:
    """Create one alert, treating a duplicate id as success."""
    response = client.post("/api/alerts", json=payload)
    if response.status_code == 409:
        return "exists"
    if response.status_code != 201:
        return f"HTTP {response.status_code}: {response.text[:160]}"
    if not analyze:
        return "created"
    analyzed = client.post(f"/api/alerts/{payload['alert_id']}/analyze", params={"use_model": "true"})
    if analyzed.status_code == 200:
        return f"created+report({analyzed.json().get('generated_by')})"
    return f"created (analyze HTTP {analyzed.status_code})"


def _print_alert(alert: WindowAlert, outcome: str | None = None) -> None:
    stamp = alert.timestamp.strftime("%H:%M:%SZ")
    line = (
        f"{stamp} {alert.attack_type:<12} {alert.severity:<8} "
        f"frames={alert.frames:>5,} conf={alert.confidence:.2f} "
        f"bssid={alert.bssid} ssid={alert.ssid or '-'}"
    )
    if outcome:
        line += f"  -> {outcome}"
    print(line, flush=True)


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(
        description="Monitor a live 802.11 interface and raise alerts from the trained detector."
    )
    parser.add_argument("--iface", required=True, help="monitor-mode interface, e.g. wlan0")
    parser.add_argument("--model", default=str(settings.models_dir / "awid3_rf_v1_temporal.joblib"))
    parser.add_argument("--window", type=int, default=5, help="aggregation window in seconds (default 5)")
    parser.add_argument("--min-confidence", type=float, default=0.5)
    parser.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = until Ctrl-C)")
    parser.add_argument("--max-alerts", type=int, default=0, help="stop after N alerts (0 = unlimited)")
    parser.add_argument("--api", default="http://127.0.0.1:8000", help="backend base URL")
    parser.add_argument("--post", action="store_true", help="POST alerts to the API (default: console only)")
    parser.add_argument("--analyze", action="store_true", help="request an AI report for each created alert")
    parser.add_argument("--tshark", help="path to tshark (default: PATH)")
    parser.add_argument("--jsonl", help="append alert payloads as JSON lines to this file")
    parser.add_argument(
        "--explain",
        action="store_true",
        help="log every window's predicted classes (diagnostics; works without --post)",
    )
    args = parser.parse_args(argv)

    if args.analyze and not args.post:
        parser.error("--analyze requires --post")
    if args.window < 1:
        parser.error("--window must be positive")
    if args.duration < 0:
        parser.error("--duration must not be negative")

    if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
        print("WARNING: live capture usually needs root (sudo) or CAP_NET_RAW + CAP_NET_ADMIN.")

    bundle = DetectorBundle.load(Path(args.model))
    model_name = Path(args.model).stem
    print(f"interface : {args.iface}")
    print(f"model     : {model_name}  features={len(bundle.feature_names)}  window={args.window}s")
    print(f"mode      : {'POST' if args.post else 'console only'}  api={args.api}")
    print("stop      : Ctrl-C\n", flush=True)

    stop_event = threading.Event()

    def _stop(signum: int, _frame: object) -> None:
        print("\nstopping...", flush=True)
        stop_event.set()

    for name in ("SIGINT", "SIGTERM"):
        if hasattr(signal, name):
            try:
                signal.signal(getattr(signal, name), _stop)
            except (ValueError, OSError):
                pass

    client = httpx.Client(base_url=args.api, timeout=300.0) if args.post else None
    jsonl = Path(args.jsonl) if args.jsonl else None
    if jsonl is not None:
        jsonl.parent.mkdir(parents=True, exist_ok=True)

    def on_alert(alert: WindowAlert) -> None:
        payload = alert.to_payload(model_name, source=SOURCE)
        outcome = None
        record: dict[str, object] = {"payload": payload}
        if client is not None:
            outcome = _post(client, payload, analyze=args.analyze)
            record["result"] = outcome
        _print_alert(alert, outcome)
        if jsonl is not None:
            with jsonl.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def on_window(start: int, records: list[dict[str, str]], predicted: np.ndarray,
                  alerts: list[WindowAlert], skipped: int) -> None:
        if not args.explain:
            return
        counts = np.bincount(predicted, minlength=len(CLASS_NAMES)) if len(predicted) else []
        parts = [f"{CLASS_NAMES[index]}:{int(count)}" for index, count in enumerate(counts) if count]
        stamp = time.strftime("%H:%M:%S", time.gmtime(start))
        detail = subtype_summary(records)
        print(
            f"  window {stamp}Z frames={len(records):>5,} "
            + " ".join(parts)
            + f" alerts={len(alerts)} skipped={skipped}"
            + (f" {detail}" if detail else ""),
            flush=True,
        )

    try:
        stats = run_live(
            iface=args.iface,
            predict=bundle.predict_matrix,
            feature_names=bundle.feature_names,
            on_alert=on_alert,
            on_window=on_window,
            window_seconds=args.window,
            min_confidence=args.min_confidence,
            tshark=args.tshark,
            max_alerts=args.max_alerts or None,
            duration=args.duration or None,
            stop_event=stop_event,
        )
    except LiveError as exc:
        print(f"ERROR: {exc}")
        return 4
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}")
        return 3
    finally:
        if client is not None:
            client.close()

    print()
    print(f"Frames read    : {stats.frames:,}")
    print(f"Windows        : {stats.windows:,}")
    print(f"Alert windows  : {stats.alert_windows:,}")
    print(f"Skipped windows: {stats.skipped_windows:,} (no usable evidence)")
    if stats.late_frames:
        print(f"Late frames    : {stats.late_frames:,} (window already classified)")
    print(f"Total alerts   : {len(stats.alerts):,}")
    print(f"Elapsed        : {stats.elapsed_seconds:.1f}s ({stats.stopped_reason})")
    if not stats.alerts:
        print(
            "\nNo alert was raised. This is a real result for this capture, not an error: "
            "either the traffic was normal or the burst did not reach the thresholds."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
