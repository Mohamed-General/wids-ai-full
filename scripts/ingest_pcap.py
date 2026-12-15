"""Ingest a real 802.11 radiotap PCAP and raise alerts from the trained detector.

Pipeline::

    PCAP -> TShark fields -> RandomForest -> 5-second windows
         -> POST /api/alerts -> (optional) POST /api/alerts/{id}/analyze

This is the Phase 8 path: the capture is unlabelled, so unlike the AWID3 replay
there is no ground-truth column and none is invented. A capture that produces no
alert is a valid result.

Examples::

    # inspect what the capture would raise, no server needed
    .\\.venv\\Scripts\\python.exe scripts\\ingest_pcap.py "D:\\wids-ai-data\\pcaps\\lab_deauth.pcapng"

    # post to the backend and generate the AI report for each alert
    .\\.venv\\Scripts\\python.exe scripts\\ingest_pcap.py "D:\\wids-ai-data\\pcaps\\lab_deauth.pcapng" --post --analyze
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

from config.settings import get_settings
from detection.model import DetectorBundle
from detection.pcap import PcapError, default_tshark, iter_alerts

SOURCE = "live"


def _post(client: httpx.Client, payload: dict[str, object], *, analyze: bool) -> str:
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


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(
        description="Classify a radiotap PCAP and raise window alerts from the detector."
    )
    parser.add_argument("pcap", help="802.11 radiotap capture (.pcap/.pcapng)")
    parser.add_argument("--model", default=str(settings.models_dir / "awid3_rf_v1_temporal.joblib"))
    parser.add_argument("--window", type=int, default=5, help="aggregation window in seconds (default 5)")
    parser.add_argument("--min-confidence", type=float, default=0.5)
    parser.add_argument("--max-alerts", type=int, default=0, help="stop after N alerts (0 = all)")
    parser.add_argument("--api", default="http://127.0.0.1:8000", help="backend base URL")
    parser.add_argument("--post", action="store_true", help="POST alerts to the API (default: dry run)")
    parser.add_argument("--analyze", action="store_true", help="request an AI report for each created alert")
    parser.add_argument("--tshark", help="path to tshark (default: PATH, then Program Files)")
    parser.add_argument("--json", help="write the alert payloads to this file")
    args = parser.parse_args(argv)

    if args.analyze and not args.post:
        parser.error("--analyze requires --post")
    if args.window < 1:
        parser.error("--window must be positive")

    capture = Path(args.pcap)
    if not capture.is_file():
        print(f"ERROR: capture not found: {capture}")
        return 2

    try:
        tshark = args.tshark or default_tshark()
    except PcapError as exc:
        print(f"ERROR: {exc}")
        return 3

    bundle = DetectorBundle.load(Path(args.model))
    model_name = Path(args.model).stem
    print(f"capture : {capture}")
    print(f"tshark  : {tshark}")
    print(f"model   : {model_name}  features={len(bundle.feature_names)}  window={args.window}s")
    print(f"mode    : {'POST' if args.post else 'dry run'}  api={args.api}\n")

    started = time.perf_counter()
    records: list[dict[str, object]] = []
    client = httpx.Client(base_url=args.api, timeout=300.0) if args.post else None
    try:
        result = iter_alerts(
            capture,
            predict=bundle.predict_matrix,
            feature_names=bundle.feature_names,
            window_seconds=args.window,
            min_confidence=args.min_confidence,
            max_alerts=args.max_alerts or None,
            tshark=tshark,
        )
        for alert in result.alerts:
            payload = alert.to_payload(model_name, source=SOURCE)
            record: dict[str, object] = {"payload": payload}
            if client is not None:
                record["result"] = _post(client, payload, analyze=args.analyze)
            records.append(record)

            outcome = f"  -> {record.get('result')}" if "result" in record else ""
            print(
                f"{alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}Z "
                f"{alert.attack_type:<12} {alert.severity:<8} "
                f"frames={alert.frames:>5,} conf={alert.confidence:.2f} "
                f"bssid={alert.bssid} ssid={alert.ssid or '-'}"
                + outcome
            )
    except PcapError as exc:
        print(f"ERROR: {exc}")
        return 4
    finally:
        if client is not None:
            client.close()

    elapsed = time.perf_counter() - started
    print()
    print(f"Frames read    : {result.frames:,}")
    print(f"Windows        : {result.windows:,}")
    print(f"Alert windows  : {result.windows_with_attack:,}")
    print(f"Skipped windows: {result.skipped_windows:,} (no usable BSSID)")
    print(f"Total alerts   : {len(result.alerts):,}   elapsed {elapsed:.1f}s")
    if not result.alerts:
        print(
            "\nNo alert was raised. This is a real result for this capture, not an error: "
            "either the traffic was normal or the burst did not reach the thresholds."
        )

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"JSON written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
