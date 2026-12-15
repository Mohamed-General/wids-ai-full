"""Replay AWID3 frames through the detector and raise real API alerts.

Pipeline::

    CSV chunk -> frame features -> RandomForest -> 5-second windows
              -> POST /api/alerts -> (optional) POST /api/alerts/{id}/analyze

Run it without ``--post`` to inspect what would be sent; nothing is written and
no server is required. Ground-truth labels are used **only** for the printed
verification column and are never included in the API payload.

Examples::

    # dry run on one held-out chunk
    .\\.venv\\Scripts\\python.exe scripts\\replay_awid_alerts.py ^
        "D:\\wids-ai-data\\datasets\\awid3\\Deauth_31.csv"

    # post and analyse
    .\\.venv\\Scripts\\python.exe scripts\\replay_awid_alerts.py ^
        "D:\\wids-ai-data\\datasets\\awid3\\Deauth_31.csv" --post --analyze
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

from config.settings import get_settings
from detection.awid import feature_matrix
from detection.features import CLASS_NAMES
from detection.model import DetectorBundle
from detection.windows import DEFAULT_RULES, WindowAlert, build_window_alerts

META_COLUMNS = (
    "frame.number",
    "frame.time",
    "frame.time_epoch",
    "wlan.ta",
    "wlan.ra",
    "wlan.bssid",
    "wlan.ssid",
    "wlan_radio.channel",
    "wlan_radio.signal_dbm",
    "radiotap.dbm_antsignal",
    "Label",
)


def _files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(target.rglob("*.csv"))
    raise FileNotFoundError(f"no such file or directory: {target}")


def _actual_counts(frame: pd.DataFrame, alerts: list[WindowAlert]) -> dict[str, dict[str, int]]:
    """Ground-truth attack frames per alert window (evaluation only)."""
    if "Label" not in frame.columns:
        return {}
    timestamps = pd.to_numeric(frame["frame.time_epoch"], errors="coerce")
    work = pd.DataFrame({"ts": timestamps, "label": frame["Label"].astype(str)})
    result: dict[str, dict[str, int]] = {}
    for alert in alerts:
        start = int(alert.timestamp.timestamp())
        end = start + alert.window_seconds
        rows = work[(work.ts >= start) & (work.ts < end)]
        counts = rows["label"].value_counts().to_dict()
        result[alert.alert_id] = {name: int(counts.get(name, 0)) for name in alert_classes(alert)}
    return result


def alert_classes(alert: WindowAlert) -> tuple[str, ...]:
    for rule in DEFAULT_RULES:
        if rule.alert_type == alert.attack_type:
            return rule.classes
    return ()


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
        report = analyzed.json()
        return f"created+report({report.get('generated_by')})"
    return f"created (analyze HTTP {analyzed.status_code})"


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Replay AWID3 frames and raise API alerts from the detector.")
    parser.add_argument("path", help="AWID3 CSV file or directory of chunks")
    parser.add_argument("--model", default=str(settings.models_dir / "awid3_rf_v1_temporal.joblib"))
    parser.add_argument("--window", type=int, default=5, help="aggregation window in seconds (default 5)")
    parser.add_argument("--min-confidence", type=float, default=0.5)
    parser.add_argument("--limit", type=int, default=0, help="rows per file (0 = all)")
    parser.add_argument("--api", default="http://127.0.0.1:8000", help="backend base URL")
    parser.add_argument("--post", action="store_true", help="POST alerts to the API (default: dry run)")
    parser.add_argument("--analyze", action="store_true", help="request an AI report for each created alert")
    parser.add_argument("--json", help="write the alert payloads and verification to this file")
    args = parser.parse_args(argv)

    if args.analyze and not args.post:
        parser.error("--analyze requires --post")

    bundle = DetectorBundle.load(Path(args.model))
    files = _files(Path(args.path))
    model_name = Path(args.model).stem
    print(f"model: {model_name}  features={len(bundle.feature_names)}  window={args.window}s")
    print(f"files: {len(files)}  mode: {'POST' if args.post else 'dry run'}  api={args.api}\n")

    records: list[dict[str, object]] = []
    total_alerts = 0
    skipped_windows = 0

    client = httpx.Client(base_url=args.api, timeout=120.0) if args.post else None
    try:
        for path in files:
            header = pd.read_csv(path, nrows=0, dtype=str)
            available = [column for column in bundle.feature_names if column in header.columns]
            missing = [column for column in bundle.feature_names if column not in header.columns]
            if missing:
                print(f"{path.name}: ERROR missing columns: {', '.join(missing[:5])}")
                continue
            metadata = [column for column in META_COLUMNS if column in header.columns]
            frame = pd.read_csv(
                path,
                usecols=available + metadata,
                dtype=str,
                keep_default_na=False,
                nrows=args.limit or None,
            )
            matrix = feature_matrix(frame, bundle.feature_names)  # type: ignore[arg-type]
            predicted, probabilities = bundle.predict_matrix(matrix)

            alerts, skipped = build_window_alerts(
                frame,
                predicted,
                probabilities,
                source_file=path.name,
                window_seconds=args.window,
                min_confidence=args.min_confidence,
            )
            skipped_windows += skipped
            truth = _actual_counts(frame, alerts)

            for alert in alerts:
                payload = alert.to_payload(model_name)
                record: dict[str, object] = {"file": path.name, "payload": payload}
                if alert.alert_id in truth:
                    record["ground_truth"] = truth[alert.alert_id]
                if client is not None:
                    record["result"] = _post(client, payload, analyze=args.analyze)
                records.append(record)

                detail = ", ".join(f"{name}={count:,}" for name, count in truth.get(alert.alert_id, {}).items())
                outcome = f"  -> {record.get('result')}" if "result" in record else ""
                print(
                    f"{path.name:<24} {alert.timestamp.strftime('%H:%M:%S')} "
                    f"{alert.attack_type:<12} {alert.severity:<8} "
                    f"frames={alert.frames:>5,} conf={alert.confidence:.2f} "
                    f"bssid={alert.bssid}"
                    + (f"  [actual: {detail}]" if detail else "")
                    + outcome
                )

            total_alerts += len(alerts)
            status = f"{len(alerts)} alert(s)" if alerts else "no alert"
            if skipped:
                status += f", {skipped} window(s) skipped (no usable BSSID)"
            print(f"{path.name:<24} {status}\n")
    finally:
        if client is not None:
            client.close()

    print(f"Total alerts: {total_alerts}   skipped windows: {skipped_windows}")
    print(
        "\nThe [actual: ...] column is ground truth from the CSV label and is only used "
        "to show whether a window really contained the attack. It is never sent to the API."
    )

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"JSON written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
