"""Classify AWID3 frames with a trained detector and summarise the result.

This is a demonstration / sanity-check tool. It reports what the model predicts
for raw frames; it is **not** an evaluation set unless the files were held out
during training (check ``models/<name>.dataset.json``).

Example::

    .\\.venv\\Scripts\\python.exe scripts\\classify_awid_chunk.py ^
        "D:\\wids-ai-data\\datasets\\awid3\\Deauth_30.csv" --limit 20000
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

from config.settings import get_settings
from detection.awid import feature_matrix
from detection.features import CLASS_NAMES, alert_type_for
from detection.model import DetectorBundle

DISPLAY_COLUMNS = ("frame.number", "frame.time", "frame.len", "wlan.fc.type", "wlan.fc.subtype")


def _files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(target.rglob("*.csv"))
    raise FileNotFoundError(f"no such file or directory: {target}")


def _classify_file(
    bundle: DetectorBundle,
    path: Path,
    *,
    limit: int,
    batch_size: int,
    min_confidence: float,
    held_out: bool,
) -> dict[str, object]:
    header = pd.read_csv(path, nrows=0, dtype=str)
    available = [column for column in DISPLAY_COLUMNS if column in header.columns]
    usecols = [column for column in bundle.feature_names if column in header.columns] + available

    counts = {name: 0 for name in CLASS_NAMES}
    examples: list[dict[str, object]] = []
    processed = 0

    for frame in pd.read_csv(
        path,
        usecols=sorted(set(usecols)),
        dtype=str,
        chunksize=batch_size,
        keep_default_na=False,
    ):
        if limit and processed >= limit:
            break
        if limit:
            frame = frame.iloc[: limit - processed]

        matrix = feature_matrix(frame, bundle.feature_names)
        predicted, probabilities = bundle.predict_matrix(matrix)
        confidence = probabilities.max(axis=1)

        for index, class_id in enumerate(predicted):
            counts[CLASS_NAMES[int(class_id)]] += 1
            if (
                int(class_id) > 0
                and float(confidence[index]) >= min_confidence
                and len(examples) < 200
            ):
                row = {"predicted": CLASS_NAMES[int(class_id)], "confidence": round(float(confidence[index]), 3)}
                for column in available:
                    row[column] = str(frame.iloc[index, frame.columns.get_loc(column)])
                examples.append(row)

        processed += len(frame)

    attacks = {name: value for name, value in counts.items() if name != "Normal" and value}
    return {
        "file": path.name,
        "held_out": held_out,
        "rows": processed,
        "counts": counts,
        "attack_predictions": attacks,
        "alert_types": {
            name: alert_type_for(name) for name in attacks
        },
        "examples": examples[:20],
    }


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Classify AWID3 frames with a trained detector.")
    parser.add_argument("path", help="CSV file or directory of AWID3 chunks")
    parser.add_argument("--model", default=str(settings.models_dir / "awid3_rf_v1_temporal.joblib"))
    parser.add_argument("--limit", type=int, default=50_000, help="rows per file (0 = all)")
    parser.add_argument("--batch-size", type=int, default=50_000)
    parser.add_argument("--min-confidence", type=float, default=0.5)
    parser.add_argument("--json", help="write the full summary to this JSON file")
    args = parser.parse_args(argv)

    bundle = DetectorBundle.load(Path(args.model))
    files = _files(Path(args.path))
    print(f"model: {args.model}  (trained {bundle.metadata.get('trained_at')})")
    print(f"files: {len(files)}  features: {len(bundle.feature_names)}")

    summaries = []
    held_out_files = set(bundle.metadata.get("held_out_files") or [])
    for path in files:
        is_held_out = path.name in held_out_files
        summary = _classify_file(
            bundle,
            path,
            limit=args.limit,
            batch_size=args.batch_size,
            min_confidence=args.min_confidence,
            held_out=is_held_out,
        )
        summaries.append(summary)
        attacks = summary["attack_predictions"]
        marker = "  <-- PREDICTED ATTACK" if attacks else ""
        detail = ", ".join(f"{name}={count:,}" for name, count in attacks.items()) or "no attack predicted"
        sample = "held-out" if is_held_out else "in-sample"
        print(f"{path.name:<24} rows={summary['rows']:>7,}  {detail}{marker}  [{sample}]")

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(summaries, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nJSON written to {out}")

    if held_out_files:
        print("\n[held-out] files were excluded from training; [in-sample] files were used to fit the model.")
    else:
        print("\nThis artifact does not record a held-out file list; treat every number as in-sample.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
