r"""Scan a folder of AWID CSV chunks and show where the attack rows are.

AWID3 exports are often split into 50,000-frame chunks (``Deauth_0.csv``,
``Deauth_1.csv``, ...). The first chunks are usually pure normal traffic; the
attack appears much later in the capture. This tool reports, per file:

* the frame-number range,
* the label distribution,
* how many non-normal rows it contains.

It is read-only and chunked, so it can scan multi-GB exports on a laptop.

Usage:
    .\.venv\Scripts\python.exe scripts\scan_awid_chunks.py "C:\Users\GENERAL\Desktop\AWID"
    .\.venv\Scripts\python.exe scripts\scan_awid_chunks.py D:\wids-ai-data\datasets --json reports\chunk_map.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

LABEL_CANDIDATES = ("label", "class", "class1", "attack", "attack_type", "target")
FRAME_CANDIDATES = ("frame.number", "frame_num", "frame")
NORMAL_VALUES = {"normal", "benign", "none", "<missing>"}


def _pick(columns: list[str], candidates: tuple[str, ...]) -> str | None:
    lowered = {column.lower(): column for column in columns}
    for candidate in candidates:
        if candidate in lowered:
            return lowered[candidate]
    return None


def scan_file(path: Path, chunk_size: int = 100_000) -> dict[str, Any]:
    """Return frame range and label counts for one CSV chunk."""
    header = pd.read_csv(path, nrows=0, dtype=str)
    columns = [str(column) for column in header.columns]
    label_column = _pick(columns, LABEL_CANDIDATES)
    frame_column = _pick(columns, FRAME_CANDIDATES)

    result: dict[str, Any] = {
        "file": path.name,
        "path": str(path),
        "rows": 0,
        "label_column": label_column,
        "frame_column": frame_column,
        "frame_min": None,
        "frame_max": None,
        "labels": {},
        "attack_rows": 0,
        "error": None,
    }
    if label_column is None:
        result["error"] = "no label column"
        return result

    usecols = [label_column] + ([frame_column] if frame_column else [])
    counts: dict[str, int] = {}
    try:
        for chunk in pd.read_csv(
            path,
            usecols=usecols,
            dtype=str,
            chunksize=chunk_size,
            keep_default_na=False,
        ):
            result["rows"] += len(chunk)
            labels = chunk[label_column].replace({"": "<missing>", "?": "<missing>"})
            for value, count in labels.value_counts().items():
                counts[value] = counts.get(value, 0) + int(count)

            if frame_column:
                numbers = pd.to_numeric(chunk[frame_column], errors="coerce").dropna()
                if len(numbers):
                    low, high = int(numbers.min()), int(numbers.max())
                    result["frame_min"] = low if result["frame_min"] is None else min(result["frame_min"], low)
                    result["frame_max"] = high if result["frame_max"] is None else max(result["frame_max"], high)
    except (OSError, pd.errors.ParserError) as exc:
        result["error"] = str(exc)
        return result

    result["labels"] = dict(sorted(counts.items(), key=lambda item: -item[1]))
    result["attack_rows"] = sum(
        count for value, count in counts.items() if value.strip().lower() not in NORMAL_VALUES
    )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Map AWID CSV chunks to their labels and frame ranges.")
    parser.add_argument("root", help="Folder containing AWID CSV files (scanned recursively)")
    parser.add_argument("--json", help="Write the full map to this JSON file")
    parser.add_argument("--chunk-size", type=int, default=100_000, help="Rows per read (default: 100000)")
    args = parser.parse_args(argv)

    root = Path(args.root)
    if not root.is_dir():
        parser.error(f"not a directory: {root}")

    files = sorted(path for path in root.rglob("*.csv") if path.is_file())
    if not files:
        parser.error(f"no CSV files under: {root}")

    results: list[dict[str, Any]] = []
    for path in files:
        result = scan_file(path, chunk_size=args.chunk_size)
        results.append(result)

        if result["error"]:
            print(f"{path.name:<28} ERROR: {result['error']}")
            continue

        frame_range = (
            f"{result['frame_min']:>10,} .. {result['frame_max']:>10,}"
            if result["frame_min"] is not None
            else " " * 23
        )
        labels = ", ".join(f"{name}={count:,}" for name, count in list(result["labels"].items())[:4])
        marker = "  <-- ATTACK" if result["attack_rows"] else ""
        print(f"{path.name:<28} {frame_range}  rows={result['rows']:>9,}  {labels}{marker}")

    attack_files = [item for item in results if item["attack_rows"]]
    print()
    if attack_files:
        print(f"Files containing attack rows: {len(attack_files)} of {len(results)}")
        for item in attack_files:
            print(f"  {item['file']}: {item['attack_rows']:,} attack rows")
    else:
        print("No attack rows found in this folder: every label is Normal/benign.")
        print("The attack lives in later chunks of the capture (higher frame numbers).")

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"\nChunk map written to {out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
