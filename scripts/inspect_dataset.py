r"""CLI wrapper around :mod:`detection.dataset_inspector`.

Read-only: it opens the given CSV files, computes statistics and prints them.
Nothing is written unless ``--json`` is supplied.

Examples:
    .\.venv\Scripts\python.exe scripts\inspect_dataset.py "D:\wids-ai-data\datasets\Deauth.csv"
    .\.venv\Scripts\python.exe scripts\inspect_dataset.py --glob "D:\wids-ai-data\datasets\*.csv" --json reports\dataset_inventory.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

from detection.dataset_inspector import format_report, inspect_csv  # noqa: E402


def _collect_paths(files: list[str], glob: str | None) -> list[Path]:
    paths = [Path(item) for item in files]
    if glob:
        pattern = Path(glob)
        paths.extend(sorted(pattern.parent.glob(pattern.name)))
    return [path for path in paths if path.suffix.lower() == ".csv"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect AWID-style CSV datasets (read-only).")
    parser.add_argument("files", nargs="*", help="CSV file(s) to inspect")
    parser.add_argument("--glob", help="Glob pattern for CSV files, e.g. D:\\data\\*.csv")
    parser.add_argument("--json", help="Write the full inventory to this JSON file")
    parser.add_argument("--chunk-size", type=int, default=50_000, help="Rows per read (default: 50000)")
    parser.add_argument("--max-rows", type=int, default=None, help="Stop after N rows (preview mode)")
    parser.add_argument("--no-duplicates", action="store_true", help="Skip exact-duplicate counting")
    args = parser.parse_args(argv)

    paths = _collect_paths(args.files, args.glob)
    if not paths:
        parser.error("no CSV files given; pass file paths or --glob")

    inventory = []
    failures = 0
    for path in paths:
        print("=" * 78)
        try:
            report = inspect_csv(
                path,
                chunk_size=args.chunk_size,
                check_duplicates=not args.no_duplicates,
                max_rows=args.max_rows,
            )
        except (FileNotFoundError, ValueError) as exc:
            print(f"ERROR: {exc}")
            failures += 1
            continue
        print(format_report(report))
        inventory.append(report.to_dict())

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(inventory, indent=2), encoding="utf-8")
        print(f"\nInventory written to {out}")

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
