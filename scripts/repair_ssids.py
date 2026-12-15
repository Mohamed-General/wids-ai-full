"""Repair SSID values stored before :mod:`detection.ssid` existed.

Old rows contain TShark's raw output: ``<MISSING>`` for an absent name and an
even-length hex string for an SSID that was not valid UTF-8. This script rewrites
both in place:

* alerts: hex -> decoded text, ``<MISSING>`` -> ``NULL`` (a hidden network);
* reports: the same placeholders in the stored prose are replaced with the
  decoded name, or with "hidden SSID" when there is no name.

Run it dry first, then for real. The live database is root-owned, so use sudo::

    .venv/bin/python scripts/repair_ssids.py --db /var/lib/wids/wids.db --dry-run
    sudo .venv/bin/python scripts/repair_ssids.py --db /var/lib/wids/wids.db
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

from config.settings import get_settings  # noqa: E402
from detection.ssid import normalize_ssid  # noqa: E402

_REPORT_COLUMNS = ("summary", "why", "notes")


def _rewrite_text(text: str, replacements: dict[str, str]) -> str:
    for old, new in replacements.items():
        text = text.replace(old, new)
    return text


def repair(db: Path, *, dry_run: bool) -> int:
    if not db.is_file():
        raise FileNotFoundError(f"database not found: {db}")

    connection = sqlite3.connect(db)
    try:
        rows = connection.execute("SELECT id, ssid FROM alerts").fetchall()
        changes: list[tuple[str, str | None, str | None]] = []
        replacements: dict[str, str] = {}
        for alert_id, ssid in rows:
            if ssid is None:
                continue
            normalized = normalize_ssid(ssid)
            if normalized == ssid:
                continue
            changes.append((alert_id, ssid, normalized))
            if normalized is None:
                replacements.setdefault("SSID <MISSING>", "hidden SSID")
                replacements.setdefault("<MISSING>", "hidden SSID")
            else:
                replacements.setdefault(str(ssid), normalized)

        print(f"alerts: {len(changes):,} row(s) to repair")
        for alert_id, old, new in changes[:5]:
            print(f"  {alert_id}: {old!r} -> {new!r}")
        if len(changes) > 5:
            print(f"  ... and {len(changes) - 5:,} more")

        report_updates: list[tuple[str, str, str]] = []
        if replacements:
            reports = connection.execute(
                f"SELECT alert_id, {', '.join(_REPORT_COLUMNS)} FROM reports"
            ).fetchall()
            for report in reports:
                alert_id, *texts = report
                updated = [
                    _rewrite_text(text, replacements) if isinstance(text, str) else text
                    for text in texts
                ]
                if updated != texts:
                    report_updates.append((alert_id, *updated))

        print(f"reports: {len(report_updates):,} row(s) to repair")

        if dry_run:
            print("dry run: no changes written")
            return 0

        connection.executemany(
            "UPDATE alerts SET ssid = ? WHERE id = ?",
            [(new, alert_id) for alert_id, _, new in changes],
        )
        connection.executemany(
            f"UPDATE reports SET {', '.join(f'{name} = ?' for name in _REPORT_COLUMNS)} "
            "WHERE alert_id = ?",
            [
                (*texts, alert_id)
                for alert_id, *texts in report_updates
            ],
        )
        connection.commit()
        print("done")
        return 0
    finally:
        connection.close()


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Decode SSIDs and replace <MISSING> in stored alerts/reports.")
    parser.add_argument("--db", type=Path, default=settings.db_path, help="SQLite database file")
    parser.add_argument("--dry-run", action="store_true", help="show what would change without writing")
    args = parser.parse_args(argv)

    try:
        return repair(args.db, dry_run=args.dry_run)
    except (FileNotFoundError, PermissionError, sqlite3.OperationalError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        if isinstance(exc, PermissionError) or "readonly" in str(exc).lower():
            print("The live database is root-owned; rerun with sudo.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
