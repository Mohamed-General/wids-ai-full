"""Remove stale, demo or false-positive alerts from the database.

The dashboard only presents ``source=live`` rows by default, but old replay and
demo rows remain in the database and inflate ``/api/stats``. This tool removes
exactly what you select and writes a JSON backup first.

It needs write access to the SQLite file. The production database is root-owned
(``/var/lib/wids/wids.db``), so run the script through ``sudo``.

Usage:
    # dry run: show what would be removed
    sudo .venv/bin/python scripts/purge_alerts.py --source replay --source demo

    # remove all demo and replay rows
    sudo .venv/bin/python scripts/purge_alerts.py --source replay --source demo --yes

    # remove one known false positive
    sudo .venv/bin/python scripts/purge_alerts.py --id ALT-1796252060-eviltwin-565f5a75 --yes

    # empty the database (explicit; also removes real live alerts)
    sudo .venv/bin/python scripts/purge_alerts.py --all --yes
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

from backend.database.db import build_engine, session_factory  # noqa: E402
from backend.database.models import Alert  # noqa: E402
from backend.services.maintenance import purge_alerts, select_alerts  # noqa: E402
from sqlalchemy import func, select  # noqa: E402


def _backup_path(db_url: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if db_url.startswith("sqlite:///"):
        db_path = Path(db_url.removeprefix("sqlite:///"))
        return db_path.with_name(f"{db_path.name}.backup-{stamp}.json")
    return Path("/tmp/opencode") / f"wids-purge-{stamp}.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Purge selected alerts (writes a backup first).")
    parser.add_argument("--source", action="append", default=[], help="source to remove (repeatable)")
    parser.add_argument("--id", action="append", default=[], help="alert id to remove (repeatable)")
    parser.add_argument("--all", action="store_true", help="remove every alert (explicit)")
    parser.add_argument("--yes", action="store_true", help="apply; without it this is a dry run")
    parser.add_argument("--db-url", help="SQLAlchemy URL (default: WIDS_SQLITE_URL/settings)")
    parser.add_argument("--backup", type=Path, help="backup JSON path")
    args = parser.parse_args(argv)

    if not args.all and not args.source and not args.id:
        parser.error("pass --source, --id or --all")

    engine = build_engine(args.db_url)
    factory = session_factory(engine)
    session = factory()
    try:
        selection = select_alerts(
            session,
            sources=args.source,
            ids=args.id,
            purge_all=args.all,
        )
        counts = selection.counts()
        print(f"selected {len(selection.rows)} alert(s): " + (", ".join(f"{k}={v}" for k, v in counts.items()) or "none"))
        for row in selection.rows:
            print(f"  {row['id']}  source={row['source']}  type={row['type']}  ts={row['ts']}")
        if not selection.rows:
            return 0
        if not args.yes:
            print("dry run: nothing deleted. Re-run with --yes to apply.")
            return 0

        backup = args.backup or _backup_path(args.db_url or "")
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_text(
            json.dumps({"deleted_at": datetime.now(timezone.utc).isoformat(), "alerts": selection.rows}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        removed = purge_alerts(session, selection)
        print(f"deleted {removed} alert(s); backup: {backup}")
        remaining = session.scalar(select(func.count()).select_from(Alert))
        print(f"alerts remaining: {remaining}")
        return 0
    finally:
        session.close()


if __name__ == "__main__":
    raise SystemExit(main())
