"""Seed the database with demo alerts so Phase 6 can be exercised without a corpus.

These rows are **fixtures**, not captured traffic. Every one is stored with
``source="demo"`` and the API exposes that field, so the dashboard can label them
honestly. Real captures will use ``source="replay"`` or ``source="live"``.

Usage:
    .\\.venv\\Scripts\\python.exe scripts\\seed_demo.py
    .\\.venv\\Scripts\\python.exe scripts\\seed_demo.py --analyze
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
    if str(PROJECT_ROOT / "src") not in sys.path:
        sys.path.insert(0, str(PROJECT_ROOT / "src"))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from ai_agent.analyst import Analyst  # noqa: E402
from backend.database.db import build_engine, init_db, session_factory  # noqa: E402
from backend.schemas import AlertIn  # noqa: E402
from backend.services import alerts as service  # noqa: E402
from config.settings import get_settings  # noqa: E402

# (minutes ago, type, severity, ssid, bssid, src, frames, conf, rule)
FIXTURES: list[tuple[int, str, str, str, str, str, int, float, str]] = [
    (12, "deauth", "critical", "HomeNet-5G", "A4:2B:8C:1D:77:0E", "9C:5C:8E:22:11:3A", 412, 0.94,
     "deauth_rate > 50 / 60s"),
    (27, "evil_twin", "critical", "HomeNet-5G", "B0:BE:76:4A:19:02", "B0:BE:76:4A:19:02", 96, 0.88,
     "same_ssid_unknown_bssid"),
    (41, "rogue_ap", "high", "WIDS-LAB", "DA:A1:19:6C:42:F0", "DA:A1:19:6C:42:F0", 215, 0.79,
     "new_bssid_not_in_inventory"),
    (58, "scanning", "medium", "HomeNet-5G", "A4:2B:8C:1D:77:0E", "3C:22:FB:07:19:AA", 730, 0.68,
     "probe_rate > baseline + 4 sigma"),
    (76, "auth_anomaly", "high", "HomeNet-5G", "A4:2B:8C:1D:77:0E", "3C:22:FB:07:19:AA", 58, 0.73,
     "auth_failure_ratio > 0.5"),
    (95, "deauth", "high", "WIDS-LAB", "F0:9F:C2:11:22:33", "DA:A1:19:6C:42:F0", 180, 0.81,
     "deauth_rate > 50 / 60s"),
    (120, "rogue_ap", "medium", "WIDS-LAB", "BE:11:22:33:44:55", "BE:11:22:33:44:55", 143, 0.62,
     "new_bssid_not_in_inventory"),
    (150, "evil_twin", "high", "WIDS-LAB", "B0:BE:76:4A:19:02", "B0:BE:76:4A:19:02", 74, 0.77,
     "same_ssid_unknown_bssid"),
    (190, "scanning", "low", "CafeGuest", "62:3A:9F:02:44:1C", "3C:22:FB:07:19:AA", 310, 0.44,
     "probe_rate > baseline + 4 sigma"),
    (240, "auth_anomaly", "medium", "WIDS-LAB", "F0:9F:C2:11:22:33", "3C:22:FB:07:19:AA", 41, 0.56,
     "auth_failure_ratio > 0.5"),
    (300, "deauth", "low", "CafeGuest", "62:3A:9F:02:44:1C", "9C:5C:8E:22:11:3A", 63, 0.38,
     "deauth_rate > 50 / 60s"),
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Seed demo alerts (fixtures, not captures).")
    parser.add_argument("--db", default=None, help="override the SQLite URL")
    parser.add_argument("--analyze", action="store_true", help="also generate template reports")
    args = parser.parse_args(argv)

    settings = get_settings()
    url = args.db or settings.sqlite_url
    engine = build_engine(url)
    init_db(engine)
    factory = session_factory(engine)

    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    day = now.strftime("%Y%m%d")
    analyst = Analyst()
    inserted = skipped = reports = 0

    with factory() as session:
        for index, (minutes, kind, severity, ssid, bssid, src, frames, conf, rule) in enumerate(FIXTURES, 1):
            alert_id = f"ALT-{day}-{index:04d}"
            payload = AlertIn(
                alert_id=alert_id,
                timestamp=now - timedelta(minutes=minutes),
                attack_type=kind,  # type: ignore[arg-type]
                severity=severity,  # type: ignore[arg-type]
                ssid=ssid,
                bssid=bssid,
                source_mac=src,
                destination_mac="FF:FF:FF:FF:FF:FF",
                channel=6,
                rssi_dbm=-52,
                frames=frames,
                window_seconds=60,
                rule=rule,
                model_name="demo-rules-v0",
                model_probability=conf,
                source="demo",
            )
            try:
                alert = service.create_alert(session, payload)
            except service.DuplicateAlert:
                skipped += 1
                continue
            inserted += 1
            if args.analyze:
                service.analyze_alert(session, alert, analyst)
                reports += 1
        session.commit()

    print(f"db       : {url}")
    print(f"inserted : {inserted} demo alerts")
    print(f"skipped  : {skipped} (id already present)")
    print(f"reports  : {reports} template reports")
    print("Source is 'demo': these are fixtures, not captured traffic.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
