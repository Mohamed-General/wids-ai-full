"""Database maintenance helpers.

The dashboard hides ``demo`` rows and only shows ``live`` rows by default, but
old replay/demo rows still inflate the API counts and can be mistaken for
current evidence. This module selects and removes rows explicitly; it never
runs on import and it refuses an empty filter.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from backend.database.models import Alert, Report


@dataclass(frozen=True)
class PurgeSelection:
    """Rows chosen for deletion, with a JSON-safe snapshot for the backup."""

    rows: list[dict[str, object]]

    @property
    def ids(self) -> list[str]:
        return [str(row["id"]) for row in self.rows]

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for row in self.rows:
            key = str(row.get("source", "unknown"))
            counts[key] = counts.get(key, 0) + 1
        return counts


def _iso(value: object) -> str | None:
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _snapshot(alert: Alert) -> dict[str, object]:
    report = alert.report
    return {
        "id": alert.id,
        "ts": _iso(alert.ts),
        "type": alert.type,
        "severity": alert.severity,
        "ssid": alert.ssid,
        "bssid": alert.bssid,
        "src": alert.src,
        "dst": alert.dst,
        "channel": alert.channel,
        "rssi": alert.rssi,
        "frames": alert.frames,
        "window_s": alert.window_s,
        "conf": alert.conf,
        "rule": alert.rule,
        "model": alert.model,
        "source": alert.source,
        "report": None
        if report is None
        else {
            "summary": report.summary,
            "why": report.why,
            "limits": report.limits,
            "severity": report.severity,
            "generated_by": report.generated_by,
            "model": report.model,
            "verified": report.verified,
            "notes": report.notes,
            "created_at": _iso(report.created_at),
        },
    }


def select_alerts(
    session: Session,
    *,
    sources: Iterable[str] = (),
    ids: Iterable[str] = (),
    purge_all: bool = False,
) -> PurgeSelection:
    """Select rows by ``source`` and/or ``id``.

    Passing no filter (and not ``purge_all``) is a programming error: a typo
    must not turn into "delete everything".
    """
    source_list = tuple(dict.fromkeys(str(item) for item in sources if item))
    id_list = tuple(dict.fromkeys(str(item) for item in ids if item))
    if not purge_all and not source_list and not id_list:
        raise ValueError("refusing to select alerts without a source or id filter")

    statement = select(Alert).order_by(Alert.ts)
    if not purge_all:
        conditions = []
        if source_list:
            conditions.append(Alert.source.in_(source_list))
        if id_list:
            conditions.append(Alert.id.in_(id_list))
        statement = statement.where(or_(*conditions))

    return PurgeSelection(rows=[_snapshot(alert) for alert in session.scalars(statement).all()])


def purge_alerts(session: Session, selection: PurgeSelection) -> int:
    """Delete the selected alerts and their reports in one transaction."""
    alert_ids = selection.ids
    if not alert_ids:
        return 0
    session.execute(delete(Report).where(Report.alert_id.in_(alert_ids)))
    session.execute(delete(Alert).where(Alert.id.in_(alert_ids)))
    session.commit()
    return len(alert_ids)
