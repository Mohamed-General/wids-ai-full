"""Tests for explicit alert purging (stale replay/demo rows and false positives)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import func, select

from backend.database.db import build_engine, init_db, session_factory
from backend.database.models import Alert, Report
from backend.services.maintenance import purge_alerts, select_alerts


def _alert(alert_id: str, *, source: str, seconds: int = 0) -> Alert:
    return Alert(
        id=alert_id,
        ts=datetime(2026, 12, 2, 12, 0, seconds, tzinfo=timezone.utc),
        type="deauth",
        severity="high",
        ssid="LAB",
        bssid="40:86:CB:CA:79:4B",
        src="D6:06:B5:C2:72:45",
        dst="40:86:CB:CA:79:4B",
        channel=6,
        rssi=-70,
        frames=100,
        window_s=5,
        conf=0.9,
        rule="test",
        model="test",
        source=source,
    )


@pytest.fixture()
def session(tmp_path):
    engine = build_engine(f"sqlite:///{tmp_path / 'purge.db'}")
    init_db(engine)
    factory = session_factory(engine)
    db = factory()
    try:
        yield db
    finally:
        db.close()


def _seed(db) -> None:
    db.add_all(
        [
            _alert("LIVE-1", source="live", seconds=3),
            _alert("REPLAY-1", source="replay", seconds=1),
            _alert("REPLAY-2", source="replay", seconds=2),
            _alert("DEMO-1", source="demo", seconds=0),
        ]
    )
    db.add(
        Report(
            alert_id="DEMO-1",
            summary="fixture",
            why=["fixture"],
            limits=["fixture"],
            severity="high",
            generated_by="template",
            model="none",
            verified=False,
        )
    )
    db.commit()


def test_select_by_source_does_not_touch_live(session) -> None:
    _seed(session)
    selection = select_alerts(session, sources=["demo", "replay"])

    assert selection.ids == ["DEMO-1", "REPLAY-1", "REPLAY-2"]
    assert selection.counts() == {"demo": 1, "replay": 2}


def test_purge_removes_rows_and_report_but_keeps_live(session) -> None:
    _seed(session)
    selection = select_alerts(session, sources=["demo", "replay"])

    assert purge_alerts(session, selection) == 3
    assert session.scalar(select(func.count()).select_from(Alert)) == 1
    assert session.scalar(select(func.count()).select_from(Report)) == 0
    assert session.get(Alert, "LIVE-1") is not None


def test_purge_one_false_positive_by_id(session) -> None:
    _seed(session)
    selection = select_alerts(session, ids=["LIVE-1"])

    assert selection.ids == ["LIVE-1"]
    assert purge_alerts(session, selection) == 1
    assert session.get(Alert, "LIVE-1") is None


def test_purge_all_is_explicit_and_empties_the_table(session) -> None:
    _seed(session)
    selection = select_alerts(session, purge_all=True)

    assert len(selection.rows) == 4
    assert purge_alerts(session, selection) == 4
    assert session.scalar(select(func.count()).select_from(Alert)) == 0


def test_empty_filter_is_refused(session) -> None:
    _seed(session)
    with pytest.raises(ValueError):
        select_alerts(session)
