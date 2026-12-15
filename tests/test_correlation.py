"""Correlation tests: alerts in, incidents out."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from backend.services.correlation import build_incidents

BASE = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)


def alert(index: int, minutes: int, **overrides) -> dict:
    data = {
        "id": f"A{index}",
        "ts": (BASE + timedelta(minutes=minutes)).isoformat(),
        "bssid": "AA:BB:CC:DD:EE:FF",
        "ssid": "HomeNet",
        "type": "deauth",
        "severity": "high",
        "frames": 50,
    }
    data.update(overrides)
    return data


def test_alerts_within_gap_form_one_incident() -> None:
    incidents = build_incidents([alert(0, 0), alert(1, 2), alert(2, 4)])
    assert len(incidents) == 1
    assert incidents[0].alert_ids == ("A0", "A1", "A2")
    assert incidents[0].frames == 150


def test_long_gap_splits_incidents() -> None:
    incidents = build_incidents([alert(0, 0), alert(1, 30)], gap_seconds=600)
    assert len(incidents) == 2


def test_different_bssids_are_separate() -> None:
    incidents = build_incidents(
        [alert(0, 0), alert(1, 1, bssid="11:22:33:44:55:66")]
    )
    assert len(incidents) == 2


def test_types_and_worst_severity_merge() -> None:
    incidents = build_incidents(
        [
            alert(0, 0, type="deauth", severity="medium"),
            alert(1, 1, type="auth_anomaly", severity="critical"),
        ]
    )
    assert incidents[0].types == ("auth_anomaly", "deauth")
    assert incidents[0].severity == "critical"


def test_empty_input_returns_no_incidents() -> None:
    assert build_incidents([]) == []
