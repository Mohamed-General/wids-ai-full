"""Incident merging: many alerts become one evidence bundle."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from backend.database.models import Alert
from backend.services.incident_analysis import (
    analyze_incident,
    incident_id,
    incident_summary,
    merge_evidence,
)

BASE = datetime(2026, 12, 16, 12, 0)


def make_alert(index: int, minutes: int, **overrides) -> Alert:
    data = {
        "id": f"A{index}",
        "ts": BASE + timedelta(minutes=minutes),
        "type": "deauth",
        "severity": "high",
        "ssid": "HomeNet",
        "bssid": "AA:BB:CC:DD:EE:FF",
        "src": "11:11:11:11:11:11",
        "dst": "ff:ff:ff:ff:ff:ff",
        "channel": 6,
        "rssi": -55,
        "frames": 40,
        "window_s": 30,
        "conf": 0.8,
        "rule": "deauth burst",
        "model": "detector",
        "source": "live",
    }
    data.update(overrides)
    return Alert(**data)


def test_frames_and_window_are_merged() -> None:
    evidence = merge_evidence([make_alert(0, 0), make_alert(1, 5)])
    assert evidence.frames == 80
    assert evidence.window_seconds == 300


def test_worst_severity_wins() -> None:
    evidence = merge_evidence(
        [make_alert(0, 0, severity="medium"), make_alert(1, 1, severity="critical")]
    )
    assert evidence.severity == "critical"


def test_dominant_type_wins_and_rule_lists_all_types() -> None:
    alerts = [
        make_alert(0, 0, type="deauth"),
        make_alert(1, 1, type="deauth"),
        make_alert(2, 2, type="auth_anomaly"),
    ]
    evidence = merge_evidence(alerts)
    assert evidence.attack_type == "deauth"
    assert "auth_anomaly" in evidence.rule
    assert evidence.rule.startswith("3 alerts correlated")


def test_single_alert_keeps_its_own_window() -> None:
    evidence = merge_evidence([make_alert(0, 0, window_s=45)])
    assert evidence.window_seconds == 45


def test_strongest_signal_and_best_confidence_are_used() -> None:
    evidence = merge_evidence(
        [make_alert(0, 0, rssi=-70, conf=0.6), make_alert(1, 1, rssi=-45, conf=0.95)]
    )
    assert evidence.rssi_dbm == -45
    assert evidence.model_probability == 0.95


def test_incident_id_is_short_and_safe() -> None:
    alerts = [make_alert(0, 0), make_alert(1, 2)]
    value = incident_id(alerts)
    assert value.startswith("incident-aabbccddeeff-")
    assert len(value) <= 64
    assert ":" not in value


def test_empty_incident_is_rejected() -> None:
    with pytest.raises(ValueError):
        merge_evidence([])


def test_analysis_runs_once_for_the_whole_incident() -> None:
    report = analyze_incident([make_alert(0, 0), make_alert(1, 3)])
    assert report.alert_id.startswith("incident-")
    assert report.summary
    assert report.why and report.limits


def test_summary_counts_types() -> None:
    summary = incident_summary(
        [make_alert(0, 0, type="deauth"), make_alert(1, 1, type="deauth"), make_alert(2, 2, type="scanning")]
    )
    assert summary["alerts"] == 3
    assert summary["types"] == {"deauth": 2, "scanning": 1}
    assert summary["frames"] == 120
