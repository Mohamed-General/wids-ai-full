"""Analyze a whole incident once, instead of one report per alert.

An incident is a run of alerts on the same BSSID. Sending forty near-identical
alerts to the model wastes time and produces forty near-identical reports, so
the alerts are merged into a single evidence bundle first.

The merged report is not persisted: ``reports`` is keyed by ``alert_id``, and an
incident is a view over alerts, not a row. Callers get the report in the
response and can re-run it whenever the incident changes.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from ai_agent.analyst import Analyst
from ai_agent.schemas import AlertEvidence, AnalysisReport
from backend.database.models import Alert

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
BROADCAST = "ff:ff:ff:ff:ff:ff"


def _most_common(values: Iterable[str | None], fallback: str) -> str:
    counts = Counter(str(value).lower() for value in values if value)
    if not counts:
        return fallback
    return counts.most_common(1)[0][0]


def _dominant_type(alerts: Sequence[Alert]) -> str:
    """Most frequent attack type; ties go to the more severe one."""
    counts = Counter(alert.type for alert in alerts)
    best = max(
        counts.items(),
        key=lambda item: (item[1], SEVERITY_RANK.get(item[0], 0)),
    )
    return best[0]


def incident_id(alerts: Sequence[Alert]) -> str:
    """A stable, filesystem-safe id for this bundle of alerts."""
    first = alerts[0]
    bssid = str(first.bssid).replace(":", "").replace("-", "").lower()
    stamp = first.ts.strftime("%Y%m%dT%H%M%S")
    return f"incident-{bssid}-{stamp}"


def merge_evidence(alerts: Sequence[Alert]) -> AlertEvidence:
    """Fold many alerts into one evidence bundle the analyst can read."""
    if not alerts:
        raise ValueError("cannot merge an empty incident")

    ordered = sorted(alerts, key=lambda alert: alert.ts)
    start, end = ordered[0].ts, ordered[-1].ts
    span = int((end - start).total_seconds())
    window = span if span > 0 else max(int(ordered[0].window_s), 1)
    types = sorted({alert.type for alert in ordered})

    return AlertEvidence(
        alert_id=incident_id(ordered),
        timestamp=start,
        attack_type=_dominant_type(ordered),  # type: ignore[arg-type]
        severity=max(
            (alert.severity for alert in ordered),
            key=lambda value: SEVERITY_RANK.get(value, 0),
        ),  # type: ignore[arg-type]
        ssid=next((alert.ssid for alert in ordered if alert.ssid), None),
        bssid=str(ordered[0].bssid).lower(),
        source_mac=_most_common((alert.src for alert in ordered), BROADCAST),
        destination_mac=_most_common((alert.dst for alert in ordered), BROADCAST),
        channel=next((alert.channel for alert in ordered if alert.channel), None),
        rssi_dbm=max(
            (alert.rssi for alert in ordered if alert.rssi is not None),
            default=None,
        ),
        frames=sum(int(alert.frames) for alert in ordered),
        window_seconds=window,
        rule=f"{len(ordered)} alerts correlated: {', '.join(types)}"[:200],
        model_name=_most_common((alert.model for alert in ordered), "correlation"),
        model_probability=max(float(alert.conf) for alert in ordered),
    )


def analyze_incident(
    alerts: Sequence[Alert],
    analyst: Analyst | None = None,
) -> AnalysisReport:
    """One validated report for the whole incident."""
    evidence = merge_evidence(alerts)
    report = (analyst or Analyst()).analyze(evidence)
    return report


def incident_summary(alerts: Sequence[Alert]) -> dict[str, Any]:
    """Counts the UI shows next to the report, derived from the same alerts."""
    ordered = sorted(alerts, key=lambda alert: alert.ts)
    types = Counter(alert.type for alert in ordered)
    return {
        "incident_id": incident_id(ordered),
        "alerts": len(ordered),
        "types": dict(sorted(types.items())),
        "start": ordered[0].ts.replace(tzinfo=timezone.utc).isoformat(),
        "end": ordered[-1].ts.replace(tzinfo=timezone.utc).isoformat(),
        "frames": sum(int(alert.frames) for alert in ordered),
        "severity": max(
            (alert.severity for alert in ordered),
            key=lambda value: SEVERITY_RANK.get(value, 0),
        ),
    }
