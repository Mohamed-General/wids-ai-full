"""Group alerts into incidents so one campaign is not forty rows."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping

DEFAULT_GAP_SECONDS = 600
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _ts(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    text = str(value).replace("Z", "+00:00")
    return datetime.fromisoformat(text)


@dataclass(frozen=True)
class Incident:
    """A run of alerts on one BSSID with no long gap between them."""

    bssid: str
    ssid: str | None
    start: datetime
    end: datetime
    alert_ids: tuple[str, ...]
    types: tuple[str, ...]
    frames: int
    severity: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "bssid": self.bssid,
            "ssid": self.ssid,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "alerts": len(self.alert_ids),
            "alert_ids": list(self.alert_ids),
            "types": list(self.types),
            "frames": self.frames,
            "severity": self.severity,
        }


def _make(bssid: str, run: list[tuple[datetime, Mapping[str, Any]]]) -> Incident:
    alerts = [item[1] for item in run]
    types = tuple(sorted({str(a.get("type") or "unknown") for a in alerts}))
    severity = max(
        (str(a.get("severity") or "low") for a in alerts),
        key=lambda value: SEVERITY_RANK.get(value, 0),
    )
    ssid = next((a.get("ssid") for a in alerts if a.get("ssid")), None)
    return Incident(
        bssid=bssid,
        ssid=ssid,
        start=run[0][0],
        end=run[-1][0],
        alert_ids=tuple(str(a.get("id") or "") for a in alerts),
        types=types,
        frames=sum(int(a.get("frames") or 0) for a in alerts),
        severity=severity,
    )


def build_incidents(
    alerts: Iterable[Mapping[str, Any]],
    gap_seconds: int = DEFAULT_GAP_SECONDS,
) -> list[Incident]:
    """Split alerts per BSSID into runs separated by ``gap_seconds``."""
    if gap_seconds < 1:
        raise ValueError("gap_seconds must be positive")
    groups: dict[str, list[tuple[datetime, Mapping[str, Any]]]] = {}
    for alert in alerts:
        bssid = str(alert.get("bssid") or "").lower()
        if not bssid:
            continue
        groups.setdefault(bssid, []).append((_ts(alert.get("ts")), alert))

    incidents: list[Incident] = []
    gap = timedelta(seconds=gap_seconds)
    for bssid, items in groups.items():
        items.sort(key=lambda item: item[0])
        run: list[tuple[datetime, Mapping[str, Any]]] = []
        for item in items:
            if run and item[0] - run[-1][0] > gap:
                incidents.append(_make(bssid, run))
                run = []
            run.append(item)
        if run:
            incidents.append(_make(bssid, run))
    incidents.sort(key=lambda incident: incident.start, reverse=True)
    return incidents
