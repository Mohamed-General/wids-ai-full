"""API request/response models.

``AlertIn`` reuses :class:`ai_agent.schemas.AlertEvidence` so the detector, the
database and the analyst all speak one contract. ``AlertOut`` mirrors the
dashboard contract in ``dashboard/README.md`` exactly.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_serializer

from ai_agent.schemas import AlertEvidence, AnalysisReport


class AlertIn(AlertEvidence):
    """Evidence posted by a detector or the replay loader."""

    source: Literal["demo", "replay", "live"] = "demo"


class ReportOut(AnalysisReport):
    created_at: datetime | None = None


class IncidentAnalyzeIn(BaseModel):
    """The alerts of one incident, analysed as a single bundle."""

    alert_ids: list[str] = Field(min_length=1, max_length=200)
    use_model: bool = True


class IncidentAnalyzeOut(BaseModel):
    incident: dict
    report: ReportOut


class AlertOut(BaseModel):
    """The alert shape the dashboard renders."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    ts: datetime
    type: str
    severity: str
    ssid: str | None
    bssid: str
    channel: int | None
    rssi: int | None
    src: str
    dst: str
    frames: int
    window_s: int
    conf: float
    rule: str
    model: str
    source: str
    verified: bool = False
    ai: dict | None = None

    @field_serializer("ts")
    def _serialize_ts(self, value: datetime) -> str:
        """Always emit an explicit UTC offset.

        SQLite stores naive UTC. Without an offset the browser parses the string
        as local time; in UTC-10 that put a just-created alert ten hours in the
        future, so the dashboard's "last 24 h" KPI showed 0.
        """
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()


class StatsOut(BaseModel):
    total: int
    last_24h: int
    by_severity: dict[str, int]
    by_type: dict[str, int]
    reports: int
    verified_reports: int


class HealthOut(BaseModel):
    status: Literal["ok"] = "ok"
    alerts: int
    reports: int
    db: str


class PageOut(BaseModel):
    items: list[AlertOut]
    total: int = Field(ge=0)
