"""Alert persistence, filtering and analysis orchestration."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from ai_agent.analyst import Analyst
from ai_agent.schemas import AlertEvidence
from ai_agent.templates import severity_for
from backend.database.models import Alert, Report
from backend.schemas import AlertIn, AlertOut, StatsOut


class DuplicateAlert(ValueError):
    """Raised when an alert id already exists."""


def _naive_utc(value: datetime) -> datetime:
    """SQLite stores naive UTC; compare like with like."""
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def create_alert(session: Session, payload: AlertIn) -> Alert:
    if session.get(Alert, payload.alert_id) is not None:
        raise DuplicateAlert(payload.alert_id)

    evidence = AlertEvidence.model_validate(payload.model_dump(exclude={"source"}))
    alert = Alert(
        id=payload.alert_id,
        ts=_naive_utc(payload.timestamp or datetime.now(timezone.utc)),
        type=payload.attack_type,
        severity=payload.severity or severity_for(evidence),
        ssid=payload.ssid,
        bssid=payload.bssid,
        src=payload.source_mac,
        dst=payload.destination_mac,
        channel=payload.channel,
        rssi=payload.rssi_dbm,
        frames=payload.frames,
        window_s=payload.window_seconds,
        conf=payload.model_probability,
        rule=payload.rule,
        model=payload.model_name,
        source=payload.source,
    )
    session.add(alert)
    session.flush()
    return alert


def get_alert(session: Session, alert_id: str) -> Alert | None:
    return session.get(Alert, alert_id, options=[joinedload(Alert.report)])


def get_alerts(session: Session, alert_ids: list[str]) -> list[Alert]:
    """Fetch several alerts by id, skipping ids that no longer exist."""
    if not alert_ids:
        return []
    stmt = (
        select(Alert)
        .where(Alert.id.in_(alert_ids))
        .options(joinedload(Alert.report))
    )
    return list(session.scalars(stmt).all())


def list_alerts(
    session: Session,
    *,
    severity: str | None = None,
    attack_type: str | None = None,
    since: datetime | None = None,
    q: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[Alert], int]:
    conditions = []
    if severity:
        conditions.append(Alert.severity == severity)
    if attack_type:
        conditions.append(Alert.type == attack_type)
    if since:
        conditions.append(Alert.ts >= _naive_utc(since))
    if q:
        needle = f"%{q.lower()}%"
        conditions.append(
            or_(
                func.lower(Alert.id).like(needle),
                func.lower(func.coalesce(Alert.ssid, "")).like(needle),
                func.lower(Alert.bssid).like(needle),
                func.lower(Alert.src).like(needle),
                func.lower(Alert.rule).like(needle),
            )
        )

    total = session.scalar(select(func.count()).select_from(Alert).where(*conditions)) or 0
    rows = session.scalars(
        select(Alert)
        .where(*conditions)
        .options(joinedload(Alert.report))
        .order_by(Alert.ts.desc())
        .limit(max(1, min(limit, 500)))
        .offset(max(0, offset))
    ).all()
    return list(rows), int(total)


def analyze_alert(
    session: Session,
    alert: Alert,
    analyst: Analyst | None = None,
) -> Report:
    """Run the analyst on a stored alert and upsert its report."""
    evidence = to_evidence(alert)
    report = (analyst or Analyst()).analyze(evidence)

    stored = session.get(Report, alert.id)
    if stored is None:
        stored = Report(alert_id=alert.id, **report.model_dump(exclude={"alert_id", "lang", "probability"}))
        session.add(stored)
    else:
        stored.summary = report.summary
        stored.why = report.why
        stored.limits = report.limits
        stored.severity = report.severity
        stored.generated_by = report.generated_by
        stored.model = report.model
        stored.verified = report.verified
        stored.notes = report.notes
    session.flush()
    return stored


def to_evidence(alert: Alert) -> AlertEvidence:
    return AlertEvidence(
        alert_id=alert.id,
        timestamp=alert.ts,
        attack_type=alert.type,  # type: ignore[arg-type]
        severity=alert.severity,  # type: ignore[arg-type]
        ssid=alert.ssid,
        bssid=alert.bssid,
        source_mac=alert.src,
        destination_mac=alert.dst,
        channel=alert.channel,
        rssi_dbm=alert.rssi,
        frames=alert.frames,
        window_seconds=alert.window_s,
        rule=alert.rule,
        model_name=alert.model,
        model_probability=alert.conf,
    )


def to_out(alert: Alert) -> AlertOut:
    report = alert.report
    return AlertOut(
        id=alert.id,
        ts=alert.ts,
        type=alert.type,
        severity=alert.severity,
        ssid=alert.ssid,
        bssid=alert.bssid,
        channel=alert.channel,
        rssi=alert.rssi,
        src=alert.src,
        dst=alert.dst,
        frames=alert.frames,
        window_s=alert.window_s,
        conf=alert.conf,
        rule=alert.rule,
        model=alert.model,
        source=alert.source,
        verified=bool(report.verified) if report else False,
        ai=report.as_ai() if report else None,
    )


def stats(session: Session) -> StatsOut:
    cutoff = _naive_utc(datetime.now(timezone.utc) - timedelta(hours=24))
    total = session.scalar(select(func.count()).select_from(Alert)) or 0
    last_24h = session.scalar(select(func.count()).select_from(Alert).where(Alert.ts >= cutoff)) or 0
    by_severity = dict(
        session.execute(select(Alert.severity, func.count()).group_by(Alert.severity)).all()
    )
    by_type = dict(session.execute(select(Alert.type, func.count()).group_by(Alert.type)).all())
    reports = session.scalar(select(func.count()).select_from(Report)) or 0
    verified_reports = (
        session.scalar(select(func.count()).select_from(Report).where(Report.verified.is_(True))) or 0
    )
    return StatsOut(
        total=int(total),
        last_24h=int(last_24h),
        by_severity={str(k): int(v) for k, v in by_severity.items()},
        by_type={str(k): int(v) for k, v in by_type.items()},
        reports=int(reports),
        verified_reports=int(verified_reports),
    )
