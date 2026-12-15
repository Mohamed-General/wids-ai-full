"""HTTP routes. Thin: all logic lives in ``backend.services.alerts``."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ai_agent.analyst import Analyst
from ai_agent.ollama_client import OllamaClient
from backend import notify
from backend.schemas import (
    AlertIn,
    AlertOut,
    HealthOut,
    IncidentAnalyzeIn,
    IncidentAnalyzeOut,
    PageOut,
    ReportOut,
    StatsOut,
)
from backend.services import alerts as service
from backend.services.correlation import build_incidents
from backend.services.incident_analysis import analyze_incident, incident_summary
from config.settings import get_settings

router = APIRouter(prefix="/api", tags=["alerts"])


def get_session(request: Request) -> Iterator[Session]:
    factory = request.app.state.session_factory
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _build_analyst(use_model: bool) -> Analyst:
    """Use the local model only when it is actually reachable."""
    if not use_model:
        return Analyst()
    settings = get_settings()
    client = OllamaClient(
        base_url=settings.ollama_base_url,
        model=settings.ollama_model,
        timeout_seconds=settings.ollama_timeout_seconds,
    )
    if not client.is_available():
        client.close()
        return Analyst()
    return Analyst(llm=client)


@router.get("/health", response_model=HealthOut)
def health(request: Request, session: Session = Depends(get_session)) -> HealthOut:
    counts = service.stats(session)
    return HealthOut(
        alerts=counts.total,
        reports=counts.reports,
        db=str(request.app.state.db_url),
    )


@router.get("/alerts", response_model=PageOut)
def list_alerts(
    session: Session = Depends(get_session),
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low)$"),
    type: str | None = Query(default=None, pattern="^(deauth|evil_twin|rogue_ap|beacon_flood|scanning|auth_anomaly)$"),
    since: datetime | None = None,
    q: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> PageOut:
    rows, total = service.list_alerts(
        session, severity=severity, attack_type=type, since=since, q=q, limit=limit, offset=offset
    )
    return PageOut(items=[service.to_out(row) for row in rows], total=total)


@router.get("/incidents")
def list_incidents(
    session: Session = Depends(get_session),
    limit: int = Query(default=500, ge=1, le=2000),
    gap_seconds: int = Query(default=600, ge=30, le=3600),
) -> dict:
    """Correlate recent alerts into incidents (one row per campaign)."""
    rows, _ = service.list_alerts(session, limit=limit)
    items = [service.to_out(row).model_dump() for row in rows]
    incidents = build_incidents(items, gap_seconds=gap_seconds)
    return {"total": len(incidents), "items": [item.as_dict() for item in incidents]}


@router.post("/incidents/analyze", response_model=IncidentAnalyzeOut)
def analyze_incident_alerts(payload: IncidentAnalyzeIn, session: Session = Depends(get_session)) -> IncidentAnalyzeOut:
    """Explain one incident once: all of its alerts become a single evidence bundle."""
    alerts = service.get_alerts(session, payload.alert_ids)
    if not alerts:
        raise HTTPException(status_code=404, detail="none of the given alerts exist")

    analyst = _build_analyst(payload.use_model)
    try:
        report = analyze_incident(alerts, analyst)
    finally:
        if analyst.llm is not None:
            analyst.llm.close()

    return IncidentAnalyzeOut(
        incident=incident_summary(alerts),
        report=ReportOut(**report.model_dump(), created_at=datetime.now(timezone.utc)),
    )


@router.post("/alerts", response_model=AlertOut, status_code=201)
def create_alert(
    payload: AlertIn,
    background: BackgroundTasks,
    session: Session = Depends(get_session),
) -> AlertOut:
    try:
        alert = service.create_alert(session, payload)
    except service.DuplicateAlert:
        raise HTTPException(status_code=409, detail=f"alert {payload.alert_id} already exists")
    except IntegrityError:
        raise HTTPException(status_code=409, detail="alert violates a database constraint")
    # Commit before the response, not only in the dependency teardown: the live
    # monitor calls /analyze immediately after this 201, and a teardown commit
    # can land after that request, making it see "alert not found" (the 404s in
    # the monitor log). The teardown commit then becomes a no-op.
    session.commit()
    background.add_task(notify.send_alert, payload.model_dump())
    return service.to_out(alert)


@router.get("/alerts/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: str, session: Session = Depends(get_session)) -> AlertOut:
    alert = service.get_alert(session, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"alert {alert_id} not found")
    return service.to_out(alert)


@router.get("/alerts/{alert_id}/report", response_model=ReportOut)
def get_report(alert_id: str, session: Session = Depends(get_session)) -> ReportOut:
    alert = service.get_alert(session, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"alert {alert_id} not found")
    if alert.report is None:
        raise HTTPException(status_code=404, detail=f"alert {alert_id} has no report yet")
    report = alert.report
    return ReportOut(
        alert_id=report.alert_id,
        summary=report.summary,
        why=report.why,
        limits=report.limits,
        severity=report.severity,
        probability=alert.conf,
        generated_by=report.generated_by,
        model=report.model,
        verified=report.verified,
        notes=report.notes,
        created_at=report.created_at,
    )


@router.post("/alerts/{alert_id}/analyze", response_model=ReportOut)
def analyze(
    alert_id: str,
    use_model: bool = Query(default=True),
    session: Session = Depends(get_session),
) -> ReportOut:
    alert = service.get_alert(session, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"alert {alert_id} not found")

    analyst = _build_analyst(use_model)
    try:
        report = service.analyze_alert(session, alert, analyst)
    finally:
        if analyst.llm is not None:
            analyst.llm.close()

    # Same reason as create_alert: make the report visible before the response
    # so an immediate GET /report cannot race the dependency teardown.
    session.commit()
    return ReportOut(
        alert_id=report.alert_id,
        summary=report.summary,
        why=report.why,
        limits=report.limits,
        severity=report.severity,
        probability=alert.conf,
        generated_by=report.generated_by,
        model=report.model,
        verified=report.verified,
        notes=report.notes,
        created_at=report.created_at,
    )


@router.get("/stats", response_model=StatsOut)
def get_stats(session: Session = Depends(get_session)) -> StatsOut:
    return service.stats(session)
