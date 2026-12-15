"""Browser control for the capture service.

The API runs as a normal user; the capture runs as the root-owned systemd unit
``wids-monitor``. This router only asks systemd to start or stop that unit, so
the web layer never gets raw capture privileges.

Authentication:

* if ``WIDS_CONTROL_TOKEN`` is set, every start/stop call must send it in the
  ``X-WIDS-Token`` header (constant-time comparison);
* if it is not set, start/stop is accepted only from loopback clients. Read-only
  status stays public so a dashboard on the LAN can display the state.
"""

from __future__ import annotations

import secrets
import shutil
import subprocess

import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from config.settings import get_settings

router = APIRouter(prefix="/api/control", tags=["control"])

SERVICE = "wids-monitor"
SYSTEMCTL = "systemctl"
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost", "testclient"}


class ControlStatus(BaseModel):
    """State shown by the dashboard control panel."""

    available: bool
    active: bool
    enabled: bool
    service: str
    iface: str
    channel: int | None
    ai_ready: bool
    detail: str | None = None


def _systemctl(*args: str, timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    """Run systemctl and return the completed process.

    Raises FileNotFoundError when systemd is not installed (Windows dev host).
    """
    return subprocess.run(
        [SYSTEMCTL, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _service_flags() -> tuple[bool, bool, bool, str | None]:
    """Return (available, active, enabled, detail)."""
    if shutil.which(SYSTEMCTL) is None:
        return False, False, False, "systemd is not available on this host"

    active_result = _systemctl("is-active", SERVICE)
    enabled_result = _systemctl("is-enabled", SERVICE)
    active = active_result.stdout.strip() == "active"
    enabled = enabled_result.stdout.strip() in {"enabled", "static", "alias"}
    detail = None
    if not active and active_result.returncode not in (0, 3):
        detail = (active_result.stderr or active_result.stdout).strip()[:200] or None
    return True, active, enabled, detail


def _ai_ready() -> bool:
    """Check Ollama without making the status endpoint slow when it is down."""
    try:
        response = httpx.get(f"{get_settings().ollama_base_url}/api/tags", timeout=1.5)
        return response.status_code == 200
    except httpx.HTTPError:
        return False


def _status() -> ControlStatus:
    settings = get_settings()
    available, active, enabled, detail = _service_flags()
    return ControlStatus(
        available=available,
        active=active,
        enabled=enabled,
        service=SERVICE,
        iface=settings.capture_iface,
        channel=settings.capture_channel,
        ai_ready=_ai_ready(),
        detail=detail,
    )


def _require_control(request: Request) -> None:
    settings = get_settings()
    token = settings.control_token.get_secret_value() if settings.control_token else ""
    if token:
        supplied = request.headers.get("x-wids-token", "")
        if not secrets.compare_digest(supplied, token):
            raise HTTPException(status_code=401, detail="missing or invalid X-WIDS-Token")
        return

    host = request.client.host if request.client else ""
    if host not in LOOPBACK_HOSTS:
        raise HTTPException(
            status_code=403,
            detail="control is loopback-only; set WIDS_CONTROL_TOKEN to allow remote control",
        )


@router.get("/status", response_model=ControlStatus)
def control_status() -> ControlStatus:
    """Current capture service state (read-only, safe to poll)."""
    return _status()


def _act(action: str) -> ControlStatus:
    try:
        result = _systemctl(action, SERVICE)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail="systemctl not available") from exc
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=503, detail="systemctl timed out") from exc

    if result.returncode != 0:
        message = (result.stderr or result.stdout).strip()[:200] or f"exit {result.returncode}"
        raise HTTPException(status_code=503, detail=f"systemctl {action} failed: {message}")
    return _status()


@router.post("/start", response_model=ControlStatus)
def start_capture(request: Request) -> ControlStatus:
    """Start the root-owned capture unit."""
    _require_control(request)
    return _act("start")


@router.post("/stop", response_model=ControlStatus)
def stop_capture(request: Request) -> ControlStatus:
    """Stop the capture unit. The API and dashboard keep running."""
    _require_control(request)
    return _act("stop")


@router.post("/restart", response_model=ControlStatus)
def restart_capture(request: Request) -> ControlStatus:
    """Restart the capture unit, e.g. after changing the channel."""
    _require_control(request)
    return _act("restart")
