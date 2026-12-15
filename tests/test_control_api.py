"""Tests for the browser control endpoints.

systemd is faked: these tests verify the permission model and the HTTP contract,
not the host's init system.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from backend import control
from backend.main import create_app
from config.settings import get_settings


@pytest.fixture(autouse=True)
def _reset_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(control, "_ai_ready", lambda: False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture()
def client(tmp_path) -> Iterator[TestClient]:
    app = create_app(db_url=f"sqlite:///{(tmp_path / 'control.db').as_posix()}")
    with TestClient(app) as test_client:
        yield test_client


def _ok(*args: str, timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args, 0, stdout="", stderr="")


def test_status_reports_missing_systemd(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(control.shutil, "which", lambda name: None)
    body = client.get("/api/control/status").json()
    assert body["available"] is False
    assert body["active"] is False
    assert "systemd" in body["detail"]
    assert body["iface"] == "wlan0"


def test_status_reads_active_unit(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_systemctl(*args: str, timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
        if args[0] == "is-active":
            return subprocess.CompletedProcess(args, 0, stdout="active\n", stderr="")
        return subprocess.CompletedProcess(args, 0, stdout="enabled\n", stderr="")

    monkeypatch.setattr(control, "_systemctl", fake_systemctl)
    monkeypatch.setattr(control.shutil, "which", lambda name: "/usr/bin/systemctl")
    body = client.get("/api/control/status").json()
    assert body["available"] is True
    assert body["active"] is True
    assert body["enabled"] is True


def test_start_allowed_from_loopback_without_token(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str]] = []

    def fake_systemctl(*args: str, timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
        calls.append((args[0], args[1]))
        stdout = "active\n" if args[0] == "is-active" else "enabled\n"
        return subprocess.CompletedProcess(args, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(control, "_systemctl", fake_systemctl)
    monkeypatch.setattr(control.shutil, "which", lambda name: "/usr/bin/systemctl")

    response = client.post("/api/control/start")
    assert response.status_code == 200, response.text
    assert response.json()["active"] is True
    assert ("start", control.SERVICE) in calls


def test_start_denied_from_remote_without_token(tmp_path) -> None:
    app = create_app(db_url=f"sqlite:///{(tmp_path / 'remote.db').as_posix()}")
    with TestClient(app, client=("192.168.1.50", 5000)) as remote:
        response = remote.post("/api/control/start")
    assert response.status_code == 403
    assert "loopback" in response.json()["detail"]


def test_token_required_when_configured(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WIDS_CONTROL_TOKEN", "s3cret-token")
    get_settings.cache_clear()
    monkeypatch.setattr(control, "_systemctl", _ok)
    monkeypatch.setattr(control.shutil, "which", lambda name: "/usr/bin/systemctl")

    denied = client.post("/api/control/stop")
    assert denied.status_code == 401

    wrong = client.post("/api/control/stop", headers={"X-WIDS-Token": "nope"})
    assert wrong.status_code == 401

    allowed = client.post("/api/control/stop", headers={"X-WIDS-Token": "s3cret-token"})
    assert allowed.status_code == 200, allowed.text


def test_systemctl_failure_is_503(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def failing(*args: str, timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="Unit not found")

    monkeypatch.setattr(control, "_systemctl", failing)
    monkeypatch.setattr(control.shutil, "which", lambda name: "/usr/bin/systemctl")

    response = client.post("/api/control/restart")
    assert response.status_code == 503
    assert "Unit not found" in response.json()["detail"]
