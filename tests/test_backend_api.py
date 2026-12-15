"""API tests against a real SQLite file in a temporary directory.

No server process is started: Starlette's TestClient runs the app in-process with
lifespan, so the schema is created exactly as in production.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from backend.main import create_app

ALERT = {
    "alert_id": "ALT-20261122-0001",
    "timestamp": "2026-11-22T20:00:00Z",
    "attack_type": "deauth",
    "severity": "critical",
    "ssid": "WIDS-LAB",
    "bssid": "A4:2B:8C:1D:77:0E",
    "source_mac": "9C:5C:8E:22:11:3A",
    "destination_mac": "FF:FF:FF:FF:FF:FF",
    "channel": 6,
    "rssi_dbm": -47,
    "frames": 412,
    "window_seconds": 60,
    "rule": "deauth_rate > 50 / 60s",
    "model_name": "demo-rules-v0",
    "model_probability": 0.94,
    "source": "demo",
}


@pytest.fixture()
def client(tmp_path) -> Iterator[TestClient]:
    app = create_app(db_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    with TestClient(app) as test_client:
        yield test_client


def post_alert(client: TestClient, **overrides: object) -> dict:
    payload = {**ALERT, **overrides}
    response = client.post("/api/alerts", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def test_health_on_empty_db(client: TestClient) -> None:
    body = client.get("/api/health").json()
    assert body["status"] == "ok"
    assert body["alerts"] == 0
    assert body["reports"] == 0


def test_create_and_get_alert(client: TestClient) -> None:
    created = post_alert(client)
    assert created["id"] == ALERT["alert_id"]
    assert created["type"] == "deauth"
    # SQLite stores naive UTC; the API must still return an explicit offset so a
    # browser in a non-UTC timezone does not treat a fresh alert as hours old or
    # in the future (it broke the dashboard's 24 h KPI on 2026-12-02).
    assert created["ts"].endswith("+00:00") or created["ts"].endswith("Z")
    assert created["src"] == "9C:5C:8E:22:11:3A"
    assert created["verified"] is False
    assert created["ai"] is None

    fetched = client.get(f"/api/alerts/{ALERT['alert_id']}").json()
    assert fetched == created


def test_duplicate_alert_is_409(client: TestClient) -> None:
    post_alert(client)
    response = client.post("/api/alerts", json=ALERT)
    assert response.status_code == 409


def test_unknown_alert_is_404(client: TestClient) -> None:
    assert client.get("/api/alerts/NOPE").status_code == 404
    assert client.post("/api/alerts/NOPE/analyze").status_code == 404
    assert client.get("/api/alerts/NOPE/report").status_code == 404


def test_invalid_mac_is_422(client: TestClient) -> None:
    response = client.post("/api/alerts", json={**ALERT, "source_mac": "not-a-mac"})
    assert response.status_code == 422


def test_filters_and_search(client: TestClient) -> None:
    post_alert(client)
    post_alert(client, alert_id="ALT-20261122-0002", attack_type="rogue_ap", severity="low", ssid="Cafe")
    post_alert(client, alert_id="ALT-20261122-0003", attack_type="evil_twin", severity="high")

    assert client.get("/api/alerts").json()["total"] == 3
    assert client.get("/api/alerts?severity=critical").json()["total"] == 1
    assert client.get("/api/alerts?type=rogue_ap").json()["total"] == 1
    assert client.get("/api/alerts?q=cafe").json()["total"] == 1
    assert client.get("/api/alerts?since=2026-11-22T21:00:00Z").json()["total"] == 0

    page = client.get("/api/alerts?limit=2").json()
    assert page["total"] == 3
    assert len(page["items"]) == 2


def test_analyze_stores_template_report(client: TestClient) -> None:
    post_alert(client)
    response = client.post(f"/api/alerts/{ALERT['alert_id']}/analyze?use_model=false")
    assert response.status_code == 200, response.text

    report = response.json()
    assert report["generated_by"] == "template"
    assert report["verified"] is True
    assert report["severity"] == "critical"
    assert "412 deauthentication frames" in report["summary"]
    assert report["why"] and report["limits"]

    stored = client.get(f"/api/alerts/{ALERT['alert_id']}/report").json()
    assert stored["summary"] == report["summary"]

    alert = client.get(f"/api/alerts/{ALERT['alert_id']}").json()
    assert alert["verified"] is True
    assert alert["ai"]["en"]["summary"] == report["summary"]
    assert alert["ai"]["model"] == "none"


def test_reanalyze_updates_single_report(client: TestClient) -> None:
    post_alert(client)
    url = f"/api/alerts/{ALERT['alert_id']}/analyze?use_model=false"
    first = client.post(url).json()
    second = client.post(url).json()
    assert first["summary"] == second["summary"]
    assert client.get("/api/stats").json()["reports"] == 1


def test_stats(client: TestClient) -> None:
    post_alert(client)
    post_alert(client, alert_id="ALT-20261122-0002", severity="low", attack_type="scanning")
    client.post(f"/api/alerts/{ALERT['alert_id']}/analyze?use_model=false")

    stats = client.get("/api/stats").json()
    assert stats["total"] == 2
    assert stats["by_severity"] == {"critical": 1, "low": 1}
    assert stats["reports"] == 1
    assert stats["verified_reports"] == 1


def test_beacon_flood_alert_is_accepted_and_analyzed(client: TestClient) -> None:
    created = post_alert(
        client,
        alert_id="ALT-20261203-9001",
        attack_type="beacon_flood",
        severity="high",
        ssid="This LAN is My LAN",
        bssid="3A:30:D2:DE:72:E1",
        source_mac="3A:30:D2:DE:72:E1",
        frames=405,
        window_seconds=5,
        rule=(
            "Protocol: 405 beacon frames (subtype 8) advertising 15 SSIDs from "
            "387 BSSIDs of 900 in 5s"
        ),
        model_probability=0.0,
    )
    assert created["type"] == "beacon_flood"

    filtered = client.get("/api/alerts?type=beacon_flood").json()
    assert filtered["total"] == 1

    report = client.post(
        "/api/alerts/ALT-20261203-9001/analyze?use_model=false"
    ).json()
    assert report["generated_by"] == "template"
    assert "beacon frames" in report["summary"]
    assert any("BSSIDs" in reason or "SSID" in reason for reason in report["why"])
