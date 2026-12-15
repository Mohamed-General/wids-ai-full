"""Telegram delivery: every alert is sent, and 429 responses are retried."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from pydantic import SecretStr

from backend import notify

PAYLOAD = {
    "alert_id": "ALT-1",
    "attack_type": "rogue_ap",
    "severity": "medium",
    "ssid": "LabNet",
    "bssid": "1C:3B:F3:AA:72:42",
    "channel": 11,
    "rssi_dbm": -60,
    "frames": 40,
    "window_seconds": 5,
    "model_probability": 0.4,
    "timestamp": "2026-12-03T08:00:00+00:00",
}


@pytest.fixture(autouse=True)
def _clean_state(monkeypatch: pytest.MonkeyPatch) -> None:
    notify.reset_throttle()
    monkeypatch.setattr(
        notify,
        "get_settings",
        lambda: SimpleNamespace(
            telegram_bot_token=SecretStr("test-token"),
            telegram_chat_id="123",
        ),
    )
    yield
    notify.reset_throttle()


def test_cooldown_defaults_to_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WIDS_TELEGRAM_COOLDOWN", raising=False)
    assert notify._cooldown_seconds() == 0.0


def test_cooldown_can_be_reenabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WIDS_TELEGRAM_COOLDOWN", "60")
    assert notify._cooldown_seconds() == 60.0


def test_every_alert_is_sent_when_throttle_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WIDS_TELEGRAM_COOLDOWN", raising=False)
    sent: list[dict[str, object]] = []

    def fake_post(url: str, json: dict[str, object], timeout: float) -> SimpleNamespace:
        sent.append(json)
        return SimpleNamespace(status_code=200)

    monkeypatch.setattr(notify.httpx, "post", fake_post)

    assert notify.send_alert(PAYLOAD) is True
    assert notify.send_alert(PAYLOAD) is True
    assert len(sent) == 2
    assert all("تم كتم" not in str(message["text"]) for message in sent)


def test_throttle_still_works_when_explicitly_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WIDS_TELEGRAM_COOLDOWN", "60")
    sent: list[dict[str, object]] = []
    monkeypatch.setattr(
        notify.httpx,
        "post",
        lambda url, json, timeout: sent.append(json) or SimpleNamespace(status_code=200),
    )

    assert notify.send_alert(PAYLOAD, now=100.0) is True
    assert notify.send_alert(PAYLOAD, now=101.0) is False
    assert len(sent) == 1


def test_rate_limited_message_is_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WIDS_TELEGRAM_COOLDOWN", raising=False)
    responses = [
        SimpleNamespace(status_code=429, json=lambda: {"parameters": {"retry_after": 0}}),
        SimpleNamespace(status_code=200),
    ]
    sent: list[dict[str, object]] = []
    monkeypatch.setattr(
        notify.httpx,
        "post",
        lambda url, json, timeout: sent.append(json) or responses.pop(0),
    )
    monkeypatch.setattr(notify.time, "sleep", lambda seconds: None)

    assert notify.send_alert(PAYLOAD) is True
    assert len(sent) == 2
