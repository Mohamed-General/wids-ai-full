"""Optional Telegram notifications for newly stored alerts.

Disabled unless ``WIDS_TELEGRAM_BOT_TOKEN`` and ``WIDS_TELEGRAM_CHAT_ID`` are
set. The token is never logged, and a failed notification never fails storage.

Every stored alert produces a notification. Throttling is **off by default**
(``WIDS_TELEGRAM_COOLDOWN=0``), so a sustained attack sends one Telegram message
per window instead of a summary. Setting the variable to a positive number of
seconds restores the old behaviour: the first alert is sent, the following ones
inside the cooldown are counted, and the next one reports how many were
suppressed.

Telegram may answer HTTP 429 when a burst exceeds its rate limit. A 429 is
retried (up to three times) using the ``retry_after`` value Telegram returns, so
an alert is not silently dropped by the sender.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any, Mapping

import httpx

from config.settings import get_settings

LOGGER = logging.getLogger(__name__)
API_ROOT = "https://api.telegram.org"

LABELS = {
    "deauth": "Deauthentication",
    "evil_twin": "Evil Twin",
    "rogue_ap": "Rogue AP",
    "beacon_flood": "Beacon flood",
    "auth_anomaly": "Authentication anomaly",
    "scanning": "Suspicious scanning",
}


def _cooldown_seconds() -> float:
    """Read the throttle window, read lazily so tests can change the env.

    Defaults to 0: every alert is delivered. A positive value re-enables the
    per-source cooldown for operators who prefer summaries.
    """
    raw = os.environ.get("WIDS_TELEGRAM_COOLDOWN", "0").strip() or "0"
    try:
        return max(0.0, float(raw))
    except ValueError:
        LOGGER.warning("invalid WIDS_TELEGRAM_COOLDOWN=%r, using 0", raw)
        return 0.0


_LOCK = threading.Lock()
#: key -> (monotonic time of the last sent alert, alerts suppressed since then)
_STATE: dict[str, tuple[float, int]] = {}


def reset_throttle() -> None:
    """Forget all throttle state (used by tests and after a configuration change)."""
    with _LOCK:
        _STATE.clear()


def _throttle_key(payload: Mapping[str, Any]) -> str:
    """Group alerts that describe the same attacker against the same AP."""
    attack = str(payload.get("attack_type") or "unknown")
    identity = payload.get("bssid") or payload.get("source_mac") or payload.get("alert_id") or ""
    return f"{attack}|{identity}"


def _escape(value: Any) -> str:
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _retry_after(response: httpx.Response) -> float:
    """Seconds Telegram asked us to wait, capped so a worker cannot hang."""
    try:
        value = response.json()["parameters"]["retry_after"]
        return min(max(float(value), 0.0), 30.0)
    except (ValueError, KeyError, TypeError):
        return 2.0


def format_alert(payload: Mapping[str, Any], suppressed: int = 0) -> str:
    """Build an HTML Telegram message from an alert payload."""
    attack = str(payload.get("attack_type", "unknown"))
    label = LABELS.get(attack, attack)
    bssid = _escape(payload.get("bssid") or "—")
    ssid = _escape(payload.get("ssid") or "مخفي")
    channel = _escape(payload.get("channel") or "—")
    rssi = _escape(payload.get("rssi_dbm") or "—")
    frames = _escape(payload.get("frames") or "—")
    window = _escape(payload.get("window_seconds") or "—")
    conf = payload.get("model_probability")
    conf_text = "قاعدة حتمية (بدون موديل)" if not conf else f"{float(conf):.2f}"
    text = (
        f"🚨 <b>WIDS: {_escape(label)}</b>\n"
        f"الخطورة: {_escape(payload.get('severity', '—'))}\n"
        f"الإطارات: {frames} / {window} ثانية\n"
        f"BSSID: <code>{bssid}</code>\n"
        f"SSID: {ssid}\n"
        f"القناة: {channel} · الإشارة: {rssi} dBm\n"
        f"الثقة: {conf_text}\n"
        f"الوقت: {_escape(payload.get('timestamp', '—'))}"
    )
    if suppressed:
        text += f"\n\n🔁 تم كتم {suppressed} تنبيه مكرر لنفس المصدر خلال آخر {int(_cooldown_seconds())} ثانية"
    return text


def send_alert(payload: Mapping[str, Any], *, now: float | None = None) -> bool:
    """Send one alert to Telegram, unless the same source is throttled.

    Returns True only on a confirmed 200. ``now`` is injectable for tests.
    """
    settings = get_settings()
    token = settings.telegram_bot_token
    chat_id = settings.telegram_chat_id
    if token is None or not chat_id:
        LOGGER.info("telegram disabled: token or chat id missing")
        return False

    cooldown = _cooldown_seconds()
    key = _throttle_key(payload)
    stamp = time.monotonic() if now is None else now
    suppressed = 0
    if cooldown > 0:
        with _LOCK:
            last, pending = _STATE.get(key, (0.0, 0))
            if last and stamp - last < cooldown:
                _STATE[key] = (last, pending + 1)
                LOGGER.info("telegram suppressed %s (%d pending)", key, pending + 1)
                return False
            _STATE[key] = (stamp, 0)
            suppressed = pending

    body = {
        "chat_id": chat_id,
        "text": format_alert(payload, suppressed),
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    url = f"{API_ROOT}/bot{token.get_secret_value()}/sendMessage"

    for attempt in range(3):
        try:
            response = httpx.post(url, json=body, timeout=10.0)
        except httpx.HTTPError as exc:
            LOGGER.warning("telegram notification failed: %s", type(exc).__name__)
            return False

        if response.status_code == 200:
            return True
        if response.status_code == 429 and attempt < 2:
            delay = _retry_after(response)
            LOGGER.warning("telegram rate limited; retrying in %.0fs", delay)
            time.sleep(delay)
            continue
        LOGGER.warning("telegram rejected notification: HTTP %s", response.status_code)
        return False
    return False
