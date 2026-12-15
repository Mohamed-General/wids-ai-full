"""Turn frame-level predictions into time-window alerts.

The detector classifies single 802.11 frames. An alert, however, describes a
*burst* of behaviour: a handful of isolated frames classified as ``Deauth`` is
noise, while hundreds in five seconds is an attack. This module is the bridge.

Design rules:

* A window fires only when the number of predicted attack frames reaches an
  explicit threshold. Thresholds are absolute counts per window, derived from
  measured AWID3 bursts (see ``DEFAULT_RULES``), not from a share of traffic:
  management attacks are a small minority of frames even during an attack.
* At most one alert is emitted per window. When two rules fire together the
  stronger signal wins, so one burst is not reported as two incidents.
* MAC/BSSID/SSID/channel/RSSI come from the actual frames in the window. If a
  window has no usable BSSID the alert is skipped rather than invented.
* ``frames`` in the payload is the number of *predicted attack* frames; the
  total window size is stated in the rule text.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Final, Iterable

import numpy as np
import pandas as pd

from ai_agent.schemas import normalize_mac
from detection.features import CLASS_NAMES
from detection.ssid import normalize_ssid

#: Map an alert type back to the classes that can produce it.
_RULE_CLASSES: Final[dict[str, tuple[str, ...]]] = {
    "deauth": ("Deauth",),
    "auth_anomaly": ("Disas", "(Re)Assoc"),
    "evil_twin": ("Evil_Twin",),
    "rogue_ap": ("RogueAP",),
}


@dataclass(frozen=True)
class WindowRule:
    """One alert type, its predicted-frame count, and its confidence floor."""

    alert_type: str
    min_frames: int
    min_confidence: float = 0.5
    min_rssi: int | None = None

    def __post_init__(self) -> None:
        if self.alert_type not in _RULE_CLASSES:
            raise ValueError(f"unknown alert type: {self.alert_type}")
        if self.min_frames < 1:
            raise ValueError("min_frames must be positive")
        if not 0.0 <= self.min_confidence <= 1.0:
            raise ValueError("min_confidence must be between 0 and 1")
        if self.min_rssi is not None and not -120 <= self.min_rssi <= 0:
            raise ValueError("min_rssi must be between -120 and 0 dBm")

    @property
    def classes(self) -> tuple[str, ...]:
        return _RULE_CLASSES[self.alert_type]


#: Absolute minimum predicted attack frames per window. Derived from held-out
#: AWID3 chunks: deauth ~750/5 s, disas ~2,250/5 s, evil twin ~20/5 s,
#: rogue AP ~19/5 s, while cross-class false positives stayed below 20/5 s.
#:
#: ``rogue_ap`` uses a lower confidence floor because a real beacon test on the
#: ESP32 produced stable 0.39 probabilities across 12/12 windows, while normal
#: traffic produced no rogue_ap frames. Thresholds are per rule so lowering one
#: signal cannot weaken the others.
DEFAULT_RULES: Final[tuple[WindowRule, ...]] = (
    WindowRule("deauth", 60),
    WindowRule("auth_anomaly", 60),
    WindowRule("evil_twin", 15),
    # 0.35 keeps the ESP32/Marauder's stable 0.39 probabilities eligible while
    # seeing nothing at all on normal traffic; -80 dBm ignores a distant AP that
    # shares the channel but cannot be the test target.
    WindowRule("rogue_ap", 30, 0.50, -80),
)


@dataclass(frozen=True)
class WindowAlert:
    """A validated candidate alert, ready for ``POST /api/alerts``."""

    alert_id: str
    attack_type: str
    timestamp: datetime
    window_seconds: int
    frames: int
    total_frames: int
    share: float
    confidence: float
    severity: str
    ssid: str | None
    bssid: str
    source_mac: str
    destination_mac: str
    channel: int | None
    rssi_dbm: int | None
    rule: str
    source_file: str

    def to_payload(self, model_name: str, source: str = "replay") -> dict[str, object]:
        """Shape used by ``AlertIn`` (evidence only, no ground-truth label)."""
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp.isoformat(),
            "attack_type": self.attack_type,
            "severity": self.severity,
            "ssid": self.ssid,
            "bssid": self.bssid,
            "source_mac": self.source_mac,
            "destination_mac": self.destination_mac,
            "channel": self.channel,
            "rssi_dbm": self.rssi_dbm,
            "frames": self.frames,
            "window_seconds": self.window_seconds,
            "rule": self.rule,
            "model_name": model_name,
            "model_probability": round(self.confidence, 4),
            "source": source,
        }


def _build_rules(rules: Iterable[WindowRule | str] = ()) -> list[WindowRule]:
    """Expand bare alert-type names to the default thresholds."""
    defaults = {rule.alert_type: rule for rule in DEFAULT_RULES}
    parsed: list[WindowRule] = []
    for rule in rules:
        if isinstance(rule, str):
            default = defaults[rule]
            parsed.append(
                WindowRule(
                    default.alert_type,
                    default.min_frames,
                    default.min_confidence,
                    default.min_rssi,
                )
            )
        else:
            parsed.append(rule)
    return parsed


def _severity(predicted: int, confidence: float = 1.0) -> str:
    if confidence < 0.5:
        return "low"
    if predicted >= 1000:
        return "critical"
    if predicted >= 100:
        return "high"
    return "medium"


def _is_unicast(mac: str) -> bool:
    """Reject multicast/broadcast addresses (first octet has the low bit set)."""
    try:
        return int(mac.split(":", 1)[0], 16) & 0x01 == 0
    except (ValueError, IndexError):
        return False


def _anchor(
    attack_rows: pd.DataFrame,
) -> tuple[str, str, str, str | None] | None:
    """Pick one coherent (source, destination, BSSID, SSID) from real frames.

    Columns are never combined independently: that produced a "source" that was
    broadcast while the frames carrying it had a different transmitter. Instead
    the most common *tuple* wins, preferring tuples whose transmitter is unicast.
    """
    tuples: list[tuple[str, str, str | None, str | None]] = []
    for values in attack_rows.to_dict("records"):
        try:
            source = normalize_mac(str(values.get("wlan.ta", "")))
            destination = normalize_mac(str(values.get("wlan.ra", "")))
        except ValueError:
            continue
        raw_bssid = str(values.get("wlan.bssid", "") or "")
        try:
            bssid = normalize_mac(raw_bssid) if raw_bssid.lower() not in {"", "nan", "none"} else None
        except ValueError:
            bssid = None
        if bssid is not None and not _is_unicast(bssid):
            bssid = None
        ssid = normalize_ssid(values.get("wlan.ssid"))
        tuples.append((source, destination, bssid, ssid))

    if not tuples:
        return None

    preferred = [
        item
        for item in tuples
        if _is_unicast(item[0]) and item[2] is not None and _is_unicast(item[2])
    ]
    pool = preferred or [item for item in tuples if item[2] is not None] or tuples
    best = max(set(pool), key=pool.count)
    source, destination, bssid, ssid = best

    usable_bssid = bssid
    if usable_bssid is None:
        # No BSSID in any frame of the window: do not guess one.
        return None
    return source, destination, usable_bssid, (ssid[:32] if ssid else None)


def _modal_int(series: pd.Series, *, minimum: int, maximum: int) -> int | None:
    numbers = pd.to_numeric(series, errors="coerce").dropna()
    numbers = numbers[(numbers >= minimum) & (numbers <= maximum)]
    if numbers.empty:
        return None
    return int(numbers.mode().iloc[0])


def _median_int(series: pd.Series, *, minimum: int, maximum: int) -> int | None:
    numbers = pd.to_numeric(series, errors="coerce").dropna()
    numbers = numbers[(numbers >= minimum) & (numbers <= maximum)]
    if numbers.empty:
        return None
    return int(round(float(numbers.median())))


def _alert_id(attack_type: str, window_start: int, source_file: str) -> str:
    digest = hashlib.sha1(f"{source_file}:{window_start}:{attack_type}".encode()).hexdigest()[:8]
    return f"ALT-{window_start}-{attack_type.replace('_', '')}-{digest}"


def _published_bssids(
    frame: pd.DataFrame, window_start: int, window_seconds: int, ssid: str | None
) -> set[str]:
    """Distinct unicast BSSIDs advertising ``ssid`` in one window."""
    if not ssid or "wlan.ssid" not in frame.columns or "wlan.bssid" not in frame.columns:
        return set()
    timestamps = pd.to_numeric(frame["frame.time_epoch"], errors="coerce")
    in_window = timestamps.notna() & (
        (timestamps.fillna(0).astype("int64") // window_seconds * window_seconds) == window_start
    )
    names = frame["wlan.ssid"].map(normalize_ssid)
    rows = frame[in_window & (names == ssid)]
    published: set[str] = set()
    for raw in rows["wlan.bssid"]:
        bssid = _clean_bssid(raw)
        if bssid is not None:
            published.add(bssid)
    return published


def build_window_alerts(
    frame: pd.DataFrame,
    predicted: np.ndarray,
    probabilities: np.ndarray,
    *,
    source_file: str = "",
    window_seconds: int = 5,
    min_confidence: float = 0.5,
    rules: Iterable[WindowRule | str] = DEFAULT_RULES,
    max_alerts: int | None = None,
) -> tuple[list[WindowAlert], int]:
    """Aggregate frame predictions into alerts.

    Returns the alerts and the number of windows skipped because they had no
    usable BSSID (so the caller can report that honestly).
    """
    if window_seconds < 1:
        raise ValueError("window_seconds must be positive")
    if "frame.time_epoch" not in frame.columns:
        return [], 0

    timestamps = pd.to_numeric(frame["frame.time_epoch"], errors="coerce")
    confidence = probabilities.max(axis=1)
    labels = np.array([CLASS_NAMES[int(index)] for index in predicted], dtype=object)

    active_rules = _build_rules(rules)
    floor = min([min_confidence, *(rule.min_confidence for rule in active_rules)])

    work = frame.copy()
    work["__ts"] = timestamps
    work["__label"] = labels
    work["__conf"] = confidence
    work = work[work["__ts"].notna() & (work["__conf"] >= floor)]
    if work.empty:
        return [], 0

    work["__window"] = (work["__ts"].astype("int64") // window_seconds) * window_seconds
    alerts: list[WindowAlert] = []
    skipped = 0

    for window_start, group in work.groupby("__window", sort=True):
        total = int(len(group))

        firing: list[tuple[float, WindowRule, int, pd.DataFrame]] = []
        for rule in active_rules:
            eligible = group[group["__label"].isin(rule.classes) & (group["__conf"] >= rule.min_confidence)]
            predicted_count = int(len(eligible))
            if predicted_count >= rule.min_frames:
                firing.append((predicted_count / rule.min_frames, rule, predicted_count, eligible))
        if not firing:
            continue

        # Strongest signal wins: one burst must not become two incidents.
        firing.sort(key=lambda item: (item[0], item[2]), reverse=True)
        _, rule, predicted_count, attack_rows = firing[0]
        anchor = _anchor(attack_rows)
        if anchor is None:
            skipped += 1
            continue
        source_mac, destination_mac, bssid, ssid = anchor

        # A model prediction alone is not twin evidence. The first live
        # evil_twin alert was a client reconnection labelled Evil_Twin (15
        # frames, 0.55) while only one BSSID advertised the SSID. Require the
        # flagged SSID to be carried by at least two distinct unicast BSSIDs in
        # this window, otherwise skip and count it honestly.
        if rule.alert_type == "evil_twin":
            if len(_published_bssids(frame, int(window_start), window_seconds, ssid)) < 2:
                skipped += 1
                continue

        # A hidden AP is not "rogue" evidence: the model flags ordinary hidden
        # beacons at ~0.39, and without an SSID there is nothing to compare
        # against an inventory. The live DB filled with 490 low-severity alerts
        # for one ordinary hidden TP-Link before this guard.
        if rule.alert_type == "rogue_ap" and ssid is None:
            skipped += 1
            continue

        channel = _modal_int(group.get("wlan_radio.channel", pd.Series(dtype=float)), minimum=0, maximum=300)
        rssi = _median_int(attack_rows.get("wlan_radio.signal_dbm", pd.Series(dtype=float)), minimum=-120, maximum=0)
        if rssi is None:
            rssi = _median_int(attack_rows.get("radiotap.dbm_antsignal", pd.Series(dtype=float)), minimum=-120, maximum=0)
        if rule.min_rssi is not None and rssi is not None and rssi < rule.min_rssi:
            continue

        share = predicted_count / total if total else 0.0
        mean_confidence = float(attack_rows["__conf"].mean())
        classes_text = " + ".join(rule.classes)
        rule_text = (
            f"RandomForest: {predicted_count:,} {classes_text} frames of {total:,} "
            f"({share:.1%}) in {window_seconds}s (threshold {rule.min_frames}, "
            f"mean confidence {mean_confidence:.2f})"
        )

        alerts.append(
            WindowAlert(
                alert_id=_alert_id(rule.alert_type, int(window_start), source_file),
                attack_type=rule.alert_type,
                timestamp=datetime.fromtimestamp(int(window_start), tz=timezone.utc),
                window_seconds=window_seconds,
                frames=predicted_count,
                total_frames=total,
                share=round(share, 4),
                confidence=round(mean_confidence, 4),
                severity=_severity(predicted_count, mean_confidence),
                ssid=ssid,
                bssid=bssid,
                source_mac=source_mac,
                destination_mac=destination_mac,
                channel=channel,
                rssi_dbm=rssi,
                rule=rule_text[:200],
                source_file=source_file,
            )
        )
        if max_alerts is not None and len(alerts) >= max_alerts:
            break

    return alerts, skipped

#: Deterministic protocol rules. They run independently of the classifier: a
#: hardware burst (ESP32 deauth/disassoc, probe flood) is reported even when the
#: classifier was not trained on it. ``scanning`` has no AWID3 class at all, so
#: the protocol rule is the only source for that alert type.
MIN_PROTOCOL_DEAUTH_FRAMES: Final[int] = 50
MIN_PROTOCOL_DISASSOC_FRAMES: Final[int] = 50
MIN_PROTOCOL_PROBE_FRAMES: Final[int] = 100

#: A beacon flood (``mdk4`` mode b and similar tools) broadcasts beacon frames
#: for hundreds of randomly generated BSSIDs. A normal window has one or a few
#: BSSIDs per SSID; a flood has dozens. The rule needs both a high BSSID count
#: and a high BSSID-per-SSID ratio, so a dense apartment block with many real
#: networks does not fire it. Very high BSSID counts fire regardless of the
#: ratio, because an attacker may also use a unique SSID per BSSID.
MIN_BEACON_BSSIDS: Final[int] = 60
MIN_BEACON_FRAMES: Final[int] = 150
MIN_BEACON_BSSIDS_PER_SSID: Final[float] = 5.0
BEACON_BSSID_CEILING: Final[int] = 200


def _numeric_column(frame: pd.DataFrame, name: str) -> pd.Series:
    """Return a numeric column, or an all-NaN one when the field is absent."""
    if name not in frame.columns:
        return pd.Series(np.nan, index=frame.index, dtype=float)
    return pd.to_numeric(frame[name], errors="coerce")


def _window_totals(timestamps: pd.Series, window_seconds: int) -> pd.Series:
    return (timestamps.dropna().astype("int64") // window_seconds * window_seconds).value_counts()


def _build_management_alerts(
    frame: pd.DataFrame,
    *,
    alert_type: str,
    subtype: int,
    min_frames: int,
    label: str,
    source_file: str,
    window_seconds: int,
) -> list[WindowAlert]:
    """Count one management subtype per window and raise a rule-based alert."""
    if window_seconds < 1:
        raise ValueError("window_seconds must be positive")
    if min_frames < 1:
        raise ValueError("min_frames must be positive")
    if "frame.time_epoch" not in frame.columns:
        return []

    timestamps = pd.to_numeric(frame["frame.time_epoch"], errors="coerce")
    frame_type = _numeric_column(frame, "wlan.fc.type")
    subtype_column = _numeric_column(frame, "wlan.fc.subtype")
    mask = (frame_type == 0) & (subtype_column == subtype) & timestamps.notna()
    if not bool(mask.any()):
        return []

    rows = frame[mask].copy()
    rows["__ts"] = timestamps[mask]
    rows["__window"] = (rows["__ts"].astype("int64") // window_seconds) * window_seconds
    totals = _window_totals(timestamps, window_seconds)

    alerts: list[WindowAlert] = []
    for window_start, group in rows.groupby("__window", sort=True):
        count = int(len(group))
        if count < min_frames:
            continue
        anchor = _anchor(group)
        if anchor is None:
            continue
        source_mac, destination_mac, bssid, ssid = anchor
        total = int(totals.get(int(window_start), count))
        channel = _modal_int(group.get("wlan_radio.channel", pd.Series(dtype=float)), minimum=0, maximum=300)
        rssi = _median_int(group.get("wlan_radio.signal_dbm", pd.Series(dtype=float)), minimum=-120, maximum=0)
        if rssi is None:
            rssi = _median_int(group.get("radiotap.dbm_antsignal", pd.Series(dtype=float)), minimum=-120, maximum=0)

        reasons = _numeric_column(group, "wlan.fixed.reason_code").dropna()
        reason_text = f", reason {int(reasons.mode().iloc[0])}" if not reasons.empty else ""
        share = count / total if total else 0.0
        rule_text = (
            f"Protocol: {count:,} {label} frames (subtype {subtype}{reason_text}) "
            f"of {total:,} in {window_seconds}s (threshold {min_frames}; "
            "deterministic rule, no model probability)"
        )
        alerts.append(
            WindowAlert(
                alert_id=_alert_id(alert_type, int(window_start), source_file),
                attack_type=alert_type,
                timestamp=datetime.fromtimestamp(int(window_start), tz=timezone.utc),
                window_seconds=window_seconds,
                frames=count,
                total_frames=total,
                share=round(share, 4),
                confidence=0.0,
                severity=_severity(count),
                ssid=ssid,
                bssid=bssid,
                source_mac=source_mac,
                destination_mac=destination_mac,
                channel=channel,
                rssi_dbm=rssi,
                rule=rule_text[:200],
                source_file=source_file,
            )
        )
    return alerts


def build_protocol_deauth_alerts(
    frame: pd.DataFrame,
    *,
    source_file: str = "",
    window_seconds: int = 5,
    min_deauth_frames: int = MIN_PROTOCOL_DEAUTH_FRAMES,
) -> list[WindowAlert]:
    """Detect deauthentication from subtype 12, independently of the model.

    The AWID3 model was trained on a different capture setup and labelled the
    ESP32's subtype-12 frames as Normal/RogueAP. This rule still fires. It
    reports confidence ``0.0`` and says "no model probability" in the rule
    text: a protocol rule must never pretend to be a model score.
    """
    return _build_management_alerts(
        frame,
        alert_type="deauth",
        subtype=12,
        min_frames=min_deauth_frames,
        label="deauthentication",
        source_file=source_file,
        window_seconds=window_seconds,
    )


def build_protocol_disassoc_alerts(
    frame: pd.DataFrame,
    *,
    source_file: str = "",
    window_seconds: int = 5,
    min_disassoc_frames: int = MIN_PROTOCOL_DISASSOC_FRAMES,
) -> list[WindowAlert]:
    """Detect disassociation (subtype 10) and report it as ``auth_anomaly``."""
    return _build_management_alerts(
        frame,
        alert_type="auth_anomaly",
        subtype=10,
        min_frames=min_disassoc_frames,
        label="disassociation",
        source_file=source_file,
        window_seconds=window_seconds,
    )


def build_protocol_scan_alerts(
    frame: pd.DataFrame,
    *,
    source_file: str = "",
    window_seconds: int = 5,
    min_probe_frames: int = MIN_PROTOCOL_PROBE_FRAMES,
) -> list[WindowAlert]:
    """Detect a probe-request flood from one transmitter (subtype 4).

    AWID3 has no "scanning" class, so this rule is the only source for that
    alert type. Alerts are grouped per (window, transmitter) because scanning is
    a per-device behaviour: two phones probing slowly are not one scanner.
    """
    if window_seconds < 1:
        raise ValueError("window_seconds must be positive")
    if min_probe_frames < 1:
        raise ValueError("min_probe_frames must be positive")
    if "frame.time_epoch" not in frame.columns:
        return []

    timestamps = pd.to_numeric(frame["frame.time_epoch"], errors="coerce")
    frame_type = _numeric_column(frame, "wlan.fc.type")
    subtype_column = _numeric_column(frame, "wlan.fc.subtype")
    mask = (frame_type == 0) & (subtype_column == 4) & timestamps.notna()
    if not bool(mask.any()):
        return []

    transmitter_name = "wlan.ta" if "wlan.ta" in frame.columns else "wlan.sa"
    if transmitter_name not in frame.columns:
        return []

    rows = frame[mask].copy()
    rows["__ts"] = timestamps[mask]
    rows["__window"] = (rows["__ts"].astype("int64") // window_seconds) * window_seconds
    rows["__ta"] = rows[transmitter_name].astype(str).str.lower()
    totals = _window_totals(timestamps, window_seconds)

    alerts: list[WindowAlert] = []
    for (window_start, transmitter), group in rows.groupby(["__window", "__ta"], sort=True):
        count = int(len(group))
        if count < min_probe_frames:
            continue
        if not _is_unicast(transmitter):
            continue
        total = int(totals.get(int(window_start), count))
        channel = _modal_int(group.get("wlan_radio.channel", pd.Series(dtype=float)), minimum=0, maximum=300)
        rssi = _median_int(group.get("wlan_radio.signal_dbm", pd.Series(dtype=float)), minimum=-120, maximum=0)
        if rssi is None:
            rssi = _median_int(group.get("radiotap.dbm_antsignal", pd.Series(dtype=float)), minimum=-120, maximum=0)

        ssid_values = group.get("wlan.ssid", pd.Series(dtype=str)).dropna().astype(str)
        ssid = normalize_ssid(ssid_values.mode().iloc[0]) if not ssid_values.empty else None
        share = count / total if total else 0.0
        rule_text = (
            f"Protocol: {count:,} probe requests (subtype 4) from {transmitter} "
            f"of {total:,} in {window_seconds}s (threshold {min_probe_frames}; "
            "deterministic rule, no model probability)"
        )
        alerts.append(
            WindowAlert(
                alert_id=_alert_id("scanning", int(window_start), f"{source_file}|{transmitter}"),
                attack_type="scanning",
                timestamp=datetime.fromtimestamp(int(window_start), tz=timezone.utc),
                window_seconds=window_seconds,
                frames=count,
                total_frames=total,
                share=round(share, 4),
                confidence=0.0,
                severity=_severity(count),
                ssid=ssid,
                bssid="FF:FF:FF:FF:FF:FF",
                source_mac=transmitter,
                destination_mac="FF:FF:FF:FF:FF:FF",
                channel=channel,
                rssi_dbm=rssi,
                rule=rule_text[:200],
                source_file=source_file,
            )
        )
    return alerts


def build_protocol_beacon_alerts(
    frame: pd.DataFrame,
    *,
    source_file: str = "",
    window_seconds: int = 5,
    min_bssids: int = MIN_BEACON_BSSIDS,
    min_frames: int = MIN_BEACON_FRAMES,
    min_bssids_per_ssid: float = MIN_BEACON_BSSIDS_PER_SSID,
) -> list[WindowAlert]:
    """Detect a beacon/SSID flood from subtype-8 frames, without the model.

    A flood advertises one network name from many spoofed BSSIDs: the observed
    ``mdk4`` run showed 15 SSIDs carried by 387-471 BSSIDs per 5 s window, while
    normal traffic has roughly one BSSID per SSID. The alert reports the SSID
    that was carried by the most BSSIDs and a representative BSSID; ``frames``
    is every beacon frame in the window, because all of them are the flood.
    """
    if window_seconds < 1:
        raise ValueError("window_seconds must be positive")
    if min_frames < 1 or min_bssids < 2:
        raise ValueError("thresholds must be positive")
    if "frame.time_epoch" not in frame.columns:
        return []

    timestamps = pd.to_numeric(frame["frame.time_epoch"], errors="coerce")
    frame_type = _numeric_column(frame, "wlan.fc.type")
    subtype_column = _numeric_column(frame, "wlan.fc.subtype")
    mask = (frame_type == 0) & (subtype_column == 8) & timestamps.notna()
    if not bool(mask.any()):
        return []

    rows = frame[mask].copy()
    rows["__ts"] = timestamps[mask]
    rows["__window"] = (rows["__ts"].astype("int64") // window_seconds) * window_seconds
    totals = _window_totals(timestamps, window_seconds)

    bssid_column = "wlan.bssid" if "wlan.bssid" in rows.columns else "wlan.ta"
    if bssid_column not in rows.columns:
        return []
    rows["__bssid"] = rows[bssid_column].map(
        lambda value: _clean_bssid(value)
    )
    rows = rows[rows["__bssid"].notna()]
    if rows.empty:
        return []
    rows["__ssid"] = rows.get("wlan.ssid", pd.Series(dtype=str)).map(normalize_ssid)

    alerts: list[WindowAlert] = []
    for window_start, group in rows.groupby("__window", sort=True):
        count = int(len(group))
        if count < min_frames:
            continue
        bssids = group["__bssid"].dropna().unique()
        distinct_bssids = int(len(bssids))
        if distinct_bssids < min_bssids:
            continue

        by_ssid = group.groupby("__ssid", dropna=False)["__bssid"].nunique()
        distinct_ssids = max(int(len(by_ssid)), 1)
        ratio = distinct_bssids / distinct_ssids
        if distinct_bssids < BEACON_BSSID_CEILING and ratio < min_bssids_per_ssid:
            continue

        # The flooded name is the SSID advertised by the most BSSIDs; hidden
        # names are grouped under None and stay None in the alert.
        flooded_ssid = by_ssid.idxmax() if not by_ssid.empty else None
        if isinstance(flooded_ssid, float) and pd.isna(flooded_ssid):
            flooded_ssid = None
        flooded = group[group["__ssid"].isna()] if flooded_ssid is None else group[group["__ssid"] == flooded_ssid]
        anchor_bssid = str(flooded["__bssid"].mode().iloc[0])

        total = int(totals.get(int(window_start), count))
        channel = _modal_int(group.get("wlan_radio.channel", pd.Series(dtype=float)), minimum=0, maximum=300)
        rssi = _median_int(group.get("wlan_radio.signal_dbm", pd.Series(dtype=float)), minimum=-120, maximum=0)
        if rssi is None:
            rssi = _median_int(group.get("radiotap.dbm_antsignal", pd.Series(dtype=float)), minimum=-120, maximum=0)

        share = count / total if total else 0.0
        rule_text = (
            f"Protocol: {count:,} beacon frames (subtype 8) advertising "
            f"{distinct_ssids:,} SSIDs from {distinct_bssids:,} BSSIDs of {total:,} "
            f"in {window_seconds}s (threshold {min_bssids} BSSIDs / "
            f"{min_frames} frames; deterministic rule, no model probability)"
        )
        alerts.append(
            WindowAlert(
                alert_id=_alert_id("beacon_flood", int(window_start), source_file),
                attack_type="beacon_flood",
                timestamp=datetime.fromtimestamp(int(window_start), tz=timezone.utc),
                window_seconds=window_seconds,
                frames=count,
                total_frames=total,
                share=round(share, 4),
                confidence=0.0,
                severity=_severity(count),
                ssid=flooded_ssid,
                bssid=anchor_bssid,
                source_mac=anchor_bssid,
                destination_mac="FF:FF:FF:FF:FF:FF",
                channel=channel,
                rssi_dbm=rssi,
                rule=rule_text[:200],
                source_file=source_file,
            )
        )
    return alerts


def _clean_bssid(value: object) -> str | None:
    """Return a normalized unicast BSSID, or ``None`` when the field is unusable."""
    text = str(value if value is not None else "").strip()
    if text.lower() in {"", "nan", "none", "null", "<missing>"}:
        return None
    try:
        bssid = normalize_mac(text)
    except ValueError:
        return None
    return bssid if _is_unicast(bssid) else None


#: Deterministic evil-twin rule. AWID3's Evil_Twin class is not what an ESP32
#: Marauder Evil Portal looks like on the air: its beacons are ordinary beacons,
#: so the model may call them Normal. The observable twin evidence is one SSID
#: advertised by two BSSIDs from different vendors (different OUI) in the same
#: window. Legitimate dual-band/mesh APs repeat the same vendor prefix, and a
#: beacon flood is excluded by the BSSID cap (it is reported as beacon_flood).
MIN_TWIN_BEACON_FRAMES: Final[int] = 20
MAX_TWIN_BSSIDS: Final[int] = 6


def _oui(bssid: str) -> str:
    return bssid[:8]


def build_protocol_evil_twin_alerts(
    frame: pd.DataFrame,
    *,
    source_file: str = "",
    window_seconds: int = 5,
    min_frames: int = MIN_TWIN_BEACON_FRAMES,
    max_bssids: int = MAX_TWIN_BSSIDS,
) -> list[WindowAlert]:
    """Detect one SSID advertised by two BSSIDs from different vendors.

    Returns at most one alert per window (the duplicated SSID with the most
    beacon frames), so a normal multi-AP deployment reported once does not
    become several incidents. BSSIDs sharing an OUI are treated as dual-band or
    mesh radios of the same product line, not a twin.
    """
    if window_seconds < 1:
        raise ValueError("window_seconds must be positive")
    if min_frames < 1 or max_bssids < 2:
        raise ValueError("thresholds must be positive")
    if "frame.time_epoch" not in frame.columns or "wlan.ssid" not in frame.columns:
        return []

    timestamps = pd.to_numeric(frame["frame.time_epoch"], errors="coerce")
    frame_type = _numeric_column(frame, "wlan.fc.type")
    subtype_column = _numeric_column(frame, "wlan.fc.subtype")
    mask = (frame_type == 0) & (subtype_column == 8) & timestamps.notna()
    if not bool(mask.any()):
        return []

    rows = frame[mask].copy()
    rows["__ts"] = timestamps[mask]
    rows["__window"] = (rows["__ts"].astype("int64") // window_seconds) * window_seconds
    rows["__ssid"] = rows["wlan.ssid"].map(normalize_ssid)
    bssid_column = "wlan.bssid" if "wlan.bssid" in rows.columns else "wlan.ta"
    if bssid_column not in rows.columns:
        return []
    rows["__bssid"] = rows[bssid_column].map(_clean_bssid)
    rows = rows[rows["__bssid"].notna() & rows["__ssid"].notna()]
    if rows.empty:
        return []
    totals = _window_totals(timestamps, window_seconds)

    alerts: list[WindowAlert] = []
    for window_start, group in rows.groupby("__window", sort=True):
        # A beacon-flood window has dozens of BSSIDs per SSID; it is reported by
        # build_protocol_beacon_alerts, and calling each spoofed name a twin
        # would only add noise.
        if group["__bssid"].nunique() >= MIN_BEACON_BSSIDS:
            continue

        best: tuple[int, int, str, str, pd.DataFrame] | None = None
        for ssid, per_ssid in group.groupby("__ssid", sort=False):
            bssids = per_ssid["__bssid"].value_counts()
            if not 2 <= len(bssids) <= max_bssids:
                continue
            if len({_oui(str(bssid)) for bssid in bssids.index}) < 2:
                continue
            count = int(len(per_ssid))
            if count < min_frames:
                continue
            twin = str(bssids.idxmin())
            twin_count = int(len(per_ssid[per_ssid["__bssid"] == twin]))
            candidate = (count, twin_count, twin, str(ssid), per_ssid)
            if best is None or candidate[:2] > best[:2]:
                best = candidate
        if best is None:
            continue
        count, twin_count, twin, ssid, per_ssid = best
        published = int(per_ssid["__bssid"].nunique())
        vendors = len({_oui(str(b)) for b in per_ssid["__bssid"].unique()})
        twin_rows = per_ssid[per_ssid["__bssid"] == twin]

        total = int(totals.get(int(window_start), count))
        channel = _modal_int(twin_rows.get("wlan_radio.channel", pd.Series(dtype=float)), minimum=0, maximum=300)
        rssi = _median_int(twin_rows.get("wlan_radio.signal_dbm", pd.Series(dtype=float)), minimum=-120, maximum=0)
        if rssi is None:
            rssi = _median_int(twin_rows.get("radiotap.dbm_antsignal", pd.Series(dtype=float)), minimum=-120, maximum=0)

        share = twin_count / total if total else 0.0
        rule_text = (
            f'Protocol: SSID "{ssid}" advertised by {published} BSSIDs from '
            f"{vendors} vendors in {window_seconds}s (threshold 2 BSSIDs with "
            "different OUI; deterministic rule, no model probability)"
        )
        alerts.append(
            WindowAlert(
                alert_id=_alert_id("evil_twin", int(window_start), source_file),
                attack_type="evil_twin",
                timestamp=datetime.fromtimestamp(int(window_start), tz=timezone.utc),
                window_seconds=window_seconds,
                frames=twin_count,
                total_frames=total,
                share=round(share, 4),
                confidence=0.0,
                severity=_severity(twin_count),
                ssid=ssid,
                bssid=twin,
                source_mac=twin,
                destination_mac="FF:FF:FF:FF:FF:FF",
                channel=channel,
                rssi_dbm=rssi,
                rule=rule_text[:200],
                source_file=source_file,
            )
        )
    return alerts


#: A cloned evil twin that copies the legitimate BSSID cannot be found by SSID
#: duplication. Its beacons, however, come from a second radio with its own
#: 802.11 sequence counter and TSF clock, so the two streams interleave: the
#: same sequence number repeats and the TSF goes backwards. Real APs beacon
#: every ~100 ms with +1 sequence and a monotonic TSF.
MIN_CLONE_BEACONS: Final[int] = 10
CLONE_SEQUENCE_REPEATS: Final[int] = 3
CLONE_TSF_REGRESSIONS: Final[int] = 3


def _parse_int(value: object) -> int | None:
    text = str(value if value is not None else "").strip()
    if not text or text.lower() in {"nan", "none", "null"}:
        return None
    for base in (10, 16):
        try:
            return int(text, base)
        except ValueError:
            continue
    return None


def build_protocol_bssid_clone_alerts(
    frame: pd.DataFrame,
    *,
    source_file: str = "",
    window_seconds: int = 5,
    min_beacons: int = MIN_CLONE_BEACONS,
    min_sequence_repeats: int = CLONE_SEQUENCE_REPEATS,
    min_tsf_regressions: int = CLONE_TSF_REGRESSIONS,
) -> list[WindowAlert]:
    """Detect two transmitters using one BSSID from their beacon counters.

    Requires ``wlan.seq`` and/or ``wlan.fixed.timestamp``; captures taken before
    those fields were requested simply produce no alert. At most one alert per
    window, for the BSSID with the most beacon frames among those flagged.
    """
    if window_seconds < 1:
        raise ValueError("window_seconds must be positive")
    if min_beacons < 2:
        raise ValueError("min_beacons must be at least 2")
    if "frame.time_epoch" not in frame.columns or "wlan.seq" not in frame.columns:
        return []

    timestamps = pd.to_numeric(frame["frame.time_epoch"], errors="coerce")
    frame_type = _numeric_column(frame, "wlan.fc.type")
    subtype_column = _numeric_column(frame, "wlan.fc.subtype")
    mask = (frame_type == 0) & (subtype_column == 8) & timestamps.notna()
    if not bool(mask.any()):
        return []

    rows = frame[mask].copy()
    rows["__ts"] = timestamps[mask]
    rows["__window"] = (rows["__ts"].astype("int64") // window_seconds) * window_seconds
    bssid_column = "wlan.bssid" if "wlan.bssid" in rows.columns else "wlan.ta"
    if bssid_column not in rows.columns:
        return []
    rows["__bssid"] = rows[bssid_column].map(_clean_bssid)
    rows = rows[rows["__bssid"].notna()]
    if rows.empty:
        return []
    rows["__seq"] = rows["wlan.seq"].map(_parse_int)
    rows["__tsf"] = (
        rows["wlan.fixed.timestamp"].map(_parse_int)
        if "wlan.fixed.timestamp" in rows.columns
        else None
    )
    totals = _window_totals(timestamps, window_seconds)

    alerts: list[WindowAlert] = []
    for window_start, group in rows.groupby("__window", sort=True):
        best: tuple[int, int, int, str, pd.DataFrame] | None = None
        for bssid, per_bssid in group.groupby("__bssid", sort=False):
            if len(per_bssid) < min_beacons:
                continue
            sequences = [value for value in per_bssid["__seq"] if value is not None]
            repeats = len(sequences) - len(set(sequences))
            if isinstance(per_bssid["__tsf"], pd.Series):
                tsfs = [value for value in per_bssid["__tsf"] if value is not None]
            else:
                tsfs = []
            regressions = sum(1 for first, second in zip(tsfs, tsfs[1:]) if second < first)
            if repeats < min_sequence_repeats and regressions < min_tsf_regressions:
                continue
            candidate = (len(per_bssid), repeats, regressions, str(bssid), per_bssid)
            if best is None or candidate[0] > best[0]:
                best = candidate
        if best is None:
            continue
        count, repeats, regressions, bssid, per_bssid = best
        ssid_values = per_bssid.get("wlan.ssid", pd.Series(dtype=str)).dropna().astype(str)
        ssid = normalize_ssid(ssid_values.mode().iloc[0]) if not ssid_values.empty else None

        total = int(totals.get(int(window_start), count))
        channel = _modal_int(per_bssid.get("wlan_radio.channel", pd.Series(dtype=float)), minimum=0, maximum=300)
        rssi = _median_int(per_bssid.get("wlan_radio.signal_dbm", pd.Series(dtype=float)), minimum=-120, maximum=0)
        if rssi is None:
            rssi = _median_int(per_bssid.get("radiotap.dbm_antsignal", pd.Series(dtype=float)), minimum=-120, maximum=0)

        share = count / total if total else 0.0
        rule_text = (
            f"Protocol: {count:,} beacons on BSSID {bssid} in {window_seconds}s "
            f"with {repeats:,} repeated sequence numbers and {regressions:,} "
            "non-monotonic TSF values, consistent with two transmitters sharing "
            "one BSSID (deterministic rule, no model probability)"
        )
        alerts.append(
            WindowAlert(
                alert_id=_alert_id("evil_twin", int(window_start), f"{source_file}|clone"),
                attack_type="evil_twin",
                timestamp=datetime.fromtimestamp(int(window_start), tz=timezone.utc),
                window_seconds=window_seconds,
                frames=count,
                total_frames=total,
                share=round(share, 4),
                confidence=0.0,
                severity=_severity(count),
                ssid=ssid,
                bssid=bssid,
                source_mac=bssid,
                destination_mac="FF:FF:FF:FF:FF:FF",
                channel=channel,
                rssi_dbm=rssi,
                rule=rule_text[:200],
                source_file=source_file,
            )
        )
    return alerts
