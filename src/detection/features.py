"""Feature and label definitions for the AWID3 frame-level detector.

The feature set is deliberately limited to fields that:

* are numeric in the AWID3 CSV export,
* are present in the large majority of rows,
* describe the frame itself (802.11 control/management behaviour), and
* do **not** encode capture position (``frame.number``, timestamps, TSF/sequence
  counters) or device identity (MAC/BSSID/SSID).

Excluding position and identity is what keeps the reported scores meaningful:
a model must recognise attack behaviour, not memorise where in the capture the
attack happened or which device produced it.
"""

from __future__ import annotations

from typing import Final

#: Frame-level features used by the model, in a fixed order.
FEATURE_COLUMNS: Final[tuple[str, ...]] = (
    "frame.len",
    "frame.time_delta",
    "frame.time_delta_displayed",
    "radiotap.dbm_antsignal",
    "radiotap.datarate",
    "wlan.duration",
    "wlan.fc.protected",
    "wlan.fc.pwrmgt",
    "wlan.fc.type",
    "wlan.fc.retry",
    "wlan.fc.subtype",
    "wlan_radio.duration",
    "wlan_radio.data_rate",
    "wlan_radio.signal_dbm",
    "wlan_radio.phy",
    # Present only on deauth/disassoc frames; -1 when absent (see SENTINEL_FEATURES).
    "wlan.fixed.reason_code",
)

#: Sparse features where ``NaN`` carries meaning ("field not present") and must
#: not be median-imputed into a plausible real value.
SENTINEL_FEATURES: Final[dict[str, float]] = {
    "wlan.fixed.reason_code": -1.0,
}

#: Canonical class order. Index in this tuple is the integer label.
CLASS_NAMES: Final[tuple[str, ...]] = (
    "Normal",
    "Deauth",
    "Disas",
    "(Re)Assoc",
    "RogueAP",
    "Evil_Twin",
)

_LABEL_ALIASES: Final[dict[str, str]] = {
    "normal": "Normal",
    "benign": "Normal",
    "deauth": "Deauth",
    "deauthentication": "Deauth",
    "disas": "Disas",
    "disassoc": "Disas",
    "disassociation": "Disas",
    "(re)assoc": "(Re)Assoc",
    "reassoc": "(Re)Assoc",
    "assoc": "(Re)Assoc",
    "rogueap": "RogueAP",
    "rogue_ap": "RogueAP",
    "rogue ap": "RogueAP",
    "evil_twin": "Evil_Twin",
    "evil twin": "Evil_Twin",
}

#: How a model class maps onto the alert types used by the backend/agent.
#: ``None`` means the class does not raise a Wi-Fi attack alert.
ALERT_TYPE_BY_CLASS: Final[dict[str, str | None]] = {
    "Normal": None,
    "Deauth": "deauth",
    "Disas": "auth_anomaly",
    "(Re)Assoc": "auth_anomaly",
    "RogueAP": "rogue_ap",
    "Evil_Twin": "evil_twin",
}


def normalize_label(raw: str) -> str | None:
    """Map a raw CSV label to a canonical class name, or ``None`` if unknown."""
    value = raw.strip()
    if not value or value == "?":
        return None
    return _LABEL_ALIASES.get(value.lower())


def alert_type_for(class_name: str) -> str | None:
    """Return the backend alert type for a predicted class."""
    return ALERT_TYPE_BY_CLASS.get(class_name)
