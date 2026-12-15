"""Tests for window aggregation: predictions in, API-ready alerts out."""

from __future__ import annotations

from datetime import timezone

import numpy as np
import pandas as pd

from detection.features import CLASS_NAMES
from detection.windows import DEFAULT_RULES, WindowRule, build_window_alerts

BSSID = "0C:9D:92:54:FE:34"
SOURCE = "24:F5:A2:EA:86:C3"
DEST = "FF:FF:FF:FF:FF:FF"


def _frame(rows: int, *, ts: int = 1_600_000_000, bssid: str = BSSID) -> pd.DataFrame:
    return pd.DataFrame(
        {
            "frame.time_epoch": [str(ts)] * rows,
            "wlan.ta": [SOURCE] * rows,
            "wlan.ra": [DEST] * rows,
            "wlan.bssid": [bssid] * rows,
            "wlan.ssid": ["HomeNet-5G"] * rows,
            "wlan_radio.channel": ["36"] * rows,
            "wlan_radio.signal_dbm": ["-47"] * rows,
        }
    )


def _predictions(classes: list[str], confidence: float = 0.9) -> tuple[np.ndarray, np.ndarray]:
    ids = np.array([CLASS_NAMES.index(name) for name in classes], dtype=int)
    probabilities = np.zeros((len(classes), len(CLASS_NAMES)), dtype=float)
    # The real model's predicted class is always the argmax; mirror that here.
    probabilities[np.arange(len(classes)), ids] = confidence
    return ids, probabilities


def _run(classes: list[str], frame: pd.DataFrame | None = None, **kwargs):
    predicted, probabilities = _predictions(classes, kwargs.pop("confidence", 0.9))
    return build_window_alerts(
        frame if frame is not None else _frame(len(classes)),
        predicted,
        probabilities,
        **kwargs,
    )


def test_deauth_burst_becomes_one_alert_with_real_evidence() -> None:
    alerts, skipped = _run(["Deauth"] * 120, source_file="Deauth_31.csv")

    assert skipped == 0
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.attack_type == "deauth"
    assert alert.severity == "high"
    assert alert.frames == 120
    assert alert.total_frames == 120
    assert alert.bssid == BSSID
    assert alert.source_mac == SOURCE
    assert alert.destination_mac == DEST
    assert alert.ssid == "HomeNet-5G"
    assert alert.channel == 36
    assert alert.rssi_dbm == -47
    assert alert.timestamp.tzinfo is timezone.utc
    assert "RandomForest" in alert.rule and "120" in alert.rule


def test_below_threshold_is_silent() -> None:
    alerts, _ = _run(["Deauth"] * 59)
    assert alerts == []


def test_low_confidence_predictions_are_ignored() -> None:
    alerts, _ = _run(["Deauth"] * 120, confidence=0.3, min_confidence=0.5)
    assert alerts == []


def test_strongest_rule_wins_in_a_mixed_window() -> None:
    classes = ["Evil_Twin"] * 20 + ["RogueAP"] * 45
    alerts, _ = _run(classes)

    assert len(alerts) == 1
    # 45/30 vs 20/15: rogue AP is relatively further above its threshold.
    assert alerts[0].attack_type == "rogue_ap"
    assert alerts[0].frames == 45


def test_auth_anomaly_merges_disas_and_reassoc() -> None:
    alerts, _ = _run(["Disas"] * 40 + ["(Re)Assoc"] * 25)

    assert len(alerts) == 1
    assert alerts[0].attack_type == "auth_anomaly"
    assert alerts[0].frames == 65


def test_window_without_bssid_is_skipped_not_invented() -> None:
    frame = _frame(120, bssid="")
    alerts, skipped = _run(["Deauth"] * 120, frame=frame)

    assert alerts == []


def test_multicast_bssid_is_not_accepted_as_an_ap() -> None:
    frame = _frame(120, bssid="FF:FF:FF:FF:FF:FF")
    alerts, skipped = _run(["Deauth"] * 120, frame=frame)

    assert alerts == []
    assert skipped == 1


def test_mixed_directions_pick_a_coherent_unicast_pair() -> None:
    # AWID3 deauth captures mix broadcast-to-AP and AP-to-broadcast frames.
    # The modal column values would give "source = FF:FF:...", which is wrong.
    rows = 145 + 94
    frame = _frame(rows)
    frame.loc[:144, "wlan.ta"] = "FF:FF:FF:FF:FF:FF"
    frame.loc[:144, "wlan.ra"] = BSSID
    frame.loc[145:, "wlan.ta"] = BSSID
    frame.loc[145:, "wlan.ra"] = "FF:FF:FF:FF:FF:FF"

    alerts, _ = _run(["Deauth"] * rows, frame=frame)

    assert len(alerts) == 1
    assert alerts[0].source_mac == BSSID
    assert alerts[0].destination_mac == "FF:FF:FF:FF:FF:FF"


def test_hidden_ap_is_not_reported_as_rogue() -> None:
    # The model flags ordinary hidden beacons at ~0.39; the live DB collected
    # 490 low-severity rogue_ap alerts for one hidden TP-Link. Without an SSID
    # there is nothing to compare against an inventory, so skip it.
    frame = _frame(30)
    frame["wlan.ssid"] = ""
    alerts, skipped = _run(["RogueAP"] * 30, frame=frame, confidence=0.39)

    assert alerts == []


def test_evil_twin_needs_a_second_bssid_for_the_same_ssid() -> None:
    # Regression: a live client reconnection was labelled Evil_Twin (15 frames,
    # confidence 0.55) while only one BSSID advertised ETISALAT. One AP is not a
    # twin, so the prediction must not become an alert.
    frame = _frame(35)
    frame.loc[:14, "wlan.ssid"] = ""  # client association frames carry no SSID
    alerts, skipped = _run(["Evil_Twin"] * 15 + ["Normal"] * 20, frame=frame)

    assert alerts == []
    assert skipped == 1


def test_evil_twin_without_duplicate_ssid_is_skipped() -> None:
    # Even when the predictor calls one AP's beacons Evil_Twin, a single BSSID
    # advertising the SSID is not deterministic twin evidence.
    alerts, skipped = _run(["Evil_Twin"] * 20)

    assert alerts == []
    assert skipped == 1


def test_evil_twin_with_two_bssids_sharing_ssid_alerts() -> None:
    twin = "AA:BB:CC:DD:EE:FF"
    frame = pd.concat([_frame(20, bssid=twin), _frame(20, bssid=BSSID)], ignore_index=True)
    alerts, skipped = _run(["Evil_Twin"] * 20 + ["Normal"] * 20, frame=frame)

    assert skipped == 0
    assert len(alerts) == 1
    assert alerts[0].attack_type == "evil_twin"
    assert alerts[0].ssid == "HomeNet-5G"
    assert alerts[0].bssid == twin


def test_alert_id_is_deterministic_and_file_scoped() -> None:
    first, _ = _run(["Deauth"] * 120, source_file="Deauth_31.csv")
    second, _ = _run(["Deauth"] * 120, source_file="Deauth_31.csv")
    other, _ = _run(["Deauth"] * 120, source_file="Deauth_30.csv")

    assert first[0].alert_id == second[0].alert_id
    assert first[0].alert_id != other[0].alert_id
    assert first[0].alert_id.startswith("ALT-")


def test_severity_scales_with_volume() -> None:
    alerts, _ = _run(["Deauth"] * 1200)
    assert alerts[0].severity == "critical"


def test_two_windows_produce_two_alerts_in_time_order() -> None:
    rows = 120
    frame = pd.concat([_frame(rows, ts=1_600_000_000), _frame(rows, ts=1_600_000_005)], ignore_index=True)
    alerts, _ = _run(["Deauth"] * (rows * 2), frame=frame)

    assert len(alerts) == 2
    assert alerts[0].timestamp < alerts[1].timestamp
    assert alerts[0].alert_id != alerts[1].alert_id


def test_custom_rule_threshold_is_honoured() -> None:
    alerts, _ = _run(["Deauth"] * 10, rules=(WindowRule("deauth", 10),))
    assert len(alerts) == 1
    assert alerts[0].frames == 10


def test_payload_contains_evidence_but_no_ground_truth() -> None:
    alerts, _ = _run(["Deauth"] * 120, source_file="Deauth_31.csv")
    payload = alerts[0].to_payload("awid3_rf_v1_temporal")

    assert payload["source"] == "replay"
    assert payload["attack_type"] == "deauth"
    assert payload["frames"] == 120
    assert payload["model_name"] == "awid3_rf_v1_temporal"
    assert 0.0 <= float(payload["model_probability"]) <= 1.0
    assert "Label" not in payload and "ground_truth" not in payload


def test_default_rules_cover_all_five_attack_families() -> None:
    covered = {rule.alert_type for rule in DEFAULT_RULES}
    assert covered == {"deauth", "auth_anomaly", "evil_twin", "rogue_ap"}
