"""PASS/FAIL matrix: every attack family must raise its alert."""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from detection.features import CLASS_NAMES
from detection.windows import (
    build_protocol_beacon_alerts,
    build_protocol_bssid_clone_alerts,
    build_protocol_deauth_alerts,
    build_protocol_disassoc_alerts,
    build_protocol_evil_twin_alerts,
    build_protocol_scan_alerts,
    build_window_alerts,
)

TS = 1_600_000_000
AP = "0C:9D:92:54:FE:34"
OTHER = "24:F5:A2:EA:86:C3"
CLIENT = "AA:BB:CC:00:11:22"


def frame(rows: int, subtype: int, bssid: str = AP, ssid: str = "HomeNet") -> pd.DataFrame:
    return pd.DataFrame(
        {
            "frame.time_epoch": [str(TS)] * rows,
            "wlan.fc.type": ["0"] * rows,
            "wlan.fc.subtype": [str(subtype)] * rows,
            "wlan.ta": [bssid] * rows,
            "wlan.ra": ["FF:FF:FF:FF:FF:FF"] * rows,
            "wlan.bssid": [bssid] * rows,
            "wlan.ssid": [ssid] * rows,
            "wlan.fixed.reason_code": ["7"] * rows,
            "wlan_radio.channel": ["11"] * rows,
            "wlan_radio.signal_dbm": ["-50"] * rows,
        }
    )


def model_alerts(labels: list[str], confidence: float):
    ids = np.array([CLASS_NAMES.index(name) for name in labels], dtype=int)
    probabilities = np.zeros((len(labels), len(CLASS_NAMES)), dtype=float)
    probabilities[np.arange(len(labels)), ids] = confidence
    return build_window_alerts(
        frame(len(labels), 0), ids, probabilities, rules=["rogue_ap"]
    )[0]


def check(name: str, expected: str, alerts) -> bool:
    got = alerts[0].attack_type if alerts else "-"
    ok = got == expected
    print(f"{'PASS' if ok else 'FAIL'}  {name:<22} expected={expected:<13} got={got}")
    return ok


def main() -> int:
    ok = True
    ok &= check("deauth", "deauth", build_protocol_deauth_alerts(frame(60, 12)))
    ok &= check("auth_anomaly", "auth_anomaly", build_protocol_disassoc_alerts(frame(60, 10)))
    ok &= check("scanning", "scanning", build_protocol_scan_alerts(frame(120, 4, bssid=CLIENT)))
    twin = pd.concat([frame(25, 8, AP), frame(25, 8, OTHER)], ignore_index=True)
    ok &= check("evil_twin", "evil_twin", build_protocol_evil_twin_alerts(twin))
    flood = pd.concat(
        [frame(3, 8, f"02:00:00:00:00:{i:02x}") for i in range(60)], ignore_index=True
    )
    ok &= check("beacon_flood", "beacon_flood", build_protocol_beacon_alerts(flood))
    clone = frame(20, 8)
    clone["wlan.seq"] = [str(10 + i % 2) for i in range(20)]
    clone["wlan.fixed.timestamp"] = [str(1000 - i) for i in range(20)]
    ok &= check("bssid_clone", "evil_twin", build_protocol_bssid_clone_alerts(clone))
    ok &= check("rogue_ap(model)", "rogue_ap", model_alerts(["RogueAP"] * 40, 0.8))
    print("\nRESULT:", "ALL PASS" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
