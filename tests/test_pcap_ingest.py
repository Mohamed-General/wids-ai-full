"""Tests for the PCAP ingest path (Phase 8).

The orchestration tests use a stub predictor and synthetic records, so they do
not depend on a trained model. The TShark parser test builds a tiny radiotap
capture with Scapy and is skipped when TShark is unavailable.
"""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest

from detection.pcap import (
    TSHARK_FIELDS,
    PcapError,
    iter_alerts,
    iter_frame_windows,
    iter_pcap_frames,
    record_from_row,
)
from detection.windows import WindowAlert

BSSID = "AA:BB:CC:00:11:22"
CLIENT = "DE:AD:BE:EF:00:01"


def _record(epoch: float, *, bssid: str = BSSID, subtype: str = "12") -> dict[str, str]:
    record = {name: "" for name in TSHARK_FIELDS}
    record.update(
        {
            "frame.time_epoch": f"{epoch:.6f}",
            "frame.len": "70",
            "frame.time_delta": "0.000100",
            "frame.time_delta_displayed": "0.000100",
            "radiotap.dbm_antsignal": "-45",
            "radiotap.datarate": "6",
            "wlan.duration": "44",
            "wlan.fc.protected": "0",
            "wlan.fc.pwrmgt": "0",
            "wlan.fc.type": "0",
            "wlan.fc.retry": "0",
            "wlan.fc.subtype": subtype,
            "wlan_radio.duration": "44",
            "wlan_radio.data_rate": "6.0",
            "wlan_radio.signal_dbm": "-45",
            "wlan_radio.phy": "5",
            "wlan.fixed.reason_code": "7",
            "wlan.ta": bssid,
            "wlan.ra": "FF:FF:FF:FF:FF:FF",
            "wlan.bssid": bssid,
            "wlan_radio.channel": "6",
            "frame.number": "1",
        }
    )
    return record


def test_record_from_row_maps_all_fields() -> None:
    row = [f"v{index}" for index in range(len(TSHARK_FIELDS))]
    record = record_from_row(row)
    assert record["frame.time_epoch"] == "v0"
    assert record["wlan.bssid"] == "v19"
    assert len(record) == len(TSHARK_FIELDS)


def test_record_from_row_rejects_wrong_width() -> None:
    with pytest.raises(PcapError):
        record_from_row(["only-one"])


def test_record_from_row_normalizes_ssid() -> None:
    row = [f"v{index}" for index in range(len(TSHARK_FIELDS))]
    ssid_index = TSHARK_FIELDS.index("wlan.ssid")

    row[ssid_index] = "47616c617879204a362b44334239"
    assert record_from_row(row)["wlan.ssid"] == "Galaxy J6+D3B9"

    row[ssid_index] = "<MISSING>"
    assert record_from_row(row)["wlan.ssid"] == ""


def test_iter_frame_windows_uses_fixed_utc_buckets() -> None:
    frames = [_record(1000.1), _record(1000.9), _record(1005.0), _record(1012.5)]
    windows = list(iter_frame_windows(frames, window_seconds=5))
    assert [start for start, _ in windows] == [1000, 1005, 1010]
    assert [len(rows) for _, rows in windows] == [2, 1, 1]


def test_iter_frame_windows_drops_unparsable_timestamps() -> None:
    frames = [_record(1000.0), {"frame.time_epoch": "not-a-time"}, _record(1001.0)]
    windows = list(iter_frame_windows(frames, window_seconds=5))
    assert len(windows) == 1
    assert len(windows[0][1]) == 2


def test_iter_frame_windows_rejects_bad_window() -> None:
    with pytest.raises(ValueError):
        list(iter_frame_windows([], window_seconds=0))


def _deauth_predictor(matrix: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    rows = len(matrix)
    predicted = np.ones(rows, dtype=np.int64)  # class id 1 == Deauth
    probabilities = np.zeros((rows, 6), dtype=np.float64)
    probabilities[:, 1] = 0.95
    return predicted, probabilities


def test_iter_alerts_raises_one_window_alert(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    records = [_record(2000.0 + index * 0.01) for index in range(61)]
    monkeypatch.setattr("detection.pcap.iter_pcap_frames", lambda *a, **k: iter(records))

    capture = tmp_path / "lab_deauth.pcapng"
    capture.write_bytes(b"")
    result = iter_alerts(
        capture,
        predict=_deauth_predictor,
        feature_names=["frame.len", "wlan.fc.subtype"],
        window_seconds=5,
    )

    assert result.frames == 61
    assert result.windows == 1
    assert result.windows_with_attack == 1
    assert result.skipped_windows == 0
    assert len(result.alerts) == 1
    alert = result.alerts[0]
    assert alert.attack_type == "deauth"
    assert alert.frames == 61
    assert alert.total_frames == 61
    assert alert.severity == "medium"
    assert alert.bssid == BSSID
    assert alert.source_file == "lab_deauth.pcapng"
    assert alert.channel == 6
    assert alert.rssi_dbm == -45
    assert "61 deauthentication frames" in alert.rule


def test_iter_alerts_skips_window_without_bssid(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    records = [_record(3000.0 + index * 0.01, bssid="") for index in range(61)]
    monkeypatch.setattr("detection.pcap.iter_pcap_frames", lambda *a, **k: iter(records))

    capture = tmp_path / "no_bssid.pcapng"
    capture.write_bytes(b"")
    result = iter_alerts(
        capture,
        predict=_deauth_predictor,
        feature_names=["frame.len"],
        window_seconds=5,
    )

    assert result.alerts == []
    assert result.skipped_windows == 1


def test_iter_alerts_below_threshold_is_silent(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    records = [_record(4000.0 + index * 0.01) for index in range(10)]
    monkeypatch.setattr("detection.pcap.iter_pcap_frames", lambda *a, **k: iter(records))

    capture = tmp_path / "quiet.pcapng"
    capture.write_bytes(b"")
    result = iter_alerts(
        capture,
        predict=_deauth_predictor,
        feature_names=["frame.len"],
        window_seconds=5,
    )
    assert result.frames == 10
    assert result.alerts == []


def test_payload_source_is_explicit() -> None:
    alert = WindowAlert(
        alert_id="ALT-1-deauth-abc",
        attack_type="deauth",
        timestamp=datetime(2026, 11, 27, tzinfo=timezone.utc),
        window_seconds=5,
        frames=100,
        total_frames=500,
        share=0.2,
        confidence=0.9,
        severity="high",
        ssid=None,
        bssid=BSSID,
        source_mac=CLIENT,
        destination_mac=BSSID,
        channel=6,
        rssi_dbm=-45,
        rule="rule",
        source_file="capture.pcapng",
    )
    assert alert.to_payload("model")["source"] == "replay"
    assert alert.to_payload("model", source="live")["source"] == "live"


def _tshark_available() -> bool:
    return bool(shutil.which("tshark") or Path(r"C:\Program Files\Wireshark\tshark.exe").is_file())


@pytest.mark.skipif(not _tshark_available(), reason="tshark is not installed")
def test_iter_pcap_frames_reads_radiotap_capture(tmp_path: Path) -> None:
    scapy = pytest.importorskip("scapy.all")
    capture = tmp_path / "synthetic_deauth.pcap"
    packets = [
        scapy.RadioTap()
        / scapy.Dot11(type=0, subtype=12, addr1="ff:ff:ff:ff:ff:ff", addr2=BSSID, addr3=BSSID)
        / scapy.Dot11Deauth(reason=7)
        for _ in range(3)
    ]
    scapy.wrpcap(str(capture), packets)

    frames = list(iter_pcap_frames(capture))
    assert len(frames) == 3
    first = frames[0]
    assert first["wlan.fc.type"] == "0"
    assert first["wlan.fc.subtype"] == "12"
    assert first["wlan.ta"].upper() == BSSID
    assert first["wlan.bssid"].upper() == BSSID
    assert first["wlan.fixed.reason_code"] == "7"
    assert first["frame.time_epoch"]
