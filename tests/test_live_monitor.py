"""Tests for the real-time windowing path.

No hardware and no TShark: frames are injected, but they go through the same
windowing, rule selection and evidence code as a live capture.
"""

from __future__ import annotations

import time

import numpy as np
import pytest

from detection.features import CLASS_NAMES, FEATURE_COLUMNS
from detection.live import LiveError, LiveWindowBuffer, run_live, subtype_summary
from detection.pcap import build_live_command


def _frame(epoch: float, *, bssid: str = "0C:9D:92:54:FE:34") -> dict[str, str]:
    return {
        "frame.time_epoch": f"{epoch:.6f}",
        "frame.number": "1",
        "frame.len": "300",
        "frame.time_delta": "0.0001",
        "frame.time_delta_displayed": "0.0001",
        "radiotap.dbm_antsignal": "-42",
        "radiotap.datarate": "54",
        "wlan.duration": "44",
        "wlan.fc.protected": "0",
        "wlan.fc.pwrmgt": "0",
        "wlan.fc.type": "0",
        "wlan.fc.retry": "0",
        "wlan.fc.subtype": "12",
        "wlan_radio.duration": "44",
        "wlan_radio.data_rate": "54",
        "wlan_radio.signal_dbm": "-42",
        "wlan_radio.phy": "7",
        "wlan.fixed.reason_code": "7",
        "wlan.ta": bssid,
        "wlan.ra": "FF:FF:FF:FF:FF:FF",
        "wlan.bssid": bssid,
        "wlan.ssid": "LabNet",
        "wlan_radio.channel": "6",
    }


def _predict_deauth(matrix: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    predicted = np.full(len(matrix), CLASS_NAMES.index("Deauth"), dtype=int)
    probabilities = np.full((len(matrix), len(CLASS_NAMES)), 0.01, dtype=float)
    probabilities[:, CLASS_NAMES.index("Deauth")] = 0.97
    return predicted, probabilities


def test_window_closes_when_later_frame_arrives() -> None:
    buffer = LiveWindowBuffer(window_seconds=5, grace_seconds=60)
    start = 1_700_000_000 // 5 * 5
    assert buffer.add(_frame(start + 0.2), now=start + 0.3) == []
    closed = buffer.add(_frame(start + 5.2), now=start + 5.3)
    assert [item[0] for item in closed] == [start]
    assert len(closed[0][1]) == 1
    # Closed windows are removed, so a second poll cannot alert twice.
    assert buffer.due(now=start + 6.0) == []


def test_window_closes_after_idle_grace() -> None:
    buffer = LiveWindowBuffer(window_seconds=5, grace_seconds=1.0)
    start = 1_700_000_000 // 5 * 5
    buffer.add(_frame(start + 0.2), now=start + 0.3)
    assert buffer.due(now=start + 1.2) == []
    closed = buffer.due(now=start + 1.4)
    assert [item[0] for item in closed] == [start]


def test_touch_prevents_idle_flush_while_a_window_is_classified() -> None:
    # A slow classifier must not look like an idle stream: the reader refreshes
    # the clock when a frame arrives, so the next window is not flushed early.
    buffer = LiveWindowBuffer(window_seconds=5, grace_seconds=1.0)
    start = 1_700_000_000 // 5 * 5
    buffer.add(_frame(start + 0.2), now=start + 0.3)
    buffer.touch(now=start + 2.5)  # frame received while the previous window was classified
    assert buffer.due(now=start + 3.0) == []
    closed = buffer.due(now=start + 3.6)
    assert [item[0] for item in closed] == [start]


def test_emitted_window_is_never_reopened() -> None:
    # Alert ids are per window start, so a late frame must not create a second
    # alert for a window that was already classified.
    buffer = LiveWindowBuffer(window_seconds=5, grace_seconds=1.0)
    start = 1_700_000_000 // 5 * 5
    buffer.add(_frame(start + 0.2), now=start + 0.3)
    closed = buffer.due(now=start + 1.4)
    assert [item[0] for item in closed] == [start]
    assert buffer.add(_frame(start + 0.4), now=start + 1.5) == []
    assert buffer.late_frames == 1
    assert buffer.flush() == []


def test_buffer_ignores_frames_without_timestamp() -> None:
    buffer = LiveWindowBuffer(window_seconds=5, grace_seconds=0.0)
    assert buffer.add({"frame.time_epoch": "not-a-number"}, now=100.0) == []
    assert buffer.flush() == []


def test_flush_returns_remaining_window() -> None:
    buffer = LiveWindowBuffer(window_seconds=5, grace_seconds=60)
    buffer.add(_frame(1_700_000_000.1), now=1_700_000_000.2)
    windows = buffer.flush()
    assert [start for start, _ in windows] == [1_700_000_000]
    assert buffer.flush() == []


def test_run_live_raises_alert_from_injected_burst() -> None:
    # Start inside a 5 s window so the 61-frame burst cannot straddle a boundary.
    now = time.time() // 5 * 5 + 1.0
    frames = [_frame(now + index * 0.01) for index in range(61)]
    seen = []

    stats = run_live(
        iface="wlan0",
        predict=_predict_deauth,
        feature_names=FEATURE_COLUMNS,
        on_alert=seen.append,
        window_seconds=5,
        frames=frames,
        poll_seconds=0.01,
    )

    assert stats.frames == 61
    assert stats.windows == 1
    assert stats.alert_windows == 1
    assert len(seen) == 1
    alert = seen[0]
    assert alert.attack_type == "deauth"
    assert alert.frames == 61
    assert alert.bssid == "0C:9D:92:54:FE:34"
    assert alert.ssid == "LabNet"
    assert alert.source_file == "live:wlan0"


def test_run_live_reports_window_predictions() -> None:
    # Anchor 1 s into a 5 s bucket: the 61 frames span 0.6 s, so they cannot
    # straddle a bucket boundary. Using the raw wall clock made this test fail
    # whenever the run crossed a boundary.
    now = (int(time.time()) // 5) * 5 + 1.0
    windows: list[tuple[int, int, int, int]] = []

    def on_window(start, records, predicted, alerts, skipped) -> None:
        deauth = int(np.sum(predicted == CLASS_NAMES.index("Deauth")))
        windows.append((start, len(records), deauth, len(alerts)))

    stats = run_live(
        iface="wlan0",
        predict=_predict_deauth,
        feature_names=FEATURE_COLUMNS,
        window_seconds=5,
        frames=[_frame(now + index * 0.01) for index in range(61)],
        on_window=on_window,
        poll_seconds=0.01,
    )

    assert stats.frames == 61
    assert len(windows) == 1
    start, frames, deauth, alerts = windows[0]
    assert frames == 61
    assert deauth == 61
    assert alerts == 1
    assert start == int((now) // 5) * 5 or start == int((now + 0.6) // 5) * 5


def test_run_live_below_threshold_is_silent() -> None:
    # Start inside a 5 s window so the burst cannot straddle a boundary.
    now = time.time() // 5 * 5 + 1.0
    seen = []
    stats = run_live(
        iface="wlan0",
        predict=_predict_deauth,
        feature_names=FEATURE_COLUMNS,
        on_alert=seen.append,
        window_seconds=5,
        frames=[_frame(now + index * 0.01) for index in range(5)],
        poll_seconds=0.01,
    )
    assert stats.frames == 5
    assert stats.windows == 1
    assert stats.alerts == []
    assert seen == []


def test_run_live_surfaces_reader_failure() -> None:
    def broken_frames():
        yield _frame(time.time())
        raise RuntimeError("capture died")

    with pytest.raises(LiveError, match="capture died"):
        run_live(
            iface="wlan0",
            predict=_predict_deauth,
            feature_names=FEATURE_COLUMNS,
            window_seconds=5,
            frames=broken_frames(),
            poll_seconds=0.01,
        )


def test_subtype_summary_counts_deauth_and_reason() -> None:
    deauth = _frame(1_700_000_000.0)
    beacon = dict(deauth, **{"wlan.fc.subtype": "8", "wlan.fixed.reason_code": ""})
    summary = subtype_summary([deauth, deauth, beacon])
    assert summary.startswith("types[0:3] mgmt[12:2,8:1]")
    assert "deauth_reason[7:2]" in summary


def test_subtype_summary_reports_data_without_management() -> None:
    data = {"wlan.fc.type": "2", "wlan.fc.subtype": "0"}
    assert subtype_summary([data]) == "types[2:1]"
    assert subtype_summary([{"wlan.fc.type": ""}]) == ""


def test_build_live_command_reads_interface_not_file() -> None:
    command = build_live_command("wlan0", tshark="/usr/bin/tshark")
    assert command[0] == "/usr/bin/tshark"
    assert "-i" in command
    assert command[command.index("-i") + 1] == "wlan0"
    assert "-l" in command
    assert "-r" not in command
    assert "frame.time_epoch" in command


def test_window_must_be_positive() -> None:
    with pytest.raises(ValueError):
        LiveWindowBuffer(window_seconds=0)
    with pytest.raises(ValueError):
        run_live(
            iface="wlan0",
            predict=_predict_deauth,
            feature_names=FEATURE_COLUMNS,
            window_seconds=0,
            frames=[],
        )
