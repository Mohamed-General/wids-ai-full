"""Read 802.11 radiotap captures with TShark and classify them window by window.

The training data came from Wireshark CSV exports. A live capture is the same
frames in a PCAP, so TShark can emit exactly the fields the model expects. This
module keeps that path honest:

* it never invents a field: a value TShark does not report stays empty and the
  trained pipeline imputes it exactly as it did during training;
* it reads the capture as a stream, so a multi-GB PCAP is never loaded at once;
* one window is classified at a time, with the same :func:`build_window_alerts`
  rules used for the AWID3 replay, so live and replay cannot drift apart.
"""

from __future__ import annotations

import csv
import logging
import shutil
import subprocess
import threading
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

import numpy as np
import pandas as pd

from detection.awid import feature_matrix
from detection.ssid import normalize_ssid
from detection.windows import (
    DEFAULT_RULES,
    WindowAlert,
    WindowRule,
    build_protocol_beacon_alerts,
    build_protocol_bssid_clone_alerts,
    build_protocol_deauth_alerts,
    build_protocol_disassoc_alerts,
    build_protocol_evil_twin_alerts,
    build_protocol_scan_alerts,
    build_window_alerts,
)

LOGGER = logging.getLogger(__name__)

#: Fields requested from TShark, in output order. The first 16 are the model
#: features (``wlan.fixed.reason_code`` is only present on deauth/disassoc);
#: the rest are evidence for the alert and are never used as model input.
TSHARK_FIELDS: tuple[str, ...] = (
    "frame.time_epoch",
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
    "wlan.fixed.reason_code",
    "wlan.ta",
    "wlan.ra",
    "wlan.bssid",
    "wlan.ssid",
    "wlan_radio.channel",
    "frame.number",
    # Beacon TSF and sequence number: two transmitters sharing one BSSID (a
    # cloned evil twin) interleave two counters, which the clone rule detects.
    "wlan.fixed.timestamp",
    "wlan.seq",
)

PredictFn = Callable[[np.ndarray], tuple[np.ndarray, np.ndarray]]

#: TShark prints these fields as hex (``0x0007``) while the AWID3 CSV export used
#: decimal. Normalising here keeps live features identical to training features.
HEX_FIELDS: frozenset[str] = frozenset({"wlan.fixed.reason_code"})


class PcapError(RuntimeError):
    """Raised when TShark is missing or cannot read a capture."""


@dataclass
class IngestResult:
    """What one capture produced, including the parts that did not alert."""

    source_file: str
    frames: int = 0
    windows: int = 0
    windows_with_attack: int = 0
    skipped_windows: int = 0
    alerts: list[WindowAlert] = field(default_factory=list)


def default_tshark() -> str:
    """Locate TShark, preferring PATH and falling back to the Windows install."""
    found = shutil.which("tshark")
    if found:
        return found
    fallback = Path(r"C:\Program Files\Wireshark\tshark.exe")
    if fallback.is_file():
        return str(fallback)
    raise PcapError("tshark not found; install Wireshark or add tshark to PATH")


def _field_args() -> list[str]:
    """TShark flags that emit one CSV row per frame with our field list."""
    args = [
        "-T",
        "fields",
        "-E",
        "separator=,",
        "-E",
        "quote=d",
        "-E",
        "occurrence=f",
    ]
    for name in TSHARK_FIELDS:
        args.extend(["-e", name])
    return args


def build_command(
    pcap: Path,
    *,
    tshark: str | None = None,
    display_filter: str = "wlan",
) -> list[str]:
    """Build the TShark command that emits one CSV row per 802.11 frame."""
    command = [tshark or default_tshark(), "-n", "-r", str(pcap)]
    command.extend(_field_args())
    if display_filter:
        command.extend(["-Y", display_filter])
    return command


def build_live_command(
    iface: str,
    *,
    tshark: str | None = None,
    display_filter: str = "wlan",
) -> list[str]:
    """Build the TShark command for a live monitor-mode interface.

    ``-l`` flushes one line per packet so the caller can classify windows while
    the capture is still running. The interface must already be in monitor mode;
    this function never changes interface state.
    """
    if not iface.strip():
        raise ValueError("iface must not be empty")
    command = [tshark or default_tshark(), "-n", "-l", "-i", iface]
    command.extend(_field_args())
    if display_filter:
        command.extend(["-Y", display_filter])
    return command


def record_from_row(row: list[str]) -> dict[str, str]:
    """Map one parsed TShark row onto field names.

    Kept separate from the process loop so the mapping is unit-testable without
    invoking TShark.
    """
    if len(row) != len(TSHARK_FIELDS):
        raise PcapError(f"expected {len(TSHARK_FIELDS)} fields, got {len(row)}")
    record = dict(zip(TSHARK_FIELDS, row))
    for name in HEX_FIELDS:
        value = record.get(name, "")
        if value.lower().startswith("0x"):
            try:
                record[name] = str(int(value, 16))
            except ValueError:
                pass
    # TShark writes "<MISSING>" for an absent field and hex for a non-UTF-8
    # SSID; both are transport details, not network names.
    record["wlan.ssid"] = normalize_ssid(record.get("wlan.ssid")) or ""
    return record


def iter_pcap_frames(
    pcap: Path,
    *,
    tshark: str | None = None,
    display_filter: str = "wlan",
) -> Iterator[dict[str, str]]:
    """Yield one record per 802.11 frame, streaming TShark's output."""
    path = Path(pcap)
    if not path.is_file():
        raise FileNotFoundError(f"capture not found: {path}")

    process = subprocess.Popen(
        build_command(path, tshark=tshark, display_filter=display_filter),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    assert process.stdout is not None  # guarded by stdout=PIPE
    try:
        for row in csv.reader(process.stdout):
            if not row:
                continue
            record = record_from_row(row)
            if not record["wlan.fc.type"]:
                continue
            yield record
    finally:
        process.stdout.close()
        stderr = process.stderr.read() if process.stderr else ""
        if process.stderr:
            process.stderr.close()
        code = process.wait()
        if code != 0:
            detail = stderr.strip().splitlines()[-1] if stderr.strip() else f"exit {code}"
            raise PcapError(f"tshark failed on {path.name}: {detail}")


def iter_live_frames(
    iface: str,
    *,
    tshark: str | None = None,
    display_filter: str = "wlan",
) -> Iterator[dict[str, str]]:
    """Yield 802.11 frame records from a live monitor-mode interface.

    The interface must already be in monitor mode and tuned to a channel; this
    function only reads. It is an infinite iterator until the caller stops or
    TShark exits. Stderr is drained on a thread so a chatty driver cannot block
    the capture.
    """
    command = build_live_command(iface, tshark=tshark, display_filter=display_filter)
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    errors: deque[str] = deque(maxlen=20)

    def _drain() -> None:
        assert process.stderr is not None  # guarded by stderr=PIPE
        for line in process.stderr:
            errors.append(line.rstrip())

    drain = threading.Thread(target=_drain, name="tshark-stderr", daemon=True)
    drain.start()

    assert process.stdout is not None  # guarded by stdout=PIPE
    finished_naturally = False
    try:
        for row in csv.reader(process.stdout):
            if not row:
                continue
            record = record_from_row(row)
            if not record["wlan.fc.type"]:
                continue
            yield record
        finished_naturally = True
    finally:
        process.stdout.close()
        if process.poll() is None:
            process.terminate()
        try:
            code = process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            code = process.wait(timeout=5)
        drain.join(timeout=2)
        if finished_naturally and code != 0:
            detail = errors[-1] if errors else f"exit {code}"
            raise PcapError(f"tshark failed on {iface}: {detail}")


def classify_records(
    records: list[dict[str, str]],
    *,
    predict: PredictFn,
    feature_names: Iterable[str],
    source_file: str,
    window_seconds: int = 5,
    min_confidence: float = 0.5,
    rules: Iterable[WindowRule] = DEFAULT_RULES,
) -> tuple[np.ndarray, np.ndarray, list[WindowAlert], int]:
    """Classify one window and return predictions, alerts and skipped count."""
    names = list(feature_names)
    frame = pd.DataFrame.from_records(records)
    if frame.empty:
        return np.array([], dtype=int), np.empty((0, 0)), [], 0

    matrix = feature_matrix(frame, names)
    predicted, probabilities = predict(matrix)
    alerts, skipped = build_window_alerts(
        frame,
        predicted,
        probabilities,
        source_file=source_file,
        window_seconds=window_seconds,
        min_confidence=min_confidence,
        rules=rules,
    )

    # One incident per window: a deterministic deauth alert replaces any model
    # alert for the same window. The model cannot see every hardware's deauth
    # frames, but the protocol fact (subtype 12) is independent of the model.
    protocol = (
        build_protocol_deauth_alerts(
            frame, source_file=source_file, window_seconds=window_seconds
        )
        + build_protocol_disassoc_alerts(
            frame, source_file=source_file, window_seconds=window_seconds
        )
        + build_protocol_scan_alerts(
            frame, source_file=source_file, window_seconds=window_seconds
        )
        + build_protocol_beacon_alerts(
            frame, source_file=source_file, window_seconds=window_seconds
        )
        + build_protocol_evil_twin_alerts(
            frame, source_file=source_file, window_seconds=window_seconds
        )
        + build_protocol_bssid_clone_alerts(
            frame, source_file=source_file, window_seconds=window_seconds
        )
    )
    if protocol:
        # Two protocol rules can describe the same evil_twin window (duplicate
        # SSID and cloned BSSID), and they share the deterministic alert id.
        # Keep one per id so the POST cannot collide with itself.
        unique: dict[str, WindowAlert] = {}
        for alert in protocol:
            previous = unique.get(alert.alert_id)
            if previous is None or alert.frames > previous.frames:
                unique[alert.alert_id] = alert
        protocol = list(unique.values())
        covered = {int(alert.timestamp.timestamp()) for alert in protocol}
        alerts = [alert for alert in alerts if int(alert.timestamp.timestamp()) not in covered]
        alerts = sorted(protocol + alerts, key=lambda alert: alert.timestamp)

    return predicted, probabilities, alerts, skipped


def alerts_for_records(
    records: list[dict[str, str]],
    *,
    predict: PredictFn,
    feature_names: Iterable[str],
    source_file: str,
    window_seconds: int = 5,
    min_confidence: float = 0.5,
    rules: Iterable[WindowRule] = DEFAULT_RULES,
) -> tuple[list[WindowAlert], int]:
    """Classify one window's records and return its alerts and skipped count."""
    _, _, alerts, skipped = classify_records(
        records,
        predict=predict,
        feature_names=feature_names,
        source_file=source_file,
        window_seconds=window_seconds,
        min_confidence=min_confidence,
        rules=rules,
    )
    return alerts, skipped


def iter_frame_windows(
    frames: Iterable[dict[str, str]],
    window_seconds: int = 5,
) -> Iterator[tuple[int, list[dict[str, str]]]]:
    """Group time-ordered frame records into fixed UTC windows.

    The window start is ``floor(epoch / window_seconds) * window_seconds`` so the
    same frames always produce the same alert id. Frames without a parsable
    timestamp are dropped rather than assigned to an arbitrary window.
    """
    if window_seconds < 1:
        raise ValueError("window_seconds must be positive")

    current: int | None = None
    buffer: list[dict[str, str]] = []
    for record in frames:
        try:
            epoch = float(record.get("frame.time_epoch", ""))
        except (TypeError, ValueError):
            continue
        start = int(epoch // window_seconds) * window_seconds
        if current is None:
            current = start
        elif start > current:
            yield current, buffer
            buffer = []
            current = start
        # Out-of-order timestamps stay in the current window; TShark preserves
        # capture order and re-bucketing backwards would produce negative windows.
        buffer.append(record)

    if buffer and current is not None:
        yield current, buffer


def iter_alerts(
    pcap: Path,
    *,
    predict: PredictFn,
    feature_names: Iterable[str],
    window_seconds: int = 5,
    min_confidence: float = 0.5,
    rules: Iterable[WindowRule] = DEFAULT_RULES,
    max_alerts: int | None = None,
    tshark: str | None = None,
) -> IngestResult:
    """Classify every window of a capture and return the alerts it would raise."""
    path = Path(pcap)
    result = IngestResult(source_file=path.name)

    for window_start, records in iter_frame_windows(
        iter_pcap_frames(path, tshark=tshark), window_seconds=window_seconds
    ):
        result.windows += 1
        result.frames += len(records)
        alerts, skipped = alerts_for_records(
            records,
            predict=predict,
            feature_names=feature_names,
            source_file=path.name,
            window_seconds=window_seconds,
            min_confidence=min_confidence,
            rules=rules,
        )
        result.skipped_windows += skipped
        if alerts:
            result.windows_with_attack += 1
        result.alerts.extend(alerts)
        if max_alerts is not None and len(result.alerts) >= max_alerts:
            break

    return result
