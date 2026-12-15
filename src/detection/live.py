"""Real-time windowing for a live monitor-mode capture.

The batch path (:mod:`detection.pcap`) classifies a finished PCAP. For a live
sensor the capture never finishes, so this module closes a window on wall-clock
time instead of waiting for the first frame of the next window: an attack that
stops transmitting must still raise its alert.

Design constraints kept from the offline path:

* the same 5-second window boundaries, so a live alert and a replayed PCAP alert
  for the same frames get the same deterministic id;
* the same :func:`build_window_alerts` rules and evidence selection, so live and
  replay cannot drift apart;
* no invented fields. If TShark does not report a value it stays empty and the
  trained pipeline imputes it exactly as during training.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Iterable

import numpy as np

from detection.pcap import PredictFn, classify_records, iter_live_frames
from detection.windows import DEFAULT_RULES, WindowAlert, WindowRule

LOGGER = logging.getLogger(__name__)

Frame = dict[str, str]


class LiveError(RuntimeError):
    """Raised when the live capture process fails."""


def _epoch(record: Frame) -> float | None:
    try:
        return float(record.get("frame.time_epoch", ""))
    except (TypeError, ValueError):
        return None


def subtype_summary(records: list[Frame]) -> str:
    """Compact frame-type, management-subtype and deauth-reason counts.

    Answers the first question when a live capture produces no alert: did the
    frames actually contain deauthentication, and with which reason code? The
    counts come from the capture, never from the model. ``types`` separates
    management (0), control (1) and data (2), so a flood that is not deauth is
    visible immediately.
    """
    types: Counter[str] = Counter()
    subtypes: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    for record in records:
        frame_type = record.get("wlan.fc.type", "")
        if not frame_type:
            continue
        types[frame_type] += 1
        if frame_type != "0":
            continue
        subtype = record.get("wlan.fc.subtype", "")
        if not subtype:
            continue
        subtypes[subtype] += 1
        if subtype == "12":
            reasons[record.get("wlan.fixed.reason_code", "") or "?"] += 1

    if not types:
        return ""
    text = "types[" + ",".join(f"{name}:{count}" for name, count in sorted(types.items())) + "]"
    if subtypes:
        text += " mgmt[" + ",".join(
            f"{name}:{count}" for name, count in subtypes.most_common(4)
        ) + "]"
    if reasons:
        text += " deauth_reason[" + ",".join(
            f"{name}:{count}" for name, count in reasons.most_common(3)
        ) + "]"
    return text


class LiveWindowBuffer:
    """Accumulate frames into UTC windows and release them when they are complete.

    A window closes when a frame from a later window arrives (capture time proves
    it ended), or after ``grace_seconds`` without any new frames. The second rule
    matters when an attack stops transmitting: the last window must still be
    classified. Window boundaries use the frame timestamps, so a slow consumer or
    a replayed backlog cannot split one window into one-window-per-frame.

    The idle clock is refreshed by :meth:`touch`, which the live reader calls as
    soon as a frame is received. Without that, time spent classifying a large
    window would look like an idle stream and flush the next window after its
    first frame, emitting the same window twice. Once a window start has been
    emitted it is never emitted again: late frames for it are counted in
    ``late_frames`` instead, so one window can never produce two alerts with the
    same deterministic id.
    """

    def __init__(self, window_seconds: int = 5, grace_seconds: float = 1.0) -> None:
        if window_seconds < 1:
            raise ValueError("window_seconds must be positive")
        if grace_seconds < 0:
            raise ValueError("grace_seconds must not be negative")
        self.window_seconds = window_seconds
        self.grace_seconds = grace_seconds
        self._windows: dict[int, list[Frame]] = {}
        self._latest_epoch: float | None = None
        self._last_arrival: float | None = None
        self._emitted: set[int] = set()
        self.late_frames = 0

    def touch(self, *, now: float | None = None) -> None:
        """Record that a frame has just been received (thread-safe one-float write)."""
        self._last_arrival = time.time() if now is None else now

    def add(self, record: Frame, *, now: float | None = None) -> list[tuple[int, list[Frame]]]:
        """Add one frame and return any windows that are now complete."""
        current = time.time() if now is None else now
        self._last_arrival = current
        epoch = _epoch(record)
        if epoch is not None:
            start = int(epoch // self.window_seconds) * self.window_seconds
            if start in self._emitted:
                # The window was already classified (alert id is per window start).
                self.late_frames += 1
                return []
            self._windows.setdefault(start, []).append(record)
            if self._latest_epoch is None or epoch > self._latest_epoch:
                self._latest_epoch = epoch
        return self.due(now=current)

    def due(self, *, now: float | None = None) -> list[tuple[int, list[Frame]]]:
        """Return and remove windows proven complete by time or by idleness."""
        if not self._windows:
            return []
        current = time.time() if now is None else now

        ready: set[int] = set()
        if self._latest_epoch is not None:
            ready.update(
                start
                for start in self._windows
                if start + self.window_seconds <= self._latest_epoch
            )
        if self._last_arrival is not None and current - self._last_arrival >= self.grace_seconds:
            ready.update(self._windows)

        self._emitted.update(ready)
        return [(start, self._windows.pop(start)) for start in sorted(ready)]

    def flush(self) -> list[tuple[int, list[Frame]]]:
        """Return and remove every remaining window, oldest first."""
        ready = sorted(self._windows)
        self._emitted.update(ready)
        return [(start, self._windows.pop(start)) for start in ready]


@dataclass
class LiveStats:
    """Counters for one live run, including what did not alert."""

    iface: str
    frames: int = 0
    windows: int = 0
    alert_windows: int = 0
    skipped_windows: int = 0
    late_frames: int = 0
    alerts: list[WindowAlert] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)
    stopped_reason: str = ""

    @property
    def elapsed_seconds(self) -> float:
        return time.time() - self.started_at


def run_live(
    *,
    iface: str,
    predict: PredictFn,
    feature_names: Iterable[str],
    on_alert: Callable[[WindowAlert], None] | None = None,
    on_window: Callable[[int, list[Frame], np.ndarray, list[WindowAlert], int], None] | None = None,
    window_seconds: int = 5,
    min_confidence: float = 0.5,
    rules: Iterable[WindowRule] = DEFAULT_RULES,
    tshark: str | None = None,
    max_alerts: int | None = None,
    duration: float | None = None,
    stop_event: threading.Event | None = None,
    frames: Iterable[Frame] | None = None,
    poll_seconds: float = 0.5,
    source_label: str | None = None,
) -> LiveStats:
    """Classify a live interface window by window and call ``on_alert``.

    ``frames`` exists for tests: pass a finite iterator to avoid TShark and real
    hardware. In production it is omitted and TShark reads ``iface``.
    """
    if window_seconds < 1:
        raise ValueError("window_seconds must be positive")
    if duration is not None and duration <= 0:
        duration = None

    stats = LiveStats(iface=iface)
    label = source_label or f"live:{iface}"
    buffer = LiveWindowBuffer(window_seconds=window_seconds)
    event = stop_event or threading.Event()
    items: queue.Queue[object] = queue.Queue()
    end_marker = object()

    def _reader() -> None:
        source: Iterable[Frame] | None = None
        try:
            source = frames if frames is not None else iter_live_frames(iface, tshark=tshark)
            for record in source:
                if event.is_set():
                    break
                buffer.touch()
                items.put(record)
        except BaseException as exc:  # surfaced on the main thread
            items.put(exc)
        finally:
            closer = getattr(source, "close", None)
            if callable(closer):
                try:
                    closer()
                except Exception:  # noqa: BLE001 - best-effort cleanup
                    LOGGER.debug("could not close live capture stream", exc_info=True)
            items.put(end_marker)

    reader = threading.Thread(target=_reader, name="live-reader", daemon=True)
    reader.start()

    def _classify(start: int, records: list[Frame]) -> None:
        predicted, _probabilities, alerts, skipped = classify_records(
            records,
            predict=predict,
            feature_names=feature_names,
            source_file=label,
            window_seconds=window_seconds,
            min_confidence=min_confidence,
            rules=rules,
        )
        stats.windows += 1
        stats.skipped_windows += skipped
        if alerts:
            stats.alert_windows += 1
        if on_window is not None:
            on_window(start, records, predicted, alerts, skipped)
        for alert in alerts:
            stats.alerts.append(alert)
            if on_alert is not None:
                on_alert(alert)

    failure: BaseException | None = None
    try:
        while not event.is_set():
            if duration is not None and stats.elapsed_seconds >= duration:
                stats.stopped_reason = "duration"
                break
            try:
                item = items.get(timeout=poll_seconds)
            except queue.Empty:
                item = None

            if item is end_marker:
                stats.stopped_reason = "capture ended"
                break
            if isinstance(item, BaseException):
                failure = item
                stats.stopped_reason = "capture error"
                break
            if isinstance(item, dict):
                stats.frames += 1
                for start, records in buffer.add(item):
                    _classify(start, records)

            for start, records in buffer.due():
                _classify(start, records)

            if max_alerts is not None and len(stats.alerts) >= max_alerts:
                stats.stopped_reason = "max alerts"
                break
    except KeyboardInterrupt:
        stats.stopped_reason = "interrupted"
        event.set()
    finally:
        event.set()

    for start, records in buffer.flush():
        _classify(start, records)
    stats.late_frames = buffer.late_frames

    if failure is not None:
        if isinstance(failure, LiveError):
            raise failure
        raise LiveError(str(failure)) from failure
    return stats
