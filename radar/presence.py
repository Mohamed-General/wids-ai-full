"""Presence tracking on top of raw radar readings.

The sensor reports a presence flag and a distance every ~100 ms. Raw flags are
too noisy for alerting, so this module turns them into three debounced events:

``enter``
    the tracker is confident somebody arrived (``min_present_s`` of continuous
    presence, which filters pets, fans and single-frame glitches);
``dwell``
    a periodic reminder while presence continues, carrying the elapsed time;
``exit``
    confidence that the room is empty again (``min_absent_s`` of continuous
    absence) with the total dwell time.

The tracker is a pure state machine: no clock, no I/O. Time comes from the
readings themselves, which makes replay and simulation deterministic.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

#: Distance bands in centimetres, one per gate boundary of the LD2420 (70 cm).
DEFAULT_ZONE_EDGES_CM: tuple[int, ...] = (70, 140, 210)

EventKind = Literal["enter", "dwell", "exit"]


class RadarReading(BaseModel):
    """One sample from the sensor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ts: float = Field(ge=0, description="Unix timestamp (seconds).")
    present: bool
    distance_cm: int = Field(default=0, ge=0, le=16 * 70)
    gates: tuple[int, ...] = Field(default=(), description="16 gate energies, if available.")
    presence_raw: int = Field(default=0, ge=0, le=255)
    source: str = "serial"


class PresenceEvent(BaseModel):
    """A debounced presence transition or dwell reminder."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: EventKind
    ts: float = Field(ge=0)
    distance_cm: int = Field(ge=0)
    zone: str
    dwell_s: float = Field(default=0.0, ge=0)


def zone_for(distance_cm: int, edges: tuple[int, ...] = DEFAULT_ZONE_EDGES_CM) -> str:
    """Map a distance to a band label: ``z1`` is closest, then ``z2``, ...

    With the default edges a target is ``z1`` up to 70 cm, ``z2`` to 140 cm,
    ``z3`` to 210 cm and ``z4`` beyond. The labels are deliberately neutral so
    the caller decides what each band means (doorway, desk, corridor).
    """
    if distance_cm < 0:
        raise ValueError(f"distance must not be negative: {distance_cm!r}")
    for index, edge in enumerate(edges, start=1):
        if distance_cm <= edge:
            return f"z{index}"
    return f"z{len(edges) + 1}"


class PresenceTracker:
    """Debounce raw presence flags into :class:`PresenceEvent` objects."""

    def __init__(
        self,
        min_present_s: float = 0.6,
        min_absent_s: float = 2.0,
        dwell_report_s: float = 30.0,
        zone_edges_cm: tuple[int, ...] = DEFAULT_ZONE_EDGES_CM,
    ) -> None:
        if min_present_s < 0 or min_absent_s < 0 or dwell_report_s < 0:
            raise ValueError("durations must not be negative")
        if not zone_edges_cm:
            raise ValueError("zone_edges_cm must not be empty")
        self.min_present_s = min_present_s
        self.min_absent_s = min_absent_s
        self.dwell_report_s = dwell_report_s
        self.zone_edges_cm = tuple(zone_edges_cm)

        self._present = False
        self._candidate: bool | None = None
        self._candidate_since = 0.0
        self._present_since = 0.0
        self._last_dwell_at = 0.0
        self._last_distance_cm = 0
        self._samples = 0

    @property
    def present(self) -> bool:
        """Current debounced state."""
        return self._present

    @property
    def last_distance_cm(self) -> int:
        return self._last_distance_cm

    def update(self, reading: RadarReading) -> list[PresenceEvent]:
        """Feed one reading and return the events it produced (possibly none)."""
        self._samples += 1
        events: list[PresenceEvent] = []

        if self._present and reading.present:
            self._last_distance_cm = reading.distance_cm

        if reading.present == self._present:
            self._candidate = None
        else:
            if self._candidate is not reading.present:
                self._candidate = reading.present
                self._candidate_since = reading.ts
            threshold = self.min_present_s if reading.present else self.min_absent_s
            if reading.ts - self._candidate_since >= threshold:
                events.append(self._commit(reading))

        if self._present and self.dwell_report_s > 0:
            elapsed = reading.ts - self._last_dwell_at
            if elapsed >= self.dwell_report_s:
                self._last_dwell_at = reading.ts
                events.append(
                    PresenceEvent(
                        kind="dwell",
                        ts=reading.ts,
                        distance_cm=reading.distance_cm,
                        zone=zone_for(reading.distance_cm, self.zone_edges_cm),
                        dwell_s=round(reading.ts - self._present_since, 3),
                    )
                )
        return events

    def _commit(self, reading: RadarReading) -> PresenceEvent:
        target = bool(self._candidate)
        self._present = target
        self._candidate = None
        if target:
            self._present_since = reading.ts
            self._last_dwell_at = reading.ts
            self._last_distance_cm = reading.distance_cm
            return PresenceEvent(
                kind="enter",
                ts=reading.ts,
                distance_cm=reading.distance_cm,
                zone=zone_for(reading.distance_cm, self.zone_edges_cm),
            )
        dwell = max(0.0, reading.ts - self._present_since)
        return PresenceEvent(
            kind="exit",
            ts=reading.ts,
            distance_cm=self._last_distance_cm,
            zone=zone_for(self._last_distance_cm, self.zone_edges_cm),
            dwell_s=round(dwell, 3),
        )
