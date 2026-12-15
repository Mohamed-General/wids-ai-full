"""Synthetic LD2420 readings, so the pipeline runs before the hardware arrives.

Each scenario is a function of elapsed seconds returning ``(present, distance,
energy level)``; the simulator adds gate noise so thresholds and debouncing are
exercised realistically. Everything is seeded, therefore reproducible.

Scenarios:
    ``empty``     no target, only gate noise
    ``walk_by``   somebody crosses the field of view and leaves
    ``sit_still`` somebody sits down at ~2 m and stays (low energy, static)
    ``pet``       a small target close to the sensor with intermittent blips
"""

from __future__ import annotations

import math
import random
import time
from collections.abc import Callable, Iterator

from radar.presence import RadarReading
from radar.protocol import GATE_COUNT, GATE_SPACING_CM

SCENARIOS = ("empty", "walk_by", "sit_still", "pet")

_ScenarioFn = Callable[[float], tuple[bool, int, float]]


def _empty(t: float) -> tuple[bool, int, float]:
    return False, 0, 0.0


def _walk_by(t: float) -> tuple[bool, int, float]:
    if t < 3.0 or t > 12.0:
        return False, 0, 0.0
    # Approach from 7 m, pass at ~1.2 m, walk away.
    progress = (t - 3.0) / 9.0
    distance = int(700 * abs(math.cos(math.pi * progress)) + 60)
    energy = 900 if distance < 300 else 500
    return True, distance, energy


def _sit_still(t: float) -> tuple[bool, int, float]:
    if t < 2.0:
        return False, 0, 0.0
    # Sedentary target: weak but constant energy, tiny distance jitter.
    return True, 200 + int(3 * math.sin(t)), 90.0


def _pet(t: float) -> tuple[bool, int, float]:
    # Short blips every few seconds, very close to the sensor.
    phase = t % 5.0
    if phase < 0.8:
        return True, 50 + int(5 * math.sin(t)), 60.0
    return False, 0, 0.0


_SCENARIO_FNS: dict[str, _ScenarioFn] = {
    "empty": _empty,
    "walk_by": _walk_by,
    "sit_still": _sit_still,
    "pet": _pet,
}


def _gates(distance_cm: int, energy: float, rng: random.Random, noise: float = 12.0) -> tuple[int, ...]:
    """Build 16 gate energies with a Gaussian bump around the target gate."""
    values = [rng.uniform(0.0, noise) for _ in range(GATE_COUNT)]
    if energy > 0:
        centre = min(GATE_COUNT - 1, max(0, distance_cm // GATE_SPACING_CM))
        for gate in range(GATE_COUNT):
            spread = math.exp(-((gate - centre) ** 2) / 1.6)
            values[gate] += energy * spread
        # The gate the target actually sits in sees the most energy.
        values[centre] = max(values[centre], energy)
    return tuple(int(round(min(65535.0, value))) for value in values)


def simulate(
    scenario: str = "sit_still",
    duration_s: float = 30.0,
    dt: float = 0.1,
    seed: int = 7,
    start_ts: float | None = None,
) -> Iterator[RadarReading]:
    """Yield readings for ``duration_s`` seconds of the chosen scenario.

    Raises:
        ValueError: if the scenario name is unknown or the timing is invalid.
    """
    if scenario not in _SCENARIO_FNS:
        raise ValueError(f"unknown scenario {scenario!r}; choose from {', '.join(SCENARIOS)}")
    if duration_s <= 0 or dt <= 0:
        raise ValueError("duration_s and dt must be positive")

    fn = _SCENARIO_FNS[scenario]
    rng = random.Random(seed)
    base = time.time() if start_ts is None else start_ts
    steps = int(round(duration_s / dt))
    for step in range(steps):
        t = step * dt
        present, distance_cm, energy = fn(t)
        yield RadarReading(
            ts=round(base + t, 3),
            present=present,
            distance_cm=distance_cm,
            gates=_gates(distance_cm, energy, rng),
            presence_raw=1 if present else 0,
            source=f"sim:{scenario}",
        )
