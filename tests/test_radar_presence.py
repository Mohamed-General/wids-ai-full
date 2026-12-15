"""Presence state machine, simulator, recorder and CLI tests (no hardware)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from radar.presence import PresenceTracker, RadarReading, zone_for
from radar.recorder import JsonlRecorder, iter_jsonl
from radar.simulator import SCENARIOS, simulate


def reading(ts: float, present: bool, distance_cm: int = 200) -> RadarReading:
    return RadarReading(ts=ts, present=present, distance_cm=distance_cm, presence_raw=int(present))


# ---------------------------------------------------------------------------
# zones
# ---------------------------------------------------------------------------
def test_zone_boundaries_follow_gate_width() -> None:
    assert zone_for(0) == "z1"
    assert zone_for(70) == "z1"
    assert zone_for(71) == "z2"
    assert zone_for(140) == "z2"
    assert zone_for(210) == "z3"
    assert zone_for(500) == "z4"


def test_zone_rejects_negative_distance() -> None:
    with pytest.raises(ValueError):
        zone_for(-1)


# ---------------------------------------------------------------------------
# tracking
# ---------------------------------------------------------------------------
def test_enter_requires_continuous_presence() -> None:
    tracker = PresenceTracker(min_present_s=0.5, min_absent_s=1.0)
    assert tracker.update(reading(0.0, True)) == []
    assert tracker.update(reading(0.3, True)) == []
    assert not tracker.present
    events = tracker.update(reading(0.6, True))
    assert [event.kind for event in events] == ["enter"]
    assert tracker.present
    assert events[0].distance_cm == 200
    assert events[0].zone == "z3"


def test_short_blip_never_becomes_presence() -> None:
    tracker = PresenceTracker(min_present_s=0.6, min_absent_s=0.4)
    for step in range(3):  # 0.0, 0.1, 0.2 -> below threshold
        tracker.update(reading(step * 0.1, True))
    tracker.update(reading(0.3, False))
    tracker.update(reading(0.8, False))
    assert not tracker.present
    assert tracker.update(reading(0.9, False)) == []


def test_exit_reports_dwell_time_and_last_distance() -> None:
    tracker = PresenceTracker(min_present_s=0.2, min_absent_s=0.5)
    tracker.update(reading(0.0, True))
    tracker.update(reading(0.25, True))
    assert tracker.present
    tracker.update(reading(10.0, True, distance_cm=140))
    tracker.update(reading(10.1, False))
    assert tracker.present  # not absent long enough yet
    events = tracker.update(reading(10.7, False))
    assert [event.kind for event in events] == ["exit"]
    assert events[0].dwell_s == pytest.approx(10.45)
    assert events[0].distance_cm == 140
    assert not tracker.present


def test_dwell_reminders_repeat_while_present() -> None:
    tracker = PresenceTracker(min_present_s=0.1, min_absent_s=1.0, dwell_report_s=5.0)
    tracker.update(reading(0.0, True))
    tracker.update(reading(0.2, True))
    assert tracker.present
    kinds = []
    for step in range(1, 200):  # 0.25 s steps up to ~50 s
        kinds += [event.kind for event in tracker.update(reading(0.2 + step * 0.25, True))]
    assert kinds.count("dwell") >= 2
    assert kinds.count("enter") == 0


def test_state_flip_flop_restarts_the_candidate_window() -> None:
    tracker = PresenceTracker(min_present_s=1.0, min_absent_s=1.0)
    tracker.update(reading(0.0, True))
    tracker.update(reading(0.5, False))  # candidate resets
    tracker.update(reading(1.2, True))
    tracker.update(reading(1.6, True))
    assert not tracker.present
    assert [event.kind for event in tracker.update(reading(2.2, True))] == ["enter"]


def test_tracker_validates_configuration() -> None:
    with pytest.raises(ValueError):
        PresenceTracker(min_present_s=-1)
    with pytest.raises(ValueError):
        PresenceTracker(zone_edges_cm=())


# ---------------------------------------------------------------------------
# reading model
# ---------------------------------------------------------------------------
def test_reading_rejects_impossible_values() -> None:
    with pytest.raises(ValidationError):
        RadarReading(ts=1.0, present=True, distance_cm=5000)
    with pytest.raises(ValidationError):
        RadarReading(ts=1.0, present=True, extra="nope")  # type: ignore[call-arg]


# ---------------------------------------------------------------------------
# simulator
# ---------------------------------------------------------------------------
def test_simulator_is_deterministic_per_seed() -> None:
    first = list(simulate("walk_by", duration_s=12, dt=0.1, seed=3, start_ts=1000.0))
    second = list(simulate("walk_by", duration_s=12, dt=0.1, seed=3, start_ts=1000.0))
    assert first == second
    assert first[0].ts == 1000.0
    assert all(len(item.gates) == 16 for item in first)


def test_simulated_walk_produces_enter_and_exit() -> None:
    tracker = PresenceTracker(min_present_s=0.5, min_absent_s=1.0)
    kinds = [event.kind for item in simulate("walk_by", duration_s=20, dt=0.1) for event in tracker.update(item)]
    assert kinds[:2] == ["enter", "exit"]


def test_empty_scenario_never_triggers_presence() -> None:
    tracker = PresenceTracker()
    kinds = [event.kind for item in simulate("empty", duration_s=5, dt=0.1) for event in tracker.update(item)]
    assert kinds == []


def test_unknown_scenario_and_bad_timing() -> None:
    with pytest.raises(ValueError, match="unknown scenario"):
        list(simulate("nope"))
    with pytest.raises(ValueError, match="positive"):
        list(simulate("empty", duration_s=0))
    assert set(SCENARIOS) == {"empty", "walk_by", "sit_still", "pet"}


# ---------------------------------------------------------------------------
# recorder + CLI
# ---------------------------------------------------------------------------
def test_recorder_appends_and_reads_back(tmp_path) -> None:
    path = tmp_path / "nested" / "radar.jsonl"
    with JsonlRecorder(path) as recorder:
        recorder.write(reading(1.0, True))
        recorder.write({"kind": "enter", "ts": 1.5})
    with JsonlRecorder(path) as recorder:  # append mode
        recorder.write(reading(2.0, False))

    records = list(iter_jsonl(path))
    assert [record["ts"] for record in records] == [1.0, 1.5, 2.0]
    assert records[0]["present"] is True
    assert records[1]["kind"] == "enter"


def test_cli_simulation_writes_events(tmp_path, capsys) -> None:
    from scripts.radar_monitor import main

    out = tmp_path / "run.jsonl"
    code = main(["--sim", "walk_by", "--duration", "20", "--jsonl", str(out)])
    captured = capsys.readouterr().out
    assert code == 0
    assert "ENTER" in captured
    assert "EXIT" in captured
    assert "events" in captured
    kinds = [record.get("kind") for record in iter_jsonl(out) if "kind" in record]
    assert "enter" in kinds and "exit" in kinds
