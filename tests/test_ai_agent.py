"""Tests for the AI analyst: selection guardrails and deterministic text.

No network access: a fake LLM stands in for Ollama, so these tests are fast and
deterministic. The real model is exercised separately by
``scripts/analyze_alert.py``.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from ai_agent.analyst import Analyst
from ai_agent.guardrails import check_selection
from ai_agent.ollama_client import LLMError, SchemaUnsupportedError
from ai_agent.prompts import build_user_prompt
from ai_agent.schemas import AlertEvidence, AnalysisReport
from ai_agent.templates import limit_candidates, why_candidates

EVIDENCE = {
    "alert_id": "ALT-20261115-0041",
    "attack_type": "deauth",
    "ssid": "HomeNet-5G",
    "bssid": "a4-2b-8c-1d-77-0e",
    "source_mac": "9c:5c:8e:22:11:3a",
    "destination_mac": "FF:FF:FF:FF:FF:FF",
    "channel": 36,
    "rssi_dbm": -47,
    "frames": 412,
    "window_seconds": 60,
    "rule": "deauth_rate > 50 / 60s",
    "model_probability": 0.94,
}


class FakeLLM:
    """Stands in for OllamaClient; returns queued payloads or raises."""

    model = "fake:1b"

    def __init__(self, *responses: object) -> None:
        self._responses = list(responses)
        self.calls = 0
        self.last_prompt = ""
        self.schemas: list[dict | None] = []
        self.seeds: list[int] = []

    def chat_json(
        self,
        system: str,
        user: str,
        *,
        seed: int = 7,
        json_schema: dict | None = None,
    ) -> dict:
        self.calls += 1
        self.last_prompt = user
        self.schemas.append(json_schema)
        self.seeds.append(seed)
        if not self._responses:
            raise AssertionError("unexpected extra model call")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        assert isinstance(item, dict)
        return item


def evidence(**overrides: object) -> AlertEvidence:
    return AlertEvidence(**{**EVIDENCE, **overrides})


GOOD = {"why": [0, 1], "limits": [0, 5]}


def test_template_report_is_grounded_and_complete() -> None:
    report = Analyst().analyze(evidence())
    assert isinstance(report, AnalysisReport)
    assert report.generated_by == "template"
    assert report.verified is True
    assert "HomeNet-5G" in report.summary
    assert "412" in report.summary
    assert "A4:2B:8C:1D:77:0E" in report.summary  # normalised from dashes
    assert report.severity == "critical"
    assert report.lang == "en"


def test_model_selection_maps_to_candidate_text() -> None:
    item = evidence()
    report = Analyst(llm=FakeLLM(GOOD)).analyze(item)  # type: ignore[arg-type]
    reasons = why_candidates(item)
    limits = limit_candidates(item)
    assert report.generated_by == "model"
    assert report.why == [reasons[0], reasons[1]]
    assert report.limits == [limits[0], limits[5]]
    assert report.model == "fake:1b"
    assert report.verified is True
    # The factual summary stays deterministic.
    assert report.summary.startswith("412 deauthentication frames")


def test_model_cannot_inject_text() -> None:
    """Any attempt to return prose instead of indices is rejected."""
    bad = {"why": ["The attacker at DE:AD:BE:EF:00:01 flooded the AP."], "limits": [0, 1]}
    report = Analyst(llm=FakeLLM(bad, bad)).analyze(evidence())  # type: ignore[arg-type]
    assert report.generated_by == "template"
    assert "DE:AD:BE:EF:00:01" not in " ".join(report.why)
    assert any("not a list of integers" in note for note in report.notes)


def test_out_of_range_index_falls_back() -> None:
    bad = {"why": [0, 9], "limits": [0, 1]}
    report = Analyst(llm=FakeLLM(bad, bad)).analyze(evidence())  # type: ignore[arg-type]
    assert report.generated_by == "template"
    assert any("out of range" in note for note in report.notes)


@pytest.mark.parametrize("picks", [[0], [0, 1, 2, 3], []])
def test_wrong_number_of_picks_falls_back(picks: list[int]) -> None:
    bad = {"why": picks, "limits": [0, 1]}
    report = Analyst(llm=FakeLLM(bad, bad)).analyze(evidence())  # type: ignore[arg-type]
    assert report.generated_by == "template"
    assert any("expected 2-3" in note for note in report.notes)


def test_duplicate_index_falls_back() -> None:
    bad = {"why": [0, 0], "limits": [0, 1]}
    report = Analyst(llm=FakeLLM(bad, bad)).analyze(evidence())  # type: ignore[arg-type]
    assert report.generated_by == "template"
    assert any("repeats an index" in note for note in report.notes)


def test_string_indices_are_accepted() -> None:
    payload = {"why": ["0", "2"], "limits": ["1", "3"]}
    report = Analyst(llm=FakeLLM(payload)).analyze(evidence())  # type: ignore[arg-type]
    assert report.generated_by == "model"
    assert len(report.why) == 2 and len(report.limits) == 2


def test_retry_then_success() -> None:
    llm = FakeLLM(LLMError("connection refused"), GOOD)
    report = Analyst(llm=llm).analyze(evidence())  # type: ignore[arg-type]
    assert llm.calls == 2
    assert report.generated_by == "model"
    assert any("attempt 1" in note for note in report.notes)


def test_model_unavailable_returns_template() -> None:
    llm = FakeLLM(LLMError("down"), LLMError("down"))
    report = Analyst(llm=llm).analyze(evidence())  # type: ignore[arg-type]
    assert report.generated_by == "template"
    assert report.verified is True
    assert any("all model attempts rejected" in note for note in report.notes)


def test_check_selection_rejects_non_object() -> None:
    result = check_selection(["why", 1], reason_count=4, limit_count=4)
    assert result.ok is False
    assert any("not a JSON object" in reason for reason in result.reasons)


@pytest.mark.parametrize(
    ("probability", "expected"),
    [(0.95, "critical"), (0.8, "high"), (0.6, "medium"), (0.2, "low")],
)
def test_severity_derived_from_probability(probability: float, expected: str) -> None:
    report = Analyst().analyze(evidence(model_probability=probability))
    assert report.severity == expected


def test_evidence_severity_wins() -> None:
    report = Analyst().analyze(evidence(model_probability=0.2, severity="critical"))
    assert report.severity == "critical"


def test_evidence_rejects_bad_probability() -> None:
    with pytest.raises(ValidationError):
        evidence(model_probability=1.5)


def test_evidence_rejects_bad_mac() -> None:
    with pytest.raises(ValidationError):
        evidence(source_mac="not-a-mac")


def test_rejected_selection_still_reports_verified() -> None:
    """After a fallback the returned text is grounded, so verified must be True."""
    bad = {"why": [0, 1, 2, 3, 4], "limits": [0, 1, 2, 3, 4]}
    report = Analyst(llm=FakeLLM(bad, bad)).analyze(evidence())  # type: ignore[arg-type]
    assert report.generated_by == "template"
    assert report.verified is True


def test_evil_twin_candidates_are_type_specific() -> None:
    candidates = why_candidates(evidence(attack_type="evil_twin"))
    joined = " ".join(candidates).lower()
    assert "second access point" in joined
    assert "accounted for the burst" not in joined


def test_evil_twin_summary_does_not_assume_known_ap() -> None:
    report = Analyst().analyze(evidence(attack_type="evil_twin"))
    assert "known AP" not in report.summary
    assert "HomeNet-5G" in report.summary
    assert "A4:2B:8C:1D:77:0E" in report.summary


def test_prompt_uses_caller_supplied_candidates() -> None:
    prompt = build_user_prompt(evidence(), ["first reason", "second reason"], ["only limit"])
    assert "why[0] first reason" in prompt
    assert "why[1] second reason" in prompt
    assert "limit[0] only limit" in prompt
    assert prompt.count("Return exactly") == 1


def test_schema_is_sent_with_real_counts() -> None:
    """Constrained decoding needs the enum bounds to match the actual lists."""
    llm = FakeLLM(GOOD)
    Analyst(llm=llm).analyze(evidence())  # type: ignore[arg-type]
    schema = llm.schemas[0]
    assert schema is not None
    reasons = len(why_candidates(evidence()))
    limits = len(limit_candidates(evidence()))
    assert schema["properties"]["why"]["items"]["enum"] == list(range(reasons))
    assert schema["properties"]["limits"]["items"]["enum"] == list(range(limits))
    assert schema["properties"]["why"]["maxItems"] == 3


def test_schema_failure_retries_in_plain_json_mode() -> None:
    llm = FakeLLM(SchemaUnsupportedError("old server"), GOOD)
    report = Analyst(llm=llm).analyze(evidence())  # type: ignore[arg-type]
    assert llm.calls == 2
    assert llm.schemas[0] is not None
    assert llm.schemas[1] is None
    assert report.generated_by == "model"
    assert any("without schema" in note for note in report.notes)


def test_retry_changes_the_seed() -> None:
    llm = FakeLLM(LLMError("down"), GOOD)
    Analyst(llm=llm).analyze(evidence())  # type: ignore[arg-type]
    assert llm.seeds == [8, 9]
