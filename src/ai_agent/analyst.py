"""The analyst: evidence in, validated report out.

Design (decided after measuring the local model, see README):

1. The factual summary is generated from evidence by
   :mod:`ai_agent.templates` — never written by the model.
2. Candidate reasons and limits are also generated from evidence. The model's
   only freedom is choosing the 2-3 most relevant indices of each list.
3. The selection is validated; any rejection falls back to the default bullets
   instead of showing unverified text.
4. The report records where each part came from, so the UI and the logs never
   pretend a template sentence was model reasoning.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from ai_agent.guardrails import check_selection, verify_text
from ai_agent.ollama_client import LLMError, OllamaClient, SchemaUnsupportedError
from ai_agent.prompts import SYSTEM_PROMPT, build_user_prompt, selection_schema
from ai_agent.schemas import AlertEvidence, AnalysisReport
from ai_agent.templates import (
    default_limits,
    default_why,
    limit_candidates,
    severity_for,
    summary_for,
    why_candidates,
)

logger = logging.getLogger(__name__)


@dataclass
class Analyst:
    """Turns one evidence bundle into one validated report."""

    llm: OllamaClient | None = None
    max_attempts: int = 2

    def analyze(self, evidence: AlertEvidence, *, use_model: bool = True) -> AnalysisReport:
        summary = summary_for(evidence)
        reasons = why_candidates(evidence)
        limits_candidates = limit_candidates(evidence)

        notes: list[str] = ["summary and candidates generated from evidence"]
        why = default_why(evidence)
        limits = default_limits(evidence)
        generated_by = "template"
        model_name = "none"

        if use_model and self.llm is not None:
            model_name = self.llm.model
            picked = self._ask_model(evidence, reasons, limits_candidates, notes)
            if picked is not None:
                why_index, limit_index = picked
                why = [reasons[index] for index in why_index]
                limits = [limits_candidates[index] for index in limit_index]
                generated_by = "model"

        text = " ".join([summary, *why, *limits])
        problems = verify_text(text, evidence)
        if problems:
            # Should be unreachable: every sentence comes from evidence. If it
            # happens, fall back rather than ship an ungrounded report.
            logger.error("final report failed grounding: %s", problems)
            why = default_why(evidence)
            limits = default_limits(evidence)
            generated_by = "template"
            notes.append("final grounding check failed; template used")
            # Re-check the text we are actually returning, not the rejected one.
            problems = verify_text(" ".join([summary, *why, *limits]), evidence)

        return AnalysisReport(
            alert_id=evidence.alert_id,
            summary=summary,
            why=why,
            limits=limits,
            severity=severity_for(evidence),
            probability=evidence.model_probability,
            generated_by=generated_by,  # type: ignore[arg-type]
            model=model_name,
            verified=not problems,
            notes=notes,
        )

    def _ask_model(
        self,
        evidence: AlertEvidence,
        reasons: list[str],
        limits: list[str],
        notes: list[str],
    ) -> tuple[list[int], list[int]] | None:
        """Ask the model to rank candidates, retrying once if it misbehaves."""
        assert self.llm is not None
        prompt = build_user_prompt(evidence, reasons, limits)
        schema: dict[str, Any] | None = selection_schema(len(reasons), len(limits))

        for attempt in range(1, self.max_attempts + 1):
            try:
                payload = self.llm.chat_json(
                    SYSTEM_PROMPT, prompt, seed=7 + attempt, json_schema=schema
                )
            except SchemaUnsupportedError as exc:
                # Older server: fall back to plain JSON mode for the next try.
                notes.append(f"attempt {attempt}: {exc}; retrying without schema")
                schema = None
                continue
            except LLMError as exc:
                notes.append(f"attempt {attempt}: {exc}")
                continue

            check = check_selection(payload, len(reasons), len(limits))
            if check.ok:
                notes.append(f"candidates ranked by {self.llm.model} and guardrail-checked")
                return check.why, check.limits

            notes.append(f"attempt {attempt} rejected: {'; '.join(check.reasons)}")
            logger.warning("model selection rejected: %s", check.reasons)

        notes.append("all model attempts rejected; template bullets used")
        return None
