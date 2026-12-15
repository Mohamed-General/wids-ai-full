"""AI analysis layer for WIDS AI.

Public surface:

* :class:`ai_agent.schemas.AlertEvidence` — what the detector supplies.
* :class:`ai_agent.schemas.AnalysisReport` — what the API/dashboard receives.
* :class:`ai_agent.analyst.Analyst` — orchestrates template, model and guardrails.
* :class:`ai_agent.ollama_client.OllamaClient` — local model transport.
"""

from ai_agent.analyst import Analyst
from ai_agent.ollama_client import LLMError, OllamaClient
from ai_agent.schemas import AlertEvidence, AnalysisReport

__all__ = ["Analyst", "AlertEvidence", "AnalysisReport", "OllamaClient", "LLMError"]
