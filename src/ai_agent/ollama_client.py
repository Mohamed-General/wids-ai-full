"""Thin, typed client for the local Ollama server.

Only the parts this project needs: a JSON-mode chat call and a health check.
No retries with backoff here — the analyst layer decides whether one retry is
worth it, and the UI must never wait forever.
"""

from __future__ import annotations

import json
from typing import Any

import httpx


class LLMError(RuntimeError):
    """Raised when the model cannot be reached or returns unusable output."""


class SchemaUnsupportedError(LLMError):
    """The server does not accept JSON-schema constrained decoding."""


class OllamaClient:
    """Minimal Ollama chat client."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        model: str = "qwen2.5:1.5b",
        timeout_seconds: float = 120.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._timeout = timeout_seconds
        self._client = client or httpx.Client(timeout=timeout_seconds)
        self._owns_client = client is None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "OllamaClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def is_available(self) -> bool:
        """True when the server answers and the configured model is installed."""
        try:
            tags = self._client.get(f"{self.base_url}/api/tags", timeout=5.0)
            tags.raise_for_status()
            names = {item.get("name") for item in tags.json().get("models", [])}
        except (httpx.HTTPError, ValueError, AttributeError):
            return False
        return self.model in names

    def chat_json(
        self,
        system: str,
        user: str,
        *,
        temperature: float = 0.1,
        num_predict: int = 320,
        seed: int = 7,
        json_schema: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send one chat turn and return the parsed JSON object."""
        payload = {
            "model": self.model,
            "stream": False,
            "format": json_schema or "json",
            "options": {
                "temperature": temperature,
                "num_predict": num_predict,
                "seed": seed,
            },
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        try:
            response = self._client.post(
                f"{self.base_url}/api/chat", json=payload, timeout=self._timeout
            )
            response.raise_for_status()
            body = response.json()
        except httpx.HTTPStatusError as exc:
            if json_schema is not None and exc.response.status_code in (400, 422):
                raise SchemaUnsupportedError(
                    "this Ollama build rejected the JSON schema "
                    f"(HTTP {exc.response.status_code}); needs 0.5 or newer"
                ) from exc
            raise LLMError(f"Ollama request failed: {exc}") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise LLMError(f"Ollama request failed: {exc}") from exc

        content = body.get("message", {}).get("content", "") if isinstance(body, dict) else ""
        try:
            parsed = json.loads(content)
        except (json.JSONDecodeError, TypeError) as exc:
            snippet = str(content).strip()[:160].replace("\n", " ")
            raise LLMError(f"model did not return valid JSON: {snippet!r}") from exc
        if not isinstance(parsed, dict):
            raise LLMError("model returned JSON that is not an object")
        return parsed
