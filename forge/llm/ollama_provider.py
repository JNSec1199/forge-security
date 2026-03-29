"""Ollama (local) LLM provider for The Forge.

Supports any model running on a local Ollama instance. No API key needed.
Perfect for air-gapped environments or teams that can't send code to cloud LLMs.
"""

import json
import urllib.request
import urllib.error
from typing import List

from forge.llm.base import LLMMessage, LLMProvider, LLMResponse


class OllamaProvider(LLMProvider):

    @property
    def provider_name(self) -> str:
        return "Ollama (local)"

    def __init__(self, model: str = "llama3", base_url: str = None, **kwargs):
        super().__init__(model=model, **kwargs)
        self.base_url = (base_url or "http://localhost:11434").rstrip("/")

    def generate(self, messages: List[LLMMessage], **kwargs) -> LLMResponse:
        temp = kwargs.get("temperature", self.temperature)
        payload = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "stream": False,
            "options": {"temperature": temp},
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/chat",
            data=data,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as e:
            raise ConnectionError(
                f"Cannot reach Ollama at {self.base_url}. "
                f"Is it running? (ollama serve): {e}"
            )

        msg = body.get("message", {})
        return LLMResponse(
            content=msg.get("content", ""),
            model=body.get("model", self.model),
            usage={
                "prompt_tokens": body.get("prompt_eval_count", 0),
                "completion_tokens": body.get("eval_count", 0),
            },
            raw=body,
        )

    def validate_connection(self) -> bool:
        """Check Ollama is running and model is available."""
        try:
            req = urllib.request.Request(f"{self.base_url}/api/tags")
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            models = [m["name"] for m in body.get("models", [])]
            if self.model not in models and f"{self.model}:latest" not in models:
                print(f"[forge] Warning: model '{self.model}' not found. Available: {models}")
                return False
            return True
        except Exception:
            return False


def create_provider(config) -> OllamaProvider:
    """Factory called by get_provider()."""
    return OllamaProvider(
        model=config.model,
        base_url=getattr(config, "base_url", None),
        temperature=config.temperature,
        max_tokens=config.max_tokens,
    )
