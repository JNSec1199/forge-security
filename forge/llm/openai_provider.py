"""OpenAI LLM provider for The Forge."""

import os
from typing import List

from forge.llm.base import LLMMessage, LLMProvider, LLMResponse


class OpenAIProvider(LLMProvider):

    @property
    def provider_name(self) -> str:
        return "OpenAI"

    def __init__(self, model: str = "gpt-4o", api_key: str = None, **kwargs):
        super().__init__(model=model, **kwargs)
        try:
            from openai import OpenAI
        except ImportError:
            raise ImportError("pip install openai  — required for OpenAI provider")
        self._client = OpenAI(api_key=api_key or os.environ.get("OPENAI_API_KEY"))

    def generate(self, messages: List[LLMMessage], **kwargs) -> LLMResponse:
        temp = kwargs.get("temperature", self.temperature)
        max_tok = kwargs.get("max_tokens", self.max_tokens)
        resp = self._client.chat.completions.create(
            model=self.model,
            messages=[{"role": m.role, "content": m.content} for m in messages],
            temperature=temp,
            max_tokens=max_tok,
        )
        choice = resp.choices[0]
        return LLMResponse(
            content=choice.message.content,
            model=resp.model,
            usage={
                "prompt_tokens": resp.usage.prompt_tokens,
                "completion_tokens": resp.usage.completion_tokens,
            },
            raw=resp.model_dump() if hasattr(resp, "model_dump") else None,
        )


def create_provider(config) -> OpenAIProvider:
    """Factory called by get_provider()."""
    api_key = config.get_api_key()
    return OpenAIProvider(
        model=config.model,
        api_key=api_key,
        temperature=config.temperature,
        max_tokens=config.max_tokens,
    )
