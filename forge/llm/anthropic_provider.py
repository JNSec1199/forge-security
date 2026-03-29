"""Anthropic LLM provider for The Forge."""

import os
from typing import List

from forge.llm.base import LLMMessage, LLMProvider, LLMResponse


class AnthropicProvider(LLMProvider):

    @property
    def provider_name(self) -> str:
        return "Anthropic"

    def __init__(self, model: str = "claude-sonnet-4-20250514", api_key: str = None, **kwargs):
        super().__init__(model=model, **kwargs)
        try:
            import anthropic
        except ImportError:
            raise ImportError("pip install anthropic  — required for Anthropic provider")
        self._client = anthropic.Anthropic(
            api_key=api_key or os.environ.get("ANTHROPIC_API_KEY")
        )

    def generate(self, messages: List[LLMMessage], **kwargs) -> LLMResponse:
        temp = kwargs.get("temperature", self.temperature)
        max_tok = kwargs.get("max_tokens", self.max_tokens)
        # Anthropic separates system from user/assistant messages
        system_msg = ""
        chat_msgs = []
        for m in messages:
            if m.role == "system":
                system_msg = m.content
            else:
                chat_msgs.append({"role": m.role, "content": m.content})

        create_kwargs = dict(
            model=self.model,
            messages=chat_msgs,
            temperature=temp,
            max_tokens=max_tok,
        )
        if system_msg:
            create_kwargs["system"] = system_msg

        resp = self._client.messages.create(**create_kwargs)
        return LLMResponse(
            content=resp.content[0].text,
            model=resp.model,
            usage={
                "prompt_tokens": resp.usage.input_tokens,
                "completion_tokens": resp.usage.output_tokens,
            },
            raw=resp.model_dump() if hasattr(resp, "model_dump") else None,
        )


def create_provider(config) -> AnthropicProvider:
    """Factory called by get_provider()."""
    api_key = config.get_api_key()
    return AnthropicProvider(
        model=config.model,
        api_key=api_key,
        temperature=config.temperature,
        max_tokens=config.max_tokens,
    )
