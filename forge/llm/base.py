"""Base LLM provider interface for The Forge.

Abstracts LLM calls so Forge works with OpenAI, Anthropic, Ollama, or any
provider. Each provider implements generate() and the engine doesn't care
which backend is in use.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class LLMResponse:
    """Standardized response from any LLM provider."""
    content: str
    model: str
    usage: Dict = field(default_factory=dict)  # {prompt_tokens, completion_tokens}
    raw: Optional[Dict] = None  # Provider-specific raw response


@dataclass
class LLMMessage:
    """A single message in a conversation."""
    role: str  # system, user, assistant
    content: str


class LLMProvider(ABC):
    """Base class for LLM providers.

    Each provider must implement generate() to send messages and get
    a response. The Forge engine calls this interface for:
    - Red team: generating novel attack code
    - Blue team: generating improved detection rules
    - Evaluation: analyzing whether attacks evade rules
    """

    def __init__(self, model: str, temperature: float = 0.7, max_tokens: int = 4096):
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens

    @abstractmethod
    def generate(self, messages: List[LLMMessage], **kwargs) -> LLMResponse:
        """Send messages to the LLM and return a standardized response.

        Args:
            messages: List of LLMMessage (system + user + assistant turns)
            **kwargs: Provider-specific overrides (temperature, max_tokens, etc.)
        """

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable provider name."""

    def validate_connection(self) -> bool:
        """Quick check that the provider is reachable and API key works."""
        try:
            resp = self.generate([LLMMessage(role="user", content="ping")])
            return bool(resp.content)
        except Exception:
            return False


def get_provider(config) -> LLMProvider:
    """Factory: instantiate the right provider from ForgeConfig.llm settings.

    Args:
        config: An LLMConfig dataclass with provider, model, api_key_env fields.
    """
    providers = {
        "openai": "forge.llm.openai_provider",
        "anthropic": "forge.llm.anthropic_provider",
        "ollama": "forge.llm.ollama_provider",
    }

    module_name = providers.get(config.provider.lower())
    if not module_name:
        raise ValueError(
            f"Unknown LLM provider: {config.provider}. "
            f"Available: {', '.join(providers.keys())}"
        )

    import importlib
    module = importlib.import_module(module_name)
    return module.create_provider(config)
