"""Base framework adapter interface for The Forge."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class AttackTemplate:
    """A code snippet containing a known vulnerability designed to evade detection."""
    id: str
    name: str
    category: str               # tenant-isolation, sql-injection, rce, xss, etc.
    evasion_strategy: str       # obfuscation, context_exploitation, etc.
    framework: str              # rails, django, express, generic
    code: str                   # The vulnerable code snippet
    vulnerability: str          # What the vulnerability is
    expected_severity: str      # CRITICAL, HIGH, MEDIUM
    why_evasive: str            # Why this evades detection


@dataclass
class DetectionRule:
    """A security scanning rule with trigger, safe conditions, and metadata."""
    id: str
    trigger: str
    safe_if: str
    severity: str               # CRITICAL, HIGH, MEDIUM
    message: str
    framework: str
    recommended_fix: str


class FrameworkAdapter(ABC):
    """Base class for framework-specific adapters.

    Each adapter teaches Forge how to attack and defend a specific framework.
    The adapter provides: attack templates, seed intelligence, base rules,
    LLM prompt context, and file patterns for scanning.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Framework name (e.g., 'rails', 'django', 'express')."""

    @property
    @abstractmethod
    def languages(self) -> List[str]:
        """File extensions this adapter handles (e.g., ['.rb', '.erb'])."""

    @property
    def display_name(self) -> str:
        """Human-readable name for display."""
        return self.name.title()

    @abstractmethod
    def get_static_attacks(self) -> List[AttackTemplate]:
        """Return built-in attack templates for this framework."""

    @abstractmethod
    def get_base_rules(self) -> List[DetectionRule]:
        """Return starting detection rules for this framework."""

    @abstractmethod
    def get_generation_prompt_context(self, project_context: Optional[Dict] = None) -> str:
        """Return framework-specific context for the LLM generation prompt.

        Args:
            project_context: Optional dict from forge.yaml project.context
                            (e.g., tenant_model, scope_method, auth_framework)
        """

    @abstractmethod
    def get_file_patterns(self) -> List[str]:
        """Glob patterns for files to scan (e.g., ['**/*.rb', '**/*.erb'])."""

    @abstractmethod
    def get_safe_pattern_keywords(self) -> Dict[str, str]:
        """Return framework-specific safe_if pattern keywords.

        Returns:
            Dict mapping keyword name to the code pattern it represents.
            Example: {'scoped_query': '@current_firm', 'frozen_hash': '.freeze'}
        """

    @abstractmethod
    def get_trigger_keywords(self) -> List[str]:
        """Return keywords the evaluator uses to match triggers.

        These are the terms that appear in TRIGGER: lines and are used
        by the rule evaluation engine for matching.
        """

    def get_seed_intelligence(self) -> Dict:
        """Return seed intelligence for generative Red.

        Override this to provide framework-specific seed data.
        Default returns empty dict (uses external seed files instead).
        """
        return {}

    def scan_codebase(self, path: str) -> Dict:
        """Scan a codebase to generate custom seed intelligence.

        Walks the codebase looking for framework-specific patterns
        that should be tested. Override for framework-specific scanning.

        Returns:
            Dict of seed intelligence suitable for Red team generation.
        """
        return {}


def get_adapter(framework: str) -> FrameworkAdapter:
    """Factory: get the right adapter for a framework name."""
    adapters = {
        "rails": "forge.adapters.rails",
        "django": "forge.adapters.django",
        "express": "forge.adapters.express",
        "generic": "forge.adapters.generic",
    }

    module_name = adapters.get(framework.lower())
    if not module_name:
        raise ValueError(
            f"Unknown framework: {framework}. "
            f"Available: {', '.join(adapters.keys())}"
        )

    import importlib
    module = importlib.import_module(module_name)
    return module.adapter()
