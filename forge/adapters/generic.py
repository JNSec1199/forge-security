"""Generic framework adapter for The Forge.

Used when no specific framework is detected. Provides language-agnostic
security patterns that apply across all web frameworks.
"""

from typing import Dict, List, Optional

from forge.adapters.base import AttackTemplate, DetectionRule, FrameworkAdapter


class GenericAdapter(FrameworkAdapter):

    @property
    def name(self) -> str:
        return "generic"

    @property
    def languages(self) -> List[str]:
        return [".py", ".rb", ".js", ".ts", ".go", ".java", ".php"]

    @property
    def display_name(self) -> str:
        return "Generic (framework-agnostic)"

    def get_file_patterns(self) -> List[str]:
        return ["**/*.py", "**/*.rb", "**/*.js", "**/*.ts", "**/*.go", "**/*.java"]

    def get_generation_prompt_context(self, project_context: Optional[Dict] = None) -> str:
        return "Web application with standard request handling, database queries, and user authentication."

    def get_safe_pattern_keywords(self) -> Dict[str, str]:
        return {
            "parameterized": "parameterized query",
            "prepared_statement": "prepared statement",
            "allowlist": "allowlist",
            "sanitize": "sanitize",
        }

    def get_trigger_keywords(self) -> List[str]:
        return [
            "eval(", "exec(", "system(", "shell_exec(",
            "sql", "query", "execute", "raw",
            "deserialize", "pickle", "yaml.load",
            "innerHTML", "document.write",
        ]

    def get_static_attacks(self) -> List[AttackTemplate]:
        return []

    def get_base_rules(self) -> List[DetectionRule]:
        return []


def adapter() -> GenericAdapter:
    return GenericAdapter()
