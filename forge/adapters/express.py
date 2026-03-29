"""Express.js framework adapter stub for The Forge.

Placeholder — will be fully implemented in v0.2.
"""

from typing import Dict, List, Optional

from forge.adapters.base import AttackTemplate, DetectionRule, FrameworkAdapter


class ExpressAdapter(FrameworkAdapter):

    @property
    def name(self) -> str:
        return "express"

    @property
    def languages(self) -> List[str]:
        return [".js", ".ts", ".mjs"]

    @property
    def display_name(self) -> str:
        return "Express.js"

    def get_file_patterns(self) -> List[str]:
        return ["**/*.js", "**/*.ts", "**/*.mjs", "package.json"]

    def get_generation_prompt_context(self, project_context: Optional[Dict] = None) -> str:
        return "Express.js/Node.js web application with middleware-based request handling."

    def get_safe_pattern_keywords(self) -> Dict[str, str]:
        return {
            "parameterized_query": "parameterized",
            "helmet": "helmet",
            "sanitize": "sanitize",
        }

    def get_trigger_keywords(self) -> List[str]:
        return [
            "eval(", "exec(", "child_process", "Function(",
            "innerHTML", "document.write", "sql`",
            "req.params", "req.query", "req.body",
        ]

    def get_static_attacks(self) -> List[AttackTemplate]:
        return []  # TODO: v0.2

    def get_base_rules(self) -> List[DetectionRule]:
        return []  # TODO: v0.2


def adapter() -> ExpressAdapter:
    return ExpressAdapter()
