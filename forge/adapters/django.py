"""Django framework adapter stub for The Forge.

Placeholder — will be fully implemented in v0.2.
Contributions welcome: https://github.com/JNSec1199/forge-security
"""

from typing import Dict, List, Optional

from forge.adapters.base import AttackTemplate, DetectionRule, FrameworkAdapter


class DjangoAdapter(FrameworkAdapter):

    @property
    def name(self) -> str:
        return "django"

    @property
    def languages(self) -> List[str]:
        return [".py", ".html"]

    @property
    def display_name(self) -> str:
        return "Django"

    def get_file_patterns(self) -> List[str]:
        return ["**/*.py", "**/templates/**/*.html", "requirements.txt"]

    def get_generation_prompt_context(self, project_context: Optional[Dict] = None) -> str:
        ctx = project_context or {}
        return (
            f"Django web application with ORM, template engine, "
            f"class-based and function-based views, "
            f"multi-tenant via {ctx.get('tenant_model', 'Organization')}."
        )

    def get_safe_pattern_keywords(self) -> Dict[str, str]:
        return {
            "queryset_filter": ".filter(",
            "login_required": "@login_required",
            "permission_required": "@permission_required",
            "get_object_or_404": "get_object_or_404",
        }

    def get_trigger_keywords(self) -> List[str]:
        return [
            "raw(", "extra(", ".objects.all()", "RawSQL(",
            "mark_safe(", "|safe", "exec(", "eval(",
            "__import__", "pickle.loads", "yaml.load",
        ]

    def get_static_attacks(self) -> List[AttackTemplate]:
        return []  # TODO: v0.2

    def get_base_rules(self) -> List[DetectionRule]:
        return []  # TODO: v0.2


def adapter() -> DjangoAdapter:
    return DjangoAdapter()
