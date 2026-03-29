"""Configuration loading for The Forge."""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import yaml


@dataclass
class ProjectConfig:
    name: str = "unnamed"
    framework: str = "generic"
    description: str = ""
    context: Dict[str, str] = field(default_factory=dict)


@dataclass
class ScanningConfig:
    paths: List[str] = field(default_factory=lambda: ["./"])
    exclude: List[str] = field(default_factory=lambda: ["vendor/", "node_modules/", "test/"])


@dataclass
class LLMConfig:
    provider: str = "openai"
    model: str = "gpt-4o"
    api_key_env: str = "OPENAI_API_KEY"
    base_url: Optional[str] = None
    temperature: float = 0.9
    temperature_blue: float = 0.3


@dataclass
class OptimizationConfig:
    bayesian: bool = True
    max_rounds: int = 50
    equilibrium_threshold: float = 0.05
    stable_rounds_trigger: int = 3
    original_f1_floor: float = 0.70


@dataclass
class OutputConfig:
    format: str = "sarif"
    dashboard: bool = True
    reports_dir: str = "./forge-reports/"


@dataclass
class ForgeConfig:
    project: ProjectConfig = field(default_factory=ProjectConfig)
    scanning: ScanningConfig = field(default_factory=ScanningConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    optimization: OptimizationConfig = field(default_factory=OptimizationConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    seeds: List[str] = field(default_factory=lambda: ["owasp-2025"])

    @classmethod
    def load(cls, path: str = "forge.yaml") -> "ForgeConfig":
        """Load config from YAML file, falling back to defaults."""
        p = Path(path)
        if not p.exists():
            return cls()

        with open(p) as f:
            raw = yaml.safe_load(f) or {}

        config = cls()
        if "project" in raw:
            config.project = ProjectConfig(**{
                k: v for k, v in raw["project"].items()
                if k in ProjectConfig.__dataclass_fields__
            })
        if "scanning" in raw:
            config.scanning = ScanningConfig(**{
                k: v for k, v in raw["scanning"].items()
                if k in ScanningConfig.__dataclass_fields__
            })
        if "llm" in raw:
            config.llm = LLMConfig(**{
                k: v for k, v in raw["llm"].items()
                if k in LLMConfig.__dataclass_fields__
            })
        if "optimization" in raw:
            config.optimization = OptimizationConfig(**{
                k: v for k, v in raw["optimization"].items()
                if k in OptimizationConfig.__dataclass_fields__
            })
        if "output" in raw:
            config.output = OutputConfig(**{
                k: v for k, v in raw["output"].items()
                if k in OutputConfig.__dataclass_fields__
            })
        if "seeds" in raw:
            config.seeds = raw["seeds"]

        return config

    def get_api_key(self) -> Optional[str]:
        """Retrieve the LLM API key from environment."""
        return os.environ.get(self.llm.api_key_env)
