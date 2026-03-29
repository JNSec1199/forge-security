"""CLI entry point for The Forge.

Usage:
    forge run                    # Run co-evolution with forge.yaml config
    forge run --generations 20   # Override generation count
    forge scan /path/to/app      # Scan a codebase for seed intelligence
    forge init                   # Create a forge.yaml template
    forge rules                  # List current detection rules
"""

import sys
from pathlib import Path

try:
    import click
except ImportError:
    print("Error: 'click' is required. Install with: pip install click")
    sys.exit(1)

try:
    from rich.console import Console
    from rich.table import Table
    console = Console()
    HAS_RICH = True
except ImportError:
    HAS_RICH = False
    class _FallbackConsole:
        def print(self, *args, **kwargs):
            text = args[0] if args else ""
            if hasattr(text, '__str__'):
                print(str(text))
    console = _FallbackConsole()

from forge import __version__
from forge.config import ForgeConfig


@click.group()
@click.version_option(version=__version__, prog_name="forge")
def main():
    """The Forge — Adversarial Co-Evolution Security Scanner.

    Red generates attacks. Blue hardens rules. Your codebase gets stronger.
    """
    pass


@main.command()
@click.option("--config", "-c", default="forge.yaml", help="Config file path")
@click.option("--generations", "-g", type=int, default=None, help="Override generation count")
@click.option("--attacks", "-a", type=int, default=None, help="Attacks per generation")
@click.option("--output", "-o", default="forge-output", help="Output directory")
@click.option("--framework", "-f", default=None, help="Override framework (rails/django/express)")
@click.option("--provider", "-p", default=None, help="Override LLM provider (openai/anthropic/ollama)")
@click.option("--model", "-m", default=None, help="Override LLM model")
@click.option("--dry-run", is_flag=True, help="Seed + evaluate only, no LLM calls")
def run(config, generations, attacks, output, framework, provider, model, dry_run):
    """Run the adversarial co-evolution loop."""
    from forge.core.engine import CoevolutionEngine

    # Load config
    config_path = Path(config)
    if config_path.exists():
        cfg = ForgeConfig.load(str(config_path))
        console.print(f"[bold]Loaded config:[/bold] {config_path}" if HAS_RICH else f"Loaded config: {config_path}")
    else:
        if config != "forge.yaml":
            console.print(f"Config file not found: {config_path}")
            sys.exit(1)
        cfg = ForgeConfig.load(None)  # Use defaults
        console.print("Using default configuration" if not HAS_RICH else "[dim]Using default configuration[/dim]")

    # Apply CLI overrides
    if framework:
        cfg.project.framework = framework
    if provider:
        cfg.llm.provider = provider
    if model:
        cfg.llm.model = model

    gen_count = generations or cfg.optimization.generations
    atk_count = attacks or cfg.optimization.attacks_per_generation

    if dry_run:
        console.print("\n[bold yellow]DRY RUN[/bold yellow] — seed evaluation only, no LLM calls\n" if HAS_RICH else "\nDRY RUN — seed evaluation only, no LLM calls\n")
        from forge.adapters.base import get_adapter
        from forge.core.evaluator import RuleEvaluator
        adapter = get_adapter(cfg.project.framework)
        evaluator = RuleEvaluator(adapter.get_safe_pattern_keywords())
        rules = [
            {"id": r.id, "trigger": r.trigger, "safe_if": r.safe_if,
             "severity": r.severity, "message": r.message}
            for r in adapter.get_base_rules()
        ]
        attacks_list = [
            {"id": a.id, "code": a.code, "evasion_strategy": a.evasion_strategy,
             "expected_severity": a.expected_severity}
            for a in adapter.get_static_attacks()
        ]
        results, stats = evaluator.evaluate_generation(attacks_list, rules, generation=0)
        console.print(f"Detection rate: {stats.detection_rate:.1%} ({stats.attacks_detected}/{stats.total_attacks})")
        for strat, rate in stats.evasion_by_strategy.items():
            console.print(f"  {strat}: {rate:.0%} evasion")
        return

    # Full co-evolution run
    engine = CoevolutionEngine(cfg, output_dir=output)

    def progress_callback(gen, stats, results):
        """Write progress for CI/CD integration."""
        pass  # Engine already prints progress

    final = engine.run(
        generations=gen_count,
        attacks_per_gen=atk_count,
        callback=progress_callback,
    )
    console.print(f"\nResults: {final['sarif_path']}")


@main.command()
@click.argument("path", type=click.Path(exists=True))
@click.option("--framework", "-f", default="rails", help="Framework to scan for")
def scan(path, framework):
    """Scan a codebase to generate seed intelligence."""
    from forge.adapters.base import get_adapter

    adapter = get_adapter(framework)
    console.print(f"Scanning {path} for {adapter.display_name} patterns...")
    intel = adapter.scan_codebase(path)

    console.print(f"\nModels found: {len(intel.get('models', []))}")
    console.print(f"Controllers with risks: {len(intel.get('controllers', []))}")
    console.print(f"Gemfile risks: {len(intel.get('gemfile_risks', []))}")
    console.print(f"Tenant patterns: {', '.join(intel.get('tenant_patterns', [])) or 'none detected'}")
    console.print(f"Auth patterns: {len(intel.get('auth_patterns', []))} controllers")

    if intel.get("controllers"):
        console.print("\nRisky controllers:")
        for ctrl in intel["controllers"]:
            console.print(f"  {ctrl['name']}: {', '.join(ctrl['risks'])}")

    # Save intelligence
    out = Path("forge-scan-intel.json")
    import json
    out.write_text(json.dumps(intel, indent=2, default=str))
    console.print(f"\nIntelligence saved to {out}")


@main.command()
@click.option("--framework", "-f", default="rails", help="Framework")
def rules(framework):
    """List built-in detection rules for a framework."""
    from forge.adapters.base import get_adapter

    adapter = get_adapter(framework)
    base_rules = adapter.get_base_rules()

    if HAS_RICH:
        table = Table(title=f"{adapter.display_name} Detection Rules")
        table.add_column("ID", style="cyan")
        table.add_column("Severity", style="bold")
        table.add_column("Trigger")
        table.add_column("Safe If", style="dim")
        for r in base_rules:
            sev_style = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "blue"}.get(r.severity, "white")
            table.add_row(r.id, f"[{sev_style}]{r.severity}[/{sev_style}]", r.trigger, r.safe_if)
        console.print(table)
    else:
        console.print(f"\n{adapter.display_name} Detection Rules ({len(base_rules)}):\n")
        for r in base_rules:
            console.print(f"  [{r.severity}] {r.id}: {r.trigger}")
            console.print(f"           Safe if: {r.safe_if}")
            console.print()


@main.command()
@click.option("--output", "-o", default=".", help="Where to create forge.yaml")
def init(output):
    """Create a forge.yaml configuration template."""
    template = '''# The Forge — Configuration
# https://github.com/JNSec1199/forge-security

project:
  name: "my-app"
  framework: "rails"          # rails | django | express | generic
  path: "."                   # Path to your codebase (for scanning)
  seeds_dir: "seeds"          # Directory for custom seed attack files
  context:
    tenant_model: "Organization"
    scope_method: "current_organization"
    auth_framework: "Devise"

llm:
  provider: "openai"          # openai | anthropic | ollama
  model: "gpt-4o"             # Model name
  api_key_env: "OPENAI_API_KEY"
  temperature: 0.7
  max_tokens: 4096

optimization:
  generations: 10             # Number of Red/Blue cycles
  attacks_per_generation: 5   # Attacks generated per cycle
  convergence_threshold: 0.95 # Stop early if detection rate exceeds this

output:
  format: "sarif"             # sarif | json | markdown
  include_code: true          # Include vulnerable code in reports
  output_dir: "forge-output"
'''
    out_path = Path(output) / "forge.yaml"
    if out_path.exists():
        if not click.confirm(f"{out_path} already exists. Overwrite?"):
            return
    out_path.write_text(template)
    console.print(f"Created {out_path}")
    console.print("Edit the file, then run: forge run")


if __name__ == "__main__":
    main()
