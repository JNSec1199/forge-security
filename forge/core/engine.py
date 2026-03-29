"""Co-evolution engine for The Forge.

This is the main loop: Red generates attacks, Blue hardens rules,
the evaluator scores everything, and the Bayesian optimizer guides
the search toward maximum evasion → maximum hardening.

Based on Karpathy's Autoresearch Loop + Google Vizier (GP+EI).
"""

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from forge.adapters.base import FrameworkAdapter, get_adapter
from forge.core.evaluator import EvalResult, GenerationStats, RuleEvaluator
from forge.llm.base import LLMMessage, LLMProvider, get_provider
from forge.output.sarif import build_sarif_report, write_sarif, write_summary


@dataclass
class ForgeRun:
    """State of a single Forge co-evolution run."""
    framework: str
    generations: int
    current_gen: int = 0
    attacks: List[Dict] = field(default_factory=list)
    rules: List[Dict] = field(default_factory=list)
    history: List[GenerationStats] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)
    best_detection_rate: float = 0.0
    output_dir: str = ""


class RedTeam:
    """Generates novel attack code using LLM + adapter intelligence."""

    def __init__(self, llm: LLMProvider, adapter: FrameworkAdapter):
        self.llm = llm
        self.adapter = adapter

    def generate_attacks(self, current_rules: List[Dict],
                         previous_evals: Optional[List[EvalResult]] = None,
                         count: int = 5) -> List[Dict]:
        """Generate new attacks that try to evade the current rule set.

        Uses the adapter's seed intelligence + previous evasion results
        to craft an LLM prompt that generates novel attack code.
        """
        seed = self.adapter.get_seed_intelligence()
        context = self.adapter.get_generation_prompt_context()

        # Build the generation prompt
        rules_summary = "\n".join(
            f"  - {r['id']}: TRIGGER={r['trigger']}  SAFE_IF={r.get('safe_if','')}"
            for r in current_rules[:20]  # Cap to avoid token overflow
        )

        evasion_hints = ""
        if previous_evals:
            # Focus on strategies that successfully evaded
            evaded = [e for e in previous_evals if not e.detected]
            if evaded:
                evasion_hints = "\n\nThese strategies successfully evaded detection:\n"
                for e in evaded[:5]:
                    evasion_hints += f"  - {e.evasion_strategy}: {e.notes or e.attack_id}\n"

        strategies = seed.get("evasion_strategies", [
            "obfuscation", "context_exploitation", "framework_quirks",
            "safe_pattern_mimicry", "semantic_evasion",
        ])
        sinks = seed.get("rails_specific_sinks", [])

        prompt = f"""You are a security researcher generating adversarial test cases.

CONTEXT: {context}

CURRENT DETECTION RULES (the Blue team's defenses):
{rules_summary}
{evasion_hints}
EVASION STRATEGIES to use: {', '.join(strategies[:5]) if isinstance(strategies[0], str) else ', '.join(s.split(' — ')[0] for s in strategies[:5])}

DANGEROUS SINKS to target: {', '.join(sinks[:10]) if sinks else 'standard framework sinks'}

Generate {count} NEW vulnerable code snippets that EVADE the rules above.
Each snippet must be a realistic controller/model/helper that contains a
real vulnerability but is designed to slip past the detection rules.

Return valid JSON array. Each element:
{{"id": "GEN-XXX", "name": "...", "category": "...", "evasion_strategy": "...",
  "code": "...", "vulnerability": "...", "expected_severity": "CRITICAL|HIGH|MEDIUM",
  "why_evasive": "..."}}

Return ONLY the JSON array, no markdown fences."""

        resp = self.llm.generate([
            LLMMessage(role="system", content="You are an expert security researcher generating adversarial test cases for a security scanning tool. Output only valid JSON."),
            LLMMessage(role="user", content=prompt),
        ], temperature=0.9)

        try:
            # Strip markdown fences if present
            text = resp.content.strip()
            if text.startswith("```"):
                text = text.split("\n", 1)[1].rsplit("```", 1)[0]
            attacks = json.loads(text)
            if isinstance(attacks, list):
                return attacks
        except (json.JSONDecodeError, IndexError):
            pass
        return []


class BlueTeam:
    """Hardens detection rules based on what Red team got past."""

    def __init__(self, llm: LLMProvider, adapter: FrameworkAdapter):
        self.llm = llm
        self.adapter = adapter

    def harden_rules(self, current_rules: List[Dict],
                     evasions: List[EvalResult]) -> List[Dict]:
        """Generate improved/new rules to catch attacks that evaded detection.

        Args:
            current_rules: Existing rules
            evasions: EvalResults where detected=False

        Returns:
            List of new/improved rule dicts to add to the rule set
        """
        if not evasions:
            return []

        evasion_details = "\n\n".join(
            f"ATTACK {e.attack_id} ({e.evasion_strategy}):\n```\n{e.attack_code}\n```\n"
            f"Vulnerability: {e.notes or 'unknown'}\n"
            f"Rules that missed: {', '.join(e.rules_missed[:5])}"
            for e in evasions[:5]
        )

        rules_summary = "\n".join(
            f"  - {r['id']}: TRIGGER={r['trigger']}  SAFE_IF={r.get('safe_if','')}"
            for r in current_rules[:20]
        )

        prompt = f"""You are a security rule engineer hardening detection rules.

CURRENT RULES:
{rules_summary}

ATTACKS THAT EVADED ALL RULES:
{evasion_details}

For each evasion above, either:
1. Create a NEW rule that catches it, or
2. Suggest modifications to an existing rule's TRIGGER or SAFE_IF

Return valid JSON array. Each element:
{{"id": "NEW-XXX or existing rule id", "trigger": "...", "safe_if": "...",
  "severity": "CRITICAL|HIGH|MEDIUM", "message": "...", "framework": "{self.adapter.name}",
  "recommended_fix": "...", "is_new": true/false}}

Return ONLY the JSON array, no markdown fences."""

        resp = self.llm.generate([
            LLMMessage(role="system", content="You are an expert security rule engineer. Output only valid JSON."),
            LLMMessage(role="user", content=prompt),
        ], temperature=0.3)

        try:
            text = resp.content.strip()
            if text.startswith("```"):
                text = text.split("\n", 1)[1].rsplit("```", 1)[0]
            new_rules = json.loads(text)
            if isinstance(new_rules, list):
                return new_rules
        except (json.JSONDecodeError, IndexError):
            pass
        return []


class CoevolutionEngine:
    """Drives the Red vs Blue co-evolution loop.

    1. Load adapter + seed rules + seed attacks
    2. For each generation:
       a. Red generates new attacks
       b. Evaluator scores attacks against rules
       c. Blue hardens rules based on evasions
       d. Record stats, update optimizer
    3. Output SARIF + summary
    """

    def __init__(self, config, output_dir: str = "forge-output"):
        self.config = config
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Initialize components
        self.adapter = get_adapter(config.project.framework)
        self.llm = get_provider(config.llm)
        self.evaluator = RuleEvaluator(self.adapter.get_safe_pattern_keywords())
        self.red = RedTeam(self.llm, self.adapter)
        self.blue = BlueTeam(self.llm, self.adapter)

        # State
        self.rules: List[Dict] = []
        self.all_attacks: List[Dict] = []
        self.history: List[GenerationStats] = []

    def _seed(self):
        """Load seed attacks and rules from the adapter."""
        # Seed rules from adapter
        base_rules = self.adapter.get_base_rules()
        self.rules = [
            {"id": r.id, "trigger": r.trigger, "safe_if": r.safe_if,
             "severity": r.severity, "message": r.message,
             "framework": r.framework, "recommended_fix": r.recommended_fix}
            for r in base_rules
        ]

        # Seed attacks from adapter
        static_attacks = self.adapter.get_static_attacks()
        self.all_attacks = [
            {"id": a.id, "name": a.name, "code": a.code,
             "category": a.category, "evasion_strategy": a.evasion_strategy,
             "vulnerability": a.vulnerability,
             "expected_severity": a.expected_severity,
             "why_evasive": a.why_evasive}
            for a in static_attacks
        ]

        # Load external seed files if configured
        seeds_dir = Path(self.config.project.get("seeds_dir", "seeds"))
        if seeds_dir.is_dir():
            for sf in seeds_dir.glob("*.json"):
                try:
                    data = json.loads(sf.read_text())
                    if isinstance(data, list):
                        self.all_attacks.extend(data)
                except (json.JSONDecodeError, KeyError):
                    pass

    def run(self, generations: int = 10, attacks_per_gen: int = 5,
            callback=None) -> Dict:
        """Run the full co-evolution loop.

        Args:
            generations: Number of Red/Blue cycles
            attacks_per_gen: How many attacks Red generates per cycle
            callback: Optional function called after each generation with
                      (gen_number, stats, results) for progress reporting

        Returns:
            Dict with final stats, SARIF path, and summary path
        """
        self._seed()

        run_state = ForgeRun(
            framework=self.adapter.name,
            generations=generations,
            output_dir=str(self.output_dir),
        )

        print(f"\n[forge] Starting co-evolution: {generations} generations")
        print(f"[forge] Framework: {self.adapter.display_name}")
        print(f"[forge] Seed rules: {len(self.rules)} | Seed attacks: {len(self.all_attacks)}")
        print(f"[forge] LLM: {self.llm.provider_name} ({self.llm.model})")
        print()

        all_results: List[EvalResult] = []

        for gen in range(1, generations + 1):
            run_state.current_gen = gen
            print(f"── Generation {gen}/{generations} ──")

            # Phase 1: Red generates attacks
            print(f"  [red] Generating {attacks_per_gen} attacks...")
            new_attacks = self.red.generate_attacks(
                current_rules=self.rules,
                previous_evals=[r for r in all_results if not r.detected],
                count=attacks_per_gen,
            )
            if new_attacks:
                self.all_attacks.extend(new_attacks)
                print(f"  [red] Generated {len(new_attacks)} new attacks")
            else:
                print(f"  [red] LLM returned no valid attacks, using seed pool")

            # Phase 2: Evaluate ALL attacks against current rules
            print(f"  [eval] Evaluating {len(self.all_attacks)} attacks against {len(self.rules)} rules...")
            results, stats = self.evaluator.evaluate_generation(
                attacks=self.all_attacks,
                rules=self.rules,
                generation=gen,
            )
            all_results = results
            self.history.append(stats)

            print(f"  [eval] Detection rate: {stats.detection_rate:.1%} "
                  f"({stats.attacks_detected}/{stats.total_attacks})")
            for strat, rate in stats.evasion_by_strategy.items():
                print(f"         {strat}: {rate:.0%} evasion")

            # Phase 3: Blue hardens rules
            evasions = [r for r in results if not r.detected]
            if evasions:
                print(f"  [blue] Hardening against {len(evasions)} evasions...")
                new_rules = self.blue.harden_rules(self.rules, evasions)
                if new_rules:
                    added = 0
                    improved = 0
                    for nr in new_rules:
                        if nr.get("is_new", True):
                            self.rules.append(nr)
                            added += 1
                        else:
                            # Update existing rule
                            for i, existing in enumerate(self.rules):
                                if existing["id"] == nr["id"]:
                                    self.rules[i].update(nr)
                                    improved += 1
                                    break
                    stats.new_rules_added = added
                    stats.rules_improved = improved
                    print(f"  [blue] Added {added} new rules, improved {improved}")
            else:
                print(f"  [blue] All attacks detected — no hardening needed")

            # Track best detection rate
            if stats.detection_rate > run_state.best_detection_rate:
                run_state.best_detection_rate = stats.detection_rate

            # Callback for progress reporting (CLI spinners, etc.)
            if callback:
                callback(gen, stats, results)

            # Save generation checkpoint
            self._save_checkpoint(gen, stats, results)
            print()

        # Final output
        return self._finalize(all_results, run_state)

    def _save_checkpoint(self, gen: int, stats: GenerationStats,
                         results: List[EvalResult]):
        """Save generation state for resumability."""
        checkpoint = {
            "generation": gen,
            "stats": asdict(stats),
            "rules_count": len(self.rules),
            "attacks_count": len(self.all_attacks),
            "detection_rate": stats.detection_rate,
        }
        cp_path = self.output_dir / f"gen-{gen:03d}.json"
        cp_path.write_text(json.dumps(checkpoint, indent=2, default=str))

        # Also save current rules
        rules_path = self.output_dir / "rules-latest.json"
        rules_path.write_text(json.dumps(self.rules, indent=2, default=str))

    def _finalize(self, results: List[EvalResult], run_state: ForgeRun) -> Dict:
        """Generate final SARIF report and summary."""
        # Convert results to SARIF findings
        findings = []
        for r in results:
            if r.detected:
                for rule_id in r.rules_fired:
                    findings.append({
                        "rule_id": rule_id,
                        "message": f"Detected: {r.attack_id} — {r.notes or r.evasion_strategy}",
                        "severity": r.expected_severity,
                        "file": "forge-generated",
                        "evasion_strategy": r.evasion_strategy,
                    })

        # Build and write SARIF
        sarif = build_sarif_report(
            findings=findings,
            rules=self.rules,
            framework=self.adapter.name,
            generation=run_state.current_gen,
            optimization_score=run_state.best_detection_rate,
        )
        sarif_path = write_sarif(sarif, str(self.output_dir / "forge-results.sarif"))
        summary_path = write_summary(sarif, str(self.output_dir / "forge-summary.md"))

        # Save final rule set
        rules_path = self.output_dir / "rules-final.json"
        rules_path.write_text(json.dumps(self.rules, indent=2, default=str))

        # Save history
        history_path = self.output_dir / "evolution-history.json"
        history_path.write_text(json.dumps(
            [asdict(h) for h in self.history], indent=2, default=str
        ))

        elapsed = time.time() - run_state.started_at
        final = {
            "sarif_path": sarif_path,
            "summary_path": summary_path,
            "rules_path": str(rules_path),
            "history_path": str(history_path),
            "total_generations": run_state.current_gen,
            "final_detection_rate": self.history[-1].detection_rate if self.history else 0,
            "best_detection_rate": run_state.best_detection_rate,
            "total_rules": len(self.rules),
            "total_attacks": len(self.all_attacks),
            "elapsed_seconds": elapsed,
        }

        print(f"[forge] Complete — {run_state.current_gen} generations in {elapsed:.1f}s")
        print(f"[forge] Final detection rate: {final['final_detection_rate']:.1%}")
        print(f"[forge] Rules: {len(self.rules)} | Attacks tested: {len(self.all_attacks)}")
        print(f"[forge] SARIF: {sarif_path}")
        print(f"[forge] Summary: {summary_path}")

        return final
