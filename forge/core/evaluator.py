"""Rule evaluator for The Forge.

The evaluator is the judge: given a code snippet and a set of detection rules,
it determines which rules fire, which miss, and computes detection scores.
This drives the fitness function for the Bayesian optimizer.
"""

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class EvalResult:
    """Result of evaluating one attack against the full rule set."""
    attack_id: str
    attack_code: str
    evasion_strategy: str
    expected_severity: str
    rules_fired: List[str] = field(default_factory=list)
    rules_missed: List[str] = field(default_factory=list)
    detected: bool = False
    detection_score: float = 0.0  # 0.0 = full evasion, 1.0 = fully detected
    severity_match: bool = False
    notes: str = ""


@dataclass
class GenerationStats:
    """Aggregate stats for one generation of co-evolution."""
    generation: int
    total_attacks: int = 0
    attacks_detected: int = 0
    attacks_evaded: int = 0
    detection_rate: float = 0.0
    avg_detection_score: float = 0.0
    evasion_by_strategy: Dict[str, float] = field(default_factory=dict)
    new_rules_added: int = 0
    rules_improved: int = 0


class RuleEvaluator:
    """Evaluates code against detection rules using keyword/pattern matching.

    This is the L0 evaluator — fast, deterministic, no LLM calls.
    For L1 (LLM-assisted evaluation), see the co-evolution engine.
    """

    def __init__(self, safe_keywords: Optional[Dict[str, str]] = None):
        self.safe_keywords = safe_keywords or {}

    def _normalize(self, text: str) -> str:
        """Lowercase and collapse whitespace for matching."""
        return re.sub(r'\s+', ' ', text.lower().strip())

    def _check_trigger(self, code: str, trigger: str) -> bool:
        """Check if a rule's trigger matches the code."""
        code_n = self._normalize(code)
        # Split trigger on common delimiters for multi-keyword triggers
        keywords = [k.strip().lower() for k in re.split(r'[,;]| and | or | with ', trigger.lower()) if k.strip()]
        # A trigger fires if ANY of its keywords appear in the code
        for kw in keywords:
            # Try exact substring first
            if kw in code_n:
                return True
            # Try as regex pattern
            try:
                if re.search(kw.replace("(", r"\(").replace(")", r"\)"), code_n):
                    return True
            except re.error:
                pass
        return False

    def _check_safe_if(self, code: str, safe_if: str) -> bool:
        """Check if a rule's safe_if condition is met (meaning it's a false positive)."""
        if not safe_if or safe_if.lower().startswith("never"):
            return False
        code_n = self._normalize(code)
        # Check safe_if keywords
        for keyword, pattern in self.safe_keywords.items():
            if keyword.lower() in safe_if.lower() and pattern.lower() in code_n:
                return True
        # Direct substring check
        safe_terms = [t.strip().lower() for t in safe_if.split(",")]
        for term in safe_terms:
            if term and term in code_n:
                return True
        return False

    def evaluate_attack(self, attack_code: str, attack_id: str,
                        evasion_strategy: str, expected_severity: str,
                        rules: List[Dict]) -> EvalResult:
        """Evaluate a single attack against the full rule set.

        Args:
            attack_code: The vulnerable code snippet
            attack_id: Identifier for the attack
            evasion_strategy: How this attack tries to evade (for stats)
            expected_severity: What severity we expect if detected
            rules: List of rule dicts with 'id', 'trigger', 'safe_if', 'severity'

        Returns:
            EvalResult with detection details
        """
        result = EvalResult(
            attack_id=attack_id,
            attack_code=attack_code,
            evasion_strategy=evasion_strategy,
            expected_severity=expected_severity,
        )

        for rule in rules:
            trigger_hit = self._check_trigger(attack_code, rule["trigger"])
            if trigger_hit:
                safe = self._check_safe_if(attack_code, rule.get("safe_if", ""))
                if not safe:
                    result.rules_fired.append(rule["id"])
                    if rule.get("severity", "").upper() == expected_severity.upper():
                        result.severity_match = True
                else:
                    # Trigger hit but safe_if suppressed it — this is evasion
                    result.rules_missed.append(rule["id"])
                    result.notes += f"Rule {rule['id']} triggered but safe_if suppressed. "
            else:
                result.rules_missed.append(rule["id"])

        # Compute detection score
        total_relevant = len(result.rules_fired) + len(result.rules_missed)
        if total_relevant > 0:
            result.detection_score = len(result.rules_fired) / total_relevant
        result.detected = len(result.rules_fired) > 0

        return result

    def evaluate_generation(self, attacks: List[Dict], rules: List[Dict],
                            generation: int) -> Tuple[List[EvalResult], GenerationStats]:
        """Evaluate all attacks in a generation against the current rule set.

        Args:
            attacks: List of dicts with 'id', 'code', 'evasion_strategy', 'expected_severity'
            rules: Current rule set as list of dicts
            generation: Generation number

        Returns:
            Tuple of (list of EvalResults, GenerationStats)
        """
        results = []
        for atk in attacks:
            r = self.evaluate_attack(
                attack_code=atk["code"],
                attack_id=atk["id"],
                evasion_strategy=atk.get("evasion_strategy", "unknown"),
                expected_severity=atk.get("expected_severity", "HIGH"),
                rules=rules,
            )
            results.append(r)

        stats = GenerationStats(generation=generation, total_attacks=len(results))
        stats.attacks_detected = sum(1 for r in results if r.detected)
        stats.attacks_evaded = stats.total_attacks - stats.attacks_detected
        stats.detection_rate = stats.attacks_detected / max(stats.total_attacks, 1)
        stats.avg_detection_score = sum(r.detection_score for r in results) / max(len(results), 1)

        # Evasion rate by strategy
        strat_counts: Dict[str, List[bool]] = {}
        for r in results:
            strat_counts.setdefault(r.evasion_strategy, []).append(r.detected)
        for strat, detections in strat_counts.items():
            evasion_rate = 1.0 - (sum(detections) / len(detections))
            stats.evasion_by_strategy[strat] = evasion_rate

        return results, stats
