"""SARIF v2.1.0 output for The Forge.

Generates Static Analysis Results Interchange Format (SARIF) so Forge
findings plug directly into GitHub Advanced Security, VS Code SARIF Viewer,
DefectDojo, and any SARIF-compatible pipeline.

Spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
"""

import json
from datetime import datetime, timezone
from typing import Dict, List, Optional

from forge import __version__


SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"


def _severity_to_sarif_level(severity: str) -> str:
    """Map Forge severity to SARIF level."""
    mapping = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }
    return mapping.get(severity.upper(), "warning")


def build_sarif_report(
    findings: List[Dict],
    rules: List[Dict],
    framework: str,
    generation: int = 0,
    optimization_score: Optional[float] = None,
) -> Dict:
    """Build a complete SARIF v2.1.0 document from Forge findings.

    Args:
        findings: List of dicts with keys: rule_id, message, severity,
                  file, line, column, snippet, evasion_strategy
        rules: List of dicts with keys: id, trigger, safe_if, severity,
               message, recommended_fix
        framework: Framework name (e.g., 'rails')
        generation: Co-evolution generation number
        optimization_score: Current GP+EI optimization score

    Returns:
        Complete SARIF dict ready for json.dumps()
    """
    # Build rule descriptors
    sarif_rules = []
    for r in rules:
        sarif_rules.append({
            "id": r["id"],
            "shortDescription": {"text": r.get("message", r["id"])},
            "fullDescription": {"text": f"Trigger: {r['trigger']}"},
            "defaultConfiguration": {
                "level": _severity_to_sarif_level(r.get("severity", "MEDIUM")),
            },
            "helpUri": f"https://github.com/JNSec1199/forge-security/rules/{r['id']}",
            "help": {
                "text": r.get("recommended_fix", "Review and fix the flagged pattern."),
                "markdown": f"**Safe if:** {r.get('safe_if', 'N/A')}\n\n**Fix:** {r.get('recommended_fix', 'N/A')}",
            },
            "properties": {
                "tags": ["security", framework],
            },
        })

    # Build results
    sarif_results = []
    for f in findings:
        result = {
            "ruleId": f["rule_id"],
            "level": _severity_to_sarif_level(f.get("severity", "MEDIUM")),
            "message": {"text": f["message"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": f.get("file", "unknown"),
                        "uriBaseId": "%SRCROOT%",
                    },
                },
            }],
        }
        # Add line/column if available
        if f.get("line"):
            loc = result["locations"][0]["physicalLocation"]
            loc["region"] = {"startLine": f["line"]}
            if f.get("column"):
                loc["region"]["startColumn"] = f["column"]
            if f.get("snippet"):
                loc["region"]["snippet"] = {"text": f["snippet"]}

        # Add evasion metadata as properties
        if f.get("evasion_strategy"):
            result["properties"] = {
                "evasionStrategy": f["evasion_strategy"],
                "forgeGeneration": generation,
            }

        sarif_results.append(result)

    # Assemble full SARIF document
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "The Forge",
                    "version": __version__,
                    "semanticVersion": __version__,
                    "informationUri": "https://github.com/JNSec1199/forge-security",
                    "rules": sarif_rules,
                },
            },
            "results": sarif_results,
            "invocations": [{
                "executionSuccessful": True,
                "startTimeUtc": datetime.now(timezone.utc).isoformat(),
                "properties": {
                    "framework": framework,
                    "generation": generation,
                    "optimizationScore": optimization_score,
                },
            }],
        }],
    }

    return sarif


def write_sarif(sarif: Dict, path: str) -> str:
    """Write SARIF dict to a JSON file.

    Returns:
        The absolute path written to.
    """
    with open(path, "w") as f:
        json.dump(sarif, f, indent=2, default=str)
    return path


def write_summary(sarif: Dict, path: str) -> str:
    """Write a human-readable summary alongside the SARIF file."""
    run = sarif["runs"][0]
    results = run["results"]
    total = len(results)
    by_level = {}
    for r in results:
        lvl = r.get("level", "warning")
        by_level[lvl] = by_level.get(lvl, 0) + 1

    gen = run["invocations"][0]["properties"].get("generation", 0)
    score = run["invocations"][0]["properties"].get("optimizationScore")

    lines = [
        f"# Forge Security Report — Generation {gen}",
        f"",
        f"**Framework:** {run['invocations'][0]['properties']['framework']}",
        f"**Total findings:** {total}",
        f"**Errors:** {by_level.get('error', 0)}  |  **Warnings:** {by_level.get('warning', 0)}  |  **Notes:** {by_level.get('note', 0)}",
    ]
    if score is not None:
        lines.append(f"**Optimization score:** {score:.4f}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    for r in results:
        lines.append(f"- **{r['ruleId']}** [{r['level']}]: {r['message']['text']}")
    lines.append("")

    with open(path, "w") as f:
        f.write("\n".join(lines))
    return path
