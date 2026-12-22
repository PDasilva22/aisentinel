# This file is part of AISentinel.
#
# AISentinel is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# AISentinel is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with AISentinel. If not, see <https://www.gnu.org/licenses/>.
#


"""Guardrails configuration validator."""

from __future__ import annotations

from pathlib import Path

from aisentinel.scanner import Finding, Rule

# Common guardrail frameworks and their expected configurations
GUARDRAILS_FRAMEWORKS = {
    "guardrails-ai": {
        "indicators": ["from guardrails import Guard", "Guard().register", "RAIL"],
        "config_files": ["guardrails.config", "config.py"],
    },
    "nemo-guardrails": {
        "indicators": ["from nemoguardrails", "RailsConfig", "colang"],
        "config_files": ["config.yml", "rails.co"],
    },
    "llama-guard": {
        "indicators": ["llama_guard", "LlamaGuard", "safe_search"],
        "config_files": ["llama_guard.config"],
    },
}

# Attack vectors that should be covered
ATTACK_VECTORS = [
    "prompt_injection",
    "jailbreak",
    "data_leakage",
    "toxicity",
    "hallucination",
    "overreliance",
    "denial_of_service",
]


def validate_guardrails(
    project_path: Path,
    rules: list[Rule],
) -> list[Finding]:
    """Validate guardrails configuration in a project.

    Args:
        project_path: Path to the project root
        rules: List of applicable rules

    Returns:
        List of findings
    """
    findings: list[Finding] = []
    rule_ids = {r.id for r in rules}

    if "AISEC-015" not in rule_ids:
        return findings

    # Check if any guardrails framework is detected
    frameworks_found = _detect_guardrails_frameworks(project_path)

    if not frameworks_found:
        findings.append(
            Finding(
                rule_id="AISEC-015",
                name="No Guardrails Detected",
                severity="medium",
                message="No guardrails framework detected in project",
                location=str(project_path),
                remediation="Consider adding guardrails (Guardrails AI, NeMo, Llama Guard) for input/output validation.",
            )
        )
        return findings

    # Analyze coverage for each detected framework
    for framework in frameworks_found:
        coverage = _analyze_guardrails_coverage(project_path, framework)
        if coverage < 0.5:
            findings.append(
                Finding(
                    rule_id="AISEC-015",
                    name="Insufficient Guardrails Coverage",
                    severity="medium",
                    message=f"{framework} detected but coverage is only {coverage:.0%} of attack vectors",
                    location=str(project_path),
                    remediation=f"Expand {framework} configuration to cover more attack vectors.",
                )
            )

    return findings


def _detect_guardrails_frameworks(project_path: Path) -> list[str]:
    """Detect which guardrails frameworks are used in the project."""
    found = []

    for file_path in project_path.rglob("*.py"):
        if "node_modules" in file_path.parts or ".venv" in file_path.parts:
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for framework, indicators in GUARDRAILS_FRAMEWORKS.items():
            for indicator in indicators["indicators"]:
                if indicator in content:
                    if framework not in found:
                        found.append(framework)
                    break

    return found


def _analyze_guardrails_coverage(project_path: Path, framework: str) -> float:
    """Analyze how many attack vectors are covered by the guardrails."""
    # This is a simplified analysis
    # In production, this would parse the actual guardrails config

    # For now, return a placeholder coverage score
    # TODO: Implement actual config parsing
    return 0.3  # 30% coverage placeholder
