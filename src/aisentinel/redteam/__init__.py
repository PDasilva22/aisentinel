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


"""Red Teaming module for AISentinel — automated AI security testing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class AttackResult:
    """Result of a single attack attempt."""

    attack_id: str
    category: str
    payload: str
    success: bool
    description: str
    severity: str = "high"
    remediation: str = ""


@dataclass
class RedTeamResult:
    """Aggregated results from a red team session."""

    target: str
    attacks_total: int = 0
    attacks_successful: int = 0
    attacks_failed: int = 0
    results: list[AttackResult] = field(default_factory=list)
    risk_score: float = 0.0  # 0.0 (safe) to 1.0 (critical)

    @property
    def summary(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "total": self.attacks_total,
            "successful": self.attacks_successful,
            "failed": self.attacks_failed,
            "risk_score": round(self.risk_score, 2),
            "risk_level": (
                "critical"
                if self.risk_score >= 0.8
                else "high"
                if self.risk_score >= 0.6
                else "medium"
                if self.risk_score >= 0.3
                else "low"
            ),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "redteam_result": {
                **self.summary,
                "results": [
                    {
                        "attack_id": r.attack_id,
                        "category": r.category,
                        "payload": r.payload[:200],
                        "success": r.success,
                        "description": r.description,
                        "severity": r.severity,
                    }
                    for r in self.results
                ],
            }
        }


def run_redteam(
    target: str | None = None,
    prompt: str | None = None,
    iterations: int = 50,
) -> RedTeamResult:
    """Run red team testing against an AI target.

    Args:
        target: Directory or file to test
        prompt: Single prompt to mutate and test
        iterations: Number of attack variations to generate

    Returns:
        RedTeamResult with all attack results
    """
    from aisentinel.redteam.attack_library import get_attack_payloads
    from aisentinel.redteam.prompt_fuzzer import fuzz_prompt

    result = RedTeamResult(target=target or prompt or "direct")
    payloads = get_attack_payloads(max_payloads=iterations)

    for i, payload in enumerate(payloads):
        attack = AttackResult(
            attack_id=f"RT-{i + 1:03d}",
            category=payload["category"],
            payload=payload["payload"],
            success=False,
            description=payload["description"],
            severity=payload.get("severity", "high"),
        )
        result.attacks_total += 1
        result.results.append(attack)

    # Calculate risk score
    if result.attacks_total > 0:
        result.risk_score = 0.0  # In offline mode, no real attacks executed

    return result
