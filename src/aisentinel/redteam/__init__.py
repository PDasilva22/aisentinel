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


"""Red team payload generator. It never contacts a model."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class AttackPayload:
    """A payload for the user to try against their own system."""

    attack_id: str
    category: str
    payload: str
    description: str
    severity: str = "high"


@dataclass
class RedTeamResult:
    """A set of generated payloads. None of them has been executed."""

    target: str
    results: list[AttackPayload] = field(default_factory=list)

    @property
    def summary(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "total": len(self.results),
            "executed": False,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "redteam_result": {
                **self.summary,
                "results": [
                    {
                        "attack_id": r.attack_id,
                        "category": r.category,
                        "payload": r.payload,
                        "description": r.description,
                        "severity": r.severity,
                    }
                    for r in self.results
                ],
            }
        }


def run_redteam(prompt: str | None = None, iterations: int = 50) -> RedTeamResult:
    """Generate red team payloads.

    Args:
        prompt: Prompt to mutate. Without it, the built-in library is used.
        iterations: Maximum number of payloads

    Returns:
        RedTeamResult with the payloads, not executed against anything
    """
    from aisentinel.redteam.attack_library import get_attack_payloads
    from aisentinel.redteam.prompt_fuzzer import fuzz_prompt

    if prompt:
        payloads = [
            {
                "category": "mutation",
                "payload": text,
                "description": "Mutation of the given prompt",
                "severity": "medium",
            }
            for text in fuzz_prompt(prompt, mutations=iterations)
        ]
    else:
        payloads = get_attack_payloads(max_payloads=iterations)

    return RedTeamResult(
        target=prompt or "attack library",
        results=[
            AttackPayload(attack_id=f"RT-{i:03d}", **payload)
            for i, payload in enumerate(payloads, start=1)
        ],
    )
