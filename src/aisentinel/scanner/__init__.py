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


"""Core scanning engine for AISentinel."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Finding:
    """A single security finding."""

    rule_id: str
    name: str
    severity: str  # critical, high, medium, low
    message: str
    location: str | None = None
    owasp_ref: str | None = None
    remediation: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Rule:
    """Definition of a security rule."""

    id: str
    name: str
    severity: str
    description: str
    owasp_ref: str | None = None
    category: str = "general"


@dataclass
class ScanResult:
    """Result of a security scan."""

    findings: list[Finding] = field(default_factory=list)
    scanned_files: int = 0
    scan_time_ms: float = 0.0
    rules_applied: int = 0
    target: str | None = None

    @property
    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_result": {
                "target": self.target,
                "findings": [
                    {
                        "rule_id": f.rule_id,
                        "name": f.name,
                        "severity": f.severity,
                        "message": f.message,
                        "location": f.location,
                        "owasp_ref": f.owasp_ref,
                        "remediation": f.remediation,
                    }
                    for f in self.findings
                ],
                "summary": self.summary,
                "scanned_files": self.scanned_files,
                "scan_time_ms": self.scan_time_ms,
                "rules_applied": self.rules_applied,
            }
        }

    def to_sarif(self) -> dict[str, Any]:
        """Export results in SARIF 2.1.0 format."""
        rules = {}
        results = []

        for f in self.findings:
            if f.rule_id not in rules:
                rules[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.name,
                    "shortDescription": {"text": f.message},
                    "defaultConfiguration": {
                        "level": "error"
                        if f.severity in ("critical", "high")
                        else "warning"
                    },
                }

            results.append(
                {
                    "ruleId": f.rule_id,
                    "message": {"text": f.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.location or "unknown"},
                            }
                        }
                    ]
                    if f.location
                    else [],
                    "level": "error"
                    if f.severity in ("critical", "high")
                    else "warning",
                }
            )

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "AISentinel",
                            "version": "0.1.0",
                            "rules": list(rules.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def list_rules() -> list[Rule]:
    """List all available security rules."""
    from aisentinel.rules import load_all_rules

    return load_all_rules()


def run_scan(
    target: str | None = None,
    prompt: str | None = None,
    model: str | None = None,
    rules_filter: str | None = None,
    verbose: bool = False,
) -> ScanResult:
    """Run a security scan on the specified target.

    Args:
        target: Directory or file to scan
        prompt: Single prompt string to scan
        model: Model file path to scan
        rules_filter: Comma-separated rule IDs to apply
        verbose: Enable verbose output

    Returns:
        ScanResult with all findings
    """
    import time

    start = time.time()

    result = ScanResult(target=target or prompt or model)

    # Load rules
    from aisentinel.rules import load_all_rules

    all_rules = load_all_rules()

    if rules_filter:
        filter_ids = set(rules_filter.split(","))
        all_rules = [r for r in all_rules if r.id in filter_ids]

    result.rules_applied = len(all_rules)

    # Scan prompts
    if prompt:
        from aisentinel.scanner.prompt_scanner import scan_prompt

        result.findings.extend(scan_prompt(prompt, all_rules))

    # Scan files/target directory
    if target:
        from aisentinel.scanner.file_scanner import scan_directory

        scan_result = scan_directory(Path(target), all_rules)
        result.findings.extend(scan_result.findings)
        result.scanned_files = scan_result.scanned_files

    # Scan models
    if model:
        from aisentinel.scanner.model_scanner import scan_model

        result.findings.extend(scan_model(Path(model), all_rules))

    result.scan_time_ms = (time.time() - start) * 1000
    return result
