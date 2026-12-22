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

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aisentinel import __version__

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning"}
# GitHub reads this score to show critical/high/medium/low
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0"}


@dataclass
class Finding:
    """A single security finding."""

    rule_id: str
    name: str
    severity: str  # critical, high, medium, low
    message: str
    location: str | None = None
    line: int | None = None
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
    inputs: str = ""  # which scan options the detector looks at


@dataclass
class ScanResult:
    """Result of a security scan."""

    findings: list[Finding] = field(default_factory=list)
    scanned_files: int = 0
    scan_time_ms: float = 0.0
    rules_applied: int = 0
    target: str | None = None
    suppressed: int = 0  # findings silenced by a comment in the code
    skipped: list[str] = field(default_factory=list)  # not fully analysed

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
                        "line": f.line,
                        "owasp_ref": f.owasp_ref,
                        "remediation": f.remediation,
                    }
                    for f in self.findings
                ],
                "summary": self.summary,
                "scanned_files": self.scanned_files,
                "skipped_files": self.skipped,
                "suppressed": self.suppressed,
                "scan_time_ms": self.scan_time_ms,
                "rules_applied": self.rules_applied,
            }
        }

    def to_sarif(self) -> dict[str, Any]:
        """Export results in SARIF 2.1.0 format."""
        rules: dict[str, dict[str, Any]] = {}
        results = []

        for f in self.findings:
            level = _SARIF_LEVELS.get(f.severity, "note")
            rule = rules.setdefault(
                f.rule_id,
                {
                    "id": f.rule_id,
                    "name": f.name,
                    "shortDescription": {"text": f.name},
                    "defaultConfiguration": {"level": level},
                    "properties": {
                        "tags": ["security"],
                        "security-severity": _SECURITY_SEVERITY[f.severity],
                    },
                },
            )
            # One rule can report several severities: keep the highest.
            rule["properties"]["security-severity"] = max(
                rule["properties"]["security-severity"],
                _SECURITY_SEVERITY[f.severity],
                key=float,
            )

            result: dict[str, Any] = {
                "ruleId": f.rule_id,
                "message": {
                    "text": f"{f.message}. {f.remediation}"
                    if f.remediation
                    else f.message
                },
                "level": level,
                "locations": [],
            }
            if f.location:
                location: dict[str, Any] = {"artifactLocation": {"uri": f.location}}
                if f.line:
                    location["region"] = {"startLine": f.line}
                result["locations"].append({"physicalLocation": location})
            results.append(result)

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "AISentinel",
                            "version": __version__,
                            "informationUri": "https://github.com/PDasilva22/aisentinel",
                            "rules": list(rules.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def select_rules(rules_filter: str | None = None) -> list[Rule]:
    """Rules to apply, narrowed by an optional comma-separated list.

    Raises:
        ValueError: if the list names an unknown rule, since the scan would look
            clean without having checked it.
    """
    active = {r.id: r for r in list_rules()}
    if not rules_filter:
        return list(active.values())
    wanted = [rule_id.strip().upper() for rule_id in rules_filter.split(",")]
    unknown = [rule_id for rule_id in wanted if rule_id not in active]
    if unknown:
        raise ValueError(f"Unknown rules: {', '.join(unknown)}")
    return [active[rule_id] for rule_id in wanted]


def list_rules() -> list[Rule]:
    """List all available security rules."""
    from aisentinel.rules import load_all_rules

    return load_all_rules()


def run_scan(
    target: str | None = None,
    prompt: str | None = None,
    model: str | None = None,
    rules_filter: str | None = None,
    exclude: Iterable[str] = (),
    min_severity: str = "low",
    disabled_rules: Iterable[str] = (),
    diff: str | None = None,
) -> ScanResult:
    """Run a security scan on the specified target.

    Args:
        target: Directory or file to scan
        prompt: Single prompt string to scan
        model: Model file path to scan
        rules_filter: Comma-separated rule IDs to apply
        exclude: Glob patterns, relative to `target`, to leave out
        min_severity: Drop findings below this severity
        disabled_rules: Rule IDs to leave out
        diff: Report only files of `target` changed since this git revision

    Raises:
        ValueError: on an unknown rule or git revision

    Returns:
        ScanResult with all findings
    """
    import time

    from aisentinel.rules.author import load_custom_rules, match_custom_rules
    from aisentinel.scanner._files import iter_files, read_text
    from aisentinel.scanner._selection import changed_files, drop_suppressed
    from aisentinel.scanner.file_scanner import SCAN_EXTENSIONS, scan_directory
    from aisentinel.scanner.guardrails_validator import validate_guardrails
    from aisentinel.scanner.model_scanner import MODEL_SUFFIXES, scan_model
    from aisentinel.scanner.pipeline_scanner import scan_pipeline
    from aisentinel.scanner.prompt_scanner import scan_prompt

    start = time.perf_counter()
    exclude = tuple(exclude)
    disabled = set(disabled_rules)
    rules = [r for r in select_rules(rules_filter) if r.id not in disabled]
    # A --rules filter names built-in rules only.
    custom = [] if rules_filter else load_custom_rules()
    custom = [r for r in custom if r.id not in disabled]

    # The prompt itself is left out of the report: it may hold a secret.
    result = ScanResult(target=target or ("prompt" if prompt else model))
    result.rules_applied = len(rules) + len(custom)

    if prompt:
        result.findings.extend(scan_prompt(prompt, rules))
        result.findings.extend(match_custom_rules(custom, prompt))

    if target:
        root = Path(target)
        files = scan_directory(root, rules, exclude)
        result.findings.extend(files.findings)
        result.scanned_files = files.scanned_files
        result.skipped = files.skipped
        result.findings.extend(scan_pipeline(root, rules, exclude))
        result.findings.extend(validate_guardrails(root, rules, exclude))
        if custom:
            for path, relative_path in iter_files(root, SCAN_EXTENSIONS, exclude):
                content = read_text(path)
                if content is not None:
                    result.findings.extend(
                        match_custom_rules(custom, content, relative_path)
                    )
        if root.is_dir() or root.suffix.lower() in MODEL_SUFFIXES:
            for path, relative_path in iter_files(root, MODEL_SUFFIXES, exclude):
                result.findings.extend(scan_model(path, rules, relative_path))
                result.scanned_files += 1

        # The whole project is read even with --diff: whether it has guardrails,
        # for example, does not depend on the changed files alone.
        if diff:
            changed = changed_files(root, diff)
            result.findings = [
                f for f in result.findings if not f.location or f.location in changed
            ]
        result.findings, result.suppressed = drop_suppressed(root, result.findings)

    if model:
        result.findings.extend(scan_model(Path(model), rules))
        result.scanned_files += 1

    result.findings = sorted(
        (
            f
            for f in result.findings
            if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[min_severity]
        ),
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.location or "", f.line or 0),
    )
    result.scan_time_ms = (time.perf_counter() - start) * 1000
    return result
