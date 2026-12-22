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


"""Rule authoring tools — create, validate, test custom rules."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from aisentinel.scanner import Finding
from aisentinel.scanner._files import line_of


@dataclass
class CustomRule:
    """User-authored custom rule."""

    id: str = ""
    name: str = ""
    description: str = ""
    severity: str = "MEDIUM"  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category: str = (
        "injection"  # injection, data_leak, guardrails, secrets, config, compliance
    )
    pattern: str = ""  # regex pattern
    fix: str = ""
    reference: str = ""
    tags: list[str] = field(default_factory=list)
    author: str = ""
    version: str = "1.0.0"
    created_at: str = ""
    enabled: bool = True

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "category": self.category,
            "pattern": self.pattern,
            "fix": self.fix,
            "reference": self.reference,
            "tags": self.tags,
            "author": self.author,
            "version": self.version,
            "created_at": self.created_at,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: dict) -> CustomRule:
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})

    def compute_id(self) -> str:
        content = f"{self.name}:{self.pattern}"
        return f"CUSTOM-{hashlib.md5(content.encode()).hexdigest()[:8].upper()}"


def custom_rules_dir() -> Path:
    return Path.home() / ".aisentinel" / "custom_rules"


def load_custom_rules(directory: Path | None = None) -> list[CustomRule]:
    """Load the enabled, valid rules that `aisentinel author create` saved."""
    rules = []
    for path in sorted((directory or custom_rules_dir()).glob("CUSTOM-*.json")):
        try:
            rule = CustomRule.from_dict(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, AttributeError):
            continue
        if rule.enabled and RuleValidator.validate(rule)["valid"]:
            rules.append(rule)
    return rules


def match_custom_rules(
    rules: list[CustomRule], content: str, location: str | None = None
) -> list[Finding]:
    """Apply custom rules to some text, at most one finding per rule and line."""
    findings = []
    for rule in rules:
        matches = re.finditer(rule.pattern, content, re.IGNORECASE)
        severity = rule.severity.lower()
        for line in sorted({line_of(content, m.start()) for m in matches}):
            findings.append(
                Finding(
                    rule_id=rule.id,
                    name=rule.name,
                    severity="low" if severity == "info" else severity,
                    message=f"{rule.name}: {rule.description}"
                    if rule.description
                    else rule.name,
                    location=location,
                    line=line if location else None,
                    remediation=rule.fix or None,
                )
            )
    return findings


class RuleAuthor:
    """Create, edit, export custom rules."""

    def __init__(self, output_dir: Path | None = None):
        self.output_dir = output_dir or custom_rules_dir()
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def create_rule(self, **kwargs) -> CustomRule:
        kwargs.setdefault("created_at", datetime.now().isoformat())
        rule = CustomRule(**kwargs)
        if not rule.id or rule.id.startswith("CUSTOM-"):
            rule.id = rule.compute_id()
        return rule

    def save_rule(self, rule: CustomRule) -> Path:
        path = self.output_dir / f"{rule.id}.json"
        path.write_text(json.dumps(rule.to_dict(), indent=2))
        return path

    def load_rule(self, rule_id: str) -> CustomRule | None:
        path = self.output_dir / f"{rule_id}.json"
        if path.exists():
            return CustomRule.from_dict(json.loads(path.read_text()))
        return None

    def list_rules(self) -> list[dict]:
        rules = []
        for path in self.output_dir.glob("*.json"):
            try:
                data = json.loads(path.read_text())
                rules.append(data)
            except (json.JSONDecodeError, KeyError):
                continue
        return rules

    def export_pack(self, rules: list[CustomRule], pack_name: str) -> Path:
        pack_data = {
            "name": pack_name,
            "version": "1.0.0",
            "description": f"Custom rule pack: {pack_name}",
            "author": "local",
            "rules": [r.to_dict() for r in rules],
            "exported_at": datetime.now().isoformat(),
        }
        path = self.output_dir / f"{pack_name}.pack.json"
        path.write_text(json.dumps(pack_data, indent=2))
        return path

    def import_pack(self, pack_path: Path) -> dict:
        data = json.loads(pack_path.read_text())
        imported = 0
        for rule_data in data.get("rules", []):
            rule = CustomRule.from_dict(rule_data)
            self.save_rule(rule)
            imported += 1
        return {"status": "imported", "pack": data.get("name"), "rules": imported}


class RuleValidator:
    """Validate custom rules before publishing."""

    VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
    VALID_CATEGORIES = {
        "injection",
        "data_leak",
        "guardrails",
        "secrets",
        "config",
        "compliance",
        "model_safety",
        "pipeline",
        "access_control",
        "audit",
    }

    @classmethod
    def validate(cls, rule: CustomRule) -> dict:
        errors = []
        warnings = []

        if not rule.id:
            errors.append("Rule ID is required")
        elif not rule.id.startswith("CUSTOM-") and not rule.id.startswith("AISEC-"):
            warnings.append(f"Rule ID '{rule.id}' doesn't follow naming convention")

        if not rule.name or len(rule.name) < 3:
            errors.append("Rule name must be at least 3 characters")

        if not rule.description or len(rule.description) < 10:
            warnings.append("Rule description should be more descriptive")

        if rule.severity not in cls.VALID_SEVERITIES:
            errors.append(
                f"Invalid severity '{rule.severity}'. Must be one of: {cls.VALID_SEVERITIES}"
            )

        if rule.category not in cls.VALID_CATEGORIES:
            warnings.append(
                f"Category '{rule.category}' is not standard. Valid: {cls.VALID_CATEGORIES}"
            )

        try:
            re.compile(rule.pattern)
        except re.error as e:
            errors.append(f"Invalid regex pattern: {e}")

        return {
            "valid": len(errors) == 0,
            "errors": errors,
            "warnings": warnings,
            "rule_id": rule.id,
        }

    @classmethod
    def test_rule(cls, rule: CustomRule, test_cases: list[dict]) -> dict:
        """Test a rule against sample content.
        test_cases: [{"content": "...", "should_match": True/False}]
        """
        results = []
        pattern = re.compile(rule.pattern, re.IGNORECASE)
        for i, tc in enumerate(test_cases):
            matched = bool(pattern.search(tc.get("content", "")))
            expected = tc.get("should_match", True)
            passed = matched == expected
            results.append(
                {
                    "test_case": i + 1,
                    "passed": passed,
                    "expected_match": expected,
                    "actual_match": matched,
                    "content_snippet": tc.get("content", "")[:100],
                }
            )
        total = len(results)
        passed_count = sum(1 for r in results if r["passed"])
        return {
            "total": total,
            "passed": passed_count,
            "failed": total - passed_count,
            "success_rate": f"{(passed_count / total * 100):.1f}%" if total else "N/A",
            "details": results,
        }
