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


"""EU AI Act checklist, with the hints a project's files give for each item.

This is a starting point for a human review, not an audit: a keyword in the
code does not prove compliance, and its absence does not prove a breach.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from aisentinel.scanner._files import iter_files, line_of, read_text

# What the tool can say about an item
SIGNAL = "signal_found"  # something related is in the files
NO_SIGNAL = "no_signal"  # nothing related was found
MANUAL = "manual_review"  # cannot be told from the files at all

ICONS = {SIGNAL: "🔎", NO_SIGNAL: "❔", MANUAL: "👤"}

DISCLAIMER = (
    "Keyword hints for a human review. This is not legal advice and does not "
    "establish compliance or the risk class of the system."
)


@dataclass
class ComplianceCheck:
    """One item of the checklist."""

    check_id: str
    title: str
    category: str
    article: str  # Regulation (EU) 2024/1689
    description: str
    remediation: str = ""
    status: str = MANUAL
    evidence: str = ""


@dataclass
class ComplianceReport:
    """EU AI Act checklist for a project."""

    project_name: str = "unknown"
    project_path: str = ""
    checks: list[ComplianceCheck] = field(default_factory=list)

    @property
    def summary(self) -> dict[str, Any]:
        statuses = {SIGNAL: 0, NO_SIGNAL: 0, MANUAL: 0}
        for c in self.checks:
            statuses[c.status] += 1
        return {
            "project": self.project_name,
            "total_checks": len(self.checks),
            "statuses": statuses,
            "disclaimer": DISCLAIMER,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliance_report": {
                **self.summary,
                "checks": [
                    {
                        "id": c.check_id,
                        "title": c.title,
                        "article": c.article,
                        "status": c.status,
                        "category": c.category,
                        "description": c.description,
                        "evidence": c.evidence,
                        "remediation": c.remediation,
                    }
                    for c in self.checks
                ],
            }
        }

    def to_markdown(self) -> str:
        """Generate human-readable markdown report."""
        lines = [
            f"# EU AI Act checklist — {self.project_name}",
            "",
            f"> {DISCLAIMER}",
            "",
        ]
        for status, count in self.summary["statuses"].items():
            lines.append(f"- {ICONS[status]} {_label(status)}: {count}")
        lines.append("")

        categories: dict[str, list[ComplianceCheck]] = {}
        for c in self.checks:
            categories.setdefault(c.category, []).append(c)

        for category, checks in sorted(categories.items()):
            lines.extend([f"## {_label(category)}", ""])
            for c in checks:
                lines.append(
                    f"- {ICONS[c.status]} **{c.check_id}** {c.title} "
                    f"({c.article}): {_label(c.status).lower()}"
                )
                lines.append(f"  - {c.description}")
                if c.evidence:
                    lines.append(f"  - Hint: `{c.evidence}`")
                elif c.remediation:
                    lines.append(f"  - {c.remediation}")
            lines.append("")
        return "\n".join(lines)


def _label(name: str) -> str:
    return name.replace("_", " ").capitalize()


# EU AI Act compliance checks
COMPLIANCE_CHECKS = [
    # Risk Classification (Articles 5-6)
    ComplianceCheck(
        check_id="EU-001",
        title="Prohibited AI Practices Check",
        category="risk_classification",
        article="Article 5",
        description="Ensure AI system does not engage in prohibited practices (social scoring, subliminal manipulation, etc.)",
    ),
    ComplianceCheck(
        check_id="EU-002",
        title="High-Risk Classification",
        category="risk_classification",
        article="Article 6",
        description="Determine if AI system is classified as high-risk (biometrics, critical infrastructure, employment, etc.)",
    ),
    # Transparency (Articles 13 and 50)
    ComplianceCheck(
        check_id="EU-003",
        title="System Transparency",
        category="transparency",
        article="Article 13",
        description="AI system must be designed to be sufficiently transparent for users to interpret and use outputs appropriately",
    ),
    ComplianceCheck(
        check_id="EU-004",
        title="User Notification",
        category="transparency",
        article="Article 50(1)",
        description="Users must be informed they are interacting with an AI system",
    ),
    ComplianceCheck(
        check_id="EU-005",
        title="AI-Generated Content Labeling",
        category="transparency",
        article="Article 50(2)",
        description="AI-generated content must be machine-readable as artificially generated",
        remediation="Add watermarks, metadata tags, or labels indicating AI-generated content",
    ),
    # Human Oversight (Article 14)
    ComplianceCheck(
        check_id="EU-006",
        title="Human Oversight Mechanism",
        category="human_oversight",
        article="Article 14",
        description="High-risk AI must allow effective human oversight including ability to override or interrupt",
        remediation="Implement human-in-the-loop review for critical AI decisions",
    ),
    ComplianceCheck(
        check_id="EU-007",
        title="Override Capability",
        category="human_oversight",
        article="Article 14(4)(e)",
        description="Must have ability to override or interrupt AI system at any time",
        remediation="Add kill switch and manual override controls",
    ),
    # Robustness & Security (Article 15)
    ComplianceCheck(
        check_id="EU-008",
        title="Input Data Validation",
        category="robustness",
        article="Article 15",
        description="AI system must be robust against errors, faults, and inconsistencies in input data",
        remediation="Implement input validation, sanitization, and guardrails",
    ),
    ComplianceCheck(
        check_id="EU-009",
        title="Adversarial Attack Resilience",
        category="robustness",
        article="Article 15",
        description="System must be resilient against attempts by unauthorized third parties to alter use or performance",
        remediation="Implement adversarial robustness testing, prompt injection protection",
    ),
    ComplianceCheck(
        check_id="EU-010",
        title="Model Integrity Verification",
        category="robustness",
        article="Article 15",
        description="Ensure AI model integrity and prevent unauthorized modifications",
        remediation="Use model hashing, signatures, and verified supply chains (SafeTensors)",
    ),
    # Governance & Documentation
    ComplianceCheck(
        check_id="EU-011",
        title="Technical Documentation",
        category="governance",
        article="Article 11",
        description="Maintain comprehensive technical documentation of the AI system",
        remediation="Generate and maintain AI-BOM, model cards, and system documentation",
    ),
    ComplianceCheck(
        check_id="EU-012",
        title="Risk Management System",
        category="governance",
        article="Article 9",
        description="Establish and implement a risk management system for the AI",
        remediation="Keep a risk register and review it at every release",
    ),
    ComplianceCheck(
        check_id="EU-013",
        title="Data Governance",
        category="governance",
        article="Article 10",
        description="Training data must be relevant, representative, and free of errors",
        remediation="Implement data validation, bias detection, and dataset documentation",
    ),
    ComplianceCheck(
        check_id="EU-014",
        title="Logging & Audit Trail",
        category="governance",
        article="Article 12",
        description="AI system must allow automatic recording of events (logs) throughout lifecycle",
        remediation="Implement comprehensive logging for all AI interactions and decisions",
    ),
    ComplianceCheck(
        check_id="EU-015",
        title="Post-Market Monitoring",
        category="governance",
        article="Article 72",
        description="Establish post-market monitoring system for AI system in operation",
        remediation="Define what is monitored in production and who reviews it",
    ),
]


# check -> (file suffixes, words that hint the topic was considered)
SIGNALS: dict[str, tuple[set[str], str]] = {
    "EU-005": (
        {".py", ".yaml", ".yml", ".json"},
        r"watermark\w*|ai[-_ ]generated|c2pa|synthid",
    ),
    "EU-006": (
        {".py"},
        r"human_in_the_loop|human_review\w*|human_approval|require_approval|interrupt_before",
    ),
    "EU-007": ({".py"}, r"kill_switch|emergency_stop|manual_override"),
    "EU-008": (
        {".py"},
        r"(?:validate|sanitize)_\w*(?:input|prompt|message|request)\w*|input_guard\w*",
    ),
    "EU-009": (
        {".py"},
        r"prompt_injection\w*|adversarial\w*|nemoguardrails|llm_guard|jailbreak\w*",
    ),
    "EU-010": ({".py"}, r"sha256|checksum|safetensors|verify_signature"),
    "EU-012": ({".md"}, r"risk (?:register|assessment|management)"),
    "EU-013": (
        {".py", ".md"},
        r"data card|datasheet|bias (?:test|audit|evaluation)\w*",
    ),
    "EU-014": ({".py"}, r"audit_log\w*|log(?:ger|ging)\.(?:info|warning|error)"),
}
DOCUMENTATION = {"MODEL_CARD.md", "DATA_CARD.md", "SYSTEM_DESIGN.md", "README.md"}


def run_compliance_check(
    target: str,
    project_name: str | None = None,
) -> ComplianceReport:
    """Fill in the EU AI Act checklist with hints from a project's files.

    Args:
        target: Path to the project directory
        project_name: Optional project name

    Returns:
        ComplianceReport with one entry per item
    """
    path = Path(target)
    evidence = _find_signals(path)
    documents = sorted(name for name in DOCUMENTATION if (path / name).is_file())
    if documents:
        evidence["EU-011"] = ", ".join(documents)

    assessable = {*SIGNALS, "EU-011"}
    checks = []
    for template in COMPLIANCE_CHECKS:
        status = MANUAL
        if template.check_id in assessable:
            status = SIGNAL if template.check_id in evidence else NO_SIGNAL
        checks.append(
            replace(
                template, status=status, evidence=evidence.get(template.check_id, "")
            )
        )
    return ComplianceReport(
        project_name=project_name or path.resolve().name,
        project_path=str(path),
        checks=checks,
    )


def _find_signals(path: Path) -> dict[str, str]:
    """First "file:line: match" found for each item."""
    evidence: dict[str, str] = {}
    suffixes = set().union(*(s for s, _ in SIGNALS.values()))
    for file_path, relative_path in iter_files(path, suffixes):
        content = read_text(file_path) or ""
        for check_id, (wanted, pattern) in SIGNALS.items():
            if check_id in evidence or file_path.suffix.lower() not in wanted:
                continue
            match = re.search(rf"\b(?:{pattern})\b", content, re.IGNORECASE)
            if match:
                line = line_of(content, match.start())
                evidence[check_id] = f"{relative_path}:{line}: {match.group()}"
    return evidence
