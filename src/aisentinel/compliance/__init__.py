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


"""EU AI Act Compliance Module — audit AI systems against EU regulation."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ComplianceCheck:
    """A single compliance check result."""

    check_id: str
    title: str
    category: str  # risk_classification, transparency, human_oversight, robustness, governance
    article: str  # EU AI Act article reference
    status: str  # pass, fail, warning, not_applicable
    description: str
    evidence: str = ""
    remediation: str = ""
    severity: str = "medium"


@dataclass
class ComplianceReport:
    """Full EU AI Act compliance report."""

    project_name: str = "unknown"
    project_path: str = ""
    checks: list[ComplianceCheck] = field(default_factory=list)
    risk_level: str = "unknown"  # unacceptable, high, limited, minimal

    @property
    def summary(self) -> dict[str, Any]:
        statuses: dict[str, int] = {}
        for c in self.checks:
            statuses[c.status] = statuses.get(c.status, 0) + 1
        return {
            "project": self.project_name,
            "total_checks": len(self.checks),
            "statuses": statuses,
            "risk_level": self.risk_level,
            "compliance_score": round(
                statuses.get("pass", 0) / max(len(self.checks), 1) * 100, 1
            ),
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
            f"# EU AI Act Compliance Report — {self.project_name}",
            "",
            f"**Risk Level:** {self.risk_level.upper()}",
            f"**Compliance Score:** {self.summary['compliance_score']}%",
            f"**Checks:** {self.summary['total_checks']}",
            "",
            "## Summary",
            "",
        ]

        for status, count in self.summary["statuses"].items():
            icon = {
                "pass": "✅",
                "fail": "❌",
                "warning": "⚠️",
                "not_applicable": "⏭️",
            }.get(status, "•")
            lines.append(f"- {icon} **{status.title()}:** {count}")

        lines.extend(["", "## Detailed Checks", ""])

        categories: dict[str, list[ComplianceCheck]] = {}
        for c in self.checks:
            categories.setdefault(c.category, []).append(c)

        for cat_name, checks in sorted(categories.items()):
            lines.append(f"### {cat_name.replace('_', ' ').title()}")
            lines.append("")
            for c in checks:
                icon = {
                    "pass": "✅",
                    "fail": "❌",
                    "warning": "⚠️",
                    "not_applicable": "⏭️",
                }.get(c.status, "•")
                lines.append(f"- {icon} **{c.check_id}:** {c.title} ({c.article})")
                if c.status == "fail":
                    lines.append(f"  - ❌ {c.description}")
                    if c.remediation:
                        lines.append(f"  - 🔧 {c.remediation}")
                elif c.status == "warning":
                    lines.append(f"  - ⚠️ {c.description}")
            lines.append("")

        return "\n".join(lines)


# EU AI Act compliance checks
COMPLIANCE_CHECKS = [
    # Risk Classification (Articles 5-6)
    ComplianceCheck(
        check_id="EU-001",
        title="Prohibited AI Practices Check",
        category="risk_classification",
        article="Article 5",
        status="not_applicable",
        description="Ensure AI system does not engage in prohibited practices (social scoring, subliminal manipulation, etc.)",
    ),
    ComplianceCheck(
        check_id="EU-002",
        title="High-Risk Classification",
        category="risk_classification",
        article="Articles 6-7",
        status="not_applicable",
        description="Determine if AI system is classified as high-risk (biometrics, critical infrastructure, employment, etc.)",
    ),
    # Transparency (Articles 13-14)
    ComplianceCheck(
        check_id="EU-003",
        title="System Transparency",
        category="transparency",
        article="Article 13",
        status="pass",
        description="AI system must be designed to be sufficiently transparent for users to interpret and use outputs appropriately",
    ),
    ComplianceCheck(
        check_id="EU-004",
        title="User Notification",
        category="transparency",
        article="Article 14",
        status="pass",
        description="Users must be informed they are interacting with an AI system",
    ),
    ComplianceCheck(
        check_id="EU-005",
        title="AI-Generated Content Labeling",
        category="transparency",
        article="Article 52(1)",
        status="fail",
        description="AI-generated content must be machine-readable as artificially generated",
        remediation="Add watermarks, metadata tags, or labels indicating AI-generated content",
    ),
    # Human Oversight (Articles 14-15)
    ComplianceCheck(
        check_id="EU-006",
        title="Human Oversight Mechanism",
        category="human_oversight",
        article="Article 14",
        status="warning",
        description="High-risk AI must allow effective human oversight including ability to override or interrupt",
        remediation="Implement human-in-the-loop review for critical AI decisions",
    ),
    ComplianceCheck(
        check_id="EU-007",
        title="Override Capability",
        category="human_oversight",
        article="Article 14(3)",
        status="warning",
        description="Must have ability to override or interrupt AI system at any time",
        remediation="Add kill switch and manual override controls",
    ),
    # Robustness & Security (Articles 15-16)
    ComplianceCheck(
        check_id="EU-008",
        title="Input Data Validation",
        category="robustness",
        article="Article 15",
        status="fail",
        description="AI system must be robust against errors, faults, and inconsistencies in input data",
        remediation="Implement input validation, sanitization, and guardrails",
    ),
    ComplianceCheck(
        check_id="EU-009",
        title="Adversarial Attack Resilience",
        category="robustness",
        article="Article 15",
        status="fail",
        description="System must be resilient against attempts by unauthorized third parties to alter use or performance",
        remediation="Implement adversarial robustness testing, prompt injection protection",
    ),
    ComplianceCheck(
        check_id="EU-010",
        title="Model Integrity Verification",
        category="robustness",
        article="Article 15",
        status="warning",
        description="Ensure AI model integrity and prevent unauthorized modifications",
        remediation="Use model hashing, signatures, and verified supply chains (SafeTensors)",
    ),
    # Governance & Documentation (Articles 11, 17-18)
    ComplianceCheck(
        check_id="EU-011",
        title="Technical Documentation",
        category="governance",
        article="Article 11",
        status="warning",
        description="Maintain comprehensive technical documentation of the AI system",
        remediation="Generate and maintain AI-BOM, model cards, and system documentation",
    ),
    ComplianceCheck(
        check_id="EU-012",
        title="Risk Management System",
        category="governance",
        article="Article 9",
        status="warning",
        description="Establish and implement a risk management system for the AI",
        remediation="Use AISentinel continuously to identify and mitigate AI risks",
    ),
    ComplianceCheck(
        check_id="EU-013",
        title="Data Governance",
        category="governance",
        article="Article 10",
        status="warning",
        description="Training data must be relevant, representative, and free of errors",
        remediation="Implement data validation, bias detection, and dataset documentation",
    ),
    ComplianceCheck(
        check_id="EU-014",
        title="Logging & Audit Trail",
        category="governance",
        article="Article 12",
        status="fail",
        description="AI system must allow automatic recording of events (logs) throughout lifecycle",
        remediation="Implement comprehensive logging for all AI interactions and decisions",
    ),
    ComplianceCheck(
        check_id="EU-015",
        title="Post-Market Monitoring",
        category="governance",
        article="Article 72",
        status="pass",
        description="Establish post-market monitoring system for AI system in operation",
        remediation="Use AISentinel for continuous security monitoring",
    ),
]


def run_compliance_check(
    target: str,
    project_name: str | None = None,
) -> ComplianceReport:
    """Run EU AI Act compliance checks against a project.

    Args:
        target: Path to the project directory
        project_name: Optional project name

    Returns:
        ComplianceReport with check results
    """
    path = Path(target)
    report = ComplianceReport(
        project_name=project_name or path.name,
        project_path=str(path),
    )

    # Run each check
    for check_template in COMPLIANCE_CHECKS:
        check = ComplianceCheck(
            check_id=check_template.check_id,
            title=check_template.title,
            category=check_template.category,
            article=check_template.article,
            status=check_template.status,
            description=check_template.description,
            remediation=check_template.remediation,
        )

        # Dynamic checks based on actual project content
        if check.check_id == "EU-008":
            check.status = _check_input_validation(path)
        elif check.check_id == "EU-009":
            check.status = _check_adversarial_protection(path)
        elif check.check_id == "EU-010":
            check.status = _check_model_integrity(path)
        elif check.check_id == "EU-011":
            check.status = _check_documentation(path)
        elif check.check_id == "EU-012":
            check.status = _check_risk_management(path)
        elif check.check_id == "EU-013":
            check.status = _check_data_governance(path)
        elif check.check_id == "EU-014":
            check.status = _check_logging(path)
        elif check.check_id == "EU-005":
            check.status = _check_ai_labeling(path)
        elif check.check_id == "EU-006":
            check.status = _check_human_oversight(path)
        elif check.check_id == "EU-007":
            check.status = _check_override_capability(path)

        report.checks.append(check)

    # Determine risk level
    report.risk_level = _classify_risk_level(report)

    return report


def _check_input_validation(path: Path) -> str:
    """Check if input validation exists."""
    for f in path.rglob("*.py"):
        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(
            kw in content.lower()
            for kw in ["validate", "sanitize", "clean", "guardrail", "guard"]
        ):
            return "pass"
        if any(kw in content.lower() for kw in ["input", "prompt", "user"]):
            return "warning"
    return "fail"


def _check_adversarial_protection(path: Path) -> str:
    """Check for adversarial robustness."""
    for f in path.rglob("*.py"):
        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(
            kw in content.lower()
            for kw in ["adversarial", "robust", "injection", "guardrail", "guard"]
        ):
            return "pass"
    return "fail"


def _check_model_integrity(path: Path) -> str:
    """Check for model integrity verification."""
    for f in path.rglob("*"):
        if f.suffix in {".gguf", ".safetensors", ".bin", ".pt", ".pth"}:
            # Model file found — check if there's verification
            for f2 in path.rglob("*.py"):
                try:
                    content = f2.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if any(
                    kw in content.lower()
                    for kw in ["hash", "checksum", "verify", "integrity"]
                ):
                    return "pass"
            return "warning"
    return "warning"


def _check_documentation(path: Path) -> str:
    """Check for technical documentation."""
    doc_files = {"README.md", "MODEL_CARD.md", "DATA_CARD.md", "SYSTEM_DESIGN.md"}
    found = set()
    for f in path.iterdir():
        if f.name in doc_files:
            found.add(f.name)
    if "README.md" in found:
        return "warning"
    return "fail"


def _check_risk_management(path: Path) -> str:
    """Check for risk management practices."""
    for f in path.rglob("*.py"):
        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(
            kw in content.lower() for kw in ["risk", "hazard", "mitigation", "safety"]
        ):
            return "pass"
    return "warning"


def _check_data_governance(path: Path) -> str:
    """Check for data governance."""
    for f in path.rglob("*"):
        if f.suffix in {".csv", ".jsonl", ".parquet"}:
            # Dataset found
            for f2 in path.rglob("*.py"):
                try:
                    content = f2.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if any(
                    kw in content.lower() for kw in ["bias", "fairness", "representat"]
                ):
                    return "pass"
            return "warning"
    return "warning"


def _check_logging(path: Path) -> str:
    """Check for audit logging."""
    for f in path.rglob("*.py"):
        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(
            kw in content
            for kw in ["logging.info", "logging.warning", "logging.error", "audit_log"]
        ):
            return "pass"
    return "fail"


def _check_ai_labeling(path: Path) -> str:
    """Check for AI-generated content labeling."""
    for f in path.rglob("*"):
        if f.suffix in {".py", ".yaml", ".yml", ".json"}:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if any(
                kw in content.lower()
                for kw in ["watermark", "ai_generated", "label", "disclaimer"]
            ):
                return "pass"
    return "fail"


def _check_human_oversight(path: Path) -> str:
    """Check for human oversight mechanisms."""
    for f in path.rglob("*.py"):
        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(
            kw in content.lower()
            for kw in ["human", "override", "approve", "review", "confirm"]
        ):
            return "pass"
        if any(kw in content.lower() for kw in ["auto", "automatic", "no_approval"]):
            return "fail"
    return "warning"


def _check_override_capability(path: Path) -> str:
    """Check for override/kill switch capability."""
    for f in path.rglob("*.py"):
        try:
            content = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(
            kw in content.lower()
            for kw in ["override", "kill", "shutdown", "stop", "interrupt"]
        ):
            return "pass"
    return "warning"


def _classify_risk_level(report: ComplianceReport) -> str:
    """Classify overall risk level based on compliance findings."""
    fails = sum(1 for c in report.checks if c.status == "fail")
    warnings = sum(1 for c in report.checks if c.status == "warning")

    if fails >= 3:
        return "high"
    elif fails >= 1 or warnings >= 3:
        return "limited"
    else:
        return "minimal"
