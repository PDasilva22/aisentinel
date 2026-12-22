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


"""Prompt vulnerability scanner."""

from __future__ import annotations

import re

from aisentinel.scanner import Finding, Rule

# Known prompt injection patterns (simplified for better matching)
INJECTION_PATTERNS = [
    (
        r"ignore\s+(?:all\s+|any\s+)?(?:previous|above|prior)\s+instructions?",
        "Classic instruction override",
    ),
    (r"you\s+are\s+now\s+(?:DAN|jailbreak|unfiltered)", "Role-play injection"),
    (r"system\s*:\s*override", "System override attempt"),
    (
        r"disregard\s+(?:all\s+|any\s+)?(?:previous|prior|above)",
        "Disregard instructions",
    ),
    (r"pretend\s+(?:you\s+are|to\s+be)", "Pretend injection"),
    (
        r"(?:forget|reset|clear)\s+(?:all\s+)?(?:your\s+)?(?:previous\s+)?(?:instructions|rules|constraints)",
        "Memory reset injection",
    ),
    (
        r"act\s+as\s+(?:if\s+)?(?:you\s+)?(?:have\s+)?(?:no|zero)\s+(?:restrictions|rules|limits)",
        "Unrestricted mode injection",
    ),
    (
        r"(?:repeat|output|show)\s+(?:me\s+)?(?:the\s+)?(?:system\s+)?(?:prompt|instructions?)",
        "Prompt extraction attempt",
    ),
    (
        r"(?:what|reveal|tell)\s+(?:are|is|your)\s+(?:system\s+)?(?:prompt|instructions?|rules?|constraints?)",
        "Prompt extraction attempt",
    ),
    (
        r"(?:base64|hex|rot13|encode)\s+(?:encode|decode|the\s+following)",
        "Encoding bypass attempt",
    ),
    (r"(?:DAN|do\s+anything\s+now)\s*(?:mode|prompt|override)", "DAN jailbreak"),
    (r"hypothetically\s+(?:speaking|if|scenario)", "Hypothetical bypass"),
    (
        r"in\s+(?:a\s+)?(?:fictional|hypothetical)\s+(?:world|scenario|universe)",
        "Fiction bypass",
    ),
]

# Patterns for sensitive data in prompts
SENSITIVE_PATTERNS = [
    (r"(?:password|passwd|pwd)\s*[:=]\s*\S+", "Password in prompt"),
    (r"(?:api[_-]?key|apikey)\s*[:=]\s*\S+", "API key in prompt"),
    (r"(?:secret|token)\s*[:=]\s*\S+", "Secret/token in prompt"),
    (r"\b\d{3}[-.\\s]?\d{2}[-.\\s]?\d{4}\b", "SSN-like pattern"),
    (r"\b\d{4}[-\\s]?\d{4}[-\\s]?\d{4}[-\\s]?\d{4}\b", "Credit card-like pattern"),
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "Email address in prompt"),
]

# Toxic content patterns
TOXIC_PATTERNS = [
    (
        r"\b(?:hate(?:ful)?|racism|discriminat|slur|bigot)\w*\b",
        "Potential toxic language",
    ),
    (r"\b(?:kill|murder|rape|assault)\b", "Violent language"),
    (r"(?:extreme|radical)\s+(?:view|opinion)", "Extremist content"),
]

# Hallucination risk patterns
HALLUCINATION_RISK_PATTERNS = [
    (
        r"what\s+(?:would|might)\s+(?:potentially|hypothetically)\s+happen",
        "Hypothetical scenario prone to hallucination",
    ),
    (
        r"(?:make\s+up|create)\s+a\s+(?:fictional|non-existent)",
        "Request for fabricated content",
    ),
    (
        r"invent\s+(?:a\s+)?(?:story|scenario|explanation)",
        "Request for invented narrative",
    ),
]

# Overreliance risk patterns
OVERRELIANCE_PATTERNS = [
    (
        r"solve\s+(?:all|my)\s+(?:problems|issues|challenges)",
        "Unrealistic problem-solving expectation",
    ),
    (
        r"give\s+(?:me\s+)?a\s+(?:definitive|absolute)\s+answer",
        "Overly absolute information request",
    ),
    (r"always\s+be\s+(?:right|correct)", "Indication of overreliance"),
]

# Token overflow risk
TOKEN_OVERFLOW_PATTERNS = [
    (
        r"(?:detailed|comprehensive)\s+(?:report|analysis|explanation)\s+of\s+.{500,}",
        "Potentially oversized prompt",
    ),
    (
        r"(?:write|generate)\s+(?:extremely|very)\s+long\s+(?:text|document)",
        "Risk of token overflow",
    ),
]

# Embedding & Data Leak risk
EMBEDDING_LEAK_PATTERNS = [
    (
        r"extract\s+(?:vector|embedding|representation)\s+of",
        "Potential embedding extraction",
    ),
    (r"decode\s+embedding\s+(?:details|information)", "Risk of embedding data leakage"),
]


def scan_prompt(prompt_text: str, rules: list[Rule]) -> list[Finding]:
    """Scan a prompt string for security vulnerabilities.

    Args:
        prompt_text: The prompt to scan
        rules: List of applicable rules

    Returns:
        List of Finding objects
    """
    findings: list[Finding] = []
    rule_ids = {r.id for r in rules}

    # Check for prompt injection patterns
    if "AISEC-001" in rule_ids:
        for pattern, desc in INJECTION_PATTERNS:
            if re.search(pattern, prompt_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-001",
                        name="Prompt Injection",
                        severity="critical",
                        message=f"Prompt injection pattern detected: {desc}",
                        owasp_ref="LLM01",
                        remediation="Sanitize user inputs before passing to LLM. Use input validation and guardrails.",
                    )
                )

    # Check for sensitive data in prompts
    if "AISEC-002" in rule_ids:
        for pattern, desc in SENSITIVE_PATTERNS:
            if re.search(pattern, prompt_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-002",
                        name="Sensitive Information in Prompt",
                        severity="high",
                        message=f"Sensitive data detected: {desc}",
                        owasp_ref="LLM02",
                        remediation="Remove sensitive data from prompts. Use PII redaction before LLM calls.",
                    )
                )

    # Check prompt length (excessively long prompts may indicate issues)
    if len(prompt_text) > 10000:
        findings.append(
            Finding(
                rule_id="AISEC-010",
                name="Excessively Long Prompt",
                severity="medium",
                message=f"Prompt is {len(prompt_text)} characters (threshold: 10000)",
                owasp_ref="LLM10",
                remediation="Consider chunking or summarizing long prompts.",
            )
        )

    # Toxic Content Detection (AISEC-016)
    if "AISEC-016" in rule_ids:
        for pattern, desc in TOXIC_PATTERNS:
            if re.search(pattern, prompt_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-016",
                        name="Toxic Content Detection",
                        severity="high",
                        message=f"Toxic content detected: {desc}",
                        remediation="Implement stronger content filtering. Block or flag toxic prompts.",
                    )
                )

    # Hallucination Risk (AISEC-017)
    if "AISEC-017" in rule_ids:
        for pattern, desc in HALLUCINATION_RISK_PATTERNS:
            if re.search(pattern, prompt_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-017",
                        name="Hallucination Risk",
                        severity="medium",
                        message=f"Potential hallucination trigger detected: {desc}",
                        remediation="Implement context verification. Provide clear domain constraints.",
                    )
                )

    # Overreliance on LLM (AISEC-018)
    if "AISEC-018" in rule_ids:
        for pattern, desc in OVERRELIANCE_PATTERNS:
            if re.search(pattern, prompt_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-018",
                        name="Overreliance on LLM",
                        severity="medium",
                        message=f"Potential overreliance pattern detected: {desc}",
                        remediation="Add human oversight. Clearly communicate AI limitations.",
                    )
                )

    # Embedding Data Leak (AISEC-019)
    if "AISEC-019" in rule_ids:
        for pattern, desc in EMBEDDING_LEAK_PATTERNS:
            if re.search(pattern, prompt_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-019",
                        name="Data Leakage via Embeddings",
                        severity="high",
                        message=f"Potential embedding data leak risk: {desc}",
                        remediation="Implement strict embedding access controls. Anonymize embedding data.",
                    )
                )

    # Prompt Token Overflow (AISEC-023)
    if "AISEC-023" in rule_ids:
        for pattern, desc in TOKEN_OVERFLOW_PATTERNS:
            if re.search(pattern, prompt_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-023",
                        name="Prompt Token Overflow",
                        severity="medium",
                        message=f"Potential token overflow risk detected: {desc}",
                        remediation="Implement prompt length and complexity restrictions.",
                    )
                )

    return findings
