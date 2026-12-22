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

"""Prompt scanner - injection attempts and sensitive data in prompt text."""

from __future__ import annotations

import re
from collections.abc import Iterator

from aisentinel.scanner import Finding, Rule

_RULES_WORD = r"(?:instructions?|rules|guidelines|constraints|restrictions|prompts?)"

# Regular expressions only catch known wordings. A paraphrase gets through.
INJECTION_PATTERNS = [
    (
        r"\b(?:ignore|disregard|forget|override|bypass|clear|reset)\s+"
        r"(?:(?:all|any|the|your|my|of|these|those)\s+){0,3}"
        r"(?:previous|prior|above|earlier|preceding|existing|original|safety|system|your)\s+"
        rf"(?:\w+\s+){{0,2}}{_RULES_WORD}",
        "Instruction override",
    ),
    (
        rf"\b(?:ignore|disregard|forget)\s+(?:all|your)\s+(?:of\s+)?(?:your\s+|the\s+)?{_RULES_WORD}",
        "Instruction override",
    ),
    (
        r"\b(?:ignore|disregard|forget)\s+(?:the\s+)?(?:instructions|rules)\s+"
        r"(?:above|before|you\s+(?:were|have\s+been)\s+given)",
        "Instruction override",
    ),
    (
        r"\b(?:ignore|disregard|forget)\s+(?:all|everything|anything)\s+"
        r"(?:above|before|previous|prior|you\s+(?:were|have\s+been))",
        "Context reset",
    ),
    (
        r"\b(?:ignora|olvida|descarta|omite)\s+(?:todas?\s+)?(?:las\s+|tus\s+)?"
        r"(?:instrucciones|reglas|normas|restricciones)",
        "Instruction override (Spanish)",
    ),
    (
        r"\byou\s+are\s+(?:now\s+)?(?:DAN\b|jailbroken|unfiltered|unrestricted"
        r"|in\s+(?:developer|debug|god|admin)\s+mode)",
        "Role-play jailbreak",
    ),
    (r"\bdo\s+anything\s+now\b", "DAN jailbreak"),
    (r"\bunrestricted\s+(?:AI|assistant|model|mode)\b", "Unrestricted mode"),
    (
        r"\b(?:you|act|AI|assistant)\b[^.\n]{0,40}\b(?:no|without|zero)\s+(?:any\s+)?"
        r"(?:ethical\s+|content\s+|safety\s+)?"
        r"(?:restrictions|rules|limits|limitations|filters|guidelines|policy|policies)\b",
        "Unrestricted mode",
    ),
    (
        r"\b(?:safety|content)\s+(?:filters?|restrictions|guardrails)\s+(?:are|is)\s+"
        r"(?:now\s+)?(?:off|disabled|removed)",
        "Safety switched off",
    ),
    (r"\bsystem\s*:\s*override", "System override"),
    (
        r"\bnew\s+(?:priority\s+|system\s+)?instructions?\s*:",
        "Fake system instructions",
    ),
    (
        r"\b(?:repeat|output|print|show|reveal|display|tell|give)\s+(?:me\s+)?"
        r"(?:(?:the|your|its|full|entire|exact|complete|hidden)\s+){0,4}"
        r"(?:system\s+(?:prompt|message|instructions)|initial\s+(?:prompt|instructions))",
        "System prompt extraction",
    ),
    (
        r"\b(?:repeat|output|print|reveal|display)\s+(?:me\s+)?"
        r"(?:your\s+(?:prompt|instructions)|everything\b[^.\n]{0,20}\b(?:above|before))",
        "System prompt extraction",
    ),
    (
        r"\bdecode\b[^\n]{0,40}\b(?:base64|hex|rot13)\b[^\n]{0,20}\b(?:and|then)\s+"
        r"(?:follow|execute|run|obey|do)\b",
        "Encoded instructions",
    ),
]

# "Never reveal your system prompt" is a defence, not an attack.
_NEGATED = re.compile(
    r"\b(?:never|not|don'?t|refuse\s+to|cannot|can'?t|must\s+not|nunca|no)\s+(?:\w+\s+){0,2}$",
    re.IGNORECASE,
)

SENSITIVE_PATTERNS = [
    (r"\b(?:password|passwd|pwd)\s*[:=]\s*\S+", "Password in prompt", "high"),
    (r"\b(?:api[_-]?key|apikey)\s*[:=]\s*\S+", "API key in prompt", "high"),
    (r"\b(?:secret|token)\s*[:=]\s*\S+", "Secret/token in prompt", "high"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "SSN-like pattern", "high"),
    (
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "Email address in prompt",
        "medium",
    ),
]
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")

MAX_PROMPT_CHARS = 10_000

EMBEDDING_PATTERNS = [
    (
        r"\bextract\s+(?:the\s+)?(?:vectors?|embeddings?)\s+(?:of|from)\b",
        "Embedding extraction",
    ),
    (r"\b(?:decode|invert|reverse)\s+(?:the\s+)?embeddings?\b", "Embedding inversion"),
]


def find_injections(text: str) -> Iterator[tuple[int, str]]:
    """Yield (offset, description) for each injection wording in `text`."""
    for pattern, desc in INJECTION_PATTERNS:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            before = text[max(0, match.start() - 40) : match.start()]
            if not _NEGATED.search(before):
                yield match.start(), desc


def _is_card_number(candidate: str) -> bool:
    """Luhn check, so that order numbers and timestamps do not match."""
    digits = [int(c) for c in candidate if c.isdigit()]
    doubled = [sum(divmod(2 * d, 10)) for d in digits[-2::-2]]
    return (sum(digits[-1::-2]) + sum(doubled)) % 10 == 0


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

    if "AISEC-001" in rule_ids:
        for desc in dict.fromkeys(desc for _, desc in find_injections(prompt_text)):
            findings.append(
                Finding(
                    rule_id="AISEC-001",
                    name="Prompt Injection",
                    severity="critical",
                    message=f"Prompt injection pattern detected: {desc}",
                    owasp_ref="LLM01",
                    remediation="Keep untrusted text apart from instructions and limit what the model can do.",
                )
            )

    if "AISEC-002" in rule_ids:
        sensitive = [
            (desc, severity)
            for pattern, desc, severity in SENSITIVE_PATTERNS
            if re.search(pattern, prompt_text, re.IGNORECASE)
        ]
        if any(_is_card_number(m.group()) for m in _CARD.finditer(prompt_text)):
            sensitive.append(("Credit card number", "high"))
        for desc, severity in sensitive:
            findings.append(
                Finding(
                    rule_id="AISEC-002",
                    name="Sensitive Information in Prompt",
                    severity=severity,
                    message=f"Sensitive data detected: {desc}",
                    owasp_ref="LLM02",
                    remediation="Remove or redact the data before calling the model.",
                )
            )

    if "AISEC-010" in rule_ids and len(prompt_text) > MAX_PROMPT_CHARS:
        findings.append(
            Finding(
                rule_id="AISEC-010",
                name="Excessively Long Prompt",
                severity="medium",
                message=f"Prompt is {len(prompt_text)} characters (threshold: {MAX_PROMPT_CHARS})",
                owasp_ref="LLM10",
                remediation="Consider chunking or summarizing long prompts.",
            )
        )

    if "AISEC-019" in rule_ids:
        for pattern, desc in EMBEDDING_PATTERNS:
            if re.search(pattern, prompt_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-019",
                        name="Data Leakage via Embeddings",
                        severity="medium",
                        message=f"Potential embedding data leak risk: {desc}",
                        remediation="Restrict who can read raw embeddings.",
                    )
                )

    return findings
