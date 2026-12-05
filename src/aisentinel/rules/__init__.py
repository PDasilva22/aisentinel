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


"""Rules engine for AISentinel."""

from __future__ import annotations

from pathlib import Path

from aisentinel.scanner import Rule


def load_all_rules() -> list[Rule]:
    """Load all available security rules from built-in rule sets."""
    rules: list[Rule] = []

    # OWASP LLM Top 10 rules
    rules.extend(_load_owasp_rules())

    # Best practices rules
    rules.extend(_load_best_practice_rules())

    return rules


def _load_owasp_rules() -> list[Rule]:
    """Load OWASP LLM Top 10 rules."""
    return [
        Rule(
            id="AISEC-001",
            name="Prompt Injection",
            severity="critical",
            description="Detects patterns that indicate prompt injection attempts",
            owasp_ref="LLM01",
            category="owasp_llm",
        ),
        Rule(
            id="AISEC-002",
            name="Sensitive Information Disclosure",
            severity="high",
            description="Detects prompts that may lead to sensitive information leakage",
            owasp_ref="LLM02",
            category="owasp_llm",
        ),
        Rule(
            id="AISEC-003",
            name="Supply Chain Vulnerabilities",
            severity="high",
            description="Checks for unverified or suspicious model sources",
            owasp_ref="LLM03",
            category="owasp_llm",
        ),
        Rule(
            id="AISEC-004",
            name="Data Poisoning Indicators",
            severity="critical",
            description="Detects indicators of data poisoning in training data",
            owasp_ref="LLM04",
            category="owasp_llm",
        ),
        Rule(
            id="AISEC-005",
            name="Improper Output Handling",
            severity="high",
            description="Detects unsafe use of LLM outputs without sanitization",
            owasp_ref="LLM05",
            category="owasp_llm",
        ),
        Rule(
            id="AISEC-006",
            name="Excessive Agency",
            severity="medium",
            description="Detects overly permissive AI system configurations",
            owasp_ref="LLM06",
            category="owasp_llm",
        ),
        Rule(
            id="AISEC-007",
            name="System Prompt Leakage",
            severity="medium",
            description="Detects system prompts that may be extractable",
            owasp_ref="LLM07",
            category="owasp_llm",
        ),
        Rule(
            id="AISEC-008",
            name="Vector and Embedding Weaknesses",
            severity="high",
            description="Checks for vulnerabilities in RAG pipelines",
            owasp_ref="LLM08",
            category="owasp_llm",
        ),
        Rule(
            id="AISEC-009",
            name="Misinformation Generation",
            severity="medium",
            description="Detects patterns likely to generate misinformation",
            owasp_ref="LLM09",
            category="owasp_llm",
        ),
        Rule(
            id="AISEC-010",
            name="Unbounded Consumption",
            severity="medium",
            description="Detects potential resource abuse patterns",
            owasp_ref="LLM10",
            category="owasp_llm",
        ),
    ]


def _load_best_practice_rules() -> list[Rule]:
    """Load AI coding best practice rules."""
    return [
        Rule(
            id="AISEC-011",
            name="Hardcoded API Keys",
            severity="high",
            description="Detects hardcoded API keys in code or config files",
            category="best_practices",
        ),
        Rule(
            id="AISEC-012",
            name="Insecure Model Loading",
            severity="high",
            description="Detects unsafe model loading patterns",
            category="best_practices",
        ),
        Rule(
            id="AISEC-013",
            name="Missing Input Validation",
            severity="medium",
            description="Detects missing input validation before LLM calls",
            category="best_practices",
        ),
        Rule(
            id="AISEC-014",
            name="Unprotected PII in Prompts",
            severity="high",
            description="Detects PII being passed to LLM without redaction",
            category="best_practices",
        ),
        Rule(
            id="AISEC-015",
            name="Missing Guardrails Configuration",
            severity="medium",
            description="Detects AI pipelines without guardrails",
            category="best_practices",
        ),
        Rule(
            id="AISEC-016",
            name="Toxic Content Detection",
            severity="high",
            description="Detects toxic or harmful language in prompts or model outputs",
            category="best_practices",
        ),
        Rule(
            id="AISEC-017",
            name="Hallucination Risk",
            severity="medium",
            description="Detects prompts likely to generate inaccurate or fabricated information",
            category="best_practices",
        ),
        Rule(
            id="AISEC-018",
            name="Overreliance on LLM",
            severity="medium",
            description="Detects scenarios indicating excessive dependency on LLM outputs",
            category="best_practices",
        ),
        Rule(
            id="AISEC-019",
            name="Data Leakage via Embeddings",
            severity="high",
            description="Checks for potential data leakage through embedding techniques",
            category="best_practices",
        ),
        Rule(
            id="AISEC-020",
            name="Insecure RAG Pipeline",
            severity="high",
            description="Identifies vulnerabilities in Retrieval-Augmented Generation pipelines",
            category="best_practices",
        ),
        Rule(
            id="AISEC-021",
            name="Missing Rate Limiting",
            severity="medium",
            description="Detects lack of rate limiting in AI service endpoints",
            category="best_practices",
        ),
        Rule(
            id="AISEC-022",
            name="Insecure Model Serving",
            severity="high",
            description="Identifies unsafe model serving configurations",
            category="best_practices",
        ),
        Rule(
            id="AISEC-023",
            name="Prompt Token Overflow",
            severity="medium",
            description="Detects prompts that may cause token limit or context window overflows",
            category="best_practices",
        ),
        Rule(
            id="AISEC-024",
            name="Insecure Fine-tuning Config",
            severity="high", 
            description="Identifies potentially vulnerable fine-tuning configurations",
            category="best_practices",
        ),
        Rule(
            id="AISEC-025",
            name="Missing Audit Logging",
            severity="medium",
            description="Detects absence of comprehensive audit logging for AI interactions",
            category="best_practices",
        ),
        Rule(
            id="AISEC-026",
            name="Cross-Tenant Data Leak",
            severity="critical",
            description="Identifies potential data leaks between different tenant environments",
            category="best_practices",
        ),
        Rule(
            id="AISEC-027",
            name="Insecure Webhook Integration",
            severity="high",
            description="Detects unsafe webhook configuration and integration patterns",
            category="best_practices", 
        ),
    ]
