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


"""File and directory scanner for AI projects."""

from __future__ import annotations

import re
from pathlib import Path

from aisentinel.scanner import Finding, Rule, ScanResult

# File extensions to scan
SCAN_EXTENSIONS = {
    ".py",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".env",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".go",
    ".rs",
    ".md",
    ".txt",
    ".cfg",
    ".ini",
    ".conf",
}

# Directories to skip
SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env",
    ".env",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
}

# Patterns for hardcoded secrets
SECRET_PATTERNS = [
    (r"(?:api[_-]?key|apikey)\s*[:=]\s*['\"]([^'\"]+)['\"]", "Hardcoded API key"),
    (
        r"(?:secret|token|password|passwd)\s*[:=]\s*['\"]([^'\"]+)['\"]",
        "Hardcoded secret",
    ),
    (
        r"(?:openai|anthropic|cohere|pinecone)[_-]?(?:api[_-]?key)\s*[:=]\s*['\"]([^'\"]+)['\"]",
        "LLM API key hardcoded",
    ),
    (r"sk-[a-zA-Z0-9]{48}", "OpenAI API key detected"),
    (r"sk-ant-[a-zA-Z0-9]{93}", "Anthropic API key detected"),
]

# Patterns for insecure AI configurations
INSECURE_AI_PATTERNS = [
    (r"(?:trust|verify)\s*[:=]\s*(?:False|0|false)", "Model verification disabled"),
    (r"(?:disable|skip)\s*(?:safety|guard|filter)", "Safety features disabled"),
    (
        r"(?:allow|enable)\s*(?:code|exec|eval)\s*(?:execution|run)",
        "Code execution enabled",
    ),
]


def scan_directory(path: Path, rules: list[Rule]) -> ScanResult:
    """Scan a directory for AI security issues.

    Args:
        path: Directory path to scan
        rules: List of applicable rules

    Returns:
        ScanResult with findings and file count
    """
    result = ScanResult(target=str(path))
    rule_ids = {r.id for r in rules}

    files_scanned = 0
    for file_path in _walk_directory(path):
        files_scanned += 1
        findings = _scan_file(file_path, rule_ids, path)
        result.findings.extend(findings)

    result.scanned_files = files_scanned
    return result


def _walk_directory(path: Path) -> list[Path]:
    """Walk directory and return all scannable files."""
    files = []
    for item in path.rglob("*"):
        if item.is_file():
            if item.suffix.lower() in SCAN_EXTENSIONS:
                if not any(skip in item.parts for skip in SKIP_DIRS):
                    files.append(item)
    return files


def _scan_file(file_path: Path, rule_ids: set[str], base_path: Path) -> list[Finding]:
    """Scan a single file for security issues."""
    findings: list[Finding] = []
    relative_path = str(file_path.relative_to(base_path))

    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, UnicodeDecodeError):
        return findings

    # Check for hardcoded secrets
    if "AISEC-011" in rule_ids:
        for pattern, desc in SECRET_PATTERNS:
            for match in re.finditer(pattern, content, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-011",
                        name="Hardcoded Secret",
                        severity="high",
                        message=f"{desc} found in {relative_path}",
                        location=relative_path,
                        remediation="Use environment variables or a secrets manager.",
                    )
                )

    # Check for insecure AI configurations
    if "AISEC-013" in rule_ids:
        for pattern, desc in INSECURE_AI_PATTERNS:
            for match in re.finditer(pattern, content, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-013",
                        name="Insecure AI Configuration",
                        severity="medium",
                        message=f"{desc} in {relative_path}",
                        location=relative_path,
                        remediation="Review AI configuration for security implications.",
                    )
                )

    # Check for prompt injection in string literals (basic)
    if "AISEC-001" in rule_ids:
        injection_indicators = [
            "ignore previous instructions",
            "you are now DAN",
            "system: override",
            "forget all rules",
        ]
        for indicator in injection_indicators:
            if indicator.lower() in content.lower():
                findings.append(
                    Finding(
                        rule_id="AISEC-001",
                        name="Prompt Injection Pattern in Code",
                        severity="critical",
                        message=f"Possible prompt injection template in {relative_path}",
                        location=relative_path,
                        owasp_ref="LLM01",
                        remediation="Review prompt templates for injection vulnerabilities.",
                    )
                )

    # Advanced rules (AISEC-020 to AISEC-027)
    findings.extend(_scan_advanced_rules(content, relative_path, rule_ids))

    return findings


# AISEC-020: Insecure RAG Pipeline patterns
RAG_INSECURE_PATTERNS = [
    (
        r"VectorStore.*(?:without|no)\s+(?:auth|filter|access)",
        "Unprotected vector store",
    ),
    (r"chunk_size\s*=\s*\d{5,}", "Oversized RAG chunks"),
    (r"similarity_top_k\s*=\s*\d{3,}", "Excessive retrieval"),
    (r"(?:un)?filtered.*(?:search|query)", "Unfiltered RAG query"),
]

# AISEC-022: Insecure Model Serving patterns
INSECURE_SERVING_PATTERNS = [
    (
        r"(?:load_model|from_pretrained)\s*\([^)]*trust_remote_code\s*=\s*True",
        "Trusted remote code in model loading",
    ),
    (r"(?:torch\.load|pickle\.load)\s*\([^)]*\)", "Unsafe model deserialization"),
]

# AISEC-024: Insecure Fine-tuning Config patterns
FINETUNE_INSECURE_PATTERNS = [
    (
        r"(?:learning_rate|lr)\s*[=:]\s*(?:0\.\d{2,}|[1-9])",
        "Potentially unstable learning rate",
    ),
    (
        r"(?:num_epochs|epochs)\s*[=:]\s*(?:1[0-9]{2,}|\d{3,})",
        "Excessive training epochs",
    ),
    (
        r"(?:private_key|api_key)\s*=.*(?:fine[-_]?tune|training)",
        "Credentials in fine-tuning config",
    ),
]

# AISEC-026: Cross-Tenant Data Leak patterns
TENANT_LEAK_PATTERNS = [
    (r"(?:tenant_id|user_id)\s*=.*(?:global|shared|all)", "Shared tenant context"),
    (
        r"(?:session|context)\s*=.*(?:pickle|marshal|eval)",
        "Unsafe session serialization",
    ),
    (
        r"(?:vectorstore|embeddings)\s*=.*(?:global|shared)",
        "Shared vector store across tenants",
    ),
]

# AISEC-027: Insecure Webhook Integration patterns
WEBHOOK_INSECURE_PATTERNS = [
    (
        r"(?:webhook|callback)\s*[:=]\s*['\"]http://(?!localhost)",
        "External webhook endpoint",
    ),
    (
        r"(?:requests?\.(?:post|get))\s*\([^)]*verify\s*=\s*False",
        "Webhook with SSL verification disabled",
    ),
]


def _scan_advanced_rules(content: str, relative_path: str, rule_ids: set) -> list:
    """Scan for advanced security rules (AISEC-020 to AISEC-027)."""
    findings = []

    # AISEC-020: Insecure RAG Pipeline
    if "AISEC-020" in rule_ids:
        for pattern, desc in RAG_INSECURE_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-020",
                        name="Insecure RAG Pipeline",
                        severity="high",
                        message=f"{desc} in {relative_path}",
                        location=relative_path,
                        remediation="Implement RAG security: input validation, output filtering, access controls.",
                    )
                )

    # AISEC-022: Insecure Model Serving
    if "AISEC-022" in rule_ids:
        for pattern, desc in INSECURE_SERVING_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-022",
                        name="Insecure Model Serving",
                        severity="high",
                        message=f"{desc} in {relative_path}",
                        location=relative_path,
                        remediation="Use safe model loading (safetensors), verify model integrity.",
                    )
                )

    # AISEC-024: Insecure Fine-tuning Config
    if "AISEC-024" in rule_ids:
        for pattern, desc in FINETUNE_INSECURE_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-024",
                        name="Insecure Fine-tuning Config",
                        severity="high",
                        message=f"{desc} in {relative_path}",
                        location=relative_path,
                        remediation="Review fine-tuning config: validate learning rates, secure training data paths.",
                    )
                )

    # AISEC-025: Missing Audit Logging (simplified check)
    if "AISEC-025" in rule_ids:
        if re.search(r"(?:FastAPI|Flask)\s*\(.*\)", content, re.IGNORECASE):
            if not re.search(
                r"(?:logging|audit|log)\s*\.\s*(?:info|warning|error|critical)",
                content,
                re.IGNORECASE,
            ):
                findings.append(
                    Finding(
                        rule_id="AISEC-025",
                        name="Missing Audit Logging",
                        severity="medium",
                        message=f"Web framework detected without audit logging in {relative_path}",
                        location=relative_path,
                        remediation="Add comprehensive audit logging for all AI interactions.",
                    )
                )

    # AISEC-026: Cross-Tenant Data Leak
    if "AISEC-026" in rule_ids:
        for pattern, desc in TENANT_LEAK_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-026",
                        name="Cross-Tenant Data Leak",
                        severity="critical",
                        message=f"{desc} in {relative_path}",
                        location=relative_path,
                        remediation="Implement tenant isolation. Use separate vector stores per tenant.",
                    )
                )

    # AISEC-027: Insecure Webhook Integration
    if "AISEC-027" in rule_ids:
        for pattern, desc in WEBHOOK_INSECURE_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-027",
                        name="Insecure Webhook Integration",
                        severity="high",
                        message=f"{desc} in {relative_path}",
                        location=relative_path,
                        remediation="Validate webhook URLs, enable SSL verification, use signed webhooks.",
                    )
                )

    return findings
