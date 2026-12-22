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


"""AI pipeline configuration scanner."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from aisentinel.scanner import Finding, Rule

# Known insecure patterns in AI pipelines
INSECURE_PATTERNS = [
    # LangChain patterns
    (r"temperature\s*=\s*(?:0\.\d+|[1-9]\d*)", "High temperature setting", "medium"),
    (r"max_tokens\s*=\s*\d{4,}", "Excessively high max_tokens", "low"),
    (
        r"(?:openai|anthropic|cohere)\.api_key\s*=\s*['\"]",
        "Hardcoded API key in code",
        "high",
    ),
    (r"trust\s*=\s*True", "Trust mode enabled", "high"),
    (r"verify\s*=\s*False", "Model verification disabled", "high"),
    (r"(?:disable|skip)_safety", "Safety features disabled", "critical"),
    (r"allow_(?:code|exec)_execution", "Code execution enabled", "critical"),
    (r"(?:dangerous|unsafe)_mode", "Dangerous mode enabled", "critical"),
    # RAG patterns
    (r"chunk_size\s*=\s*\d{5,}", "Very large chunk size", "low"),
    (r"similarity_top_k\s*=\s*\d{3,}", "High top_k may cause noise", "low"),
    (r"(?:no|False)\s*(?:filter|safety)", "Safety filter disabled", "high"),
]

# Configuration file patterns
CONFIG_PATTERNS = {
    "langchain": ["langchain", "LLMChain", "AgentExecutor", "ConversationChain"],
    "llamaindex": ["llama_index", "GPTVectorStoreIndex", "QueryEngine"],
    "haystack": ["haystack", "Pipeline", "DocumentStore"],
    "semantic_kernel": ["semantic_kernel", "Kernel", "SKFunction"],
}


def scan_pipeline(
    project_path: Path,
    rules: list[Rule],
) -> list[Finding]:
    """Scan AI pipeline configurations for security issues.

    Args:
        project_path: Path to the project root
        rules: List of applicable rules

    Returns:
        List of findings
    """
    findings: list[Finding] = []
    rule_ids = {r.id for r in rules}

    if "AISEC-013" not in rule_ids and "AISEC-011" not in rule_ids:
        return findings

    # Scan Python files for insecure patterns
    for file_path in project_path.rglob("*.py"):
        if "node_modules" in file_path.parts or ".venv" in file_path.parts:
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        relative_path = str(file_path.relative_to(project_path))
        findings.extend(_scan_content(content, relative_path, rule_ids))

    # Scan YAML config files
    for file_path in project_path.rglob("*.{yaml,yml}"):
        if "node_modules" in file_path.parts or ".venv" in file_path.parts:
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        relative_path = str(file_path.relative_to(project_path))
        findings.extend(_scan_yaml_config(content, relative_path, rule_ids))

    return findings


def _scan_content(content: str, file_path: str, rule_ids: set[str]) -> list[Finding]:
    """Scan file content for insecure patterns."""
    findings = []

    for pattern, desc, severity in INSECURE_PATTERNS:
        if re.search(pattern, content, re.IGNORECASE):
            rule_id = (
                "AISEC-011"
                if "key" in desc.lower() or "api" in desc.lower()
                else "AISEC-013"
            )
            if rule_id in rule_ids:
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        name=desc,
                        severity=severity,
                        message=f"{desc} in {file_path}",
                        location=file_path,
                        remediation=f"Review and fix: {desc}",
                    )
                )

    return findings


def _scan_yaml_config(
    content: str, file_path: str, rule_ids: set[str]
) -> list[Finding]:
    """Scan YAML configuration for insecure settings."""
    findings = []

    try:
        config = yaml.safe_load(content)
        if not isinstance(config, dict):
            return findings

        # Check for insecure settings in YAML
        insecure_keys = [
            (
                "temperature",
                lambda v: isinstance(v, (int, float)) and v > 0.7,
                "High temperature",
                "medium",
            ),
            (
                "max_tokens",
                lambda v: isinstance(v, int) and v > 4096,
                "High max_tokens",
                "low",
            ),
            ("trust", lambda v: v is True, "Trust mode enabled", "high"),
            ("verify", lambda v: v is False, "Verification disabled", "high"),
            ("safety", lambda v: v is False, "Safety disabled", "critical"),
        ]

        for key, check_fn, desc, severity in insecure_keys:
            if key in config and check_fn(config[key]):
                if "AISEC-013" in rule_ids:
                    findings.append(
                        Finding(
                            rule_id="AISEC-013",
                            name=desc,
                            severity=severity,
                            message=f"{desc} in {file_path}",
                            location=file_path,
                            remediation=f"Review {key} setting in configuration",
                        )
                    )

    except yaml.YAMLError:
        pass

    return findings
