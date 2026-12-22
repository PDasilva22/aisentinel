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

"""Pipeline scanner - insecure settings in LLM application code and config."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

import yaml

from aisentinel.scanner import Finding, Rule
from aisentinel.scanner._files import (
    imports_ai_library,
    is_ai_config,
    is_python,
    iter_files,
    line_of,
    read_text,
)

# (pattern, description, severity, only in files that import an AI library)
INSECURE_PATTERNS = [
    (
        r"\b(?:disable|skip)_safety\w*\s*=\s*True",
        "Safety features disabled",
        "critical",
        False,
    ),
    (r"\bsafety_checker\s*=\s*None", "Safety checker removed", "high", True),
    (r"\bBLOCK_NONE\b", "Provider safety filter set to BLOCK_NONE", "high", True),
    (
        r"\ballow_(?:dangerous_code|code_execution|exec_execution)\s*=\s*True",
        "Model-written code execution enabled",
        "critical",
        False,
    ),
    (
        r"\ballow_dangerous_(?:requests|tools)\s*=\s*True",
        "Dangerous agent tools enabled",
        "high",
        False,
    ),
    (
        r"\b(?:dangerous|unsafe)_mode\s*=\s*True",
        "Dangerous mode enabled",
        "critical",
        True,
    ),
    (
        r"\btemperature\s*=\s*(?:0\.(?:7[1-9]|[89])\d*|[1-9])",
        "High temperature setting",
        "low",
        True,
    ),
]


def _above(limit: float) -> Callable[[object], bool]:
    return lambda v: isinstance(v, int | float) and v is not True and v > limit


def _is_true(value: object) -> bool:
    return value is True


def _is_false(value: object) -> bool:
    return value is False


# key -> (check, description, severity)
CONFIG_CHECKS: dict[str, tuple[Callable[[object], bool], str, str]] = {
    "temperature": (_above(0.7), "High temperature", "low"),
    "safety": (_is_false, "Safety disabled", "critical"),
    "safety_checker": (_is_false, "Safety checker disabled", "high"),
    "content_filter": (_is_false, "Content filter disabled", "high"),
    "guardrails": (_is_false, "Guardrails disabled", "high"),
    "moderation": (_is_false, "Moderation disabled", "high"),
    "input_validation": (_is_false, "Input validation disabled", "high"),
    "output_filtering": (_is_false, "Output filtering disabled", "high"),
    "auto_approve": (_is_true, "Agent actions approved automatically", "medium"),
    "disable_safety": (_is_true, "Safety disabled", "critical"),
    "trust_remote_code": (_is_true, "Remote model code trusted", "high"),
    "allow_dangerous_code": (_is_true, "Code execution enabled", "critical"),
    "allow_code_execution": (_is_true, "Code execution enabled", "critical"),
}


# `rails: {input: {enabled: false}}`: sections where "enabled" is about safety
_SAFETY_SECTIONS = {"rails", "guardrails", "safety", "moderation", "content_filter"}
_SAFETY_SECTIONS |= {"input_validation", "output_filtering"}


def scan_pipeline(
    project_path: Path, rules: list[Rule], exclude: Iterable[str] = ()
) -> list[Finding]:
    """Scan AI pipeline code and configuration for insecure settings.

    Args:
        project_path: Project directory, or a single file
        rules: List of applicable rules
        exclude: Glob patterns, relative to `project_path`, to leave out

    Returns:
        List of findings
    """
    if "AISEC-013" not in {r.id for r in rules}:
        return []

    findings: list[Finding] = []
    suffixes = {".py", ".ipynb", ".yaml", ".yml", ".json"}
    for path, relative_path in iter_files(project_path, suffixes, exclude):
        content = read_text(path)
        if content is None:
            continue
        if is_python(path):
            findings.extend(_scan_python(content, relative_path))
        elif path.suffix.lower() in suffixes and is_ai_config(content):
            findings.extend(_scan_config(content, relative_path))
    return findings


def _finding(desc: str, severity: str, location: str, line: int) -> Finding:
    return Finding(
        rule_id="AISEC-013",
        name="Insecure AI Configuration",
        severity=severity,
        message=f"{desc} in {location}",
        location=location,
        line=line,
        remediation="Restore the safe default, or document why it is needed.",
    )


def _scan_python(content: str, location: str) -> Iterator[Finding]:
    uses_ai = imports_ai_library(content)
    for pattern, desc, severity, ai_only in INSECURE_PATTERNS:
        if ai_only and not uses_ai:
            continue
        for match in re.finditer(pattern, content):
            yield _finding(desc, severity, location, line_of(content, match.start()))


def _scan_config(content: str, location: str) -> Iterator[Finding]:
    """Check every key of a YAML or JSON document, however deeply nested."""
    try:
        documents = list(yaml.compose_all(content, Loader=yaml.SafeLoader))
    except (yaml.YAMLError, RecursionError):
        return

    # (node, whether it is inside a safety section)
    pending = [(node, False) for node in documents if node is not None]
    seen: set[int] = set()
    constructor = yaml.SafeLoader("")
    while pending:
        node, in_safety = pending.pop()
        if id(node) in seen:  # anchors can make the graph cyclic
            continue
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            pending.extend((item, in_safety) for item in node.value)
        elif isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                name = str(key.value).lower()
                pending.append((value, in_safety or name in _SAFETY_SECTIONS))
                check = CONFIG_CHECKS.get(name)
                if in_safety and name == "enabled":
                    check = (_is_false, "Safety check disabled", "high")
                if check is None or not isinstance(value, yaml.ScalarNode):
                    continue
                matches, desc, severity = check
                try:
                    scalar = constructor.construct_object(value)
                except (yaml.YAMLError, ValueError):
                    continue
                if matches(scalar):
                    line = key.start_mark.line + 1
                    yield _finding(desc, severity, location, line)
