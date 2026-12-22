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

"""Guardrails check - web-facing LLM apps with no guardrails library."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from aisentinel.scanner import Finding, Rule
from aisentinel.scanner._files import (
    imports_ai_library,
    iter_files,
    line_of,
    read_text,
)

GUARDRAILS_FRAMEWORKS = {
    "guardrails-ai": r"^\s*(?:from|import)\s+guardrails\b",
    "nemo-guardrails": r"^\s*(?:from|import)\s+nemoguardrails\b",
    "llm-guard": r"^\s*(?:from|import)\s+llm_guard\b",
    "llama-guard": r"\bllama[-_]?guard\b",
    "provider moderation": r"\.moderations\.create\s*\(",
}

_WEB_APP = re.compile(r"\b(?:FastAPI|Flask)\s*\(")


def validate_guardrails(
    project_path: Path, rules: list[Rule], exclude: Iterable[str] = ()
) -> list[Finding]:
    """Report LLM web apps in a project that uses no guardrails library.

    This only looks at whether a known library is imported. It says nothing
    about how well the guardrails are configured.

    Args:
        project_path: Project directory, or a single file
        rules: List of applicable rules
        exclude: Glob patterns, relative to `project_path`, to leave out

    Returns:
        List of findings
    """
    if "AISEC-015" not in {r.id for r in rules}:
        return []

    web_apps: list[tuple[str, int]] = []
    for path, relative_path in iter_files(project_path, {".py", ".ipynb"}, exclude):
        content = read_text(path)
        if content is None:
            continue
        if detect_frameworks(content):
            return []
        app = _WEB_APP.search(content)
        if app and imports_ai_library(content):
            web_apps.append((relative_path, line_of(content, app.start())))

    return [
        Finding(
            rule_id="AISEC-015",
            name="No Guardrails Detected",
            severity="low",
            message=f"LLM web app with no known guardrails library in {location}",
            location=location,
            line=line,
            remediation="Consider Guardrails AI, NeMo Guardrails, LLM Guard or your provider's moderation API.",
        )
        for location, line in web_apps
    ]


def detect_frameworks(content: str) -> list[str]:
    """Names of the guardrails libraries used in some Python source."""
    return [
        name
        for name, pattern in GUARDRAILS_FRAMEWORKS.items()
        if re.search(pattern, content, re.IGNORECASE | re.MULTILINE)
    ]
