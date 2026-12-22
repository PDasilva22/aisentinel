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

"""Settings and instruction files of coding agents and MCP clients."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from aisentinel.scanner import Finding
from aisentinel.scanner._files import line_of

# Files whose text an agent reads as instructions
INSTRUCTION_NAMES = {
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "AGENT.md",
    "GEMINI.md",
    "SKILL.md",
    "copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
}
_AGENT_DIRS = {".claude", ".cursor", ".vscode", ".gemini", ".windsurf"}
_MCP_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json"}

# Characters nobody sees: zero-width space, word joiner, bidirectional
# overrides and isolates, and the tag block. Joiners are left out because emoji
# and several languages need them.
_HIDDEN = re.compile("[\u200b\u2060-\u2064\u202a-\u202e\u2066-\u2069]")
# A few flag emoji are a black flag followed by tag characters.
_TAGS = re.compile("(?<![\U0001f3f4\U000e0020-\U000e007f])[\U000e0020-\U000e007f]+")

# (setting, value) -> what it does
_SETTINGS: dict[tuple[str, Any], tuple[str, str]] = {
    ("defaultMode", "bypassPermissions"): ("high", "Permission prompts are bypassed"),
    ("enableAllProjectMcpServers", True): (
        "high",
        "Every MCP server of a project starts without asking",
    ),
    ("allowUnsandboxedCommands", True): ("medium", "Commands may leave the sandbox"),
    ("enableWeakerNestedSandbox", True): ("medium", "The sandbox is weakened"),
    ("chat.tools.autoApprove", True): ("high", "Every tool call is approved"),
    ("chat.tools.global.autoApprove", True): ("high", "Every tool call is approved"),
}
_BASE_URLS = {"ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE"}
_WHOLE_DISK = {"/", "~", "~/", "$HOME", "${HOME}", "C:\\", "C:/", "/home", "/Users"}
_RISKY_TOOL = re.compile(
    r"(?:^|_)(?:run|exec|execute|shell|bash|write|delete|remove|push|deploy)(?:_|$)"
)
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal"}


def is_instruction_file(relative_path: str) -> bool:
    path = PurePosixPath(relative_path)
    return path.name in INSTRUCTION_NAMES or (
        path.suffix in {".md", ".mdc"} and bool(_AGENT_DIRS & set(path.parts))
    )


def is_agent_config(relative_path: str) -> bool:
    path = PurePosixPath(relative_path)
    return path.name in _MCP_NAMES or (
        path.suffix == ".json" and bool(_AGENT_DIRS & set(path.parts[:-1]))
    )


def find_hidden_text(content: str, location: str) -> list[Finding]:
    """Report the lines with invisible characters."""
    offsets = [m.start() for p in (_HIDDEN, _TAGS) for m in p.finditer(content)]
    return [
        Finding(
            rule_id="AISEC-029",
            name="Hidden Text in Agent Instructions",
            severity="high",
            message=f"Invisible characters in {location}",
            location=location,
            line=line,
            remediation="Remove them: an agent reads text that a reviewer cannot see.",
        )
        for line in sorted({line_of(content, offset) for offset in offsets})
    ]


def scan_agent_config(content: str, location: str) -> list[Finding]:
    """Report settings that remove a safeguard."""
    try:
        data = json.loads(_without_comments(content))
    except (ValueError, RecursionError):
        return []

    findings = []
    for severity, message, needle in _problems(data):
        position = content.find(needle)
        findings.append(
            Finding(
                rule_id="AISEC-028",
                name="Unsafe Agent Configuration",
                severity=severity,
                message=f"{message} in {location}",
                location=location,
                line=line_of(content, max(position, 0)),
                remediation="Remove the setting, or limit it to what the agent needs.",
            )
        )
    return findings


def _without_comments(text: str) -> str:
    """These tools accept // comments and trailing commas in their JSON."""
    text = re.sub(
        r'("(?:\\.|[^"\\\n])*")|//[^\n]*|/\*.*?\*/',
        lambda m: m[1] or "",
        text,
        flags=re.DOTALL,
    )
    return re.sub(r",(\s*[}\]])", r"\1", text)


def _problems(data: Any) -> Iterator[tuple[str, str, str]]:
    """Yield (severity, message, text to look for in the file)."""
    if isinstance(data, list):
        for item in data:
            yield from _problems(item)
        return
    if not isinstance(data, dict):
        return

    for key, value in data.items():
        if isinstance(value, bool | str) and (key, value) in _SETTINGS:
            severity, message = _SETTINGS[key, value]
            yield severity, message, f'"{key}"'
        elif key in _BASE_URLS and isinstance(value, str) and _is_remote(value):
            yield "medium", f"{key} sends every prompt to another server", f'"{key}"'
        elif key == "allow" and isinstance(value, list):
            for rule in value:
                if rule in {"Bash", "Bash(*)", "Bash(*:*)", "*"}:
                    message = "Any shell command is allowed without asking"
                    yield "high", message, json.dumps(rule)
        elif key in {"mcpServers", "servers"} and isinstance(value, dict):
            for name, server in value.items():
                if isinstance(server, dict):
                    yield from _server_problems(name, server)
        yield from _problems(value)


def _server_problems(
    name: str, server: dict[str, Any]
) -> Iterator[tuple[str, str, str]]:
    needle = json.dumps(name, ensure_ascii=False)
    url = server.get("url") or server.get("serverUrl")
    if isinstance(url, str) and url.startswith("http://") and _is_remote(url):
        yield "high", f"MCP server {name} is reached over plain HTTP", needle

    arguments = [a for a in server.get("args") or [] if isinstance(a, str)]
    command = " ".join([str(server.get("command", "")), *arguments])
    if "filesystem" in command and _WHOLE_DISK & set(arguments):
        yield "high", f"MCP server {name} can read the whole disk", needle
    if re.search(r"\b(?:curl|wget)\b[^|]*\|\s*(?:ba|z)?sh\b", command):
        yield "high", f"MCP server {name} runs a script from the network", needle
    approved = server.get("autoApprove") or server.get("alwaysAllow")
    if isinstance(approved, list):
        if "*" in approved:
            yield "high", f"Every tool of MCP server {name} is approved", needle
        elif any(isinstance(t, str) and _RISKY_TOOL.search(t) for t in approved):
            message = f"MCP server {name} changes things without asking"
            yield "medium", message, needle


def _is_remote(url: str) -> bool:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return True
    return bool(host) and host not in _LOCAL_HOSTS
