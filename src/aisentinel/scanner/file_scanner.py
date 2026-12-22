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

"""File scanner - detects vulnerabilities in code and config files."""

from __future__ import annotations

import ast
import re
import warnings
from collections.abc import Iterable
from pathlib import Path

from aisentinel.scanner import Finding, Rule, ScanResult
from aisentinel.scanner._files import (
    imports_ai_library,
    is_env_file,
    is_python,
    is_test_file,
    iter_files,
    line_of,
    read_text,
)
from aisentinel.scanner.agent_config import (
    INSTRUCTION_NAMES,
    find_hidden_text,
    is_agent_config,
    is_instruction_file,
    scan_agent_config,
)
from aisentinel.scanner.config_scanner import CONFIG_SUFFIXES, scan_config
from aisentinel.scanner.flow import (
    calls_model_server,
    dotted_name,
    find_flows,
    string_constants,
)
from aisentinel.scanner.prompt_scanner import find_injections

SCAN_EXTENSIONS = {
    ".py",
    ".ipynb",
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
    ".mdc",
    ".txt",
    ".prompt",
    ".cfg",
    ".ini",
    ".conf",
}

# Files whose whole content may be sent to a model.
PROMPT_SUFFIXES = {".txt", ".prompt"}

# Anchored at the start of a word: otherwise long lines take quadratic time
_SECRET_NAME = (
    r"(?<![\w.-])[\w.-]*?(?:api[_-]?key|secret(?:[_-]?key)?|token|password|passwd)"
)

# name = "value", name: "value", "name": "value", name="value"
_QUOTED_SECRET = re.compile(
    rf"(?P<name>{_SECRET_NAME})['\"]?\s*[:=]\s*(?P<q>['\"])(?P<value>[^'\"\n]+)(?P=q)",
    re.IGNORECASE,
)
# NAME=value, name: value (configuration files only)
_BARE_SECRET = re.compile(
    rf"^\s*(?:export\s+)?(?P<name>{_SECRET_NAME})\s*[:=]\s*(?P<value>[^\s'\"#]+)",
    re.IGNORECASE | re.MULTILINE,
)
# Tokens recognisable by their own prefix, wherever they appear
_PROVIDER_TOKEN = re.compile(
    r"(?<![\w-])(?P<value>sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}"
    r"|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|AIza[A-Za-z0-9_-]{35})"
)
_PLACEHOLDER = re.compile(
    r"\$\{|\$\(|\{\{|^[{<$%]|your|example|change[_-]?me|placeholder|redacted"
    r"|x{4,}|\.{3}|\*{3}",
    re.IGNORECASE,
)

RAG_PATTERNS = [
    (r"\bchunk_size\s*=\s*\d{5,}", "Oversized RAG chunks"),
    (r"\bsimilarity_top_k\s*=\s*\d{3,}", "Excessive retrieval"),
    (r"\bunfiltered_(?:search|query)\b", "Unfiltered RAG query"),
]

_WEBHOOK_HTTP = re.compile(
    r"(?:webhook|callback)\w*['\"]?\s*[:=]\s*['\"]?"
    r"http://(?!localhost|127\.0\.0\.1|\[::1\])",
    re.IGNORECASE,
)
_WEB_APP = re.compile(r"\b(?:FastAPI|Flask)\s*\(")
_LOGGING = re.compile(
    r"\b(?:\w*log(?:ger|ging)?|audit\w*)\s*\.\s*"
    r"(?:debug|info|warning|error|exception|critical|log)\b",
    re.IGNORECASE,
)

_UNPICKLERS = {
    "pickle.load",
    "pickle.loads",
    "dill.load",
    "dill.loads",
    "cloudpickle.load",
    "joblib.load",
}
_WORTH_PARSING = re.compile(
    r"\bverify\s*=|from_pretrained|hf_hub|snapshot_download|trust_remote_code|dangerous_deserialization|torch"
    r"|pickle|dill|joblib"
)
_FLOW_TEXT = {
    "AISEC-001": (
        "User Input in System Prompt",
        "Send user text in its own user message, never inside the system prompt.",
    ),
    "AISEC-005": (
        "Improper Output Handling",
        "Treat model output as untrusted: parse it, validate it and escape it.",
    ),
    "AISEC-006": (
        "Excessive Agency",
        "Give the agent narrow tools and ask a person before actions that matter.",
    ),
    "AISEC-010": (
        "Unbounded Consumption",
        "Limit the number of steps or the time.",
    ),
}
_MODEL_WORDS = re.compile(r"model|weight|checkpoint|classifier|\.pkl", re.IGNORECASE)


def scan_directory(
    path: Path, rules: list[Rule], exclude: Iterable[str] = ()
) -> ScanResult:
    """Scan a directory, or a single file, for AI security issues.

    Args:
        path: Directory or file to scan
        rules: List of applicable rules
        exclude: Glob patterns, relative to `path`, to leave out

    Returns:
        ScanResult with findings and file count
    """
    result = ScanResult(target=str(path))
    rule_ids = {r.id for r in rules}

    for file_path, relative_path in iter_files(
        path, SCAN_EXTENSIONS, exclude, INSTRUCTION_NAMES
    ):
        content = read_text(file_path)
        if content is None:
            result.skipped.append(relative_path)
            continue
        if is_python(file_path) and _parse(content) is None:
            # Still checked line by line, but not its syntax tree.
            result.skipped.append(relative_path)
        result.scanned_files += 1
        result.findings.extend(_scan_file(file_path, relative_path, content, rules))

    result.rules_applied = len(rule_ids)
    return result


def _scan_file(
    file_path: Path, relative_path: str, content: str, rules: list[Rule]
) -> list[Finding]:
    """Scan a single file for security issues."""
    rule_ids = {r.id for r in rules}
    suffix = file_path.suffix.lower()
    is_config = suffix in CONFIG_SUFFIXES or is_env_file(file_path)
    findings: list[Finding] = []

    if "AISEC-011" in rule_ids:
        findings.extend(_find_secrets(content, relative_path, is_config))

    if "AISEC-001" in rule_ids:
        findings.extend(_find_stored_injections(content, relative_path, suffix))

    if "AISEC-020" in rule_ids:
        for pattern, desc in RAG_PATTERNS:
            for match in re.finditer(pattern, content):
                findings.append(
                    Finding(
                        rule_id="AISEC-020",
                        name="Insecure RAG Pipeline",
                        severity="medium",
                        message=f"{desc} in {relative_path}",
                        location=relative_path,
                        line=line_of(content, match.start()),
                        remediation="Limit retrieval and filter it by the caller's permissions.",
                    )
                )

    if "AISEC-027" in rule_ids:
        for match in _WEBHOOK_HTTP.finditer(content):
            findings.append(
                _webhook(
                    "Webhook sent over plain HTTP",
                    relative_path,
                    line_of(content, match.start()),
                )
            )

    if "AISEC-029" in rule_ids and (
        is_instruction_file(relative_path) or is_agent_config(relative_path)
    ):
        findings.extend(find_hidden_text(content, relative_path))

    if "AISEC-028" in rule_ids and (
        is_agent_config(relative_path)
        or (suffix == ".json" and '"mcpServers"' in content)
    ):
        findings.extend(scan_agent_config(content, relative_path))

    if is_python(file_path):
        findings.extend(_scan_python(content, relative_path, rule_ids))

    if is_config or is_python(file_path):
        findings.extend(scan_config(content, rules, location=relative_path))

    return findings


def _looks_like_secret(value: str) -> bool:
    """Tell a credential from a placeholder, a description or a plain word."""
    return (
        len(value) >= 8
        and " " not in value
        and re.search(r"[A-Za-z]", value) is not None
        and re.search(r"\d", value) is not None
        and _PLACEHOLDER.search(value) is None
    )


def _find_secrets(content: str, relative_path: str, is_config: bool) -> list[Finding]:
    patterns = [_QUOTED_SECRET, _PROVIDER_TOKEN]
    if is_config:
        patterns.append(_BARE_SECRET)

    by_line: dict[int, str] = {}
    for pattern in patterns:
        for match in pattern.finditer(content):
            if not _looks_like_secret(match["value"]):
                continue
            name = match.groupdict().get("name") or "key"
            is_key = "key" in name.lower() or _PROVIDER_TOKEN.match(match["value"])
            by_line.setdefault(
                line_of(content, match.start("value")),
                "Hardcoded API key" if is_key else "Hardcoded secret",
            )

    # Passwords in tests are nearly always made up. A provider's key may be real.
    secret_severity = "low" if is_test_file(relative_path) else "high"
    return [
        Finding(
            rule_id="AISEC-011",
            name="Hardcoded Secret",
            severity="high" if "API key" in desc else secret_severity,
            message=f"{desc} found in {relative_path}",
            location=relative_path,
            line=line,
            remediation="Use environment variables or a secrets manager.",
        )
        for line, desc in sorted(by_line.items())
    ]


def _find_stored_injections(
    content: str, relative_path: str, suffix: str
) -> list[Finding]:
    # Text in a prompt or agent file reaches the model. In code or documentation it is
    # more often a test, a filter or an example, so it should not block a build.
    if suffix in PROMPT_SUFFIXES or is_instruction_file(relative_path):
        severity = "high"
    else:
        severity = "low" if is_test_file(relative_path) else "medium"
    lines = {line_of(content, offset) for offset, _ in find_injections(content)}
    return [
        Finding(
            rule_id="AISEC-001",
            name="Prompt Injection Text in File",
            severity=severity,
            message=f"Prompt injection text in {relative_path}",
            location=relative_path,
            line=line,
            owasp_ref="LLM01",
            remediation="Check whether this text reaches a model, and remove it if so.",
        )
        for line in sorted(lines)
    ]


def _webhook(message: str, relative_path: str, line: int) -> Finding:
    return Finding(
        rule_id="AISEC-027",
        name="Insecure Webhook Integration",
        severity="high",
        message=f"{message} in {relative_path}",
        location=relative_path,
        line=line,
        remediation="Use HTTPS, keep TLS verification on and sign the webhooks.",
    )


def _scan_python(content: str, relative_path: str, rule_ids: set[str]) -> list[Finding]:
    """Checks that need the syntax tree, so comments and strings never match."""
    findings: list[Finding] = []

    uses_ai = imports_ai_library(content)
    if "AISEC-025" in rule_ids and uses_ai:
        app = _WEB_APP.search(content)
        if app and not _LOGGING.search(content):
            findings.append(
                Finding(
                    rule_id="AISEC-025",
                    name="Missing Audit Logging",
                    severity="medium",
                    message=f"LLM web app without any logging in {relative_path}",
                    location=relative_path,
                    line=line_of(content, app.start()),
                    remediation="Log every model call: who made it, when and its outcome.",
                )
            )

    if not (uses_ai or calls_model_server(content) or _WORTH_PARSING.search(content)):
        return findings
    tree = _parse(content)
    if tree is None:
        return findings

    if uses_ai or calls_model_server(content):
        for flow in find_flows(tree):
            if flow.rule_id in rule_ids:
                name, remediation = _FLOW_TEXT[flow.rule_id]
                findings.append(
                    Finding(
                        rule_id=flow.rule_id,
                        name=name,
                        severity=flow.severity,
                        message=f"{flow.message} in {relative_path}",
                        location=relative_path,
                        line=flow.line,
                        remediation=remediation,
                    )
                )

    strings = string_constants(tree)
    lines = content.splitlines()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if "AISEC-022" in rule_ids:
            unsafe = _unsafe_model_load(node, lines, uses_ai)
            if unsafe:
                severity, desc = unsafe
                findings.append(
                    Finding(
                        rule_id="AISEC-022",
                        name="Insecure Model Loading",
                        severity=severity,
                        message=f"{desc} in {relative_path}",
                        location=relative_path,
                        line=node.lineno,
                        remediation="Load weights from safetensors and pin the model revision.",
                    )
                )
        if "AISEC-012" in rule_ids and _is_unpinned(node, strings):
            findings.append(
                Finding(
                    rule_id="AISEC-012",
                    name="Unpinned Model Source",
                    severity="low",
                    message=f"Model downloaded without a pinned revision in {relative_path}",
                    location=relative_path,
                    line=node.lineno,
                    remediation="Pass revision= with a commit hash.",
                )
            )
        if (
            "AISEC-027" in rule_ids
            and dotted_name(node.func).startswith(("requests.", "httpx."))
            and _keyword(node, "verify") is False
        ):
            findings.append(
                _webhook("TLS verification disabled", relative_path, node.lineno)
            )
    return findings


_DOWNLOADERS = {"from_pretrained", "snapshot_download", "hf_hub_download"}
# "owner/model", or one of the first models, which have no owner
_HUB_ID = re.compile(
    r"[\w-][\w.-]*/[\w.-]+|(?:distil|al|ro)?bert(?:a)?-[\w.-]+|(?:distil)?gpt2(?:-\w+)?"
    r"|t5-[\w-]+|xlm-[\w-]+"
)


def _is_unpinned(call: ast.Call, strings: dict[str, str]) -> bool:
    """A model of the Hub, written in the file, fetched without a revision."""
    if dotted_name(call.func).rpartition(".")[2] not in _DOWNLOADERS:
        return False
    keywords = {k.arg: k.value for k in call.keywords}
    source = call.args[0] if call.args else keywords.get("repo_id")
    name = None
    if isinstance(source, ast.Constant):
        name = source.value
    elif isinstance(source, ast.Name):
        name = strings.get(source.id)
    return (
        isinstance(name, str)
        and _HUB_ID.fullmatch(name) is not None
        and not {"revision", None} & set(keywords)  # None is **kwargs
    )


def _parse(content: str) -> ast.Module | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # invalid escapes in scanned code
            return ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _keyword(call: ast.Call, name: str) -> object:
    """Literal value of a keyword argument, or None."""
    for keyword in call.keywords:
        if keyword.arg == name and isinstance(keyword.value, ast.Constant):
            return keyword.value.value
    return None


def _unsafe_model_load(
    call: ast.Call, lines: list[str], uses_ai: bool
) -> tuple[str, str] | None:
    """Return (severity, description) if this call can run a model's code."""
    if _keyword(call, "trust_remote_code") is True:
        return "high", "trust_remote_code=True runs code from the model repository"
    if _keyword(call, "allow_dangerous_deserialization") is True:
        return "high", "Dangerous deserialization allowed"

    name = dotted_name(call.func)
    if name == "torch.load":
        weights_only = _keyword(call, "weights_only")
        if weights_only is False:
            return "high", "torch.load with weights_only=False runs pickled code"
        if not any(k.arg == "weights_only" for k in call.keywords):
            return (
                "medium",
                "torch.load without weights_only=True (unsafe before PyTorch 2.6)",
            )
    if name in _UNPICKLERS:
        context = "\n".join(lines[max(0, call.lineno - 3) : call.lineno])
        if uses_ai or _MODEL_WORDS.search(context):
            return "high", f"{name} can run code hidden in a model file"
    return None
