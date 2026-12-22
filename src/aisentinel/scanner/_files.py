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

"""File discovery and small helpers shared by the scanners."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from collections.abc import Iterable, Iterator
from pathlib import Path

# Directories that never hold the project's own source.
SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "site-packages",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    "dist",
    "build",
}

# Files larger than this are data, not source.
MAX_TEXT_BYTES = 2 * 1024 * 1024

_AI_PACKAGES = (
    r"openai|anthropic|cohere|mistralai|ollama|litellm|groq|google\.generativeai|"
    r"google\.genai|vertexai|langchain\w*|langgraph|llama_index|haystack|"
    r"semantic_kernel|autogen\w*|crewai|transformers|diffusers|torch|"
    r"sentence_transformers|vllm|llama_cpp|huggingface_hub|mcp|fastmcp|agents|"
    r"smolagents|pydantic_ai"
)
_AI_IMPORT = re.compile(rf"^\s*(?:from|import)\s+(?:{_AI_PACKAGES})\b", re.MULTILINE)
_AI_CONFIG = re.compile(
    r"\b(?:openai|anthropic|claude|gpt-?\d|llm|llama|mistral|gemini|langchain|"
    r"huggingface|ollama|embeddings?|guardrails|system_prompt|fine[-_]?tun\w+)",
    re.IGNORECASE,
)


def is_env_file(path: Path) -> bool:
    """True for .env, .env.local, .env.production..."""
    return path.name == ".env" or path.name.startswith(".env.")


def is_excluded(relative_path: str, patterns: Iterable[str]) -> bool:
    """Match a POSIX relative path against gitignore-like glob patterns."""
    for pattern in patterns:
        if fnmatch.fnmatch(relative_path, pattern):
            return True
        # "**/x" should also match "x" at the top level.
        if pattern.startswith("**/") and fnmatch.fnmatch(relative_path, pattern[3:]):
            return True
    return False


def iter_files(
    root: Path,
    suffixes: set[str],
    exclude: Iterable[str] = (),
    names: Iterable[str] = (),
) -> Iterator[tuple[Path, str]]:
    """Yield (path, path relative to root) for files with one of `suffixes` or `names`.

    Skipped directories are only looked up below `root`, so a project that
    itself lives under a directory called "build" is still scanned. When `root`
    is a file it is yielded whatever its suffix: the user asked for it by name.
    """
    exclude = tuple(exclude)
    names = set(names)
    if root.is_file():
        yield root, root.name
        return

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(dirpath, filename)
            if (
                path.suffix.lower() not in suffixes
                and filename not in names
                and not (".env" in suffixes and is_env_file(path))
            ):
                continue
            relative = path.relative_to(root).as_posix()
            if path.is_file() and not is_excluded(relative, exclude):
                yield path, relative


def read_text(path: Path) -> str | None:
    """Return the file's text, or None if it is unreadable or too large.

    A notebook is returned as the Python of its code cells, each line at the
    line number it has in the file.
    """
    try:
        if path.stat().st_size > MAX_TEXT_BYTES:
            return None
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    return _notebook_code(text) if path.suffix.lower() == ".ipynb" else text


def _notebook_code(text: str) -> str | None:
    try:
        cells = json.loads(text)["cells"]
        sources = [c["source"] for c in cells if c["cell_type"] == "code"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None

    lines = [""] * (text.count("\n") + 1)
    position = 0
    for source in sources:
        if isinstance(source, str):
            source = source.splitlines(keepends=True)
        for line in source:
            for encoded in (json.dumps(line, ensure_ascii=False), json.dumps(line)):
                found = text.find(encoded, position)
                if found >= 0:
                    position = found + len(encoded)
                    code = line.rstrip("\n")
                    # Shell and magic lines are not Python.
                    if not code.lstrip().startswith(("%", "!")):
                        lines[text.count("\n", 0, found)] = code
                    break
    return "\n".join(lines)


def is_test_file(relative_path: str) -> bool:
    *folders, name = Path(relative_path).parts
    return bool({"test", "tests", "__tests__", "e2e", "fixtures"} & set(folders)) or (
        re.search(r"^test_|_test\.|\.test\.|\.spec\.|^conftest\.", name) is not None
    )


def is_python(path: Path) -> bool:
    return path.suffix.lower() in {".py", ".ipynb"}


def line_of(content: str, offset: int) -> int:
    """1-based line number of a character offset."""
    return content.count("\n", 0, offset) + 1


def imports_ai_library(content: str) -> bool:
    """True if Python source imports an LLM or ML library."""
    return _AI_IMPORT.search(content) is not None


def is_ai_config(content: str) -> bool:
    """True if a configuration file mentions an LLM provider or component."""
    return _AI_CONFIG.search(content) is not None
