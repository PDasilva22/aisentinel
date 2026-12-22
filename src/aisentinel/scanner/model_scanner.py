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

"""Model scanner - file format checks and code hidden in pickled weights."""

from __future__ import annotations

import hashlib
import json
import pickletools
import re
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import IO

from aisentinel.scanner import Finding, Rule

# Formats that hold only data
SAFE_FORMATS = {".safetensors", ".gguf", ".onnx"}
# Formats that are, or may be, a Python pickle
PICKLE_FORMATS = {".pt", ".pth", ".bin", ".ckpt", ".pkl", ".pickle", ".joblib"}
MODEL_SUFFIXES = SAFE_FORMATS | PICKLE_FORMATS | {".keras"}
SUSPICIOUS_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".sh", ".bat", ".cmd"}

EXECUTABLE_MAGIC = {
    b"\x7fELF": "ELF",
    b"MZ": "PE (Windows)",
    b"\xfe\xed\xfa\xce": "Mach-O",
    b"\xfe\xed\xfa\xcf": "Mach-O",
    b"\xce\xfa\xed\xfe": "Mach-O",
    b"\xcf\xfa\xed\xfe": "Mach-O",
}

# Importing any of these from a pickle means it can run commands.
DANGEROUS_MODULES = {
    "os",
    "posix",
    "nt",
    "subprocess",
    "sys",
    "socket",
    "shutil",
    "runpy",
    "importlib",
    "pty",
    "ctypes",
    "webbrowser",
    "code",
    "pdb",
    "timeit",
    "cProfile",
    "profile",
    "bdb",
    "pip",
    "requests",
    "urllib",
    "http",
    "aiohttp",
    "multiprocessing",
    "asyncio",
}
DANGEROUS_BUILTINS = {"eval", "exec", "compile", "getattr", "open", "__import__"}


def scan_model(
    model_path: Path, rules: list[Rule], location: str | None = None
) -> list[Finding]:
    """Scan a model file for security issues. The model is never loaded.

    Args:
        model_path: Path to the model file
        rules: List of applicable rules
        location: Path to show in the report, `model_path` by default

    Returns:
        List of Finding objects
    """
    rule_ids = {r.id for r in rules}
    location = location or str(model_path)
    findings: list[Finding] = []

    def report(
        rule_id: str, name: str, severity: str, message: str, remediation: str
    ) -> None:
        if rule_id in rule_ids:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    name=name,
                    severity=severity,
                    message=message,
                    location=location,
                    owasp_ref="LLM03" if rule_id == "AISEC-003" else "LLM04",
                    remediation=remediation,
                )
            )

    if not model_path.is_file():
        report(
            "AISEC-003",
            "Model File Not Found",
            "high",
            f"Model file not found: {model_path}",
            "Check the path.",
        )
        return findings

    ext = model_path.suffix.lower()
    try:
        with model_path.open("rb") as f:
            header = f.read(16)
        for magic, kind in EXECUTABLE_MAGIC.items():
            if header.startswith(magic):
                report(
                    "AISEC-004",
                    f"{kind} Executable",
                    "critical",
                    f"Model file is an {kind} executable",
                    "Do not load it. Download the model again from a verified source.",
                )
        is_pickle, imports, complete = _inspect_pickle(model_path, header)
        valid_format = _has_valid_format(model_path, ext, header)
    except OSError as exc:
        report(
            "AISEC-003",
            "Model File Unreadable",
            "high",
            f"Model file could not be read: {exc.strerror}",
            "Check the file permissions.",
        )
        return findings

    dangerous = sorted(name for name in imports if _is_dangerous(name))
    if dangerous:
        report(
            "AISEC-004",
            "Code Execution in Pickle",
            "critical",
            f"Pickle imports {', '.join(dangerous)}: loading it can run commands",
            "Do not load it. Look for a safetensors version from a verified source.",
        )
    elif is_pickle:
        detail = "" if complete else " and could not be fully inspected"
        report(
            "AISEC-003",
            "Pickle-Based Model",
            "medium",
            f"Model is a Python pickle{detail}; pickles can run code when loaded",
            "Prefer safetensors, or load with torch.load(weights_only=True).",
        )

    if ext == ".keras" and _has_lambda_layer(model_path):
        report(
            "AISEC-004",
            "Code in Keras Lambda Layer",
            "high",
            "Keras model has a Lambda layer, which carries Python code",
            "Review the layer, and load the model only with safe_mode=True.",
        )

    if ext in SUSPICIOUS_EXTENSIONS:
        report(
            "AISEC-003",
            "Suspicious Model Format",
            "critical",
            f"Model file has suspicious extension: {ext}",
            "Verify the model source. Use SafeTensors or GGUF.",
        )
    elif ext not in MODEL_SUFFIXES:
        report(
            "AISEC-003",
            "Unknown Model Format",
            "medium",
            f"Model file has unrecognized format: {ext or 'no extension'}",
            "Use a standard format (SafeTensors, GGUF, ONNX).",
        )
    elif not valid_format:
        report(
            "AISEC-003",
            "Invalid Model Header",
            "high",
            f"File content is not a valid {ext} model",
            "The file is corrupt or mislabelled. Download it again.",
        )
    return findings


def _has_lambda_layer(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as archive:
            config = archive.read("config.json")
    except (zipfile.BadZipFile, KeyError, NotImplementedError, RuntimeError):
        return False
    return re.search(rb'"class_name"\s*:\s*"Lambda"', config) is not None


def _has_valid_format(path: Path, ext: str, header: bytes) -> bool:
    """Check the header of the formats that have a recognisable one."""
    if ext == ".keras":
        return zipfile.is_zipfile(path)
    if ext == ".gguf":
        return header.startswith(b"GGUF")
    if ext == ".safetensors":
        # 8-byte little-endian length, then that many bytes of JSON
        length = int.from_bytes(header[:8], "little")
        if not 2 <= length <= min(100_000_000, path.stat().st_size - 8):
            return False
        with path.open("rb") as f:
            f.seek(8)
            try:
                return isinstance(json.loads(f.read(length)), dict)
            except ValueError:
                return False
    return True


def _inspect_pickle(path: Path, header: bytes) -> tuple[bool, set[str], bool]:
    """Return (is a pickle, names it imports, whether it was read to the end)."""
    imports: set[str] = set()
    if zipfile.is_zipfile(path):  # torch.save since PyTorch 1.6
        try:
            with zipfile.ZipFile(path) as archive:
                members = [n for n in archive.namelist() if n.endswith(".pkl")]
                complete = True
                for member in members:
                    with archive.open(member) as f:
                        complete &= _collect_imports(f, imports)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError):
            return True, imports, False
        return bool(members), imports, complete

    # Protocol 2 and later start with PROTO; older ones have no signature.
    is_pickle = header[:1] == b"\x80" and header[1:2] in b"\x02\x03\x04\x05"
    if not is_pickle and path.suffix.lower() not in {".pkl", ".pickle"}:
        return False, imports, True
    with path.open("rb") as f:
        return True, imports, _collect_imports(f, imports)


def _collect_imports(stream: IO[bytes], imports: set[str]) -> bool:
    """Add every `module.name` the pickle imports, without running it."""
    try:
        # A legacy PyTorch file is several pickles followed by raw tensors.
        while True:
            for name in _pickle_globals(stream):
                imports.add(name)
            if not stream.peek(1):  # type: ignore[attr-defined]
                return True
    except AttributeError:
        return True  # stream without peek(): a single pickle was read
    except Exception:  # pickletools raises many types on malformed input
        return False


def _pickle_globals(stream: IO[bytes]) -> Iterator[str]:
    strings: list[str] = []
    memo: dict[int, str] = {}
    for opcode, arg, _ in pickletools.genops(stream):
        if opcode.name in {"GLOBAL", "INST"}:
            yield str(arg).replace(" ", ".", 1)
        elif opcode.name == "STACK_GLOBAL":
            yield ".".join(strings[-2:]) if len(strings) > 1 else "unknown"
        elif opcode.name == "MEMOIZE":
            memo[len(memo)] = strings[-1] if strings else ""
        elif opcode.name in {"BINGET", "LONG_BINGET", "GET"}:
            strings.append(memo.get(int(arg), ""))
        elif opcode.name in {"BINPUT", "LONG_BINPUT", "PUT"}:
            memo[int(arg)] = strings[-1] if strings else ""
        elif isinstance(arg, str):
            strings.append(arg)


def _is_dangerous(qualified_name: str) -> bool:
    module, _, name = qualified_name.partition(".")
    if module in {"builtins", "__builtin__"}:
        return name in DANGEROUS_BUILTINS
    return module in DANGEROUS_MODULES


def compute_model_hash(model_path: Path) -> str:
    """Compute SHA-256 hash of a model file."""
    with model_path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
