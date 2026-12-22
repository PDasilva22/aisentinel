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


"""Model file scanner for AISentinel."""

from __future__ import annotations

import hashlib
from pathlib import Path

from aisentinel.scanner import Finding, Rule

# Known model formats
SAFE_FORMATS = {".safetensors", ".gguf", ".ggml", ".onnx", ".pt", ".pth", ".bin"}
SUSPICIOUS_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".sh", ".bat", ".cmd"}

# File size threshold (1GB)
MAX_MODEL_SIZE = 1024 * 1024 * 1024


def scan_model(model_path: Path, rules: list[Rule]) -> list[Finding]:
    """Scan a model file for security issues.

    Args:
        model_path: Path to the model file
        rules: List of applicable rules

    Returns:
        List of Finding objects
    """
    findings: list[Finding] = []
    rule_ids = {r.id for r in rules}

    if not model_path.exists():
        findings.append(
            Finding(
                rule_id="AISEC-003",
                name="Model File Not Found",
                severity="high",
                message=f"Model file not found: {model_path}",
                owasp_ref="LLM03",
            )
        )
        return findings

    # Check file format
    if "AISEC-003" in rule_ids:
        ext = model_path.suffix.lower()
        if ext in SUSPICIOUS_EXTENSIONS:
            findings.append(
                Finding(
                    rule_id="AISEC-003",
                    name="Suspicious Model Format",
                    severity="critical",
                    message=f"Model file has suspicious extension: {ext}",
                    location=str(model_path),
                    owasp_ref="LLM03",
                    remediation="Verify model source and format. Use safe formats like SafeTensors or GGUF.",
                )
            )
        elif ext not in SAFE_FORMATS:
            findings.append(
                Finding(
                    rule_id="AISEC-003",
                    name="Unknown Model Format",
                    severity="medium",
                    message=f"Model file has unrecognized format: {ext}",
                    location=str(model_path),
                    owasp_ref="LLM03",
                    remediation="Use standard model formats (SafeTensors, GGUF, ONNX).",
                )
            )

    # Check file size
    if "AISEC-003" in rule_ids:
        file_size = model_path.stat().st_size
        if file_size > MAX_MODEL_SIZE:
            findings.append(
                Finding(
                    rule_id="AISEC-003",
                    name="Oversized Model File",
                    severity="medium",
                    message=f"Model file is {file_size / (1024**3):.2f} GB (threshold: 1 GB)",
                    location=str(model_path),
                    remediation="Verify model size matches expected dimensions.",
                )
            )

    # Check for embedded executable content
    if "AISEC-004" in rule_ids:
        findings.extend(_check_embedded_executables(model_path))

    return findings


def _check_embedded_executables(model_path: Path) -> list[Finding]:
    """Check if a model file contains embedded executables."""
    findings = []

    try:
        with open(model_path, "rb") as f:
            header = f.read(1024)

        # Check for ELF header
        if header[:4] == b"\x7fELF":
            findings.append(
                Finding(
                    rule_id="AISEC-004",
                    name="Embedded ELF Binary",
                    severity="critical",
                    message="Model file contains embedded ELF binary",
                    location=str(model_path),
                    owasp_ref="LLM04",
                    remediation="This model may be compromised. Download from verified source.",
                )
            )

        # Check for PE header (Windows executable)
        if header[:2] == b"MZ":
            findings.append(
                Finding(
                    rule_id="AISEC-004",
                    name="Embedded PE Binary",
                    severity="critical",
                    message="Model file contains embedded PE (Windows) binary",
                    location=str(model_path),
                    owasp_ref="LLM04",
                    remediation="This model may be compromised. Download from verified source.",
                )
            )

        # Check for Mach-O header (macOS executable)
        if header[:4] in (
            b"\xfe\xed\xfa\xce",
            b"\xfe\xed\xfa\xcf",
            b"\xce\xfa\xed\xfe",
            b"\xcf\xfa\xed\xfe",
        ):
            findings.append(
                Finding(
                    rule_id="AISEC-004",
                    name="Embedded Mach-O Binary",
                    severity="critical",
                    message="Model file contains embedded Mach-O binary",
                    location=str(model_path),
                    owasp_ref="LLM04",
                    remediation="This model may be compromised. Download from verified source.",
                )
            )

    except (OSError, PermissionError):
        pass

    return findings


def compute_model_hash(model_path: Path) -> str:
    """Compute SHA-256 hash of a model file."""
    sha256 = hashlib.sha256()
    with open(model_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()
