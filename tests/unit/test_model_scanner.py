"""Tests for model scanner."""

from pathlib import Path

import pytest

from aisentinel.rules import load_all_rules
from aisentinel.scanner.model_scanner import compute_model_hash, scan_model


@pytest.fixture
def all_rules():
    return load_all_rules()


class TestModelScanner:
    """Tests for model file scanning."""

    def test_scan_nonexistent_model(self, all_rules):
        result = scan_model(Path("nonexistent.gguf"), all_rules)
        assert len(result) > 0
        assert result[0].rule_id == "AISEC-003"

    def test_detects_suspicious_extension(self, tmp_path, all_rules):
        model_file = tmp_path / "model.exe"
        model_file.write_bytes(b"MZ" + b"\x00" * 100)
        result = scan_model(model_file, all_rules)
        suspicious = [f for f in result if f.severity == "critical"]
        assert len(suspicious) > 0

    def test_detects_embedded_elf(self, tmp_path, all_rules):
        model_file = tmp_path / "model.bin"
        model_file.write_bytes(b"\x7fELF" + b"\x00" * 100)
        result = scan_model(model_file, all_rules)
        elf_findings = [f for f in result if "ELF" in f.message]
        assert len(elf_findings) > 0

    def test_safe_model_no_findings(self, tmp_path, all_rules):
        model_file = tmp_path / "model.safetensors"
        model_file.write_bytes(b"\x00" * 100)
        result = scan_model(model_file, all_rules)
        critical = [f for f in result if f.severity == "critical"]
        assert len(critical) == 0

    def test_compute_hash(self, tmp_path):
        model_file = tmp_path / "model.bin"
        model_file.write_bytes(b"test content")
        hash1 = compute_model_hash(model_file)
        hash2 = compute_model_hash(model_file)
        assert hash1 == hash2
        assert len(hash1) == 64  # SHA-256 hex length
