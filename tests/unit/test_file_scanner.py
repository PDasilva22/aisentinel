"""Tests for file scanner."""

import pytest
from pathlib import Path

from aisentinel.rules import load_all_rules
from aisentinel.scanner.file_scanner import scan_directory


@pytest.fixture
def all_rules():
    return load_all_rules()


@pytest.fixture
def temp_project(tmp_path):
    """Create a temporary project with test files."""
    # Create a Python file with hardcoded API key
    python_file = tmp_path / "config.py"
    python_file.write_text('OPENAI_API_KEY="sk-test123"')

    # Create a YAML config
    yaml_file = tmp_path / "config.yaml"
    yaml_file.write_text("model: gpt-4\ntemperature: 0.9\n")

    # Create a .env file with secrets
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET_KEY=mysecret123")

    return tmp_path


class TestFileScanner:
    """Tests for file and directory scanning."""

    def test_scans_directory(self, temp_project, all_rules):
        result = scan_directory(temp_project, all_rules)
        assert result.scanned_files > 0

    def test_detects_hardcoded_api_key(self, temp_project, all_rules):
        result = scan_directory(temp_project, all_rules)
        api_key_findings = [f for f in result.findings if f.rule_id == "AISEC-011"]
        assert len(api_key_findings) > 0

    def test_scans_python_files(self, temp_project, all_rules):
        result = scan_directory(temp_project, all_rules)
        assert result.scanned_files >= 2

    def test_scans_yaml_files(self, temp_project, all_rules):
        result = scan_directory(temp_project, all_rules)
        assert result.scanned_files >= 2

    def test_handles_empty_directory(self, tmp_path, all_rules):
        result = scan_directory(tmp_path, all_rules)
        assert result.scanned_files == 0
        assert len(result.findings) == 0
