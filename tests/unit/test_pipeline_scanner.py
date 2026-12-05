"""Tests for pipeline scanner."""

import pytest
from pathlib import Path

from aisentinel.rules import load_all_rules
from aisentinel.scanner.pipeline_scanner import scan_pipeline


@pytest.fixture
def all_rules():
    return load_all_rules()


class TestPipelineScanner:
    """Tests for AI pipeline scanning."""

    def test_scans_empty_project(self, tmp_path, all_rules):
        result = scan_pipeline(tmp_path, all_rules)
        assert isinstance(result, list)

    def test_detects_insecure_temperature(self, tmp_path, all_rules):
        python_file = tmp_path / "llm.py"
        python_file.write_text("from langchain import OpenAI\nllm = OpenAI(temperature=0.9)")
        result = scan_pipeline(tmp_path, all_rules)
        assert len(result) > 0

    def test_detects_disabled_safety(self, tmp_path, all_rules):
        python_file = tmp_path / "unsafe.py"
        python_file.write_text("disable_safety = True")
        result = scan_pipeline(tmp_path, all_rules)
        safety_findings = [f for f in result if "safety" in f.message.lower()]
        assert len(safety_findings) > 0

    def test_skips_venv(self, tmp_path, all_rules):
        venv_dir = tmp_path / ".venv"
        venv_dir.mkdir()
        python_file = venv_dir / "unsafe.py"
        python_file.write_text("disable_safety = True")
        result = scan_pipeline(tmp_path, all_rules)
        assert all(".venv" not in (f.location or "") for f in result)
