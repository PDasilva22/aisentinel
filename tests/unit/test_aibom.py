"""Tests for AI-BOM module."""

import pytest
from pathlib import Path

from aisentinel.aibom import generate_aibom, AIBill, AIComponent


class TestAIBOM:
    def test_generate_aibom_returns_bill(self, tmp_path):
        # Create a test project with Python files
        (tmp_path / "app.py").write_text("import openai\nprint('hello')")
        bill = generate_aibom(str(tmp_path))
        assert isinstance(bill, AIBill)
        assert bill.project_name == tmp_path.name

    def test_discovers_frameworks(self, tmp_path):
        (tmp_path / "main.py").write_text("from langchain import OpenAI")
        bill = generate_aibom(str(tmp_path))
        framework_names = [c.name for c in bill.components if c.component_type == "framework"]
        assert "LangChain" in framework_names

    def test_discovers_api_keys(self, tmp_path):
        (tmp_path / "config.py").write_text('api_key = "sk-test12345678901234567890"')
        bill = generate_aibom(str(tmp_path))
        api_components = [c for c in bill.components if c.component_type == "api_key"]
        assert len(api_components) > 0

    def test_summary(self, tmp_path):
        (tmp_path / "app.py").write_text("import openai")
        bill = generate_aibom(str(tmp_path))
        s = bill.summary
        assert "total_components" in s
        assert "by_type" in s

    def test_to_dict(self, tmp_path):
        (tmp_path / "app.py").write_text("import openai")
        bill = generate_aibom(str(tmp_path))
        d = bill.to_dict()
        assert "aibom" in d
        assert "components" in d["aibom"]

    def test_to_cyclonedx(self, tmp_path):
        (tmp_path / "app.py").write_text("import openai")
        bill = generate_aibom(str(tmp_path))
        cdx = bill.to_cyclonedx()
        assert cdx["bomFormat"] == "CycloneDX"
        assert cdx["specVersion"] == "1.5"

    def test_to_markdown(self, tmp_path):
        (tmp_path / "app.py").write_text("import openai")
        bill = generate_aibom(str(tmp_path))
        md = bill.to_markdown()
        assert "# AI Bill of Materials" in md
        assert bill.project_name in md
