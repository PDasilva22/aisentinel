"""Tests for guardrails validator."""

import pytest

from aisentinel.rules import load_all_rules
from aisentinel.scanner.guardrails_validator import (
    detect_frameworks,
    validate_guardrails,
)

WEB_APP = "import openai\nfrom fastapi import FastAPI\napp = FastAPI()\n"


@pytest.fixture
def all_rules():
    return load_all_rules()


class TestGuardrailsValidator:
    """Tests for guardrails validation."""

    def test_llm_web_app_without_guardrails(self, tmp_path, all_rules):
        (tmp_path / "app.py").write_text(WEB_APP)
        result = validate_guardrails(tmp_path, all_rules)
        assert [(f.rule_id, f.location, f.line) for f in result] == [
            ("AISEC-015", "app.py", 3)
        ]

    def test_project_without_llm_is_not_reported(self, tmp_path, all_rules):
        assert validate_guardrails(tmp_path, all_rules) == []
        (tmp_path / "app.py").write_text("from flask import Flask\napp = Flask('x')")
        assert validate_guardrails(tmp_path, all_rules) == []

    def test_guardrails_in_another_file_count(self, tmp_path, all_rules):
        (tmp_path / "app.py").write_text(WEB_APP)
        (tmp_path / "guard.py").write_text("from guardrails import Guard")
        assert validate_guardrails(tmp_path, all_rules) == []

    def test_word_containing_a_framework_name(self):
        assert detect_frameworks("TRAILING = 1\nimport guardrails_like") == []

    def test_skipped_when_rule_disabled(self, tmp_path):
        (tmp_path / "app.py").write_text(WEB_APP)
        rules = load_all_rules()
        # Remove AISEC-015 from rules
        rules = [r for r in rules if r.id != "AISEC-015"]
        result = validate_guardrails(tmp_path, rules)
        assert result == []
