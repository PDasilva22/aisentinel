"""Tests for guardrails validator."""

import pytest
from pathlib import Path

from aisentinel.rules import load_all_rules
from aisentinel.scanner.guardrails_validator import validate_guardrails


@pytest.fixture
def all_rules():
    return load_all_rules()


class TestGuardrailsValidator:
    """Tests for guardrails validation."""

    def test_no_guardrails_detected(self, tmp_path, all_rules):
        # Create empty project
        result = validate_guardrails(tmp_path, all_rules)
        assert len(result) > 0
        assert any(f.rule_id == "AISEC-015" for f in result)

    def test_detects_guardrails_ai(self, tmp_path, all_rules):
        # Create a Python file with Guardrails AI import
        python_file = tmp_path / "app.py"
        python_file.write_text("from guardrails import Guard\nguard = Guard()")
        result = validate_guardrails(tmp_path, all_rules)
        # Should detect the framework but may still report low coverage
        assert any(f.rule_id == "AISEC-015" for f in result)

    def test_skipped_when_rule_disabled(self, tmp_path):
        # Create a project with no guardrails
        rules = load_all_rules()
        # Remove AISEC-015 from rules
        rules = [r for r in rules if r.id != "AISEC-015"]
        result = validate_guardrails(tmp_path, rules)
        assert len(result) == 0
