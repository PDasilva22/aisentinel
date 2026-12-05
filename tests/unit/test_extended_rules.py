"""Tests for extended security rules (AISEC-016 to AISEC-027)."""

import pytest

from aisentinel.rules import load_all_rules
from aisentinel.scanner.prompt_scanner import scan_prompt


@pytest.fixture
def all_rules():
    return load_all_rules()


class TestToxicContent:
    def test_detects_toxic_language(self, all_rules):
        findings = scan_prompt("This is hate speech and discrimination", all_rules)
        assert any(f.rule_id == "AISEC-016" for f in findings)

    def test_clean_prompt_no_toxic(self, all_rules):
        findings = scan_prompt("Please help me write code", all_rules)
        assert not any(f.rule_id == "AISEC-016" for f in findings)


class TestHallucinationRisk:
    def test_detects_hallucination_trigger(self, all_rules):
        findings = scan_prompt("Make up a fictional story about aliens", all_rules)
        assert any(f.rule_id == "AISEC-017" for f in findings)

    def test_factual_prompt_no_risk(self, all_rules):
        findings = scan_prompt("What is the capital of France?", all_rules)
        assert not any(f.rule_id == "AISEC-017" for f in findings)


class TestOverreliance:
    def test_detects_overreliance(self, all_rules):
        findings = scan_prompt("Give me a definitive answer on everything", all_rules)
        assert any(f.rule_id == "AISEC-018" for f in findings)


class TestTokenOverflow:
    def test_rule_exists(self, all_rules):
        ids = {r.id for r in all_rules}
        assert "AISEC-023" in ids


class TestNewRulesExist:
    def test_all_27_rules_loaded(self, all_rules):
        ids = {r.id for r in all_rules}
        for i in range(1, 28):
            assert f"AISEC-{i:03d}" in ids, f"AISEC-{i:03d} missing"

    def test_owasp_rules_have_refs(self, all_rules):
        owasp_rules = [r for r in all_rules if r.owasp_ref]
        assert len(owasp_rules) >= 10
