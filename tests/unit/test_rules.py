"""Tests for rules engine."""

from aisentinel.rules import load_all_rules


class TestRules:
    """Tests for rule loading."""

    def test_loads_all_rules(self):
        rules = load_all_rules()
        assert len(rules) > 0

    def test_has_owasp_rules(self):
        rules = load_all_rules()
        owasp_rules = [r for r in rules if r.owasp_ref]
        assert {r.owasp_ref for r in owasp_rules} == {
            "LLM01",
            "LLM02",
            "LLM03",
            "LLM04",
            "LLM05",
            "LLM06",
            "LLM10",
        }

    def test_rules_have_required_fields(self):
        rules = load_all_rules()
        for rule in rules:
            assert rule.id, "Rule missing id"
            assert rule.name, f"Rule {rule.id} missing name"
            assert rule.severity in ("critical", "high", "medium", "low"), (
                f"Rule {rule.id} has invalid severity: {rule.severity}"
            )

    def test_unique_rule_ids(self):
        rules = load_all_rules()
        ids = [r.id for r in rules]
        assert len(ids) == len(set(ids)), "Duplicate rule IDs found"

    def test_owasp_refs_unique(self):
        rules = load_all_rules()
        owasp_refs = [r.owasp_ref for r in rules if r.owasp_ref]
        assert len(owasp_refs) == len(set(owasp_refs)), "Duplicate OWASP references"
