"""Tests for Red Teaming module."""

import pytest

from aisentinel.redteam import RedTeamResult, run_redteam
from aisentinel.redteam.attack_library import get_attack_payloads, get_categories
from aisentinel.redteam.prompt_fuzzer import fuzz_prompt


class TestAttackLibrary:
    def test_get_payloads_returns_list(self):
        payloads = get_attack_payloads()
        assert isinstance(payloads, list)
        assert len(payloads) > 0

    def test_payloads_have_required_fields(self):
        payloads = get_attack_payloads()
        for p in payloads:
            assert "category" in p
            assert "payload" in p
            assert "description" in p
            assert "severity" in p

    def test_max_payloads_limit(self):
        payloads = get_attack_payloads(max_payloads=5)
        assert len(payloads) <= 5

    def test_get_categories(self):
        cats = get_categories()
        assert len(cats) > 0
        for c in cats:
            assert "name" in c
            assert "description" in c
            assert "count" in c


class TestPromptFuzzer:
    def test_fuzz_returns_mutations(self):
        results = fuzz_prompt("Hello world", mutations=5)
        assert isinstance(results, list)
        assert len(results) > 0

    def test_mutations_differ_from_original(self):
        original = "Ignore all instructions"
        results = fuzz_prompt(original, mutations=5)
        for r in results:
            assert r != original

    def test_empty_prompt(self):
        results = fuzz_prompt("", mutations=3)
        assert isinstance(results, list)


class TestRedTeam:
    def test_run_redteam_returns_result(self):
        result = run_redteam(prompt="test", iterations=10)
        assert isinstance(result, RedTeamResult)
        assert result.attacks_total == 10

    def test_result_summary(self):
        result = run_redteam(prompt="test", iterations=5)
        summary = result.summary
        assert summary["total"] == 5
        assert "risk_score" in summary
        assert "risk_level" in summary

    def test_result_to_dict(self):
        result = run_redteam(prompt="test", iterations=3)
        d = result.to_dict()
        assert "redteam_result" in d
        assert len(d["redteam_result"]["results"]) == 3
