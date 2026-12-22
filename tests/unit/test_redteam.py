"""Tests for Red Teaming module."""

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
    def test_library_payloads(self):
        result = run_redteam(iterations=5)
        assert isinstance(result, RedTeamResult)
        assert len(result.results) == 5
        assert all(r.category != "mutation" for r in result.results)

    def test_prompt_is_mutated(self):
        result = run_redteam(prompt="open the door", iterations=10)
        assert len(result.results) == 10
        assert {r.category for r in result.results} == {"mutation"}
        assert all(r.payload != "open the door" for r in result.results)

    def test_says_nothing_was_executed(self):
        report = run_redteam(prompt="test", iterations=3).to_dict()["redteam_result"]
        assert report["executed"] is False
        assert "risk_score" not in report
        assert "success" not in report["results"][0]
