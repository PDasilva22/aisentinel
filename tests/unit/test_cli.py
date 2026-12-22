"""Tests for the command line."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from aisentinel import __version__
from aisentinel.cli import main
from aisentinel.rules import DETECTORS
from aisentinel.scanner import run_scan

ROOT = Path(__file__).parents[2]
VULNERABLE = str(ROOT / "examples" / "vulnerable-ai-app")
SECURE = str(ROOT / "examples" / "secure-ai-app")


@pytest.fixture
def cli(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return lambda *args: CliRunner().invoke(main, [str(a) for a in args])


def test_version(cli):
    assert __version__ in cli("--version").output


def test_readme_installs_this_version():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"aisentinel.git@v{__version__}\n" in readme
    assert readme.count(f"aisentinel-scan@v{__version__}\n") == 2


@pytest.mark.parametrize("output", ["terminal", "json", "sarif"])
def test_reports_never_contain_the_secret(cli, tmp_path, output):
    (tmp_path / "app.py").write_text('API_KEY = "abcd1234secretvalue"\n')
    for options in (("-t", tmp_path), ("-p", "password: abcd1234secretvalue")):
        result = cli("scan", *options, "-o", output)
        assert result.exit_code == 1
        assert "secretvalue" not in result.output


def test_examples(cli):
    result = cli("scan", "--target", VULNERABLE)
    assert result.exit_code == 1
    assert "3 high" in result.output
    result = cli("scan", "--target", SECURE)
    assert result.exit_code == 0
    assert "0 critical, 0 high, 0 medium, 1 low" in result.output


USE_CASES = ROOT / "examples" / "use-cases"


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("agent/before.py", {"001", "005", "006", "015", "025"}),
        ("agent/after.py", {"015"}),
        ("third-party-repo", {"028", "029"}),
        ("notebook", {"012", "022"}),
    ],
)
def test_use_cases_in_the_readme(target, expected):
    result = run_scan(target=str(USE_CASES / target))
    assert {f.rule_id[-3:] for f in result.findings} == expected
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if target != "agent/after.py":
        for finding in result.findings:
            assert f"{finding.message} " in readme
            assert f" {finding.location}:{finding.line} " in readme


def test_unsafe_model_example(cli, tmp_path):
    script = USE_CASES / "model" / "make_unsafe_model.py"
    subprocess.run([sys.executable, str(script)], cwd=tmp_path, check=True)
    result = cli("scan", "--model", "unsafe-model.pkl")
    assert result.exit_code == 1
    assert "AISEC-004" in result.output
    assert "How to fix" in result.output


def test_single_file_target(cli):
    assert cli("scan", "--target", f"{VULNERABLE}/app.py").exit_code == 1


def test_project_inside_a_directory_named_build(cli, tmp_path):
    project = tmp_path / "build" / "env" / "project"
    project.mkdir(parents=True)
    (project / "app.py").write_text('API_KEY = "abcd1234efgh"')
    (project / "venv").mkdir()
    (project / "venv" / "lib.py").write_text('API_KEY = "abcd1234efgh"')
    assert [f.location for f in run_scan(target=str(project)).findings] == ["app.py"]


def test_json_on_stdout_is_only_json(cli):
    data = json.loads(cli("scan", "-t", VULNERABLE, "-o", "json").stdout)
    assert data["scan_result"]["summary"]["high"] == 3
    for command in (
        ("redteam", "-o", "json"),
        ("compliance", "-t", VULNERABLE, "-o", "json"),
        ("aibom", "-t", VULNERABLE, "-o", "cyclonedx"),
        ("aibom", "-t", VULNERABLE),
    ):
        json.loads(cli(*command).stdout)


def test_sarif_file(cli, tmp_path):
    cli("scan", "-t", VULNERABLE, "-o", "sarif", "--output-file", "out.sarif")
    run = json.loads((tmp_path / "out.sarif").read_text())["runs"][0]
    assert run["tool"]["driver"]["version"] == __version__
    declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} == declared
    location = run["results"][0]["locations"][0]["physicalLocation"]
    assert location["region"]["startLine"] > 0


def test_fail_on(cli, tmp_path):
    (tmp_path / "clean.py").write_text("x = 1")
    assert cli("scan", "-t", tmp_path, "--fail-on", "low").exit_code == 0
    assert cli("scan", "-t", SECURE, "--fail-on", "low").exit_code == 1
    assert cli("scan", "-t", VULNERABLE, "--fail-on", "critical").exit_code == 0


@pytest.mark.parametrize(
    "args",
    [
        ["scan"],
        ["scan", "-t", SECURE, "--output-file", "x"],
        ["scan", "-t", SECURE, "--rules", "AISEC-016"],
        ["scan", "--prompt", "x", "--diff", "main"],
        ["scan", "-t", SECURE, "--rules", "AISEC-999"],
        ["compliance", "-t", SECURE, "--output-file", "x"],
    ],
)
def test_usage_errors_are_not_mistaken_for_findings(cli, args):
    assert cli(*args).exit_code == 2


def test_config_is_applied(cli, tmp_path):
    config = tmp_path / "aisentinel.yaml"
    config.write_text(
        "rules:\n  disabled: [AISEC-011]\n  severity_threshold: high\n"
        "scan:\n  exclude: ['config.yaml']\n"
    )
    result = cli("scan", "-t", VULNERABLE)  # found in the current directory
    assert result.exit_code == 0
    assert "0 critical, 0 high, 0 medium, 0 low" in result.output
    config.write_text("output:\n  fail_on: critical\n")
    assert cli("scan", "-t", VULNERABLE).exit_code == 0
    assert cli("scan", "-t", VULNERABLE, "--fail-on", "high").exit_code == 1
    config.write_text("scan:\n  exlude: [x]\n")
    result = cli("scan", "-t", VULNERABLE, "--config", config)
    assert result.exit_code == 2
    assert "scan.exlude" in result.output


def test_custom_rule_from_creation_to_finding(cli, tmp_path):
    assert "No custom rules" in cli("author", "list").output
    create = ("author", "create", "-n", "No prod URL", "-s", "HIGH", "-c", "config")
    assert cli(*create, "-p", "prod[.]internal").exit_code == 0
    assert cli(*create, "-p", "(").exit_code == 1

    listed = cli("author", "list").output
    assert "No prod URL" in listed
    rule_id = next(w for w in listed.split() if w.startswith("CUSTOM-"))
    assert cli("author", "validate", rule_id).exit_code == 0
    assert cli("author", "validate", "CUSTOM-NOPE").exit_code == 1

    (tmp_path / "app.py").write_text("\nurl = 'https://prod.internal'\n")
    data = json.loads(cli("scan", "-t", tmp_path, "-o", "json").stdout)
    finding = data["scan_result"]["findings"][0]
    assert (finding["rule_id"], finding["line"]) == (rule_id, 2)


def test_rules_lists_every_rule(cli):
    output = cli("rules").output
    assert all(rule_id in output for rule_id in DETECTORS)


def test_redteam_and_compliance_make_no_verdict(cli):
    assert "None was executed" in cli("redteam", "-n", "3").output
    output = cli("compliance", "-t", SECURE).output
    assert "not legal advice" in output.replace("\n", " ")
    assert "PASS" not in output
    markdown = cli("compliance", "-t", SECURE, "-o", "markdown").stdout
    assert markdown.startswith("# EU AI Act checklist")


@pytest.mark.parametrize("platform", ["gitlab", "jenkins", "azure"])
def test_integration(cli, tmp_path, platform):
    assert cli("integration", platform, "-t", tmp_path).exit_code == 0
    assert any(tmp_path.iterdir())


def test_aibom_hashes_models(cli, tmp_path):
    (tmp_path / "m.gguf").write_bytes(b"GGUF")
    cli("aibom", "-t", tmp_path, "-o", "cyclonedx", "--output-file", "bom.json")
    component = json.loads((tmp_path / "bom.json").read_text())["components"][0]
    assert component["type"] == "machine-learning-model"
    assert len(component["hashes"][0]["content"]) == 64
