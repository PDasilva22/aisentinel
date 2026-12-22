"""Tests for CI/CD integrations — GitLab, Jenkins, Azure DevOps."""

import json
import re
import shutil
import tempfile
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from aisentinel.cli import main
from aisentinel.integrations._install import INSTALL_COMMAND
from aisentinel.integrations.azure_devops import AzureDevOpsIntegration
from aisentinel.integrations.gitlab_ci import GitLabCIIntegration
from aisentinel.integrations.jenkins import JenkinsIntegration

# ── GitLab CI ──


def test_gitlab_generate():
    config = GitLabCIIntegration.generate_config()
    assert "aisentinel-scan" in config
    assert "python:3.11-slim" in config
    assert INSTALL_COMMAND in config


def test_gitlab_save_to_project():
    tmp = tempfile.mkdtemp()
    try:
        path = GitLabCIIntegration.save_to_project(tmp)
        assert path.exists()
        assert path.name == ".gitlab-ci.yml"
        content = path.read_text()
        assert "aisentinel-scan" in content
    finally:
        shutil.rmtree(tmp)


def test_gitlab_append_to_existing():
    tmp = tempfile.mkdtemp()
    try:
        existing = Path(tmp) / ".gitlab-ci.yml"
        existing.write_text("stages:\n  - test\n")
        GitLabCIIntegration.save_to_project(tmp)
        content = existing.read_text()
        assert "stages:" in content
        assert "aisentinel-scan" in content
    finally:
        shutil.rmtree(tmp)


def test_gitlab_docs():
    docs = GitLabCIIntegration.get_docs()
    assert "GitLab" in docs
    assert len(docs) > 50


# ── Jenkins ──


def test_jenkins_generate():
    config = JenkinsIntegration.generate_config()
    assert "pipeline" in config
    assert "aisentinel" in config.lower()
    assert "python:3.11-slim" in config


def test_jenkins_save_to_project():
    tmp = tempfile.mkdtemp()
    try:
        path = JenkinsIntegration.save_to_project(tmp)
        assert path.exists()
        assert path.name == "Jenkinsfile.aisentinel"
        content = path.read_text()
        assert "pipeline" in content
    finally:
        shutil.rmtree(tmp)


def test_jenkins_docs():
    docs = JenkinsIntegration.get_docs()
    assert "Jenkins" in docs


# ── Azure DevOps ──


def test_azure_generate():
    config = AzureDevOpsIntegration.generate_config()
    assert "azure-pipelines" in config.lower() or "AISentinel" in config
    assert INSTALL_COMMAND in config
    assert "UsePythonVersion" in config


def test_azure_save_to_project():
    tmp = tempfile.mkdtemp()
    try:
        path = AzureDevOpsIntegration.save_to_project(tmp)
        assert path.exists()
        assert path.name == "azure-pipelines.aisentinel.yml"
        content = path.read_text()
        assert "aisentinel" in content.lower()
    finally:
        shutil.rmtree(tmp)


def test_azure_docs():
    docs = AzureDevOpsIntegration.get_docs()
    assert "Azure" in docs


@pytest.mark.parametrize(
    "integration", [GitLabCIIntegration, JenkinsIntegration, AzureDevOpsIntegration]
)
def test_scan_command_in_template_runs(integration, tmp_path, monkeypatch):
    """Run the exact arguments that the template gives to the CLI."""
    command = re.search(r"aisentinel scan ([^'\n]+)", integration.generate_config())
    arguments = command[1].replace("$(Build.ArtifactStagingDirectory)", ".").split()
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(main, ["scan", *arguments])
    assert result.exit_code == 0, result.output
    report = Path(arguments[arguments.index("--output-file") + 1])
    json.loads(report.read_text())


def test_yaml_templates_are_valid():
    for integration in (GitLabCIIntegration, AzureDevOpsIntegration):
        assert isinstance(yaml.safe_load(integration.generate_config()), dict)
