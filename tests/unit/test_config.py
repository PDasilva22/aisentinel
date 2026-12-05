"""Tests for configuration loader."""

import pytest
from pathlib import Path

from aisentinel.config import load_config, DEFAULT_CONFIG


class TestConfig:
    def test_default_config(self):
        config = load_config(Path("/nonexistent/path"))
        assert config["version"] == "1"
        assert "rules" in config
        assert "scan" in config

    def test_load_from_file(self, tmp_path):
        config_file = tmp_path / "aisentinel.yaml"
        config_file.write_text("version: '2'\nrules:\n  severity_threshold: critical\n")
        config = load_config(config_file)
        assert config["version"] == "2"
        assert config["rules"]["severity_threshold"] == "critical"

    def test_deep_merge(self, tmp_path):
        config_file = tmp_path / "aisentinel.yaml"
        config_file.write_text("scan:\n  targets:\n    - ./src\n    - ./tests\n")
        config = load_config(config_file)
        assert config["scan"]["targets"] == ["./src", "./tests"]
        # Should preserve other default scan keys
        assert "exclude" in config["scan"]

    def test_invalid_yaml_fallback(self, tmp_path):
        config_file = tmp_path / "aisentinel.yaml"
        config_file.write_text("invalid: yaml: [[[[")
        config = load_config(config_file)
        # Should fall back to defaults
        assert config["version"] == "1"
