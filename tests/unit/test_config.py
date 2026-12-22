"""Tests for configuration loader."""

from pathlib import Path

import pytest

from aisentinel.config import ConfigError, load_config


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

    def test_example_file_is_valid(self):
        example = Path(__file__).parents[2] / "aisentinel.example.yaml"
        config = load_config(example, strict=True)
        assert config["rules"]["disabled"] == ["AISEC-015"]

    @pytest.mark.parametrize(
        "text",
        [
            "github:\n  annotations: true\n",
            "scan:\n  targets: [src]\n",
            "scan:\n  exclude: tests\n",
            "output:\n  fail_on: severe\n",
            "rules: all\n",
            "- a list\n",
            "invalid: yaml: [[[[",
        ],
    )
    def test_strict_rejects_what_it_would_ignore(self, tmp_path, text):
        config_file = tmp_path / "aisentinel.yaml"
        config_file.write_text(text)
        with pytest.raises(ConfigError):
            load_config(config_file, strict=True)

    def test_defaults_are_not_shared(self):
        load_config(Path("/nonexistent"))["scan"]["exclude"].append("x")
        assert load_config(Path("/nonexistent"))["scan"]["exclude"] == []
