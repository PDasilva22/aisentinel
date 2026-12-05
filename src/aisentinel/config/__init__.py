# This file is part of AISentinel.
#
# AISentinel is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# AISentinel is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with AISentinel. If not, see <https://www.gnu.org/licenses/>.
#


"""Configuration loader for AISentinel."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


DEFAULT_CONFIG = {
    "version": "1",
    "rules": {
        "enabled": ["owasp-llm-top10", "best-practices", "extended"],
        "severity_threshold": "medium",
    },
    "scan": {
        "targets": ["."],
        "exclude": ["**/*.md", "**/test_*", "**/node_modules/**", "**/.venv/**"],
    },
    "output": {
        "format": "terminal",
        "fail_on": "high",
    },
    "redteam": {
        "iterations": 50,
        "categories": ["direct_injection", "jailbreak", "data_extraction"],
    },
    "compliance": {
        "enabled": True,
        "framework": "eu_ai_act",
    },
}


def load_config(config_path: str | Path | None = None) -> dict[str, Any]:
    """Load AISentinel configuration from file.

    Args:
        config_path: Path to aisentinel.yaml. If None, searches for default locations.

    Returns:
        Merged configuration dict
    """
    config = DEFAULT_CONFIG.copy()

    if config_path is None:
        config_path = _find_config_file()

    if config_path and Path(config_path).exists():
        try:
            with open(config_path) as f:
                user_config = yaml.safe_load(f)
            if user_config:
                config = _deep_merge(config, user_config)
        except (yaml.YAMLError, OSError):
            pass

    return config


def _find_config_file() -> Path | None:
    """Search for aisentinel.yaml in common locations."""
    search_paths = [
        Path("aisentinel.yaml"),
        Path("aisentinel.yml"),
        Path(".aisentinel.yaml"),
        Path.home() / ".aisentinel" / "config.yaml",
    ]

    for path in search_paths:
        if path.exists():
            return path

    return None


def _deep_merge(base: dict, override: dict) -> dict:
    """Deep merge two dicts, override takes precedence."""
    result = base.copy()
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result
