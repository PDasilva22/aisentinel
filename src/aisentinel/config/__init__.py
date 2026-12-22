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

from copy import deepcopy
from pathlib import Path
from typing import Any

import yaml

# Every supported setting. Anything else in a config file is reported.
DEFAULT_CONFIG: dict[str, Any] = {
    "version": "1",
    "rules": {
        "disabled": [],
        "severity_threshold": "low",
    },
    "scan": {
        "exclude": [],
    },
    "output": {
        "fail_on": "high",
    },
}

SEVERITIES = ("critical", "high", "medium", "low")


class ConfigError(ValueError):
    """The configuration file cannot be used."""


def load_config(
    config_path: str | Path | None = None, strict: bool = False
) -> dict[str, Any]:
    """Load AISentinel configuration from file.

    Args:
        config_path: Path to aisentinel.yaml. If None, searches for default locations.
        strict: Raise ConfigError on an unusable file instead of using the defaults.

    Returns:
        Merged configuration dict
    """
    if config_path is None:
        config_path = _find_config_file()
    if config_path is None or (not strict and not Path(config_path).exists()):
        return deepcopy(DEFAULT_CONFIG)

    try:
        with open(config_path, encoding="utf-8") as f:
            user_config = yaml.safe_load(f) or {}
        if not isinstance(user_config, dict):
            raise ConfigError("the file must contain a mapping")
        if strict:
            _validate(user_config)
    except (yaml.YAMLError, OSError, ConfigError) as exc:
        if strict:
            raise ConfigError(f"{config_path}: {exc}") from exc
        return deepcopy(DEFAULT_CONFIG)

    return _deep_merge(deepcopy(DEFAULT_CONFIG), user_config)


def _validate(config: dict[str, Any]) -> None:
    """Reject settings that would otherwise be ignored without notice."""
    for section, value in config.items():
        if section not in DEFAULT_CONFIG:
            raise ConfigError(f"unknown setting: {section}")
        defaults = DEFAULT_CONFIG[section]
        if not isinstance(defaults, dict):
            continue
        if not isinstance(value, dict):
            raise ConfigError(f"{section} must be a mapping")
        for key, setting in value.items():
            if key not in defaults:
                raise ConfigError(f"unknown setting: {section}.{key}")
            if isinstance(defaults[key], list):
                if not isinstance(setting, list):
                    raise ConfigError(f"{section}.{key} must be a list")
            elif setting not in SEVERITIES:
                raise ConfigError(
                    f"{section}.{key} must be one of: {', '.join(SEVERITIES)}"
                )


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
