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

"""Configuration flags that switch a protection off."""

from __future__ import annotations

import re

from aisentinel.scanner import Finding, Rule
from aisentinel.scanner._files import is_ai_config, line_of

CONFIG_SUFFIXES = {".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf"}

_OFF = r"['\"]?\s*[:=]\s*['\"]?(?:false|off|disabled|no)\b"
_ON = r"['\"]?\s*[:=]\s*['\"]?(?:true|on|enabled|yes)\b"

# (rule, name, severity, only in AI configuration, pattern, message, remediation)
_FLAGS = [
    (
        "AISEC-024",
        "Insecure Fine-tuning Config",
        "medium",
        True,
        rf"\b(?:external_data_sources|model_merging){_ON}",
        "Fine-tuning takes in unreviewed data or weights",
        "Review where the training data and merged weights come from.",
    ),
    (
        "AISEC-025",
        "Missing Audit Logging",
        "medium",
        True,
        rf"\b(?:audit(?:_?log(?:ging)?|_trail)?|logging){_OFF}",
        "Logging is switched off",
        "Enable audit logging for model calls.",
    ),
    (
        "AISEC-026",
        "Cross-Tenant Data Leak",
        "critical",
        False,
        rf"\b(?:tenant_isolation{_OFF}|cross_tenant_access{_ON})",
        "Tenant isolation is switched off",
        "Turn tenant isolation back on.",
    ),
    (
        "AISEC-027",
        "Insecure Webhook Integration",
        "high",
        False,
        rf"\b(?:webhook_verify{_OFF}|allow_unverified_webhooks{_ON})",
        "Webhook verification is switched off",
        "Verify the signature of every incoming webhook.",
    ),
]


def scan_config(
    config_text: str, rules: list[Rule], location: str | None = None
) -> list[Finding]:
    """Scan text for flags that switch a protection off.

    Args:
        config_text: Configuration file (or source) content
        rules: List of applicable rules
        location: File the text comes from, for the report

    Returns:
        List of Finding objects
    """
    rule_ids = {r.id for r in rules}
    ai_config = is_ai_config(config_text)
    where = f" in {location}" if location else ""

    return [
        Finding(
            rule_id=rule_id,
            name=name,
            severity=severity,
            message=f"{message}{where}",
            location=location,
            line=line_of(config_text, match.start()),
            remediation=remediation,
        )
        for rule_id, name, severity, ai_only, pattern, message, remediation in _FLAGS
        if rule_id in rule_ids and (ai_config or not ai_only)
        for match in re.finditer(pattern, config_text, re.IGNORECASE)
    ]
