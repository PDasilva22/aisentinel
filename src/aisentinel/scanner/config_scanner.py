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


"""Additional scanner for config and system-level security rules."""

from __future__ import annotations

import json
import re

from aisentinel.scanner import Finding, Rule


def scan_config(config_text: str, rules: list[Rule]) -> list[Finding]:
    """Scan configuration files for security vulnerabilities.

    Args:
        config_text: Configuration file content
        rules: List of applicable rules

    Returns:
        List of Finding objects
    """
    findings: list[Finding] = []
    rule_ids = {r.id for r in rules}

    # Check for Insecure Fine-tuning Config (AISEC-024)
    if "AISEC-024" in rule_ids:
        try:
            config_data = json.loads(config_text)
            # Check for overly permissive fine-tuning settings
            if isinstance(config_data, dict):
                # Look for keys that might indicate unsafe fine-tuning
                risky_keys = [
                    "data_augmentation",
                    "external_data_sources",
                    "weight_sharing",
                    "model_merging",
                ]
                for key in risky_keys:
                    if key in config_data and config_data[key]:
                        findings.append(
                            Finding(
                                rule_id="AISEC-024",
                                name="Insecure Fine-tuning Config",
                                severity="high",
                                message=f"Potentially risky fine-tuning configuration: {key} is enabled",
                                remediation="Review and restrict fine-tuning parameters. Ensure data sources and augmentation are trustworthy.",
                            )
                        )
        except (json.JSONDecodeError, TypeError):
            pass

    # Check for Missing Audit Logging (AISEC-025)
    if "AISEC-025" in rule_ids:
        logging_indicators = [
            r"(?:log(?:ging)?)\s*=\s*(?:false|off|disabled)",
            r"audit\s*(?:log|trail)\s*=\s*(?:false|off|disabled)",
            r"monitoring\s*=\s*(?:false|off|disabled)",
        ]
        for pattern in logging_indicators:
            if re.search(pattern, config_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-025",
                        name="Missing Audit Logging",
                        severity="medium",
                        message="Audit logging appears to be disabled in configuration",
                        remediation="Enable comprehensive audit logging for all AI system interactions.",
                    )
                )

    # Cross-Tenant Data Leak Detection (AISEC-026)
    if "AISEC-026" in rule_ids:
        tenant_leak_patterns = [
            r"tenant_isolation\s*=\s*(?:false|off|disabled)",
            r"cross_tenant_access\s*=\s*(?:true|enabled)",
            r"shared_resources\s*=\s*(?:true|enabled)",
        ]
        for pattern in tenant_leak_patterns:
            if re.search(pattern, config_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-026",
                        name="Cross-Tenant Data Leak",
                        severity="critical",
                        message="Configuration suggests potential cross-tenant data access",
                        remediation="Implement strict tenant isolation. Ensure no cross-tenant data sharing.",
                    )
                )

    # Insecure Webhook Integration (AISEC-027)
    if "AISEC-027" in rule_ids:
        webhook_insecurity_patterns = [
            r"webhook_verify\s*=\s*(?:false|off|disabled)",
            r"webhook_secret\s*=\s*(?:null|empty|'')",
            r"allow_unverified_webhooks\s*=\s*(?:true|enabled)",
        ]
        for pattern in webhook_insecurity_patterns:
            if re.search(pattern, config_text, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="AISEC-027",
                        name="Insecure Webhook Integration",
                        severity="high",
                        message="Webhook configuration shows potential security vulnerabilities",
                        remediation="Enable webhook verification, use strong secrets, and validate all incoming webhook requests.",
                    )
                )

    return findings
