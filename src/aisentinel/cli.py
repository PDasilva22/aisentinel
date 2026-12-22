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


"""AISentinel CLI - Main entry point for the security scanner."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import click
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from aisentinel import __version__

if TYPE_CHECKING:
    from aisentinel.scanner import ScanResult

console = Console()
# Banners and summaries, so that stdout holds only the report
log = Console(stderr=True)

SEVERITIES = ["critical", "high", "medium", "low"]


def _write(text: str, output_file: str | None) -> None:
    """Write a report to a file, or to stdout."""
    if output_file:
        Path(output_file).write_text(text, encoding="utf-8")
        log.print(f"✅ Written to {escape(output_file)}")
    else:
        click.echo(text)


@click.group()
@click.version_option(version=__version__, prog_name="aisentinel")
def main():
    """🛡️  AISentinel - Static security checks for LLM applications

    Scan your AI stack for security vulnerabilities:
    prompts, models, guardrails, and pipelines.
    """
    pass


@main.command()
@click.option(
    "--target", "-t", type=click.Path(exists=True), help="Directory or file to scan"
)
@click.option("--prompt", "-p", type=str, help="Scan a single prompt string")
@click.option("--model", "-m", type=click.Path(exists=True), help="Scan a model file")
@click.option(
    "--output",
    "-o",
    type=click.Choice(["terminal", "json", "sarif"]),
    default="terminal",
)
@click.option(
    "--output-file", type=click.Path(), help="Write the json or sarif report to a file"
)
@click.option(
    "--fail-on",
    type=click.Choice(SEVERITIES),
    help="Exit with 1 if findings >= this severity  [default: high]",
)
@click.option(
    "--config",
    "-c",
    type=click.Path(exists=True),
    help="Config file  [default: ./aisentinel.yaml]",
)
@click.option("--rules", "-r", help="Comma-separated rule IDs to apply")
@click.option(
    "--diff",
    metavar="REVISION",
    help="Report only files changed since this git revision",
)
def scan(target, prompt, model, output, output_file, fail_on, config, rules, diff):
    """Scan AI systems for security vulnerabilities.

    Exit codes: 0 nothing at or above --fail-on, 1 findings, 2 usage error.

    Examples:

        aisentinel scan --target ./my-ai-project

        aisentinel scan --target . --diff main

        aisentinel scan --prompt "Your system prompt"

        aisentinel scan --model ./models/my-model.gguf
    """
    from aisentinel.config import ConfigError, load_config
    from aisentinel.scanner import SEVERITY_ORDER, run_scan

    if not any([target, prompt, model]):
        raise click.UsageError("Provide --target, --prompt, or --model")
    if output_file and output == "terminal":
        raise click.UsageError("--output-file needs --output json or sarif")
    if diff and not target:
        raise click.UsageError("--diff needs --target")

    try:
        settings = load_config(config, strict=True)
        result = run_scan(
            target=target,
            prompt=prompt,
            model=model,
            rules_filter=rules,
            exclude=settings["scan"]["exclude"],
            min_severity=settings["rules"]["severity_threshold"],
            disabled_rules=settings["rules"]["disabled"],
            diff=diff,
        )
    except (ConfigError, ValueError) as exc:
        raise click.UsageError(str(exc)) from exc

    if output == "terminal":
        _print_terminal(result)
    else:
        report = result.to_dict() if output == "json" else result.to_sarif()
        _write(json.dumps(report, indent=2), output_file)

    threshold = SEVERITY_ORDER[fail_on or settings["output"]["fail_on"]]
    if any(SEVERITY_ORDER[f.severity] >= threshold for f in result.findings):
        sys.exit(1)


SEVERITY_COLORS = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
}


def _severity(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "white")
    return f"[{color}]{severity.upper()}[/{color}]"


def _print_terminal(result: ScanResult) -> None:
    """Print results in human-readable terminal format."""
    console.print(
        Panel.fit(
            f"[bold blue]🛡️  AISentinel v{__version__}[/bold blue]\n"
            "[dim]AI Security Scanner[/dim]",
            border_style="blue",
        )
    )
    if result.findings:
        table = Table(title="Scan Results")
        table.add_column("Severity", style="bold")
        table.add_column("Rule ID", no_wrap=True)
        table.add_column("Message")
        table.add_column("Location", overflow="fold")
        for finding in result.findings:
            location = finding.location or "-"
            if finding.line:
                location = f"{location}:{finding.line}"
            table.add_row(
                _severity(finding.severity),
                finding.rule_id,
                escape(finding.message),
                escape(location),
            )
        console.print(table)
        fixes = {(f.rule_id, f.remediation) for f in result.findings if f.remediation}
        console.print("\n[bold]How to fix[/bold]")
        for rule_id, remediation in sorted(fixes):
            console.print(f"  {rule_id}  {escape(remediation)}")

    summary = result.summary
    counts = ", ".join(f"{summary.get(s, 0)} {s}" for s in SEVERITIES)
    console.print(f"\n📊 [bold]Results:[/bold] {counts}")
    console.print(
        f"[dim]{result.scanned_files} files, {result.rules_applied} rules, "
        f"{result.suppressed} ignored by a comment[/dim]"
    )
    if result.skipped:
        names = ", ".join(result.skipped[:5])
        more = f" and {len(result.skipped) - 5} more" if len(result.skipped) > 5 else ""
        console.print(
            f"[yellow]Not fully checked (too large, unreadable or invalid Python): "
            f"{escape(names)}{more}[/yellow]"
        )


@main.command()
def rules():
    """List the security rules."""
    from aisentinel.scanner import list_rules

    rule_list = list_rules()

    table = Table(title="Rules")
    table.add_column("Rule ID", style="bold cyan", no_wrap=True)
    table.add_column("Name")
    table.add_column("Severity")
    table.add_column("OWASP")
    table.add_column("Checks")

    for rule in rule_list:
        table.add_row(
            rule.id,
            rule.name,
            rule.severity,
            rule.owasp_ref or "-",
            rule.inputs,
        )

    console.print(table)


@main.command()
@click.option("--prompt", "-p", type=str, help="Prompt to mutate")
@click.option(
    "--iterations",
    "-n",
    type=click.IntRange(min=1),
    default=50,
    help="Maximum number of payloads",
)
@click.option(
    "--output", "-o", type=click.Choice(["terminal", "json"]), default="terminal"
)
def redteam(prompt, iterations, output):
    """Generate attack payloads to try against your own system.

    Nothing is executed: no model is contacted and no result is measured.

    Examples:

        aisentinel redteam

        aisentinel redteam --prompt "Your prompt" --iterations 100 --output json
    """
    from aisentinel.redteam import run_redteam

    result = run_redteam(prompt=prompt, iterations=iterations)

    if output == "json":
        click.echo(json.dumps(result.to_dict(), indent=2))
        return

    table = Table(title="Red team payloads")
    table.add_column("ID", style="bold")
    table.add_column("Category")
    table.add_column("Severity")
    table.add_column("Payload")
    for r in result.results:
        payload = r.payload if len(r.payload) <= 200 else r.payload[:200] + "…"
        table.add_row(r.attack_id, r.category, _severity(r.severity), escape(payload))
    console.print(table)
    console.print(
        f"\n{len(result.results)} payloads generated. "
        "[bold]None was executed[/bold]: send them to your system and check its answers."
    )


@main.command()
@click.option(
    "--target",
    "-t",
    type=click.Path(exists=True, file_okay=False),
    required=True,
    help="Project directory",
)
@click.option(
    "--output",
    "-o",
    type=click.Choice(["json", "markdown", "cyclonedx"]),
    default="json",
)
@click.option("--output-file", type=click.Path(), help="Write output to file")
def aibom(target, output, output_file):
    """Generate AI Bill of Materials (AI-BOM) for a project.

    Lists model files, imported AI frameworks and hardcoded provider keys.

    Examples:

        aisentinel aibom --target ./my-ai-project

        aisentinel aibom --target . --output cyclonedx --output-file bom.json
    """
    from aisentinel.aibom import generate_aibom

    bill = generate_aibom(target)

    if output == "markdown":
        report = bill.to_markdown()
    else:
        data = bill.to_dict() if output == "json" else bill.to_cyclonedx()
        report = json.dumps(data, indent=2)
    _write(report, output_file)

    summary = bill.summary
    log.print(f"\n📊 [bold]Discovered:[/bold] {summary['total_components']} components")
    for comp_type, count in summary["by_type"].items():
        log.print(f"   • {comp_type}: {count}")


@main.command()
@click.option(
    "--target",
    "-t",
    type=click.Path(exists=True, file_okay=False),
    required=True,
    help="Project directory",
)
@click.option(
    "--output",
    "-o",
    type=click.Choice(["terminal", "json", "markdown"]),
    default="terminal",
)
@click.option(
    "--output-file", type=click.Path(), help="Write the json or markdown report"
)
@click.option("--project-name", type=str, help="Project name for report")
def compliance(target, output, output_file, project_name):
    """Prepare an EU AI Act checklist with hints from the project's files.

    A starting point for a human review. It does not establish compliance.

    Examples:

        aisentinel compliance --target ./my-ai-app

        aisentinel compliance --target . --output markdown --output-file report.md
    """
    from aisentinel.compliance import DISCLAIMER, ICONS, run_compliance_check

    if output_file and output == "terminal":
        raise click.UsageError("--output-file needs --output json or markdown")

    report = run_compliance_check(target, project_name=project_name)

    if output == "json":
        _write(json.dumps(report.to_dict(), indent=2), output_file)
        return
    if output == "markdown":
        _write(report.to_markdown(), output_file)
        return

    table = Table(title=f"EU AI Act checklist — {escape(report.project_name)}")
    table.add_column("ID", style="bold")
    table.add_column("Article")
    table.add_column("Item")
    table.add_column("Status")
    table.add_column("Hint", overflow="fold")
    for c in report.checks:
        status = f"{ICONS[c.status]} {c.status.replace('_', ' ')}"
        table.add_row(c.check_id, c.article, c.title, status, escape(c.evidence))
    console.print(table)
    console.print(f"\n[bold]{DISCLAIMER}[/bold]")


# ─── Rule Authoring ────────────────────────────────────────────────


@main.group()
def author():
    """Create and manage custom security rules."""
    pass


@author.command("create")
@click.option("--name", "-n", required=True, help="Rule name")
@click.option(
    "--severity",
    "-s",
    required=True,
    type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]),
)
@click.option(
    "--category",
    "-c",
    required=True,
    type=click.Choice(
        [
            "injection",
            "data_leak",
            "guardrails",
            "secrets",
            "config",
            "compliance",
            "model_safety",
            "pipeline",
        ]
    ),
)
@click.option("--pattern", "-p", required=True, help="Regex pattern")
@click.option("--description", "-d", default="", help="Rule description")
@click.option("--fix", "-f", default="", help="Suggested fix")
def author_create(name, severity, category, pattern, description, fix):
    """Create a new custom security rule."""
    from aisentinel.rules.author import RuleAuthor, RuleValidator

    rule_author = RuleAuthor()
    rule = rule_author.create_rule(
        name=name,
        severity=severity,
        category=category,
        pattern=pattern,
        description=description,
        fix=fix,
    )
    validation = RuleValidator.validate(rule)
    if not validation["valid"]:
        for err in validation["errors"]:
            console.print(f"[red]Error: {err}[/red]")
        sys.exit(1)

    path = rule_author.save_rule(rule)
    console.print(f"[green]✅ Rule {rule.id} created: {path}[/green]")
    if validation["warnings"]:
        for w in validation["warnings"]:
            console.print(f"[yellow]Warning: {w}[/yellow]")


@author.command("list")
def author_list():
    """List all custom rules."""
    from aisentinel.rules.author import RuleAuthor

    author = RuleAuthor()
    rules = author.list_rules()
    if not rules:
        console.print("[dim]No custom rules. Use: aisentinel author create[/dim]")
        return

    table = Table(title="Custom Rules")
    table.add_column("ID", style="bold cyan")
    table.add_column("Name")
    table.add_column("Severity")
    table.add_column("Category")
    for r in rules:
        table.add_row(
            r.get("id", "?"),
            r.get("name", ""),
            r.get("severity", ""),
            r.get("category", ""),
        )
    console.print(table)


@author.command("validate")
@click.argument("rule_id")
def author_validate(rule_id):
    """Validate a custom rule."""
    from aisentinel.rules.author import RuleAuthor, RuleValidator

    rule_author = RuleAuthor()
    rule = rule_author.load_rule(rule_id)
    if not rule:
        console.print(f"[red]Rule '{rule_id}' not found[/red]")
        sys.exit(1)

    result = RuleValidator.validate(rule)
    if result["valid"]:
        console.print(f"[green]✅ Rule {rule_id} is valid[/green]")
    else:
        for err in result["errors"]:
            console.print(f"[red]Error: {err}[/red]")
    for w in result["warnings"]:
        console.print(f"[yellow]Warning: {w}[/yellow]")


# ─── Integrations ──────────────────────────────────────────────────


@main.command()
@click.argument("platform", type=click.Choice(["gitlab", "jenkins", "azure"]))
@click.option(
    "--target", "-t", type=click.Path(), default=".", help="Project directory"
)
def integration(platform, target):
    """Generate CI/CD integration templates.

    Platforms: gitlab, jenkins, azure

    Examples:

        aisentinel integration gitlab

        aisentinel integration jenkins --target ./my-project
    """
    if platform == "gitlab":
        from aisentinel.integrations import GitLabCIIntegration

        path = GitLabCIIntegration.save_to_project(target)
        console.print(f"[green]✅ GitLab CI template saved to {path}[/green]")
    elif platform == "jenkins":
        from aisentinel.integrations import JenkinsIntegration

        path = JenkinsIntegration.save_to_project(target)
        console.print(f"[green]✅ Jenkins pipeline saved to {path}[/green]")
    elif platform == "azure":
        from aisentinel.integrations import AzureDevOpsIntegration

        path = AzureDevOpsIntegration.save_to_project(target)
        console.print(f"[green]✅ Azure DevOps pipeline saved to {path}[/green]")


if __name__ == "__main__":
    main()
