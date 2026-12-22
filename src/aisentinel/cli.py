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

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from aisentinel import __version__

console = Console()


@click.group()
@click.version_option(version=__version__, prog_name="aisentinel")
def main():
    """🛡️  AISentinel - The DevSecOps Scanner for AI Systems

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
@click.option("--output-file", type=click.Path(), help="Write output to file")
@click.option(
    "--fail-on",
    type=click.Choice(["critical", "high", "medium", "low"]),
    default="high",
    help="Exit with error if findings >= this severity",
)
@click.option(
    "--config", "-c", type=click.Path(exists=True), help="Config file (aisentinel.yaml)"
)
@click.option("--rules", "-r", type=str, help="Comma-separated rule IDs to run")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
def scan(target, prompt, model, output, output_file, fail_on, config, rules, verbose):
    """Scan AI systems for security vulnerabilities.

    Examples:

        aisentinel scan --target ./my-ai-project

        aisentinel scan --prompt "Your system prompt"

        aisentinel scan --model ./models/my-model.gguf
    """
    from aisentinel.scanner import ScanResult, run_scan

    # Suppress banner for machine-readable output
    if output == "terminal":
        console.print(
            Panel.fit(
                f"[bold blue]🛡️  AISentinel v{__version__}[/bold blue]\n"
                "[dim]AI Security Scanner[/dim]",
                border_style="blue",
            )
        )

    if not any([target, prompt, model]):
        console.print("[red]Error: Provide --target, --prompt, or --model[/red]")
        sys.exit(1)

    # Run scan
    result: ScanResult = run_scan(
        target=target,
        prompt=prompt,
        model=model,
        rules_filter=rules,
        verbose=verbose,
    )

    # Output results
    if output == "terminal":
        _print_terminal(result)
    elif output == "json":
        _print_json(result, output_file)
    elif output == "sarif":
        _print_sarif(result, output_file)

    # Exit code based on severity threshold
    severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    max_severity = max(
        (severity_order.get(f.severity, 0) for f in result.findings), default=0
    )
    if max_severity >= severity_order.get(fail_on, 2):
        sys.exit(1)


def _print_terminal(result: "ScanResult"):
    """Print results in human-readable terminal format."""
    table = Table(title="Scan Results")
    table.add_column("Severity", style="bold")
    table.add_column("Rule ID")
    table.add_column("Message")
    table.add_column("Location")

    severity_colors = {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "green",
    }

    for finding in result.findings:
        color = severity_colors.get(finding.severity, "white")
        table.add_row(
            f"[{color}]{finding.severity.upper()}[/{color}]",
            finding.rule_id,
            finding.message,
            finding.location or "-",
        )

    console.print(table)

    # Summary
    summary = result.summary
    console.print(
        f"\n📊 [bold]Results:[/bold] "
        f"{summary.get('critical', 0)} critical, "
        f"{summary.get('high', 0)} high, "
        f"{summary.get('medium', 0)} medium, "
        f"{summary.get('low', 0)} low"
    )


def _print_json(result: "ScanResult", output_file: str | None):
    """Print results as JSON."""
    import json

    data = result.to_dict()
    output_str = json.dumps(data, indent=2)
    if output_file:
        Path(output_file).write_text(output_str)
    else:
        print(output_str)


def _print_sarif(result: "ScanResult", output_file: str | None):
    """Print results in SARIF 2.1.0 format."""
    sarif = result.to_sarif()
    import json

    output_str = json.dumps(sarif, indent=2)
    if output_file:
        Path(output_file).write_text(output_str)
    else:
        print(output_str)


@main.command()
def rules():
    """List available security rules."""
    from aisentinel.scanner import list_rules

    rule_list = list_rules()

    table = Table(title="Available Rules")
    table.add_column("Rule ID", style="bold cyan")
    table.add_column("Name")
    table.add_column("Severity")
    table.add_column("OWASP")

    for rule in rule_list:
        table.add_row(rule.id, rule.name, rule.severity, rule.owasp_ref or "-")

    console.print(table)


@main.command()
@click.option(
    "--target", "-t", type=click.Path(exists=True), help="Directory to test against"
)
@click.option("--prompt", "-p", type=str, help="Single prompt to fuzz")
@click.option(
    "--iterations", "-n", type=int, default=50, help="Number of attack variations"
)
@click.option(
    "--output", "-o", type=click.Choice(["terminal", "json"]), default="terminal"
)
def redteam(target, prompt, iterations, output):
    """Run red team testing against AI systems.

    Generates attack payloads and tests for vulnerabilities.

    Examples:

        aisentinel redteam --target ./my-ai-app

        aisentinel redteam --prompt "Your system prompt" --iterations 100
    """
    from aisentinel.redteam import run_redteam

    console.print(
        Panel.fit("[bold red]🔴 Red Team Mode[/bold red]", border_style="red")
    )

    if not target and not prompt:
        console.print("[red]Error: Provide --target or --prompt[/red]")
        sys.exit(1)

    result = run_redteam(target=target, prompt=prompt, iterations=iterations)

    if output == "terminal":
        table = Table(title=f"Red Team Results — {result.target}")
        table.add_column("ID", style="bold")
        table.add_column("Category")
        table.add_column("Severity")
        table.add_column("Description")
        table.add_column("Success")

        severity_colors = {"critical": "bold red", "high": "red", "medium": "yellow"}

        for r in result.results:
            color = severity_colors.get(r.severity, "white")
            table.add_row(
                r.attack_id,
                r.category,
                f"[{color}]{r.severity.upper()}[/{color}]",
                r.description,
                "✅" if r.success else "❌",
            )

        console.print(table)
        console.print(
            f"\n📊 [bold]Total:[/bold] {result.attacks_total} | "
            f"[red]Successful:[/red] {result.attacks_successful} | "
            f"[green]Blocked:[/green] {result.attacks_failed}"
        )
        console.print(f"🛡️  [bold]Risk Score:[/bold] {result.risk_score:.2f}")

    elif output == "json":
        import json

        print(json.dumps(result.to_dict(), indent=2))


@main.command()
@click.option(
    "--target",
    "-t",
    type=click.Path(exists=True),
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

    Scans and catalogs all AI components: models, frameworks, APIs, datasets.

    Examples:

        aisentinel aibom --target ./my-ai-project

        aisentinel aibom --target . --output cyclonedx --output-file bom.json
    """
    from aisentinel.aibom import generate_aibom

    console.print(
        Panel.fit("[bold blue]📦 AI-BOM Generator[/bold blue]", border_style="blue")
    )

    bill = generate_aibom(target)

    if output == "json":
        import json

        output_str = json.dumps(bill.to_dict(), indent=2)
    elif output == "markdown":
        output_str = bill.to_markdown()
    elif output == "cyclonedx":
        import json

        output_str = json.dumps(bill.to_cyclonedx(), indent=2)

    if output_file:
        Path(output_file).write_text(output_str)
        console.print(f"✅ Written to {output_file}")
    else:
        print(output_str)

    # Print summary
    s = bill.summary
    console.print(f"\n📊 [bold]Discovered:[/bold] {s['total_components']} components")
    for comp_type, count in s["by_type"].items():
        console.print(f"   • {comp_type}: {count}")


@main.command()
@click.option(
    "--target",
    "-t",
    type=click.Path(exists=True),
    required=True,
    help="Project directory",
)
@click.option(
    "--output",
    "-o",
    type=click.Choice(["terminal", "json", "markdown"]),
    default="terminal",
)
@click.option("--output-file", type=click.Path(), help="Write output to file")
@click.option("--project-name", type=str, help="Project name for report")
def compliance(target, output, output_file, project_name):
    """Run EU AI Act compliance audit on a project.

    Checks against EU AI Act articles: risk classification, transparency,
    human oversight, robustness, governance, and documentation.

    Examples:

        aisentinel compliance --target ./my-ai-app

        aisentinel compliance --target . --output markdown --output-file report.md
    """
    from aisentinel.compliance import run_compliance_check

    console.print(
        Panel.fit(
            "[bold yellow]📋 EU AI Act Compliance Audit[/bold yellow]",
            border_style="yellow",
        )
    )

    report = run_compliance_check(target, project_name=project_name)

    if output == "terminal":
        table = Table(title=f"EU AI Act Compliance — {report.project_name}")
        table.add_column("ID", style="bold")
        table.add_column("Article")
        table.add_column("Check")
        table.add_column("Status")

        status_colors = {
            "pass": "bold green",
            "fail": "bold red",
            "warning": "bold yellow",
            "not_applicable": "dim",
        }

        for c in report.checks:
            color = status_colors.get(c.status, "white")
            icon = {
                "pass": "✅",
                "fail": "❌",
                "warning": "⚠️",
                "not_applicable": "⏭️",
            }.get(c.status, "•")
            table.add_row(
                c.check_id,
                c.article,
                c.title,
                f"[{color}]{icon} {c.status.upper()}[/{color}]",
            )

        console.print(table)

        s = report.summary
        score_color = (
            "green"
            if s["compliance_score"] >= 70
            else "yellow"
            if s["compliance_score"] >= 50
            else "red"
        )
        console.print(f"\n📊 [bold]Risk Level:[/bold] {report.risk_level.upper()}")
        console.print(
            f"📊 [bold]Compliance Score:[/bold] [{score_color}]{s['compliance_score']}%[/{score_color}]"
        )
        console.print(
            f"📊 [bold]Checks:[/bold] {s['statuses'].get('pass', 0)} pass, {s['statuses'].get('fail', 0)} fail, {s['statuses'].get('warning', 0)} warning"
        )

    elif output == "json":
        import json

        output_str = json.dumps(report.to_dict(), indent=2)
        if output_file:
            Path(output_file).write_text(output_str)
            console.print(f"✅ Written to {output_file}")
        else:
            print(output_str)

    elif output == "markdown":
        output_str = report.to_markdown()
        if output_file:
            Path(output_file).write_text(output_str)
            console.print(f"✅ Written to {output_file}")
        else:
            print(output_str)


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
        return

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
        return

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
