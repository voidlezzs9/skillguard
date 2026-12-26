"""Typer CLI for SkillGuard (scan, lock, verify).

Designed to be PowerShell 5.1 safe (ASCII status tags, UTF-8 file output).
"""

from __future__ import annotations

import json
from enum import Enum
from io import StringIO
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from guardrails.compiler import write_hardening_bundle
from scanner.engine import scan_path
from scanner.lockfile import generate_lockfile, verify_lockfile
from scanner.models import ScanSummary
from scanner.sarif import summary_to_sarif_json
from scanner.semantic import SemanticAuditResult, run_semantic_audit

app = typer.Typer(
    name="skillguard",
    help="Static security scanner, SHA-256 lockfile, and SARIF 2.1.0 exporter for AI agent skills.",
    add_completion=False,
)


class OutputFormat(str, Enum):
    terminal = "terminal"
    json = "json"
    sarif = "sarif"


class FailOn(str, Enum):
    warn = "warn"
    block = "block"


_VERDICT_STYLE = {
    "PASS": "green",
    "WARN": "yellow",
    "BLOCK": "bold red",
}

_SEVERITY_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}


def _render_terminal(summary: ScanSummary, console: Console) -> None:
    """Render a clean, ASCII-safe Rich report for a ScanSummary."""
    console.print(f"\nSkillGuard Scan Report: {summary.scanned_path}")
    console.print(
        f"Skills: {summary.total_skills} | "
        f"[green]PASS: {summary.passed}[/green] | "
        f"[yellow]WARN: {summary.warned}[/yellow] | "
        f"[bold red]BLOCK: {summary.blocked}[/bold red] | "
        f"Findings: {summary.total_findings}"
        + (
            f" (suppressed: {summary.suppressed_findings})"
            if summary.suppressed_findings
            else ""
        )
    )

    if summary.total_skills == 0:
        console.print("[yellow]No SKILL.md bundles found under target path.[/yellow]")
        return

    overview = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
    overview.add_column("Verdict", width=9)
    overview.add_column("Score", justify="right", width=7)
    overview.add_column("Findings", justify="right", width=9)
    overview.add_column("Skill")
    overview.add_column("SHA-256 (prefix)", width=14)

    for skill in summary.skills:
        verdict_text = Text(
            f"[{skill.verdict}]", style=_VERDICT_STYLE.get(skill.verdict, "")
        )
        overview.add_row(
            verdict_text,
            f"{skill.risk_score}/100",
            str(len(skill.findings)),
            skill.skill_name,
            skill.sha256_tree_hash[:12],
        )

    console.print()
    console.print(overview)

    skills_with_findings = [s for s in summary.skills if s.findings]
    if skills_with_findings:
        console.print("\nDetailed Findings:")
        details = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
        details.add_column("Rule", width=7)
        details.add_column("Severity", width=9)
        details.add_column("Skill", width=20)
        details.add_column("Location")
        details.add_column("Snippet")

        for skill in skills_with_findings:
            for finding in skill.findings:
                sev_text = Text(
                    finding.severity,
                    style=_SEVERITY_STYLE.get(finding.severity, ""),
                )
                details.add_row(
                    finding.rule_id,
                    sev_text,
                    skill.skill_name,
                    f"{finding.file_path}:{finding.line}",
                    finding.snippet[:80],
                )
        console.print(details)
    console.print()


def _should_fail(summary: ScanSummary, fail_on: FailOn | None) -> bool:
    if fail_on is None:
        return False
    if fail_on == FailOn.block:
        return summary.blocked > 0
    if fail_on == FailOn.warn:
        return summary.blocked > 0 or summary.warned > 0
    return False


@app.command()
def scan(
    path: Path = typer.Argument(
        ..., help="Path to a skill directory (containing SKILL.md) or parent collection."
    ),
    format: OutputFormat = typer.Option(
        OutputFormat.terminal,
        "--format",
        "-f",
        case_sensitive=False,
        help="Output format: terminal, json, or sarif.",
    ),
    output: Optional[Path] = typer.Option(
        None,
        "--output",
        "-o",
        help="Write formatted report to a file (UTF-8).",
    ),
    fail_on: Optional[FailOn] = typer.Option(
        None,
        "--fail-on",
        case_sensitive=False,
        help="Exit non-zero if any skill reaches 'warn' or 'block'.",
    ),
    baseline: Optional[Path] = typer.Option(
        None,
        "--baseline",
        "-b",
        help="Optional baseline JSON file of finding fingerprints to suppress.",
    ),
    llm: bool = typer.Option(
        False,
        "--llm",
        help="Run optional Gemini semantic chain-of-attack audit (gracefully skips offline).",
    ),
    model: str = typer.Option(
        "gemini-3.5-flash-lite",
        "--model",
        help="Gemini model name to use with --llm.",
    ),
) -> None:
    """Scan AI agent skill folders using deterministic static security rules."""
    if not path.exists():
        typer.echo(f"Error: path does not exist: {path}", err=True)
        raise typer.Exit(code=2)
    if baseline is not None and not baseline.exists():
        typer.echo(f"Error: baseline file does not exist: {baseline}", err=True)
        raise typer.Exit(code=2)

    summary = scan_path(path, baseline_path=baseline)
    semantic_results: dict[str, SemanticAuditResult] = {}
    if llm:
        for skill in summary.skills:
            semantic_results[skill.skill_name] = run_semantic_audit(
                Path(skill.path), skill, model=model
            )

    if format == OutputFormat.json:
        payload = summary.model_dump()
        if llm:
            payload["semantic_audits"] = {
                name: res.model_dump() for name, res in semantic_results.items()
            }
        rendered = json.dumps(payload, indent=2) + "\n"
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
            typer.echo(f"JSON report written to {output}")
        else:
            typer.echo(rendered, nl=False)
    elif format == OutputFormat.sarif:
        rendered = summary_to_sarif_json(summary)
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
            typer.echo(f"SARIF 2.1.0 report written to {output}")
        else:
            typer.echo(rendered, nl=False)
    else:
        if output is not None:
            buf = StringIO()
            file_console = Console(file=buf, no_color=True, width=120)
            _render_terminal(summary, file_console)
            if llm:
                _render_semantic_terminal(semantic_results, file_console)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(buf.getvalue(), encoding="utf-8")
            typer.echo(f"Terminal report written to {output}")
        else:
            console = Console()
            _render_terminal(summary, console)
            if llm:
                _render_semantic_terminal(semantic_results, console)

    if _should_fail(summary, fail_on):
        raise typer.Exit(code=1)


def _render_semantic_terminal(
    semantic_results: dict[str, SemanticAuditResult], console: Console
) -> None:
    """Print optional Gemini semantic audit summary lines."""
    console.print("Semantic Audit (--llm):")
    for name, res in semantic_results.items():
        if res.skipped:
            console.print(f"  [SKIPPED] {name}: {res.summary}")
        else:
            style = _VERDICT_STYLE.get(res.verdict, "")
            console.print(
                f"  [{style}][{res.verdict}][/{style}] {name} "
                f"(model={res.model}, conf={res.confidence:.2f}, "
                f"tokens={res.input_tokens}/{res.output_tokens}): {res.summary}"
            )
            for chain in res.attack_chains:
                console.print(f"    - {chain}")
    console.print()


@app.command()
def harden(
    path: Path = typer.Argument(
        ..., help="Path to a skill directory or parent collection to harden."
    ),
    out_dir: Path = typer.Option(
        Path(".agents"),
        "--out-dir",
        help="Output directory for hooks.json, hooks-scripts/, and managed_agent_network.json.",
    ),
    lockfile: Path = typer.Option(
        Path("skillguard.lock.json"),
        "--lockfile",
        help="Destination path for the SHA-256 lockfile.",
    ),
) -> None:
    """Scan skills and compile Gemini Managed Agents guardrails + SHA-256 lockfile."""
    if not path.exists():
        typer.echo(f"Error: path does not exist: {path}", err=True)
        raise typer.Exit(code=2)

    summary = scan_path(path)
    console = Console()
    _render_terminal(summary, console)

    generate_lockfile(path, output_path=lockfile)
    bundle = write_hardening_bundle(
        summary.skills, out_dir, lockfile_path=lockfile
    )

    network_data = json.loads(bundle["network_allowlist"].read_text(encoding="utf-8"))
    allow_count = len(network_data.get("network", {}).get("allowlist", []))

    console.print("[green][OK][/green] Compiled SkillGuard hardening bundle:")
    console.print(f"  hooks.json      : {bundle['hooks_json']}")
    console.print(f"  gate script     : {bundle['gate_script']}")
    console.print(
        f"  network policy  : {bundle['network_allowlist']} ({allow_count} allowed domain(s))"
    )
    console.print(f"  lockfile        : {bundle['lockfile']}")


@app.command()
def lock(
    path: Path = typer.Argument(
        ..., help="Path to a skill directory or parent collection to lock."
    ),
    output: Path = typer.Option(
        Path("skillguard.lock.json"),
        "--output",
        "-o",
        help="Destination path for the SHA-256 lockfile.",
    ),
) -> None:
    """Generate a SHA-256 tree-hash lockfile to detect future supply-chain rug-pulls."""
    if not path.exists():
        typer.echo(f"Error: path does not exist: {path}", err=True)
        raise typer.Exit(code=2)

    lockfile = generate_lockfile(path, output_path=output)
    typer.echo(
        f"[OK] Locked {len(lockfile.skills)} skill(s) into {output}"
    )


@app.command()
def verify(
    path: Path = typer.Argument(
        ..., help="Path to a skill directory or parent collection to verify."
    ),
    lockfile: Path = typer.Option(
        Path("skillguard.lock.json"),
        "--lockfile",
        "-l",
        help="Path to the previously generated skillguard.lock.json.",
    ),
) -> None:
    """Verify skill directories against skillguard.lock.json for drift or rug-pulls."""
    if not path.exists():
        typer.echo(f"Error: path does not exist: {path}", err=True)
        raise typer.Exit(code=2)
    if not lockfile.exists():
        typer.echo(f"Error: lockfile does not exist: {lockfile}", err=True)
        raise typer.Exit(code=2)

    result = verify_lockfile(path, lockfile)
    console = Console()

    if result.ok:
        console.print(
            f"[green][OK][/green] Verified {result.checked_skills} skill(s); zero drift detected."
        )
        return

    console.print(
        f"[bold red][DRIFT][/bold red] Detected {len(result.drift)} change(s) against {lockfile}:"
    )
    table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
    table.add_column("Status", width=19)
    table.add_column("Skill")
    table.add_column("Key")
    table.add_column("Expected", width=12)
    table.add_column("Actual", width=12)

    for item in result.drift:
        style = "bold red" if item.status == "MODIFIED/RUG_PULL" else "yellow"
        table.add_row(
            Text(item.status, style=style),
            item.skill_name,
            item.key,
            (item.expected_hash or "-")[:10],
            (item.actual_hash or "-")[:10],
        )

    console.print(table)
    raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
