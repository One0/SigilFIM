"""Command-line interface (CLI) for SigilFIM built with Typer and Rich.

Exit Codes (CI/CD Contract)
---------------------------
  0 - CLEAN: Signature verified, zero file discrepancies.
  1 - DRIFT: Signature verified, one or more file changes detected.
  2 - TAMPERED: Critical security alert — baseline signature verification failed.
  3 - ERROR: Operational/configuration error (missing file, bad key, I/O error).
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sigilfim import __version__
from sigilfim.crypto import (
    generate_keypair,
    get_public_key_fingerprint,
    load_private_key,
    load_public_key,
)
from sigilfim.engine import compare_states
from sigilfim.exceptions import BaselineTamperedError, SigilFIMError
from sigilfim.models import Baseline, ChangeType, CheckReport, FileRecord
from sigilfim.reporters import render_html_report, render_json_report
from sigilfim.scanner import DEFAULT_EXCLUDES, scan_directory
from sigilfim.storage import load_and_verify_baseline, save_signed_baseline

app = typer.Typer(
    name="sigilfim",
    help="Cryptographically signed File Integrity Monitoring (FIM) CLI.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

class OutputFormat(StrEnum):
    """Supported output formats for `sigilfim check`."""

    TERMINAL = "terminal"
    JSON = "json"
    HTML = "html"


_CHANGE_STYLES: dict[ChangeType, str] = {
    ChangeType.MODIFIED: "bold red",
    ChangeType.DELETED: "bold magenta",
    ChangeType.ADDED: "bold yellow",
    ChangeType.METADATA_CHANGED: "bold cyan",
}


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"SigilFIM v{__version__}")
        raise typer.Exit(code=0)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show SigilFIM version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """SigilFIM — SHA-256 + Ed25519 File Integrity Monitoring."""


@app.command()
def keygen(
    private: Annotated[
        Path,
        typer.Option(
            "--private",
            "-k",
            help="Output path for the Ed25519 private key (created with 0600 perms).",
        ),
    ] = Path("private.pem"),
    public: Annotated[
        Path,
        typer.Option(
            "--public",
            "-p",
            help="Output path for the Ed25519 public key.",
        ),
    ] = Path("public.pem"),
    overwrite: Annotated[
        bool,
        typer.Option(
            "--overwrite",
            help="Overwrite existing key files if they already exist.",
        ),
    ] = False,
) -> None:
    """Generate a new Ed25519 keypair for signing and verifying baselines."""
    try:
        fingerprint = generate_keypair(private, public, overwrite=overwrite)
    except SigilFIMError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc

    console.print(
        Panel.fit(
            f"[bold green]Ed25519 keypair generated successfully.[/bold green]\n\n"
            f"Private key: [bold]{private}[/bold] (mode 0600)\n"
            f"Public key:  [bold]{public}[/bold]\n"
            f"Fingerprint: [cyan]{fingerprint}[/cyan]\n\n"
            "[yellow]SECURITY WARNING:[/yellow] Move the private key OFF the "
            "monitored host.\nKeep only the public key on hosts running checks.",
            title="SigilFIM Keygen",
            border_style="green",
        )
    )


@app.command()
def init(
    target_dir: Annotated[
        Path,
        typer.Argument(help="Directory to scan and record in the baseline."),
    ],
    key: Annotated[
        Path,
        typer.Option(
            "--key",
            "-k",
            help="Path to the Ed25519 private key PEM file used to sign the baseline.",
        ),
    ],
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Output path for the baseline JSON file (signature saved as .sig).",
        ),
    ] = Path("baseline.json"),
    exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude",
            "-e",
            help="Additional glob pattern(s) to exclude (repeatable).",
        ),
    ] = None,
) -> None:
    """Scan a directory and create a cryptographically signed baseline."""
    patterns = DEFAULT_EXCLUDES + tuple(exclude or [])
    try:
        private_key = load_private_key(key)
        records = scan_directory(target_dir, exclude_patterns=patterns)
        baseline = Baseline(
            root_path=str(target_dir.resolve()),
            files=records,
        )
        sig_path = save_signed_baseline(baseline, output, private_key)
    except SigilFIMError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc

    console.print(
        Panel.fit(
            f"[bold green]Signed baseline created.[/bold green]\n\n"
            f"Target:    [bold]{target_dir.resolve()}[/bold]\n"
            f"Files:     [bold]{len(records)}[/bold]\n"
            f"Baseline:  [cyan]{output}[/cyan]\n"
            f"Signature: [cyan]{sig_path}[/cyan]",
            title="SigilFIM Init",
            border_style="green",
        )
    )


@app.command()
def check(
    target_dir: Annotated[
        Path,
        typer.Argument(help="Directory to verify against the signed baseline."),
    ],
    baseline_path: Annotated[
        Path,
        typer.Option(
            "--baseline",
            "-b",
            help="Path to the baseline JSON file.",
        ),
    ] = Path("baseline.json"),
    pubkey: Annotated[
        Path,
        typer.Option(
            "--pubkey",
            "-p",
            help="Path to the trusted Ed25519 public key PEM file.",
        ),
    ] = Path("public.pem"),
    exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude",
            "-e",
            help="Additional glob pattern(s) to exclude (must match init).",
        ),
    ] = None,
    output_format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            help="Report output format: terminal, json, or html.",
        ),
    ] = OutputFormat.TERMINAL,
    report_out: Annotated[
        Path | None,
        typer.Option(
            "--report-out",
            "-r",
            help="Optional file path to write JSON or HTML report.",
        ),
    ] = None,
) -> None:
    """Verify baseline signature (Ed25519) and check directory integrity (SHA-256)."""
    patterns = DEFAULT_EXCLUDES + tuple(exclude or [])
    try:
        public_key = load_public_key(pubkey)
        fingerprint = get_public_key_fingerprint(public_key)
        baseline = load_and_verify_baseline(baseline_path, public_key)
        current_files = scan_directory(target_dir, exclude_patterns=patterns)
    except BaselineTamperedError as exc:
        console.print(
            Panel.fit(
                f"[bold red]{exc}[/bold red]\n\n"
                "Verification halted immediately (Fail-Closed, exit code 2).",
                title="CRITICAL SECURITY ALERT — BASELINE TAMPERED",
                border_style="red",
            )
        )
        raise typer.Exit(code=exc.exit_code) from exc
    except SigilFIMError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=exc.exit_code) from exc

    findings = compare_states(baseline.files, current_files)
    report = CheckReport(
        root_path=str(target_dir.resolve()),
        baseline_path=str(baseline_path),
        public_key_fingerprint=fingerprint,
        total_files_scanned=len(current_files),
        findings=findings,
    )

    if output_format == OutputFormat.JSON:
        rendered = render_json_report(report)
        if report_out is not None:
            report_out.write_text(rendered, encoding="utf-8")
            console.print(f"JSON report written to [cyan]{report_out}[/cyan]")
        else:
            typer.echo(rendered)
        raise typer.Exit(code=report.exit_code)

    if output_format == OutputFormat.HTML:
        rendered_html = render_html_report(report)
        if report_out is not None:
            report_out.write_text(rendered_html, encoding="utf-8")
            console.print(f"HTML report written to [cyan]{report_out}[/cyan]")
        else:
            typer.echo(rendered_html)
        raise typer.Exit(code=report.exit_code)

    if report.is_clean:
        console.print(
            Panel.fit(
                f"[bold green]INTEGRITY VERIFIED — NO DRIFT DETECTED[/bold green]\n\n"
                f"Ed25519 Signature: [green]VALID[/green] ({fingerprint})\n"
                f"Files checked:     [bold]{report.total_files_scanned}[/bold]",
                title="SigilFIM Check (Exit 0)",
                border_style="green",
            )
        )
        raise typer.Exit(code=0)

    table = Table(
        title=f"Integrity Drift Detected ({len(report.findings)} finding(s))",
        show_lines=True,
    )
    table.add_column("Change", style="bold")
    table.add_column("Path", style="white")
    table.add_column("Details", style="dim")

    for finding in report.findings:
        style = _CHANGE_STYLES[finding.change_type]
        details = _format_finding_details(
            finding.change_type, finding.expected, finding.actual
        )
        table.add_row(
            f"[{style}]{finding.change_type.value}[/{style}]",
            finding.path,
            details,
        )

    console.print(
        f"[green]Ed25519 Signature: VALID[/green] ({fingerprint}) | "
        f"Scanned: {report.total_files_scanned} files"
    )
    console.print(table)
    raise typer.Exit(code=report.exit_code)


def _format_finding_details(
    change_type: ChangeType,
    expected: FileRecord | None,
    actual: FileRecord | None,
) -> str:
    """Format a concise human-readable summary of what changed."""
    if change_type == ChangeType.ADDED and actual is not None:
        digest = (
            actual.sha256[:12] if actual.sha256 else f"symlink->{actual.symlink_target}"
        )
        return f"New entry ({actual.mode}, {digest}...)"
    if change_type == ChangeType.DELETED and expected is not None:
        return f"Missing from disk (was {expected.mode})"
    if change_type == ChangeType.METADATA_CHANGED and expected and actual:
        return f"Permissions: {expected.mode} -> {actual.mode}"
    if change_type == ChangeType.MODIFIED and expected and actual:
        exp_h = (
            expected.sha256[:12]
            if expected.sha256
            else f"symlink->{expected.symlink_target}"
        )
        act_h = (
            actual.sha256[:12] if actual.sha256 else f"symlink->{actual.symlink_target}"
        )
        return f"Expected {exp_h}... | Actual {act_h}..."
    return "Changed"
