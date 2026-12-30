"""Typer CLI entrypoint for pcap-triage-cli."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from pcap_triage import __version__
from pcap_triage.analyzer import analyze_pcap
from pcap_triage.config import load_config
from pcap_triage.reporter import print_rich_summary, render_json, render_markdown

app = typer.Typer(
    name="pcap-triage",
    help="Automated PCAP triage and IOC extractor wrapping tshark.",
    add_completion=False,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"pcap-triage {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-v",
            help="Show version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Automated PCAP triage and IOC extractor."""


@app.command()
def analyze(
    pcap: Annotated[
        Path,
        typer.Argument(
            exists=True,
            file_okay=True,
            dir_okay=False,
            readable=True,
            help="Path to the .pcap or .pcapng file to analyze.",
        ),
    ],
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", "-j", help="Write structured JSON report to this path."),
    ] = None,
    md_out: Annotated[
        Path | None,
        typer.Option("--md-out", "-m", help="Write Markdown SOC handoff report to this path."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            exists=True,
            file_okay=True,
            dir_okay=False,
            readable=True,
            help="Path to TOML configuration/allowlist file.",
        ),
    ] = None,
    defang: Annotated[
        bool,
        typer.Option(
            "--defang/--no-defang",
            help="Defang IPs and domains in Markdown reports (e.g. 1[.]2[.]3[.]4).",
        ),
    ] = False,
    tshark_bin: Annotated[
        str | None,
        typer.Option("--tshark-bin", help="Explicit path to the tshark binary."),
    ] = None,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Suppress terminal summary output."),
    ] = False,
) -> None:
    """Analyze a PCAP file and generate IOC + threat triage reports."""
    try:
        triage_cfg = load_config(config)
        report = analyze_pcap(pcap, tshark_bin=tshark_bin, config=triage_cfg)
    except Exception as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    if json_out:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(render_json(report), encoding="utf-8")

    if md_out:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(render_markdown(report, defang=defang), encoding="utf-8")

    if not quiet:
        print_rich_summary(report, console=console)
        if json_out:
            console.print(f"[dim]JSON report saved to:[/dim] {json_out}")
        if md_out:
            console.print(f"[dim]Markdown report saved to:[/dim] {md_out}")


if __name__ == "__main__":
    app()
