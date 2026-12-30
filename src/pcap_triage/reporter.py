"""Markdown, JSON, and Rich terminal renderers for SOC triage reports."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from pcap_triage.models import TriageReport


def defang_ioc(value: str) -> str:
    """Defang an IP, domain, or URL for safe SOC sharing (e.g. 1.2.3.4 -> 1[.]2[.]3[.]4)."""
    return value.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def render_json(report: TriageReport) -> str:
    """Serialize a TriageReport to formatted JSON."""
    return report.model_dump_json(indent=2)


def render_markdown(report: TriageReport, *, defang: bool = False) -> str:
    """Render a SOC-ready Markdown incident triage report."""

    def fmt(val: str) -> str:
        return defang_ioc(val) if defang else val

    lines: list[str] = [
        f"# PCAP Triage Report: `{report.pcap_file}`",
        "",
        f"- **Generated At:** {report.generated_at}",
        f"- **Total Packets:** {report.packet_count}",
        f"- **Capture Duration:** {report.duration_seconds:.2f}s",
        (
            f"- **Telemetry Extracted:** {report.summary_counts.get('dns_records', 0)} DNS, "
            f"{report.summary_counts.get('http_records', 0)} HTTP, "
            f"{report.summary_counts.get('tls_records', 0)} TLS records"
        ),
        (
            f"- **Findings:** {report.summary_counts.get('findings_total', 0)} total "
            f"({report.summary_counts.get('findings_high', 0)} high, "
            f"{report.summary_counts.get('findings_medium', 0)} medium, "
            f"{report.summary_counts.get('findings_low', 0)} low)"
        ),
        f"- **IOC Defanging:** {'Enabled' if defang else 'Disabled'}",
        "",
        "## 1. Security Findings",
        "",
    ]

    if not report.findings:
        lines.append("_No suspicious findings detected based on current heuristics._")
        lines.append("")
    else:
        lines.extend(
            [
                "| ID | Severity | MITRE | Category | Indicator | Summary |",
                "| :--- | :---: | :---: | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| `{f.id}` | **{f.severity.value.upper()}** | `{f.mitre_technique}` | "
                f"`{f.category}` | `{fmt(f.indicator)}` | {f.title} |"
            )
        lines.append("")
        for f in report.findings:
            lines.append(f"### {f.id}: {f.title}")
            lines.append(
                f"- **Severity:** {f.severity.value.upper()} | "
                f"**MITRE ATT&CK:** `{f.mitre_technique}`"
            )
            src_disp = fmt(f.src_ip) if f.src_ip else "N/A"
            dst_disp = fmt(f.dst_ip) if f.dst_ip else "N/A"
            lines.append(f"- **Source -> Destination:** `{src_disp}` -> `{dst_disp}`")
            lines.append(f"- **Details:** {f.description}")
            if f.evidence:
                evidence_str = ", ".join(
                    f"`{k}={v}`"
                    for k, v in f.evidence.items()
                    if k not in {"sample_queries", "sample_uris"}
                )
                if evidence_str:
                    lines.append(f"- **Evidence:** {evidence_str}")
                if "sample_queries" in f.evidence:
                    samples = ", ".join(f"`{fmt(q)}`" for q in f.evidence["sample_queries"])
                    lines.append(f"- **Sample Queries:** {samples}")
                if "sample_uris" in f.evidence and f.evidence["sample_uris"]:
                    uris = ", ".join(f"`{u}`" for u in f.evidence["sample_uris"])
                    lines.append(f"- **Sample URIs:** {uris}")
            lines.append("")

    lines.extend(["## 2. Incident Timeline", ""])
    if not report.timeline:
        lines.append("_No timeline events recorded._")
        lines.append("")
    else:
        lines.extend(
            [
                "| Timestamp (UTC) | Severity | Event Type | Source | Destination | Summary |",
                "| :--- | :---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for ev in report.timeline:
            src_disp = fmt(ev.src_ip) if ev.src_ip else "-"
            dst_disp = fmt(ev.dst_ip) if ev.dst_ip else "-"
            lines.append(
                f"| `{ev.iso_time}` | {ev.severity.value.upper()} | `{ev.event_type}` | "
                f"`{src_disp}` | `{dst_disp}` | {ev.summary} |"
            )
        lines.append("")

    lines.extend(["## 3. Traffic Overview", ""])
    if report.protocol_breakdown:
        proto_summary = ", ".join(
            f"`{proto}`: {count}" for proto, count in report.protocol_breakdown.items()
        )
        lines.append(f"**Protocol Breakdown (packets):** {proto_summary}")
        lines.append("")
    if report.top_talkers:
        lines.extend(
            [
                "| Source IP | Destination IP | Packets | Total Bytes | Protocols |",
                "| :--- | :--- | :---: | :---: | :--- |",
            ]
        )
        for talker in report.top_talkers[:10]:
            protos = ", ".join(talker.protocols)
            lines.append(
                f"| `{fmt(talker.src_ip)}` | `{fmt(talker.dst_ip)}` | "
                f"{talker.packets} | {talker.total_bytes} | `{protos}` |"
            )
        lines.append("")
    elif not report.protocol_breakdown:
        lines.append("_No IP flow statistics recorded._")
        lines.append("")

    lines.extend(["## 4. IOC Summary", ""])
    ioc_sections = [
        ("IP Addresses", report.iocs.ips, True),
        ("DNS Domains", report.iocs.domains, True),
        ("HTTP Hosts", report.iocs.http_hosts, True),
        ("TLS SNIs", report.iocs.tls_snis, True),
        ("JA3 Hashes", report.iocs.ja3_hashes, False),
        ("JA4 Fingerprints", report.iocs.ja4_fingerprints, False),
    ]
    lines.extend(["| IOC Type | Count | Values (up to 15) |", "| :--- | :---: | :--- |"])
    for label, values, should_defang in ioc_sections:
        if values:
            formatted = [fmt(v) if should_defang else v for v in values[:15]]
            preview = ", ".join(f"`{v}`" for v in formatted)
            if len(values) > 15:
                preview += f" _(+{len(values) - 15} more)_"
        else:
            preview = "_None_"
        lines.append(f"| {label} | {len(values)} | {preview} |")
    lines.append("")

    return "\n".join(lines)


def print_rich_summary(report: TriageReport, console: Console | None = None) -> None:
    """Print a concise colored triage summary to the terminal."""
    out = console or Console()
    header = (
        f"[bold]{report.pcap_file}[/bold] | "
        f"Packets: [cyan]{report.packet_count}[/cyan] | "
        f"Duration: [cyan]{report.duration_seconds:.2f}s[/cyan] | "
        f"Findings: [bold red]{report.summary_counts.get('findings_total', 0)}[/bold red]"
    )
    out.print(Panel(header, title="PCAP Triage Summary", border_style="blue"))

    if report.findings:
        table = Table(title="Detected Findings", show_lines=False)
        table.add_column("ID", style="bold")
        table.add_column("Severity")
        table.add_column("MITRE", style="cyan")
        table.add_column("Indicator", style="magenta")
        table.add_column("Title")

        sev_styles = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "green",
        }
        for f in report.findings:
            style = sev_styles.get(f.severity.value, "white")
            table.add_row(
                f.id,
                f"[{style}]{f.severity.value.upper()}[/{style}]",
                f.mitre_technique,
                f.indicator,
                f.title,
            )
        out.print(table)
    else:
        out.print("[green]No suspicious findings detected.[/green]")
