"""End-to-end integration tests using synthetic PCAPs and real tshark extraction."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from scapy.utils import wrpcap
from typer.testing import CliRunner

from pcap_triage.analyzer import analyze_pcap
from pcap_triage.cli import app

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
from generate_demo_pcap import build_demo_packets  # noqa: E402


def test_end_to_end_malicious_pcap(tmp_path: Path) -> None:
    pcap_file = tmp_path / "malicious.pcap"
    wrpcap(str(pcap_file), build_demo_packets(include_malicious=True))

    report = analyze_pcap(pcap_file)
    assert report.packet_count > 40
    categories = {f.category for f in report.findings}
    assert {
        "dns_tunneling",
        "dns_dga",
        "beaconing",
        "port_mismatch",
        "suspicious_http_ua",
    }.issubset(categories)

    assert "www.example.com" in report.iocs.domains
    assert "c2-node.example:4444" in report.iocs.http_hosts
    assert "updates.example.com" in report.iocs.tls_snis
    assert isinstance(report.iocs.ja3_hashes, list)
    assert len(report.protocol_breakdown) >= 2
    assert len(report.top_talkers) >= 2
    assert len(report.timeline) == len(report.findings)


def test_end_to_end_benign_pcap_zero_false_positives(tmp_path: Path) -> None:
    pcap_file = tmp_path / "benign.pcap"
    wrpcap(str(pcap_file), build_demo_packets(include_malicious=False))

    report = analyze_pcap(pcap_file)
    assert report.packet_count > 5
    assert report.findings == []
    assert "updates.example.com" in report.iocs.tls_snis


def test_cli_generates_defanged_markdown_and_respects_config(tmp_path: Path) -> None:
    pcap_file = tmp_path / "cli_test.pcap"
    json_out = tmp_path / "report.json"
    md_out = tmp_path / "report.md"
    cfg_file = tmp_path / "custom.toml"
    wrpcap(str(pcap_file), build_demo_packets(include_malicious=True))

    cfg_file.write_text(
        '[allowlist]\ndomains = ["exfil-c2.example"]\nips = ["198.51.100.77"]\n',
        encoding="utf-8",
    )

    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "analyze",
            str(pcap_file),
            "--config",
            str(cfg_file),
            "--defang",
            "--json-out",
            str(json_out),
            "--md-out",
            str(md_out),
            "--quiet",
        ],
    )
    assert result.exit_code == 0, result.output
    parsed = json.loads(json_out.read_text(encoding="utf-8"))
    categories = {f["category"] for f in parsed["findings"]}
    # Allowlisted C2 IP and tunneling domain should be suppressed, leaving only DGA
    assert "dns_tunneling" not in categories
    assert "beaconing" not in categories
    assert "dns_dga" in categories

    md_text = md_out.read_text(encoding="utf-8")
    assert "## 3. Traffic Overview" in md_text
    assert "## 4. IOC Summary" in md_text
    assert "198[.]51[.]100[.]77" in md_text
