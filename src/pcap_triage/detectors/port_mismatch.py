"""Detect application protocols running on non-standard ports."""

from __future__ import annotations

from collections import defaultdict

from pcap_triage.config import TriageConfig
from pcap_triage.models import ExtractedData, Finding, Severity

STANDARD_PROTOCOL_PORTS: dict[str, set[int]] = {
    "HTTP": {80, 8080, 8000, 8008, 8888},
    "TLS": {443, 8443, 465, 993, 995, 853, 636},
    "DNS": {53, 5353, 853},
    "SSH": {22, 2222},
}


def detect_port_mismatches(
    data: ExtractedData,
    config: TriageConfig | None = None,
) -> list[Finding]:
    """Flag clear-text HTTP, TLS, DNS, or SSH observed on non-standard destination ports."""
    cfg = config or TriageConfig()
    mismatches: dict[tuple[str, str, int, str], list[float]] = defaultdict(list)

    for rec in data.http_records:
        if cfg.allowlist.is_ip_allowed(rec.dst_ip):
            continue
        if rec.method and rec.dst_port and rec.dst_port not in STANDARD_PROTOCOL_PORTS["HTTP"]:
            mismatches[(rec.src_ip, rec.dst_ip, rec.dst_port, "HTTP")].append(rec.timestamp)

    for rec in data.tls_records:
        if cfg.allowlist.is_ip_allowed(rec.dst_ip):
            continue
        if rec.dst_port and rec.dst_port not in STANDARD_PROTOCOL_PORTS["TLS"]:
            mismatches[(rec.src_ip, rec.dst_ip, rec.dst_port, "TLS")].append(rec.timestamp)

    for pkt in data.packets:
        if pkt.dst_port == 0 or cfg.allowlist.is_ip_allowed(pkt.dst_ip):
            continue
        proto = pkt.app_protocol
        if (
            proto == "SSH"
            and pkt.dst_port not in STANDARD_PROTOCOL_PORTS["SSH"]
            and pkt.src_port not in STANDARD_PROTOCOL_PORTS["SSH"]
        ):
            mismatches[(pkt.src_ip, pkt.dst_ip, pkt.dst_port, "SSH")].append(pkt.timestamp)
        elif (
            proto == "DNS"
            and pkt.dst_port not in STANDARD_PROTOCOL_PORTS["DNS"]
            and pkt.src_port not in STANDARD_PROTOCOL_PORTS["DNS"]
        ):
            mismatches[(pkt.src_ip, pkt.dst_ip, pkt.dst_port, "DNS")].append(pkt.timestamp)

    findings: list[Finding] = []
    for idx, ((src_ip, dst_ip, dst_port, proto), timestamps) in enumerate(
        sorted(mismatches.items()), start=1
    ):
        expected = sorted(STANDARD_PROTOCOL_PORTS[proto])
        findings.append(
            Finding(
                id=f"PORT-MISMATCH-{idx:03d}",
                category="port_mismatch",
                severity=Severity.MEDIUM,
                title=f"{proto} traffic on non-standard port {dst_port}",
                description=(
                    f"Observed {len(timestamps)} {proto} event(s) from {src_ip} to "
                    f"{dst_ip}:{dst_port} (standard ports: {', '.join(map(str, expected))})."
                ),
                mitre_technique="T1571",
                src_ip=src_ip,
                dst_ip=dst_ip,
                indicator=f"{dst_ip}:{dst_port} ({proto})",
                first_seen=min(timestamps),
                last_seen=max(timestamps),
                evidence={
                    "protocol": proto,
                    "dst_port": dst_port,
                    "expected_ports": expected,
                    "event_count": len(timestamps),
                },
            )
        )

    return findings
