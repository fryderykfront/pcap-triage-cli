"""Core triage orchestration: IOC aggregation, traffic stats, timeline, and report assembly."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

from pcap_triage.config import TriageConfig
from pcap_triage.detectors import run_all_detectors
from pcap_triage.extractor import extract_pcap
from pcap_triage.models import (
    ExtractedData,
    Finding,
    IocSummary,
    TimelineEvent,
    TopTalker,
    TriageReport,
)


def _to_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def build_ioc_summary(data: ExtractedData) -> IocSummary:
    """Collect deduplicated network IOCs from extracted DNS, HTTP, TLS, and flow data."""
    ips: set[str] = set()
    domains: set[str] = set()
    http_hosts: set[str] = set()
    tls_snis: set[str] = set()
    ja3_hashes: set[str] = set()
    ja4_fingerprints: set[str] = set()

    for pkt in data.packets:
        if pkt.src_ip:
            ips.add(pkt.src_ip)
        if pkt.dst_ip:
            ips.add(pkt.dst_ip)

    for rec in data.dns_records:
        if rec.query:
            domains.add(rec.query.lower())
        for ans in rec.answers:
            if ans:
                if any(ch.isalpha() for ch in ans) and ":" not in ans:
                    domains.add(ans.lower())
                else:
                    ips.add(ans)

    for rec in data.http_records:
        if rec.host:
            http_hosts.add(rec.host.lower())

    for rec in data.tls_records:
        if rec.sni:
            tls_snis.add(rec.sni.lower())
        if rec.ja3:
            ja3_hashes.add(rec.ja3)
        if rec.ja4:
            ja4_fingerprints.add(rec.ja4)

    return IocSummary(
        ips=sorted(ips),
        domains=sorted(domains),
        http_hosts=sorted(http_hosts),
        tls_snis=sorted(tls_snis),
        ja3_hashes=sorted(ja3_hashes),
        ja4_fingerprints=sorted(ja4_fingerprints),
    )


def build_traffic_stats(
    data: ExtractedData,
    top_n: int = 10,
) -> tuple[dict[str, int], list[TopTalker]]:
    """Compute protocol packet counts and top IP conversation pairs by total bytes."""
    proto_counts: Counter[str] = Counter()
    pair_packets: Counter[tuple[str, str]] = Counter()
    pair_bytes: Counter[tuple[str, str]] = Counter()
    pair_protos: dict[tuple[str, str], set[str]] = defaultdict(set)

    for pkt in data.packets:
        proto = pkt.app_protocol or pkt.transport or "UNKNOWN"
        proto_counts[proto] += 1
        key = (pkt.src_ip, pkt.dst_ip)
        pair_packets[key] += 1
        pair_bytes[key] += pkt.length
        pair_protos[key].add(proto)

    protocol_breakdown = dict(proto_counts.most_common())
    top_talkers = [
        TopTalker(
            src_ip=src,
            dst_ip=dst,
            packets=pair_packets[(src, dst)],
            total_bytes=total_bytes,
            protocols=sorted(pair_protos[(src, dst)]),
        )
        for (src, dst), total_bytes in pair_bytes.most_common(top_n)
    ]
    return protocol_breakdown, top_talkers


def build_timeline(findings: list[Finding]) -> list[TimelineEvent]:
    """Construct a chronological incident timeline from detected findings."""
    events: list[TimelineEvent] = []
    for finding in findings:
        ts = finding.first_seen if finding.first_seen is not None else 0.0
        events.append(
            TimelineEvent(
                timestamp=ts,
                iso_time=_to_iso(ts),
                event_type=finding.category,
                severity=finding.severity,
                src_ip=finding.src_ip,
                dst_ip=finding.dst_ip,
                summary=f"[{finding.mitre_technique}] {finding.title} ({finding.indicator})",
            )
        )
    events.sort(key=lambda e: e.timestamp)
    return events


def analyze_extracted(
    data: ExtractedData,
    config: TriageConfig | None = None,
) -> TriageReport:
    """Run detectors and assemble a structured TriageReport."""
    findings = run_all_detectors(data, config=config)
    iocs = build_ioc_summary(data)
    protocol_breakdown, top_talkers = build_traffic_stats(data)
    timeline = build_timeline(findings)

    duration = 0.0
    if data.start_time is not None and data.end_time is not None:
        duration = round(max(0.0, data.end_time - data.start_time), 3)

    summary_counts = {
        "dns_records": len(data.dns_records),
        "http_records": len(data.http_records),
        "tls_records": len(data.tls_records),
        "findings_total": len(findings),
        "findings_high": sum(1 for f in findings if f.severity.value in {"high", "critical"}),
        "findings_medium": sum(1 for f in findings if f.severity.value == "medium"),
        "findings_low": sum(1 for f in findings if f.severity.value == "low"),
    }

    return TriageReport(
        pcap_file=Path(data.pcap_path).name,
        generated_at=datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        packet_count=data.packet_count,
        duration_seconds=duration,
        summary_counts=summary_counts,
        protocol_breakdown=protocol_breakdown,
        top_talkers=top_talkers,
        findings=findings,
        iocs=iocs,
        timeline=timeline,
    )


def analyze_pcap(
    pcap_path: str | Path,
    tshark_bin: str | None = None,
    config: TriageConfig | None = None,
) -> TriageReport:
    """End-to-end PCAP extraction and triage report generation."""
    extracted = extract_pcap(pcap_path, tshark_bin=tshark_bin)
    return analyze_extracted(extracted, config=config)
