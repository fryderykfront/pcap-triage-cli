"""Detect periodic C2 beaconing via inter-arrival time statistics."""

from __future__ import annotations

import statistics
from collections import defaultdict

from pcap_triage.config import TriageConfig
from pcap_triage.models import ExtractedData, Finding, Severity


def _is_tcp_syn_only(tcp_flags: str | None) -> bool:
    """Return True if tcp.flags hex string represents a pure SYN (0x0002)."""
    if not tcp_flags:
        return False
    try:
        return int(tcp_flags, 16) == 0x0002
    except ValueError:
        return False


def detect_beaconing(
    data: ExtractedData,
    config: TriageConfig | None = None,
    *,
    min_connections: int | None = None,
    min_interval_sec: float | None = None,
    max_cv: float | None = None,
) -> list[Finding]:
    """Identify low-jitter periodic outbound connections indicative of C2 beaconing."""
    cfg = config or TriageConfig()
    min_conn = min_connections if min_connections is not None else cfg.beaconing.min_connections
    min_int = min_interval_sec if min_interval_sec is not None else cfg.beaconing.min_interval_sec
    cv_limit = max_cv if max_cv is not None else cfg.beaconing.max_cv

    syn_flows: dict[tuple[str, str, int, str], list[float]] = defaultdict(list)
    udp_flows: dict[tuple[str, str, int, str], list[float]] = defaultdict(list)

    for pkt in data.packets:
        if pkt.dst_port == 0 or cfg.allowlist.is_ip_allowed(pkt.dst_ip):
            continue
        if pkt.transport == "TCP" and _is_tcp_syn_only(pkt.tcp_flags):
            syn_flows[(pkt.src_ip, pkt.dst_ip, pkt.dst_port, "TCP")].append(pkt.timestamp)
        elif pkt.transport == "UDP" and pkt.dst_port != 53:
            udp_flows[(pkt.src_ip, pkt.dst_ip, pkt.dst_port, "UDP")].append(pkt.timestamp)

    http_flows: dict[tuple[str, str, int, str], list[float]] = defaultdict(list)
    for rec in data.http_records:
        if rec.method and not cfg.allowlist.is_ip_allowed(rec.dst_ip):
            key = (rec.src_ip, rec.dst_ip, rec.dst_port, "TCP")
            if key not in syn_flows:
                http_flows[key].append(rec.timestamp)

    candidate_flows: dict[tuple[str, str, int, str], list[float]] = {}
    candidate_flows.update(syn_flows)
    candidate_flows.update(udp_flows)
    candidate_flows.update(http_flows)

    findings: list[Finding] = []
    for idx, ((src_ip, dst_ip, dst_port, transport), timestamps) in enumerate(
        sorted(candidate_flows.items()), start=1
    ):
        if len(timestamps) < min_conn:
            continue

        ts_sorted = sorted(timestamps)
        intervals = [b - a for a, b in zip(ts_sorted, ts_sorted[1:], strict=False) if b > a]
        if len(intervals) < min_conn - 1:
            continue

        mean_interval = statistics.mean(intervals)
        if mean_interval < min_int:
            continue

        stdev = statistics.pstdev(intervals)
        cv = stdev / mean_interval if mean_interval > 0 else 1.0

        if cv <= cv_limit:
            severity = Severity.HIGH if (cv <= 0.10 and len(ts_sorted) >= 6) else Severity.MEDIUM
            findings.append(
                Finding(
                    id=f"BEACON-{idx:03d}",
                    category="beaconing",
                    severity=severity,
                    title=f"Periodic {transport} beaconing to {dst_ip}:{dst_port}",
                    description=(
                        f"Host {src_ip} connected to {dst_ip}:{dst_port} ({transport}) "
                        f"{len(ts_sorted)} times at a regular interval of "
                        f"{mean_interval:.2f}s ± {stdev:.2f}s (CV={cv:.3f})."
                    ),
                    mitre_technique="T1071",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    indicator=f"{dst_ip}:{dst_port}",
                    first_seen=ts_sorted[0],
                    last_seen=ts_sorted[-1],
                    evidence={
                        "connection_count": len(ts_sorted),
                        "transport": transport,
                        "dst_port": dst_port,
                        "mean_interval_sec": round(mean_interval, 3),
                        "stdev_sec": round(stdev, 3),
                        "coefficient_of_variation": round(cv, 4),
                    },
                )
            )

    return findings
