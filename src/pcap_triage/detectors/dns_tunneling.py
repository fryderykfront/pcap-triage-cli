"""Detect potential DNS tunneling (entropy) and DGA bursts (high NXDOMAIN ratio)."""

from __future__ import annotations

import math
from collections import Counter, defaultdict

from pcap_triage.config import TriageConfig
from pcap_triage.models import DnsRecord, ExtractedData, Finding, Severity


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _split_domain(domain: str) -> tuple[str, str]:
    """Return (subdomain_part, base_domain) for a normalized DNS query name."""
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return "", ".".join(parts)
    base_domain = ".".join(parts[-2:])
    subdomain = ".".join(parts[:-2])
    return subdomain, base_domain


def detect_dns_tunneling(
    data: ExtractedData,
    config: TriageConfig | None = None,
    *,
    entropy_threshold: float | None = None,
    min_subdomain_len: int | None = None,
    min_suspicious_queries: int | None = None,
) -> list[Finding]:
    """Flag base domains receiving high-entropy or unusually long subdomain queries."""
    cfg = config or TriageConfig()
    ent_thresh = entropy_threshold if entropy_threshold is not None else cfg.dns.entropy_threshold
    min_len = min_subdomain_len if min_subdomain_len is not None else cfg.dns.min_subdomain_len
    min_q = (
        min_suspicious_queries
        if min_suspicious_queries is not None
        else cfg.dns.min_suspicious_queries
    )

    grouped: dict[tuple[str, str], list[tuple[DnsRecord, float, str]]] = defaultdict(list)

    for rec in data.dns_records:
        if cfg.allowlist.is_domain_allowed(rec.query):
            continue
        subdomain, base_domain = _split_domain(rec.query)
        if not subdomain or len(subdomain) < min_len:
            continue
        label_payload = subdomain.replace(".", "")
        ent = shannon_entropy(label_payload)
        if ent >= ent_thresh or len(label_payload) >= 45:
            grouped[(rec.src_ip, base_domain)].append((rec, ent, subdomain))

    findings: list[Finding] = []
    for idx, ((src_ip, base_domain), items) in enumerate(sorted(grouped.items()), start=1):
        unique_subdomains = {sub for _, _, sub in items}
        if len(unique_subdomains) < min_q:
            continue

        entropies = [ent for _, ent, _ in items]
        avg_entropy = round(sum(entropies) / len(entropies), 3)
        max_entropy = round(max(entropies), 3)
        max_len = max(len(sub) for _, _, sub in items)
        timestamps = [rec.timestamp for rec, _, _ in items]
        dst_ip = items[0][0].dst_ip

        severity = (
            Severity.HIGH
            if (avg_entropy >= 3.8 or len(unique_subdomains) >= 8)
            else Severity.MEDIUM
        )

        findings.append(
            Finding(
                id=f"DNS-TUNNEL-{idx:03d}",
                category="dns_tunneling",
                severity=severity,
                title=f"High-entropy DNS subdomains to {base_domain}",
                description=(
                    f"Host {src_ip} issued {len(items)} suspicious DNS queries "
                    f"({len(unique_subdomains)} unique subdomains) to {base_domain} "
                    f"with average entropy {avg_entropy} bits/char "
                    f"(max {max_entropy}, max length {max_len})."
                ),
                mitre_technique="T1071.004",
                src_ip=src_ip,
                dst_ip=dst_ip,
                indicator=base_domain,
                first_seen=min(timestamps),
                last_seen=max(timestamps),
                evidence={
                    "query_count": len(items),
                    "unique_subdomains": len(unique_subdomains),
                    "avg_entropy": avg_entropy,
                    "max_entropy": max_entropy,
                    "max_subdomain_len": max_len,
                    "sample_queries": sorted({rec.query for rec, _, _ in items})[:5],
                },
            )
        )

    return findings


def detect_nxdomain_dga(
    data: ExtractedData,
    config: TriageConfig | None = None,
) -> list[Finding]:
    """Flag hosts experiencing a high ratio of NXDOMAIN responses (DGA indicator)."""
    cfg = config or TriageConfig()
    # Responses come from DNS server (src_ip) -> client (dst_ip)
    total_by_client: dict[str, list[DnsRecord]] = defaultdict(list)
    nx_by_client: dict[str, list[DnsRecord]] = defaultdict(list)

    for rec in data.dns_records:
        if rec.rcode is None or cfg.allowlist.is_domain_allowed(rec.query):
            continue
        # Only count DNS responses (where rcode is populated)
        client_ip = rec.dst_ip
        total_by_client[client_ip].append(rec)
        if rec.rcode == "3":
            nx_by_client[client_ip].append(rec)

    findings: list[Finding] = []
    for idx, (client_ip, nx_records) in enumerate(sorted(nx_by_client.items()), start=1):
        unique_nx_domains = sorted({r.query.lower() for r in nx_records})
        if len(unique_nx_domains) < cfg.dns.nxdomain_min_count:
            continue

        total_responses = len(total_by_client[client_ip])
        ratio = len(nx_records) / total_responses if total_responses else 0.0
        if ratio < cfg.dns.nxdomain_ratio_threshold:
            continue

        timestamps = [r.timestamp for r in nx_records]
        dns_server = nx_records[0].src_ip
        severity = Severity.HIGH if len(unique_nx_domains) >= 10 else Severity.MEDIUM

        findings.append(
            Finding(
                id=f"DNS-DGA-{idx:03d}",
                category="dns_dga",
                severity=severity,
                title=f"High NXDOMAIN burst for {client_ip} ({len(unique_nx_domains)} domains)",
                description=(
                    f"Host {client_ip} received {len(nx_records)} NXDOMAIN responses across "
                    f"{len(unique_nx_domains)} unique domains ({ratio:.0%} of {total_responses} "
                    f"DNS responses), consistent with DGA or broken C2 resolution."
                ),
                mitre_technique="T1568.002",
                src_ip=client_ip,
                dst_ip=dns_server,
                indicator=f"{client_ip} ({len(unique_nx_domains)} NXDOMAINs)",
                first_seen=min(timestamps),
                last_seen=max(timestamps),
                evidence={
                    "nxdomain_count": len(nx_records),
                    "unique_nxdomains": len(unique_nx_domains),
                    "total_dns_responses": total_responses,
                    "nxdomain_ratio": round(ratio, 3),
                    "sample_queries": unique_nx_domains[:5],
                },
            )
        )

    return findings
