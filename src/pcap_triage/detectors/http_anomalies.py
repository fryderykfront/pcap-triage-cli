"""Detect suspicious or scripted HTTP User-Agents indicative of C2 or automated recon."""

from __future__ import annotations

from collections import defaultdict

from pcap_triage.config import TriageConfig
from pcap_triage.models import ExtractedData, Finding, HttpRecord, Severity


def detect_suspicious_http(
    data: ExtractedData,
    config: TriageConfig | None = None,
) -> list[Finding]:
    """Flag HTTP requests using known scripting/offensive User-Agents or missing UA on POST."""
    cfg = config or TriageConfig()
    patterns = [p.lower() for p in cfg.http.suspicious_user_agents]
    grouped: dict[tuple[str, str, str, str], list[HttpRecord]] = defaultdict(list)

    for rec in data.http_records:
        if not rec.method:
            continue
        host_clean = rec.host.split(":")[0] if rec.host else ""
        if cfg.allowlist.is_ip_allowed(rec.dst_ip) or (
            host_clean and cfg.allowlist.is_domain_allowed(host_clean)
        ):
            continue

        ua = rec.user_agent or ""
        ua_lower = ua.lower()
        matched_pattern = next((p for p in patterns if p in ua_lower), None)
        if matched_pattern:
            grouped[(rec.src_ip, rec.dst_ip, rec.host or rec.dst_ip, ua)].append(rec)
        elif not ua and rec.method.upper() in {"POST", "PUT"}:
            grouped[(rec.src_ip, rec.dst_ip, rec.host or rec.dst_ip, "<empty>")].append(rec)

    findings: list[Finding] = []
    for idx, ((src_ip, dst_ip, host, ua), records) in enumerate(sorted(grouped.items()), start=1):
        timestamps = [r.timestamp for r in records]
        methods = sorted({r.method.upper() for r in records if r.method})
        uris = sorted({r.uri for r in records if r.uri})[:5]
        high_risk_tools = ("sqlmap", "nikto", "cobaltstrike", "metasploit", "powershell")
        severity = (
            Severity.HIGH
            if any(tool in ua.lower() for tool in high_risk_tools)
            else Severity.LOW
        )

        findings.append(
            Finding(
                id=f"HTTP-UA-{idx:03d}",
                category="suspicious_http_ua",
                severity=severity,
                title=f"Suspicious HTTP User-Agent '{ua}' to {host}",
                description=(
                    f"Host {src_ip} sent {len(records)} HTTP {', '.join(methods)} request(s) "
                    f"to {host} ({dst_ip}) using User-Agent '{ua}'."
                ),
                mitre_technique="T1071.001",
                src_ip=src_ip,
                dst_ip=dst_ip,
                indicator=f"{host} (UA: {ua})",
                first_seen=min(timestamps),
                last_seen=max(timestamps),
                evidence={
                    "request_count": len(records),
                    "methods": methods,
                    "user_agent": ua,
                    "sample_uris": uris,
                },
            )
        )

    return findings
