"""Detection engines for automated PCAP triage."""

from pcap_triage.config import TriageConfig
from pcap_triage.detectors.beaconing import detect_beaconing
from pcap_triage.detectors.dns_tunneling import detect_dns_tunneling, detect_nxdomain_dga
from pcap_triage.detectors.http_anomalies import detect_suspicious_http
from pcap_triage.detectors.port_mismatch import detect_port_mismatches
from pcap_triage.models import ExtractedData, Finding


def run_all_detectors(
    data: ExtractedData,
    config: TriageConfig | None = None,
) -> list[Finding]:
    """Run all enabled heuristic/statistical detectors and return sorted findings."""
    cfg = config or TriageConfig()
    findings: list[Finding] = []
    findings.extend(detect_dns_tunneling(data, config=cfg))
    findings.extend(detect_nxdomain_dga(data, config=cfg))
    findings.extend(detect_beaconing(data, config=cfg))
    findings.extend(detect_port_mismatches(data, config=cfg))
    findings.extend(detect_suspicious_http(data, config=cfg))

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(
        key=lambda f: (severity_rank.get(f.severity.value, 99), f.first_seen or 0.0, f.id)
    )
    return findings
