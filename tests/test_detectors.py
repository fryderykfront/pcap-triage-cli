"""Unit tests for detectors, allowlists, config loading, and IOC defanging."""

from __future__ import annotations

from pathlib import Path

from pcap_triage.config import AllowlistConfig, TriageConfig, load_config
from pcap_triage.detectors.beaconing import detect_beaconing
from pcap_triage.detectors.dns_tunneling import (
    detect_dns_tunneling,
    detect_nxdomain_dga,
    shannon_entropy,
)
from pcap_triage.detectors.http_anomalies import detect_suspicious_http
from pcap_triage.detectors.port_mismatch import detect_port_mismatches
from pcap_triage.models import DnsRecord, ExtractedData, FlowPacket, HttpRecord, TlsRecord
from pcap_triage.reporter import defang_ioc


def test_shannon_entropy_values() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaaaa") == 0.0
    assert shannon_entropy("a9f4k2m8q1z7x3v6b0n5c8d2") > 4.0


def test_dns_tunneling_true_positive() -> None:
    data = ExtractedData(
        pcap_path="synthetic.pcap",
        dns_records=[
            DnsRecord(
                timestamp=1000.0 + i,
                src_ip="10.0.0.5",
                dst_ip="10.0.0.53",
                query=f"{sub}.tunnel.example",
            )
            for i, sub in enumerate(
                [
                    "a9f4k2m8q1z7x3v6b0n5c8d2",
                    "7x2p9l4w8s1d6f3g5h0j2k7m",
                    "q8w3e7r2t9y4u1i6o5p0a3s8",
                    "z6x1c8v3b5n0m9k4j7h2g6f1",
                ]
            )
        ],
    )
    findings = detect_dns_tunneling(data)
    assert len(findings) == 1
    assert findings[0].category == "dns_tunneling"
    assert findings[0].indicator == "tunnel.example"
    assert findings[0].mitre_technique == "T1071.004"


def test_dns_tunneling_allowlist_suppresses_domain() -> None:
    data = ExtractedData(
        pcap_path="synthetic.pcap",
        dns_records=[
            DnsRecord(
                timestamp=1000.0 + i,
                src_ip="10.0.0.5",
                dst_ip="10.0.0.53",
                query=f"{sub}.cdn.googleapis.com",
            )
            for i, sub in enumerate(
                [
                    "a9f4k2m8q1z7x3v6b0n5c8d2",
                    "7x2p9l4w8s1d6f3g5h0j2k7m",
                    "q8w3e7r2t9y4u1i6o5p0a3s8",
                ]
            )
        ],
    )
    cfg = TriageConfig(allowlist=AllowlistConfig(domains=["googleapis.com"]))
    assert detect_dns_tunneling(data, config=cfg) == []


def test_dns_tunneling_benign_false_positive_check() -> None:
    data = ExtractedData(
        pcap_path="benign.pcap",
        dns_records=[
            DnsRecord(
                timestamp=1000.0, src_ip="10.0.0.5", dst_ip="10.0.0.53", query="www.google.com"
            ),
            DnsRecord(
                timestamp=1001.0, src_ip="10.0.0.5", dst_ip="10.0.0.53", query="api.github.com"
            ),
            DnsRecord(
                timestamp=1002.0, src_ip="10.0.0.5", dst_ip="10.0.0.53", query="mail.example.org"
            ),
        ],
    )
    assert detect_dns_tunneling(data) == []


def test_nxdomain_dga_detection() -> None:
    data = ExtractedData(
        pcap_path="dga.pcap",
        dns_records=[
            DnsRecord(
                timestamp=1000.0 + i,
                src_ip="10.0.0.53",
                dst_ip="10.0.0.42",
                query=f"rand{i}xyz.biz",
                rcode="3",
            )
            for i in range(6)
        ],
    )
    findings = detect_nxdomain_dga(data)
    assert len(findings) == 1
    assert findings[0].category == "dns_dga"
    assert findings[0].mitre_technique == "T1568.002"
    assert findings[0].evidence["unique_nxdomains"] == 6


def test_beaconing_true_positive_and_cidr_allowlist() -> None:
    timestamps = [1000.0, 1010.1, 1020.0, 1029.9, 1040.2, 1050.0]
    data = ExtractedData(
        pcap_path="beacon.pcap",
        packets=[
            FlowPacket(
                timestamp=ts,
                src_ip="10.0.0.10",
                dst_ip="198.51.100.5",
                src_port=50000 + i,
                dst_port=4444,
                transport="TCP",
                app_protocol="TCP",
                length=60,
                tcp_flags="0x0002",
            )
            for i, ts in enumerate(timestamps)
        ],
    )
    findings = detect_beaconing(data)
    assert len(findings) == 1
    assert findings[0].category == "beaconing"
    assert findings[0].indicator == "198.51.100.5:4444"
    assert findings[0].evidence["coefficient_of_variation"] < 0.05

    cfg = TriageConfig(allowlist=AllowlistConfig(cidrs=["198.51.100.0/24"]))
    assert detect_beaconing(data, config=cfg) == []


def test_beaconing_irregular_traffic_no_false_positive() -> None:
    timestamps = [1000.0, 1002.0, 1045.0, 1046.0, 1120.0, 1121.0]
    data = ExtractedData(
        pcap_path="irregular.pcap",
        packets=[
            FlowPacket(
                timestamp=ts,
                src_ip="10.0.0.10",
                dst_ip="93.184.216.34",
                src_port=50000 + i,
                dst_port=443,
                transport="TCP",
                app_protocol="TCP",
                length=60,
                tcp_flags="0x0002",
            )
            for i, ts in enumerate(timestamps)
        ],
    )
    assert detect_beaconing(data) == []


def test_port_mismatch_and_suspicious_http_ua() -> None:
    data = ExtractedData(
        pcap_path="mismatch.pcap",
        http_records=[
            HttpRecord(
                timestamp=1000.0,
                src_ip="10.0.0.10",
                dst_ip="198.51.100.5",
                dst_port=4444,
                method="POST",
                host="c2.example:4444",
                uri="/checkin",
                user_agent="PowerShell/7.4",
            ),
            HttpRecord(
                timestamp=1005.0,
                src_ip="10.0.0.10",
                dst_ip="93.184.216.34",
                dst_port=80,
                method="GET",
                host="www.example.com",
                uri="/",
                user_agent="Mozilla/5.0",
            ),
        ],
        tls_records=[
            TlsRecord(
                timestamp=1010.0,
                src_ip="10.0.0.10",
                dst_ip="203.0.113.10",
                dst_port=443,
                sni="updates.example.com",
            )
        ],
    )
    mismatches = detect_port_mismatches(data)
    assert len(mismatches) == 1
    assert mismatches[0].indicator == "198.51.100.5:4444 (HTTP)"
    assert mismatches[0].mitre_technique == "T1571"

    ua_findings = detect_suspicious_http(data)
    assert len(ua_findings) == 1
    assert ua_findings[0].severity.value == "high"
    assert ua_findings[0].mitre_technique == "T1071.001"


def test_defang_ioc_and_load_example_config() -> None:
    assert defang_ioc("198.51.100.77") == "198[.]51[.]100[.]77"
    assert defang_ioc("http://c2.example") == "hxxp://c2[.]example"

    example_cfg_path = Path(__file__).resolve().parent.parent / "triage.example.toml"
    cfg = load_config(example_cfg_path)
    assert cfg.allowlist.is_domain_allowed("sub.googleapis.com")
    assert cfg.allowlist.is_ip_allowed("127.0.0.1")
