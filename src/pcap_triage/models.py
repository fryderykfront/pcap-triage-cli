"""Pydantic data models for PCAP extraction, findings, and triage reports."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DnsRecord(BaseModel):
    timestamp: float
    src_ip: str
    dst_ip: str
    query: str
    qtype: str = ""
    rcode: str | None = None
    answers: list[str] = Field(default_factory=list)


class HttpRecord(BaseModel):
    timestamp: float
    src_ip: str
    dst_ip: str
    dst_port: int
    method: str = ""
    host: str = ""
    uri: str = ""
    user_agent: str | None = None
    status_code: int | None = None


class TlsRecord(BaseModel):
    timestamp: float
    src_ip: str
    dst_ip: str
    dst_port: int
    sni: str | None = None
    ja3: str | None = None
    ja3s: str | None = None
    ja4: str | None = None
    version: str | None = None


class FlowPacket(BaseModel):
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    transport: str
    app_protocol: str
    length: int
    tcp_flags: str | None = None


class ExtractedData(BaseModel):
    pcap_path: str
    packet_count: int = 0
    start_time: float | None = None
    end_time: float | None = None
    dns_records: list[DnsRecord] = Field(default_factory=list)
    http_records: list[HttpRecord] = Field(default_factory=list)
    tls_records: list[TlsRecord] = Field(default_factory=list)
    packets: list[FlowPacket] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    category: str
    severity: Severity
    title: str
    description: str
    mitre_technique: str
    src_ip: str | None = None
    dst_ip: str | None = None
    indicator: str
    first_seen: float | None = None
    last_seen: float | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class TimelineEvent(BaseModel):
    timestamp: float
    iso_time: str
    event_type: str
    severity: Severity
    src_ip: str | None = None
    dst_ip: str | None = None
    summary: str


class IocSummary(BaseModel):
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    http_hosts: list[str] = Field(default_factory=list)
    tls_snis: list[str] = Field(default_factory=list)
    ja3_hashes: list[str] = Field(default_factory=list)
    ja4_fingerprints: list[str] = Field(default_factory=list)


class TopTalker(BaseModel):
    src_ip: str
    dst_ip: str
    packets: int
    total_bytes: int
    protocols: list[str] = Field(default_factory=list)


class TriageReport(BaseModel):
    pcap_file: str
    generated_at: str
    packet_count: int
    duration_seconds: float
    summary_counts: dict[str, int] = Field(default_factory=dict)
    protocol_breakdown: dict[str, int] = Field(default_factory=dict)
    top_talkers: list[TopTalker] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    iocs: IocSummary = Field(default_factory=IocSummary)
    timeline: list[TimelineEvent] = Field(default_factory=list)
