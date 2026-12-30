"""Single-pass tshark wrapper for extracting network telemetry from PCAP files."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from pcap_triage.models import (
    DnsRecord,
    ExtractedData,
    FlowPacket,
    HttpRecord,
    TlsRecord,
)

COMMON_TSHARK_PATHS = [
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    "/opt/homebrew/bin/tshark",
    "/usr/local/bin/tshark",
    "/usr/bin/tshark",
]

BASE_FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "tcp.srcport",
    "udp.srcport",
    "tcp.dstport",
    "udp.dstport",
    "_ws.col.Protocol",
    "frame.len",
    "tcp.flags",
    "dns.qry.name",
    "dns.qry.type",
    "dns.flags.rcode",
    "dns.a",
    "dns.aaaa",
    "dns.cname",
    "http.request.method",
    "http.host",
    "http.request.uri",
    "http.user_agent",
    "http.response.code",
    "tls.handshake.extensions_server_name",
    "tls.handshake.version",
]

OPTIONAL_TLS_FIELDS = [
    "tls.handshake.ja3",
    "tls.handshake.ja3s",
    "tls.handshake.ja4",
]


def find_tshark(explicit_path: str | None = None) -> str:
    """Locate the tshark executable."""
    candidates = [
        explicit_path,
        os.environ.get("TSHARK_BIN"),
        shutil.which("tshark"),
        *COMMON_TSHARK_PATHS,
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    raise RuntimeError("tshark binary not found. Install Wireshark/tshark or set TSHARK_BIN.")


def _first(value: str) -> str:
    """Return the first comma-delimited element from a tshark aggregated field."""
    if not value:
        return ""
    return value.split(",")[0].strip()


def _parse_int(value: str, default: int = 0) -> int:
    raw = _first(value)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _run_tshark(
    tshark_bin: str, pcap_path: Path, fields: list[str]
) -> subprocess.CompletedProcess[str]:
    cmd = [
        tshark_bin,
        "-n",
        "-r",
        "-",
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-E",
        "occurrence=a",
        "-E",
        "aggregator=,",
    ]
    for field in fields:
        cmd.extend(["-e", field])

    # Stream PCAP via stdin so OS-level AppArmor profiles on tshark (e.g. Ubuntu 24.04)
    # do not block reading files from arbitrary workspace paths.
    with pcap_path.open("rb") as pcap_fh:
        return subprocess.run(cmd, stdin=pcap_fh, capture_output=True, text=True, check=False)


def extract_pcap(pcap_path: str | Path, tshark_bin: str | None = None) -> ExtractedData:
    """Run tshark on a PCAP file and parse DNS, HTTP, TLS, and flow metadata."""
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    binary = find_tshark(tshark_bin)
    fields = [*BASE_FIELDS, *OPTIONAL_TLS_FIELDS]
    result = _run_tshark(binary, path, fields)

    # Graceful fallback for older tshark builds (< 4.4) without native JA3/JA4 fields
    if result.returncode != 0 and "Some fields aren't valid" in result.stderr:
        fields = [f for f in fields if f not in result.stderr]
        result = _run_tshark(binary, path, fields)

    if result.returncode != 0:
        raise RuntimeError(f"tshark failed (exit {result.returncode}): {result.stderr.strip()}")

    active_fields = set(fields)
    data = ExtractedData(pcap_path=str(path))

    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        if len(cols) < len(fields):
            cols.extend([""] * (len(fields) - len(cols)))

        row = dict(zip(fields, cols, strict=False))
        ts_raw = _first(row["frame.time_epoch"])
        if not ts_raw:
            continue
        try:
            ts = float(ts_raw)
        except ValueError:
            continue

        data.packet_count += 1
        if data.start_time is None or ts < data.start_time:
            data.start_time = ts
        if data.end_time is None or ts > data.end_time:
            data.end_time = ts

        src_ip = _first(row["ip.src"]) or _first(row["ipv6.src"])
        dst_ip = _first(row["ip.dst"]) or _first(row["ipv6.dst"])
        tcp_sport = _parse_int(row["tcp.srcport"], -1)
        udp_sport = _parse_int(row["udp.srcport"], -1)
        tcp_dport = _parse_int(row["tcp.dstport"], -1)
        udp_dport = _parse_int(row["udp.dstport"], -1)

        if tcp_dport >= 0:
            transport = "TCP"
            src_port, dst_port = max(tcp_sport, 0), tcp_dport
        elif udp_dport >= 0:
            transport = "UDP"
            src_port, dst_port = max(udp_sport, 0), udp_dport
        else:
            transport = "OTHER"
            src_port, dst_port = 0, 0

        app_protocol = _first(row["_ws.col.Protocol"]).upper()
        length = _parse_int(row["frame.len"], 0)
        tcp_flags = _first(row["tcp.flags"]) or None

        if src_ip and dst_ip:
            data.packets.append(
                FlowPacket(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    transport=transport,
                    app_protocol=app_protocol,
                    length=length,
                    tcp_flags=tcp_flags,
                )
            )

        # DNS record
        dns_qry = _first(row["dns.qry.name"]).rstrip(".")
        if dns_qry:
            answers: list[str] = []
            for ans_field in ("dns.a", "dns.aaaa", "dns.cname"):
                if row[ans_field]:
                    answers.extend(
                        [item.strip() for item in row[ans_field].split(",") if item.strip()]
                    )
            data.dns_records.append(
                DnsRecord(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    query=dns_qry,
                    qtype=_first(row["dns.qry.type"]),
                    rcode=_first(row["dns.flags.rcode"]) or None,
                    answers=answers,
                )
            )

        # HTTP record
        http_method = _first(row["http.request.method"])
        http_host = _first(row["http.host"])
        http_status_raw = _first(row["http.response.code"])
        if http_method or http_host or http_status_raw:
            data.http_records.append(
                HttpRecord(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    method=http_method,
                    host=http_host,
                    uri=_first(row["http.request.uri"]),
                    user_agent=_first(row["http.user_agent"]) or None,
                    status_code=_parse_int(http_status_raw, 0) or None,
                )
            )

        # TLS record
        tls_sni = _first(row["tls.handshake.extensions_server_name"]) or None
        tls_ja3 = (
            _first(row["tls.handshake.ja3"]) or None
            if "tls.handshake.ja3" in active_fields
            else None
        )
        tls_ja3s = (
            _first(row["tls.handshake.ja3s"]) or None
            if "tls.handshake.ja3s" in active_fields
            else None
        )
        tls_ja4 = (
            _first(row["tls.handshake.ja4"]) or None
            if "tls.handshake.ja4" in active_fields
            else None
        )
        if tls_sni or tls_ja3 or tls_ja3s or tls_ja4:
            data.tls_records.append(
                TlsRecord(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    sni=tls_sni,
                    ja3=tls_ja3,
                    ja3s=tls_ja3s,
                    ja4=tls_ja4,
                    version=_first(row["tls.handshake.version"]) or None,
                )
            )

    return data
