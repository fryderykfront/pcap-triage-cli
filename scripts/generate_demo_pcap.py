"""Generate a deterministic synthetic demo PCAP for testing and showcasing pcap-triage-cli.

Contains:
  1. Benign DNS queries and standard HTTP/80 traffic (false-positive baseline)
  2. High-entropy DNS tunneling queries to exfil-c2.example (T1071.004)
  3. Periodic low-jitter TCP beaconing to 198.51.100.77:4444 (T1071)
  4. Clear-text HTTP on non-standard port 4444 (T1571)
  5. TLS 1.2 ClientHello with SNI (exercises TLS SNI / JA3 / JA4 extraction)
"""

from __future__ import annotations

import struct
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap


def _build_tls_client_hello(sni: str) -> bytes:
    """Construct a minimal valid TLS 1.2 ClientHello record with an SNI extension."""
    sni_bytes = sni.encode("ascii")
    # Server Name extension (type 0x0000)
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    # Supported groups (0x000a) + ec_point_formats (0x000b) for realistic JA3/JA4
    groups_ext = struct.pack("!HHH2H", 0x000A, 6, 4, 0x001D, 0x0017)
    ec_ext = struct.pack("!HHBB", 0x000B, 2, 1, 0x00)
    extensions = sni_ext + groups_ext + ec_ext

    client_version = b"\x03\x03"  # TLS 1.2
    random_bytes = bytes(range(32))
    session_id = b"\x00"
    cipher_suites = struct.pack("!H3H", 6, 0xC02F, 0xC030, 0x009C)
    compression = b"\x01\x00"
    ext_block = struct.pack("!H", len(extensions)) + extensions

    body = client_version + random_bytes + session_id + cipher_suites + compression + ext_block
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def build_demo_packets(base_ts: float = 1700000000.0, include_malicious: bool = True) -> list:
    """Build a list of Scapy packets with controlled timestamps."""
    packets = []
    client_ip = "10.0.0.42"
    dns_server = "10.0.0.53"
    benign_web = "93.184.216.34"
    c2_ip = "198.51.100.77"
    tls_ip = "203.0.113.10"
    client_mac = "00:11:22:33:44:55"
    gw_mac = "66:77:88:99:aa:bb"

    def eth_out() -> Ether:
        return Ether(src=client_mac, dst=gw_mac)

    def eth_in() -> Ether:
        return Ether(src=gw_mac, dst=client_mac)

    # 1. Benign DNS queries
    benign_domains = [
        "www.example.com",
        "github.com",
        "docs.python.org",
        "status.cloudflare.com",
        "mail.company.local",
    ]
    for i, domain in enumerate(benign_domains):
        pkt = (
            eth_out()
            / IP(src=client_ip, dst=dns_server)
            / UDP(sport=50000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=domain))
        )
        pkt.time = base_ts + i * 1.5
        packets.append(pkt)

    # 2. Benign HTTP on standard port 80
    http_benign = (
        eth_out()
        / IP(src=client_ip, dst=benign_web)
        / TCP(sport=51000, dport=80, flags="PA", seq=100, ack=1)
        / Raw(
            load=(
                b"GET /index.html HTTP/1.1\r\n"
                b"Host: www.example.com\r\n"
                b"User-Agent: Mozilla/5.0\r\n\r\n"
            )
        )
    )
    http_benign.time = base_ts + 8.0
    packets.append(http_benign)

    # 3. TLS 1.2 ClientHello on standard port 443 with SNI
    tls_syn = (
        eth_out() / IP(src=client_ip, dst=tls_ip) / TCP(sport=52000, dport=443, flags="S", seq=1)
    )
    tls_syn.time = base_ts + 10.0
    tls_synack = (
        eth_in()
        / IP(src=tls_ip, dst=client_ip)
        / TCP(sport=443, dport=52000, flags="SA", seq=1, ack=2)
    )
    tls_synack.time = base_ts + 10.05
    tls_ack = (
        eth_out()
        / IP(src=client_ip, dst=tls_ip)
        / TCP(sport=52000, dport=443, flags="A", seq=2, ack=2)
    )
    tls_ack.time = base_ts + 10.10
    tls_ch = (
        eth_out()
        / IP(src=client_ip, dst=tls_ip)
        / TCP(sport=52000, dport=443, flags="PA", seq=2, ack=2)
        / Raw(load=_build_tls_client_hello("updates.example.com"))
    )
    tls_ch.time = base_ts + 10.15
    packets.extend([tls_syn, tls_synack, tls_ack, tls_ch])

    if not include_malicious:
        packets.sort(key=lambda p: p.time)
        return packets

    # 4. Malicious: High-entropy DNS tunneling to exfil-c2.example
    tunnel_payloads = [
        "a9f4k2m8q1z7x3v6b0n5c8d2e4r9t1y6",
        "7x2p9l4w8s1d6f3g5h0j2k7m4n9b8v1c",
        "q8w3e7r2t9y4u1i6o5p0a3s8d4f7g2h9",
        "z6x1c8v3b5n0m9k4j7h2g6f1d8s3a5q0",
        "m4n9b2v7c1x6z8l3k5j0h9g4f2d7s1a6",
        "p0o5i8u3y6t1r4e9w2q7m5n8b3v6c1x4",
        "k7j2h9g4f1d6s3a8p5o0i7u2y9t4r1e6",
        "v3b8n1m6k4j9h2g7f0d5s8a3q6w1e4r9",
    ]
    for i, label in enumerate(tunnel_payloads):
        pkt = (
            eth_out()
            / IP(src=client_ip, dst=dns_server)
            / UDP(sport=53000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=f"{label}.exfil-c2.example"))
        )
        pkt.time = base_ts + 15.0 + i * 2.0
        packets.append(pkt)

    # 5. Malicious: High NXDOMAIN DGA burst
    dga_domains = [
        "xk9q2m7z.biz",
        "p4w8n1v6.biz",
        "j7t3r9c2.biz",
        "m2f6h8l4.biz",
        "b5d1y9s7.biz",
        "q8v4k2x6.biz",
    ]
    for i, domain in enumerate(dga_domains):
        q_pkt = (
            eth_out()
            / IP(src=client_ip, dst=dns_server)
            / UDP(sport=53500 + i, dport=53)
            / DNS(id=0x2000 + i, rd=1, qd=DNSQR(qname=domain))
        )
        q_pkt.time = base_ts + 35.0 + i * 0.5
        r_pkt = (
            eth_in()
            / IP(src=dns_server, dst=client_ip)
            / UDP(sport=53, dport=53500 + i)
            / DNS(id=0x2000 + i, qr=1, rd=1, ra=1, rcode=3, qd=DNSQR(qname=domain))
        )
        r_pkt.time = base_ts + 35.05 + i * 0.5
        packets.extend([q_pkt, r_pkt])

    # 6. Malicious: Periodic C2 beaconing + HTTP on non-standard port 4444 + scripted UA
    jitter_offsets = [0.0, 0.15, -0.10, 0.05, -0.20, 0.10, -0.05, 0.20]
    for i, jitter in enumerate(jitter_offsets):
        ts = base_ts + 20.0 + i * 10.0 + jitter
        sport = 54000 + i
        syn = (
            eth_out()
            / IP(src=client_ip, dst=c2_ip)
            / TCP(sport=sport, dport=4444, flags="S", seq=1000)
        )
        syn.time = ts
        synack = (
            eth_in()
            / IP(src=c2_ip, dst=client_ip)
            / TCP(sport=4444, dport=sport, flags="SA", seq=2000, ack=1001)
        )
        synack.time = ts + 0.02
        ack = (
            eth_out()
            / IP(src=client_ip, dst=c2_ip)
            / TCP(sport=sport, dport=4444, flags="A", seq=1001, ack=2001)
        )
        ack.time = ts + 0.04
        http_c2 = (
            eth_out()
            / IP(src=client_ip, dst=c2_ip)
            / TCP(sport=sport, dport=4444, flags="PA", seq=1001, ack=2001)
            / Raw(
                load=(
                    b"POST /api/checkin HTTP/1.1\r\n"
                    b"Host: c2-node.example:4444\r\n"
                    b"User-Agent: curl/8.4.0\r\n"
                    b"Content-Length: 4\r\n\r\nping"
                )
            )
        )
        http_c2.time = ts + 0.06
        packets.extend([syn, synack, ack, http_c2])

    packets.sort(key=lambda p: p.time)
    return packets


def main() -> None:
    out_path = Path(__file__).resolve().parent.parent / "samples" / "demo.pcap"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    packets = build_demo_packets(include_malicious=True)
    wrpcap(str(out_path), packets)
    print(f"Wrote {len(packets)} packets to {out_path}")


if __name__ == "__main__":
    main()
