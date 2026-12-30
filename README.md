# pcap-triage-cli

Automated PCAP triage and IOC extraction CLI wrapping `tshark` for rapid SOC network forensics.

Instead of manually clicking through Wireshark filters for every alert, `pcap-triage` runs a single-pass `tshark` extraction, evaluates statistical/heuristic threat detectors against an optional TOML allowlist, and outputs a structured **Markdown SOC handoff report** (with optional IOC defanging) + **JSON artifact**.

---

## Architecture

```mermaid
flowchart LR
    A[".pcap / .pcapng"] --> B["extractor.py<br/>(Single-pass tshark)"]
    CFG["triage.toml<br/>(Thresholds & Allowlist)"] --> D1 & D2 & D3 & D4 & D5
    B --> C["ExtractedData<br/>(DNS, HTTP, TLS, Flows)"]
    C --> D1["DNS Tunneling<br/>(Shannon Entropy)"]
    C --> D2["DGA Burst<br/>(NXDOMAIN Ratio)"]
    C --> D3["C2 Beaconing<br/>(Inter-arrival CV)"]
    C --> D4["Port/Protocol<br/>Mismatch"]
    C --> D5["Suspicious HTTP<br/>User-Agents"]
    C --> E["IOC Aggregator &<br/>Top Talkers Stats"]
    D1 & D2 & D3 & D4 & D5 --> F["Timeline & Report Builder"]
    E --> F
    F --> G1["Markdown Report<br/>(Optional --defang)"]
    F --> G2["JSON Report<br/>(SIEM / SOAR)"]
    F --> G3["Rich CLI Summary"]
```

---

## Repository Map

```text
pcap-triage-cli/
├── pyproject.toml                  # Dependencies, ruff/pytest config, CLI entrypoint
├── Makefile                        # One-command install, demo, test, lint, docker-demo
├── Dockerfile                      # Self-contained python:3.12-slim + tshark + uv image
├── triage.example.toml             # Sample threshold tuning & allowlist config
├── .github/workflows/ci.yml        # GitHub Actions CI (tshark + ruff + pytest + CLI smoke test)
├── samples/
│   └── demo.pcap                   # Safe synthetic PCAP (62 packets: benign + 5 attack patterns)
├── scripts/
│   └── generate_demo_pcap.py       # Deterministic Scapy PCAP generator for demos & tests
├── src/pcap_triage/
│   ├── cli.py                      # Typer CLI (analyze command, --config, --defang, outputs)
│   ├── config.py                   # TOML config & domain/IP/CIDR allowlist loader
│   ├── extractor.py                # Single-pass tshark wrapper with JA3/JA4 fallback
│   ├── models.py                   # Pydantic v2 schemas (records, findings, IOCs, report)
│   ├── analyzer.py                 # Orchestrator: detectors, IOCs, top talkers, timeline
│   ├── reporter.py                 # Markdown (--defang), JSON, and Rich terminal renderers
│   └── detectors/
│       ├── __init__.py             # Detector registry & severity sorting
│       ├── dns_tunneling.py        # Shannon entropy tunneling + NXDOMAIN DGA burst
│       ├── beaconing.py            # Inter-arrival CV periodicity detector
│       ├── port_mismatch.py        # Protocol on non-standard port detector
│       └── http_anomalies.py       # Scripted/offensive HTTP User-Agent detector
└── tests/
    ├── test_detectors.py           # Unit tests (TP/FP, allowlists, config, defanging)
    └── test_integration.py         # End-to-end tests running real tshark + CLI
```

---

## Detection Coverage (MITRE ATT&CK)

| Detector | Technique | Severity | Detection Logic |
| :--- | :---: | :---: | :--- |
| **DNS Tunneling** | `T1071.004` | Medium / High | Flags base domains receiving multiple unique long subdomains with high Shannon entropy (`>= 3.5` bits/char). |
| **DGA / NXDOMAIN Burst** | `T1568.002` | Medium / High | Flags hosts receiving a high count (`>= 5`) and ratio (`>= 50%`) of `NXDOMAIN` responses across unique domains. |
| **C2 Beaconing** | `T1071` | Medium / High | Measures inter-arrival interval regularity (coefficient of variation `CV = σ / μ <= 0.20`) across outbound connection initiations. |
| **Port / Protocol Mismatch** | `T1571` | Medium | Flags clear-text HTTP, TLS, DNS, or SSH dissected on non-standard destination ports. |
| **Suspicious HTTP User-Agents** | `T1071.001` | Low / High | Flags offensive/scripted HTTP User-Agents (`curl`, `PowerShell`, `sqlmap`, `nikto`, etc.) or empty UAs on `POST`/`PUT` requests. |

---

## Quickstart

### Prerequisites
- Python 3.11+ and [`uv`](https://docs.astral.sh/uv/)
- `tshark` (bundled with Wireshark; auto-detected on macOS at `/Applications/Wireshark.app/Contents/MacOS/tshark`)
- Optional: Docker (for zero-dependency container runs)

### Local Run (`uv` + `make`)

```bash
make install      # uv sync
make demo         # Generates samples/demo.pcap & writes defanged reports to reports/
make test         # Runs 12 unit + integration tests via pytest
make lint         # Runs ruff check across src/, tests/, scripts/
```

### Direct CLI Usage

```bash
uv run pcap-triage analyze path/to/capture.pcap \
  --config triage.example.toml \
  --defang \
  --md-out reports/incident.md \
  --json-out reports/incident.json
```

### Docker Run

```bash
make docker-demo
```

---

## Developer Guide (Picking Up Later)

### Adding a New Detector
1. Create a new module in `src/pcap_triage/detectors/<your_detector>.py` returning `list[Finding]`.
2. Add any tunable thresholds to `src/pcap_triage/config.py` and `triage.example.toml`.
3. Register the detector in `src/pcap_triage/detectors/__init__.py` inside `run_all_detectors()`.
4. Add both **True Positive** and **False Positive (benign)** unit tests in `tests/test_detectors.py`.
5. Optionally add a synthetic traffic pattern to `scripts/generate_demo_pcap.py`, regenerate `samples/demo.pcap`, and assert it in `tests/test_integration.py`.

### Regenerating the Demo PCAP
```bash
uv run python scripts/generate_demo_pcap.py
```

### Verifying Everything Before Pushing
```bash
make lint && make test && make demo && make docker-demo
```

---

## Roadmap & Future Development Ideas

Use this backlog when revisiting the project (e.g., during/after **Wireshark Expert** or **Akademia Blue Team**):

- [ ] **Real-world PCAP benchmarking:** Run against 3–5 real captures from [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) (kept local/gitignored), tune default thresholds, and add a sanitized case-study report to `docs/`.
- [ ] **Threat-Intel Enrichment (`--enrich`):** Optional API lookups for external IPs/domains/JA3 hashes via AbuseIPDB, VirusTotal, or local JA3/JA4 blocklists (cached locally in SQLite to avoid rate limits).
- [ ] **Additional Protocol & Payload Detections:**
  - Cleartext credentials (`HTTP Basic Auth`, `FTP USER/PASS`, `Telnet`).
  - Self-signed or expired TLS certificates and rare/suspicious JA4 fingerprints.
  - Lateral movement indicators (`SMB` / `RDP` / `WinRM` internal scanning).
- [ ] **Streaming / Large PCAP Support:** Stream `tshark` stdout line-by-line instead of buffering the entire stdout string in memory so multi-GB PCAPs can be triaged safely.
- [ ] **Bridge to Project 3.1 (ML DNS Detector):** Plug a trained LightGBM DNS tunneling classifier into `dns_tunneling.py` as an optional `--ml-dns` scoring mode alongside the Shannon entropy heuristic.
- [ ] **SOAR / SIEM Integration:** Export findings in ECS (Elastic Common Schema) or STIX 2.1 format for direct ingestion into Wazuh / n8n playbooks (Project 2.4 / 3.4).

---

## Limitations & Engineering Trade-offs

- **Heuristic thresholds:** Fixed entropy and beaconing jitter thresholds can flag legitimate monitoring agents, health checks, or CDNs on unfamiliar networks; use `--config` allowlists to tune per environment.
- **JA3/JA4 availability:** Native `tls.handshake.ja3` and `tls.handshake.ja4` fields require Wireshark/`tshark` 4.4+. On older builds (e.g., Debian Bookworm's `tshark` 4.0 or Ubuntu 24.04's `tshark` 4.2), the extractor automatically falls back to `SNI` and TLS version metadata without failing.
- **Slow beacons:** Beaconing detection requires at least 5 connection attempts within the capture window; very slow callbacks (e.g., 1/hour) require longer captures or Zeek/NetFlow aggregation.
