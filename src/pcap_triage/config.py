"""Configuration and allowlist loading for tunable detection thresholds."""

from __future__ import annotations

import ipaddress
import tomllib
from pathlib import Path

from pydantic import BaseModel, Field


class DnsConfig(BaseModel):
    entropy_threshold: float = 3.5
    min_subdomain_len: int = 18
    min_suspicious_queries: int = 3
    nxdomain_min_count: int = 5
    nxdomain_ratio_threshold: float = 0.5


class BeaconingConfig(BaseModel):
    min_connections: int = 5
    min_interval_sec: float = 2.0
    max_cv: float = 0.20


class HttpConfig(BaseModel):
    suspicious_user_agents: list[str] = Field(
        default_factory=lambda: [
            "curl/",
            "wget/",
            "python-requests",
            "python-urllib",
            "go-http-client",
            "powershell",
            "sqlmap",
            "nikto",
            "nmap",
            "masscan",
            "cobaltstrike",
            "metasploit",
        ]
    )


class AllowlistConfig(BaseModel):
    domains: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)

    def is_domain_allowed(self, domain: str) -> bool:
        normalized = domain.lower().strip(".")
        for allowed in self.domains:
            entry = allowed.lower().strip(".")
            if not entry:
                continue
            if normalized == entry or normalized.endswith(f".{entry}"):
                return True
        return False

    def is_ip_allowed(self, ip_str: str | None) -> bool:
        if not ip_str:
            return False
        if ip_str in self.ips:
            return True
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        for cidr in self.cidrs:
            try:
                if addr in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False


class TriageConfig(BaseModel):
    dns: DnsConfig = Field(default_factory=DnsConfig)
    beaconing: BeaconingConfig = Field(default_factory=BeaconingConfig)
    http: HttpConfig = Field(default_factory=HttpConfig)
    allowlist: AllowlistConfig = Field(default_factory=AllowlistConfig)


def load_config(config_path: str | Path | None = None) -> TriageConfig:
    """Load TriageConfig from a TOML file, or return defaults if None."""
    if config_path is None:
        return TriageConfig()
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Config file not found: {path}")
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    return TriageConfig.model_validate(raw)
