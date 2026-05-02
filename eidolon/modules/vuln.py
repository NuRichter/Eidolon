from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx

from eidolon.core.utils import ok, warn, dim


CVE_API = "https://cve.circl.lu/api/search/{vendor}/{product}"

KNOWN_VULNS: list[dict[str, str]] = [
    {
        "service": "SSH",
        "pattern": r"OpenSSH_[0-6]\.",
        "cve": "CVE-2023-38408",
        "desc": "OpenSSH pre-9.3 agent remote code execution",
        "severity": "CRITICAL",
    },
    {
        "service": "FTP",
        "pattern": r"vsftpd 2\.[0-3]",
        "cve": "CVE-2011-2523",
        "desc": "vsftpd 2.3.4 backdoor",
        "severity": "CRITICAL",
    },
    {
        "service": "HTTP",
        "pattern": r"Apache/2\.[0-3]",
        "cve": "CVE-2021-41773",
        "desc": "Apache 2.4.49 path traversal",
        "severity": "HIGH",
    },
    {
        "service": "HTTP",
        "pattern": r"nginx/1\.(1[0-8]|[0-9])\.",
        "cve": "CVE-2021-23017",
        "desc": "nginx 1-byte heap overwrite via CNAME response",
        "severity": "MEDIUM",
    },
    {
        "service": "Redis",
        "pattern": r".*",
        "cve": "CVE-2022-0543",
        "desc": "Redis Lua sandbox escape (unauthenticated remote code exec)",
        "severity": "CRITICAL",
    },
    {
        "service": "MongoDB",
        "pattern": r".*",
        "cve": "NOAUTH",
        "desc": "MongoDB exposed without authentication",
        "severity": "HIGH",
    },
    {
        "service": "Elasticsearch",
        "pattern": r".*",
        "cve": "NOAUTH",
        "desc": "Elasticsearch exposed without authentication",
        "severity": "HIGH",
    },
    {
        "service": "Telnet",
        "pattern": r".*",
        "cve": "CWE-319",
        "desc": "Cleartext protocol - credential interception risk",
        "severity": "MEDIUM",
    },
    {
        "service": "SMTP",
        "pattern": r"Exim [0-4]\.",
        "cve": "CVE-2019-10149",
        "desc": "Exim < 4.92 remote command execution",
        "severity": "CRITICAL",
    },
]

SEVERITY_COLOR = {
    "CRITICAL": "bold red",
    "HIGH":     "bold orange1",
    "MEDIUM":   "bold yellow",
    "LOW":      "dim white",
    "INFO":     "dim cyan",
}


@dataclass
class VulnMatch:
    port: int
    service: str
    banner: str
    cve: str
    description: str
    severity: str


@dataclass
class VulnResult:
    target: str
    matches: list[VulnMatch] = field(default_factory=list)


def correlate(
    target: str,
    port_service_banners: list[tuple[int, str, str]],
) -> VulnResult:
    result = VulnResult(target=target)
    for port, service, banner in port_service_banners:
        for rule in KNOWN_VULNS:
            if rule["service"].lower() != service.lower():
                continue
            if re.search(rule["pattern"], banner, re.I):
                match = VulnMatch(
                    port=port,
                    service=service,
                    banner=banner[:80],
                    cve=rule["cve"],
                    description=rule["desc"],
                    severity=rule["severity"],
                )
                result.matches.append(match)
                sev = rule["severity"]
                color = SEVERITY_COLOR.get(sev, "white")
                from eidolon.core.utils import console
                console.print(
                    f"  [{color}][{sev}][/{color}]"
                    f"  {rule['cve']}  port {port}/{service}"
                    f"  - {rule['desc']}"
                )

    if not result.matches:
        dim("  no known CVE matches from local signatures")

    return result


async def fetch_cve_details(product: str, vendor: str) -> list[dict]:
    url = CVE_API.format(vendor=vendor, product=product)
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(url)
            data = resp.json()
            return data.get("results", [])[:10]
    except Exception:
        return []
