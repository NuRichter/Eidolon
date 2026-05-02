from __future__ import annotations

import json
from dataclasses import dataclass, field

import httpx
import whois

from eidolon.config.settings import OsintConfig
from eidolon.core.utils import ok, warn, dim


@dataclass
class WhoisResult:
    domain: str
    registrar: str = ""
    creation_date: str = ""
    expiry_date: str = ""
    name_servers: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    org: str = ""
    country: str = ""
    raw: str = ""


@dataclass
class CertEntry:
    common_name: str
    sans: list[str]
    issuer: str
    not_before: str
    not_after: str


@dataclass
class OsintResult:
    target: str
    whois: WhoisResult | None = None
    certs: list[CertEntry] = field(default_factory=list)
    asn: str = ""
    isp: str = ""
    errors: list[str] = field(default_factory=list)


def _gather_whois(domain: str) -> WhoisResult:
    result = WhoisResult(domain=domain)
    try:
        w = whois.whois(domain)
        result.registrar = str(w.registrar or "")
        result.org = str(w.org or "")
        result.country = str(w.country or "")

        raw_ns = w.name_servers or []
        result.name_servers = (
            list(raw_ns) if isinstance(raw_ns, (list, set))
            else [str(raw_ns)]
        )

        emails = w.emails or []
        result.emails = (
            list(emails) if isinstance(emails, (list, set))
            else [str(emails)]
        )

        cd = w.creation_date
        result.creation_date = str(cd[0] if isinstance(cd, list) else cd or "")
        ed = w.expiration_date
        result.expiry_date = str(ed[0] if isinstance(ed, list) else ed or "")

        ok(f"registrar: {result.registrar}")
        ok(f"created: {result.creation_date}  expires: {result.expiry_date}")
        if result.emails:
            ok(f"emails: {', '.join(result.emails)}")
    except Exception as exc:
        warn(f"whois failed: {exc}")
    return result


async def _fetch_crtsh(domain: str, cfg: OsintConfig) -> list[CertEntry]:
    url = cfg.crtsh_url.format(domain=f"%.{domain}")
    certs: list[CertEntry] = []
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url)
            data = resp.json()

        seen: set[str] = set()
        for entry in data[:200]:
            cn = entry.get("common_name", "")
            if cn in seen:
                continue
            seen.add(cn)
            names_raw = entry.get("name_value", "")
            sans = [n.strip() for n in names_raw.split("\n") if n.strip()]
            certs.append(CertEntry(
                common_name=cn,
                sans=sans,
                issuer=entry.get("issuer_name", ""),
                not_before=entry.get("not_before", ""),
                not_after=entry.get("not_after", ""),
            ))
            dim(f"  cert: {cn}")

        ok(f"found {len(certs)} unique certs via crt.sh")
    except Exception as exc:
        warn(f"crt.sh query failed: {exc}")
    return certs


async def _fetch_asn(ip: str) -> tuple[str, str]:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"https://ipinfo.io/{ip}/json")
            data = resp.json()
            return data.get("org", ""), data.get("hostname", "")
    except Exception:
        return "", ""


async def gather_osint(
    target: str,
    ip: str,
    is_domain: bool,
    cfg: OsintConfig,
) -> OsintResult:
    result = OsintResult(target=target)

    if is_domain:
        result.whois = _gather_whois(target)
        result.certs = await _fetch_crtsh(target, cfg)

    asn, isp = await _fetch_asn(ip)
    result.asn = asn
    result.isp = isp
    if asn:
        ok(f"ASN/ISP: {asn}")

    return result
