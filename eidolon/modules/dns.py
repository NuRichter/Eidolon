from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import dns.asyncresolver
import dns.exception
import dns.query
import dns.resolver
import dns.zone

from eidolon.config.settings import DnsConfig
from eidolon.core.utils import ok, warn, dim


@dataclass
class DnsRecord:
    rtype: str
    value: str


@dataclass
class DnsResult:
    domain: str
    records: list[DnsRecord] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    zone_transfer: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "PTR"]


async def _resolve_type(
    resolver: dns.asyncresolver.Resolver,
    domain: str,
    rtype: str,
) -> list[DnsRecord]:
    try:
        ans = await resolver.resolve(domain, rtype, raise_on_no_answer=False)
        records = []
        for rd in ans:
            val = rd.to_text()
            records.append(DnsRecord(rtype=rtype, value=val))
            ok(f"{rtype:<6} {val}")
        return records
    except (dns.exception.DNSException, Exception):
        return []


def _try_zone_transfer(domain: str, ns: str, timeout: float) -> list[str]:
    records: list[str] = []
    try:
        z = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=timeout))
        for name in z.nodes.keys():
            fqdn = f"{name}.{domain}" if str(name) != "@" else domain
            records.append(fqdn)
        if records:
            ok(f"zone transfer succeeded on {ns} - {len(records)} records")
    except Exception:
        dim(f"  zone transfer failed: {ns}")
    return records


async def _brute_subdomains(
    resolver: dns.asyncresolver.Resolver,
    domain: str,
    wordlist: list[str],
    sem: asyncio.Semaphore,
) -> list[str]:
    found: list[str] = []

    async def check(word: str) -> None:
        sub = f"{word}.{domain}"
        async with sem:
            try:
                await resolver.resolve(sub, "A")
                found.append(sub)
                ok(f"subdomain  {sub}")
            except Exception:
                pass

    await asyncio.gather(*[check(w) for w in wordlist])
    return found


async def enumerate_dns(
    domain: str,
    cfg: DnsConfig,
    wordlist: list[str] | None = None,
) -> DnsResult:
    resolver = dns.asyncresolver.Resolver()
    resolver.nameservers = cfg.resolvers
    resolver.timeout = cfg.timeout
    resolver.lifetime = cfg.timeout * cfg.retry

    result = DnsResult(domain=domain)

    tasks = [_resolve_type(resolver, domain, rt) for rt in RECORD_TYPES]
    batches = await asyncio.gather(*tasks)
    for batch in batches:
        result.records.extend(batch)

    ns_values = [r.value.rstrip(".") for r in result.records if r.rtype == "NS"]
    for ns in ns_values:
        zt = _try_zone_transfer(domain, ns, cfg.zone_transfer_timeout)
        result.zone_transfer.extend(zt)

    if wordlist:
        sem = asyncio.Semaphore(50)
        subs = await _brute_subdomains(resolver, domain, wordlist, sem)
        result.subdomains.extend(subs)
    elif not result.zone_transfer:
        warn("no wordlist provided, skipping subdomain brute")

    return result
