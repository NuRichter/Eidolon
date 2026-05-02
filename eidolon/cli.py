from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import click
from rich.rule import Rule

from eidolon.config.settings import DEFAULT_CONFIG, TOP_100_PORTS
from eidolon.core import scanner as port_scanner
from eidolon.core.banner import grab_banners
from eidolon.core.utils import console, err, info, ok, resolve_target, parse_port_spec, is_valid_domain
from eidolon.modules import dns as dns_module
from eidolon.modules import http as http_module
from eidolon.modules import osint as osint_module
from eidolon.modules import vuln as vuln_module
from eidolon.reporting import json_report, html_report

BANNER = """
[bold cyan]
 ███████╗██╗██████╗  ██████╗ ██╗      ██████╗ ███╗   ██╗
 ██╔════╝██║██╔══██╗██╔═══██╗██║     ██╔═══██╗████╗  ██║
 █████╗  ██║██║  ██║██║   ██║██║     ██║   ██║██╔██╗ ██║
 ██╔══╝  ██║██║  ██║██║   ██║██║     ██║   ██║██║╚██╗██║
 ███████╗██║██████╔╝╚██████╔╝███████╗╚██████╔╝██║ ╚████║
 ╚══════╝╚═╝╚═════╝  ╚═════╝ ╚══════╝ ╚═════╝ ╚═╝  ╚═══╝
[/bold cyan][dim]  attack surface intelligence framework  //  NuRichter[/dim]
"""


@click.group()
def main() -> None:
    """Eidolon - modular attack surface intelligence framework."""
    pass


@main.command("scan")
@click.argument("target")
@click.option("-p", "--ports", default=None, help="Port spec: 80,443 or 1-1024. Default: top 100.")
@click.option("--workers", default=200, show_default=True, help="Max concurrent scan workers.")
@click.option("--timeout", default=2.0, show_default=True, help="Per-port timeout in seconds.")
@click.option("--no-banner", is_flag=True, help="Skip banner grabbing.")
@click.option("--no-vuln", is_flag=True, help="Skip CVE correlation.")
@click.option("--no-http", is_flag=True, help="Skip HTTP probing.")
@click.option("--no-dns", is_flag=True, help="Skip DNS enumeration.")
@click.option("--no-osint", is_flag=True, help="Skip OSINT gathering.")
@click.option("-w", "--wordlist", default=None, type=click.Path(exists=True), help="Subdomain wordlist for DNS brute.")
@click.option("-o", "--output-dir", default="reports", show_default=True, help="Output directory for reports.")
@click.option("--json-only", is_flag=True, help="Output JSON report only.")
@click.option("--html-only", is_flag=True, help="Output HTML report only.")
def cmd_scan(
    target: str,
    ports: str | None,
    workers: int,
    timeout: float,
    no_banner: bool,
    no_vuln: bool,
    no_http: bool,
    no_dns: bool,
    no_osint: bool,
    wordlist: str | None,
    output_dir: str,
    json_only: bool,
    html_only: bool,
) -> None:
    """Full reconnaissance scan against TARGET (domain or IP)."""
    console.print(BANNER)

    ip = resolve_target(target)
    if not ip:
        err(f"could not resolve target: {target}")
        sys.exit(1)

    info(f"target: {target}  ip: {ip}")
    is_domain = is_valid_domain(target)
    cfg = DEFAULT_CONFIG
    cfg.scanner.max_workers = workers
    cfg.scanner.timeout = timeout

    port_list = parse_port_spec(ports) if ports else TOP_100_PORTS
    info(f"scanning {len(port_list)} ports...")

    console.print(Rule("[dim]PORT SCAN[/dim]", style="dim"))
    scan_result = port_scanner.run_scan(ip, target, port_list, cfg.scanner)
    open_ports = [p.port for p in scan_result.open_ports]

    banners: list = []
    if not no_banner and open_ports:
        console.print(Rule("[dim]BANNER GRAB[/dim]", style="dim"))
        info("grabbing banners...")
        banners = asyncio.run(grab_banners(ip, open_ports, cfg.scanner.banner_timeout))
        for pr in scan_result.open_ports:
            for b in banners:
                if b.port == pr.port:
                    pr.banner = b.banner
                    pr.service = b.fingerprint if b.fingerprint != "unknown" else pr.service

    vuln_result = None
    if not no_vuln and open_ports:
        console.print(Rule("[dim]CVE CORRELATION[/dim]", style="dim"))
        port_svc_banner = [
            (p.port, p.service, p.banner)
            for p in scan_result.open_ports
        ]
        vuln_result = vuln_module.correlate(target, port_svc_banner)

    http_results: list = []
    if not no_http:
        http_ports = [p for p in open_ports if p in {80, 443, 8080, 8443, 8000, 8888, 9000, 3000}]
        if http_ports:
            console.print(Rule("[dim]HTTP FINGERPRINT[/dim]", style="dim"))
            http_results = asyncio.run(_probe_all_http(ip, http_ports, cfg.http))

    dns_result = None
    if not no_dns and is_domain:
        console.print(Rule("[dim]DNS ENUMERATION[/dim]", style="dim"))
        wl = Path(wordlist).read_text().splitlines() if wordlist else None
        dns_result = asyncio.run(dns_module.enumerate_dns(target, cfg.dns, wl))

    osint_result = None
    if not no_osint:
        console.print(Rule("[dim]OSINT[/dim]", style="dim"))
        osint_result = asyncio.run(osint_module.gather_osint(target, ip, is_domain, cfg.osint))

    console.print(Rule("[dim]REPORT[/dim]", style="dim"))
    report_data = {
        "scan": scan_result,
        "vulns": vuln_result,
        "http": http_results,
        "dns": dns_result,
        "osint": osint_result,
    }

    if not html_only:
        json_report.write_json(target, report_data, output_dir)
    if not json_only:
        html_report.write_html(target, ip, report_data, output_dir)

    ok("done.")


async def _probe_all_http(ip: str, ports: list[int], cfg) -> list:
    tasks = [http_module.probe_http(ip, p, cfg) for p in ports]
    results = await asyncio.gather(*tasks)
    return [r for batch in results for r in batch]


@main.command("ports")
@click.argument("target")
@click.option("-p", "--ports", default=None)
@click.option("--workers", default=200)
@click.option("--timeout", default=1.5)
def cmd_ports(target: str, ports: str | None, workers: int, timeout: float) -> None:
    """Quick port scan only - no additional recon."""
    ip = resolve_target(target)
    if not ip:
        err(f"cannot resolve: {target}")
        sys.exit(1)
    cfg = DEFAULT_CONFIG
    cfg.scanner.max_workers = workers
    cfg.scanner.timeout = timeout
    port_list = parse_port_spec(ports) if ports else TOP_100_PORTS
    info(f"{target} ({ip}) - scanning {len(port_list)} ports")
    port_scanner.run_scan(ip, target, port_list, cfg.scanner)


@main.command("dns")
@click.argument("domain")
@click.option("-w", "--wordlist", default=None, type=click.Path(exists=True))
def cmd_dns(domain: str, wordlist: str | None) -> None:
    """DNS enumeration only."""
    cfg = DEFAULT_CONFIG.dns
    wl = Path(wordlist).read_text().splitlines() if wordlist else None
    asyncio.run(dns_module.enumerate_dns(domain, cfg, wl))


@main.command("osint")
@click.argument("target")
def cmd_osint(target: str) -> None:
    """OSINT only - WHOIS, cert transparency, ASN."""
    ip = resolve_target(target)
    if not ip:
        err(f"cannot resolve: {target}")
        sys.exit(1)
    cfg = DEFAULT_CONFIG.osint
    asyncio.run(osint_module.gather_osint(target, ip, is_valid_domain(target), cfg))
