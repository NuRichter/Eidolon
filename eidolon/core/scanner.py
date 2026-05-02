from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from eidolon.config.settings import SERVICE_MAP, ScannerConfig
from eidolon.core.utils import ok, warn


@dataclass
class PortResult:
    port: int
    open: bool
    service: str = ""
    banner: str = ""
    error: str = ""


@dataclass
class ScanResult:
    target: str
    ip: str
    ports: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.open]


async def _probe_port(
    ip: str,
    port: int,
    timeout: float,
    sem: asyncio.Semaphore,
) -> PortResult:
    async with sem:
        try:
            conn = asyncio.open_connection(ip, port)
            _, writer = await asyncio.wait_for(conn, timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return PortResult(
                port=port,
                open=True,
                service=SERVICE_MAP.get(port, "unknown"),
            )
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return PortResult(port=port, open=False)


async def scan(
    ip: str,
    target: str,
    ports: list[int],
    cfg: ScannerConfig,
) -> ScanResult:
    sem = asyncio.Semaphore(cfg.max_workers)
    tasks = [_probe_port(ip, p, cfg.timeout, sem) for p in ports]
    results: list[PortResult] = await asyncio.gather(*tasks)
    result = ScanResult(target=target, ip=ip, ports=results)
    for pr in result.open_ports:
        ok(f"[port]{pr.port}/tcp[/port]  open  {pr.service}")
    if not result.open_ports:
        warn("no open ports found in the given range")
    return result


def run_scan(
    ip: str,
    target: str,
    ports: list[int],
    cfg: ScannerConfig,
) -> ScanResult:
    return asyncio.run(scan(ip, target, ports, cfg))
