from __future__ import annotations

import asyncio

import pytest

from eidolon.config.settings import ScannerConfig
from eidolon.core.scanner import PortResult, ScanResult, scan


@pytest.mark.asyncio
async def test_scan_localhost_closed():
    cfg = ScannerConfig(timeout=0.5, max_workers=10)
    result = await scan("127.0.0.1", "127.0.0.1", [19, 18, 17], cfg)
    assert isinstance(result, ScanResult)
    assert all(not p.open for p in result.ports)


def test_port_result_defaults():
    pr = PortResult(port=80, open=True)
    assert pr.service == ""
    assert pr.banner == ""


def test_scan_result_open_ports():
    r = ScanResult(
        target="example.com",
        ip="1.2.3.4",
        ports=[
            PortResult(port=80, open=True, service="HTTP"),
            PortResult(port=443, open=True, service="HTTPS"),
            PortResult(port=22, open=False),
        ],
    )
    assert len(r.open_ports) == 2
    assert r.open_ports[0].port == 80
