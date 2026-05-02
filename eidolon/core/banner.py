from __future__ import annotations

import asyncio
import re
import ssl
from dataclasses import dataclass

from eidolon.core.utils import dim


HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
SSL_PORTS = {443, 8443, 993, 995, 465, 636, 8883}

FINGERPRINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"SSH-(\S+)", re.I),                "SSH"),
    (re.compile(r"220.*FTP|vsftpd|ProFTPD", re.I),  "FTP"),
    (re.compile(r"220.*SMTP|Postfix|Sendmail", re.I),"SMTP"),
    (re.compile(r"HTTP/1\.[01]|HTTP/2", re.I),      "HTTP"),
    (re.compile(r"\+OK|POP3", re.I),                "POP3"),
    (re.compile(r"\* OK|IMAP", re.I),               "IMAP"),
    (re.compile(r"Redis|WRONGTYPE", re.I),          "Redis"),
    (re.compile(r"mongod|MongoDB"),                  "MongoDB"),
    (re.compile(r"\xff\xfd|\xff\xfb"),               "Telnet"),
    (re.compile(r"220.*MySQL|MariaDB", re.I),       "MySQL"),
]


@dataclass
class BannerResult:
    port: int
    banner: str
    fingerprint: str
    tls: bool = False
    cert_cn: str = ""


def _fingerprint(data: str) -> str:
    for pattern, label in FINGERPRINTS:
        if pattern.search(data):
            return label
    return "unknown"


async def _grab(
    host: str,
    port: int,
    timeout: float,
    use_tls: bool,
) -> BannerResult:
    ctx = ssl.create_default_context() if use_tls else None
    if ctx:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        conn = asyncio.open_connection(host, port, ssl=ctx)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)

        cert_cn = ""
        if use_tls:
            try:
                transport = writer.transport
                ssl_obj = transport.get_extra_info("ssl_object")
                cert = ssl_obj.getpeercert(binary_form=False) if ssl_obj else None
                if cert:
                    for entry in cert.get("subject", []):
                        for k, v in entry:
                            if k == "commonName":
                                cert_cn = v
            except Exception:
                pass

        raw = b""
        try:
            raw = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        except asyncio.TimeoutError:
            probe = HTTP_PROBE.replace(b"{host}", host.encode())
            writer.write(probe)
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(2048), timeout=timeout)

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        decoded = raw.decode("utf-8", errors="replace").strip()[:256]
        fp = _fingerprint(decoded)
        dim(f"  banner [{port}]: {decoded[:80]!r}")
        return BannerResult(
            port=port,
            banner=decoded,
            fingerprint=fp,
            tls=use_tls,
            cert_cn=cert_cn,
        )

    except Exception as exc:
        return BannerResult(port=port, banner="", fingerprint="error", tls=use_tls)


async def grab_banners(
    host: str,
    open_ports: list[int],
    timeout: float = 3.0,
) -> list[BannerResult]:
    tasks = [
        _grab(host, p, timeout, p in SSL_PORTS)
        for p in open_ports
    ]
    return await asyncio.gather(*tasks)
