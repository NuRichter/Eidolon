from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx

from eidolon.config.settings import HttpConfig
from eidolon.core.utils import ok, warn, dim


TECH_PATTERNS: list[tuple[str, str, str]] = [
    # (header/body, pattern, label)
    ("server",       r"nginx",            "Nginx"),
    ("server",       r"apache",           "Apache"),
    ("server",       r"iis",              "IIS"),
    ("server",       r"caddy",            "Caddy"),
    ("server",       r"openresty",        "OpenResty"),
    ("x-powered-by", r"php",             "PHP"),
    ("x-powered-by", r"asp\.net",        "ASP.NET"),
    ("x-powered-by", r"express",         "Express.js"),
    ("set-cookie",   r"laravel_session", "Laravel"),
    ("set-cookie",   r"django",          "Django"),
    ("set-cookie",   r"wp-settings",     "WordPress"),
    ("body",         r"wp-content",      "WordPress"),
    ("body",         r"react",           "React"),
    ("body",         r"__NEXT_DATA__",   "Next.js"),
    ("body",         r"nuxt",            "Nuxt.js"),
    ("body",         r"grafana",         "Grafana"),
    ("body",         r"kibana",          "Kibana"),
    ("body",         r"phpmyadmin",      "phpMyAdmin"),
    ("body",         r"jenkins",         "Jenkins"),
]

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "x-xss-protection",
]


@dataclass
class HttpResult:
    url: str
    status_code: int = 0
    title: str = ""
    server: str = ""
    technologies: list[str] = field(default_factory=list)
    missing_headers: list[str] = field(default_factory=list)
    present_headers: dict[str, str] = field(default_factory=dict)
    redirect_chain: list[str] = field(default_factory=list)
    error: str = ""


def _extract_title(html: str) -> str:
    m = re.search(r"<title[^>]*>([^<]{1,128})</title>", html, re.I)
    return m.group(1).strip() if m else ""


def _detect_tech(headers: dict[str, str], body: str) -> list[str]:
    found: list[str] = []
    body_lower = body[:8192].lower()
    for header_key, pattern, label in TECH_PATTERNS:
        if header_key == "body":
            if re.search(pattern, body_lower, re.I) and label not in found:
                found.append(label)
        else:
            val = headers.get(header_key, "")
            if val and re.search(pattern, val, re.I) and label not in found:
                found.append(label)
    return found


def _check_security(headers: dict[str, str]) -> tuple[list[str], dict[str, str]]:
    missing = [h for h in SECURITY_HEADERS if h not in headers]
    present = {h: headers[h] for h in SECURITY_HEADERS if h in headers}
    return missing, present


async def probe_http(
    host: str,
    port: int,
    cfg: HttpConfig,
) -> list[HttpResult]:
    results: list[HttpResult] = []
    schemes = ["https", "http"] if port in (443, 8443) else ["http", "https"]

    async with httpx.AsyncClient(
        timeout=cfg.timeout,
        follow_redirects=cfg.follow_redirects,
        max_redirects=cfg.max_redirects,
        headers={"User-Agent": cfg.user_agent},
        verify=cfg.verify_ssl,
    ) as client:
        for scheme in schemes:
            url = f"{scheme}://{host}:{port}/"
            result = HttpResult(url=url)
            try:
                resp = await client.get(url)
                result.status_code = resp.status_code
                headers_lower = {k.lower(): v for k, v in resp.headers.items()}
                result.server = headers_lower.get("server", "")
                body = resp.text

                result.title = _extract_title(body)
                result.technologies = _detect_tech(headers_lower, body)
                result.missing_headers, result.present_headers = _check_security(headers_lower)
                result.redirect_chain = [str(r.url) for r in resp.history]

                ok(f"{resp.status_code}  {url}  [{result.title[:50]}]")
                if result.technologies:
                    dim(f"  tech: {', '.join(result.technologies)}")
                if result.missing_headers:
                    warn(f"  missing sec headers: {', '.join(result.missing_headers)}")
                results.append(result)
                break

            except httpx.RequestError as exc:
                result.error = str(exc)
                continue

    return results
