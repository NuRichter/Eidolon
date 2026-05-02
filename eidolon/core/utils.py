from __future__ import annotations

import ipaddress
import re
import socket
import time
from functools import wraps
from typing import Any

from rich.console import Console
from rich.theme import Theme

THEME = Theme({
    "info":    "bold cyan",
    "success": "bold green",
    "warn":    "bold yellow",
    "error":   "bold red",
    "dim":     "dim white",
    "port":    "bold magenta",
    "banner":  "italic green",
    "header":  "bold white on dark_blue",
})

console = Console(theme=THEME)


def info(msg: str) -> None:
    console.print(f"[info][[*]][/info] {msg}")


def ok(msg: str) -> None:
    console.print(f"[success][[+]][/success] {msg}")


def warn(msg: str) -> None:
    console.print(f"[warn][[-]][/warn] {msg}")


def err(msg: str) -> None:
    console.print(f"[error][[!]][/error] {msg}")


def dim(msg: str) -> None:
    console.print(f"[dim]{msg}[/dim]")


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_valid_domain(value: str) -> bool:
    pattern = re.compile(
        r"^(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
        r"\.)+[a-zA-Z]{2,}$"
    )
    return bool(pattern.match(value))


def resolve_target(target: str) -> str | None:
    if is_valid_ip(target):
        return target
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def parse_port_spec(spec: str) -> list[int]:
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.extend(range(int(lo), int(hi) + 1))
        else:
            ports.append(int(part))
    return sorted(set(p for p in ports if 1 <= p <= 65535))


def timeit(fn: Any) -> Any:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        t0 = time.perf_counter()
        result = fn(*args, **kwargs)
        elapsed = time.perf_counter() - t0
        dim(f"  finished in {elapsed:.2f}s")
        return result
    return wrapper


def chunk(lst: list[Any], size: int) -> list[list[Any]]:
    return [lst[i:i + size] for i in range(0, len(lst), size)]


def sanitize_filename(s: str) -> str:
    return re.sub(r"[^\w\-.]", "_", s)
