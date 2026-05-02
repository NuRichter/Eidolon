from __future__ import annotations

import pytest

from eidolon.core.utils import (
    is_valid_domain,
    is_valid_ip,
    parse_port_spec,
    sanitize_filename,
    chunk,
)


@pytest.mark.parametrize("ip,expected", [
    ("192.168.1.1", True),
    ("10.0.0.1", True),
    ("::1", True),
    ("2001:db8::1", True),
    ("999.1.1.1", False),
    ("not-an-ip", False),
    ("", False),
])
def test_is_valid_ip(ip, expected):
    assert is_valid_ip(ip) == expected


@pytest.mark.parametrize("domain,expected", [
    ("example.com", True),
    ("sub.example.com", True),
    ("a.b.c.co.uk", True),
    ("localhost", False),
    ("192.168.1.1", False),
    ("", False),
    ("-bad.com", False),
])
def test_is_valid_domain(domain, expected):
    assert is_valid_domain(domain) == expected


def test_parse_port_spec_single():
    assert parse_port_spec("80") == [80]


def test_parse_port_spec_range():
    assert parse_port_spec("20-22") == [20, 21, 22]


def test_parse_port_spec_mixed():
    result = parse_port_spec("22,80,443,8080-8082")
    assert result == [22, 80, 443, 8080, 8081, 8082]


def test_parse_port_spec_dedup():
    assert parse_port_spec("80,80,80") == [80]


def test_sanitize_filename():
    assert sanitize_filename("example.com") == "example.com"
    assert "/" not in sanitize_filename("a/b")
    assert " " not in sanitize_filename("a b")


def test_chunk():
    lst = list(range(10))
    chunks = chunk(lst, 3)
    assert len(chunks) == 4
    assert chunks[0] == [0, 1, 2]
    assert chunks[-1] == [9]
