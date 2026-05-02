<div align="center">

```
 ███████╗██╗██████╗  ██████╗ ██╗      ██████╗ ███╗   ██╗
 ██╔════╝██║██╔══██╗██╔═══██╗██║     ██╔═══██╗████╗  ██║
 █████╗  ██║██║  ██║██║   ██║██║     ██║   ██║██╔██╗ ██║
 ██╔══╝  ██║██║  ██║██║   ██║██║     ██║   ██║██║╚██╗██║
 ███████╗██║██████╔╝╚██████╔╝███████╗╚██████╔╝██║ ╚████║
 ╚══════╝╚═╝╚═════╝  ╚═════╝ ╚══════╝ ╚═════╝ ╚═╝  ╚═══╝
```

**attack surface intelligence framework**

[![Python](https://img.shields.io/badge/python-3.11+-1E1432?style=for-the-badge&logo=python&logoColor=C0A0E8)](https://python.org)
[![Arch Linux](https://img.shields.io/badge/arch_linux-only-1E1432?style=for-the-badge&logo=archlinux&logoColor=C0A0E8)](https://archlinux.org)
[![License](https://img.shields.io/badge/license-MIT-1E1432?style=for-the-badge&logoColor=C0A0E8)](LICENSE)
[![NuRichter](https://img.shields.io/badge/NuRichter-workspace-1E1432?style=for-the-badge&logoColor=C0A0E8)](https://nurichter-workspace.vercel.app)

*I break into systems to understand them.*

</div>

---

## `$` what is this

**eidolon** /ˈaɪdəlɒn/ - a phantom; a ghost of something real.

It maps attack surfaces. Async Python core, modular by design, dark HTML reports that don't make your eyes bleed at 2 AM. No bloat. No unnecessary dependencies. Does one thing and does it properly.

Scans ports, grabs banners, fingerprints HTTP stacks, enumerates DNS, pulls OSINT, and correlates known CVEs against whatever it finds. Dumps everything into JSON and a dark-theme HTML report.

---

## `$` modules

```
PORT SCAN      async TCP, 200 concurrent workers, configurable timeout
BANNER GRAB    TLS-aware, 10 service fingerprint signatures
HTTP           tech stack detection, security header audit (7 headers)
DNS            A / MX / NS / TXT / SOA, zone transfer attempt, subdomain brute
OSINT          WHOIS + crt.sh certificate transparency + ASN/ISP lookup
CVE            local signature correlation (9 rules, CRITICAL to MEDIUM)
REPORT         JSON + dark-theme Jinja2 HTML
```

---

## `$` install

Arch Linux only. No Windows. No Debian. No apologies.

```bash
sudo pacman -S python python-pip nmap whois bind-tools

git clone https://github.com/NuRichter/eidolon
cd eidolon
make install
```

Or with Docker (still Arch under the hood):

```bash
make docker-build
make docker-run ARGS="scan example.com"
```

---

## `$` usage

```bash
# full scan, all modules
eidolon scan example.com

# with subdomain brute
eidolon scan example.com -w wordlists/subdomains-100.txt

# custom port range, faster timeout
eidolon scan 192.168.1.1 -p 1-1024 --workers 500 --timeout 1.0

# port scan only, no recon
eidolon ports example.com -p 80,443,8080-8090

# dns enumeration only
eidolon dns example.com -w wordlists/subdomains-100.txt

# osint only (WHOIS + certs + ASN)
eidolon osint example.com

# skip specific modules
eidolon scan target.com --no-osint --no-dns --no-vuln

# report format control
eidolon scan target.com --json-only -o ./output
eidolon scan target.com --html-only -o ./output
```

Reports go to `./reports/` as `eidolon_<target>_<timestamp>.{json,html}`.

---

## `$` structure

```
eidolon/
├── eidolon/
│   ├── cli.py                  click CLI, 4 subcommands
│   ├── config/
│   │   └── settings.py         pydantic v2 config models
│   ├── core/
│   │   ├── scanner.py          async TCP port scanner
│   │   ├── banner.py           banner grab + TLS fingerprint
│   │   └── utils.py            validators, rich console, helpers
│   ├── modules/
│   │   ├── dns.py              DNS enum + zone transfer + subdomain brute
│   │   ├── http.py             HTTP fingerprint + security header audit
│   │   ├── osint.py            WHOIS + crt.sh + ASN via ipinfo.io
│   │   └── vuln.py             local CVE signature matching
│   └── reporting/
│       ├── json_report.py
│       └── html_report.py      dark-theme Jinja2 HTML
├── wordlists/
│   └── subdomains-100.txt      100 common subdomain prefixes
├── tests/
│   ├── test_scanner.py
│   └── test_utils.py
├── Makefile
├── Dockerfile                  FROM archlinux:latest
└── pyproject.toml
```

---

## `$` dev

```bash
make dev      # install with dev deps (ruff + pytest)
make test     # run tests
make lint     # ruff check
make format   # ruff format
make clean    # remove build artifacts
```

---

## `$` notes

- scan only targets you own or have written permission to test
- zone transfer results and cert SANs can expose internal infrastructure fast, be careful with what you share
- CVE matching is signature-based against banner text, not a full vulnerability scanner
- no Shodan integration by default; add your key to `OsintConfig.shodan_key` if you want it

---

<div align="center">

*NuRichter Workspace · EST. 2020 · Richterize The Infinity ∞*

[nurichter-workspace.vercel.app](https://nurichter-workspace.vercel.app)

</div>
