from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

from jinja2 import Environment, BaseLoader

from eidolon.core.utils import ok

TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Eidolon Report - {{ target }}</title>
<style>
  :root {
    --bg: #0d1117; --bg2: #161b22; --bg3: #21262d;
    --border: #30363d; --text: #c9d1d9; --dim: #8b949e;
    --red: #f85149; --orange: #d29922; --green: #3fb950;
    --blue: #58a6ff; --purple: #bc8cff; --cyan: #39d353;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: 'JetBrains Mono', 'Fira Code', monospace; font-size: 13px; }
  header { background: var(--bg2); border-bottom: 1px solid var(--border); padding: 24px 32px; }
  header h1 { font-size: 20px; color: var(--blue); letter-spacing: 2px; }
  header .meta { color: var(--dim); margin-top: 8px; font-size: 11px; }
  .container { max-width: 1100px; margin: 0 auto; padding: 32px; }
  section { margin-bottom: 32px; }
  h2 { color: var(--cyan); font-size: 14px; letter-spacing: 1px; border-bottom: 1px solid var(--border); padding-bottom: 8px; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; }
  th { background: var(--bg3); color: var(--dim); text-align: left; padding: 8px 12px; font-size: 11px; text-transform: uppercase; }
  td { padding: 8px 12px; border-bottom: 1px solid var(--border); }
  tr:hover td { background: var(--bg2); }
  .tag { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 10px; font-weight: bold; }
  .critical { background: #3d0000; color: var(--red); }
  .high { background: #2d1a00; color: var(--orange); }
  .medium { background: #2d2200; color: #e3b341; }
  .info { background: var(--bg3); color: var(--dim); }
  .open { color: var(--green); }
  .url { color: var(--blue); }
  code { background: var(--bg3); padding: 2px 6px; border-radius: 3px; font-size: 12px; color: var(--purple); }
  footer { text-align: center; color: var(--dim); padding: 32px; font-size: 11px; border-top: 1px solid var(--border); margin-top: 48px; }
</style>
</head>
<body>
<header>
  <h1>EIDOLON // ATTACK SURFACE REPORT</h1>
  <div class="meta">
    Target: <strong style="color: var(--text)">{{ target }}</strong> &nbsp;|&nbsp;
    IP: <strong>{{ ip }}</strong> &nbsp;|&nbsp;
    Generated: {{ generated }}
  </div>
</header>
<div class="container">

{% if scan %}
<section>
  <h2>// PORT SCAN</h2>
  <table>
    <thead><tr><th>Port</th><th>Service</th><th>Banner</th></tr></thead>
    <tbody>
    {% for p in scan.open_ports %}
    <tr>
      <td><span class="open">{{ p.port }}/tcp</span></td>
      <td>{{ p.service }}</td>
      <td><code>{{ p.banner[:80] if p.banner else '-' }}</code></td>
    </tr>
    {% else %}
    <tr><td colspan="3" style="color:var(--dim)">no open ports</td></tr>
    {% endfor %}
    </tbody>
  </table>
</section>
{% endif %}

{% if vulns and vulns.matches %}
<section>
  <h2>// VULNERABILITY MATCHES</h2>
  <table>
    <thead><tr><th>Severity</th><th>CVE</th><th>Port</th><th>Description</th></tr></thead>
    <tbody>
    {% for v in vulns.matches %}
    <tr>
      <td><span class="tag {{ v.severity|lower }}">{{ v.severity }}</span></td>
      <td><code>{{ v.cve }}</code></td>
      <td>{{ v.port }}/{{ v.service }}</td>
      <td>{{ v.description }}</td>
    </tr>
    {% endfor %}
    </tbody>
  </table>
</section>
{% endif %}

{% if http %}
<section>
  <h2>// HTTP FINGERPRINT</h2>
  {% for r in http %}
  <table style="margin-bottom: 16px">
    <thead><tr><th colspan="2"><span class="url">{{ r.url }}</span>  [{{ r.status_code }}]</th></tr></thead>
    <tbody>
      <tr><td>Title</td><td>{{ r.title or '-' }}</td></tr>
      <tr><td>Server</td><td><code>{{ r.server or '-' }}</code></td></tr>
      <tr><td>Technologies</td><td>{{ r.technologies | join(', ') or '-' }}</td></tr>
      <tr><td>Missing Security Headers</td><td style="color: var(--orange)">{{ r.missing_headers | join(', ') or 'none' }}</td></tr>
    </tbody>
  </table>
  {% endfor %}
</section>
{% endif %}

{% if dns %}
<section>
  <h2>// DNS RECORDS</h2>
  <table>
    <thead><tr><th>Type</th><th>Value</th></tr></thead>
    <tbody>
    {% for r in dns.records %}
    <tr><td><code>{{ r.rtype }}</code></td><td>{{ r.value }}</td></tr>
    {% else %}
    <tr><td colspan="2" style="color:var(--dim)">no records</td></tr>
    {% endfor %}
    </tbody>
  </table>
  {% if dns.subdomains %}
  <div style="margin-top: 16px">
    <strong style="color: var(--cyan)">Discovered Subdomains</strong>
    <ul style="margin-top: 8px; list-style: none">
    {% for s in dns.subdomains %}<li style="color: var(--green)">{{ s }}</li>{% endfor %}
    </ul>
  </div>
  {% endif %}
  {% if dns.zone_transfer %}
  <div style="margin-top: 16px; color: var(--red)">
    <strong>Zone Transfer SUCCEEDED - {{ dns.zone_transfer | length }} records leaked</strong>
  </div>
  {% endif %}
</section>
{% endif %}

{% if osint %}
<section>
  <h2>// OSINT</h2>
  {% if osint.whois %}
  <table>
    <tr><td>Registrar</td><td>{{ osint.whois.registrar or '-' }}</td></tr>
    <tr><td>Org</td><td>{{ osint.whois.org or '-' }}</td></tr>
    <tr><td>Created</td><td>{{ osint.whois.creation_date or '-' }}</td></tr>
    <tr><td>Expires</td><td>{{ osint.whois.expiry_date or '-' }}</td></tr>
    <tr><td>Name Servers</td><td>{{ osint.whois.name_servers | join(', ') or '-' }}</td></tr>
    <tr><td>Emails</td><td>{{ osint.whois.emails | join(', ') or '-' }}</td></tr>
  </table>
  {% endif %}
  {% if osint.asn %}
  <p style="margin-top: 12px">ASN/ISP: <code>{{ osint.asn }}</code></p>
  {% endif %}
  {% if osint.certs %}
  <p style="margin-top: 12px; color: var(--dim)">
    {{ osint.certs | length }} certificate entries found via crt.sh
    ({{ osint.certs | map(attribute='sans') | sum(start=[]) | unique | list | length }} unique SANs)
  </p>
  {% endif %}
</section>
{% endif %}

</div>
<footer>eidolon v1.0.0 - NuRichter - for authorized testing only</footer>
</body>
</html>"""


def write_html(
    target: str,
    ip: str,
    data: dict[str, Any],
    output_dir: str = "reports",
) -> str:
    os.makedirs(output_dir, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe = target.replace(".", "_").replace("/", "_")
    path = os.path.join(output_dir, f"eidolon_{safe}_{ts}.html")

    env = Environment(loader=BaseLoader())
    tmpl = env.from_string(TEMPLATE)
    html = tmpl.render(
        target=target,
        ip=ip,
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        **data,
    )

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)

    ok(f"HTML report -> {path}")
    return path
