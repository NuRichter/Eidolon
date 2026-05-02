from __future__ import annotations

from pydantic import BaseModel, Field


class ScannerConfig(BaseModel):
    timeout: float = Field(default=2.0, ge=0.1, le=30.0)
    max_workers: int = Field(default=200, ge=1, le=1000)
    retries: int = Field(default=1, ge=0, le=5)
    banner_timeout: float = Field(default=3.0)


class HttpConfig(BaseModel):
    timeout: float = Field(default=8.0)
    follow_redirects: bool = True
    max_redirects: int = 5
    user_agent: str = "Mozilla/5.0 (compatible; Eidolon/1.0; +https://github.com/NuRichter/eidolon)"
    verify_ssl: bool = False


class DnsConfig(BaseModel):
    resolvers: list[str] = Field(default=["8.8.8.8", "1.1.1.1", "9.9.9.9"])
    timeout: float = 3.0
    retry: int = 2
    zone_transfer_timeout: float = 5.0


class OsintConfig(BaseModel):
    crtsh_url: str = "https://crt.sh/?q={domain}&output=json"
    shodan_key: str | None = None


class ReportConfig(BaseModel):
    output_dir: str = "reports"
    html_template: str = "default"


class Config(BaseModel):
    scanner: ScannerConfig = ScannerConfig()
    http: HttpConfig = HttpConfig()
    dns: DnsConfig = DnsConfig()
    osint: OsintConfig = OsintConfig()
    report: ReportConfig = ReportConfig()


DEFAULT_CONFIG = Config()

TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5900, 8080, 8443, 8888, 27017, 5432, 6379, 11211,
    2181, 9200, 9300, 5601, 4444, 4899, 5000, 5001, 5555, 6000, 7001,
    8000, 8001, 8008, 8009, 8010, 8089, 8090, 8099, 8180, 8181, 8282,
    8383, 8484, 8585, 8686, 8787, 8888, 8989, 9000, 9001, 9080, 9090,
    9091, 9100, 9200, 9443, 9999, 10000, 10001, 10080, 10443, 49152,
]

SERVICE_MAP: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
    11211: "Memcached", 5601: "Kibana",
}
