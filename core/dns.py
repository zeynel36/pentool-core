from __future__ import annotations

import concurrent.futures
import socket
import subprocess
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from core.cancellation import CancellationToken

try:
    import dns.query
    import dns.resolver
    import dns.reversename
    import dns.zone
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR", "SRV", "CAA"]

SUBDOMAINS = [
    # Genel
    "www", "www2", "www3", "mail", "mail2", "email", "webmail", "smtp", "pop", "pop3", "imap",
    "ftp", "sftp", "ssh", "dns", "dns1", "dns2", "ns", "ns1", "ns2", "ns3",
    # Uzak erişim
    "vpn", "vpn1", "vpn2", "remote", "rdp", "citrix", "gateway", "gw", "proxy",
    "sslvpn", "owa", "exchange", "autodiscover",
    # API ve geliştirme
    "api", "api2", "api3", "rest", "graphql", "ws", "wss", "socket",
    "dev", "dev2", "development", "staging", "stage", "stg", "uat",
    "test", "test2", "testing", "qa", "sandbox", "demo", "preview",
    "beta", "alpha", "canary", "nightly", "release",
    # Yönetim
    "admin", "administrator", "panel", "cp", "cpanel", "whm",
    "webmin", "plesk", "dashboard", "manage", "management",
    "portal", "console", "control", "cms", "backend",
    # Uygulama
    "app", "app2", "apps", "m", "mobile", "ios", "android",
    "web", "webapp", "client", "frontend",
    # İçerik ve medya
    "cdn", "cdn1", "cdn2", "static", "assets", "media", "images", "img",
    "files", "download", "downloads", "upload", "uploads", "storage",
    "docs", "doc", "documentation", "wiki", "kb", "knowledge",
    # E-ticaret ve pazarlama
    "shop", "store", "ecommerce", "cart", "pay", "payment", "billing",
    "blog", "news", "press", "forum", "community",
    # Altyapı
    "db", "database", "mysql", "postgres", "redis", "mongo", "elastic",
    "cache", "memcached", "queue", "rabbit", "kafka",
    "jenkins", "ci", "cd", "build", "deploy", "git", "gitlab", "bitbucket",
    "docker", "k8s", "kubernetes", "registry", "harbor",
    "monitoring", "monitor", "grafana", "prometheus", "kibana", "elk",
    "nagios", "zabbix", "cacti", "splunk", "sentry", "datadog",
    "log", "logs", "syslog", "logstash",
    # Güvenlik
    "sso", "auth", "login", "signup", "register", "oauth", "id", "identity",
    "secure", "security", "waf", "firewall",
    # Destek
    "support", "help", "helpdesk", "ticket", "jira", "confluence",
    "slack", "chat", "meet", "zoom", "teams",
    # Ağ
    "intranet", "internal", "corp", "corporate", "office",
    "lan", "local", "private", "mgmt", "switch", "router",
    "backup", "bak", "dr", "disaster", "failover",
    # Ek yaygın
    "mx", "relay", "smtp2", "mailgw", "antispam",
    "crm", "erp", "sap", "hr", "finance",
    "analytics", "track", "pixel", "ads", "ad",
    "status", "health", "uptime", "heartbeat",
    "old", "legacy", "archive", "temp", "tmp",
    "origin", "lb", "loadbalancer", "haproxy", "nginx",
    "node1", "node2", "server1", "server2", "web1", "web2",
]


@dataclass
class DNSRecord:
    record_type: str
    value: str
    ttl: int = 0


@dataclass
class ZoneTransferResult:
    nameserver: str
    success: bool = False
    records: list[DNSRecord] = field(default_factory=list)
    error: str = ""


@dataclass
class DNSResult:
    domain: str
    records: list[DNSRecord] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    whois_info: str = ""
    zone_transfers: list[ZoneTransferResult] = field(default_factory=list)
    duration_s: float = 0.0
    error: str = ""


def _query_dnspython(domain: str, rtype: str) -> list[DNSRecord]:
    records = []
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 5
        answers = resolver.resolve(domain, rtype)
        for rdata in answers:
            records.append(DNSRecord(
                record_type=rtype,
                value=str(rdata),
                ttl=answers.rrset.ttl
            ))
    except Exception:
        pass
    return records


def _query_socket(domain: str) -> list[DNSRecord]:
    records = []
    try:
        ip = socket.gethostbyname(domain)
        records.append(DNSRecord(record_type="A", value=ip))
    except Exception:
        pass
    return records


def _check_subdomain(domain: str, sub: str) -> str | None:
    fqdn = f"{sub}.{domain}"
    try:
        socket.gethostbyname(fqdn)
        return fqdn
    except Exception:
        return None


def _get_whois(domain: str) -> str:
    try:
        result = subprocess.run(
            ["whois", domain], capture_output=True, text=True, timeout=10
        )
        return result.stdout[:2000]
    except Exception:
        return "(whois komutu mevcut değil veya zaman aşımı)"


def _try_zone_transfer(domain: str, nameserver: str) -> ZoneTransferResult:
    result = ZoneTransferResult(nameserver=nameserver)
    try:
        ns_ip = socket.gethostbyname(nameserver)
        z = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=10))
        result.success = True
        for name, node in z.nodes.items():
            for rdataset in node.rdatasets:
                for rdata in rdataset:
                    result.records.append(DNSRecord(
                        record_type=dns.rdatatype.to_text(rdataset.rdtype),
                        value=f"{name}.{domain} → {rdata}",
                        ttl=rdataset.ttl
                    ))
    except dns.query.TransferError:
        result.error = "Transfer reddedildi"
    except dns.exception.FormError:
        result.error = "Geçersiz yanıt formatı"
    except Exception as e:
        result.error = str(e)[:100]
    return result


def _get_nameservers(domain: str) -> list[str]:
    try:
        resolver = dns.resolver.Resolver()
        answers = resolver.resolve(domain, "NS")
        return [str(rdata).rstrip(".") for rdata in answers]
    except Exception:
        return []


def lookup_dns(
    domain: str,
    record_types: list[str] | None = None,
    enumerate_subdomains: bool = True,
    fetch_whois: bool = True,
    try_zone_transfer: bool = True,
    custom_subdomains: list[str] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> DNSResult:
    import time

    from core.cancellation import CancellationToken as _CT
    token = cancel_token or _CT()

    result = DNSResult(domain=domain)
    t_start = time.perf_counter()

    from core.authorization import authorize_scan
    ok, msg = authorize_scan("dns_lookup", domain)
    if not ok:
        result.error = msg
        return result

    rtypes = record_types or RECORD_TYPES

    if HAS_DNSPYTHON:
        for rtype in rtypes:
            if token.is_cancelled:
                break
            if progress_cb:
                progress_cb(f"{rtype} kayıtları sorgulanıyor...")
            result.records.extend(_query_dnspython(domain, rtype))
    else:
        if progress_cb:
            progress_cb("A kaydı sorgulanıyor (dnspython yok)...")
        result.records.extend(_query_socket(domain))

    if try_zone_transfer and HAS_DNSPYTHON and not token.is_cancelled:
        if progress_cb:
            progress_cb("Zone transfer testi yapılıyor...")
        nameservers = _get_nameservers(domain)
        for ns in nameservers:
            if token.is_cancelled:
                break
            if progress_cb:
                progress_cb(f"Zone transfer deneniyor: {ns}")
            zt_result = _try_zone_transfer(domain, ns)
            result.zone_transfers.append(zt_result)
            if zt_result.success and progress_cb:
                progress_cb(f"ZONE TRANSFER BAŞARILI: {ns} — {len(zt_result.records)} kayıt!")

    if enumerate_subdomains and not token.is_cancelled:
        subs_to_check = custom_subdomains or SUBDOMAINS
        if progress_cb:
            progress_cb(f"Alt alan adı taraması ({len(subs_to_check)} deneme)...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            futs = {pool.submit(_check_subdomain, domain, s): s for s in subs_to_check}
            for fut in concurrent.futures.as_completed(futs):
                if token.is_cancelled:
                    break
                found = fut.result()
                if found:
                    result.subdomains.append(found)
                    if progress_cb:
                        progress_cb(f"Alt alan bulundu: {found}")
        result.subdomains.sort()

    if fetch_whois and not token.is_cancelled:
        if progress_cb:
            progress_cb("Whois bilgisi alınıyor...")
        result.whois_info = _get_whois(domain)

    result.duration_s = round(time.perf_counter() - t_start, 2)
    if progress_cb:
        progress_cb(f"DNS taraması tamamlandı — {len(result.records)} kayıt, "
                    f"{len(result.subdomains)} alt alan bulundu")
    return result
