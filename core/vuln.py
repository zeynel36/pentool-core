import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

import requests
import urllib3

from core.authorization import authorize_scan
from core.cancellation import CancellationToken
from core.config import get_logger

log = get_logger("vuln")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass
class Vulnerability:
    title: str
    severity: str       # critical / high / medium / low / info
    description: str
    recommendation: str
    port: int = 0
    service: str = ""


@dataclass
class VulnResult:
    host: str
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    duration_s: float = 0.0
    error: str = ""
    cancelled: bool = False


# ──────────────────────────────────────────────────────────────────────────────
# Kontrol fonksiyonları
# ──────────────────────────────────────────────────────────────────────────────

def _check_telnet(ip: str) -> Vulnerability | None:
    try:
        with socket.create_connection((ip, 23), timeout=2):
            return Vulnerability(
                title="Telnet Açık",
                severity="critical",
                port=23, service="Telnet",
                description="Port 23 üzerinde Telnet servisi aktif. Kimlik doğrulama ve trafik şifrelenmemiş.",
                recommendation="Telnet'i devre dışı bırakın; SSH kullanın (port 22)."
            )
    except Exception:
        return None


def _check_ftp_anon(ip: str) -> Vulnerability | None:
    try:
        with socket.create_connection((ip, 21), timeout=2) as s:
            s.recv(256)
            s.send(b"USER anonymous\r\n")
            s.recv(256)
            s.send(b"PASS anonymous@\r\n")
            r2 = s.recv(256).decode(errors="ignore")
            if r2.startswith("230"):
                return Vulnerability(
                    title="FTP Anonim Giriş",
                    severity="high",
                    port=21, service="FTP",
                    description="FTP servisi anonim girişe izin veriyor.",
                    recommendation="FTP anonim erişimini kapatın veya SFTP kullanın."
                )
    except Exception:
        pass
    return None


def _check_ssl(host: str, port: int) -> list[Vulnerability]:
    findings = []
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                proto = tls.version()

                if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append(Vulnerability(
                        title=f"Zayıf TLS Protokolü ({proto})",
                        severity="high",
                        port=port, service="HTTPS",
                        description=f"Sunucu eski ve güvensiz {proto} destekliyor.",
                        recommendation="TLS 1.2 ve TLS 1.3 kullanın; eski protokolleri devre dışı bırakın."
                    ))

                if cert and "notAfter" in cert:
                    expire = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                    days_left = (expire - datetime.utcnow()).days
                    if days_left < 30:
                        sev = "critical" if days_left < 7 else "high" if days_left < 14 else "medium"
                        findings.append(Vulnerability(
                            title=f"SSL Sertifikası Yakında Sona Eriyor ({days_left} gün)",
                            severity=sev,
                            port=port, service="HTTPS",
                            description=f"SSL sertifikası {days_left} gün içinde sona eriyor.",
                            recommendation="SSL sertifikasını yenileyin."
                        ))
    except ssl.SSLError:
        findings.append(Vulnerability(
            title="SSL/TLS Yapılandırma Hatası",
            severity="medium",
            port=port, service="HTTPS",
            description="SSL el sıkışması başarısız oldu; yanlış yapılandırma olabilir.",
            recommendation="SSL sertifikasını ve sunucu yapılandırmasını kontrol edin."
        ))
    except Exception:
        pass
    return findings


def _check_http_headers(host: str, port: int = 80, https: bool = False) -> list[Vulnerability]:
    findings = []
    scheme = "https" if https else "http"
    try:
        r = requests.get(f"{scheme}://{host}:{port}", timeout=4, verify=False, allow_redirects=True)
        headers = {k.lower(): v for k, v in r.headers.items()}

        missing = {
            "x-frame-options": ("Clickjacking Koruması Eksik (X-Frame-Options)", "medium",
                                "X-Frame-Options başlığı sitenizdeki iframe saldırılarına karşı koruma sağlar.",
                                "X-Frame-Options: DENY veya SAMEORIGIN ekleyin."),
            "x-content-type-options": ("MIME Sniffing Koruması Eksik", "low",
                                        "X-Content-Type-Options eksik.",
                                        "X-Content-Type-Options: nosniff ekleyin."),
            "strict-transport-security": ("HSTS Başlığı Eksik", "medium",
                                           "HTTPS zorunluluğu uygulanmıyor.",
                                           "Strict-Transport-Security başlığı ekleyin."),
            "content-security-policy": ("CSP Başlığı Eksik", "medium",
                                         "İçerik Güvenlik Politikası tanımlanmamış.",
                                         "Content-Security-Policy başlığı ekleyin."),
            "x-xss-protection": ("XSS Koruma Başlığı Eksik", "low",
                                   "X-XSS-Protection başlığı tanımlı değil.",
                                   "X-XSS-Protection: 1; mode=block ekleyin."),
            "referrer-policy": ("Referrer Policy Eksik", "low",
                                  "Referrer-Policy başlığı tanımlı değil. Kullanıcı gizliliği risk altında.",
                                  "Referrer-Policy: strict-origin-when-cross-origin ekleyin."),
            "permissions-policy": ("Permissions Policy Eksik", "low",
                                     "Permissions-Policy (eski adıyla Feature-Policy) başlığı eksik.",
                                     "Permissions-Policy başlığı ekleyin (kamera, mikrofon, geolocation kısıtlaması)."),
        }
        for h, (title, sev, desc, rec) in missing.items():
            if h not in headers:
                findings.append(Vulnerability(title=title, severity=sev, port=port,
                                               service="HTTP", description=desc, recommendation=rec))

        if "server" in headers:
            findings.append(Vulnerability(
                title="Sunucu Bilgisi Açıkta (Server Header)",
                severity="info",
                port=port, service="HTTP",
                description=f"Sunucu başlığı: {headers['server']}",
                recommendation="Server başlığını gizleyin veya özelleştirin."
            ))

        if "x-powered-by" in headers:
            findings.append(Vulnerability(
                title="X-Powered-By Bilgi Sızıntısı",
                severity="low",
                port=port, service="HTTP",
                description=f"X-Powered-By: {headers['x-powered-by']} — teknoloji bilgisi açıkta.",
                recommendation="X-Powered-By başlığını kaldırın."
            ))

        if "x-aspnet-version" in headers:
            findings.append(Vulnerability(
                title="ASP.NET Versiyon Sızıntısı",
                severity="low",
                port=port, service="HTTP",
                description=f"X-AspNet-Version: {headers['x-aspnet-version']}",
                recommendation="web.config'den X-AspNet-Version başlığını kaldırın."
            ))

        csp = headers.get("content-security-policy", "")
        if csp and "unsafe-inline" in csp:
            findings.append(Vulnerability(
                title="CSP unsafe-inline Kullanımı",
                severity="medium",
                port=port, service="HTTP",
                description="Content-Security-Policy 'unsafe-inline' içeriyor; XSS koruması zayıflıyor.",
                recommendation="CSP'den unsafe-inline kaldırıp nonce veya hash bazlı politikaya geçin."
            ))
        if csp and "unsafe-eval" in csp:
            findings.append(Vulnerability(
                title="CSP unsafe-eval Kullanımı",
                severity="medium",
                port=port, service="HTTP",
                description="Content-Security-Policy 'unsafe-eval' içeriyor; kod enjeksiyonu riski.",
                recommendation="CSP'den unsafe-eval kaldırın."
            ))

        cookies = r.headers.get("Set-Cookie", "")
        if cookies:
            cookie_lower = cookies.lower()
            if "secure" not in cookie_lower:
                findings.append(Vulnerability(
                    title="Cookie Secure Flag Eksik",
                    severity="medium",
                    port=port, service="HTTP",
                    description="Set-Cookie başlığında Secure flag yok; cookie HTTP üzerinden gönderilebilir.",
                    recommendation="Tüm cookie'lere Secure flag ekleyin."
                ))
            if "httponly" not in cookie_lower:
                findings.append(Vulnerability(
                    title="Cookie HttpOnly Flag Eksik",
                    severity="medium",
                    port=port, service="HTTP",
                    description="Set-Cookie başlığında HttpOnly flag yok; JavaScript ile cookie okunabilir.",
                    recommendation="Oturum cookie'lerine HttpOnly flag ekleyin."
                ))
            if "samesite" not in cookie_lower:
                findings.append(Vulnerability(
                    title="Cookie SameSite Flag Eksik",
                    severity="low",
                    port=port, service="HTTP",
                    description="Set-Cookie başlığında SameSite flag yok; CSRF riski.",
                    recommendation="Cookie'lere SameSite=Strict veya Lax ekleyin."
                ))

    except Exception:
        pass
    return findings


def _check_smb(ip: str) -> Vulnerability | None:
    try:
        with socket.create_connection((ip, 445), timeout=2):
            return Vulnerability(
                title="SMB Portu Açık (445)",
                severity="medium",
                port=445, service="SMB",
                description="SMB servisi internet üzerinden erişilebilir durumda.",
                recommendation="SMB portunu güvenlik duvarı ile kısıtlayın; internete açmayın."
            )
    except Exception:
        return None


def _check_rdp(ip: str) -> Vulnerability | None:
    try:
        with socket.create_connection((ip, 3389), timeout=2):
            return Vulnerability(
                title="RDP Portu Açık (3389)",
                severity="high",
                port=3389, service="RDP",
                description="Uzak Masaüstü (RDP) internete açık; brute-force ve exploit riskine karşı savunmasız.",
                recommendation="RDP'ye VPN üzerinden erişin; güvenlik duvarı ile kısıtlayın."
            )
    except Exception:
        return None


# ── Yeni kontroller ──────────────────────────────────────────────────────────

def _check_mysql(ip: str) -> Vulnerability | None:
    try:
        with socket.create_connection((ip, 3306), timeout=2) as s:
            banner = s.recv(256).decode(errors="ignore")
            if banner:
                return Vulnerability(
                    title="MySQL Portu Açık (3306)",
                    severity="high",
                    port=3306, service="MySQL",
                    description=f"MySQL servisi dışarıya açık. Banner: {banner[:80]}",
                    recommendation="MySQL'i yalnızca localhost veya iç ağdan erişilebilir yapın."
                )
    except Exception:
        return None


def _check_redis(ip: str) -> Vulnerability | None:
    try:
        with socket.create_connection((ip, 6379), timeout=2) as s:
            s.send(b"PING\r\n")
            resp = s.recv(256).decode(errors="ignore")
            if "+PONG" in resp:
                return Vulnerability(
                    title="Redis Kimlik Doğrulamasız Erişim",
                    severity="critical",
                    port=6379, service="Redis",
                    description="Redis şifresiz erişime açık. Veri hırsızlığı ve RCE riski.",
                    recommendation="Redis'e requirepass ile şifre ekleyin; bind 127.0.0.1 yapılandırın."
                )
            elif "NOAUTH" in resp or "ERR" in resp:
                return Vulnerability(
                    title="Redis Portu Açık (6379)",
                    severity="medium",
                    port=6379, service="Redis",
                    description="Redis servisi dışarıya açık ama kimlik doğrulama gerektiriyor.",
                    recommendation="Redis'i yalnızca iç ağdan erişilebilir yapın."
                )
    except Exception:
        return None


def _check_mongodb(ip: str) -> Vulnerability | None:
    import struct
    try:
        with socket.create_connection((ip, 27017), timeout=2) as s:
            s.send(b"\x3a\x00\x00\x00"  # messageLength
                   b"\x01\x00\x00\x00"  # requestID = 1
                   b"\x00\x00\x00\x00"  # responseTo
                   b"\xd4\x07\x00\x00"  # opCode = OP_QUERY
                   b"\x00\x00\x00\x00"  # flags
                   b"admin.$cmd\x00"    # collection
                   b"\x00\x00\x00\x00"  # numberToSkip
                   b"\x01\x00\x00\x00"  # numberToReturn
                   b"\x10\x00\x00\x00"  # document BSON
                   b"\x10ismaster\x00\x01\x00\x00\x00\x00")
            resp = s.recv(1024)
    except Exception:
        return None

    if not resp or len(resp) < 16:
        return None
    # Geçerli bir MongoDB OP_REPLY mi? responseTo == gönderdiğimiz requestID (1)
    # ve opCode == 1 (OP_REPLY). Rastgele bir TCP servisin >16 bayt dönmesi
    # yeterli değildir — bu alanlar tutarlı olmalı.
    _msg_len, _req_id, response_to, op_code = struct.unpack("<iiii", resp[:16])
    if response_to != 1 or op_code != 1:
        return None

    return Vulnerability(
        title="MongoDB Kimlik Doğrulamasız Erişim",
        severity="critical",
        port=27017, service="MongoDB",
        description="MongoDB kimlik doğrulaması olmadan dışarıya açık (isMaster sorgusu geçerli OP_REPLY ile yanıtlandı).",
        recommendation="MongoDB'de --auth flag etkinleştirin; bind_ip=127.0.0.1 yapılandırın."
    )


def _check_elasticsearch(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:9200/", timeout=3, verify=False)
        if r.status_code == 200:
            data = r.json()
            version = data.get("version", {}).get("number", "")
            cluster = data.get("cluster_name", "")
            return Vulnerability(
                title=f"Elasticsearch Açıkta (v{version})",
                severity="critical",
                port=9200, service="Elasticsearch",
                description=f"Elasticsearch kimlik doğrulamasız erişime açık. Küme: {cluster}, Versiyon: {version}.",
                recommendation="X-Pack Security veya SearchGuard ile kimlik doğrulama ekleyin; bind 127.0.0.1."
            )
    except Exception:
        return None


def _check_memcached(ip: str) -> Vulnerability | None:
    try:
        with socket.create_connection((ip, 11211), timeout=2) as s:
            s.send(b"stats\r\n")
            resp = s.recv(1024).decode(errors="ignore")
            if "STAT" in resp:
                return Vulnerability(
                    title="Memcached Açıkta (11211)",
                    severity="high",
                    port=11211, service="Memcached",
                    description="Memcached dışarıya açık ve kimlik doğrulaması yok. DDoS amplification riski.",
                    recommendation="Memcached'i yalnızca localhost'tan erişilebilir yapın; -l 127.0.0.1."
                )
    except Exception:
        return None


def _check_dns_open_resolver(ip: str) -> Vulnerability | None:
    try:
        import struct
        query = (
            b"\xaa\xbb"      # transaction ID
            b"\x01\x00"      # flags: standard query, recursion desired
            b"\x00\x01"      # questions: 1
            b"\x00\x00"      # answer RRs
            b"\x00\x00"      # authority RRs
            b"\x00\x00"      # additional RRs
            b"\x07example\x03com\x00"  # QNAME
            b"\x00\x01"      # QTYPE: A
            b"\x00\x01"      # QCLASS: IN
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        sock.sendto(query, (ip, 53))
        resp, _ = sock.recvfrom(1024)
        sock.close()
        if len(resp) > 12:
            flags = struct.unpack("!H", resp[2:4])[0]
            rcode = flags & 0xF
            if rcode == 0:
                return Vulnerability(
                    title="Open DNS Resolver",
                    severity="high",
                    port=53, service="DNS",
                    description="DNS sunucusu dışarıdan gelen recursive sorguları kabul ediyor. DDoS amplification riski.",
                    recommendation="DNS recursive sorgularını yalnızca güvenilir ağlara kısıtlayın."
                )
    except Exception:
        return None


def _check_snmp(ip: str) -> Vulnerability | None:
    community = b"public"
    try:
        get_request = (
            b"\x30"
            + bytes([25 + len(community)])
            + b"\x02\x01\x01"                          # SNMP v2c
            + b"\x04" + bytes([len(community)]) + community
            + b"\xa0\x11"                               # GetRequest
            + b"\x02\x04\x00\x00\x00\x01"              # request-id
            + b"\x02\x01\x00"                           # error-status
            + b"\x02\x01\x00"                           # error-index
            + b"\x30\x03\x30\x01\x00"                   # empty varbind
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        sock.sendto(get_request, (ip, 161))
        resp, _ = sock.recvfrom(1024)
        sock.close()
    except Exception:
        return None

    # Geçerli bir SNMP GetResponse mi? SEQUENCE tag (0x30) + bizim gönderdiğimiz
    # community string'in yankılanması + GetResponse PDU tipi (0xa2). Sadece
    # "5 baytan uzun bir UDP cevabı geldi" yeterli değildir — herhangi bir
    # servisin rastgele bir paketle yanıt vermesi bunu tetikleyebilir.
    if len(resp) < 10 or resp[0] != 0x30:
        return None
    if community not in resp:
        return None
    if b"\xa2" not in resp:
        return None

    return Vulnerability(
        title="SNMP Varsayılan Community String (public)",
        severity="high",
        port=161, service="SNMP",
        description="SNMP servisi 'public' community string ile geçerli bir GetResponse döndürdü. Ağ yapılandırma bilgileri sızabilir.",
        recommendation="SNMP community string'lerini değiştirin; SNMPv3 kullanın; erişimi kısıtlayın."
    )


def _check_smtp_open_relay(ip: str) -> Vulnerability | None:
    try:
        with socket.create_connection((ip, 25), timeout=3) as s:
            banner = s.recv(256).decode(errors="ignore")
            if "220" not in banner:
                return None
            s.send(b"EHLO test.local\r\n")
            s.recv(1024)
            s.send(b"MAIL FROM:<test@test.com>\r\n")
            resp1 = s.recv(256).decode(errors="ignore")
            if "250" in resp1:
                s.send(b"RCPT TO:<test@example.com>\r\n")
                resp2 = s.recv(256).decode(errors="ignore")
                if "250" in resp2:
                    return Vulnerability(
                        title="SMTP Open Relay",
                        severity="critical",
                        port=25, service="SMTP",
                        description="SMTP sunucusu open relay olarak yapılandırılmış. Spam gönderimi için kullanılabilir.",
                        recommendation="SMTP relay'i yalnızca kimlik doğrulaması ile izin verin."
                    )
            s.send(b"QUIT\r\n")
    except Exception:
        pass
    return None


def _check_vnc(ip: str) -> Vulnerability | None:
    try:
        with socket.create_connection((ip, 5900), timeout=2) as s:
            banner = s.recv(256).decode(errors="ignore")
            if "RFB" in banner:
                return Vulnerability(
                    title="VNC Portu Açık (5900)",
                    severity="high",
                    port=5900, service="VNC",
                    description=f"VNC servisi dışarıya açık. Versiyon: {banner.strip()[:30]}",
                    recommendation="VNC'yi VPN arkasına alın; güçlü parola ve şifreleme kullanın."
                )
    except Exception:
        return None


def _check_ldap(ip: str) -> Vulnerability | None:
    # Anonim simple bind isteği (LDAP v3, boş DN, boş parola):
    #   30 0c 02 01 01 60 07 02 01 03 04 00 80 00
    bind_req = bytes.fromhex("300c020101600702010304008000")
    try:
        with socket.create_connection((ip, 389), timeout=3) as s:
            s.settimeout(3)
            s.sendall(bind_req)
            resp = s.recv(1024)
    except Exception:
        return None

    # Yapısal doğrulama: LDAPMessage = SEQUENCE(0x30) + messageID(02 01 01) +
    # bindResponse(0x61) + length + resultCode ENUMERATED(0a 01 RC).
    # Bu kesin yapı, 'a' (0x61) içeren rastgele/HTTP yanıtlarını eler.
    if (len(resp) < 10 or resp[0] != 0x30 or resp[2:5] != b"\x02\x01\x01"
            or resp[5] != 0x61 or resp[7] != 0x0a or resp[8] != 0x01):
        return None
    result_code = resp[9]
    anon_ok = result_code == 0x00  # success
    if anon_ok:
        return Vulnerability(
            title="LDAP Anonim Bind Açık (389)",
            severity="high",
            port=389, service="LDAP",
            description="LDAP sunucusu anonim bind'i kabul ediyor; dizin (kullanıcılar, gruplar) kimlik doğrulamasız numaralandırılabilir.",
            recommendation="Anonim bind'i devre dışı bırakın; LDAPS (636) kullanın; erişimi iç ağa kısıtlayın."
        )
    return Vulnerability(
        title="LDAP Portu Açık (389)",
        severity="medium",
        port=389, service="LDAP",
        description="LDAP servisi dışarıya açık (anonim bind reddedildi, kimlik doğrulama gerekiyor).",
        recommendation="LDAPS (636) kullanın veya StartTLS etkinleştirin; erişimi kısıtlayın."
    )


def _check_nfs(ip: str) -> Vulnerability | None:
    try:
        with socket.create_connection((ip, 2049), timeout=2):
            return Vulnerability(
                title="NFS Portu Açık (2049)",
                severity="medium",
                port=2049, service="NFS",
                description="NFS (Network File System) dışarıya açık. Dosya sistemi paylaşımları erişilebilir olabilir.",
                recommendation="NFS erişimini IP beyaz listesi ile kısıtlayın; güvenlik duvarı kuralları ekleyin."
            )
    except Exception:
        return None


def _check_docker_api(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:2375/info", timeout=3, verify=False)
        if r.status_code == 200:
            data = r.json()
            containers = data.get("Containers", 0)
            return Vulnerability(
                title="Docker API Kimlik Doğrulamasız Erişim",
                severity="critical",
                port=2375, service="Docker",
                description=f"Docker REST API şifresiz açık. {containers} container mevcut. Tam sunucu kontrolü mümkün.",
                recommendation="Docker API'yi TLS ile koruyun veya yalnızca Unix socket üzerinden erişim verin."
            )
    except Exception:
        return None


def _check_kubernetes_api(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"https://{ip}:6443/api", timeout=3, verify=False)
    except Exception:
        return None
    if r.status_code not in (200, 401, 403):
        return None

    # Durum kodu tek başına kanıt değil — port 6443'te TLS ile cevap veren her
    # servis (WAF, catch-all sayfa) 403 dönebilir. Kubernetes apiserver'ın
    # kendine özgü JSON gövdesini doğrula.
    try:
        data = r.json()
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    kind = data.get("kind", "")

    if r.status_code == 200:
        if kind != "APIVersions" or "versions" not in data:
            return None
        return Vulnerability(
            title="Kubernetes API Kimlik Doğrulamasız Erişim",
            severity="critical",
            port=6443, service="Kubernetes",
            description=f"Kubernetes API sunucusu kimlik doğrulaması olmadan açık. Versiyonlar: {data.get('versions')}.",
            recommendation="Kubernetes API'ye yalnızca VPN/iç ağ üzerinden erişim verin; RBAC uygulayın; anonim erişimi kapatın."
        )

    # 401/403 — yine de gerçek bir Kubernetes apiserver olduğunu doğrula
    if kind == "Status" and ("reason" in data or "apiVersion" in data):
        return Vulnerability(
            title=f"Kubernetes API Açıkta (HTTP {r.status_code})",
            severity="low",
            port=6443, service="Kubernetes",
            description=f"Kubernetes API sunucusu ağdan erişilebilir (kimlik doğrulama gerekiyor). Mesaj: {str(data.get('message', ''))[:120]}",
            recommendation="Kubernetes API'ye yalnızca VPN/iç ağ üzerinden erişim verin."
        )
    return None


def _check_postgres(ip: str) -> Vulnerability | None:
    import struct
    try:
        with socket.create_connection((ip, 5432), timeout=2) as s:
            # PostgreSQL SSLRequest paketi: uzunluk=8, kod=80877103
            s.send(struct.pack("!II", 8, 80877103))
            resp = s.recv(1)
    except Exception:
        return None
    # PostgreSQL SSLRequest'e tek bayt 'S' (SSL destekli) veya 'N' (desteksiz)
    # döner. Başka servisler bu parmak izini vermez — güvenilir tespit.
    if resp in (b"S", b"N"):
        return Vulnerability(
            title="PostgreSQL Portu Açık (5432)",
            severity="high",
            port=5432, service="PostgreSQL",
            description="PostgreSQL veritabanı dışarıya açık (SSLRequest yanıtı doğrulandı).",
            recommendation="PostgreSQL'i yalnızca iç ağdan erişilebilir yapın; listen_addresses ve pg_hba.conf'u kısıtlayın."
        )
    return None


def _check_etcd(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:2379/version", timeout=3, verify=False)
        data = r.json()
    except Exception:
        return None
    # etcd /version yanıtı 'etcdserver' alanı taşır — kesin parmak izi.
    if isinstance(data, dict) and "etcdserver" in data:
        return Vulnerability(
            title=f"etcd Kimlik Doğrulamasız Erişim (v{data.get('etcdserver','')})",
            severity="critical",
            port=2379, service="etcd",
            description="etcd anahtar-değer deposu kimlik doğrulaması olmadan açık. Küme sırları (secrets) okunabilir.",
            recommendation="etcd'ye TLS istemci kimlik doğrulaması ekleyin; yalnızca iç ağdan erişilebilir yapın."
        )
    return None


def _check_kibana(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:5601/api/status", timeout=3, verify=False)
        if r.status_code != 200:
            return None
        data = r.json()
    except Exception:
        return None
    # Kibana /api/status JSON'u hem 'version' hem 'status' alanı taşır.
    if isinstance(data, dict) and "version" in data and "status" in data:
        ver = data.get("version", {})
        vnum = ver.get("number", "") if isinstance(ver, dict) else ""
        return Vulnerability(
            title=f"Kibana Kimlik Doğrulamasız Erişim (v{vnum})",
            severity="high",
            port=5601, service="Kibana",
            description="Kibana paneli kimlik doğrulaması olmadan açık; arkasındaki Elasticsearch verisine erişim sağlar.",
            recommendation="Kibana'ya kimlik doğrulama (X-Pack Security) ekleyin; ters proxy arkasına alın."
        )
    return None


def _check_jenkins(ip: str, port: int = 8080) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:{port}/", timeout=3, verify=False)
    except Exception:
        return None
    # X-Jenkins header'ı Jenkins'in kesin parmak izidir.
    jenkins_ver = r.headers.get("X-Jenkins", "")
    if not jenkins_ver:
        return None
    unauth = False
    try:
        api = requests.get(f"http://{ip}:{port}/api/json", timeout=3, verify=False)
        unauth = api.status_code == 200
    except Exception:
        pass
    if unauth:
        return Vulnerability(
            title=f"Jenkins Kimlik Doğrulamasız Erişim (v{jenkins_ver})",
            severity="critical",
            port=port, service="Jenkins",
            description="Jenkins API kimlik doğrulaması olmadan erişilebilir. Script Console üzerinden uzaktan kod çalıştırma riski.",
            recommendation="Jenkins'te 'Enable security' etkinleştirin; anonim okuma erişimini kapatın."
        )
    return Vulnerability(
        title=f"Jenkins Tespit Edildi (v{jenkins_ver})",
        severity="low",
        port=port, service="Jenkins",
        description="Jenkins arayüzü dışarıdan erişilebilir (kimlik doğrulama gerekiyor).",
        recommendation="Jenkins'i yalnızca VPN/iç ağ üzerinden erişilebilir yapın."
    )


def _check_rabbitmq(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:15672/api/overview", timeout=3, verify=False,
                         auth=("guest", "guest"))
    except Exception:
        return None
    try:
        data = r.json()
    except Exception:
        data = None
    # Varsayılan guest:guest ile 200 + sürüm alanı → varsayılan kimlik bilgisi aktif
    if r.status_code == 200 and isinstance(data, dict) and (
            "management_version" in data or "rabbitmq_version" in data):
        return Vulnerability(
            title="RabbitMQ Varsayılan Kimlik Bilgisi (guest:guest)",
            severity="critical",
            port=15672, service="RabbitMQ",
            description="RabbitMQ yönetim arayüzü varsayılan guest:guest ile erişilebiliyor.",
            recommendation="guest kullanıcısını silin veya parolasını değiştirin; yönetim arayüzünü iç ağa kısıtlayın."
        )
    # 401/403 + RabbitMQ realm'i → arayüz açık ama korumalı (parmak izi doğrulandı)
    www = r.headers.get("WWW-Authenticate", "").lower()
    if r.status_code in (401, 403) and "rabbitmq" in www:
        return Vulnerability(
            title="RabbitMQ Yönetim Arayüzü Açık (15672)",
            severity="medium",
            port=15672, service="RabbitMQ",
            description="RabbitMQ yönetim arayüzü dışarıya açık (kimlik doğrulama gerekiyor).",
            recommendation="Yönetim arayüzünü yalnızca iç ağdan erişilebilir yapın."
        )
    return None


def _check_grafana(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:3000/api/health", timeout=3, verify=False)
        data = r.json()
    except Exception:
        return None
    # Grafana /api/health → {"database":"ok","version":"...","commit":"..."}
    if not (isinstance(data, dict) and "database" in data and "version" in data):
        return None
    ver = data.get("version", "")
    # Varsayılan admin:admin (yetkili test kapsamında) — başarılı giriş → kritik
    default_creds = False
    try:
        login = requests.post(f"http://{ip}:3000/login", timeout=3, verify=False,
                              json={"user": "admin", "password": "admin"})
        default_creds = login.status_code == 200
    except Exception:
        pass
    if default_creds:
        return Vulnerability(
            title=f"Grafana Varsayılan Kimlik Bilgisi (admin:admin) — v{ver}",
            severity="critical",
            port=3000, service="Grafana",
            description="Grafana admin:admin varsayılan kimlik bilgisiyle giriş yapılabiliyor.",
            recommendation="admin parolasını hemen değiştirin; anonim erişimi denetleyin."
        )
    return Vulnerability(
        title=f"Grafana Tespit Edildi (v{ver})",
        severity="low",
        port=3000, service="Grafana",
        description="Grafana arayüzü dışarıdan erişilebilir.",
        recommendation="Grafana'yı iç ağa/ters proxy arkasına alın; varsayılan parolayı değiştirin."
    )


def _check_minio(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:9000/minio/health/live", timeout=3, verify=False)
    except Exception:
        return None
    # MinIO health endpoint'i 200 + 'Server: MinIO' header'ı döner — kesin parmak izi.
    server = r.headers.get("Server", "").lower()
    if r.status_code == 200 and "minio" in server:
        return Vulnerability(
            title="MinIO Nesne Depolama Açık (9000)",
            severity="medium",
            port=9000, service="MinIO",
            description="MinIO S3-uyumlu nesne depolama servisi dışarıya açık.",
            recommendation="MinIO erişimini iç ağa kısıtlayın; güçlü erişim anahtarları kullanın; anonim bucket politikalarını denetleyin."
        )
    return None


def _check_docker_registry(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:5000/v2/", timeout=3, verify=False)
    except Exception:
        return None
    # 'Docker-Distribution-Api-Version: registry/2.0' header'ı kesin parmak izidir.
    api_ver = r.headers.get("Docker-Distribution-Api-Version", "").lower()
    if "registry" not in api_ver:
        return None
    if r.status_code == 200:
        return Vulnerability(
            title="Docker Registry Kimlik Doğrulamasız Erişim (5000)",
            severity="high",
            port=5000, service="Docker Registry",
            description="Docker Registry API kimlik doğrulaması olmadan erişilebilir. İmajlar çekilebilir/itilebilir.",
            recommendation="Registry'ye kimlik doğrulama (htpasswd/token) ve TLS ekleyin; iç ağa kısıtlayın."
        )
    if r.status_code in (401, 403):
        return Vulnerability(
            title="Docker Registry Tespit Edildi (5000)",
            severity="low",
            port=5000, service="Docker Registry",
            description="Docker Registry dışarıdan erişilebilir (kimlik doğrulama gerekiyor).",
            recommendation="Registry'yi yalnızca iç ağdan erişilebilir yapın."
        )
    return None


def _check_prometheus(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:9090/api/v1/status/buildinfo", timeout=3, verify=False)
        data = r.json()
    except Exception:
        return None
    # Prometheus API: {"status":"success","data":{"version":...,"revision":...}}
    if (isinstance(data, dict) and data.get("status") == "success"
            and isinstance(data.get("data"), dict) and "version" in data["data"]):
        ver = data["data"].get("version", "")
        return Vulnerability(
            title=f"Prometheus Açıkta (9090){' v' + ver if ver else ''}",
            severity="medium",
            port=9090, service="Prometheus",
            description="Prometheus dışarıya açık; metrikler, hedef listesi ve /api/v1/status/config üzerinden scrape yapılandırması (gömülü kimlik bilgileri dâhil) sızabilir.",
            recommendation="Prometheus'u iç ağa/ters proxy arkasına alın; --web.enable-admin-api kapalı tutun."
        )
    return None


def _check_portainer(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:9000/api/status", timeout=3, verify=False)
        data = r.json()
    except Exception:
        return None
    # Portainer /api/status → {"Version":"2.x", "InstanceID":...}
    if not (isinstance(data, dict) and "Version" in data):
        return None
    ver = data.get("Version", "")
    # Taze kurulum: /api/users/admin/check → 204 (admin yok → ilk bağlanan admin olur)
    takeover = False
    try:
        chk = requests.get(f"http://{ip}:9000/api/users/admin/check", timeout=3, verify=False)
        takeover = chk.status_code == 204
    except Exception:
        pass
    if takeover:
        return Vulnerability(
            title=f"Portainer Admin Hesabı Başlatılmamış — Devralma Riski (v{ver})",
            severity="critical",
            port=9000, service="Portainer",
            description="Portainer kurulu ama admin hesabı oluşturulmamış; ilk bağlanan kişi admin parolasını belirleyip tüm konteyner ortamını ele geçirebilir.",
            recommendation="Kurulumdan hemen sonra admin hesabını oluşturun; arayüzü iç ağa kısıtlayın."
        )
    return Vulnerability(
        title=f"Portainer Tespit Edildi (v{ver})",
        severity="low",
        port=9000, service="Portainer",
        description="Portainer konteyner yönetim arayüzü dışarıdan erişilebilir.",
        recommendation="Portainer'ı iç ağa/VPN arkasına alın."
    )


def _check_mssql(ip: str) -> Vulnerability | None:
    # SQL Server Browser (UDP 1434): tek bayt 0x02 → örnek adları/sürüm bilgisi.
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        sock.sendto(b"\x02", (ip, 1434))
        resp, _ = sock.recvfrom(1024)
        sock.close()
    except Exception:
        return None
    text = resp.decode("latin-1", errors="ignore")
    # Yanıt 'ServerName' ve 'InstanceName' alanlarını içerir — kesin parmak izi.
    if "ServerName" in text and "InstanceName" in text:
        import re
        m = re.search(r"Version;([0-9.]+)", text)
        ver = m.group(1) if m else ""
        return Vulnerability(
            title=f"MSSQL Browser Bilgi Sızıntısı (UDP 1434){' v' + ver if ver else ''}",
            severity="medium",
            port=1434, service="MSSQL",
            description="SQL Server Browser servisi örnek adlarını ve sürümünü kimlik doğrulamasız sızdırıyor; saldırı yüzeyini genişletir.",
            recommendation="SQL Server Browser servisini kapatın veya UDP 1434'ü güvenlik duvarıyla kısıtlayın."
        )
    return None


def _check_couchdb(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:5984/", timeout=3, verify=False)
        data = r.json()
    except Exception:
        return None
    # CouchDB kök yanıtı: {"couchdb":"Welcome","version":...} — kesin parmak izi.
    if not (isinstance(data, dict) and data.get("couchdb") == "Welcome"):
        return None
    ver = data.get("version", "")
    unauth = False
    try:
        dbs = requests.get(f"http://{ip}:5984/_all_dbs", timeout=3, verify=False)
        unauth = dbs.status_code == 200 and isinstance(dbs.json(), list)
    except Exception:
        pass
    if unauth:
        return Vulnerability(
            title=f"CouchDB Kimlik Doğrulamasız Erişim (v{ver})",
            severity="critical",
            port=5984, service="CouchDB",
            description="CouchDB /_all_dbs kimlik doğrulamasız listelenebiliyor; tüm veritabanları okunabilir ('admin party' modu).",
            recommendation="Bir admin kullanıcı tanımlayarak admin party'yi kapatın; 5984'ü iç ağa kısıtlayın."
        )
    return Vulnerability(
        title=f"CouchDB Tespit Edildi (v{ver})",
        severity="low",
        port=5984, service="CouchDB",
        description="CouchDB arayüzü dışarıdan erişilebilir (kimlik doğrulama gerekiyor).",
        recommendation="CouchDB'yi iç ağa kısıtlayın."
    )


def _check_consul(ip: str) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:8500/v1/agent/self", timeout=3, verify=False)
        data = r.json()
    except Exception:
        return None
    # Consul /v1/agent/self → {"Config":{...},"Member":{...}} — kesin parmak izi.
    if r.status_code == 200 and isinstance(data, dict) and "Config" in data and "Member" in data:
        ver = ""
        if isinstance(data.get("Config"), dict):
            ver = data["Config"].get("Version", "")
        return Vulnerability(
            title=f"Consul Kimlik Doğrulamasız API (v{ver})",
            severity="critical",
            port=8500, service="Consul",
            description="HashiCorp Consul API kimlik doğrulaması olmadan erişilebilir; servis kaydı ve KV deposu (secrets) okunabilir/değiştirilebilir.",
            recommendation="Consul ACL'lerini etkinleştirin (acl.enabled=true, default_policy=deny); API'yi iç ağa kısıtlayın."
        )
    return None


def _check_spring_actuator(ip: str) -> Vulnerability | None:
    for port in (8080, 8081):
        for path in ("/actuator/env", "/env"):
            try:
                r = requests.get(f"http://{ip}:{port}{path}", timeout=3, verify=False)
                data = r.json()
            except Exception:
                continue
            # /env yanıtı 'propertySources' taşır — Spring Boot Actuator parmak izi.
            if r.status_code == 200 and isinstance(data, dict) and "propertySources" in data:
                return Vulnerability(
                    title=f"Spring Boot Actuator /env Sızıntısı ({port})",
                    severity="critical",
                    port=port, service="Spring Boot",
                    description=f"Spring Boot Actuator '{path}' kimlik doğrulamasız açık; ortam değişkenleri ve yapılandırma (parolalar, API anahtarları) sızabilir.",
                    recommendation="Actuator uç noktalarını kısıtlayın (management.endpoints.web.exposure.include); Spring Security ekleyin."
                )
    return None


def _check_tomcat_manager(ip: str, port: int = 8080) -> Vulnerability | None:
    try:
        r = requests.get(f"http://{ip}:{port}/manager/html", timeout=3, verify=False)
    except Exception:
        return None
    # 'Tomcat Manager Application' realm'i kesin parmak izi.
    if "tomcat manager" not in r.headers.get("WWW-Authenticate", "").lower():
        return None
    for user, pw in (("tomcat", "tomcat"), ("admin", "admin"), ("tomcat", "s3cret")):
        try:
            a = requests.get(f"http://{ip}:{port}/manager/html", timeout=3,
                             verify=False, auth=(user, pw))
            if a.status_code == 200:
                return Vulnerability(
                    title=f"Tomcat Manager Varsayılan Kimlik Bilgisi ({user}:{pw})",
                    severity="critical",
                    port=port, service="Tomcat",
                    description="Tomcat Manager varsayılan kimlik bilgisiyle erişilebiliyor; WAR yükleyerek uzaktan kod çalıştırılabilir.",
                    recommendation="Varsayılan manager kullanıcılarını kaldırın/parolayı değiştirin; Manager'ı iç ağa kısıtlayın."
                )
        except Exception:
            continue
    return Vulnerability(
        title="Tomcat Manager Açık (varsayılan kimlik bilgisi reddedildi)",
        severity="medium",
        port=port, service="Tomcat",
        description="Tomcat Manager arayüzü dışarıya açık.",
        recommendation="Manager'ı iç ağa kısıtlayın; güçlü parola kullanın."
    )


def _check_http_methods(host: str, port: int = 80, https: bool = False) -> list[Vulnerability]:
    findings = []
    scheme = "https" if https else "http"
    try:
        r = requests.options(f"{scheme}://{host}:{port}/", timeout=4, verify=False)
        allowed = r.headers.get("Allow", "")
        if allowed:
            dangerous = []
            for method in ["PUT", "DELETE", "TRACE", "CONNECT"]:
                if method in allowed.upper():
                    dangerous.append(method)
            if dangerous:
                findings.append(Vulnerability(
                    title=f"Tehlikeli HTTP Metotları Aktif ({', '.join(dangerous)})",
                    severity="medium",
                    port=port, service="HTTP",
                    description=f"Sunucu şu tehlikeli HTTP metotlarına izin veriyor: {', '.join(dangerous)}.",
                    recommendation="Kullanılmayan HTTP metotlarını web sunucu yapılandırmasından devre dışı bırakın."
                ))
    except Exception:
        pass
    return findings


def _check_directory_listing(host: str, port: int = 80, https: bool = False) -> Vulnerability | None:
    scheme = "https" if https else "http"
    test_paths = ["/", "/images/", "/uploads/", "/css/", "/js/", "/static/", "/assets/"]
    for path in test_paths:
        try:
            r = requests.get(f"{scheme}://{host}:{port}{path}", timeout=4, verify=False)
            body = r.text.lower()
            if r.status_code == 200 and ("index of" in body or "directory listing" in body
                                          or "<title>index of" in body):
                return Vulnerability(
                    title=f"Dizin Listeleme Aktif ({path})",
                    severity="medium",
                    port=port, service="HTTP",
                    description=f"Web sunucu {path} yolunda dizin listelemeye izin veriyor. Hassas dosyalar keşfedilebilir.",
                    recommendation="Web sunucu yapılandırmasından dizin listelemeyi kapatın (Options -Indexes)."
                )
        except Exception:
            pass
    return None


def _check_cors_wildcard(host: str, port: int = 80, https: bool = False) -> Vulnerability | None:
    scheme = "https" if https else "http"
    try:
        r = requests.get(
            f"{scheme}://{host}:{port}/",
            timeout=4, verify=False,
            headers={"Origin": "https://evil.attacker.com"}
        )
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        if acao == "*":
            return Vulnerability(
                title="CORS Wildcard Yapılandırması",
                severity="medium",
                port=port, service="HTTP",
                description="Access-Control-Allow-Origin: * — herhangi bir origin API'ye erişebilir.",
                recommendation="CORS'u yalnızca güvenilir origin'lere kısıtlayın."
            )
        if acao == "https://evil.attacker.com":
            acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
            sev = "critical" if acac == "true" else "high"
            return Vulnerability(
                title="CORS Origin Reflection Zafiyeti",
                severity=sev,
                port=port, service="HTTP",
                description=f"Sunucu gelen Origin'i yansıtıyor (Allow-Credentials: {acac}). Kullanıcı verileri çalınabilir.",
                recommendation="CORS politikasını sabitlenmiş güvenilir origin'lerle sınırlayın."
            )
    except Exception:
        pass
    return None


# ──────────────────────────────────────────────────────────────────────────────

def scan_vulnerabilities(
    host: str,
    open_ports: list[int] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> VulnResult:
    import time

    token = cancel_token or CancellationToken()
    result = VulnResult(host=host)
    t_start = time.perf_counter()

    ok, msg = authorize_scan("vuln_scan", host)
    if not ok:
        result.error = msg
        return result

    def add(fn):
        if token.is_cancelled:
            return
        v = fn()
        if v:
            if isinstance(v, list):
                result.vulnerabilities.extend(v)
            else:
                result.vulnerabilities.append(v)

    def prog(msg):
        if progress_cb:
            progress_cb(msg)

    checks = [
        ("Telnet kontrol ediliyor...", lambda: _check_telnet(host)),
        ("FTP anonim giriş kontrol ediliyor...", lambda: _check_ftp_anon(host)),
        ("SMB kontrol ediliyor...", lambda: _check_smb(host)),
        ("RDP kontrol ediliyor...", lambda: _check_rdp(host)),
        ("MySQL kontrol ediliyor...", lambda: _check_mysql(host)),
        ("Redis kontrol ediliyor...", lambda: _check_redis(host)),
        ("MongoDB kontrol ediliyor...", lambda: _check_mongodb(host)),
        ("Elasticsearch kontrol ediliyor...", lambda: _check_elasticsearch(host)),
        ("PostgreSQL kontrol ediliyor...", lambda: _check_postgres(host)),
        ("etcd kontrol ediliyor...", lambda: _check_etcd(host)),
        ("Kibana kontrol ediliyor...", lambda: _check_kibana(host)),
        ("Jenkins kontrol ediliyor...", lambda: _check_jenkins(host)),
        ("RabbitMQ kontrol ediliyor...", lambda: _check_rabbitmq(host)),
        ("Grafana kontrol ediliyor...", lambda: _check_grafana(host)),
        ("MinIO kontrol ediliyor...", lambda: _check_minio(host)),
        ("Docker Registry kontrol ediliyor...", lambda: _check_docker_registry(host)),
        ("Prometheus kontrol ediliyor...", lambda: _check_prometheus(host)),
        ("Portainer kontrol ediliyor...", lambda: _check_portainer(host)),
        ("MSSQL Browser kontrol ediliyor...", lambda: _check_mssql(host)),
        ("CouchDB kontrol ediliyor...", lambda: _check_couchdb(host)),
        ("Consul kontrol ediliyor...", lambda: _check_consul(host)),
        ("Spring Boot Actuator kontrol ediliyor...", lambda: _check_spring_actuator(host)),
        ("Tomcat Manager kontrol ediliyor...", lambda: _check_tomcat_manager(host)),
        ("Memcached kontrol ediliyor...", lambda: _check_memcached(host)),
        ("VNC kontrol ediliyor...", lambda: _check_vnc(host)),
        ("LDAP kontrol ediliyor...", lambda: _check_ldap(host)),
        ("NFS kontrol ediliyor...", lambda: _check_nfs(host)),
        ("Docker API kontrol ediliyor...", lambda: _check_docker_api(host)),
        ("Kubernetes API kontrol ediliyor...", lambda: _check_kubernetes_api(host)),
        ("DNS Open Resolver kontrol ediliyor...", lambda: _check_dns_open_resolver(host)),
        ("SNMP kontrol ediliyor...", lambda: _check_snmp(host)),
        ("SMTP Open Relay kontrol ediliyor...", lambda: _check_smtp_open_relay(host)),
    ]

    for msg, fn in checks:
        if token.is_cancelled:
            break
        prog(msg)
        add(fn)

    if not token.is_cancelled:
        if not open_ports or 443 in open_ports or 8443 in open_ports:
            prog("SSL/TLS kontrol ediliyor...")
            for p in [443, 8443]:
                if token.is_cancelled:
                    break
                result.vulnerabilities.extend(_check_ssl(host, p))

    if not token.is_cancelled:
        prog("HTTP güvenlik başlıkları kontrol ediliyor...")
        result.vulnerabilities.extend(_check_http_headers(host, 80, https=False))
    if not token.is_cancelled:
        result.vulnerabilities.extend(_check_http_headers(host, 443, https=True))

    if not token.is_cancelled:
        prog("HTTP metotları kontrol ediliyor...")
        result.vulnerabilities.extend(_check_http_methods(host, 80, https=False))
    if not token.is_cancelled:
        result.vulnerabilities.extend(_check_http_methods(host, 443, https=True))

    if not token.is_cancelled:
        prog("Dizin listeleme kontrol ediliyor...")
        add(lambda: _check_directory_listing(host, 80, https=False))

    if not token.is_cancelled:
        prog("CORS yapılandırması kontrol ediliyor...")
        add(lambda: _check_cors_wildcard(host, 80, https=False))
    if not token.is_cancelled:
        add(lambda: _check_cors_wildcard(host, 443, https=True))

    if token.is_cancelled:
        result.cancelled = True

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    result.vulnerabilities.sort(key=lambda v: severity_order.get(v.severity, 5))
    result.duration_s = round(time.perf_counter() - t_start, 2)
    msg = "Tarama iptal edildi" if result.cancelled else f"Tarama tamamlandı — {len(result.vulnerabilities)} zafiyet bulundu"
    prog(msg)
    return result
