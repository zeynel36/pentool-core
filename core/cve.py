from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

import requests
import urllib3

from core.authorization import authorize_scan
from core.cancellation import CancellationToken
from core.config import APP_USER_AGENT, get_logger

log = get_logger("cve")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def local_cve_db_last_updated() -> str:
    """Bu dosyanın (dolayısıyla LOCAL_CVE_DB'nin) diskte son değiştirildiği
    tarih. Tahmini bir tarih DEĞİL — gerçek dosya zaman damgası. Kullanıcı
    bir taramanın "güncel" CVE verisiyle yapıldığını düşünmesin; liste
    yalnızca bu tarihe kadar güncellenmiştir."""
    try:
        mtime = Path(__file__).stat().st_mtime
        return datetime.fromtimestamp(mtime).strftime("%Y-%m-%d")
    except OSError:
        return ""


# Yerel CVE veritabanı — servis+versiyon bazlı
LOCAL_CVE_DB = {
    "ssh": [
        {"id": "CVE-2024-6387", "severity": "critical", "cvss": 8.1,
         "desc": "regreSSHion — OpenSSH race condition ile uzaktan kod çalıştırma (glibc tabanlı Linux).",
         "keywords": ["openssh", "8.5", "9.7"], "versions": "OpenSSH 8.5p1-9.7p1"},
        {"id": "CVE-2023-38408", "severity": "critical", "cvss": 9.8,
         "desc": "OpenSSH ssh-agent uzaktan kod çalıştırma zafiyeti.",
         "keywords": ["openssh", "ssh"], "versions": "OpenSSH < 9.3p2"},
        {"id": "CVE-2023-48795", "severity": "medium", "cvss": 5.9,
         "desc": "Terrapin saldırısı — SSH handshake manipülasyonu (prefix truncation).",
         "keywords": ["openssh", "ssh"], "versions": "OpenSSH < 9.6"},
        {"id": "CVE-2018-15473", "severity": "medium", "cvss": 5.3,
         "desc": "OpenSSH kullanıcı adı numaralandırma zafiyeti.",
         "keywords": ["openssh", "ssh"], "versions": "OpenSSH < 7.8"},
        {"id": "CVE-2016-20012", "severity": "medium", "cvss": 5.3,
         "desc": "OpenSSH kullanıcı numaralandırma (Timing side-channel).",
         "keywords": ["openssh"], "versions": "OpenSSH < 8.9"},
        {"id": "CVE-2020-15778", "severity": "high", "cvss": 7.8,
         "desc": "OpenSSH scp komut enjeksiyonu.",
         "keywords": ["openssh", "scp"], "versions": "OpenSSH < 8.4"},
    ],
    "ftp": [
        {"id": "CVE-2011-2523", "severity": "high", "cvss": 8.1,
         "desc": "vsftpd 2.3.4 backdoor komut yürütme.",
         "keywords": ["vsftpd", "2.3.4"], "versions": "vsftpd 2.3.4"},
        {"id": "CVE-2010-4221", "severity": "high", "cvss": 7.5,
         "desc": "ProFTPD mod_sql SQL injection zafiyeti.",
         "keywords": ["proftpd"], "versions": "ProFTPD < 1.3.3c"},
        {"id": "CVE-2015-3306", "severity": "critical", "cvss": 10.0,
         "desc": "ProFTPD mod_copy uzaktan dosya kopyalama — kimlik doğrulamasız.",
         "keywords": ["proftpd", "mod_copy"], "versions": "ProFTPD 1.3.5"},
        {"id": "CVE-2019-12815", "severity": "critical", "cvss": 9.8,
         "desc": "ProFTPD mod_copy dosya kopyalama (CVE-2015-3306 bypass).",
         "keywords": ["proftpd"], "versions": "ProFTPD < 1.3.6"},
    ],
    "http": [
        {"id": "CVE-2021-41773", "severity": "critical", "cvss": 9.8,
         "desc": "Apache HTTP Server 2.4.49 path traversal ve RCE.",
         "keywords": ["apache", "2.4.49"], "versions": "Apache 2.4.49"},
        {"id": "CVE-2021-42013", "severity": "critical", "cvss": 9.8,
         "desc": "Apache HTTP Server 2.4.50 path traversal.",
         "keywords": ["apache", "2.4.50"], "versions": "Apache 2.4.50"},
        {"id": "CVE-2022-22965", "severity": "critical", "cvss": 9.8,
         "desc": "Spring4Shell — Spring Framework RCE zafiyeti.",
         "keywords": ["spring"], "versions": "Spring Framework 5.3.0-5.3.17"},
        {"id": "CVE-2017-5638", "severity": "critical", "cvss": 10.0,
         "desc": "Apache Struts2 Content-Type header RCE.",
         "keywords": ["struts"], "versions": "Struts 2.3.5-2.3.31, 2.5-2.5.10"},
        {"id": "CVE-2021-44228", "severity": "critical", "cvss": 10.0,
         "desc": "Log4Shell — Apache Log4j2 JNDI RCE.",
         "keywords": ["log4j", "java"], "versions": "Log4j 2.0-2.14.1"},
        {"id": "CVE-2023-44487", "severity": "high", "cvss": 7.5,
         "desc": "HTTP/2 Rapid Reset DDoS saldırısı.",
         "keywords": ["http/2", "nginx", "apache"], "versions": "Birçok HTTP/2 sunucu"},
        {"id": "CVE-2024-3094", "severity": "critical", "cvss": 10.0,
         "desc": "XZ Utils arka kapı — supply chain saldırısı (sshd etkiler).",
         "keywords": ["xz", "liblzma"], "versions": "XZ 5.6.0-5.6.1"},
        {"id": "CVE-2023-25690", "severity": "critical", "cvss": 9.8,
         "desc": "Apache mod_proxy HTTP request smuggling.",
         "keywords": ["apache", "mod_proxy"], "versions": "Apache < 2.4.56"},
        {"id": "CVE-2019-0211", "severity": "high", "cvss": 7.8,
         "desc": "Apache ayrıcalık yükseltme — worker process üzerinden root.",
         "keywords": ["apache"], "versions": "Apache 2.4.17-2.4.38"},
        {"id": "CVE-2017-7529", "severity": "high", "cvss": 7.5,
         "desc": "Nginx range filter integer overflow bilgi sızıntısı.",
         "keywords": ["nginx"], "versions": "Nginx 0.5.6-1.13.2"},
        {"id": "CVE-2021-23017", "severity": "critical", "cvss": 9.4,
         "desc": "Nginx DNS resolver off-by-one heap yazma.",
         "keywords": ["nginx"], "versions": "Nginx < 1.21.0"},
    ],
    "https": [
        {"id": "CVE-2014-0160", "severity": "high", "cvss": 7.5,
         "desc": "OpenSSL Heartbleed — bellek sızıntısı.",
         "keywords": ["openssl", "heartbleed"], "versions": "OpenSSL 1.0.1-1.0.1f"},
        {"id": "CVE-2021-3449", "severity": "high", "cvss": 7.4,
         "desc": "OpenSSL NULL pointer dereference denial of service.",
         "keywords": ["openssl"], "versions": "OpenSSL 1.1.1-1.1.1j"},
        {"id": "CVE-2022-0778", "severity": "high", "cvss": 7.5,
         "desc": "OpenSSL BN_mod_sqrt sonsuz döngü DoS.",
         "keywords": ["openssl"], "versions": "OpenSSL 1.0.2-1.1.1m, 3.0-3.0.1"},
        {"id": "CVE-2022-3602", "severity": "high", "cvss": 7.5,
         "desc": "OpenSSL X.509 email address buffer overflow.",
         "keywords": ["openssl"], "versions": "OpenSSL 3.0.0-3.0.6"},
    ],
    "smb": [
        {"id": "CVE-2017-0144", "severity": "critical", "cvss": 9.3,
         "desc": "EternalBlue — SMBv1 uzaktan kod çalıştırma (WannaCry).",
         "keywords": ["smb", "windows"], "versions": "Windows Vista-10, Server 2008-2016"},
        {"id": "CVE-2020-0796", "severity": "critical", "cvss": 10.0,
         "desc": "SMBGhost — SMBv3 sıkıştırma uzaktan kod çalıştırma.",
         "keywords": ["smb", "smbleed"], "versions": "Windows 10 1903/1909"},
        {"id": "CVE-2020-1472", "severity": "critical", "cvss": 10.0,
         "desc": "Zerologon — Netlogon kimlik doğrulama bypass, domain takeover.",
         "keywords": ["netlogon", "smb", "windows"], "versions": "Windows Server 2008-2019"},
        {"id": "CVE-2021-36942", "severity": "high", "cvss": 7.5,
         "desc": "PetitPotam — NTLM relay saldırısı ile domain takeover.",
         "keywords": ["ntlm", "smb"], "versions": "Windows Server"},
    ],
    "rdp": [
        {"id": "CVE-2019-0708", "severity": "critical", "cvss": 9.8,
         "desc": "BlueKeep — RDP kimlik doğrulamasız uzaktan kod çalıştırma.",
         "keywords": ["rdp", "bluekeep"], "versions": "Win7, Server 2008/2008R2"},
        {"id": "CVE-2012-0002", "severity": "critical", "cvss": 9.3,
         "desc": "MS12-020 RDP denial of service.",
         "keywords": ["rdp"], "versions": "Windows XP-7, Server 2003-2008R2"},
        {"id": "CVE-2019-1181", "severity": "critical", "cvss": 9.8,
         "desc": "DejaBlue — RDP wormable RCE (BlueKeep benzeri).",
         "keywords": ["rdp", "dejablue"], "versions": "Windows 7-10, Server 2008R2-2019"},
    ],
    "mysql": [
        {"id": "CVE-2012-2122", "severity": "high", "cvss": 5.1,
         "desc": "MySQL kimlik doğrulama bypass (memcmp timing).",
         "keywords": ["mysql"], "versions": "MySQL 5.1.x, 5.5.x, MariaDB 5.x"},
        {"id": "CVE-2016-6662", "severity": "critical", "cvss": 9.8,
         "desc": "MySQL uzaktan kod çalıştırma — my.cnf dosya yazma.",
         "keywords": ["mysql", "mariadb"], "versions": "MySQL 5.5-5.7, MariaDB 5.5-10.1"},
        {"id": "CVE-2024-21096", "severity": "medium", "cvss": 4.9,
         "desc": "MySQL Server mysqldump client uzaktan kod çalıştırma.",
         "keywords": ["mysql", "mysqldump"], "versions": "MySQL 8.0.36 ve öncesi"},
    ],
    "redis": [
        {"id": "CVE-2022-0543", "severity": "critical", "cvss": 10.0,
         "desc": "Redis Lua sandbox kaçışı — uzaktan kod çalıştırma.",
         "keywords": ["redis"], "versions": "Debian/Ubuntu Redis < 6.2.7"},
        {"id": "CVE-2023-28856", "severity": "medium", "cvss": 6.5,
         "desc": "Redis HINCRBYFLOAT denial of service.",
         "keywords": ["redis"], "versions": "Redis < 7.0.11"},
        {"id": "CVE-2023-36824", "severity": "high", "cvss": 8.8,
         "desc": "Redis heap overflow — COMMAND GETKEYS ve COMMAND DOCS.",
         "keywords": ["redis"], "versions": "Redis < 7.0.12"},
    ],
    "mongodb": [
        {"id": "CVE-2019-2392", "severity": "medium", "cvss": 6.5,
         "desc": "MongoDB $where operatörü ile denial of service.",
         "keywords": ["mongodb"], "versions": "MongoDB < 4.2.1"},
        {"id": "CVE-2021-20332", "severity": "medium", "cvss": 6.5,
         "desc": "MongoDB X.509 sertifika doğrulama bypass.",
         "keywords": ["mongodb"], "versions": "MongoDB 4.4.0-4.4.3"},
    ],
    "telnet": [
        {"id": "CVE-2011-4862", "severity": "critical", "cvss": 10.0,
         "desc": "Telnet servisinde kimlik doğrulamasız uzaktan komut çalıştırma.",
         "keywords": ["telnet"], "versions": "BSD Telnet daemon"},
        {"id": "CVE-2020-10188", "severity": "critical", "cvss": 9.8,
         "desc": "Netkit telnetd arbitrary remote code execution.",
         "keywords": ["telnet", "netkit"], "versions": "netkit-telnet < 0.17"},
    ],
    "smtp": [
        {"id": "CVE-2020-7247", "severity": "critical", "cvss": 9.8,
         "desc": "OpenSMTPD uzaktan kod çalıştırma — kimlik doğrulamasız.",
         "keywords": ["opensmtpd", "smtp"], "versions": "OpenSMTPD < 6.6.2p1"},
        {"id": "CVE-2011-1720", "severity": "medium", "cvss": 6.8,
         "desc": "Postfix SASL kimlik doğrulama bellek bozulması.",
         "keywords": ["postfix"], "versions": "Postfix < 2.8.3"},
        {"id": "CVE-2019-10149", "severity": "critical", "cvss": 9.8,
         "desc": "Exim 'The Return of the WIZard' — uzaktan kod çalıştırma.",
         "keywords": ["exim"], "versions": "Exim 4.87-4.91"},
        {"id": "CVE-2023-42793", "severity": "critical", "cvss": 9.8,
         "desc": "JetBrains TeamCity kimlik doğrulama bypass (SMTP modüllü ortamlar).",
         "keywords": ["teamcity"], "versions": "TeamCity < 2023.05.4"},
    ],
    "vnc": [
        {"id": "CVE-2006-2369", "severity": "high", "cvss": 7.5,
         "desc": "RealVNC kimlik doğrulama bypass — boş şifre ile erişim.",
         "keywords": ["vnc", "realvnc"], "versions": "RealVNC 4.1.1"},
        {"id": "CVE-2019-15694", "severity": "critical", "cvss": 9.8,
         "desc": "LibVNCServer heap overflow uzaktan kod çalıştırma.",
         "keywords": ["vnc", "libvncserver"], "versions": "LibVNCServer < 0.9.12"},
        {"id": "CVE-2022-46340", "severity": "high", "cvss": 8.8,
         "desc": "X.Org Server XTestSwapFakeInput stack overflow.",
         "keywords": ["vnc", "x11vnc", "xorg"], "versions": "X.Org < 21.1.5"},
    ],
    "postgresql": [
        {"id": "CVE-2019-9193", "severity": "high", "cvss": 7.2,
         "desc": "PostgreSQL COPY TO/FROM PROGRAM ile OS komut çalıştırma.",
         "keywords": ["postgresql", "postgres"], "versions": "PostgreSQL 9.3+"},
        {"id": "CVE-2023-5868", "severity": "medium", "cvss": 4.3,
         "desc": "PostgreSQL aggregate function bilgi sızıntısı.",
         "keywords": ["postgresql", "postgres"], "versions": "PostgreSQL < 16.1"},
    ],
    "mssql": [
        {"id": "CVE-2020-0618", "severity": "high", "cvss": 8.8,
         "desc": "Microsoft SQL Server Reporting Services uzaktan kod çalıştırma.",
         "keywords": ["mssql", "sql server"], "versions": "SQL Server 2012-2017"},
        {"id": "CVE-2019-1068", "severity": "high", "cvss": 8.8,
         "desc": "SQL Server uzaktan kod çalıştırma.",
         "keywords": ["mssql", "sql server"], "versions": "SQL Server 2016-2017"},
    ],
    "elasticsearch": [
        {"id": "CVE-2015-1427", "severity": "critical", "cvss": 10.0,
         "desc": "Elasticsearch Groovy sandbox kaçışı — uzaktan kod çalıştırma.",
         "keywords": ["elasticsearch"], "versions": "Elasticsearch 1.3.0-1.3.7, 1.4.0-1.4.2"},
        {"id": "CVE-2014-3120", "severity": "critical", "cvss": 7.5,
         "desc": "Elasticsearch dynamic script uzaktan kod çalıştırma.",
         "keywords": ["elasticsearch"], "versions": "Elasticsearch < 1.2"},
        {"id": "CVE-2021-22145", "severity": "medium", "cvss": 6.5,
         "desc": "Elasticsearch bilgi sızıntısı zafiyeti.",
         "keywords": ["elasticsearch"], "versions": "Elasticsearch 7.10.0-7.13.3"},
    ],
    "docker": [
        {"id": "CVE-2019-5736", "severity": "critical", "cvss": 8.6,
         "desc": "runc container kaçışı — host üzerinde kod çalıştırma.",
         "keywords": ["docker", "runc", "container"], "versions": "runc < 1.0-rc6"},
        {"id": "CVE-2019-14271", "severity": "critical", "cvss": 7.8,
         "desc": "Docker cp komutunda container kaçışı.",
         "keywords": ["docker"], "versions": "Docker 19.03.0"},
        {"id": "CVE-2024-21626", "severity": "critical", "cvss": 8.6,
         "desc": "Leaky Vessels — runc container kaçışı (fd leak).",
         "keywords": ["docker", "runc"], "versions": "runc < 1.1.12"},
    ],
    "jenkins": [
        {"id": "CVE-2019-1003000", "severity": "critical", "cvss": 8.8,
         "desc": "Jenkins Script Security bypass — Groovy ile uzaktan kod çalıştırma.",
         "keywords": ["jenkins"], "versions": "Jenkins < 2.164"},
        {"id": "CVE-2018-1000861", "severity": "critical", "cvss": 9.8,
         "desc": "Jenkins Stapler kimlik doğrulamasız uzaktan kod çalıştırma.",
         "keywords": ["jenkins"], "versions": "Jenkins < 2.138.4"},
        {"id": "CVE-2024-23897", "severity": "critical", "cvss": 9.8,
         "desc": "Jenkins CLI arbitrary dosya okuma zafiyeti.",
         "keywords": ["jenkins"], "versions": "Jenkins < 2.442, LTS < 2.426.3"},
    ],
    "kubernetes": [
        {"id": "CVE-2018-1002105", "severity": "critical", "cvss": 9.8,
         "desc": "Kubernetes API Server ayrıcalık yükseltme.",
         "keywords": ["kubernetes", "k8s"], "versions": "Kubernetes < 1.10.11, 1.11.5, 1.12.3"},
        {"id": "CVE-2020-8558", "severity": "high", "cvss": 8.8,
         "desc": "Kubernetes node local service erişim zafiyeti.",
         "keywords": ["kubernetes", "k8s"], "versions": "Kubernetes < 1.18.4"},
    ],
    "tomcat": [
        {"id": "CVE-2017-12615", "severity": "critical", "cvss": 8.1,
         "desc": "Apache Tomcat PUT metodu ile uzaktan kod çalıştırma.",
         "keywords": ["tomcat"], "versions": "Tomcat 7.0.0-7.0.79"},
        {"id": "CVE-2020-1938", "severity": "critical", "cvss": 9.8,
         "desc": "GhostCat — AJP konnektörü dosya okuma ve RCE.",
         "keywords": ["tomcat", "ajp"], "versions": "Tomcat < 9.0.31, 8.5.51, 7.0.100"},
    ],
    "iis": [
        {"id": "CVE-2021-31166", "severity": "critical", "cvss": 9.8,
         "desc": "IIS HTTP Protocol Stack uzaktan kod çalıştırma (wormable).",
         "keywords": ["iis", "microsoft"], "versions": "Windows 10 2004/20H2, Server 20H2"},
        {"id": "CVE-2017-7269", "severity": "critical", "cvss": 9.8,
         "desc": "IIS 6.0 WebDAV ScStoragePathFromUrl buffer overflow.",
         "keywords": ["iis", "webdav"], "versions": "IIS 6.0"},
    ],
    "rabbitmq": [
        {"id": "CVE-2022-31008", "severity": "high", "cvss": 7.5,
         "desc": "RabbitMQ kimlik doğrulama bypass.",
         "keywords": ["rabbitmq"], "versions": "RabbitMQ < 3.10.2"},
    ],
    "grafana": [
        {"id": "CVE-2021-43798", "severity": "high", "cvss": 7.5,
         "desc": "Grafana directory traversal — dosya okuma.",
         "keywords": ["grafana"], "versions": "Grafana 8.0.0-8.3.1"},
    ],
    "gitlab": [
        {"id": "CVE-2021-22205", "severity": "critical", "cvss": 10.0,
         "desc": "GitLab ExifTool uzaktan kod çalıştırma — kimlik doğrulamasız.",
         "keywords": ["gitlab"], "versions": "GitLab CE/EE 11.9-13.10.3"},
    ],
    "confluence": [
        {"id": "CVE-2023-22515", "severity": "critical", "cvss": 10.0,
         "desc": "Atlassian Confluence ayrıcalık yükseltme — admin hesap oluşturma.",
         "keywords": ["confluence", "atlassian"], "versions": "Confluence 8.0.0-8.5.1"},
        {"id": "CVE-2022-26134", "severity": "critical", "cvss": 9.8,
         "desc": "Confluence OGNL injection uzaktan kod çalıştırma.",
         "keywords": ["confluence", "atlassian"], "versions": "Confluence < 7.4.17, 7.18.1"},
    ],
}

# Port → servis eşleşmesi
PORT_SERVICE_MAP = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    80: "http", 110: "pop3", 143: "imap", 443: "https",
    445: "smb", 1433: "mssql", 3306: "mysql", 3389: "rdp",
    5432: "postgresql", 5900: "vnc", 6379: "redis",
    8080: "http", 8443: "https", 27017: "mongodb",
    2375: "docker", 2376: "docker", 9200: "elasticsearch",
    9300: "elasticsearch", 8081: "jenkins", 8888: "http",
    5601: "grafana", 15672: "rabbitmq", 6443: "kubernetes",
    8009: "tomcat", 3000: "grafana", 8090: "confluence",
    8161: "activemq", 9090: "prometheus", 4369: "rabbitmq",
}


CONFIDENCE_CONFIRMED = "Confirmed"
CONFIDENCE_PROBABLE = "Probable"
CONFIDENCE_CANDIDATE = "Candidate"
CONFIDENCE_INFORMATIONAL = "Informational"


@dataclass
class CVEMatch:
    cve_id: str
    severity: str
    cvss: float
    description: str
    port: int
    service: str
    source: str = "local"
    affected_versions: str = ""
    confidence: str = CONFIDENCE_CANDIDATE


@dataclass
class CVEResult:
    host: str
    matches: list[CVEMatch] = field(default_factory=list)
    duration_s: float = 0.0
    error: str = ""
    cancelled: bool = False
    local_db_updated: str = ""


def _match_local(port: int, service: str, banner: str) -> list[CVEMatch]:
    matches = []
    svc = service.lower()
    ban = banner.lower().strip()
    mapped = PORT_SERVICE_MAP.get(port, svc)

    search_keys = {svc, mapped}

    for name in ["iis", "tomcat", "nginx", "apache", "jenkins", "grafana",
                 "gitlab", "confluence", "rabbitmq"]:
        if name in ban:
            search_keys.add(name)

    for db_key, cves in LOCAL_CVE_DB.items():
        if db_key not in search_keys and db_key not in svc:
            continue
        for cve in cves:
            if not ban:
                # Boş banner — sadece servis/port eşleşmesi var, bilgilendirme seviyesinde
                matches.append(CVEMatch(
                    cve_id=cve["id"],
                    severity=cve["severity"],
                    cvss=cve["cvss"],
                    description=cve["desc"],
                    port=port,
                    service=service,
                    source="local-db",
                    affected_versions=cve.get("versions", ""),
                    confidence=CONFIDENCE_INFORMATIONAL,
                ))
                continue

            kw_match = any(kw in ban for kw in cve["keywords"])
            if not kw_match:
                continue

            # Anahtar kelime eşleşti — versiyon bilgisi var mı kontrol et
            version_keywords = [kw for kw in cve["keywords"]
                                if any(c.isdigit() for c in kw)]
            version_match = any(vk in ban for vk in version_keywords)

            if version_match:
                confidence = CONFIDENCE_CONFIRMED
            elif len([kw for kw in cve["keywords"] if kw in ban]) >= 2:
                confidence = CONFIDENCE_PROBABLE
            else:
                confidence = CONFIDENCE_CANDIDATE

            matches.append(CVEMatch(
                cve_id=cve["id"],
                severity=cve["severity"],
                cvss=cve["cvss"],
                description=cve["desc"],
                port=port,
                service=service,
                source="local-db",
                affected_versions=cve.get("versions", ""),
                confidence=confidence,
            ))
    return matches


def _query_nvd(keyword: str, max_results: int = 5) -> list[dict]:
    try:
        r = requests.get(
            NVD_API,
            params={"keywordSearch": keyword, "resultsPerPage": max_results},
            timeout=10, verify=True,
            headers={"User-Agent": APP_USER_AGENT}
        )
        if r.status_code == 200:
            data = r.json()
            return data.get("vulnerabilities", [])
    except requests.exceptions.SSLError:
        log.warning("NVD TLS doğrulama hatası — sorgu atlandı")
    except Exception as e:
        log.debug("NVD sorgusu başarısız: %s", e)
    return []


def match_cves(
    host: str,
    open_ports: list[dict],
    use_nvd: bool = False,
    progress_cb: Callable[[str], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> CVEResult:
    import time
    token = cancel_token or CancellationToken()
    result = CVEResult(host=host, local_db_updated=local_cve_db_last_updated())
    t_start = time.perf_counter()

    ok, msg = authorize_scan("cve_scan", host)
    if not ok:
        result.error = msg
        return result

    for port_info in open_ports:
        if token.is_cancelled:
            break

        port = port_info.get("port", 0)
        service = port_info.get("service", "unknown")
        banner = port_info.get("banner", "")

        if progress_cb:
            progress_cb(f"Port {port} ({service}) kontrol ediliyor...")

        local_matches = _match_local(port, service, banner)
        result.matches.extend(local_matches)

        if use_nvd and service and service != "unknown" and not token.is_cancelled:
            if progress_cb:
                progress_cb(f"NVD sorgulanıyor: {service}...")

            search_term = service
            if banner:
                words = banner.split()[:3]
                search_term = " ".join(words)

            nvd_items = _query_nvd(search_term)
            for item in nvd_items:
                cve_data = item.get("cve", {})
                cve_id = cve_data.get("id", "")
                descs = cve_data.get("descriptions", [])
                desc = next((d["value"] for d in descs if d["lang"] == "en"), "")[:200]
                metrics = cve_data.get("metrics", {})
                cvss_v3 = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", []))
                cvss = 0.0
                severity = "info"
                if cvss_v3:
                    cvss_data = cvss_v3[0].get("cvssData", {})
                    cvss = cvss_data.get("baseScore", 0.0)
                    severity = cvss_data.get("baseSeverity", "info").lower()

                if not any(m.cve_id == cve_id for m in result.matches):
                    result.matches.append(CVEMatch(
                        cve_id=cve_id, severity=severity, cvss=cvss,
                        description=desc, port=port, service=service, source="nvd",
                        confidence=CONFIDENCE_CANDIDATE,
                    ))

    if token.is_cancelled:
        result.cancelled = True

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    conf_order = {CONFIDENCE_CONFIRMED: 0, CONFIDENCE_PROBABLE: 1,
                  CONFIDENCE_CANDIDATE: 2, CONFIDENCE_INFORMATIONAL: 3}
    result.matches.sort(key=lambda m: (
        conf_order.get(m.confidence, 4),
        sev_order.get(m.severity, 5),
        -m.cvss
    ))
    result.duration_s = round(time.perf_counter() - t_start, 2)
    if progress_cb:
        msg = "CVE taraması iptal edildi" if result.cancelled else f"CVE taraması tamamlandı — {len(result.matches)} eşleşme bulundu"
        progress_cb(msg)
    return result
