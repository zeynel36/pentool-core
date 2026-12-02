import concurrent.futures
import socket
import time
from dataclasses import dataclass, field
from typing import Callable

from core.authorization import authorize_scan
from core.cancellation import CancellationToken
from core.config import DEFAULT_RATE_LIMIT, get_logger

log = get_logger("scanner")

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB", 9200: "Elasticsearch",
    11211: "Memcached", 2181: "ZooKeeper", 6443: "Kubernetes",
    2379: "etcd", 5601: "Kibana", 9092: "Kafka", 4369: "RabbitMQ",
    3000: "Grafana", 5000: "Docker-Registry", 9000: "MinIO",
    15672: "RabbitMQ-Mgmt", 389: "LDAP", 9090: "Prometheus",
    5984: "CouchDB", 8500: "Consul",
}


@dataclass
class PortResult:
    port: int
    state: str
    service: str = ""
    banner: str = ""
    latency_ms: float = 0.0


@dataclass
class ScanResult:
    host: str
    ip: str = ""
    open_ports: list[PortResult] = field(default_factory=list)
    total_scanned: int = 0
    duration_s: float = 0.0
    error: str = ""
    cancelled: bool = False


def _grab_banner(ip: str, port: int, timeout: float = 1.5) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            return s.recv(256).decode(errors="ignore").strip()[:120]
    except (OSError, socket.error):
        return ""


def _scan_port(ip: str, port: int, timeout: float, grab_banner: bool) -> PortResult:
    t0 = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
        latency = (time.perf_counter() - t0) * 1000
        if result == 0:
            service = COMMON_SERVICES.get(port, "unknown")
            banner = _grab_banner(ip, port) if grab_banner else ""
            return PortResult(port, "open", service, banner, round(latency, 2))
        return PortResult(port, "closed", latency_ms=round(latency, 2))
    except (OSError, socket.error):
        return PortResult(port, "filtered")


def scan_ports(
    host: str,
    ports: list[int],
    timeout: float = 0.8,
    threads: int = 200,
    grab_banner: bool = True,
    rate_limit: float = DEFAULT_RATE_LIMIT,
    progress_cb: Callable[[int, int], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> ScanResult:
    token = cancel_token or CancellationToken()
    result = ScanResult(host=host)

    ok, msg = authorize_scan("port_scan", host)
    if not ok:
        result.error = msg
        return result

    try:
        result.ip = socket.gethostbyname(host)
    except socket.gaierror as e:
        result.error = f"DNS çözümlenemedi: {e}"
        return result

    t_start = time.perf_counter()
    done = 0
    total = len(ports)
    lock = __import__("threading").Lock()

    def scan_one(port: int) -> PortResult | None:
        if token.is_cancelled:
            return None
        if rate_limit > 0:
            time.sleep(rate_limit)
        return _scan_port(result.ip, port, timeout, grab_banner)

    # Rate limit açıkken aşırı paralellik throttle'ı etkisiz kılar —
    # saniyede en fazla ~1/rate_limit istek çıkacak şekilde thread sayısını düşür.
    effective_threads = threads if rate_limit <= 0 else max(1, min(threads, int(1 / rate_limit) or 1))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(effective_threads, total))) as pool:
        futures = {}
        for p in ports:
            if token.is_cancelled:
                break
            futures[pool.submit(scan_one, p)] = p

        for fut in concurrent.futures.as_completed(futures):
            if token.is_cancelled:
                result.cancelled = True
                break
            try:
                pr = fut.result()
            except Exception:
                pr = None
            with lock:
                done += 1
                if pr and pr.state == "open":
                    result.open_ports.append(pr)
            if progress_cb:
                progress_cb(done, total)

    if token.is_cancelled:
        result.cancelled = True

    result.open_ports.sort(key=lambda x: x.port)
    result.total_scanned = done
    result.duration_s = round(time.perf_counter() - t_start, 2)
    return result
