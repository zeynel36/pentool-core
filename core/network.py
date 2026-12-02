import concurrent.futures
import ipaddress
import platform
import re
import socket
import subprocess
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable

from core.authorization import authorize_scan
from core.cancellation import CancellationToken
from core.config import MAX_CIDR_HOSTS, get_logger

log = get_logger("network")


@dataclass
class Host:
    ip: str
    hostname: str = ""
    mac: str = ""
    latency_ms: float = 0.0
    status: str = "up"
    os_hint: str = ""
    open_ports: list[int] = field(default_factory=list)


@dataclass
class NetworkResult:
    cidr: str
    hosts: list[Host] = field(default_factory=list)
    total_scanned: int = 0
    duration_s: float = 0.0
    error: str = ""
    cancelled: bool = False


_IS_WINDOWS = platform.system().lower() == "windows"


def _ping_host(ip: str) -> tuple[bool, float]:
    flag = "-n" if _IS_WINDOWS else "-c"
    t0 = time.perf_counter()
    try:
        result = subprocess.run(
            ["ping", flag, "1", "-w", "500", str(ip)],
            capture_output=True, timeout=3
        )
        latency = (time.perf_counter() - t0) * 1000
        return result.returncode == 0, round(latency, 2)
    except (subprocess.TimeoutExpired, OSError):
        return False, 0.0


def _tcp_ping(ip: str, ports: list[int] | None = None) -> tuple[bool, float, list[int]]:
    test_ports = ports or [80, 443, 22, 445, 3389, 8080, 21, 25, 53, 3306]
    open_found: list[int] = []
    best_latency = 0.0
    for port in test_ports:
        t0 = time.perf_counter()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.5)
                result = s.connect_ex((str(ip), port))
                latency = (time.perf_counter() - t0) * 1000
                if result == 0:
                    open_found.append(port)
                    if best_latency == 0.0:
                        best_latency = round(latency, 2)
        except OSError:
            pass
    return len(open_found) > 0, best_latency, open_found


def _resolve(ip: str) -> str:
    try:
        return socket.gethostbyaddr(str(ip))[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def _get_mac_from_arp(ip: str) -> str:
    try:
        result = subprocess.run(
            ["arp", "-a", str(ip)],
            capture_output=True, text=True, timeout=2
        )
        for line in result.stdout.splitlines():
            if str(ip) in line:
                parts = line.split()
                for p in parts:
                    if "-" in p and len(p) == 17:
                        return p.upper()
                    if ":" in p and len(p) == 17:
                        return p.upper()
    except (subprocess.TimeoutExpired, OSError):
        pass
    return ""


def _guess_os(ttl: int | None = None, open_ports: list[int] | None = None, hostname: str = "") -> str:
    hints: list[str] = []

    if ttl is not None:
        if ttl <= 64:
            hints.append("Linux/Unix")
        elif ttl <= 128:
            hints.append("Windows")
        elif ttl <= 255:
            hints.append("Cisco/Network")

    if open_ports:
        ports_set = set(open_ports)
        if 3389 in ports_set or 445 in ports_set or 135 in ports_set:
            hints.append("Windows")
        if 22 in ports_set and 3389 not in ports_set:
            hints.append("Linux/Unix")
        if 548 in ports_set or 5900 in ports_set:
            hints.append("macOS")
        if 631 in ports_set:
            hints.append("Printer")
        if 8291 in ports_set or 8728 in ports_set:
            hints.append("MikroTik")

    hostname_lower = hostname.lower()
    if any(kw in hostname_lower for kw in ["win", "desktop", "pc-"]):
        hints.append("Windows")
    elif any(kw in hostname_lower for kw in ["linux", "ubuntu", "debian", "centos"]):
        hints.append("Linux")
    elif any(kw in hostname_lower for kw in ["mac", "imac", "macbook"]):
        hints.append("macOS")
    elif any(kw in hostname_lower for kw in ["ap-", "switch", "router", "gw"]):
        hints.append("Network Device")
    elif any(kw in hostname_lower for kw in ["print", "hp-", "canon", "xerox"]):
        hints.append("Printer")

    if not hints:
        return ""
    most_common = Counter(hints).most_common(1)
    return most_common[0][0] if most_common else ""


def _get_ttl(ip: str) -> int | None:
    try:
        flag = "-n" if _IS_WINDOWS else "-c"
        result = subprocess.run(
            ["ping", flag, "1", "-w", "500", str(ip)],
            capture_output=True, text=True, timeout=3
        )
        m = re.search(r"TTL[=:](\d+)", result.stdout, re.IGNORECASE)
        if m:
            return int(m.group(1))
    except (subprocess.TimeoutExpired, OSError):
        pass
    return None


def discover_network(
    cidr: str,
    threads: int = 100,
    tcp_fallback: bool = True,
    os_detection: bool = True,
    progress_cb: Callable[[int, int], None] | None = None,
    host_found_cb: Callable | None = None,
    cancel_token: CancellationToken | None = None,
) -> NetworkResult:
    token = cancel_token or CancellationToken()
    result = NetworkResult(cidr=cidr)

    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        result.error = str(e)
        return result

    ok, msg = authorize_scan("network_discovery", cidr)
    if not ok:
        result.error = msg
        return result

    total = min(network.num_addresses, MAX_CIDR_HOSTS)
    done = 0
    lock = threading.Lock()
    t_start = time.perf_counter()

    def probe(ip_str: str) -> Host | None:
        if token.is_cancelled:
            return None
        alive, latency = _ping_host(ip_str)
        open_ports: list[int] = []

        if not alive and tcp_fallback:
            if token.is_cancelled:
                return None
            alive, latency, open_ports = _tcp_ping(ip_str)

        if alive:
            hostname = _resolve(ip_str)
            mac = _get_mac_from_arp(ip_str)
            os_hint = ""
            if os_detection and not token.is_cancelled:
                ttl = _get_ttl(ip_str) if not open_ports else None
                os_hint = _guess_os(ttl=ttl, open_ports=open_ports, hostname=hostname)
            return Host(ip=ip_str, hostname=hostname, mac=mac,
                        latency_ms=latency, os_hint=os_hint, open_ports=open_ports)
        return None

    host_iter = (str(ip) for i, ip in enumerate(network.hosts()) if i < MAX_CIDR_HOSTS)

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(threads, total, 500)) as pool:
        futures: dict[concurrent.futures.Future, str] = {}
        for ip_str in host_iter:
            if token.is_cancelled:
                break
            futures[pool.submit(probe, ip_str)] = ip_str

        for fut in concurrent.futures.as_completed(futures):
            if token.is_cancelled:
                result.cancelled = True
                break
            try:
                h = fut.result()
            except Exception:
                h = None
            with lock:
                done += 1
                if h:
                    result.hosts.append(h)
            if h and host_found_cb:
                host_found_cb(h)
            if progress_cb:
                progress_cb(done, total)

    if token.is_cancelled:
        result.cancelled = True

    result.hosts.sort(key=lambda h: tuple(int(x) for x in h.ip.split(".")))
    result.total_scanned = done
    result.duration_s = round(time.perf_counter() - t_start, 2)
    return result
