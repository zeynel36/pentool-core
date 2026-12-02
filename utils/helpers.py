"""Merkezi girdi doğrulama ve yardımcı fonksiyonlar."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

from core.config import (
    DEFAULT_THREADS,
    DEFAULT_TIMEOUT,
    MAX_CIDR_HOSTS,
    MAX_PORTS,
    MAX_THREADS,
    MAX_TIMEOUT,
    MIN_THREADS,
    MIN_TIMEOUT,
)

# ── Port doğrulama ───────────────────────────────────────────────────────────

def port_range_parse(port_str: str) -> list[int]:
    ports: set[int] = set()
    for part in port_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            pieces = part.split("-", 1)
            try:
                start = int(pieces[0].strip())
                end = int(pieces[1].strip())
            except ValueError:
                raise ValueError(f"Geçersiz port aralığı: '{part}'") from None
            if start > end:
                raise ValueError(f"Ters aralık: {start}-{end}")
            if start < 1 or end > MAX_PORTS:
                raise ValueError(f"Port 1-{MAX_PORTS} arasında olmalı: {start}-{end}")
            ports.update(range(start, end + 1))
        else:
            try:
                p = int(part)
            except ValueError:
                raise ValueError(f"Geçersiz port numarası: '{part}'") from None
            if p < 1 or p > MAX_PORTS:
                raise ValueError(f"Port 1-{MAX_PORTS} arasında olmalı: {p}")
            ports.add(p)
    return sorted(ports)


def estimate_port_count(port_str: str) -> int:
    try:
        return len(port_range_parse(port_str))
    except ValueError:
        return 0


# ── Thread / timeout doğrulama ────────────────────────────────────────────────

def validate_threads(value: str) -> int:
    try:
        n = int(value)
    except (ValueError, TypeError):
        return DEFAULT_THREADS
    return max(MIN_THREADS, min(n, MAX_THREADS))


def validate_timeout(value: str) -> float:
    try:
        t = float(value)
    except (ValueError, TypeError):
        return DEFAULT_TIMEOUT
    return max(MIN_TIMEOUT, min(t, MAX_TIMEOUT))


# ── IP / CIDR doğrulama ──────────────────────────────────────────────────────

def validate_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        return False


def validate_ip_range(cidr: str) -> bool:
    try:
        ipaddress.ip_network(cidr.strip(), strict=False)
        return True
    except ValueError:
        return False


def cidr_host_count(cidr: str) -> int:
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
        return net.num_addresses - 2 if net.prefixlen < 31 else net.num_addresses
    except ValueError:
        return 0


def cidr_hosts_iter(cidr: str, max_hosts: int = MAX_CIDR_HOSTS):
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return
    count = 0
    for host in net.hosts():
        if count >= max_hosts:
            break
        yield str(host)
        count += 1


# ── URL / hostname doğrulama ─────────────────────────────────────────────────

_VALID_SCHEMES = {"http", "https"}
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def validate_url(url: str) -> bool:
    if _CONTROL_CHARS.search(url):
        return False
    parsed = urlparse(url)
    if parsed.scheme not in _VALID_SCHEMES:
        return False
    if not parsed.hostname:
        return False
    return True


def normalize_url(url: str) -> str:
    url = url.strip()
    if _CONTROL_CHARS.search(url):
        raise ValueError("URL kontrol karakteri içeriyor")
    if not url:
        raise ValueError("URL boş olamaz")
    parsed = urlparse(url)
    if parsed.scheme not in _VALID_SCHEMES:
        if "://" not in url:
            url = "https://" + url
            parsed = urlparse(url)
        else:
            raise ValueError(f"Desteklenmeyen scheme: {parsed.scheme}")
    if not parsed.hostname:
        raise ValueError("URL'de hostname bulunamadı")
    return url


def validate_hostname(host: str) -> bool:
    host = host.strip()
    if not host:
        return False
    if _CONTROL_CHARS.search(host):
        return False
    if validate_ip(host):
        return True
    pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    return bool(re.match(pattern, host))


def resolve_host(host: str) -> str | None:
    try:
        return socket.gethostbyname(host.strip())
    except socket.gaierror:
        return None


# ── Yardımcı ──────────────────────────────────────────────────────────────────

def severity_color(severity: str) -> str:
    return {
        "critical": "#ff4444",
        "high":     "#ff8800",
        "medium":   "#ffaa00",
        "low":      "#00d4ff",
        "info":     "#8b949e",
    }.get(severity.lower(), "#8b949e")


def truncate(text: str, max_len: int = 200) -> str:
    if len(text) <= max_len:
        return text
    return text[:max_len - 3] + "..."


def redact_password(password: str) -> str:
    if not password:
        return ""
    if len(password) <= 2:
        return "*" * len(password)
    return password[0] + "*" * (len(password) - 2) + password[-1]
