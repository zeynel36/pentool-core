import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Callable

from core.authorization import authorize_scan
from core.cancellation import CancellationToken
from core.config import get_logger

log = get_logger("nmap")


@dataclass
class NmapPort:
    port: int
    state: str
    protocol: str
    service: str
    version: str
    extra: str = ""


@dataclass
class NmapHost:
    ip: str
    hostname: str = ""
    os_guess: str = ""
    ports: list[NmapPort] = field(default_factory=list)


@dataclass
class NmapResult:
    target: str
    hosts: list[NmapHost] = field(default_factory=list)
    raw_output: str = ""
    duration_s: float = 0.0
    error: str = ""
    nmap_available: bool = True
    cancelled: bool = False


def is_nmap_available() -> bool:
    return shutil.which("nmap") is not None


def _parse_nmap_output(output: str) -> list[NmapHost]:
    hosts = []
    current_host = None

    for line in output.splitlines():
        line = line.strip()

        m = re.match(r"Nmap scan report for (.+)", line)
        if m:
            if current_host:
                hosts.append(current_host)
            name = m.group(1)
            ip_match = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)", name)
            if ip_match:
                ip = ip_match.group(1)
                hostname = name.split("(")[0].strip()
            else:
                ip = name.strip()
                hostname = ""
            current_host = NmapHost(ip=ip, hostname=hostname)
            continue

        if current_host is None:
            continue

        if line.startswith("OS details:") or line.startswith("Aggressive OS guesses:"):
            current_host.os_guess = line.split(":", 1)[1].strip()[:80]
            continue

        m = re.match(r"(\d+)/(tcp|udp)\s+(\w+)\s+(\S+)\s*(.*)", line)
        if m:
            current_host.ports.append(NmapPort(
                port=int(m.group(1)),
                protocol=m.group(2),
                state=m.group(3),
                service=m.group(4),
                version=m.group(5).strip()
            ))

    if current_host:
        hosts.append(current_host)
    return hosts


def run_nmap(
    target: str,
    scan_type: str = "quick",
    ports: str = "",
    extra_args: str = "",
    progress_cb: Callable[[str], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> NmapResult:
    token = cancel_token or CancellationToken()
    result = NmapResult(target=target)

    ok, msg = authorize_scan("nmap_scan", target)
    if not ok:
        result.error = msg
        return result

    if not is_nmap_available():
        result.nmap_available = False
        result.error = (
            "Nmap bulunamadı. Lütfen https://nmap.org/download adresinden indirip kurun "
            "ve PATH'e ekleyin."
        )
        return result

    type_args = {
        "quick":    ["-T4", "--open", "-F"],
        "full":     ["-T4", "--open", "-p-"],
        "service":  ["-T4", "--open", "-sV", "-sC"],
        "os":       ["-T4", "--open", "-O", "-sV"],
        "stealth":  ["-T2", "--open", "-sS"],
        "udp":      ["-T4", "--open", "-sU", "--top-ports", "100"],
        "vuln":     ["-T4", "--open", "--script=vuln"],
    }

    args = ["nmap"] + type_args.get(scan_type, ["-T4", "--open", "-F"])

    if ports:
        args += ["-p", ports]
    if extra_args:
        safe_args = [a for a in extra_args.split() if not a.startswith(("-o", ">", "|", "&", ";"))]
        args += safe_args

    args.append(target)

    if progress_cb:
        progress_cb(f"Nmap komutu: {' '.join(args)}")

    t_start = time.perf_counter()
    proc = None
    try:
        proc = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        while proc.poll() is None:
            if token.is_cancelled:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                result.cancelled = True
                result.error = "Nmap taraması iptal edildi."
                return result
            token.wait(0.5)

        stdout = proc.stdout.read() if proc.stdout else ""
        stderr = proc.stderr.read() if proc.stderr else ""
        result.raw_output = stdout + stderr
        result.hosts = _parse_nmap_output(stdout)
        result.duration_s = round(time.perf_counter() - t_start, 2)

        if proc.returncode != 0 and not result.hosts:
            result.error = stderr[:300]

    except FileNotFoundError:
        result.error = "Nmap çalıştırılamadı: dosya bulunamadı."
    except OSError as e:
        result.error = f"Nmap çalıştırma hatası: {e}"
    finally:
        if proc and proc.poll() is None:
            proc.kill()

    return result
