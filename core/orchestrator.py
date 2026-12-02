"""Tam tarama orkestrasyonu — port → zafiyet → CVE → web zincirini çalıştırır.

Tek tek tarama fonksiyonları bağımsızdır; bu modül onları mantıklı bir sırada
zincirleyip bir aşamanın çıktısını diğerine besler (ör. port taramasının açık
port + banner bilgisi CVE eşleştirmesine gider). Her alt tarama kendi kapsam
(scope) ve denetim (audit) kontrolünü yapar.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from core.cancellation import CancellationToken

# Web taraması için tetikleyici portlar
_WEB_PORTS = (80, 443, 8080, 8443)
_TLS_PORTS = (443, 8443)


@dataclass
class FullScanResult:
    target: str
    stages: dict = field(default_factory=dict)   # aşama adı -> reporter sözlüğü
    duration_s: float = 0.0
    error: str = ""
    cancelled: bool = False


def run_full_scan(
    target: str,
    ports: str = "1-1000",
    do_web: bool = True,
    progress_cb: Callable[[str], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> FullScanResult:
    from core.cve import match_cves
    from core.scanner import scan_ports
    from core.vuln import scan_vulnerabilities
    from core.web import scan_web
    from utils import reporter
    from utils.helpers import port_range_parse

    token = cancel_token or CancellationToken()
    result = FullScanResult(target=target)
    t0 = time.perf_counter()

    def prog(msg):
        if progress_cb:
            progress_cb(msg)

    # 1) Port tarama
    prog("Port taraması...")
    try:
        port_list = port_range_parse(ports)
    except ValueError as e:
        result.error = str(e)
        return result
    ps = scan_ports(target, port_list, cancel_token=token)
    result.stages["port_scan"] = reporter.port_scan_to_dict(ps)
    if ps.error:
        result.error = ps.error
        result.duration_s = round(time.perf_counter() - t0, 2)
        return result
    if token.is_cancelled:
        result.cancelled = True
        result.duration_s = round(time.perf_counter() - t0, 2)
        return result

    open_port_nums = [p.port for p in ps.open_ports]
    cve_input = [{"port": p.port, "service": p.service, "banner": p.banner}
                 for p in ps.open_ports]

    # 2) Zafiyet taraması (açık portlara göre)
    prog("Zafiyet taraması...")
    vr = scan_vulnerabilities(target, open_ports=open_port_nums, cancel_token=token)
    result.stages["vuln_scan"] = reporter.vuln_to_dict(vr)
    if token.is_cancelled:
        result.cancelled = True
        result.duration_s = round(time.perf_counter() - t0, 2)
        return result

    # 3) CVE eşleştirme (port taramasının banner'larıyla)
    prog("CVE eşleştirme...")
    cr = match_cves(target, cve_input, cancel_token=token)
    result.stages["cve_scan"] = reporter.cve_to_dict(cr)
    if token.is_cancelled:
        result.cancelled = True
        result.duration_s = round(time.perf_counter() - t0, 2)
        return result

    # 4) Web taraması (yalnızca bir web portu açıksa)
    if do_web and any(p in _WEB_PORTS for p in open_port_nums):
        scheme = "https" if any(p in _TLS_PORTS for p in open_port_nums) else "http"
        prog(f"Web taraması ({scheme})...")
        wr = scan_web(f"{scheme}://{target}", cancel_token=token)
        result.stages["web_scan"] = reporter.web_to_dict(wr)

    result.duration_s = round(time.perf_counter() - t0, 2)
    prog("Tam tarama tamamlandı.")
    return result


def to_dict(result: FullScanResult) -> dict:
    """FullScanResult'ı tek bir birleşik rapor sözlüğüne çevirir (risk dâhil)."""
    from core import scoring
    severities: list[str] = []
    for stage in result.stages.values():
        severities += scoring.severities_from(stage)
    return {
        "type": "full_scan",
        "target": result.target,
        "duration_s": result.duration_s,
        "error": result.error,
        "cancelled": result.cancelled,
        "stages": result.stages,
        "risk": scoring.summarize(severities),
    }
