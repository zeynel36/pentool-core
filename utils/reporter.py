import json
from datetime import datetime

from core.config import APP_VERSION, REPORTS_DIR, ensure_dirs


def _timestamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def save_json(data: dict, name: str = "scan") -> str:
    ensure_dirs()
    path = REPORTS_DIR / f"{name}_{_timestamp()}.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    return str(path)


def save_txt(content: str, name: str = "scan") -> str:
    ensure_dirs()
    path = REPORTS_DIR / f"{name}_{_timestamp()}.txt"
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return str(path)


def port_scan_to_dict(result) -> dict:
    return {
        "type": "port_scan",
        "timestamp": datetime.now().isoformat(),
        "host": result.host,
        "ip": result.ip,
        "total_scanned": result.total_scanned,
        "duration_s": result.duration_s,
        "open_ports": [
            {
                "port": p.port,
                "state": p.state,
                "service": p.service,
                "banner": p.banner,
                "latency_ms": p.latency_ms,
            }
            for p in result.open_ports
        ],
        "error": result.error,
    }


def network_to_dict(result) -> dict:
    return {
        "type": "network_discovery",
        "timestamp": datetime.now().isoformat(),
        "cidr": result.cidr,
        "total_scanned": result.total_scanned,
        "duration_s": result.duration_s,
        "hosts": [
            {"ip": h.ip, "hostname": h.hostname, "mac": h.mac, "latency_ms": h.latency_ms,
             "os_hint": getattr(h, 'os_hint', ''), "open_ports": getattr(h, 'open_ports', [])}
            for h in result.hosts
        ],
        "error": result.error,
    }


def vuln_to_dict(result) -> dict:
    return {
        "type": "vulnerability_scan",
        "timestamp": datetime.now().isoformat(),
        "host": result.host,
        "duration_s": result.duration_s,
        "vulnerabilities": [
            {
                "title": v.title,
                "severity": v.severity,
                "port": v.port,
                "service": v.service,
                "description": v.description,
                "recommendation": v.recommendation,
            }
            for v in result.vulnerabilities
        ],
        "error": result.error,
    }


def web_to_dict(result) -> dict:
    return {
        "type": "web_scan",
        "timestamp": datetime.now().isoformat(),
        "base_url": result.base_url,
        "duration_s": result.duration_s,
        "findings": [
            {
                "type": f.type,
                "severity": f.severity,
                "url": f.url,
                "detail": f.detail,
                "status_code": f.status_code,
            }
            for f in result.findings
        ],
        "error": result.error,
    }


def dns_to_dict(result) -> dict:
    return {
        "type": "dns_lookup",
        "timestamp": datetime.now().isoformat(),
        "domain": result.domain,
        "duration_s": result.duration_s,
        "records": [
            {"type": r.record_type, "value": r.value, "ttl": r.ttl}
            for r in result.records
        ],
        "subdomains": result.subdomains,
        "zone_transfers": [
            {"nameserver": zt.nameserver, "success": zt.success,
             "records_count": len(zt.records), "error": zt.error}
            for zt in getattr(result, 'zone_transfers', [])
        ],
        "whois": result.whois_info,
        "error": result.error,
    }


def bruteforce_to_dict(result) -> dict:
    from utils.helpers import redact_password
    return {
        "type": "bruteforce",
        "timestamp": datetime.now().isoformat(),
        "host": result.host,
        "port": result.port,
        "protocol": result.protocol,
        "total_attempts": result.attempts,
        "duration_s": result.duration_s,
        "credentials": [
            {"username": u, "password": redact_password(p)}
            for u, p in result.found
        ],
        "error": result.error,
    }


def ssl_to_dict(result) -> dict:
    cert = {}
    if result.cert:
        cert = {
            "subject": result.cert.subject,
            "issuer": result.cert.issuer,
            "not_after": result.cert.not_after,
            "days_left": result.cert.days_left,
            "expired": result.cert.expired,
            "self_signed": result.cert.self_signed,
            "san": result.cert.san,
        }
    return {
        "type": "ssl_analysis",
        "timestamp": datetime.now().isoformat(),
        "host": result.host,
        "port": result.port,
        "protocol": result.protocol,
        "cipher": result.cipher,
        "duration_s": result.duration_s,
        "cert": cert,
        "findings": [
            {"severity": f.severity, "title": f.title, "detail": f.detail}
            for f in result.findings
        ],
        "error": result.error,
    }


def advanced_web_to_dict(takeover=None, traversal=None, cors=None, redirect=None) -> dict:
    data: dict = {
        "type": "advanced_web",
        "timestamp": datetime.now().isoformat(),
    }
    if takeover:
        data["subdomain_takeover"] = {
            "domain": takeover.domain,
            "checked": takeover.checked,
            "findings": [
                {"subdomain": f.subdomain, "provider": f.provider, "signature": f.signature,
                 "severity": f.severity, "cname": f.cname}
                for f in takeover.findings
            ],
        }
    if traversal:
        data["directory_traversal"] = {
            "base_url": traversal.base_url,
            "attempts": traversal.attempts,
            "findings": [
                {"param": f.param, "payload": f.payload, "indicator": f.indicator,
                 "severity": f.severity}
                for f in traversal.findings
            ],
        }
    if cors:
        data["cors"] = {
            "base_url": cors.base_url,
            "findings": [
                {"origin_sent": f.origin_sent, "acao": f.acao_header,
                 "acac": f.acac_header, "severity": f.severity}
                for f in cors.findings
            ],
        }
    if redirect:
        data["open_redirect"] = {
            "base_url": redirect.base_url,
            "attempts": redirect.attempts,
            "findings": [
                {"param": f.param, "payload": f.payload, "location": f.location,
                 "severity": f.severity}
                for f in redirect.findings
            ],
        }
    return data


def nmap_to_dict(result) -> dict:
    return {
        "type": "nmap_scan",
        "timestamp": datetime.now().isoformat(),
        "target": result.target,
        "duration_s": result.duration_s,
        "hosts": [
            {
                "ip": h.ip,
                "hostname": h.hostname,
                "os_guess": h.os_guess,
                "ports": [
                    {"port": p.port, "protocol": p.protocol, "state": p.state,
                     "service": p.service, "version": p.version}
                    for p in h.ports
                ],
            }
            for h in result.hosts
        ],
        "error": result.error,
    }


def hash_to_dict(result) -> dict:
    return {
        "type": "hash_crack",
        "timestamp": datetime.now().isoformat(),
        "hash_value": result.hash_value,
        "hash_type": result.hash_type,
        "found": result.found,
        "plaintext": result.plaintext,
        "attempts": result.attempts,
        "duration_s": result.duration_s,
        "error": result.error,
    }


def exploit_to_dict(suggestions: list, open_ports: list) -> dict:
    return {
        "type": "exploit_suggest",
        "timestamp": datetime.now().isoformat(),
        "open_ports": open_ports,
        "suggestions": [
            {
                "cve_id": s.cve_id,
                "title": s.title,
                "service": s.service,
                "port": s.port,
                "severity": s.severity,
                "metasploit_module": s.metasploit_module,
                "affected_versions": getattr(s, 'affected_versions', ''),
            }
            for s in suggestions
        ],
    }


def email_to_dict(result) -> dict:
    return {
        "type": "email_analysis",
        "timestamp": datetime.now().isoformat(),
        "from": result.from_addr,
        "reply_to": result.reply_to,
        "return_path": result.return_path,
        "spf": result.spf,
        "dkim": result.dkim,
        "dmarc": result.dmarc,
        "originating_ip": result.originating_ip,
        "risk_score": getattr(result, 'risk_score', 0),
        "findings": [
            {"severity": f.severity, "title": f.title, "detail": f.detail}
            for f in result.findings
        ],
        "suspicious_headers": result.suspicious_headers,
    }


def sniffer_to_dict(result, filter_ip: str = "", filter_proto: str = "") -> dict:
    return {
        "type": "packet_capture",
        "timestamp": datetime.now().isoformat(),
        "filter_ip": filter_ip,
        "filter_proto": filter_proto,
        "duration_s": result.duration_s,
        "packet_count": len(result.packets),
        "packets": [
            {
                "src_ip": p.src_ip, "dst_ip": p.dst_ip,
                "protocol": p.protocol,
                "src_port": p.src_port, "dst_port": p.dst_port,
                "length": p.length, "info": p.info,
            }
            for p in result.packets[:500]
        ],
        "error": result.error,
    }


def cve_to_dict(result) -> dict:
    return {
        "type": "cve_scan",
        "timestamp": datetime.now().isoformat(),
        "host": result.host,
        "duration_s": result.duration_s,
        "local_db_updated": getattr(result, "local_db_updated", ""),
        "matches": [
            {
                "cve_id": m.cve_id,
                "severity": m.severity,
                "cvss": m.cvss,
                "description": m.description,
                "port": m.port,
                "service": m.service,
                "source": m.source,
                "confidence": m.confidence,
                "affected_versions": m.affected_versions,
            }
            for m in result.matches
        ],
        "error": result.error,
    }


def subdomain_takeover_to_dict(domain: str, results: list[dict], duration_s: float = 0.0) -> dict:
    return {
        "type": "subdomain_takeover",
        "timestamp": datetime.now().isoformat(),
        "domain": domain,
        "duration_s": duration_s,
        "findings": results,
    }


def osint_to_dict(domain: str, results: dict, duration_s: float = 0.0) -> dict:
    return {
        "type": "osint",
        "timestamp": datetime.now().isoformat(),
        "domain": domain,
        "duration_s": duration_s,
        "subdomains": results.get("subdomains", []),
        "emails": results.get("emails", []),
        "ips": results.get("ips", []),
        "reverse_ips": results.get("reverse_ips", []),
    }


def fuzzer_to_dict(target_url: str, results: list[dict], duration_s: float = 0.0) -> dict:
    return {
        "type": "payload_fuzz",
        "timestamp": datetime.now().isoformat(),
        "target_url": target_url,
        "duration_s": duration_s,
        "total_payloads": len(results),
        "hits": [r for r in results if r.get("hit")],
        "results": results,
    }


def threat_model_to_dict(assets: list, processes: list, threats: list) -> dict:
    return {
        "type": "threat_model",
        "timestamp": datetime.now().isoformat(),
        "assets": assets,
        "processes": processes,
        "threats": threats,
    }


def _html_escape(text: str) -> str:
    return (text.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#x27;"))


_SEV_HTML_COLORS = {
    "critical": "#ff4444", "high": "#ff8800", "medium": "#ffaa00",
    "low": "#00d4ff", "info": "#8b949e",
}
_GRADE_HTML_COLORS = {"A": "#00ff88", "B": "#00ff88", "C": "#ffaa00", "D": "#ff8800", "F": "#ff4444"}


def _html_risk_summary(sections: list[dict]) -> str:
    from core import scoring
    severities: list[str] = []
    for s in sections:
        severities += scoring.severities_from(s)
    summ = scoring.summarize(severities)
    if summ["total"] == 0:
        return ('<div class="card"><h2>Yönetici Özeti</h2>'
                '<p style="color:#8b949e">Severity taşıyan bulgu yok.</p></div>')

    counts = summ["counts"]
    total = summ["total"]
    bars = ""
    for sev in ("critical", "high", "medium", "low", "info"):
        n = counts[sev]
        if n == 0:
            continue
        pct = max(4, round(n / total * 100))
        color = _SEV_HTML_COLORS[sev]
        bars += (
            f'<div class="bar-row"><span class="bar-label">{sev.upper()}</span>'
            f'<div class="bar"><div class="bar-fill" style="width:{pct}%;background:{color}"></div></div>'
            f'<span class="bar-count">{n}</span></div>'
        )
    grade_color = _GRADE_HTML_COLORS.get(summ["grade"], "#8b949e")
    return (
        '<div class="card"><h2>Yönetici Özeti</h2>'
        f'<div class="risk"><span class="risk-score">{summ["risk_score"]}<small>/100</small></span>'
        f'<span class="grade" style="background:{grade_color}">{summ["grade"]}</span>'
        f'<span class="risk-total">{total} bulgu</span></div>'
        f'<div class="bars">{bars}</div></div>'
    )


def build_html_report(sections: list[dict]) -> str:
    summary_html = _html_risk_summary(sections)
    rows = ""
    for s in sections:
        title = _html_escape(s.get("type", "").replace("_", " ").title())
        body = _html_escape(json.dumps(s, indent=2, ensure_ascii=False, default=str))
        rows += f"<h2>{title}</h2>"
        rows += f"<pre>{body}</pre>"

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
<title>PenTool Rapor — {_html_escape(now)}</title>
<style>
  body{{background:#0d1117;color:#e6edf3;font-family:'Segoe UI',sans-serif;padding:32px;}}
  h1{{color:#00d4ff;}} h2{{color:#00ff88;border-bottom:1px solid #30363d;padding-bottom:4px;}}
  pre{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;
       overflow-x:auto;font-family:Consolas,monospace;font-size:13px;white-space:pre-wrap;word-break:break-all;}}
  .card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:24px;}}
  .risk{{display:flex;align-items:center;gap:16px;margin:12px 0;}}
  .risk-score{{font-size:40px;font-weight:700;color:#e6edf3;}}
  .risk-score small{{font-size:16px;color:#8b949e;}}
  .grade{{font-size:24px;font-weight:700;color:#0d1117;border-radius:8px;padding:4px 16px;}}
  .risk-total{{color:#8b949e;}}
  .bar-row{{display:flex;align-items:center;gap:10px;margin:6px 0;}}
  .bar-label{{width:90px;font-size:12px;color:#8b949e;}}
  .bar{{flex:1;background:#0d1117;border-radius:4px;height:16px;overflow:hidden;}}
  .bar-fill{{height:100%;}}
  .bar-count{{width:36px;text-align:right;font-size:13px;}}
</style>
</head>
<body>
<h1>PenTool — Güvenlik Raporu</h1>
<p style="color:#8b949e">Sürüm: {_html_escape(APP_VERSION)} | Oluşturulma: {_html_escape(now)}</p>
{summary_html}
{rows}
</body></html>"""


def save_html(sections: list[dict], name: str = "report") -> str:
    ensure_dirs()
    html = build_html_report(sections)
    path = REPORTS_DIR / f"{name}_{_timestamp()}.html"
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return str(path)
