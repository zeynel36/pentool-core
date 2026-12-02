"""PenTool komut satırı arayüzü (başsız / headless).

GUI olmadan script, CI veya sunucuda tarama çalıştırmak için. Çekirdek tarama
fonksiyonlarını kullanır; kapsam (scope) ve denetim (audit) kontrolleri olduğu
gibi geçerlidir (bkz. core/authorization.py).

Örnekler:
    python cli.py port example.com --ports 1-1000 --json
    python cli.py web https://example.com --save
    python cli.py vuln 10.0.0.5
    python cli.py ssl example.com --port 443
    python cli.py dns example.com
    python cli.py audit --limit 20

Çıkış kodları (CI kapıları için):
    0 = temiz (bulgu yok)   1 = hata   2 = en az bir bulgu/açık port bulundu
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from core import authorization as authz
from core import scoring
from core.authorization import read_audit_log
from utils import reporter


def _finish(args, data: dict, findings: list, kind: str, label: str) -> int:
    risk = scoring.summarize_report(data)
    if risk["total"]:
        data = dict(data, risk=risk)  # JSON çıktısına risk özetini ekle

    if args.save:
        path = reporter.save_json(data, kind)
        print(f"[+] Rapor kaydedildi: {path}", file=sys.stderr)

    # Kalıcı geçmiş: bulguları findings veritabanına yaz (varsayılan açık).
    if not args.no_persist and not data.get("error"):
        try:
            from core.findings_db import persist_scan
            n = persist_scan(data)
            if n:
                print(f"[+] {n} bulgu veritabanına kaydedildi.", file=sys.stderr)
        except Exception as e:  # noqa: BLE001 — kalıcılık taramayı bloke etmesin
            print(f"[!] Veritabanına yazılamadı: {e}", file=sys.stderr)

    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    else:
        if data.get("error"):
            print(f"[-] Hata: {data['error']}", file=sys.stderr)
        else:
            print(f"[+] {label}: {len(findings)} bulgu/sonuç ({data.get('duration_s', 0)}s)")
            if risk["total"]:
                c = risk["counts"]
                print(f"[+] Risk: {risk['risk_score']}/100 ({risk['grade']}) — "
                      f"critical:{c['critical']} high:{c['high']} medium:{c['medium']} "
                      f"low:{c['low']} info:{c['info']}")
            for item in findings[:50]:
                print(f"    - {item}")

    if data.get("error"):
        return 1
    return 2 if findings else 0


def cmd_port(args) -> int:
    from core.scanner import scan_ports
    from utils.helpers import port_range_parse
    ports = port_range_parse(args.ports)
    result = scan_ports(args.target, ports, timeout=args.timeout, threads=args.threads)
    data = reporter.port_scan_to_dict(result)
    lines = [f"{p['port']}/{p['service']} {p['banner'][:40]}" for p in data["open_ports"]]
    return _finish(args, data, lines, "port_scan", "Açık port")


def cmd_web(args) -> int:
    from core.web import scan_web
    result = scan_web(args.target)
    data = reporter.web_to_dict(result)
    lines = [f"[{f['severity']}] {f['type']} {f['url']}" for f in data["findings"]]
    return _finish(args, data, lines, "web_scan", "Web bulgusu")


def cmd_vuln(args) -> int:
    from core.vuln import scan_vulnerabilities
    result = scan_vulnerabilities(args.target)
    data = reporter.vuln_to_dict(result)
    lines = [f"[{v['severity']}] {v['title']}" for v in data["vulnerabilities"]]
    return _finish(args, data, lines, "vuln_scan", "Zafiyet")


def cmd_ssl(args) -> int:
    from core.ssl_analyzer import analyze_ssl
    result = analyze_ssl(args.target, port=args.port)
    data = reporter.ssl_to_dict(result)
    lines = [f"[{f['severity']}] {f['title']}" for f in data["findings"]]
    return _finish(args, data, lines, "ssl_analysis", "SSL bulgusu")


def cmd_dns(args) -> int:
    from core.dns import lookup_dns
    result = lookup_dns(args.target)
    data = reporter.dns_to_dict(result)
    lines = [f"{r['type']} {r['value']}" for r in data.get("records", [])]
    lines += [f"subdomain: {s}" for s in data.get("subdomains", [])]
    return _finish(args, data, lines, "dns_lookup", "DNS kaydı")


def cmd_net(args) -> int:
    from core.network import discover_network
    result = discover_network(args.target)
    data = reporter.network_to_dict(result)
    lines = [f"{h['ip']} {h['hostname']} {h.get('os_hint', '')}" for h in data["hosts"]]
    return _finish(args, data, lines, "network_discovery", "Aktif host")


def cmd_full(args) -> int:
    from core import orchestrator
    res = orchestrator.run_full_scan(args.target, ports=args.ports, do_web=not args.no_web)
    data = orchestrator.to_dict(res)

    if args.save:
        path = reporter.save_json(data, "full_scan")
        print(f"[+] Rapor kaydedildi: {path}", file=sys.stderr)

    # Her aşamanın bulgularını veritabanına yaz
    if not args.no_persist and not data.get("error"):
        try:
            from core.findings_db import persist_scan
            total = sum(persist_scan(stage) for stage in data["stages"].values())
            if total:
                print(f"[+] {total} bulgu veritabanına kaydedildi.", file=sys.stderr)
        except Exception as e:  # noqa: BLE001
            print(f"[!] Veritabanına yazılamadı: {e}", file=sys.stderr)

    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    else:
        if data.get("error"):
            print(f"[-] Hata: {data['error']}", file=sys.stderr)
        else:
            stages = data["stages"]
            ports = len(stages.get("port_scan", {}).get("open_ports", []))
            vulns = len(stages.get("vuln_scan", {}).get("vulnerabilities", []))
            cves = len(stages.get("cve_scan", {}).get("matches", []))
            webf = len(stages.get("web_scan", {}).get("findings", []))
            risk = data["risk"]
            c = risk["counts"]
            print(f"[+] Tam tarama — {args.target} ({data['duration_s']}s)")
            print(f"    Açık port: {ports}  Zafiyet: {vulns}  CVE: {cves}  Web bulgusu: {webf}")
            print(f"[+] Risk: {risk['risk_score']}/100 ({risk['grade']}) — "
                  f"critical:{c['critical']} high:{c['high']} medium:{c['medium']} "
                  f"low:{c['low']} info:{c['info']}")

    if data.get("error"):
        return 1
    return 2 if data["risk"]["total"] else 0


def cmd_report(args) -> int:
    from core.config import REPORTS_DIR
    files = sorted(REPORTS_DIR.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True)
    if not files:
        print("[-] reports/ dizininde kayıtlı tarama (JSON) yok. Önce --save ile tarama yapın.",
              file=sys.stderr)
        return 1

    fmt = args.format
    lang = getattr(args, "lang", None)
    outputs = []
    pro_missing = []

    def _build_html():
        from utils.reporter import save_html
        sections = []
        for f in files:
            try:
                sections.append(json.loads(f.read_text(encoding="utf-8")))
            except Exception:
                continue
        return save_html(sections)

    # PDF ve DOCX müşteri raporu Pro sürümdedir; yoksa HTML'e düşülür.
    if fmt in ("pdf", "all"):
        try:
            from utils.pdf_reporter import generate_pdf
            outputs.append(generate_pdf(json_files=files, lang=lang))
        except ImportError:
            pro_missing.append("PDF")
    if fmt in ("html", "all"):
        outputs.append(_build_html())
    if fmt in ("docx", "all"):
        try:
            from utils.docx_reporter import generate_docx
            outputs.append(generate_docx(lang=lang))
        except ImportError:
            pro_missing.append("DOCX")

    if pro_missing:
        print(f"[i] {', '.join(pro_missing)} müşteri raporu Pro sürümdedir. "
              f"Ücretsiz sürüm JSON/HTML üretir.", file=sys.stderr)
        if not outputs:  # kullanıcı yalnızca Pro biçim istedi → HTML'e düş
            outputs.append(_build_html())

    for o in outputs:
        print(f"[+] Rapor: {o}")
    return 0


def cmd_audit(args) -> int:
    entries = read_audit_log(limit=args.limit)
    if args.json:
        print(json.dumps(entries, ensure_ascii=False, indent=2, default=str))
    else:
        if not entries:
            print("[!] Denetim kaydı boş.")
        for e in entries:
            flag = "OK " if e.get("allowed") else "RED"
            print(f"  {e.get('ts', '')}  {flag}  {e.get('scan_type', ''):18} {e.get('target', '')}")
    return 0


# Yetki onayı gerektiren (gerçek hedefe tarama yapan) komutlar.
_SCAN_COMMANDS = {"port", "full", "web", "vuln", "ssl", "dns", "net"}


def _ensure_consent(args) -> int | None:
    """Tarama komutlarından önce yetki onayını zorlar.

    Onay yoksa ve --i-am-authorized verilmemişse yasal uyarıyı yazdırıp 1 döner
    (çağıran taramayı başlatmaz). --i-am-authorized ilk kez verildiğinde onayı
    kalıcı kaydeder. Tarama dışı komutlar (report, audit) etkilenmez.
    """
    if getattr(args, "command", None) not in _SCAN_COMMANDS:
        return None
    if authz.has_acknowledged():
        return None
    if getattr(args, "i_am_authorized", False):
        authz.record_acknowledgment("cli")
        return None
    print(authz.AUTH_WARNING, file=sys.stderr)
    print("\nDevam etmek için yetkili olduğunuzu --i-am-authorized ile onaylayın.\n"
          "To proceed, confirm you are authorized with --i-am-authorized.",
          file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pentool-cli",
        description="PenTool başsız komut satırı arayüzü (yalnızca yetkili hedeflerde kullanın).",
    )
    # Ortak seçenekler — alt komuttan SONRA da yazılabilsin diye parent parser.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="Sonucu JSON olarak yazdır")
    common.add_argument("--save", action="store_true", help="Raporu reports/ dizinine kaydet")
    common.add_argument("--no-persist", action="store_true",
                        help="Bulguları findings veritabanına KAYDETME")
    common.add_argument("--enforce-scope", action="store_true",
                        help="Kapsam zorlamasını aç: scope dışı hedefi reddet")
    common.add_argument("--scope-file",
                        help="Kapsam dosyası yolu (varsayılan: veri dizini/scope.txt)")
    common.add_argument("--i-am-authorized", action="store_true",
                        help="Hedefi test etmeye yetkili olduğunuzu onaylar "
                             "(yasal uyarı; ilk taramadan önce bir kez gerekir)")

    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("port", parents=[common], help="TCP port tarama")
    sp.add_argument("target")
    sp.add_argument("--ports", default="1-1000")
    sp.add_argument("--timeout", type=float, default=0.8)
    sp.add_argument("--threads", type=int, default=200)
    sp.set_defaults(func=cmd_port)

    sf = sub.add_parser("full", parents=[common],
                        help="Tam tarama: port → zafiyet → CVE → web zinciri")
    sf.add_argument("target")
    sf.add_argument("--ports", default="1-1000")
    sf.add_argument("--no-web", action="store_true", help="Web taramasını atla")
    sf.set_defaults(func=cmd_full)

    sw = sub.add_parser("web", parents=[common], help="Web zafiyet taraması")
    sw.add_argument("target")
    sw.set_defaults(func=cmd_web)

    sv = sub.add_parser("vuln", parents=[common], help="Servis/yapılandırma zafiyet taraması")
    sv.add_argument("target")
    sv.set_defaults(func=cmd_vuln)

    ss = sub.add_parser("ssl", parents=[common], help="SSL/TLS analizi")
    ss.add_argument("target")
    ss.add_argument("--port", type=int, default=443)
    ss.set_defaults(func=cmd_ssl)

    sd = sub.add_parser("dns", parents=[common], help="DNS ve alt alan adı keşfi")
    sd.add_argument("target")
    sd.set_defaults(func=cmd_dns)

    sn = sub.add_parser("net", parents=[common], help="CIDR ağ keşfi")
    sn.add_argument("target", help="CIDR, ör. 192.168.1.0/24")
    sn.set_defaults(func=cmd_net)

    sr = sub.add_parser("report", parents=[common],
                        help="Kayıtlı taramalardan rapor üret (pdf/html/docx)")
    sr.add_argument("--format", choices=["pdf", "html", "docx", "all"], default="pdf")
    sr.add_argument("--lang", choices=["tr", "en"], default=None,
                    help="Rapor dili (varsayılan: arayüz dili / ayar)")
    sr.set_defaults(func=cmd_report)

    sa = sub.add_parser("audit", parents=[common], help="Denetim (audit) kaydını göster")
    sa.add_argument("--limit", type=int, default=50)
    sa.set_defaults(func=cmd_audit)

    return p


def main(argv: list[str] | None = None) -> int:
    # Windows konsolunda (cp1254) Türkçe karakterler UnicodeEncodeError veriyor;
    # çıktıyı UTF-8'e sabitle. reconfigure yoksa (ör. test yakalayıcısı) atla.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass

    parser = build_parser()
    args = parser.parse_args(argv)

    # Kapsam (scope) ayarlarını komut satırından uygula — authorize_scan bunları
    # çağrı anında config'ten okur.
    import core.config as cfg
    if getattr(args, "scope_file", None):
        cfg.SCOPE_FILE = Path(args.scope_file)
    if getattr(args, "enforce_scope", False):
        cfg.ENFORCE_SCOPE = True

    gate = _ensure_consent(args)
    if gate is not None:
        return gate

    try:
        return args.func(args)
    except ValueError as e:
        print(f"[-] Geçersiz girdi: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[!] İptal edildi.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
