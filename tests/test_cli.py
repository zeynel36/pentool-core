"""cli.py — komut dağıtımı, çıkış kodları ve çıktı biçimi testleri.

Çekirdek tarama fonksiyonları mock'lanır; CLI'nin doğru fonksiyonu çağırdığı,
doğru çıkış kodunu döndürdüğü ve JSON/metin çıktısını ürettiği doğrulanır.
"""

import json
from dataclasses import dataclass, field

import pytest

import cli

# ── Sahte sonuç nesneleri ──────────────────────────────────────────────────

@dataclass
class _Port:
    port: int
    state: str = "open"
    service: str = "http"
    banner: str = ""
    latency_ms: float = 1.0


@dataclass
class _ScanResult:
    host: str = "example.com"
    ip: str = "1.2.3.4"
    open_ports: list = field(default_factory=list)
    total_scanned: int = 1000
    duration_s: float = 0.5
    error: str = ""
    cancelled: bool = False


class TestPortCommand:
    def test_open_ports_exit_code_2(self, monkeypatch, capsys):
        monkeypatch.setattr("core.scanner.scan_ports",
                            lambda *a, **k: _ScanResult(open_ports=[_Port(80), _Port(443, service="https")]))
        rc = cli.main(["port", "example.com", "--ports", "80,443"])
        assert rc == 2
        out = capsys.readouterr().out
        assert "80/http" in out

    def test_no_ports_exit_code_0(self, monkeypatch):
        monkeypatch.setattr("core.scanner.scan_ports", lambda *a, **k: _ScanResult())
        assert cli.main(["port", "example.com"]) == 0

    def test_error_exit_code_1(self, monkeypatch):
        monkeypatch.setattr("core.scanner.scan_ports",
                            lambda *a, **k: _ScanResult(error="DNS çözümlenemedi"))
        assert cli.main(["port", "bad.host"]) == 1

    def test_json_output_is_valid(self, monkeypatch, capsys):
        monkeypatch.setattr("core.scanner.scan_ports",
                            lambda *a, **k: _ScanResult(open_ports=[_Port(22, service="ssh")]))
        cli.main(["port", "example.com", "--json"])
        parsed = json.loads(capsys.readouterr().out)
        assert parsed["type"] == "port_scan"
        assert parsed["open_ports"][0]["port"] == 22

    def test_invalid_port_range_exit_1(self, monkeypatch):
        monkeypatch.setattr("core.scanner.scan_ports", lambda *a, **k: _ScanResult())
        assert cli.main(["port", "example.com", "--ports", "abc"]) == 1


class TestAuditCommand:
    def test_empty_audit_exit_0(self, monkeypatch, capsys):
        monkeypatch.setattr("cli.read_audit_log", lambda limit=50: [])
        assert cli.main(["audit"]) == 0
        assert "boş" in capsys.readouterr().out.lower()

    def test_audit_json(self, monkeypatch, capsys):
        monkeypatch.setattr("cli.read_audit_log",
                            lambda limit=50: [{"ts": "t", "allowed": True, "scan_type": "port_scan", "target": "x"}])
        cli.main(["audit", "--json"])
        parsed = json.loads(capsys.readouterr().out)
        assert parsed[0]["scan_type"] == "port_scan"


class TestParser:
    def test_no_command_errors(self):
        with pytest.raises(SystemExit):
            cli.main([])

    def test_ssl_port_default(self, monkeypatch):
        captured = {}

        def fake_ssl(host, port=443, **k):
            captured["port"] = port
            return type("R", (), {"host": host, "port": port, "protocol": "", "cipher": "",
                                   "duration_s": 0.0, "cert": None, "findings": [], "error": ""})()
        monkeypatch.setattr("core.ssl_analyzer.analyze_ssl", fake_ssl)
        cli.main(["ssl", "example.com"])
        assert captured["port"] == 443
