"""cli.py — kalıcılık (findings DB) ve kapsam (scope) bayrakları."""

from dataclasses import dataclass, field

import cli


@dataclass
class _Vuln:
    title: str
    severity: str
    port: int = 0
    service: str = ""
    description: str = ""
    recommendation: str = ""


@dataclass
class _VulnResult:
    host: str = "example.com"
    duration_s: float = 0.1
    error: str = ""
    cancelled: bool = False
    vulnerabilities: list = field(default_factory=list)


@dataclass
class _ScanResult:
    host: str = "example.com"
    ip: str = "1.2.3.4"
    open_ports: list = field(default_factory=list)
    total_scanned: int = 1
    duration_s: float = 0.1
    error: str = ""
    cancelled: bool = False


class TestPersistence:
    def test_vuln_findings_are_persisted(self, monkeypatch):
        monkeypatch.setattr("core.vuln.scan_vulnerabilities",
                            lambda *a, **k: _VulnResult(vulnerabilities=[_Vuln("Açık Telnet", "critical")]))
        rc = cli.main(["vuln", "example.com"])
        assert rc == 2
        from core.findings_db import get_findings
        rows = get_findings()
        assert any(r["title"] == "Açık Telnet" and r["severity"] == "critical" for r in rows)

    def test_no_persist_flag_skips_db(self, monkeypatch):
        monkeypatch.setattr("core.vuln.scan_vulnerabilities",
                            lambda *a, **k: _VulnResult(vulnerabilities=[_Vuln("X", "high")]))
        cli.main(["vuln", "example.com", "--no-persist"])
        from core.findings_db import get_findings
        assert get_findings() == []

    def test_risk_summary_in_json(self, monkeypatch, capsys):
        import json
        monkeypatch.setattr("core.vuln.scan_vulnerabilities",
                            lambda *a, **k: _VulnResult(vulnerabilities=[_Vuln("X", "critical")]))
        cli.main(["vuln", "example.com", "--json", "--no-persist"])
        parsed = json.loads(capsys.readouterr().out)
        assert parsed["risk"]["grade"] == "D" and parsed["risk"]["worst"] == "critical"


class TestScopeFlags:
    def test_enforce_scope_flag_sets_config(self, monkeypatch):
        import core.config as cfg
        seen = {}

        def fake(*a, **k):
            seen["enforce"] = cfg.ENFORCE_SCOPE
            return _ScanResult()
        monkeypatch.setattr("core.scanner.scan_ports", fake)
        cli.main(["port", "example.com", "--enforce-scope"])
        assert seen["enforce"] is True

    def test_scope_file_flag_sets_config(self, monkeypatch, tmp_path):
        import core.config as cfg
        f = tmp_path / "s.txt"
        f.write_text("example.com\n", encoding="utf-8")
        seen = {}

        def fake(*a, **k):
            seen["sf"] = str(cfg.SCOPE_FILE)
            return _ScanResult()
        monkeypatch.setattr("core.scanner.scan_ports", fake)
        cli.main(["port", "example.com", "--scope-file", str(f)])
        assert seen["sf"] == str(f)

    def test_real_scan_blocked_out_of_scope(self, monkeypatch, capsys):
        import json
        # Gerçek scan_ports (mock yok): authorize_scan kapsam dışı hedefi reddetmeli.
        rc = cli.main(["port", "evil.example.net", "--enforce-scope", "--json", "--no-persist"])
        assert rc == 1
        parsed = json.loads(capsys.readouterr().out)
        assert "kapsam" in parsed["error"].lower()
