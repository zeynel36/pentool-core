"""cli.py — 'full' komutu dağıtım, çıkış kodu ve kalıcılık testleri."""

import json

import cli
from core.orchestrator import FullScanResult


def _full_result():
    return FullScanResult(
        target="example.com",
        duration_s=1.2,
        stages={
            "port_scan": {"type": "port_scan", "open_ports": [{"port": 80, "service": "http", "banner": ""}]},
            "vuln_scan": {"type": "vulnerability_scan",
                          "vulnerabilities": [{"title": "T", "severity": "critical", "port": 80,
                                               "service": "http", "description": "d", "recommendation": "r"}]},
            "cve_scan": {"type": "cve_scan", "matches": []},
        },
    )


class TestFullCommand:
    def test_findings_exit_2_and_persist(self, monkeypatch):
        monkeypatch.setattr("core.orchestrator.run_full_scan", lambda *a, **k: _full_result())
        rc = cli.main(["full", "example.com"])
        assert rc == 2
        from core.findings_db import get_findings
        assert any(r["title"] == "T" for r in get_findings())

    def test_json_includes_risk_and_stages(self, monkeypatch, capsys):
        monkeypatch.setattr("core.orchestrator.run_full_scan", lambda *a, **k: _full_result())
        cli.main(["full", "example.com", "--json", "--no-persist"])
        parsed = json.loads(capsys.readouterr().out)
        assert parsed["type"] == "full_scan"
        assert "vuln_scan" in parsed["stages"]
        assert parsed["risk"]["worst"] == "critical"

    def test_error_exit_1(self, monkeypatch):
        monkeypatch.setattr("core.orchestrator.run_full_scan",
                            lambda *a, **k: FullScanResult(target="x", error="DNS çözümlenemedi",
                                                           stages={"port_scan": {"type": "port_scan"}}))
        assert cli.main(["full", "x", "--no-persist"]) == 1

    def test_no_persist_skips_db(self, monkeypatch):
        monkeypatch.setattr("core.orchestrator.run_full_scan", lambda *a, **k: _full_result())
        cli.main(["full", "example.com", "--no-persist"])
        from core.findings_db import get_findings
        assert get_findings() == []
