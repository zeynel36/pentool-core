"""core/orchestrator.py — tam tarama zincirleme testleri (alt taramalar mock'lu)."""

from dataclasses import dataclass, field

from core import orchestrator


@dataclass
class _Port:
    port: int
    service: str = "http"
    banner: str = ""
    state: str = "open"
    latency_ms: float = 1.0


@dataclass
class _ScanResult:
    host: str = "example.com"
    ip: str = "1.2.3.4"
    open_ports: list = field(default_factory=list)
    total_scanned: int = 1000
    duration_s: float = 0.1
    error: str = ""
    cancelled: bool = False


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
class _CVEResult:
    host: str = "example.com"
    duration_s: float = 0.1
    error: str = ""
    cancelled: bool = False
    matches: list = field(default_factory=list)
    local_db_updated: str = "2026-11-14"


@dataclass
class _WebResult:
    base_url: str = "http://example.com"
    duration_s: float = 0.1
    error: str = ""
    cancelled: bool = False
    findings: list = field(default_factory=list)


def _wire(monkeypatch, ports, web_capture=None):
    monkeypatch.setattr("core.scanner.scan_ports", lambda *a, **k: _ScanResult(open_ports=ports))
    monkeypatch.setattr("core.vuln.scan_vulnerabilities",
                        lambda *a, **k: _VulnResult(vulnerabilities=[_Vuln("Telnet", "critical")]))
    monkeypatch.setattr("core.cve.match_cves", lambda *a, **k: _CVEResult())

    def fake_web(url, **k):
        if web_capture is not None:
            web_capture.append(url)
        return _WebResult(base_url=url)
    monkeypatch.setattr("core.web.scan_web", fake_web)


class TestRunFullScan:
    def test_chains_all_stages_when_web_port_open(self, monkeypatch):
        captured = []
        _wire(monkeypatch, [_Port(80, "http"), _Port(22, "ssh")], captured)
        res = orchestrator.run_full_scan("example.com", ports="22,80")
        assert set(res.stages) == {"port_scan", "vuln_scan", "cve_scan", "web_scan"}
        assert captured == ["http://example.com"]  # 80 açık → http

    def test_https_scheme_when_443_open(self, monkeypatch):
        captured = []
        _wire(monkeypatch, [_Port(443, "https")], captured)
        orchestrator.run_full_scan("example.com", ports="443")
        assert captured == ["https://example.com"]

    def test_web_skipped_when_no_web_port(self, monkeypatch):
        _wire(monkeypatch, [_Port(22, "ssh")])
        res = orchestrator.run_full_scan("example.com", ports="22")
        assert "web_scan" not in res.stages
        assert "vuln_scan" in res.stages and "cve_scan" in res.stages

    def test_no_web_flag_skips_web(self, monkeypatch):
        captured = []
        _wire(monkeypatch, [_Port(80, "http")], captured)
        res = orchestrator.run_full_scan("example.com", ports="80", do_web=False)
        assert "web_scan" not in res.stages
        assert captured == []

    def test_port_scan_error_short_circuits(self, monkeypatch):
        monkeypatch.setattr("core.scanner.scan_ports",
                            lambda *a, **k: _ScanResult(error="DNS çözümlenemedi"))
        res = orchestrator.run_full_scan("bad.host")
        assert res.error
        assert set(res.stages) == {"port_scan"}

    def test_invalid_ports_error(self, monkeypatch):
        _wire(monkeypatch, [_Port(80)])
        res = orchestrator.run_full_scan("example.com", ports="notaport")
        assert res.error and res.stages == {}


class TestToDict:
    def test_aggregates_risk_across_stages(self, monkeypatch):
        _wire(monkeypatch, [_Port(80, "http")])
        res = orchestrator.run_full_scan("example.com", ports="80")
        data = orchestrator.to_dict(res)
        assert data["type"] == "full_scan"
        # vuln aşaması critical taşıyor → risk > 0
        assert data["risk"]["total"] >= 1
        assert data["risk"]["worst"] == "critical"
