"""core/authorization.py — kapsam (scope) ve denetim (audit) testleri."""

import json

import pytest

from core import authorization as authz
from core import config as cfg


@pytest.fixture
def scope_file(tmp_path, monkeypatch):
    f = tmp_path / "scope.txt"
    monkeypatch.setattr(cfg, "SCOPE_FILE", f, raising=False)
    monkeypatch.setattr(cfg, "AUDIT_DIR", tmp_path / "audit", raising=False)
    return f


class TestExtractHost:
    def test_plain_host(self):
        assert authz.extract_host("example.com") == "example.com"

    def test_url(self):
        assert authz.extract_host("https://example.com/path?q=1") == "example.com"

    def test_host_port(self):
        assert authz.extract_host("example.com:8443") == "example.com"

    def test_cidr_strips_mask(self):
        assert authz.extract_host("192.168.1.0/24") == "192.168.1.0"

    def test_case_normalized(self):
        assert authz.extract_host("Example.COM") == "example.com"


class TestScopeMatching:
    def test_exact_host(self, scope_file):
        scope_file.write_text("example.com\n", encoding="utf-8")
        assert authz.is_in_scope("example.com") is True
        assert authz.is_in_scope("other.com") is False

    def test_wildcard_matches_sub_and_root(self, scope_file):
        scope_file.write_text("*.example.com\n", encoding="utf-8")
        assert authz.is_in_scope("api.example.com") is True
        assert authz.is_in_scope("example.com") is True
        assert authz.is_in_scope("evil.com") is False

    def test_cidr_block(self, scope_file):
        scope_file.write_text("10.0.0.0/24\n", encoding="utf-8")
        assert authz.is_in_scope("10.0.0.5") is True
        assert authz.is_in_scope("10.0.1.5") is False

    def test_comments_and_blanks_ignored(self, scope_file):
        scope_file.write_text("# yorum\n\nexample.com  # satır içi\n", encoding="utf-8")
        assert authz.load_scope() == ["example.com"]

    def test_localhost_always_in_scope(self, scope_file):
        scope_file.write_text("example.com\n", encoding="utf-8")
        assert authz.is_in_scope("127.0.0.1") is True
        assert authz.is_in_scope("localhost") is True

    def test_missing_scope_file_is_empty(self, scope_file):
        assert authz.load_scope() == []


class TestAuthorizeScan:
    def test_enforcement_off_always_allows(self, scope_file, monkeypatch):
        monkeypatch.setattr(cfg, "ENFORCE_SCOPE", False, raising=False)
        ok, msg = authz.authorize_scan("port_scan", "anything.com")
        assert ok is True
        assert msg == ""

    def test_enforcement_on_blocks_out_of_scope(self, scope_file, monkeypatch):
        scope_file.write_text("example.com\n", encoding="utf-8")
        monkeypatch.setattr(cfg, "ENFORCE_SCOPE", True, raising=False)
        ok, msg = authz.authorize_scan("port_scan", "evil.com")
        assert ok is False
        assert "kapsam" in msg.lower()

    def test_enforcement_on_allows_in_scope(self, scope_file, monkeypatch):
        scope_file.write_text("example.com\n", encoding="utf-8")
        monkeypatch.setattr(cfg, "ENFORCE_SCOPE", True, raising=False)
        ok, _ = authz.authorize_scan("port_scan", "https://example.com/x")
        assert ok is True


class TestAuditLog:
    def test_every_scan_is_recorded_even_when_off(self, scope_file, monkeypatch):
        monkeypatch.setattr(cfg, "ENFORCE_SCOPE", False, raising=False)
        authz.authorize_scan("port_scan", "example.com")
        authz.authorize_scan("web_scan", "example.org")
        entries = authz.read_audit_log()
        assert len(entries) == 2
        assert entries[0]["target"] == "example.org"  # en yeni önce
        assert entries[0]["scan_type"] == "web_scan"
        assert all("user" in e and "ts" in e for e in entries)

    def test_blocked_scan_recorded_as_not_allowed(self, scope_file, monkeypatch):
        scope_file.write_text("example.com\n", encoding="utf-8")
        monkeypatch.setattr(cfg, "ENFORCE_SCOPE", True, raising=False)
        authz.authorize_scan("nmap_scan", "evil.com")
        entry = authz.read_audit_log()[0]
        assert entry["allowed"] is False
        assert entry["reason"] == "out-of-scope"

    def test_audit_file_is_valid_jsonl(self, scope_file, monkeypatch):
        monkeypatch.setattr(cfg, "ENFORCE_SCOPE", False, raising=False)
        authz.authorize_scan("ssl_analysis", "example.com")
        audit_file = cfg.AUDIT_DIR / "audit.log"
        line = audit_file.read_text(encoding="utf-8").strip()
        parsed = json.loads(line)
        assert parsed["scan_type"] == "ssl_analysis"


class TestScanIntegration:
    """Zorlama açıkken tarama fonksiyonları kapsam dışı hedefi reddetmeli."""

    def test_port_scan_blocked_out_of_scope(self, scope_file, monkeypatch):
        scope_file.write_text("example.com\n", encoding="utf-8")
        monkeypatch.setattr(cfg, "ENFORCE_SCOPE", True, raising=False)
        from core.scanner import scan_ports
        result = scan_ports("evil.com", [80, 443])
        assert result.error
        assert "kapsam" in result.error.lower()
        assert result.open_ports == []
