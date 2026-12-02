"""Yetki onayı (consent) kapısı testleri — GUI/CLI öncesi yasal onay zorlaması."""

from __future__ import annotations

import json

import pytest

from core import authorization as authz
from core import config


@pytest.fixture
def isolated_consent(tmp_path, monkeypatch):
    """config'in onay/denetim yollarını geçici dizine yönlendirir."""
    monkeypatch.setattr(config, "DATA_DIR", tmp_path, raising=False)
    monkeypatch.setattr(config, "CONSENT_FILE", tmp_path / "consent.json", raising=False)
    monkeypatch.setattr(config, "AUDIT_DIR", tmp_path / "audit", raising=False)
    return tmp_path


def test_has_acknowledged_false_when_no_file(isolated_consent):
    assert authz.has_acknowledged() is False


def test_record_then_has_acknowledged(isolated_consent):
    assert authz.has_acknowledged() is False
    authz.record_acknowledgment("test")
    assert authz.has_acknowledged() is True
    data = json.loads(config.CONSENT_FILE.read_text(encoding="utf-8"))
    assert data["accepted"] is True
    assert data["method"] == "test"


def test_record_writes_audit_entry(isolated_consent):
    authz.record_acknowledgment("gui")
    entries = authz.read_audit_log(limit=10)
    assert any(
        e.get("scan_type") == "authorization"
        and "user-acknowledged-authorization" in e.get("reason", "")
        for e in entries
    )


def test_corrupt_consent_file_is_not_accepted(isolated_consent):
    config.CONSENT_FILE.write_text("{bozuk json", encoding="utf-8")
    assert authz.has_acknowledged() is False


def test_warning_text_is_bilingual():
    assert "YASAL KULLANIM UYARISI" in authz.AUTH_WARNING
    assert "LEGAL USE NOTICE" in authz.AUTH_WARNING


# ── CLI kapısı ────────────────────────────────────────────────────────────────

def _args(argv):
    import cli
    return cli.build_parser().parse_args(argv)


def test_cli_scan_blocked_without_consent(isolated_consent):
    import cli
    args = _args(["port", "localhost"])
    assert cli._ensure_consent(args) == 1
    assert authz.has_acknowledged() is False


def test_cli_flag_records_and_allows(isolated_consent):
    import cli
    args = _args(["port", "localhost", "--i-am-authorized"])
    assert cli._ensure_consent(args) is None
    assert authz.has_acknowledged() is True


def test_cli_second_scan_allowed_after_consent(isolated_consent):
    import cli
    authz.record_acknowledgment("cli")
    args = _args(["web", "http://localhost"])
    assert cli._ensure_consent(args) is None


def test_cli_nonscan_commands_never_blocked(isolated_consent):
    import cli
    for argv in (["audit"], ["report", "--format", "pdf"]):
        assert cli._ensure_consent(_args(argv)) is None
