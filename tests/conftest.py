"""Pytest configuration — ağ erişimi gerektirmeyen testler için merkezi fixture'lar."""

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture(autouse=True)
def _block_network(monkeypatch):
    """Tüm testlerde gerçek ağ bağlantılarını engelle."""
    import socket

    _original_connect = socket.socket.connect
    _original_connect_ex = socket.socket.connect_ex

    def _blocked_connect(self, address):
        host = address[0] if isinstance(address, tuple) else address
        if host in ("127.0.0.1", "::1", "localhost"):
            return _original_connect(self, address)
        raise OSError(f"Test ortamında gerçek ağ bağlantısı engellendi: {address}")

    def _blocked_connect_ex(self, address):
        host = address[0] if isinstance(address, tuple) else address
        if host in ("127.0.0.1", "::1", "localhost"):
            return _original_connect_ex(self, address)
        return 111  # Connection refused

    monkeypatch.setattr(socket.socket, "connect", _blocked_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked_connect_ex)


@pytest.fixture(autouse=True)
def _isolate_findings_db(tmp_path_factory, monkeypatch):
    """findings.db'yi her testte geçici bir dosyaya yönlendir — gerçek bulgu
    veritabanı kirlenmesin."""
    import core.config as cfg
    import core.findings_db as fdb
    dbfile = tmp_path_factory.mktemp("pentool_db") / "findings.db"
    monkeypatch.setattr(cfg, "DB_PATH", dbfile, raising=False)
    monkeypatch.setattr(fdb, "DB_PATH", dbfile, raising=False)
    monkeypatch.setattr(fdb, "_initialized", False, raising=False)


@pytest.fixture(autouse=True)
def _isolate_authorization(tmp_path_factory, monkeypatch):
    """Audit log ve scope dosyasını her testte geçici dizine yönlendir —
    gerçek kullanıcı veri dizini kirlenmesin, kapsam zorlaması kapalı kalsın."""
    import core.config as cfg
    base = tmp_path_factory.mktemp("pentool_auth")
    monkeypatch.setattr(cfg, "AUDIT_DIR", base / "audit", raising=False)
    monkeypatch.setattr(cfg, "SCOPE_FILE", base / "scope.txt", raising=False)
    monkeypatch.setattr(cfg, "ENFORCE_SCOPE", False, raising=False)
    # Yetki onayını test ortamında verilmiş say (tarama testleri çalışsın). Onay
    # kapısını özellikle sınayan testler bu yolu kendi fixture'ıyla taze bir
    # dizine yönlendirir.
    consent = base / "consent.json"
    monkeypatch.setattr(cfg, "CONSENT_FILE", consent, raising=False)
    consent.write_text('{"accepted": true}', encoding="utf-8")


@pytest.fixture
def tmp_data_dir(tmp_path, monkeypatch):
    """core.config'deki veri dizinini geçici dizine yönlendir."""
    monkeypatch.setenv("PENTOOL_DATA_DIR", str(tmp_path))
    import importlib

    import core.config as cfg
    importlib.reload(cfg)
    cfg.ensure_dirs()
    yield tmp_path
    importlib.reload(cfg)
