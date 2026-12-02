"""core/migration.py birim testleri."""

import importlib

from core.migration import _file_hash, _safe_copy


class TestFileHash:
    def test_hash_consistent(self, tmp_path):
        f = tmp_path / "test.txt"
        f.write_text("hello world")
        h1 = _file_hash(f)
        h2 = _file_hash(f)
        assert h1 == h2
        assert len(h1) == 64  # SHA256 hex

    def test_different_content_different_hash(self, tmp_path):
        f1 = tmp_path / "a.txt"
        f2 = tmp_path / "b.txt"
        f1.write_text("aaa")
        f2.write_text("bbb")
        assert _file_hash(f1) != _file_hash(f2)


class TestSafeCopy:
    def test_copy_matches(self, tmp_path):
        src = tmp_path / "src.txt"
        dst = tmp_path / "sub" / "dst.txt"
        src.write_text("content here")
        _safe_copy(src, dst)
        assert dst.exists()
        assert _file_hash(src) == _file_hash(dst)

    def test_skip_existing_same_size(self, tmp_path):
        src = tmp_path / "src.txt"
        dst = tmp_path / "dst.txt"
        src.write_text("12345678")
        dst.write_text("abcdefgh")  # same length as src
        _safe_copy(src, dst)
        assert dst.read_text() == "abcdefgh"  # kept existing — same size


class TestRunMigration:
    def test_idempotent(self, tmp_path, monkeypatch):
        data_dir = tmp_path / "data"
        monkeypatch.setenv("PENTOOL_DATA_DIR", str(data_dir))
        import core.config as cfg
        importlib.reload(cfg)
        cfg.ensure_dirs()

        legacy_reports = tmp_path / "legacy_reports"
        legacy_reports.mkdir()
        (legacy_reports / "report.html").write_text("<h1>test</h1>")

        # migration modülü from-import kullanıyor, her değişkeni ayrıca patch'le
        import core.migration as mig
        importlib.reload(mig)

        monkeypatch.setattr(mig, "LEGACY_REPORTS_DIR", legacy_reports)
        monkeypatch.setattr(mig, "LEGACY_DB_PATH", tmp_path / "nonexistent.db")
        monkeypatch.setattr(mig, "REPORTS_DIR", cfg.REPORTS_DIR)
        monkeypatch.setattr(mig, "DB_PATH", cfg.DB_PATH)
        monkeypatch.setattr(mig, "MARKER", cfg.DB_DIR / ".migrated")

        mig.run_migration()
        assert (cfg.REPORTS_DIR / "report.html").exists()

        marker = cfg.DB_DIR / ".migrated"
        assert marker.exists()

        # İkinci çalıştırma sorun çıkarmamalı
        mig.run_migration()
        importlib.reload(cfg)
        importlib.reload(mig)
