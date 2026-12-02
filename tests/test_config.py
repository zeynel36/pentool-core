"""core/config.py birim testleri."""

import importlib


def test_data_dir_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTOOL_DATA_DIR", str(tmp_path))
    import core.config as cfg
    importlib.reload(cfg)
    assert cfg.DATA_DIR == tmp_path
    importlib.reload(cfg)


def test_ensure_dirs_creates(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTOOL_DATA_DIR", str(tmp_path))
    import core.config as cfg
    importlib.reload(cfg)
    cfg.ensure_dirs()
    assert cfg.REPORTS_DIR.exists()
    assert cfg.DB_DIR.exists()
    assert cfg.LOG_DIR.exists()
    importlib.reload(cfg)


def test_constants():
    from core.config import APP_NAME, APP_VERSION, MAX_PORTS, MAX_THREADS, MAX_TIMEOUT, MIN_THREADS
    assert APP_NAME == "PenTool"
    assert isinstance(APP_VERSION, str)
    assert MAX_THREADS >= MIN_THREADS
    assert MAX_PORTS == 65535
    assert MAX_TIMEOUT > 0


def test_build_info():
    from core.config import APP_VERSION, build_info
    info = build_info()
    assert isinstance(info, str)
    assert APP_VERSION in info


def test_get_logger():
    from core.config import APP_NAME, get_logger
    log = get_logger("test_module")
    assert log.name == f"{APP_NAME}.test_module"
