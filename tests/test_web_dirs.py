"""Dizin taraması sınıflandırması — yanlış pozitif (403 / catch-all) regresyon testleri."""

from core import web


class _Resp:
    def __init__(self, status, body=""):
        self.status_code = status
        self.text = body
        self.content = body.encode()


def _patch(monkeypatch, handler):
    monkeypatch.setattr(web.SESSION, "get", lambda url, **kw: handler(url))


def test_403_is_never_critical(monkeypatch):
    _patch(monkeypatch, lambda url: _Resp(403, "x" * 5507 if "wp-config" in url else "x" * 1097))
    for path in ("wp-config.php", ".git/config", ".git/HEAD", ".env"):
        f = web._check_dir("https://ex.com", path, baseline=(403, 1097))
        assert f is None or f.severity == "info"


def test_catch_all_baseline_suppresses(monkeypatch):
    _patch(monkeypatch, lambda url: _Resp(403, "x" * 1097))
    assert web._check_dir("https://ex.com", "api", baseline=(403, 1097)) is None


def test_real_git_config_is_critical(monkeypatch):
    _patch(monkeypatch, lambda url: _Resp(200, "[core]\n\trepositoryformatversion = 0"))
    f = web._check_dir("https://ex.com", ".git/config", baseline=(404, 100))
    assert f.severity == "critical"


def test_200_html_on_sensitive_path_is_not_critical(monkeypatch):
    _patch(monkeypatch, lambda url: _Resp(200, "<html>hello</html>"))
    f = web._check_dir("https://ex.com", "wp-config.php", baseline=(404, 100))
    assert f.severity == "info"


def test_robots_and_redirects(monkeypatch):
    _patch(monkeypatch, lambda url: _Resp(200, "User-agent: *"))
    assert web._check_dir("https://ex.com", "robots.txt").severity == "info"
    _patch(monkeypatch, lambda url: _Resp(301, ""))
    assert web._check_dir("https://ex.com", "panel").severity == "low"
