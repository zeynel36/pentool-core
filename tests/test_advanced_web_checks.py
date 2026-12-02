"""core/advanced_web.py — traversal/CORS/open redirect birim testleri."""

from unittest.mock import patch

from core.advanced_web import check_cors, check_directory_traversal, check_open_redirect


class _Resp:
    def __init__(self, text="", headers=None, status_code=200):
        self.text = text
        self.headers = headers or {}
        self.status_code = status_code


class TestDirectoryTraversal:
    @patch("core.advanced_web.SESSION.get")
    def test_etc_passwd_content_is_flagged(self, mock_get):
        mock_get.return_value = _Resp(text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin")
        result = check_directory_traversal("https://example.com/page", params=["file"])
        assert len(result.findings) >= 1
        assert result.findings[0].severity == "critical"

    @patch("core.advanced_web.SESSION.get")
    def test_normal_response_is_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(text="<html>normal page content</html>")
        result = check_directory_traversal("https://example.com/page", params=["file"])
        assert result.findings == []


class TestCORS:
    @patch("core.advanced_web.SESSION.get")
    def test_wildcard_acao_is_medium(self, mock_get):
        mock_get.return_value = _Resp(headers={"Access-Control-Allow-Origin": "*"})
        result = check_cors("https://example.com")
        assert any(f.severity == "medium" for f in result.findings)

    @patch("core.advanced_web.SESSION.get")
    def test_origin_reflection_with_credentials_is_critical(self, mock_get):
        def side_effect(url, **kwargs):
            origin = kwargs.get("headers", {}).get("Origin", "")
            return _Resp(headers={
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            })
        mock_get.side_effect = side_effect
        result = check_cors("https://example.com")
        assert any(f.severity == "critical" for f in result.findings)

    @patch("core.advanced_web.SESSION.get")
    def test_no_cors_headers_is_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(headers={})
        result = check_cors("https://example.com")
        assert result.findings == []


class TestOpenRedirect:
    @patch("core.advanced_web.SESSION.get")
    def test_redirect_to_external_host_is_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=302, headers={"Location": "https://evil.com/phish"})
        result = check_open_redirect("https://example.com/go", params=["url"])
        assert len(result.findings) >= 1
        assert result.findings[0].severity == "medium"

    @patch("core.advanced_web.SESSION.get")
    def test_redirect_to_own_subdomain_is_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=302, headers={"Location": "https://sub.example.com/ok"})
        result = check_open_redirect("https://example.com/go", params=["url"])
        assert result.findings == []

    @patch("core.advanced_web.SESSION.get")
    def test_200_response_without_redirect_is_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=200)
        result = check_open_redirect("https://example.com/go", params=["url"])
        assert result.findings == []
