"""core/web.py — XSS/SQLi/SSRF/header injection/verb tampering birim testleri."""

from unittest.mock import patch

from core.web import (
    _check_header_injection,
    _check_sqli,
    _check_ssrf,
    _check_verb_tampering,
    _check_xss,
)


class _Resp:
    def __init__(self, text="", status_code=200, headers=None):
        self.text = text
        self.status_code = status_code
        self.headers = headers or {}


class TestXSS:
    @patch("core.web.SESSION.get")
    def test_reflected_payload_is_flagged(self, mock_get):
        mock_get.return_value = _Resp(text="<html><script>alert(1)</script></html>")
        findings = _check_xss("https://example.com", ["q"])
        assert len(findings) == 1
        assert findings[0].type == "xss"

    @patch("core.web.SESSION.get")
    def test_unreflected_payload_is_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(text="<html>no results</html>")
        assert _check_xss("https://example.com", ["q"]) == []


class TestSQLi:
    @patch("core.web.SESSION.get")
    def test_sql_error_in_body_is_flagged(self, mock_get):
        mock_get.return_value = _Resp(text="You have an error in your sql syntax near...")
        findings = _check_sqli("https://example.com", ["id"])
        assert len(findings) >= 1
        assert findings[0].severity == "critical"

    @patch("core.web.SESSION.get")
    def test_clean_response_is_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(text="<html>ok</html>")
        assert _check_sqli("https://example.com", ["id"]) == []


class TestSSRF:
    @patch("core.web.SESSION.get")
    def test_site_ignoring_param_is_skipped(self, mock_get):
        """Site parametreyi yoksayıp her zaman aynı sayfayı döndürüyorsa
        (ör. WordPress ana sayfası) SSRF kontrolü atlanmalı — yanlış pozitif
        üretmemeli."""
        mock_get.return_value = _Resp(text="<html>" + "x" * 500 + "</html>")
        findings = _check_ssrf("https://example.com")
        assert findings == []

    @patch("core.web.SESSION.get")
    def test_aws_metadata_leak_is_flagged(self, mock_get):
        baseline_body = "normal homepage content"
        leak_body = "ami-id\ninstance-id\n" + ("x" * 80)  # baseline'dan uzunlukça kesin farklı

        def side_effect(url, **kwargs):
            if "pt_probe_zxc" in url:
                return _Resp(text="z" * 200)  # farklı uzunluk -> param_ignored=False
            if url == "https://example.com":
                return _Resp(text=baseline_body)
            return _Resp(text=leak_body, status_code=200)

        mock_get.side_effect = side_effect
        findings = _check_ssrf("https://example.com")
        assert len(findings) >= 1
        assert findings[0].severity == "critical"


class TestHeaderInjection:
    @patch("core.web.SESSION.get")
    def test_reflected_injected_header_is_flagged(self, mock_get):
        mock_get.return_value = _Resp(text="ok", headers={"X-Injected": "true"})
        findings = _check_header_injection("https://example.com")
        assert len(findings) >= 1
        assert all(f.type == "header_injection" for f in findings)

    @patch("core.web.SESSION.get")
    def test_crlf_cookie_injection_is_flagged(self, mock_get):
        mock_get.return_value = _Resp(text="ok", headers={"Set-Cookie": "hacked=1; path=/"})
        findings = _check_header_injection("https://example.com")
        assert len(findings) >= 1
        assert all(f.type == "crlf" for f in findings)

    @patch("core.web.SESSION.get")
    def test_normal_response_is_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(text="ok", headers={})
        assert _check_header_injection("https://example.com") == []


class TestVerbTampering:
    @patch("core.web.SESSION.request")
    def test_trace_echoing_body_is_flagged(self, mock_request):
        def side_effect(method, url, **kwargs):
            if method == "TRACE":
                return _Resp(text="TRACE / HTTP/1.1", status_code=200)
            return _Resp(text="", status_code=405)

        mock_request.side_effect = side_effect
        findings = _check_verb_tampering("https://example.com")
        assert any(f.detail.startswith("TRACE") for f in findings)

    @patch("core.web.SESSION.request")
    def test_methods_rejected_with_405_are_not_flagged(self, mock_request):
        mock_request.return_value = _Resp(text="", status_code=405)
        assert _check_verb_tampering("https://example.com") == []
