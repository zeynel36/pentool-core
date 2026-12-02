"""core/nuclei_engine.py — matcher mantığı ve WAF/catch-all baseline bastırma testleri."""

from unittest.mock import patch

from core.nuclei_engine import (
    HTTPRequest,
    Matcher,
    Template,
    TemplateInfo,
    _match,
    scan_target,
)


def _resp(status=200, body="", headers=None):
    return {"status": status, "body": body, "headers": headers or {},
            "raw_headers": "", "size": len(body), "url": "http://x"}


class TestMatch:
    def test_word_match_any(self):
        m = Matcher(type="word", words=["admin", "login"], condition="or")
        assert _match(m, _resp(body="welcome to the admin panel")) is True

    def test_word_match_and_requires_all(self):
        m = Matcher(type="word", words=["admin", "login"], condition="and")
        assert _match(m, _resp(body="welcome to the admin panel")) is False
        assert _match(m, _resp(body="admin login page")) is True

    def test_status_matcher(self):
        m = Matcher(type="status", status=[200, 201])
        assert _match(m, _resp(status=200)) is True
        assert _match(m, _resp(status=403)) is False

    def test_size_matcher(self):
        m = Matcher(type="size", size=[11])
        assert _match(m, _resp(body="hello world")) is True

    def test_regex_matcher(self):
        m = Matcher(type="regex", regexes=[r"version[:=]\s*\d+\.\d+"])
        assert _match(m, _resp(body="App version: 2.4")) is True
        assert _match(m, _resp(body="no version info")) is False

    def test_negative_flips_result(self):
        m = Matcher(type="word", words=["error"], negative=True)
        assert _match(m, _resp(body="all good")) is True
        assert _match(m, _resp(body="an error occurred")) is False

    def test_error_response_never_matches(self):
        m = Matcher(type="status", status=[0])
        resp = _resp(status=0)
        resp["error"] = "connection timed out"
        assert _match(m, resp) is False


def _status_only_template(status_codes, severity="medium"):
    return Template(
        id="t1",
        info=TemplateInfo(name="Test Status Template", severity=severity),
        requests=[HTTPRequest(
            path=["{{BaseURL}}/admin"],
            matchers=[Matcher(type="status", status=status_codes)],
        )],
    )


class TestBaselineSuppression:
    @patch("core.nuclei_engine._execute_http")
    def test_pure_status_match_indistinguishable_from_baseline_is_suppressed(self, mock_http):
        """Hedef HER yolu aynı 403 sayfasıyla karşılıyorsa (WAF/catch-all),
        sadece durum koduna bakan bir template yanlış pozitif üretmemeli."""
        mock_http.return_value = _resp(status=403, body="Forbidden" * 5)
        tpl = _status_only_template([403])
        result = scan_target("http://example.com", [tpl])
        assert result.findings == []

    @patch("core.nuclei_engine._execute_http")
    def test_pure_status_match_that_differs_from_baseline_is_reported(self, mock_http):
        """Baseline (rastgele yol) 404 dönerken hedef yol 403 dönüyorsa bu
        anlamlı bir fark — gerçek bulgu olarak raporlanmalı."""
        call_log = []

        def side_effect(url, method, headers, body, timeout=10.0, follow_redirects=False):
            call_log.append(url)
            if "pt-nuclei-probe" in url:
                return _resp(status=404, body="not found")
            return _resp(status=403, body="Forbidden" * 5)

        mock_http.side_effect = side_effect
        tpl = _status_only_template([403])
        result = scan_target("http://example.com", [tpl])
        assert len(result.findings) == 1

    @patch("core.nuclei_engine._execute_http")
    def test_word_plus_status_match_is_not_suppressed_by_baseline(self, mock_http):
        """Durum kodunun yanında body'de belirli bir kelime de arayan bir
        template, baseline ile aynı durum kodunu dönse bile bastırılmamalı —
        yalnızca SALT durum kodu matcher'ları için baseline koruması geçerli."""
        mock_http.return_value = _resp(status=403, body="Forbidden: admin-panel-signature")

        tpl = Template(
            id="t2",
            info=TemplateInfo(name="Word+Status Template", severity="high"),
            requests=[HTTPRequest(
                path=["{{BaseURL}}/admin"],
                matchers=[
                    Matcher(type="status", status=[403]),
                    Matcher(type="word", words=["admin-panel-signature"]),
                ],
                matchers_condition="and",
            )],
        )
        result = scan_target("http://example.com", [tpl])
        assert len(result.findings) == 1
