"""core/advanced_web.py — subdomain takeover yanlış pozitif regresyon testleri.

Cargo ve Unbounce'ın resmi fingerprint'i (can-i-take-over-xyz) stok bir hata
sayfası metniyle birebir aynıdır ("404 Not Found" / "The requested URL was not
found on this server"). CNAME doğrulaması olmadan bu imzalar HER Apache/nginx
varsayılan 404 sayfasıyla eşleşir ve yanlış pozitif üretir.
"""

from unittest.mock import patch

from core.advanced_web import _check_subdomain_takeover


class _Resp:
    def __init__(self, text):
        self.text = text


class TestSubdomainTakeover:
    @patch("core.advanced_web._resolve_cname_chain", return_value=[])
    @patch("core.advanced_web.SESSION.get")
    def test_generic_404_without_cname_is_not_flagged(self, mock_get, mock_cname):
        """Sıradan bir Apache 404 sayfası, Cargo/Unbounce CNAME'i olmadan
        'takeover' olarak raporlanmamalı."""
        mock_get.return_value = _Resp("<html><body>404 Not Found</body></html>")
        assert _check_subdomain_takeover("old.example.com") is None

    @patch("core.advanced_web._resolve_cname_chain",
           return_value=["old.example.com.cargocollective.com"])
    @patch("core.advanced_web.SESSION.get")
    def test_generic_404_with_matching_cname_is_flagged_critical(self, mock_get, mock_cname):
        mock_get.return_value = _Resp("<html><body>404 Not Found</body></html>")
        f = _check_subdomain_takeover("old.example.com")
        assert f is not None
        assert f.provider == "Cargo"
        assert f.severity == "critical"
        assert f.cname.endswith("cargocollective.com")

    @patch("core.advanced_web._resolve_cname_chain", return_value=[])
    @patch("core.advanced_web.SESSION.get")
    def test_unique_signature_without_cname_is_still_flagged_high(self, mock_get, mock_cname):
        """GitHub Pages imzası yeterince kendine özgü — CNAME doğrulanamasa
        bile (dnspython yok vb.) düşürülmüş güvenle raporlanır."""
        mock_get.return_value = _Resp("There isn't a GitHub Pages site here.")
        f = _check_subdomain_takeover("old.example.com")
        assert f is not None
        assert f.provider == "GitHub Pages"
        assert f.severity == "high"

    @patch("core.advanced_web._resolve_cname_chain", return_value=["old.example.com.github.io"])
    @patch("core.advanced_web.SESSION.get")
    def test_unique_signature_with_cname_is_critical(self, mock_get, mock_cname):
        mock_get.return_value = _Resp("There isn't a GitHub Pages site here.")
        f = _check_subdomain_takeover("old.example.com")
        assert f is not None
        assert f.severity == "critical"

    @patch("core.advanced_web._resolve_cname_chain", return_value=[])
    @patch("core.advanced_web.SESSION.get")
    def test_unrelated_body_is_not_flagged(self, mock_get, mock_cname):
        mock_get.return_value = _Resp("<html>hello world</html>")
        assert _check_subdomain_takeover("www.example.com") is None
