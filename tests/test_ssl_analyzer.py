"""core/ssl_analyzer.py birim testleri — gerçek TLS bağlantısı mock'lu."""

import datetime
from unittest.mock import MagicMock, patch

from core.ssl_analyzer import CertInfo, _parse_cert_dict, analyze_ssl


def _future_date(days: int) -> str:
    d = datetime.datetime.utcnow() + datetime.timedelta(days=days)
    return d.strftime("%b %d %H:%M:%S %Y GMT")


def _past_date(days: int) -> str:
    return _future_date(-days)


class TestParseCertDict:
    def test_self_signed_detected_when_subject_equals_issuer(self):
        cd = {
            "subject": [[("commonName", "example.com")], [("organizationName", "Acme")]],
            "issuer": [[("commonName", "example.com")], [("organizationName", "Acme")]],
            "notBefore": _past_date(10),
            "notAfter": _future_date(100),
            "serialNumber": "AB12",
        }
        info = _parse_cert_dict(cd)
        assert info.self_signed is True

    def test_ca_signed_cert_is_not_self_signed(self):
        cd = {
            "subject": [[("commonName", "example.com")], [("organizationName", "Acme")]],
            "issuer": [[("commonName", "DigiCert Global Root")], [("organizationName", "DigiCert")]],
            "notBefore": _past_date(10),
            "notAfter": _future_date(100),
            "serialNumber": "AB12",
        }
        info = _parse_cert_dict(cd)
        assert info.self_signed is False

    def test_expired_certificate_flagged(self):
        cd = {
            "subject": [[("commonName", "example.com")]],
            "issuer": [[("commonName", "DigiCert")]],
            "notBefore": _past_date(400),
            "notAfter": _past_date(5),
            "serialNumber": "AB12",
        }
        info = _parse_cert_dict(cd)
        assert info.expired is True
        assert info.days_left < 0

    def test_valid_certificate_not_expired(self):
        cd = {
            "subject": [[("commonName", "example.com")]],
            "issuer": [[("commonName", "DigiCert")]],
            "notBefore": _past_date(10),
            "notAfter": _future_date(60),
            "serialNumber": "AB12",
        }
        info = _parse_cert_dict(cd)
        assert info.expired is False
        assert 58 <= info.days_left <= 60


class TestAnalyzeSSL:
    @patch("core.ssl_analyzer.socket.create_connection", side_effect=OSError("connection refused"))
    def test_connection_failure_reported_as_error(self, mock_conn):
        result = analyze_ssl("unreachable.example", 443)
        assert result.error
        assert result.findings == []

    @patch("core.ssl_analyzer._test_tls_version")
    @patch("core.ssl_analyzer._parse_validated_cert")
    @patch("core.ssl_analyzer.socket.create_connection")
    def test_weak_protocol_support_is_flagged(self, mock_conn, mock_cert, mock_tls_test):
        # Ana bağlantı — TLS 1.2 ile başarılı
        tls_sock = MagicMock()
        tls_sock.version.return_value = "TLSv1.2"
        tls_sock.cipher.return_value = ("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", 256)

        ctx_cm = MagicMock()
        ctx_cm.__enter__.return_value = tls_sock
        ctx_cm.__exit__.return_value = False

        raw_cm = MagicMock()
        raw_cm.__enter__.return_value = MagicMock()
        raw_cm.__exit__.return_value = False
        mock_conn.return_value = raw_cm

        with patch("core.ssl_analyzer.ssl.create_default_context") as mock_ctx_factory:
            mock_ctx = MagicMock()
            mock_ctx.wrap_socket.return_value = ctx_cm
            mock_ctx_factory.return_value = mock_ctx

            mock_cert.return_value = CertInfo(
                subject="example.com", issuer="DigiCert",
                not_before="", not_after=_future_date(90),
                days_left=90, san=[], expired=False, self_signed=False,
            )
            # Sadece TLSv1 destekleniyor gibi davran
            mock_tls_test.side_effect = lambda host, port, version: version.name == "TLSv1"

            result = analyze_ssl("example.com", 443)

        titles = [f.title for f in result.findings]
        assert any("TLSv1" in t for t in titles)
        assert not result.error
