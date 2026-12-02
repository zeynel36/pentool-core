"""core/dns.py birim testleri — ağ erişimi olmadan mock ile."""

from unittest.mock import patch

from core.cancellation import CancellationToken
from core.dns import (
    DNSRecord,
    DNSResult,
    ZoneTransferResult,
    _check_subdomain,
    _query_socket,
    lookup_dns,
)


class TestDNSRecord:
    def test_defaults(self):
        r = DNSRecord(record_type="A", value="1.2.3.4")
        assert r.record_type == "A"
        assert r.value == "1.2.3.4"
        assert r.ttl == 0

    def test_with_ttl(self):
        r = DNSRecord(record_type="MX", value="mail.example.com", ttl=300)
        assert r.ttl == 300


class TestDNSResult:
    def test_defaults(self):
        r = DNSResult(domain="example.com")
        assert r.domain == "example.com"
        assert r.records == []
        assert r.subdomains == []
        assert r.whois_info == ""
        assert r.zone_transfers == []
        assert r.duration_s == 0.0
        assert r.error == ""


class TestZoneTransferResult:
    def test_defaults(self):
        r = ZoneTransferResult(nameserver="ns1.example.com")
        assert r.nameserver == "ns1.example.com"
        assert r.success is False
        assert r.records == []
        assert r.error == ""


class TestQuerySocket:
    @patch("core.dns.socket.gethostbyname", return_value="93.184.216.34")
    def test_success(self, mock_dns):
        records = _query_socket("example.com")
        assert len(records) == 1
        assert records[0].record_type == "A"
        assert records[0].value == "93.184.216.34"

    @patch("core.dns.socket.gethostbyname", side_effect=OSError("DNS fail"))
    def test_failure(self, mock_dns):
        records = _query_socket("nonexistent.invalid")
        assert records == []


class TestCheckSubdomain:
    @patch("core.dns.socket.gethostbyname", return_value="1.2.3.4")
    def test_found(self, mock_dns):
        result = _check_subdomain("example.com", "www")
        assert result == "www.example.com"

    @patch("core.dns.socket.gethostbyname", side_effect=OSError)
    def test_not_found(self, mock_dns):
        result = _check_subdomain("example.com", "nonexistent")
        assert result is None


class TestLookupDNS:
    @patch("core.dns._get_whois", return_value="Whois data")
    @patch("core.dns._check_subdomain", return_value=None)
    @patch("core.dns.HAS_DNSPYTHON", False)
    @patch("core.dns._query_socket", return_value=[DNSRecord("A", "1.2.3.4")])
    def test_fallback_to_socket(self, mock_socket, mock_sub, mock_whois):
        result = lookup_dns("example.com", enumerate_subdomains=False, try_zone_transfer=False)
        assert len(result.records) == 1
        assert result.records[0].value == "1.2.3.4"
        assert result.duration_s >= 0

    @patch("core.dns._get_whois", return_value="")
    @patch("core.dns.HAS_DNSPYTHON", False)
    @patch("core.dns._query_socket", return_value=[DNSRecord("A", "1.2.3.4")])
    def test_cancellation_skips_subdomains(self, mock_socket, mock_whois):
        token = CancellationToken()
        token.cancel()
        result = lookup_dns(
            "example.com",
            enumerate_subdomains=True,
            fetch_whois=True,
            try_zone_transfer=False,
            cancel_token=token,
        )
        assert result.subdomains == []

    @patch("core.dns._get_whois", return_value="Registrar: Example")
    @patch("core.dns.HAS_DNSPYTHON", False)
    @patch("core.dns._query_socket", return_value=[])
    def test_whois_fetched(self, mock_socket, mock_whois):
        result = lookup_dns("example.com", enumerate_subdomains=False, try_zone_transfer=False)
        assert "Registrar" in result.whois_info

    @patch("core.dns._get_whois", return_value="")
    @patch("core.dns.HAS_DNSPYTHON", False)
    @patch("core.dns._query_socket", return_value=[])
    def test_progress_callback_called(self, mock_socket, mock_whois):
        calls = []
        lookup_dns(
            "example.com",
            enumerate_subdomains=False,
            try_zone_transfer=False,
            fetch_whois=False,
            progress_cb=lambda msg: calls.append(msg),
        )
        assert len(calls) >= 1

    @patch("core.dns._get_whois", return_value="")
    @patch("core.dns._check_subdomain")
    @patch("core.dns.HAS_DNSPYTHON", False)
    @patch("core.dns._query_socket", return_value=[])
    def test_subdomain_enumeration(self, mock_socket, mock_sub, mock_whois):
        mock_sub.side_effect = lambda d, s: f"{s}.{d}" if s == "www" else None
        result = lookup_dns(
            "example.com",
            enumerate_subdomains=True,
            try_zone_transfer=False,
            custom_subdomains=["www", "mail", "ftp"],
        )
        assert "www.example.com" in result.subdomains
        assert len(result.subdomains) == 1

    @patch("core.dns._get_whois", return_value="")
    @patch("core.dns.HAS_DNSPYTHON", False)
    @patch("core.dns._query_socket", return_value=[])
    def test_whois_skipped_when_disabled(self, mock_socket, mock_whois):
        result = lookup_dns(
            "example.com",
            enumerate_subdomains=False,
            try_zone_transfer=False,
            fetch_whois=False,
        )
        assert result.whois_info == ""
        mock_whois.assert_not_called()

    @patch("core.dns._get_whois", return_value="")
    @patch("core.dns.HAS_DNSPYTHON", False)
    @patch("core.dns._query_socket", return_value=[DNSRecord("A", "10.0.0.1")])
    def test_result_domain_set(self, mock_socket, mock_whois):
        result = lookup_dns("test.com", enumerate_subdomains=False, try_zone_transfer=False)
        assert result.domain == "test.com"
