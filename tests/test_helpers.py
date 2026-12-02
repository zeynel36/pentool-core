"""utils/helpers.py birim testleri."""

import pytest

from utils.helpers import (
    cidr_host_count,
    cidr_hosts_iter,
    estimate_port_count,
    normalize_url,
    port_range_parse,
    redact_password,
    severity_color,
    truncate,
    validate_hostname,
    validate_ip,
    validate_ip_range,
    validate_threads,
    validate_timeout,
    validate_url,
)


class TestPortParsing:
    def test_single_port(self):
        assert port_range_parse("80") == [80]

    def test_range(self):
        assert port_range_parse("20-22") == [20, 21, 22]

    def test_mixed(self):
        result = port_range_parse("80, 443, 8080-8082")
        assert result == [80, 443, 8080, 8081, 8082]

    def test_deduplicated(self):
        assert port_range_parse("80, 80, 80") == [80]

    def test_invalid_port_zero(self):
        with pytest.raises(ValueError, match="1-65535"):
            port_range_parse("0")

    def test_invalid_port_high(self):
        with pytest.raises(ValueError, match="1-65535"):
            port_range_parse("65536")

    def test_reverse_range(self):
        with pytest.raises(ValueError, match="Ters"):
            port_range_parse("100-50")

    def test_non_numeric(self):
        with pytest.raises(ValueError, match="Geçersiz"):
            port_range_parse("abc")

    def test_empty_string(self):
        assert port_range_parse("") == []

    def test_estimate_port_count(self):
        assert estimate_port_count("1-100") == 100
        assert estimate_port_count("invalid") == 0


class TestValidation:
    def test_threads_valid(self):
        assert validate_threads("100") == 100

    def test_threads_clamped_high(self):
        assert validate_threads("9999") == 500

    def test_threads_clamped_low(self):
        assert validate_threads("0") == 1

    def test_threads_invalid_returns_default(self):
        assert validate_threads("abc") == 200

    def test_timeout_valid(self):
        assert validate_timeout("5.0") == 5.0

    def test_timeout_clamped_high(self):
        assert validate_timeout("999") == 60.0

    def test_timeout_invalid_returns_default(self):
        assert validate_timeout("abc") == 0.8


class TestIPValidation:
    def test_valid_ipv4(self):
        assert validate_ip("192.168.1.1") is True

    def test_invalid_ip(self):
        assert validate_ip("999.999.999.999") is False

    def test_empty(self):
        assert validate_ip("") is False

    def test_valid_cidr(self):
        assert validate_ip_range("10.0.0.0/24") is True

    def test_invalid_cidr(self):
        assert validate_ip_range("abc") is False

    def test_cidr_host_count(self):
        # /30 has 4 addresses, prefixlen < 31 so subtract 2 (network + broadcast) = 2
        assert cidr_host_count("192.168.1.0/30") == 2
        assert cidr_host_count("192.168.1.0/24") == 254

    def test_cidr_hosts_iter(self):
        hosts = list(cidr_hosts_iter("192.168.1.0/30"))
        assert len(hosts) == 2
        assert "192.168.1.1" in hosts

    def test_cidr_hosts_iter_max_limit(self):
        hosts = list(cidr_hosts_iter("10.0.0.0/8", max_hosts=5))
        assert len(hosts) == 5


class TestURLValidation:
    def test_valid_http(self):
        assert validate_url("http://example.com") is True

    def test_valid_https(self):
        assert validate_url("https://example.com/path") is True

    def test_invalid_scheme(self):
        assert validate_url("ftp://example.com") is False

    def test_no_scheme(self):
        assert validate_url("example.com") is False

    def test_control_chars_rejected(self):
        assert validate_url("http://example.com/\x00path") is False

    def test_normalize_adds_https(self):
        assert normalize_url("example.com") == "https://example.com"

    def test_normalize_preserves_http(self):
        assert normalize_url("http://example.com") == "http://example.com"

    def test_normalize_rejects_control(self):
        with pytest.raises(ValueError, match="kontrol"):
            normalize_url("http://example\x01.com")

    def test_normalize_rejects_empty(self):
        with pytest.raises(ValueError, match="boş"):
            normalize_url("")


class TestHostname:
    def test_valid(self):
        assert validate_hostname("example.com") is True

    def test_valid_ip(self):
        assert validate_hostname("192.168.1.1") is True

    def test_invalid_control(self):
        assert validate_hostname("exam\x00ple.com") is False

    def test_empty(self):
        assert validate_hostname("") is False


class TestUtilities:
    def test_severity_color(self):
        assert severity_color("critical") == "#ff4444"
        assert severity_color("unknown") == "#8b949e"

    def test_truncate(self):
        assert truncate("short", 10) == "short"
        assert truncate("a" * 300, 10) == "a" * 7 + "..."

    def test_redact_empty(self):
        assert redact_password("") == ""

    def test_redact_short(self):
        assert redact_password("ab") == "**"

    def test_redact_normal(self):
        r = redact_password("password123")
        assert r[0] == "p"
        assert r[-1] == "3"
        assert "*" in r
        assert len(r) == len("password123")
