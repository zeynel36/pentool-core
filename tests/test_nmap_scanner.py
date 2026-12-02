"""core/nmap_scanner.py birim testleri."""

from unittest.mock import patch

from core.nmap_scanner import _parse_nmap_output, run_nmap

SAMPLE_OUTPUT = """Starting Nmap 7.94 ( https://nmap.org )
Nmap scan report for example.com (93.184.216.34)
Host is up (0.012s latency).
PORT     STATE SERVICE  VERSION
22/tcp   open  ssh      OpenSSH 8.9p1
80/tcp   open  http     nginx 1.24.0
443/tcp  open  https    nginx 1.24.0
OS details: Linux 5.0 - 5.14

Nmap scan report for 10.0.0.5
Host is up (0.002s latency).
PORT    STATE SERVICE
445/tcp open  microsoft-ds

Nmap done: 2 IP addresses (2 hosts up) scanned in 3.21 seconds
"""


class TestParseNmapOutput:
    def test_parses_multiple_hosts_and_ports(self):
        hosts = _parse_nmap_output(SAMPLE_OUTPUT)
        assert len(hosts) == 2

        h1 = hosts[0]
        assert h1.ip == "93.184.216.34"
        assert h1.hostname == "example.com"
        assert h1.os_guess == "Linux 5.0 - 5.14"
        assert [p.port for p in h1.ports] == [22, 80, 443]
        assert h1.ports[0].service == "ssh"
        assert "OpenSSH" in h1.ports[0].version

        h2 = hosts[1]
        assert h2.ip == "10.0.0.5"
        assert h2.ports[0].port == 445

    def test_empty_output_returns_no_hosts(self):
        assert _parse_nmap_output("") == []

    def test_host_without_ports_section(self):
        out = "Nmap scan report for 1.2.3.4\nHost is up.\n"
        hosts = _parse_nmap_output(out)
        assert len(hosts) == 1
        assert hosts[0].ports == []


class TestRunNmap:
    @patch("core.nmap_scanner.is_nmap_available", return_value=False)
    def test_nmap_not_installed_reports_clear_error(self, mock_avail):
        result = run_nmap("example.com")
        assert result.nmap_available is False
        assert result.error
        assert result.hosts == []
