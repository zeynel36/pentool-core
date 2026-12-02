"""core/network.py — OS tahmini, ARP ayrıştırma ve CIDR doğrulama testleri."""

from unittest.mock import MagicMock, patch

from core.network import _get_mac_from_arp, _guess_os, discover_network


class TestGuessOS:
    def test_low_ttl_is_linux(self):
        assert "Linux" in _guess_os(ttl=64)

    def test_high_ttl_is_windows(self):
        assert _guess_os(ttl=128) == "Windows"

    def test_windows_ports(self):
        assert _guess_os(open_ports=[3389, 445]) == "Windows"

    def test_hostname_hint(self):
        assert _guess_os(hostname="MACBOOK-PRO") == "macOS"

    def test_no_signal_empty(self):
        assert _guess_os() == ""


class TestArpParsing:
    @patch("core.network.subprocess.run")
    def test_extracts_mac_with_dashes(self, mock_run):
        mock_run.return_value = MagicMock(
            stdout="  192.168.1.5    AA-BB-CC-DD-EE-FF   dynamic\n"
        )
        assert _get_mac_from_arp("192.168.1.5") == "AA-BB-CC-DD-EE-FF"

    @patch("core.network.subprocess.run")
    def test_no_match_returns_empty(self, mock_run):
        mock_run.return_value = MagicMock(stdout="hiçbir şey yok\n")
        assert _get_mac_from_arp("192.168.1.5") == ""


class TestDiscoverNetwork:
    def test_invalid_cidr_reports_error(self):
        result = discover_network("not-a-cidr")
        assert result.error
        assert result.hosts == []

    def test_out_of_scope_blocked_when_enforced(self, monkeypatch):
        from core import config as cfg
        monkeypatch.setattr(cfg, "ENFORCE_SCOPE", True, raising=False)
        result = discover_network("8.8.8.0/30")
        assert result.error
        assert "kapsam" in result.error.lower()
        assert result.hosts == []
