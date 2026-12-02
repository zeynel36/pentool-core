"""core/scanner.py birim testleri — ağ bağlantısı mock'lu."""

from unittest.mock import patch

from core.cancellation import CancellationToken
from core.scanner import ScanResult, scan_ports


class TestScanPorts:
    def test_dns_failure(self):
        """Geçersiz hostname DNS çözümlemesi başarısız olmalı."""
        result = scan_ports("invalid.host.zzz.nonexistent", [80])
        assert result.error
        assert "DNS" in result.error

    def test_cancel_before_scan(self):
        """İptal edilmiş token ile tarama başlamamalı."""
        token = CancellationToken()
        token.cancel()
        result = scan_ports("127.0.0.1", list(range(1, 100)), cancel_token=token)
        assert result.cancelled is True
        assert result.total_scanned < 100

    @patch("core.scanner.socket.gethostbyname", return_value="127.0.0.1")
    def test_empty_port_list(self, mock_dns):
        result = scan_ports("127.0.0.1", [])
        assert result.total_scanned == 0
        assert len(result.open_ports) == 0

    @patch("core.scanner.socket.gethostbyname", return_value="10.0.0.1")
    @patch("core.scanner._scan_port")
    def test_progress_callback(self, mock_scan, mock_dns):
        from core.scanner import PortResult
        mock_scan.return_value = PortResult(port=80, state="closed")
        progress_calls = []
        scan_ports("example.com", [80, 443],
                   progress_cb=lambda d, t: progress_calls.append((d, t)))
        assert len(progress_calls) > 0


class TestScanResult:
    def test_default_values(self):
        r = ScanResult(host="test")
        assert r.host == "test"
        assert r.cancelled is False
        assert r.open_ports == []
        assert r.error == ""
