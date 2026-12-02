"""core/vuln.py — prometheus/portainer/mssql-browser/ldap-anonbind tespitleri."""

from unittest.mock import MagicMock, patch

from core.vuln import _check_ldap, _check_mssql, _check_portainer, _check_prometheus


class _Resp:
    def __init__(self, status_code=200, json_data=None, headers=None):
        self.status_code = status_code
        self._json = json_data
        self.headers = headers or {}

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


class TestPrometheus:
    @patch("core.vuln.requests.get")
    def test_buildinfo_is_flagged(self, mock_get):
        mock_get.return_value = _Resp(json_data={"status": "success", "data": {"version": "2.48.0"}})
        v = _check_prometheus("1.2.3.4")
        assert v is not None and v.port == 9090 and "2.48.0" in v.title

    @patch("core.vuln.requests.get")
    def test_non_prometheus_json_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(json_data={"status": "success", "data": {}})
        assert _check_prometheus("1.2.3.4") is None


class TestPortainer:
    @patch("core.vuln.requests.get")
    def test_uninitialized_admin_is_critical(self, mock_get):
        def side_effect(url, **kwargs):
            if url.endswith("/api/status"):
                return _Resp(json_data={"Version": "2.19.0", "InstanceID": "abc"})
            return _Resp(status_code=204)  # admin/check → 204 = admin yok
        mock_get.side_effect = side_effect
        v = _check_portainer("1.2.3.4")
        assert v is not None and v.severity == "critical"

    @patch("core.vuln.requests.get")
    def test_initialized_is_low(self, mock_get):
        def side_effect(url, **kwargs):
            if url.endswith("/api/status"):
                return _Resp(json_data={"Version": "2.19.0"})
            return _Resp(status_code=404)  # admin zaten var
        mock_get.side_effect = side_effect
        v = _check_portainer("1.2.3.4")
        assert v is not None and v.severity == "low"

    @patch("core.vuln.requests.get")
    def test_non_portainer_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(json_data={"foo": "bar"})
        assert _check_portainer("1.2.3.4") is None


class TestMSSQLBrowser:
    @patch("core.vuln.socket.socket")
    def test_browser_response_is_flagged(self, mock_socket_cls):
        sock = MagicMock()
        sock.recvfrom.return_value = (
            b"\x05\x50\x00ServerName;DBSRV;InstanceName;MSSQLSERVER;Version;15.0.2000.5;;",
            ("1.2.3.4", 1434),
        )
        mock_socket_cls.return_value = sock
        v = _check_mssql("1.2.3.4")
        assert v is not None and "15.0.2000.5" in v.title

    @patch("core.vuln.socket.socket")
    def test_unrelated_udp_reply_not_flagged(self, mock_socket_cls):
        sock = MagicMock()
        sock.recvfrom.return_value = (b"random udp garbage", ("1.2.3.4", 1434))
        mock_socket_cls.return_value = sock
        assert _check_mssql("1.2.3.4") is None


class TestLDAPAnonBind:
    @patch("core.vuln.socket.create_connection")
    def test_anonymous_bind_success_is_high(self, mock_conn):
        sock = MagicMock()
        # bindResponse (0x61) + resultCode success (0x0a 0x01 0x00)
        sock.recv.return_value = bytes.fromhex("300c02010161070a010004000400")
        cm = MagicMock()
        cm.__enter__.return_value = sock
        cm.__exit__.return_value = False
        mock_conn.return_value = cm
        v = _check_ldap("1.2.3.4")
        assert v is not None and v.severity == "high" and "Anonim" in v.title

    @patch("core.vuln.socket.create_connection")
    def test_bind_rejected_is_medium(self, mock_conn):
        sock = MagicMock()
        # bindResponse + resultCode 49 (invalidCredentials: 0x0a 0x01 0x31)
        sock.recv.return_value = bytes.fromhex("300c02010161070a013104000400")
        cm = MagicMock()
        cm.__enter__.return_value = sock
        cm.__exit__.return_value = False
        mock_conn.return_value = cm
        v = _check_ldap("1.2.3.4")
        assert v is not None and v.severity == "medium"

    @patch("core.vuln.socket.create_connection")
    def test_non_ldap_response_not_flagged(self, mock_conn):
        sock = MagicMock()
        sock.recv.return_value = b"HTTP/1.1 400 Bad Request\r\n\r\n"
        cm = MagicMock()
        cm.__enter__.return_value = sock
        cm.__exit__.return_value = False
        mock_conn.return_value = cm
        assert _check_ldap("1.2.3.4") is None
