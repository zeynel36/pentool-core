"""core/vuln.py — yeni servis tespitleri (postgres/etcd/kibana/jenkins).

Her kontrol protokole özgü bir parmak izi doğrular; yalnızca "bir yanıt geldi"
diye bulgu üretmez.
"""

from unittest.mock import MagicMock, patch

from core.vuln import _check_etcd, _check_jenkins, _check_kibana, _check_postgres


def _conn(recv_bytes):
    sock = MagicMock()
    sock.recv.return_value = recv_bytes
    cm = MagicMock()
    cm.__enter__.return_value = sock
    cm.__exit__.return_value = False
    return cm


class _Resp:
    def __init__(self, status_code=200, json_data=None, headers=None):
        self.status_code = status_code
        self._json = json_data
        self.headers = headers or {}

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


class TestPostgres:
    @patch("core.vuln.socket.create_connection")
    def test_ssl_request_response_is_flagged(self, mock_conn):
        mock_conn.return_value = _conn(b"S")
        v = _check_postgres("1.2.3.4")
        assert v is not None and v.port == 5432

    @patch("core.vuln.socket.create_connection")
    def test_n_response_also_postgres(self, mock_conn):
        mock_conn.return_value = _conn(b"N")
        assert _check_postgres("1.2.3.4") is not None

    @patch("core.vuln.socket.create_connection")
    def test_unrelated_service_not_flagged(self, mock_conn):
        mock_conn.return_value = _conn(b"HTTP/1.1")
        assert _check_postgres("1.2.3.4") is None


class TestEtcd:
    @patch("core.vuln.requests.get")
    def test_version_endpoint_is_critical(self, mock_get):
        mock_get.return_value = _Resp(json_data={"etcdserver": "3.5.9", "etcdcluster": "3.5"})
        v = _check_etcd("1.2.3.4")
        assert v is not None and v.severity == "critical"

    @patch("core.vuln.requests.get")
    def test_non_etcd_json_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(json_data={"something": "else"})
        assert _check_etcd("1.2.3.4") is None


class TestKibana:
    @patch("core.vuln.requests.get")
    def test_status_endpoint_is_flagged(self, mock_get):
        mock_get.return_value = _Resp(
            json_data={"version": {"number": "8.11.0"}, "status": {"overall": {}}}
        )
        v = _check_kibana("1.2.3.4")
        assert v is not None and "8.11.0" in v.title

    @patch("core.vuln.requests.get")
    def test_non_kibana_json_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(json_data={"hello": "world"})
        assert _check_kibana("1.2.3.4") is None

    @patch("core.vuln.requests.get")
    def test_non_200_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=403, json_data={"version": {}, "status": {}})
        assert _check_kibana("1.2.3.4") is None


class TestJenkins:
    @patch("core.vuln.requests.get")
    def test_unauth_api_is_critical(self, mock_get):
        def side_effect(url, **kwargs):
            if url.endswith("/api/json"):
                return _Resp(status_code=200)
            return _Resp(status_code=200, headers={"X-Jenkins": "2.426.1"})
        mock_get.side_effect = side_effect
        v = _check_jenkins("1.2.3.4")
        assert v is not None and v.severity == "critical"

    @patch("core.vuln.requests.get")
    def test_auth_required_is_low(self, mock_get):
        def side_effect(url, **kwargs):
            if url.endswith("/api/json"):
                return _Resp(status_code=403)
            return _Resp(status_code=200, headers={"X-Jenkins": "2.426.1"})
        mock_get.side_effect = side_effect
        v = _check_jenkins("1.2.3.4")
        assert v is not None and v.severity == "low"

    @patch("core.vuln.requests.get")
    def test_no_jenkins_header_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=200, headers={"Server": "nginx"})
        assert _check_jenkins("1.2.3.4") is None
