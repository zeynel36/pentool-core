"""core/vuln.py — rabbitmq/grafana/minio/docker-registry servis tespitleri.

Hepsi protokole/header'a özgü parmak izi doğrular; yalnızca bir yanıt geldi diye
bulgu üretmez.
"""

from unittest.mock import patch

from core.vuln import (
    _check_docker_registry,
    _check_grafana,
    _check_minio,
    _check_rabbitmq,
)


class _Resp:
    def __init__(self, status_code=200, json_data=None, headers=None):
        self.status_code = status_code
        self._json = json_data
        self.headers = headers or {}

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


class TestRabbitMQ:
    @patch("core.vuln.requests.get")
    def test_default_guest_creds_is_critical(self, mock_get):
        mock_get.return_value = _Resp(json_data={"management_version": "3.12.0", "rabbitmq_version": "3.12.0"})
        v = _check_rabbitmq("1.2.3.4")
        assert v is not None and v.severity == "critical"

    @patch("core.vuln.requests.get")
    def test_protected_mgmt_with_realm_is_medium(self, mock_get):
        mock_get.return_value = _Resp(
            status_code=401, headers={"WWW-Authenticate": 'Basic realm="RabbitMQ Management"'}
        )
        v = _check_rabbitmq("1.2.3.4")
        assert v is not None and v.severity == "medium"

    @patch("core.vuln.requests.get")
    def test_401_without_rabbitmq_realm_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=401, headers={"WWW-Authenticate": "Basic realm=other"})
        assert _check_rabbitmq("1.2.3.4") is None


class TestGrafana:
    @patch("core.vuln.requests.post")
    @patch("core.vuln.requests.get")
    def test_default_admin_creds_is_critical(self, mock_get, mock_post):
        mock_get.return_value = _Resp(json_data={"database": "ok", "version": "10.2.0"})
        mock_post.return_value = _Resp(status_code=200)
        v = _check_grafana("1.2.3.4")
        assert v is not None and v.severity == "critical"

    @patch("core.vuln.requests.post")
    @patch("core.vuln.requests.get")
    def test_detected_but_secured_is_low(self, mock_get, mock_post):
        mock_get.return_value = _Resp(json_data={"database": "ok", "version": "10.2.0"})
        mock_post.return_value = _Resp(status_code=401)
        v = _check_grafana("1.2.3.4")
        assert v is not None and v.severity == "low"

    @patch("core.vuln.requests.get")
    def test_non_grafana_health_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(json_data={"foo": "bar"})
        assert _check_grafana("1.2.3.4") is None


class TestMinIO:
    @patch("core.vuln.requests.get")
    def test_minio_server_header_is_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=200, headers={"Server": "MinIO"})
        v = _check_minio("1.2.3.4")
        assert v is not None and v.port == 9000

    @patch("core.vuln.requests.get")
    def test_other_server_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=200, headers={"Server": "nginx"})
        assert _check_minio("1.2.3.4") is None


class TestDockerRegistry:
    @patch("core.vuln.requests.get")
    def test_unauth_registry_is_high(self, mock_get):
        mock_get.return_value = _Resp(
            status_code=200, headers={"Docker-Distribution-Api-Version": "registry/2.0"}
        )
        v = _check_docker_registry("1.2.3.4")
        assert v is not None and v.severity == "high"

    @patch("core.vuln.requests.get")
    def test_protected_registry_is_low(self, mock_get):
        mock_get.return_value = _Resp(
            status_code=401, headers={"Docker-Distribution-Api-Version": "registry/2.0"}
        )
        v = _check_docker_registry("1.2.3.4")
        assert v is not None and v.severity == "low"

    @patch("core.vuln.requests.get")
    def test_non_registry_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=200, headers={"Server": "nginx"})
        assert _check_docker_registry("1.2.3.4") is None
