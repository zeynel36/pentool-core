"""core/vuln.py — couchdb/consul/spring-actuator/tomcat-manager tespitleri."""

from unittest.mock import patch

from core.vuln import (
    _check_consul,
    _check_couchdb,
    _check_spring_actuator,
    _check_tomcat_manager,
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


class TestCouchDB:
    @patch("core.vuln.requests.get")
    def test_all_dbs_unauth_is_critical(self, mock_get):
        def side_effect(url, **kwargs):
            if url.endswith("/_all_dbs"):
                return _Resp(json_data=["_users", "secrets"])
            return _Resp(json_data={"couchdb": "Welcome", "version": "3.3.2"})
        mock_get.side_effect = side_effect
        v = _check_couchdb("1.2.3.4")
        assert v is not None and v.severity == "critical"

    @patch("core.vuln.requests.get")
    def test_protected_is_low(self, mock_get):
        def side_effect(url, **kwargs):
            if url.endswith("/_all_dbs"):
                return _Resp(status_code=401, json_data={"error": "unauthorized"})
            return _Resp(json_data={"couchdb": "Welcome", "version": "3.3.2"})
        mock_get.side_effect = side_effect
        v = _check_couchdb("1.2.3.4")
        assert v is not None and v.severity == "low"

    @patch("core.vuln.requests.get")
    def test_non_couchdb_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(json_data={"hello": "world"})
        assert _check_couchdb("1.2.3.4") is None


class TestConsul:
    @patch("core.vuln.requests.get")
    def test_agent_self_is_critical(self, mock_get):
        mock_get.return_value = _Resp(json_data={
            "Config": {"Version": "1.17.0"}, "Member": {"Name": "node1"}
        })
        v = _check_consul("1.2.3.4")
        assert v is not None and v.severity == "critical" and "1.17.0" in v.title

    @patch("core.vuln.requests.get")
    def test_non_consul_json_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(json_data={"Config": {}})  # Member yok
        assert _check_consul("1.2.3.4") is None


class TestSpringActuator:
    @patch("core.vuln.requests.get")
    def test_env_leak_is_critical(self, mock_get):
        def side_effect(url, **kwargs):
            if url.endswith("/actuator/env"):
                return _Resp(json_data={"propertySources": [{"name": "systemEnvironment"}]})
            return _Resp(status_code=404, json_data={})
        mock_get.side_effect = side_effect
        v = _check_spring_actuator("1.2.3.4")
        assert v is not None and v.severity == "critical"

    @patch("core.vuln.requests.get")
    def test_no_actuator_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=404, json_data={"error": "not found"})
        assert _check_spring_actuator("1.2.3.4") is None


class TestTomcatManager:
    @patch("core.vuln.requests.get")
    def test_default_creds_is_critical(self, mock_get):
        def side_effect(url, **kwargs):
            if kwargs.get("auth") == ("tomcat", "tomcat"):
                return _Resp(status_code=200)
            if "auth" in kwargs:
                return _Resp(status_code=401)
            return _Resp(status_code=401, headers={"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'})
        mock_get.side_effect = side_effect
        v = _check_tomcat_manager("1.2.3.4")
        assert v is not None and v.severity == "critical"

    @patch("core.vuln.requests.get")
    def test_manager_default_creds_rejected_is_medium(self, mock_get):
        def side_effect(url, **kwargs):
            if "auth" in kwargs:
                return _Resp(status_code=401)
            return _Resp(status_code=401, headers={"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'})
        mock_get.side_effect = side_effect
        v = _check_tomcat_manager("1.2.3.4")
        assert v is not None and v.severity == "medium"

    @patch("core.vuln.requests.get")
    def test_non_tomcat_realm_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(status_code=401, headers={"WWW-Authenticate": "Basic realm=other"})
        assert _check_tomcat_manager("1.2.3.4") is None
