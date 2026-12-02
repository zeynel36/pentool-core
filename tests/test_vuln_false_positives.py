"""core/vuln.py — durum/uzunluk bazlı yanlış pozitif regresyon testleri.

Bu testler, bir servisin yalnızca "bir şeyle" yanıt vermesinin (HTTP durum kodu,
belirli bir bayt uzunluğu) o servisin gerçekten iddia edilen ürün olduğunu
KANITLAMADIĞI senaryoları kapsar: WAF/catch-all sayfalar, ilgisiz UDP/TCP
yanıtları.
"""

import struct
from unittest.mock import MagicMock, patch

from core.vuln import _check_kubernetes_api, _check_mongodb, _check_snmp

# ── Kubernetes API ──────────────────────────────────────────────────────────

class _Resp:
    def __init__(self, status_code, json_data=None, text=""):
        self.status_code = status_code
        self._json_data = json_data
        self.text = text

    def json(self):
        if self._json_data is None:
            raise ValueError("not json")
        return self._json_data


class TestKubernetesAPI:
    @patch("core.vuln.requests.get")
    def test_waf_403_html_is_not_flagged(self, mock_get):
        """Port 6443'te TLS ile cevap veren bir WAF/catch-all 403 sayfası
        Kubernetes olarak raporlanmamalı (sadece durum kodu kanıt değildir)."""
        mock_get.return_value = _Resp(403, json_data=None, text="<html>Forbidden</html>")
        assert _check_kubernetes_api("1.2.3.4") is None

    @patch("core.vuln.requests.get")
    def test_200_non_json_is_not_flagged(self, mock_get):
        mock_get.return_value = _Resp(200, json_data=None, text="<html>ok</html>")
        assert _check_kubernetes_api("1.2.3.4") is None

    @patch("core.vuln.requests.get")
    def test_real_open_apiserver_is_critical(self, mock_get):
        mock_get.return_value = _Resp(200, json_data={"kind": "APIVersions", "versions": ["v1"]})
        v = _check_kubernetes_api("1.2.3.4")
        assert v is not None
        assert v.severity == "critical"

    @patch("core.vuln.requests.get")
    def test_confirmed_forbidden_apiserver_is_low(self, mock_get):
        mock_get.return_value = _Resp(403, json_data={
            "kind": "Status", "apiVersion": "v1", "reason": "Forbidden", "message": "forbidden"
        })
        v = _check_kubernetes_api("1.2.3.4")
        assert v is not None
        assert v.severity == "low"


# ── MongoDB ──────────────────────────────────────────────────────────────

def _mock_conn(recv_bytes: bytes):
    sock = MagicMock()
    sock.recv.return_value = recv_bytes
    cm = MagicMock()
    cm.__enter__.return_value = sock
    cm.__exit__.return_value = False
    return cm


class TestMongoDB:
    @patch("core.vuln.socket.create_connection")
    def test_unrelated_service_response_is_not_flagged(self, mock_conn):
        """responseTo/opCode alanları eşleşmeyen >16 baytlık rastgele bir TCP
        yanıtı MongoDB olarak raporlanmamalı."""
        mock_conn.return_value = _mock_conn(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        assert _check_mongodb("1.2.3.4") is None

    @patch("core.vuln.socket.create_connection")
    def test_short_response_is_not_flagged(self, mock_conn):
        mock_conn.return_value = _mock_conn(b"\x00" * 10)
        assert _check_mongodb("1.2.3.4") is None

    @patch("core.vuln.socket.create_connection")
    def test_valid_op_reply_is_critical(self, mock_conn):
        # responseTo=1 (bizim requestID'imiz), opCode=1 (OP_REPLY)
        header = struct.pack("<iiii", 36, 99, 1, 1)
        mock_conn.return_value = _mock_conn(header + b"\x00" * 20)
        v = _check_mongodb("1.2.3.4")
        assert v is not None
        assert v.severity == "critical"


# ── SNMP ─────────────────────────────────────────────────────────────────

def _mock_udp_socket(recv_bytes: bytes):
    sock = MagicMock()
    sock.recvfrom.return_value = (recv_bytes, ("1.2.3.4", 161))
    return sock


class TestSNMP:
    @patch("core.vuln.socket.socket")
    def test_random_udp_reply_is_not_flagged(self, mock_socket_cls):
        """>5 baytlık rastgele bir UDP cevabı (community echo'su ve
        GetResponse PDU'su olmadan) SNMP bulgusu üretmemeli."""
        mock_socket_cls.return_value = _mock_udp_socket(b"random garbage reply!!")
        assert _check_snmp("1.2.3.4") is None

    @patch("core.vuln.socket.socket")
    def test_valid_getresponse_with_community_echo_is_flagged(self, mock_socket_cls):
        resp = b"\x30\x19\x02\x01\x01\x04\x06public\xa2\x0c\x02\x04\x00\x00\x00\x01\x02\x01\x00\x02\x01\x00\x30\x00"
        mock_socket_cls.return_value = _mock_udp_socket(resp)
        v = _check_snmp("1.2.3.4")
        assert v is not None
        assert v.severity == "high"

    @patch("core.vuln.socket.socket")
    def test_sequence_tag_without_community_echo_is_not_flagged(self, mock_socket_cls):
        resp = b"\x30\x19" + b"\x00" * 20  # SEQUENCE ama community/PDU yok
        mock_socket_cls.return_value = _mock_udp_socket(resp)
        assert _check_snmp("1.2.3.4") is None
