"""core/sniffer.py — paket ayrıştırma testleri (ham soket gerektirmez)."""

import socket
import struct

from core.sniffer import _parse_ip_header, _parse_ports, _service_info


def _build_ip_packet(proto_num=6, src="1.2.3.4", dst="5.6.7.8",
                     src_port=12345, dst_port=443) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,           # version 4, IHL 5 (20 bayt)
        0,              # ToS
        40,             # toplam uzunluk
        0,              # id
        0,              # flags/fragment
        64,             # TTL
        proto_num,      # protokol
        0,              # checksum
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    ports = struct.pack("!HH", src_port, dst_port)
    return header + ports


class TestParseIPHeader:
    def test_tcp_packet(self):
        pkt = _build_ip_packet(proto_num=6)
        src, dst, proto, ihl, proto_num = _parse_ip_header(pkt)
        assert src == "1.2.3.4"
        assert dst == "5.6.7.8"
        assert proto == "TCP"
        assert ihl == 20
        assert proto_num == 6

    def test_udp_packet(self):
        _, _, proto, _, _ = _parse_ip_header(_build_ip_packet(proto_num=17))
        assert proto == "UDP"

    def test_unknown_protocol_falls_back_to_number(self):
        _, _, proto, _, _ = _parse_ip_header(_build_ip_packet(proto_num=200))
        assert proto == "200"


class TestParsePorts:
    def test_extracts_ports(self):
        data = struct.pack("!HH", 54321, 80)
        assert _parse_ports(data) == (54321, 80)

    def test_short_data_returns_zeros(self):
        assert _parse_ports(b"\x00") == (0, 0)


class TestServiceInfo:
    def test_known_port(self):
        assert _service_info(443) == "HTTPS"
        assert _service_info(22) == "SSH"

    def test_unknown_port_empty(self):
        assert _service_info(9999) == ""
