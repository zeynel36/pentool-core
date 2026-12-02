import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class Packet:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int = 0
    dst_port: int = 0
    length: int = 0
    info: str = ""


@dataclass
class SnifferResult:
    packets: list[Packet] = field(default_factory=list)
    duration_s: float = 0.0
    error: str = ""


PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 89: "OSPF"}

PORT_SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    6379: "Redis", 8080: "HTTP-ALT", 8443: "HTTPS-ALT",
}


def _parse_ip_header(data: bytes):
    iph = struct.unpack("!BBHHHBBH4s4s", data[:20])
    proto_num = iph[6]
    src = socket.inet_ntoa(iph[8])
    dst = socket.inet_ntoa(iph[9])
    ihl = (iph[0] & 0xF) * 4
    proto = PROTO_MAP.get(proto_num, str(proto_num))
    return src, dst, proto, ihl, proto_num


def _parse_ports(data: bytes):
    if len(data) < 4:
        return 0, 0
    src_port, dst_port = struct.unpack("!HH", data[:4])
    return src_port, dst_port


def _service_info(port: int) -> str:
    return PORT_SERVICES.get(port, "")


class PacketSniffer:
    def __init__(self):
        self._stop_event = threading.Event()
        self._packets: list[Packet] = []
        self._lock = threading.Lock()

    def start(
        self,
        filter_ip: str = "",
        filter_proto: str = "",
        max_packets: int = 500,
        packet_cb: Callable[[Packet], None] | None = None,
    ):
        self._stop_event.clear()
        self._packets.clear()
        t_start = time.perf_counter()

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sock.bind((socket.gethostbyname(socket.gethostname()), 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            # Windows: promiscuous mode
            try:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            except Exception:
                pass

            sock.settimeout(1.0)

            while not self._stop_event.is_set():
                if len(self._packets) >= max_packets:
                    break
                try:
                    raw, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue

                if len(raw) < 20:
                    continue

                try:
                    src, dst, proto, ihl, proto_num = _parse_ip_header(raw)
                except Exception:
                    continue

                src_port = dst_port = 0
                if proto_num in (6, 17) and len(raw) > ihl + 4:
                    src_port, dst_port = _parse_ports(raw[ihl:])

                if filter_ip and filter_ip not in (src, dst):
                    continue
                if filter_proto and filter_proto.upper() != proto:
                    continue

                svc = _service_info(dst_port) or _service_info(src_port)
                pkt = Packet(
                    timestamp=time.time(),
                    src_ip=src, dst_ip=dst,
                    protocol=proto,
                    src_port=src_port, dst_port=dst_port,
                    length=len(raw),
                    info=svc,
                )
                with self._lock:
                    self._packets.append(pkt)
                if packet_cb:
                    packet_cb(pkt)

        except PermissionError:
            return SnifferResult(error="Yönetici (Admin) yetkisi gerekli. Lütfen PenTool'u yönetici olarak çalıştırın.")
        except Exception as e:
            return SnifferResult(error=str(e))
        finally:
            try:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                sock.close()
            except Exception:
                pass

        with self._lock:
            pkts = list(self._packets)

        return SnifferResult(
            packets=pkts,
            duration_s=round(time.perf_counter() - t_start, 2),
        )

    def stop(self):
        self._stop_event.set()
