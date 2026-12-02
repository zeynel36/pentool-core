import datetime
import socket
import ssl
from dataclasses import dataclass, field
from typing import Callable

from core.authorization import authorize_scan
from core.cancellation import CancellationToken
from core.config import get_logger

log = get_logger("ssl_analyzer")

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHERS_KEYWORDS = ["RC4", "DES", "3DES", "MD5", "EXPORT", "NULL", "anon"]

PROTOCOL_SEVERITY = {
    "SSLv2":   "critical",
    "SSLv3":   "critical",
    "TLSv1":   "high",
    "TLSv1.1": "medium",
    "TLSv1.2": "info",
    "TLSv1.3": "info",
}


@dataclass
class CertInfo:
    subject: str
    issuer: str
    not_before: str
    not_after: str
    days_left: int
    san: list[str] = field(default_factory=list)
    expired: bool = False
    self_signed: bool = False
    serial: str = ""


@dataclass
class SSLFinding:
    severity: str
    title: str
    detail: str


@dataclass
class SSLResult:
    host: str
    port: int
    protocol: str = ""
    cipher: str = ""
    cert: CertInfo | None = None
    findings: list[SSLFinding] = field(default_factory=list)
    supported_protocols: list[str] = field(default_factory=list)
    duration_s: float = 0.0
    error: str = ""
    cancelled: bool = False


def _get_der_cert_info(host: str, port: int) -> tuple[dict | None, bytes | None]:
    """DER sertifikası alarak tam sertifika bilgisini döndürür."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
                return None, der
    except Exception:
        return None, None


def _parse_cert_from_der(der_bytes: bytes) -> CertInfo | None:
    """DER sertifikasını ssl.DER_cert_to_PEM_cert ile PEM'e çevirip bilgi çıkarır."""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der_bytes)
        # x509 parse via ssl — get_server_certificate gives PEM, we already have DER
        # Use a temporary context to decode
        import os
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.pem', delete=False) as f:
            f.write(pem)
            pem_path = f.name
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.load_verify_locations(pem_path)
            # We can't easily parse PEM with just stdlib, use load_der_x509_certificate
        finally:
            os.unlink(pem_path)
    except Exception:
        pass
    return None


def _parse_validated_cert(host: str, port: int) -> CertInfo | None:
    """Sertifikayı doğrulayarak (verify) tam bilgi almayı dener."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as ssock:
                cert_dict = ssock.getpeercert()
                if cert_dict:
                    return _parse_cert_dict(cert_dict, self_signed=False)
    except ssl.SSLCertVerificationError:
        pass
    except Exception:
        pass
    return None


def _parse_cert_dict(cert_dict: dict, self_signed: bool = False) -> CertInfo:
    subject = dict(x[0] for x in cert_dict.get("subject", []))
    issuer = dict(x[0] for x in cert_dict.get("issuer", []))

    not_before = cert_dict.get("notBefore", "")
    not_after = cert_dict.get("notAfter", "")

    try:
        exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        days_left = (exp - datetime.datetime.utcnow()).days
        expired = days_left < 0
    except Exception:
        days_left = -1
        expired = False

    san_raw = cert_dict.get("subjectAltName", [])
    san = [v for _, v in san_raw]

    subj_cn = subject.get("commonName", "")
    issr_cn = issuer.get("commonName", "")
    serial = cert_dict.get("serialNumber", "")

    subj_org = subject.get("organizationName", "")
    issr_org = issuer.get("organizationName", "")
    is_self_signed = self_signed or (
        subj_cn == issr_cn and subj_org == issr_org
        and subj_cn != "" and subj_org != ""
    )

    return CertInfo(
        subject=subj_cn,
        issuer=issr_cn,
        not_before=not_before,
        not_after=not_after,
        days_left=days_left,
        san=san,
        expired=expired,
        self_signed=is_self_signed,
        serial=serial,
    )


def _test_tls_version(host: str, port: int, version: ssl.TLSVersion) -> bool:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        with socket.create_connection((host, port), timeout=4) as raw:
            with ctx.wrap_socket(raw, server_hostname=host):
                return True
    except Exception:
        return False


def analyze_ssl(
    host: str,
    port: int = 443,
    progress_cb: Callable[[str], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> SSLResult:
    import time
    token = cancel_token or CancellationToken()
    result = SSLResult(host=host, port=port)
    t_start = time.perf_counter()

    ok, auth_msg = authorize_scan("ssl_analysis", host)
    if not ok:
        result.error = auth_msg
        return result

    def prog(msg):
        if progress_cb:
            progress_cb(msg)

    prog(f"SSL bağlantısı kuruluyor: {host}:{port}")

    # Ana bağlantı — CERT_NONE ile protokol ve cipher al, sertifika DER olarak al
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=8) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as ssock:
                result.protocol = ssock.version() or ""
                cipher_info = ssock.cipher()
                result.cipher = cipher_info[0] if cipher_info else ""
    except ssl.SSLError as e:
        result.error = f"SSL hatası: {e}"
        return result
    except Exception as e:
        result.error = f"Bağlantı hatası: {e}"
        return result

    if token.is_cancelled:
        result.cancelled = True
        return result

    # Sertifika bilgisi — önce doğrulanmış bağlantı dene, başarısız olursa self-signed say
    prog("Sertifika analiz ediliyor...")
    cert_info = _parse_validated_cert(host, port)
    if cert_info is None:
        try:
            ctx2 = ssl.create_default_context()
            ctx2.check_hostname = False
            ctx2.verify_mode = ssl.CERT_NONE
            # CERT_NONE'da getpeercert() boş dict döner, binary_form=True ile DER alınır
            # DER'den bilgi çekmek için cryptography kütüphanesi lazım, yoksa temel bilgi verelim
            with socket.create_connection((host, port), timeout=8) as raw_sock:
                with ctx2.wrap_socket(raw_sock, server_hostname=host) as ssock:
                    der = ssock.getpeercert(binary_form=True)
                    if der:
                        try:
                            from cryptography import x509
                            from cryptography.hazmat.backends import default_backend
                            cert_obj = x509.load_der_x509_certificate(der, default_backend())
                            subj_cn = ""
                            issr_cn = ""
                            for attr in cert_obj.subject:
                                if attr.oid == x509.oid.NameOID.COMMON_NAME:
                                    subj_cn = attr.value
                            for attr in cert_obj.issuer:
                                if attr.oid == x509.oid.NameOID.COMMON_NAME:
                                    issr_cn = attr.value
                            san_list = []
                            try:
                                san_ext = cert_obj.extensions.get_extension_for_class(
                                    x509.SubjectAlternativeName
                                )
                                san_list = san_ext.value.get_values_for_type(x509.DNSName)
                            except x509.ExtensionNotFound:
                                pass
                            not_before = cert_obj.not_valid_before_utc.strftime("%b %d %H:%M:%S %Y GMT")
                            not_after = cert_obj.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT")
                            days_left = (cert_obj.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)).days
                            cert_info = CertInfo(
                                subject=subj_cn,
                                issuer=issr_cn,
                                not_before=not_before,
                                not_after=not_after,
                                days_left=days_left,
                                san=san_list,
                                expired=days_left < 0,
                                self_signed=(cert_obj.subject == cert_obj.issuer),
                                serial=format(cert_obj.serial_number, 'X'),
                            )
                        except ImportError:
                            cert_info = CertInfo(
                                subject=host,
                                issuer="(doğrulanamadı — cryptography kütüphanesi yok)",
                                not_before="",
                                not_after="",
                                days_left=-1,
                                self_signed=True,
                            )
        except Exception as e:
            log.warning("Sertifika bilgisi alınamadı: %s", e)

    result.cert = cert_info

    # Sertifika bulguları
    if result.cert:
        c = result.cert
        if c.expired:
            result.findings.append(SSLFinding("critical", "Sertifika Süresi Dolmuş",
                                               f"Geçerlilik: {c.not_after}"))
        elif 0 <= c.days_left < 30:
            result.findings.append(SSLFinding("high", f"Sertifika {c.days_left} Günde Doluyor",
                                               f"Son tarih: {c.not_after}"))
        if c.self_signed:
            result.findings.append(SSLFinding("high", "Kendinden İmzalı Sertifika",
                                               f"Subject: {c.subject}, Issuer: {c.issuer}"))

    if token.is_cancelled:
        result.cancelled = True
        result.duration_s = round(time.perf_counter() - t_start, 2)
        return result

    # Protokol kontrolü — her birini ayrı ayrı test et
    prog("Zayıf protokoller test ediliyor...")
    version_tests = [
        ("TLSv1", ssl.TLSVersion.TLSv1),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ]
    for label, version in version_tests:
        if token.is_cancelled:
            break
        if _test_tls_version(host, port, version):
            result.supported_protocols.append(label)
            sev = PROTOCOL_SEVERITY.get(label, "medium")
            result.findings.append(SSLFinding(
                sev, f"Zayıf Protokol Destekleniyor: {label}",
                "Güncel tarayıcılar bu protokolü reddeder."
            ))

    # TLS 1.2 ve 1.3 desteği kontrol et
    for label, version in [("TLSv1.2", ssl.TLSVersion.TLSv1_2),
                           ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]:
        if token.is_cancelled:
            break
        if _test_tls_version(host, port, version):
            result.supported_protocols.append(label)

    if token.is_cancelled:
        result.cancelled = True
        result.duration_s = round(time.perf_counter() - t_start, 2)
        return result

    # Cipher analizi
    prog("Cipher suite kontrol ediliyor...")
    for kw in WEAK_CIPHERS_KEYWORDS:
        if kw in result.cipher.upper():
            result.findings.append(SSLFinding(
                "high", f"Zayıf Cipher Suite: {result.cipher}",
                f"'{kw}' içeren cipher'lar güvensizdir."
            ))
            break

    # Aktif protokol versiyonu bulgusu
    if result.protocol in WEAK_PROTOCOLS:
        sev = PROTOCOL_SEVERITY.get(result.protocol, "high")
        result.findings.append(SSLFinding(
            sev, f"Eski TLS Versiyonu: {result.protocol}",
            "TLS 1.2 veya 1.3 kullanılmalıdır."
        ))

    result.duration_s = round(time.perf_counter() - t_start, 2)
    prog(f"SSL analizi tamamlandı — {len(result.findings)} bulgu")
    return result
