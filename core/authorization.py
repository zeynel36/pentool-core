"""Yetkilendirme (scope) ve denetim (audit) — sorumlu pentest aracının çekirdeği.

İki görev:

1. **Kapsam (scope) kontrolü.** Bir hedefin taranmaya izinli olup olmadığını
   `scope.txt` dosyasına göre denetler. Varsayılan olarak zorlama KAPALIdır
   (`config.ENFORCE_SCOPE`), yani mevcut davranış korunur. Kullanıcı kapsam
   dosyası tanımlayıp `PENTOOL_ENFORCE_SCOPE=1` ile zorlamayı açarsa, kapsam
   dışı hedeflere yapılan taramalar engellenir — yanlışlıkla üçüncü taraf bir
   sistemi taramaya karşı koruma.

2. **Denetim kaydı (audit log).** Zorlama açık olsun olmasın, HER tarama
   girişimi JSONL olarak kalıcı biçimde kaydedilir: zaman, yerel kullanıcı,
   tarama türü, hedef, izin verilip verilmediği. "Kim, neyi, ne zaman taradı?"
   sorusunu yanıtlar ve yetkisiz/kazara tarama iddialarına karşı kanıt oluşturur.

scope.txt biçimi (her satır bir giriş, `#` ile yorum):
    example.com          # tam host
    *.example.com        # alt alan adları (ve kök)
    192.168.1.0/24       # CIDR bloğu
    10.0.0.5             # tek IP
"""

from __future__ import annotations

import getpass
import ipaddress
import json
from datetime import datetime
from urllib.parse import urlparse

from core import config
from core.config import get_logger

log = get_logger("authorization")

# localhost her zaman izinlidir — kendi makineni test etmek kapsam gerektirmez.
_ALWAYS_ALLOWED = {"localhost", "127.0.0.1", "::1"}

# İlk kullanımda gösterilen yasal kullanım / yetki onayı metni (TR + EN).
AUTH_WARNING = (
    "YASAL KULLANIM UYARISI\n"
    "PenTool yalnızca SAHİBİ OLDUĞUNUZ veya taramak için AÇIK YAZILI İZNİNİZ "
    "olan sistemlerde kullanılabilir. İzinsiz tarama, erişim veya test birçok "
    "ülkede suçtur ve cezai/hukuki sorumluluk doğurur. Bu aracı kullanarak, "
    "hedef sistem(ler) üzerinde güvenlik testi yapmaya yetkili olduğunuzu ve tüm "
    "sorumluluğun size ait olduğunu kabul edersiniz. Her tarama girişimi denetim "
    "(audit) kaydına yazılır.\n\n"
    "LEGAL USE NOTICE\n"
    "PenTool may be used ONLY on systems you OWN or have EXPLICIT WRITTEN "
    "AUTHORIZATION to test. Unauthorized scanning, access or testing is a crime "
    "in most countries and may carry criminal and civil liability. By using this "
    "tool you confirm that you are authorized to perform security testing on the "
    "target system(s) and that you accept full responsibility. Every scan attempt "
    "is written to the audit log."
)


def _current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def extract_host(target: str) -> str:
    """Hedef bir URL ise host'unu, değilse olduğu gibi (port/yol atılarak) döner."""
    t = (target or "").strip()
    if not t:
        return ""
    if "://" in t:
        host = urlparse(t).hostname or ""
        return host.lower()
    # host:port veya host/yol
    t = t.split("/", 1)[0]
    # IPv6 köşeli parantez
    if t.startswith("[") and "]" in t:
        return t[1:t.index("]")].lower()
    if t.count(":") == 1:  # host:port (IPv6 değil)
        t = t.split(":", 1)[0]
    return t.lower()


def load_scope() -> list[str]:
    """scope.txt'teki kapsam girişlerini döner (yorumlar ve boş satırlar atılır)."""
    path = config.SCOPE_FILE
    try:
        if not path.exists():
            return []
        entries = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                entries.append(line.lower())
        return entries
    except OSError:
        return []


def _entry_matches(host: str, entry: str) -> bool:
    if not host or not entry:
        return False
    if entry == host:
        return True
    # Joker: *.example.com → hem alt alan adları hem kök
    if entry.startswith("*."):
        base = entry[2:]
        return host == base or host.endswith("." + base)
    # CIDR / IP bloğu
    if "/" in entry:
        try:
            net = ipaddress.ip_network(entry, strict=False)
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False
    return False


def is_in_scope(target: str, scope: list[str] | None = None) -> bool:
    """Hedef tanımlı kapsamda mı? localhost her zaman kapsam içidir."""
    host = extract_host(target)
    if not host:
        return False
    if host in _ALWAYS_ALLOWED:
        return True
    entries = load_scope() if scope is None else scope
    return any(_entry_matches(host, e) for e in entries)


def record_audit(scan_type: str, target: str, allowed: bool, reason: str = "") -> None:
    """Tarama girişimini audit.log'a (JSONL) ekler. Hata halinde sessiz geçer."""
    entry = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "user": _current_user(),
        "scan_type": scan_type,
        "target": target,
        "allowed": allowed,
        "reason": reason,
    }
    try:
        config.AUDIT_DIR.mkdir(parents=True, exist_ok=True)
        audit_file = config.AUDIT_DIR / "audit.log"
        with open(audit_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as e:
        log.warning("Audit kaydı yazılamadı: %s", e)


def authorize_scan(scan_type: str, target: str) -> tuple[bool, str]:
    """Bir taramaya izin ver / engelle ve denetim kaydını yaz.

    Dönüş: (izinli, mesaj). Kapsam zorlaması kapalıysa (varsayılan) her zaman
    izinli döner ama kayıt yine de tutulur. Zorlama açık ve hedef kapsam dışıysa
    (False, açıklayıcı mesaj) döner — çağıran taramayı başlatmamalıdır.
    """
    if not config.ENFORCE_SCOPE:
        record_audit(scan_type, target, allowed=True, reason="scope-enforcement-off")
        return True, ""

    if is_in_scope(target):
        record_audit(scan_type, target, allowed=True, reason="in-scope")
        return True, ""

    msg = (
        f"Hedef '{target}' tanımlı kapsam (scope) dışında — tarama engellendi. "
        f"İzin vermek için {config.SCOPE_FILE} dosyasına ekleyin "
        f"(ör. 'example.com' veya '192.168.1.0/24')."
    )
    record_audit(scan_type, target, allowed=False, reason="out-of-scope")
    log.warning("Kapsam dışı tarama engellendi: %s (%s)", target, scan_type)
    return False, msg


def has_acknowledged() -> bool:
    """Kullanıcı yasal uyarıyı okuyup yetki onayını daha önce verdi mi?"""
    try:
        path = config.CONSENT_FILE
        if not path.exists():
            return False
        data = json.loads(path.read_text(encoding="utf-8"))
        return bool(data.get("accepted"))
    except (OSError, json.JSONDecodeError):
        return False


def record_acknowledgment(method: str = "") -> None:
    """Yetki onayını kalıcı olarak kaydeder ve denetim (audit) kaydına yazar."""
    payload = {
        "accepted": True,
        "ts": datetime.now().isoformat(timespec="seconds"),
        "user": _current_user(),
        "version": getattr(config, "APP_VERSION", ""),
        "method": method,
    }
    try:
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        config.CONSENT_FILE.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except OSError as e:
        log.warning("Yetki onayı kaydedilemedi: %s", e)
    record_audit("authorization", "-", allowed=True,
                 reason=f"user-acknowledged-authorization:{method}")


def read_audit_log(limit: int = 100) -> list[dict]:
    """Son denetim kayıtlarını (en yeni önce) döner."""
    audit_file = config.AUDIT_DIR / "audit.log"
    try:
        if not audit_file.exists():
            return []
        lines = audit_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
        if len(out) >= limit:
            break
    return out
