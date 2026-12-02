"""PenTool merkezi yapılandırma — sürüm, yollar, limitler."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

# ── Uygulama metadata ────────────────────────────────────────────────────────

APP_NAME = "PenTool"
APP_VERSION = "1.3.1"
APP_DESCRIPTION = "Penetrasyon Test Aracı"
APP_AUTHOR = "Torpil Studio"
APP_USER_AGENT = f"PenTool/{APP_VERSION} (Security Scanner)"

# ── Veri dizinleri ────────────────────────────────────────────────────────────

def _data_root() -> Path:
    env = os.environ.get("PENTOOL_DATA_DIR")
    if env:
        return Path(env)
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / APP_NAME
    return Path.home() / ".pentool"


DATA_DIR = _data_root()
REPORTS_DIR = DATA_DIR / "reports"
DB_DIR = DATA_DIR / "data"
LOG_DIR = DATA_DIR / "logs"
BACKUP_DIR = DATA_DIR / "backups"
AUDIT_DIR = DATA_DIR / "audit"

DB_PATH = DB_DIR / "findings.db"

# ── Yetkilendirme / kapsam (scope) ──────────────────────────────────────────────
# Kapsam zorlaması: açıkken yalnızca scope.txt'de tanımlı hedefler taranabilir.
# Ortam değişkeni PENTOOL_ENFORCE_SCOPE=1 ile açılır; varsayılan kapalı (mevcut
# davranış korunur). Kapalıyken bile her tarama denetim (audit) kaydına yazılır.
SCOPE_FILE = DATA_DIR / "scope.txt"
ENFORCE_SCOPE = os.environ.get("PENTOOL_ENFORCE_SCOPE", "0") == "1"

# Yetki onayı: kullanıcı ilk kullanımda yasal uyarıyı okuyup taramaya yetkili
# olduğunu onaylar; onay burada kalıcı tutulur (bir daha sorulmaz).
CONSENT_FILE = DATA_DIR / "consent.json"

# ── Rapor markalama (müşteriye teslim edilen PDF/DOCX) ───────────────────────
# Danışman kendi firma adını, logosunu ve dipnotunu rapora koyabilir. Kaynak
# önceliği: ortam değişkeni > report_settings.json (veri dizininde) > varsayılan.
REPORT_SETTINGS_FILE = DATA_DIR / "report_settings.json"


def report_branding() -> dict:
    """Rapor markalama ayarlarını döndürür.

    Anahtarlar: company (firma/hazırlayan adı), logo (png/jpg yolu veya ""),
    author (araç sahibi), language ("tr"/"en" veya "" → arayüz dili),
    classification ("" → dile göre GİZLİ/CONFIDENTIAL). Hassas değer içermez."""
    settings: dict = {}
    try:
        import json
        if REPORT_SETTINGS_FILE.exists():
            settings = json.loads(REPORT_SETTINGS_FILE.read_text(encoding="utf-8"))
            if not isinstance(settings, dict):
                settings = {}
    except Exception:
        settings = {}

    def pick(env_key: str, json_key: str, default: str) -> str:
        val = os.environ.get(env_key)
        if val:
            return val
        val = settings.get(json_key)
        return val if isinstance(val, str) and val else default

    return {
        "company":        pick("PENTOOL_REPORT_COMPANY", "company", APP_NAME),
        "logo":           pick("PENTOOL_REPORT_LOGO", "logo", ""),
        "author":         pick("PENTOOL_REPORT_AUTHOR", "author", APP_AUTHOR),
        "language":       pick("PENTOOL_REPORT_LANG", "language", ""),
        "classification": pick("PENTOOL_REPORT_CLASSIFICATION", "classification", ""),
    }

# Eski (proje-içi) yollar — migration için
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
LEGACY_REPORTS_DIR = _PROJECT_ROOT / "reports"
LEGACY_DB_PATH = LEGACY_REPORTS_DIR / "findings.db"


def ensure_dirs() -> None:
    for d in (REPORTS_DIR, DB_DIR, LOG_DIR, BACKUP_DIR, AUDIT_DIR):
        d.mkdir(parents=True, exist_ok=True)
    _secure_data_dir()


def _secure_data_dir() -> None:
    """Veri dizinini yalnızca mevcut kullanıcıya erişilebilir yap.

    findings.db bulguları, audit kayıtları ve raporlar hassas olabilir — başka
    yerel kullanıcıların okumasını engeller. Yalnızca bir kez çalışır (.secured
    nişanı). Hata halinde sessizce geçer; testlerde çalışmaz."""
    if "pytest" in sys.modules:
        return
    sentinel = DATA_DIR / ".secured"
    try:
        if sentinel.exists():
            return
        if os.name == "nt":
            import getpass
            import subprocess
            user = os.environ.get("USERNAME") or getpass.getuser()
            subprocess.run(["icacls", str(DATA_DIR), "/inheritance:r"],
                           capture_output=True, timeout=10, check=False)
            subprocess.run(["icacls", str(DATA_DIR), "/grant:r",
                            f"{user}:(OI)(CI)F", "SYSTEM:(OI)(CI)F",
                            "Administrators:(OI)(CI)F"],
                           capture_output=True, timeout=10, check=False)
        else:
            import stat
            os.chmod(DATA_DIR, stat.S_IRWXU)  # 0o700
        sentinel.write_text("secured\n", encoding="utf-8")
    except Exception:
        pass


# ── Ağ ve kaynak limitleri ────────────────────────────────────────────────────

MAX_THREADS = 500
DEFAULT_THREADS = 200
MIN_THREADS = 1

DEFAULT_TIMEOUT = 0.8
MAX_TIMEOUT = 60.0
MIN_TIMEOUT = 0.1

MAX_PORTS = 65535
MAX_CIDR_HOSTS = 65536

MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_REDIRECTS = 10

DEFAULT_RATE_LIMIT = 0.0  # saniye, 0 = sınırsız

# ── Build bilgisi ─────────────────────────────────────────────────────────────

def is_frozen() -> bool:
    return getattr(sys, "frozen", False)


def build_info() -> str:
    if is_frozen():
        return f"{APP_NAME} v{APP_VERSION} (PyInstaller EXE)"
    return f"{APP_NAME} v{APP_VERSION} (kaynak)"


# ── Logging ───────────────────────────────────────────────────────────────────

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
LOG_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
LOG_MAX_BYTES = 5 * 1024 * 1024  # 5 MB
LOG_BACKUP_COUNT = 3

_logger_initialized = False


def setup_logging(debug: bool = False) -> logging.Logger:
    global _logger_initialized
    if _logger_initialized:
        return logging.getLogger(APP_NAME)

    ensure_dirs()
    level = logging.DEBUG if debug else logging.INFO
    logger = logging.getLogger(APP_NAME)
    logger.setLevel(level)

    from logging.handlers import RotatingFileHandler
    fh = RotatingFileHandler(
        LOG_DIR / "pentool.log",
        maxBytes=LOG_MAX_BYTES,
        backupCount=LOG_BACKUP_COUNT,
        encoding="utf-8",
    )
    fh.setLevel(level)
    fh.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE_FORMAT))
    logger.addHandler(fh)

    if not is_frozen():
        ch = logging.StreamHandler()
        ch.setLevel(logging.WARNING)
        ch.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE_FORMAT))
        logger.addHandler(ch)

    _logger_initialized = True
    return logger


def get_logger(name: str = "") -> logging.Logger:
    parent = APP_NAME
    return logging.getLogger(f"{parent}.{name}" if name else parent)
