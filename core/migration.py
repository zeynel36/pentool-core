"""Eski proje-içi verileri %LOCALAPPDATA%/PenTool altına güvenli migration."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

from core.config import (
    DB_DIR,
    DB_PATH,
    LEGACY_DB_PATH,
    LEGACY_REPORTS_DIR,
    REPORTS_DIR,
    get_logger,
)

log = get_logger("migration")

MARKER = DB_DIR / ".migrated"


def _file_hash(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_copy(src: Path, dst: Path) -> bool:
    if not src.exists():
        return False
    if dst.exists():
        if src.stat().st_size == dst.stat().st_size:
            log.info("Zaten mevcut, atlanıyor: %s", dst.name)
            return True
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    src_hash = _file_hash(src)
    dst_hash = _file_hash(dst)
    if src_hash != dst_hash:
        log.error("Hash uyumsuzluğu: %s (%s != %s)", dst.name, src_hash, dst_hash)
        dst.unlink(missing_ok=True)
        return False
    log.info("Kopyalandı: %s → %s (sha256=%s)", src, dst, src_hash[:16])
    return True


def run_migration() -> dict:
    result = {"db": "skipped", "reports": "skipped", "files": []}

    if MARKER.exists():
        log.debug("Migration zaten çalışmış, atlanıyor.")
        return result

    if LEGACY_DB_PATH.exists():
        ok = _safe_copy(LEGACY_DB_PATH, DB_PATH)
        result["db"] = "ok" if ok else "error"

    if LEGACY_REPORTS_DIR.exists():
        migrated = 0
        for src in LEGACY_REPORTS_DIR.iterdir():
            if src.suffix in (".json", ".pdf", ".docx", ".html", ".txt"):
                dst = REPORTS_DIR / src.name
                if _safe_copy(src, dst):
                    result["files"].append(src.name)
                    migrated += 1
        result["reports"] = f"{migrated} dosya" if migrated else "boş"

    try:
        MARKER.parent.mkdir(parents=True, exist_ok=True)
        MARKER.write_text("migrated", encoding="utf-8")
    except OSError as e:
        log.warning("Migration marker yazılamadı: %s", e)

    log.info("Migration tamamlandı: %s", result)
    return result
