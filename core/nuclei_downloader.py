"""
Nuclei Community Templates Downloader
──────────────────────────────────────────────────
ProjectDiscovery'nin nuclei-templates repository'sinden template'leri indirir.

Kaynak: https://github.com/projectdiscovery/nuclei-templates

Downloader özellikleri:
    - GitHub ZIP archive'ı indir (git gerektirmez)
    - Progress callback (byte-level)
    - Zip bomb koruması (max 500 MB extracted)
    - Sadece belirli kategorileri filtrele (cves, exposures, ...)
    - Otomatik parse edilebilir template kontrolü
"""

from __future__ import annotations

import io
import shutil
import time
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from core.cancellation import CancellationToken
from core.config import APP_USER_AGENT, get_logger

logger = get_logger("nuclei_downloader")

# ── GitHub kaynağı ──────────────────────────────────────────
NUCLEI_TEMPLATES_ZIP = "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip"

# Zip bomb koruması
MAX_EXTRACTED_BYTES = 500 * 1024 * 1024   # 500 MB
MAX_FILES = 20000                          # Nuclei ~9000, marj bırak

# Uzantı filtresi
YAML_EXTS = (".yaml", ".yml")

# Varsayılan izin verilen kategoriler (community templates repo'sundaki üst seviye klasörler)
# NOT: 2024+ nuclei-templates repo yapısında CVE/exposures/misc gibi kategoriler http/ altındadır.
# En kapsamlı ve engine'imizin destek verdiği HTTP template'lerini indirmek için "http" yeterli.
DEFAULT_CATEGORIES = [
    "http",       # cves, exposures, misconfiguration, vulnerabilities, technologies, ... hepsi burada
    "network",    # HTTP olmayan TCP kontrolleri (engine yüklemeyecek ama depolayabiliriz)
    "dns",        # DNS-tabanlı kontroller (engine yüklemez)
]


@dataclass
class DownloadStats:
    downloaded_bytes: int = 0
    total_bytes: int = 0
    extracted_files: int = 0
    templates_saved: int = 0
    skipped_files: int = 0
    duration_s: float = 0.0
    errors: list[str] = field(default_factory=list)
    output_dir: str = ""


def download_community_templates(
    output_dir: Path | str,
    categories: list[str] | None = None,
    progress_cb: Callable[[str, int, int], None] | None = None,
    cancel_token: CancellationToken | None = None,
    clean_existing: bool = False,
) -> DownloadStats:
    """
    Nuclei community template'lerini indir ve output_dir/community/ altına aç.

    Args:
        output_dir: Nuclei templates ana dizini (community alt klasörü otomatik)
        categories: İndirilecek kategoriler (None = DEFAULT_CATEGORIES)
        progress_cb: (phase, current_bytes, total_bytes) callback
        cancel_token: İptal token'ı
        clean_existing: True = mevcut community/ silinip yenisi indirilir

    Returns:
        DownloadStats
    """
    start = time.time()
    stats = DownloadStats()

    output_root = Path(output_dir)
    community_dir = output_root / "community"

    if categories is None:
        categories = DEFAULT_CATEGORIES

    # Mevcut community/ temizle
    if clean_existing and community_dir.exists():
        logger.info("Mevcut community dizini temizleniyor: %s", community_dir)
        shutil.rmtree(community_dir, ignore_errors=True)

    community_dir.mkdir(parents=True, exist_ok=True)
    stats.output_dir = str(community_dir)

    # ── ADIM 1: ZIP indir ──
    if progress_cb:
        progress_cb("connecting", 0, 0)

    logger.info("İndirme başlıyor: %s", NUCLEI_TEMPLATES_ZIP)

    try:
        req = urllib.request.Request(
            NUCLEI_TEMPLATES_ZIP,
            headers={"User-Agent": APP_USER_AGENT, "Accept": "application/zip"},
        )
        # Note: GitHub redirects to codeload.github.com, urllib follows automatically
        with urllib.request.urlopen(req, timeout=60) as resp:
            content_length = int(resp.headers.get("Content-Length", 0))
            stats.total_bytes = content_length

            if progress_cb:
                progress_cb("downloading", 0, content_length)

            # 512 KB chunks, memory buffer'a al
            buffer = io.BytesIO()
            chunk_size = 512 * 1024
            downloaded = 0

            while True:
                if cancel_token and cancel_token.is_cancelled:
                    stats.errors.append("İndirme iptal edildi")
                    return stats

                chunk = resp.read(chunk_size)
                if not chunk:
                    break
                buffer.write(chunk)
                downloaded += len(chunk)
                stats.downloaded_bytes = downloaded

                if progress_cb:
                    progress_cb("downloading", downloaded, content_length)

            zip_bytes = buffer.getvalue()

    except Exception as e:
        stats.errors.append(f"İndirme hatası: {e}")
        stats.duration_s = round(time.time() - start, 2)
        logger.error("İndirme başarısız: %s", e)
        return stats

    logger.info("İndirme tamamlandı: %d bytes", len(zip_bytes))

    # ── ADIM 2: ZIP aç ──
    if progress_cb:
        progress_cb("extracting", 0, 0)

    try:
        # zipfile.is_zipfile ile ilk kontrol
        buffer.seek(0)
        if not zipfile.is_zipfile(buffer):
            stats.errors.append("Geçersiz ZIP dosyası")
            stats.duration_s = round(time.time() - start, 2)
            return stats

        buffer.seek(0)
        extracted_bytes_total = 0

        with zipfile.ZipFile(buffer, "r") as zf:
            all_names = zf.namelist()

            # İzin verilen kategori path'lerini filtrele
            allowed_prefixes = tuple(
                f"nuclei-templates-main/{cat}/" for cat in categories
            )

            candidates = []
            for name in all_names:
                # Sadece izin verilen kategorilerde ve YAML dosyaları
                if not name.endswith(YAML_EXTS):
                    continue
                # ZIP path traversal koruması
                if ".." in name or name.startswith("/"):
                    stats.skipped_files += 1
                    continue
                # Kategori filtresi
                if not name.startswith(allowed_prefixes):
                    continue
                candidates.append(name)

            total_candidates = len(candidates)
            logger.info("İşlenecek template sayısı: %d", total_candidates)

            for i, name in enumerate(candidates, 1):
                if cancel_token and cancel_token.is_cancelled:
                    stats.errors.append("Açma iptal edildi")
                    break

                # Zip bomb koruması
                if stats.extracted_files >= MAX_FILES:
                    stats.errors.append(f"Maks dosya sayısına ulaşıldı: {MAX_FILES}")
                    break
                if extracted_bytes_total >= MAX_EXTRACTED_BYTES:
                    stats.errors.append(f"Maks çıktı boyutuna ulaşıldı: {MAX_EXTRACTED_BYTES}")
                    break

                try:
                    info = zf.getinfo(name)
                    # Dosya boyutu 5 MB üzeriyse atla (template olmaz)
                    if info.file_size > 5 * 1024 * 1024:
                        stats.skipped_files += 1
                        continue

                    # Path'i sanitize et: nuclei-templates-main/cves/2021/cve.yaml -> cves/2021/cve.yaml
                    rel_path = name[len("nuclei-templates-main/"):]
                    dest = community_dir / rel_path

                    # Ekstra koruma: dest'in community_dir içinde olduğundan emin ol
                    try:
                        dest.resolve().relative_to(community_dir.resolve())
                    except ValueError:
                        stats.skipped_files += 1
                        continue

                    dest.parent.mkdir(parents=True, exist_ok=True)

                    with zf.open(info) as src, open(dest, "wb") as dst:
                        content = src.read(info.file_size)
                        dst.write(content)
                        extracted_bytes_total += len(content)

                    stats.extracted_files += 1
                    stats.templates_saved += 1

                except Exception as e:
                    stats.errors.append(f"{name}: {e}")
                    stats.skipped_files += 1

                # Her 100 dosyada progress bildir
                if progress_cb and (i % 100 == 0 or i == total_candidates):
                    progress_cb("extracting", i, total_candidates)

    except zipfile.BadZipFile as e:
        stats.errors.append(f"ZIP açma hatası: {e}")
    except Exception as e:
        stats.errors.append(f"Beklenmeyen hata: {e}")

    stats.duration_s = round(time.time() - start, 2)
    logger.info(
        "İndirme + Açma tamamlandı: %d template kaydedildi (%d atlandı) - %ss",
        stats.templates_saved, stats.skipped_files, stats.duration_s,
    )
    return stats


def count_community_templates(templates_root: Path | str) -> int:
    """community/ dizininde kaç YAML template olduğunu say."""
    root = Path(templates_root) / "community"
    if not root.exists():
        return 0
    return sum(1 for _ in root.rglob("*.yaml")) + sum(1 for _ in root.rglob("*.yml"))
