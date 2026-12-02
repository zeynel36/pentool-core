"""Risk skorlama — bulgu severity dağılımından toplam risk puanı ve harf notu.

Amaç: bir taramanın sonucunu tek bakışta özetlemek. Ağırlıklı toplam 0-100
arası bir puana sıkıştırılır ve bir harf notuna (A-F) eşlenir. CVSS'in yerini
tutmaz; yalnızca bulguları önceliklendirmeye yardımcı bir özettir.
"""

from __future__ import annotations

SEVERITY_WEIGHTS = {
    "critical": 40,
    "high": 20,
    "medium": 8,
    "low": 2,
    "info": 0,
}

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 15:
        return "B"
    if score <= 35:
        return "C"
    if score <= 65:
        return "D"
    return "F"


def summarize(severities: list[str]) -> dict:
    """severity listesinden {counts, risk_score (0-100), grade, worst} özeti üretir."""
    counts = {s: 0 for s in _SEV_ORDER}
    for sev in severities:
        key = (sev or "info").lower()
        if key not in counts:
            key = "info"
        counts[key] += 1

    raw = sum(SEVERITY_WEIGHTS[s] * c for s, c in counts.items())
    score = min(100, raw)
    worst = next((s for s in _SEV_ORDER if counts[s] > 0), "info")
    return {
        "counts": counts,
        "risk_score": score,
        "grade": _grade(score),
        "worst": worst,
        "total": sum(counts.values()),
    }


def summarize_counts(counts: dict) -> dict:
    """Severity→adet sözlüğünden özet üretir (summarize'ın sözlük sürümü)."""
    flat: list[str] = []
    for sev, n in counts.items():
        flat.extend([sev] * int(n))
    return summarize(flat)


def severities_from(data: dict) -> list[str]:
    """Bir reporter sözlüğünden severity listesini çıkarır (tür-bağımsız)."""
    dtype = data.get("type")
    if dtype == "vulnerability_scan":
        return [v.get("severity", "info") for v in data.get("vulnerabilities", [])]
    if dtype in ("web_scan",):
        return [f.get("severity", "info") for f in data.get("findings", [])]
    if dtype == "ssl_analysis":
        return [f.get("severity", "info") for f in data.get("findings", [])]
    if dtype == "cve_scan":
        return [m.get("severity", "info") for m in data.get("matches", [])]
    if dtype == "advanced_web":
        out = []
        for section in ("subdomain_takeover", "directory_traversal", "cors", "open_redirect"):
            block = data.get(section) or {}
            for f in block.get("findings", []):
                out.append(f.get("severity", "info"))
        return out
    return []


def summarize_report(data: dict) -> dict:
    """Doğrudan reporter sözlüğü üzerinden özet (severities_from + summarize)."""
    return summarize(severities_from(data))
