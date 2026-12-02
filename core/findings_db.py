import json
import sqlite3
from datetime import datetime

from core.config import DB_PATH, ensure_dirs, get_logger

log = get_logger("findings_db")

_initialized = False


def _conn() -> sqlite3.Connection:
    ensure_dirs()
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    return con


def init_db():
    global _initialized
    if _initialized:
        return
    try:
        with _conn() as con:
            con.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    title           TEXT    NOT NULL,
                    severity        TEXT    NOT NULL DEFAULT 'info',
                    cvss_score      REAL    DEFAULT 0.0,
                    cvss_vector     TEXT    DEFAULT '',
                    category        TEXT    DEFAULT '',
                    host            TEXT    DEFAULT '',
                    port            INTEGER DEFAULT 0,
                    service         TEXT    DEFAULT '',
                    description     TEXT    DEFAULT '',
                    evidence        TEXT    DEFAULT '',
                    recommendation  TEXT    DEFAULT '',
                    status          TEXT    DEFAULT 'Open',
                    retest_status   TEXT    DEFAULT '',
                    retest_date     TEXT    DEFAULT '',
                    retest_notes    TEXT    DEFAULT '',
                    tags            TEXT    DEFAULT '[]',
                    created_at      TEXT    NOT NULL,
                    updated_at      TEXT    NOT NULL
                )
            """)
            for col, typedef in [
                ("retest_status", "TEXT DEFAULT ''"),
                ("retest_date",   "TEXT DEFAULT ''"),
                ("retest_notes",  "TEXT DEFAULT ''"),
            ]:
                try:
                    con.execute(f"ALTER TABLE findings ADD COLUMN {col} {typedef}")
                except sqlite3.OperationalError:
                    pass
            con.commit()
        _initialized = True
        log.info("Bulgular veritabanı hazır: %s", DB_PATH)
    except (sqlite3.Error, OSError) as e:
        log.error("DB başlatma hatası: %s", e)
        raise


def add_finding(title: str, severity: str, host: str = "",
                port: int = 0, service: str = "", description: str = "",
                evidence: str = "", recommendation: str = "",
                cvss_score: float = 0.0, cvss_vector: str = "",
                category: str = "", tags: list = None) -> int:
    init_db()
    now = datetime.now().isoformat()
    tags_json = json.dumps(tags or [])
    with _conn() as con:
        cur = con.execute("""
            INSERT INTO findings
                (title, severity, cvss_score, cvss_vector, category, host, port,
                 service, description, evidence, recommendation, status, tags,
                 created_at, updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (title, severity, cvss_score, cvss_vector, category, host, port,
              service, description, evidence, recommendation, "Open", tags_json,
              now, now))
        con.commit()
        return cur.lastrowid


def get_findings(severity: str = None, status: str = None,
                 host: str = None, search: str = None) -> list[dict]:
    init_db()
    query = "SELECT * FROM findings WHERE 1=1"
    params: list[str] = []
    if severity and severity != "Tümü":
        query += " AND severity = ?"
        params.append(severity.lower())
    if status and status != "Tümü":
        query += " AND status = ?"
        params.append(status)
    if host:
        query += " AND host LIKE ?"
        params.append(f"%{host}%")
    if search:
        query += " AND (title LIKE ? OR description LIKE ? OR host LIKE ?)"
        params += [f"%{search}%", f"%{search}%", f"%{search}%"]
    query += " ORDER BY created_at DESC"
    with _conn() as con:
        rows = con.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def update_finding_status(finding_id: int, status: str):
    init_db()
    now = datetime.now().isoformat()
    with _conn() as con:
        con.execute("UPDATE findings SET status=?, updated_at=? WHERE id=?",
                    (status, now, finding_id))
        con.commit()


def update_retest(finding_id: int, retest_status: str, notes: str = ""):
    init_db()
    now = datetime.now().isoformat()
    with _conn() as con:
        con.execute(
            "UPDATE findings SET retest_status=?, retest_date=?, retest_notes=?, updated_at=? WHERE id=?",
            (retest_status, now[:10], notes, now, finding_id)
        )
        con.commit()


def delete_finding(finding_id: int):
    init_db()
    with _conn() as con:
        con.execute("DELETE FROM findings WHERE id=?", (finding_id,))
        con.commit()


def persist_scan(data: dict) -> int:
    """Bir reporter sözlüğündeki bulguları findings tablosuna ekler.

    Yalnızca gerçek bulgu taşıyan tarama türleri kalıcılaştırılır (port/dns/ağ
    keşfi envanterdir, bulgu değildir). Eklenen satır sayısını döner.
    """
    dtype = data.get("type", "")
    host = (data.get("host") or data.get("base_url") or data.get("domain")
            or data.get("cidr") or "")
    added = 0

    if dtype == "vulnerability_scan":
        for v in data.get("vulnerabilities", []):
            add_finding(title=v.get("title", ""), severity=v.get("severity", "info"),
                        host=host, port=v.get("port", 0), service=v.get("service", ""),
                        description=v.get("description", ""),
                        recommendation=v.get("recommendation", ""), category="vuln")
            added += 1
    elif dtype == "web_scan":
        for f in data.get("findings", []):
            detail = f.get("detail", "")
            add_finding(title=f"{f.get('type', '')}: {detail[:60]}",
                        severity=f.get("severity", "info"), host=host,
                        description=detail, evidence=f.get("url", ""), category="web")
            added += 1
    elif dtype == "ssl_analysis":
        for f in data.get("findings", []):
            add_finding(title=f.get("title", ""), severity=f.get("severity", "info"),
                        host=host, port=data.get("port", 0),
                        description=f.get("detail", ""), category="ssl")
            added += 1
    elif dtype == "cve_scan":
        for m in data.get("matches", []):
            add_finding(title=m.get("cve_id", ""), severity=m.get("severity", "info"),
                        host=host, port=m.get("port", 0), service=m.get("service", ""),
                        description=m.get("description", ""), category="cve",
                        cvss_score=m.get("cvss", 0.0))
            added += 1
    elif dtype == "advanced_web":
        for section in ("subdomain_takeover", "directory_traversal", "cors", "open_redirect"):
            block = data.get(section) or {}
            for f in block.get("findings", []):
                title = f.get("subdomain") or f.get("param") or f.get("origin_sent") or section
                add_finding(title=f"{section}: {title}",
                            severity=f.get("severity", "info"), host=host,
                            description=str(f), category="advanced_web")
                added += 1
    return added


def get_stats() -> dict:
    init_db()
    with _conn() as con:
        total = con.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        by_sev = {}
        for row in con.execute(
                "SELECT severity, COUNT(*) as cnt FROM findings GROUP BY severity"):
            by_sev[row["severity"]] = row["cnt"]
        by_status = {}
        for row in con.execute(
                "SELECT status, COUNT(*) as cnt FROM findings GROUP BY status"):
            by_status[row["status"]] = row["cnt"]
    return {"total": total, "by_severity": by_sev, "by_status": by_status}
