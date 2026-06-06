"""Persistência SQLite para varreduras internas de vulnerabilidades."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "vuln_interna.db"


@contextmanager
def get_conn():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                networks TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                progress INTEGER NOT NULL DEFAULT 0,
                message TEXT,
                options_json TEXT,
                summary_json TEXT,
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT
            );

            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                level TEXT NOT NULL DEFAULT 'info',
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                ip TEXT NOT NULL,
                hostname TEXT,
                status TEXT NOT NULL DEFAULT 'up',
                os_guess TEXT,
                meta_json TEXT,
                discovered_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS ports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL DEFAULT 'tcp',
                state TEXT,
                service TEXT,
                product TEXT,
                version TEXT,
                extra_info TEXT,
                FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                host_id INTEGER,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'info',
                host TEXT,
                port INTEGER,
                protocol TEXT,
                location TEXT,
                description TEXT,
                evidence TEXT,
                cve_ids TEXT,
                references_json TEXT,
                tags_json TEXT,
                raw_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
                FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE SET NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_hosts_scan ON hosts(scan_id, ip);
            CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, severity);
            CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(scan_id);

            CREATE TABLE IF NOT EXISTS scan_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                scope_name TEXT NOT NULL,
                status TEXT NOT NULL,
                summary_json TEXT,
                snapshot_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                finished_at TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_snapshots_scope_time
            ON scan_snapshots(scope_name, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_snapshots_scan
            ON scan_snapshots(scan_id);
            """
        )
        _migrate_schema(conn)


def _migrate_schema(conn: sqlite3.Connection) -> None:
    cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)").fetchall()}
    if "snapshot_json" not in cols:
        conn.execute("ALTER TABLE scans ADD COLUMN snapshot_json TEXT")


def create_scan(name: str, networks: List[str], options: Optional[Dict] = None) -> int:
    now = datetime.now().isoformat()
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (name, networks, status, options_json, created_at)
            VALUES (?, ?, 'pending', ?, ?)
            """,
            (name, json.dumps(networks), json.dumps(options or {}), now),
        )
        return int(cur.lastrowid)


def update_scan(scan_id: int, **fields) -> None:
    allowed = {
        "status", "progress", "message", "summary_json", "snapshot_json",
        "started_at", "finished_at", "options_json",
    }
    updates = {k: v for k, v in fields.items() if k in allowed}
    if not updates:
        return
    for key in ("summary_json", "snapshot_json", "options_json"):
        if key in updates and isinstance(updates[key], dict):
            updates[key] = json.dumps(updates[key])
    cols = ", ".join(f"{k}=?" for k in updates)
    vals = list(updates.values()) + [scan_id]
    with get_conn() as conn:
        conn.execute(f"UPDATE scans SET {cols} WHERE id=?", vals)


def add_log(scan_id: int, message: str, level: str = "info") -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO scan_logs (scan_id, level, message, created_at) VALUES (?, ?, ?, ?)",
            (scan_id, level, message, datetime.now().isoformat()),
        )


def get_scan(scan_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    return _row_to_dict(row) if row else None


def list_campaigns() -> List[str]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT DISTINCT name FROM scans ORDER BY name COLLATE NOCASE"
        ).fetchall()
    return [r["name"] for r in rows]


def list_scans_by_campaign(campaign: str, limit: int = 80) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM scans WHERE name=?
            ORDER BY created_at DESC LIMIT ?
            """,
            (campaign, limit),
        ).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_active_scan(campaign: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Retorna scan em execução (running/pending/aborting), opcionalmente por escopo."""
    query = """
        SELECT * FROM scans
        WHERE status IN ('running', 'pending', 'aborting')
    """
    params: List[Any] = []
    if campaign:
        query += " AND name=?"
        params.append(campaign)
    query += " ORDER BY created_at DESC LIMIT 1"
    with get_conn() as conn:
        row = conn.execute(query, params).fetchone()
    return _row_to_dict(row) if row else None


def get_latest_completed_scan(campaign: str) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT * FROM scans WHERE name=? AND status='completed'
            ORDER BY created_at DESC LIMIT 1
            """,
            (campaign,),
        ).fetchone()
    return _row_to_dict(row) if row else None


def list_scans(limit: int = 50) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
    return [_row_to_dict(r) for r in rows]


def add_host(scan_id: int, ip: str, **extra) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO hosts (scan_id, ip, hostname, status, os_guess, meta_json, discovered_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                ip,
                extra.get("hostname"),
                extra.get("status", "up"),
                extra.get("os_guess"),
                json.dumps(extra.get("meta") or {}),
                datetime.now().isoformat(),
            ),
        )
        return int(cur.lastrowid)


def add_port(host_id: int, port: int, **extra) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO ports (host_id, port, protocol, state, service, product, version, extra_info)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                host_id,
                port,
                extra.get("protocol", "tcp"),
                extra.get("state", "open"),
                extra.get("service"),
                extra.get("product"),
                extra.get("version"),
                extra.get("extra_info"),
            ),
        )
        return int(cur.lastrowid)


def add_finding(scan_id: int, finding: Dict[str, Any], host_id: Optional[int] = None) -> int:
    cves = finding.get("cve_ids") or finding.get("cves") or []
    if isinstance(cves, list):
        cve_text = ",".join(cves)
    else:
        cve_text = str(cves)

    refs = finding.get("references") or []
    tags = finding.get("tags") or []

    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO findings (
                scan_id, host_id, source, title, severity, host, port, protocol,
                location, description, evidence, cve_ids, references_json, tags_json,
                raw_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                host_id,
                finding.get("source", "generic"),
                finding.get("title", "Achado"),
                finding.get("severity", "info"),
                finding.get("host"),
                finding.get("port"),
                finding.get("protocol"),
                finding.get("location"),
                finding.get("description"),
                finding.get("evidence"),
                cve_text,
                json.dumps(refs),
                json.dumps(tags),
                json.dumps(finding.get("raw") or finding),
                datetime.now().isoformat(),
            ),
        )
        return int(cur.lastrowid)


def get_hosts(scan_id: int) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM hosts WHERE scan_id=? ORDER BY ip", (scan_id,)
        ).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_ports_for_scan(scan_id: int) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT p.*, h.ip, h.hostname
            FROM ports p
            JOIN hosts h ON h.id = p.host_id
            WHERE h.scan_id=?
            ORDER BY h.ip, p.port
            """,
            (scan_id,),
        ).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_findings(scan_id: int, severity: Optional[str] = None) -> List[Dict[str, Any]]:
    query = "SELECT * FROM findings WHERE scan_id=?"
    params: List[Any] = [scan_id]
    if severity:
        query += " AND severity=?"
        params.append(severity)
    query += " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, title"
    with get_conn() as conn:
        rows = conn.execute(query, params).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_logs(scan_id: int, limit: int = 500) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM scan_logs WHERE scan_id=? ORDER BY id DESC LIMIT ?",
            (scan_id, limit),
        ).fetchall()
    return [_row_to_dict(r) for r in reversed(rows)]


def save_full_snapshot(scan_id: int, snapshot: Dict[str, Any], status: str = "completed") -> int:
    """Persiste snapshot completo na tabela scans e no histórico scan_snapshots."""
    scan = get_scan(scan_id)
    if not scan:
        raise ValueError(f"Scan {scan_id} não encontrado")

    summary = snapshot.get("summary") or build_summary(scan_id)
    now = datetime.now().isoformat()
    finished = scan.get("finished_at") or now

    with get_conn() as conn:
        conn.execute(
            "UPDATE scans SET snapshot_json=?, summary_json=? WHERE id=?",
            (json.dumps(snapshot), json.dumps(summary), scan_id),
        )
        cur = conn.execute(
            """
            INSERT INTO scan_snapshots (
                scan_id, scope_name, status, summary_json, snapshot_json,
                created_at, finished_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                scan.get("name", ""),
                status,
                json.dumps(summary),
                json.dumps(snapshot),
                scan.get("created_at") or now,
                finished,
            ),
        )
        return int(cur.lastrowid)


def get_snapshot_json(scan_id: int) -> Optional[Dict[str, Any]]:
    scan = get_scan(scan_id)
    if not scan:
        return None
    raw = scan.get("snapshot_json")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            pass
    return None


def list_scope_snapshots(scope_name: str, limit: int = 80) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, scan_id, scope_name, status, summary_json, created_at, finished_at
            FROM scan_snapshots
            WHERE scope_name=? AND status='completed'
            ORDER BY created_at DESC LIMIT ?
            """,
            (scope_name, limit),
        ).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_snapshot_by_id(snapshot_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM scan_snapshots WHERE id=?", (snapshot_id,)
        ).fetchone()
    if not row:
        return None
    d = _row_to_dict(row)
    if isinstance(d.get("snapshot_json"), str):
        try:
            d["snapshot_json"] = json.loads(d["snapshot_json"])
        except json.JSONDecodeError:
            pass
    return d


def build_summary(scan_id: int) -> Dict[str, Any]:
    with get_conn() as conn:
        hosts = conn.execute(
            "SELECT COUNT(*) AS c FROM hosts WHERE scan_id=?", (scan_id,)
        ).fetchone()["c"]
        ports = conn.execute(
            """
            SELECT COUNT(*) AS c FROM ports p
            JOIN hosts h ON h.id=p.host_id WHERE h.scan_id=?
            """,
            (scan_id,),
        ).fetchone()["c"]
        findings = conn.execute(
            "SELECT severity, COUNT(*) AS c FROM findings WHERE scan_id=? GROUP BY severity",
            (scan_id,),
        ).fetchall()
        cves = conn.execute(
            """
            SELECT COUNT(DISTINCT cve) AS c FROM (
                SELECT TRIM(value) AS cve FROM findings, json_each(
                    '["' || REPLACE(COALESCE(cve_ids,''), ',', '","') || '"]'
                ) WHERE scan_id=? AND TRIM(value) LIKE 'CVE-%'
            )
            """,
            (scan_id,),
        ).fetchone()["c"]

    by_severity = {r["severity"]: r["c"] for r in findings}
    return {
        "hosts": hosts,
        "ports": ports,
        "findings_total": sum(by_severity.values()),
        "by_severity": {
            "critical": by_severity.get("critical", 0),
            "high": by_severity.get("high", 0),
            "medium": by_severity.get("medium", 0),
            "low": by_severity.get("low", 0),
            "info": by_severity.get("info", 0),
        },
        "unique_cves": cves,
    }


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    for key in ("networks", "options_json", "summary_json", "snapshot_json",
                "meta_json", "references_json", "tags_json", "raw_json"):
        if key in d and isinstance(d[key], str):
            try:
                d[key] = json.loads(d[key])
            except (json.JSONDecodeError, TypeError):
                pass
    if "networks" in d and isinstance(d["networks"], str):
        try:
            d["networks"] = json.loads(d["networks"])
        except json.JSONDecodeError:
            d["networks"] = [d["networks"]]
    return d
