"""SQLite history storage."""
from __future__ import annotations

import copy
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from app.core.paths import data_dir
from app.core.summary import history_fields

SCHEMA = """CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, analyzed_at TEXT NOT NULL,
    http_status INTEGER, response_ms REAL, ssl_status TEXT, domain_expiry TEXT, payload TEXT NOT NULL)"""
STATUS_FILTERS = ["All", "2xx", "3xx", "4xx / 5xx", "No response"]


def sanitize_for_history(result: dict) -> dict:
    """Remove registrant and contact details before storing."""
    clean = copy.deepcopy(result)
    dom = clean.get("sections", {}).get("domain")
    if dom:
        for key in ("registrant_org", "registrant_country", "abuse_email", "abuse_phone"):
            if key in dom:
                dom[key] = "Not stored in history"
    return clean


class HistoryDB:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = str(path or data_dir() / "history.db")
        with closing(self._conn()) as conn, conn:
            conn.execute(SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path)

    def add(self, result: dict) -> int:
        clean = sanitize_for_history(result)
        f = history_fields(clean)
        with closing(self._conn()) as conn, conn:
            cur = conn.execute(
                "INSERT INTO analyses (domain, analyzed_at, http_status, response_ms, ssl_status, domain_expiry, payload) VALUES (?,?,?,?,?,?,?)",
                (clean["domain"], clean["timestamp"], f["http_status"], f["response_ms"], f["ssl_status"], f["domain_expiry"], json.dumps(clean)))
            return int(cur.lastrowid)

    def list(self, search: str = "", status: str = "All") -> list[dict]:
        sql = "SELECT id, domain, analyzed_at, http_status, response_ms, ssl_status, domain_expiry FROM analyses WHERE domain LIKE ?"
        params: list = [f"%{search.strip().lower()}%"]
        clause = {"2xx": "http_status BETWEEN 200 AND 299", "3xx": "http_status BETWEEN 300 AND 399",
                  "4xx / 5xx": "http_status >= 400", "No response": "http_status IS NULL"}.get(status)
        if clause:
            sql += f" AND {clause}"
        sql += " ORDER BY id DESC"
        with closing(self._conn()) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute(sql, params)]

    def get(self, record_id: int) -> dict | None:
        with closing(self._conn()) as conn:
            row = conn.execute("SELECT payload FROM analyses WHERE id=?", (record_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def delete(self, ids: list[int]) -> None:
        with closing(self._conn()) as conn, conn:
            conn.executemany("DELETE FROM analyses WHERE id=?", [(i,) for i in ids])

    def clear(self) -> None:
        with closing(self._conn()) as conn, conn:
            conn.execute("DELETE FROM analyses")
