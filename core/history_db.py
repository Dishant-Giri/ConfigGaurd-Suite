"""SQLite persistence for completed scans. Rows survive restarts and nothing is seeded."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator

MODULE_CONFIG = "ConfigGuard"
MODULE_PHISH = "PhishGuard"

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "scan_history.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp      TEXT    NOT NULL,
    module         TEXT    NOT NULL,
    target         TEXT    NOT NULL,
    score          INTEGER,
    verdict        TEXT    NOT NULL,
    findings_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans (timestamp);
"""


@dataclass(slots=True)
class HistoryRecord:
    id: int
    timestamp: str
    module: str
    target: str
    score: int | None
    verdict: str
    findings_count: int

    def _as_tuple(self) -> tuple:
        return (
            self.id,
            self.timestamp,
            self.module,
            self.target,
            self.score,
            self.verdict,
            self.findings_count,
        )

    def _as_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "module": self.module,
            "target": self.target,
            "score": self.score,
            "verdict": self.verdict,
            "findings_count": self.findings_count,
        }

    def __len__(self) -> int:
        return 7

    def __iter__(self):
        return iter(self._as_tuple())

    def __getitem__(self, key):
        if isinstance(key, str):
            return self._as_dict()[key]
        return self._as_tuple()[key]

    def keys(self):
        return self._as_dict().keys()

    def get(self, key: str, default=None):
        return self._as_dict().get(key, default)

@contextmanager
def _connect(db_path: Path = DB_PATH) -> Iterator[sqlite3.Connection]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path = DB_PATH) -> None:
    with _connect(db_path) as conn:
        conn.executescript(_SCHEMA)


def add_scan(
    module: str,
    target: str,
    score: int | None,
    verdict: str,
    findings_count: int,
    db_path: Path = DB_PATH,
) -> int:
    """Store one finished scan and return its row id.

    For ConfigGuard, score is the 0-100 security score. For PhishGuard it is the 0-100 risk score.
    """
    stamp = datetime.now().isoformat(sep=" ", timespec="seconds")
    with _connect(db_path) as conn:
        conn.executescript(_SCHEMA)
        cur = conn.execute(
            "INSERT INTO scans (timestamp, module, target, score, verdict, findings_count) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (stamp, module, target, score, verdict, findings_count),
        )
        return int(cur.lastrowid)


def fetch_history(
    module: str | None = None,
    search: str = "",
    limit: int = 500,
    db_path: Path = DB_PATH,
) -> list[HistoryRecord]:
    """Newest first. module=None or "All" means no module filter; search matches target or verdict."""
    clauses: list[str] = []
    params: list[object] = []
    if module and module != "All":
        clauses.append("module = ?")
        params.append(module)
    if search.strip():
        # instr() avoids having to escape % and _ the way LIKE would
        clauses.append("(instr(lower(target), lower(?)) > 0 OR instr(lower(verdict), lower(?)) > 0)")
        params.extend([search.strip(), search.strip()])
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with _connect(db_path) as conn:
        conn.executescript(_SCHEMA)
        rows = conn.execute(
            f"SELECT id, timestamp, module, target, score, verdict, findings_count "
            f"FROM scans {where} ORDER BY timestamp DESC, id DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
    return [HistoryRecord(**dict(row)) for row in rows]


def clear_history(db_path: Path = DB_PATH) -> None:
    with _connect(db_path) as conn:
        conn.executescript(_SCHEMA)
        conn.execute("DELETE FROM scans")
