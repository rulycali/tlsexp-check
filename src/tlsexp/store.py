"""SQLite history for certificate checks."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS checks (
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    days_left INTEGER NOT NULL,
    status TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    PRIMARY KEY (host, port, checked_at)
);
CREATE INDEX IF NOT EXISTS checks_lookup ON checks (host, port, checked_at DESC);
"""

LATEST_SQL = """
SELECT host, port, not_after, days_left, status, checked_at FROM (
    SELECT *, ROW_NUMBER() OVER (
        PARTITION BY host, port ORDER BY checked_at DESC
    ) AS rn
    FROM checks
) WHERE rn = 1 ORDER BY days_left ASC
"""


class Store:
    """Thin wrapper around a SQLite file holding one row per check."""

    def __init__(self, path: str) -> None:
        self.path = str(path)
        self._conn = sqlite3.connect(self.path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    def record(self, row: dict, checked_at: str | None = None) -> None:
        stamp = checked_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
        self._conn.execute(
            "INSERT OR REPLACE INTO checks"
            " (host, port, not_before, not_after, days_left, status, checked_at)"
            " VALUES (:host, :port, :not_before, :not_after, :days_left, :status, :checked_at)",
            {**row, "checked_at": stamp},
        )
        self._conn.commit()

    def latest(self) -> list[sqlite3.Row]:
        return list(self._conn.execute(LATEST_SQL))

    def history(self, host: str, port: int, limit: int = 5) -> list[sqlite3.Row]:
        cursor = self._conn.execute(
            "SELECT checked_at, days_left, status FROM checks"
            " WHERE host = ? AND port = ? ORDER BY checked_at DESC LIMIT ?",
            (host, port, limit),
        )
        return list(cursor)
