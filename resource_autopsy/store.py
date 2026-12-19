"""SQLite history store with WAL, retention and bounded record counts."""
from __future__ import annotations

import json
import os
import sqlite3
import time
import zlib
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

DEFAULT_DB = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "resource-autopsy" / "history.sqlite3"


class HistoryStore:
    def __init__(self, path: str | Path = DEFAULT_DB, retention_days: int = 14,
                 max_snapshots: int = 100_000, max_db_mb: int = 256):
        self.path = Path(path).expanduser()
        self.retention_days = max(1, retention_days)
        self.max_snapshots = max(100, max_snapshots)
        self.max_db_bytes = max(8, max_db_mb) * 1024 * 1024
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(str(self.path), timeout=5)
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA synchronous=NORMAL")
        return db

    @contextmanager
    def _connection(self):
        db = self._connect()
        try:
            with db:
                yield db
        finally:
            db.close()

    def _initialize(self) -> None:
        with self._connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA auto_vacuum=INCREMENTAL")
            db.execute("CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY, timestamp REAL NOT NULL, host TEXT, payload TEXT NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS snapshots_timestamp ON snapshots(timestamp)")
            db.execute("CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            db.execute("PRAGMA user_version=1")

    def add(self, snapshot: dict[str, Any]) -> int:
        payload = b"RA1" + zlib.compress(json.dumps(snapshot, separators=(",", ":"), allow_nan=False).encode("utf-8"), level=3)
        with self._connection() as db:
            cur = db.execute("INSERT INTO snapshots(timestamp,host,payload) VALUES(?,?,?)",
                             (float(snapshot.get("timestamp", time.time())), snapshot.get("host", {}).get("hostname", ""), payload))
            self._prune(db)
            row_id = int(cur.lastrowid)
        # A checkpoint after commit avoids holding the insert transaction open.
        if row_id % 32 == 0 or (self.path.exists() and self.path.stat().st_size > self.max_db_bytes):
            try:
                with self._connection() as db:
                    db.execute("PRAGMA wal_checkpoint(PASSIVE)")
                    db.execute("PRAGMA incremental_vacuum(128)")
            except sqlite3.Error:
                pass
        return row_id

    def _prune(self, db: sqlite3.Connection) -> None:
        cutoff = time.time() - self.retention_days * 86400
        db.execute("DELETE FROM snapshots WHERE timestamp < ?", (cutoff,))
        db.execute("DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY timestamp DESC LIMIT ?)", (self.max_snapshots,))
        # SQLite pages are reclaimed only by VACUUM; truncate WAL and checkpoint here without forcing a costly VACUUM.
        try:
            if self.path.stat().st_size > self.max_db_bytes:
                db.execute("DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY timestamp DESC LIMIT ?)", (max(100, self.max_snapshots // 2),))
        except OSError:
            pass

    def history(self, limit: int = 100, since: float | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100_000))
        with self._connection() as db:
            if since is None:
                rows = db.execute("SELECT payload FROM snapshots ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
            else:
                rows = db.execute("SELECT payload FROM snapshots WHERE timestamp >= ? ORDER BY timestamp DESC LIMIT ?", (since, limit)).fetchall()
        decoded = []
        for row in reversed(rows):
            payload = row[0]
            if isinstance(payload, bytes) and payload.startswith(b"RA1"):
                payload = zlib.decompress(payload[3:]).decode("utf-8")
            decoded.append(json.loads(payload))
        return decoded

    def latest(self) -> dict[str, Any] | None:
        rows = self.history(1)
        return rows[-1] if rows else None

    def count(self) -> int:
        with self._connection() as db:
            return int(db.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0])

    def set_baseline(self, baseline: dict[str, Any]) -> None:
        with self._connection() as db:
            db.execute("INSERT INTO metadata(key,value) VALUES('baseline',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                       (json.dumps(baseline, separators=(",", ":"), allow_nan=False),))

    def get_baseline(self) -> dict[str, Any] | None:
        with self._connection() as db:
            row = db.execute("SELECT value FROM metadata WHERE key='baseline'").fetchone()
        return json.loads(row[0]) if row else None

    def export_jsonl(self, destination: str | Path, since: float | None = None) -> int:
        rows = self.history(100_000, since)
        path = Path(destination).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as stream:
            for row in rows:
                stream.write(json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n")
        return len(rows)

    def import_jsonl(self, source: str | Path, max_bytes: int = 256 * 1024 * 1024) -> int:
        path = Path(source).expanduser()
        if path.stat().st_size > max_bytes:
            raise ValueError(f"Import file exceeds safety limit ({max_bytes} bytes)")
        count = 0
        with path.open("r", encoding="utf-8") as stream:
            for line_no, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                if len(line) > 16 * 1024 * 1024:
                    raise ValueError(f"Line {line_no} exceeds 16 MiB safety limit")
                obj = json.loads(line)
                if not isinstance(obj, dict) or not isinstance(obj.get("timestamp"), (int, float)):
                    raise ValueError(f"Line {line_no} is not a Resource Autopsy snapshot")
                if obj.get("schema_version") != 1:
                    raise ValueError(f"Line {line_no} has unsupported schema version")
                self.add(obj)
                count += 1
        return count

    def stats(self) -> dict[str, Any]:
        with self._connection() as db:
            row = db.execute("SELECT MIN(timestamp),MAX(timestamp),COUNT(*) FROM snapshots").fetchone()
        return {"path": str(self.path), "snapshots": row[2], "oldest_timestamp": row[0],
                "newest_timestamp": row[1], "database_bytes": self.path.stat().st_size if self.path.exists() else 0,
                "retention_days": self.retention_days, "max_snapshots": self.max_snapshots}
