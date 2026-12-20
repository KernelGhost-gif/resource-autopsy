"""SQLite history store with WAL, retention and bounded record counts."""
from __future__ import annotations

import json
import math
import os
import sqlite3
import time
import zlib
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

DEFAULT_DB = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "resource-autopsy" / "history.sqlite3"
MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024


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
        if not isinstance(snapshot, dict) or type(snapshot.get("schema_version")) is not int or snapshot.get("schema_version") != 1:
            raise ValueError("Snapshot must be a schema_version 1 object")
        timestamp = snapshot.get("timestamp", time.time())
        if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)) or not math.isfinite(float(timestamp)):
            raise ValueError("Snapshot timestamp must be a finite number")
        if "host" in snapshot and not isinstance(snapshot["host"], dict):
            raise ValueError("Snapshot host metadata must be an object")
        raw = json.dumps(snapshot, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(raw) > MAX_SNAPSHOT_BYTES:
            raise ValueError(f"Snapshot exceeds decoded size limit ({MAX_SNAPSHOT_BYTES} bytes)")
        payload = b"RA1" + zlib.compress(raw, level=3)
        with self._connection() as db:
            cur = db.execute("INSERT INTO snapshots(timestamp,host,payload) VALUES(?,?,?)",
                             (float(timestamp), snapshot.get("host", {}).get("hostname", ""), payload))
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

    @staticmethod
    def _decode_payload(payload: str | bytes) -> dict[str, Any]:
        if isinstance(payload, bytes) and payload.startswith(b"RA1"):
            decoder = zlib.decompressobj()
            raw = decoder.decompress(payload[3:], MAX_SNAPSHOT_BYTES + 1)
            if len(raw) > MAX_SNAPSHOT_BYTES or decoder.unconsumed_tail:
                raise ValueError("Stored snapshot exceeds decoded size limit")
            raw += decoder.flush()
            if len(raw) > MAX_SNAPSHOT_BYTES or not decoder.eof:
                raise ValueError("Stored snapshot is truncated or exceeds decoded size limit")
            payload = raw.decode("utf-8")
        obj = json.loads(payload)
        if not isinstance(obj, dict) or obj.get("schema_version") != 1:
            raise ValueError("Stored record is not a supported Resource Autopsy snapshot")
        return obj

    def history(self, limit: int = 100, since: float | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100_000))
        with self._connection() as db:
            if since is None:
                rows = db.execute("SELECT payload FROM snapshots ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
            else:
                rows = db.execute("SELECT payload FROM snapshots WHERE timestamp >= ? ORDER BY timestamp DESC LIMIT ?", (since, limit)).fetchall()
        return [self._decode_payload(row[0]) for row in reversed(rows)]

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

        def parse(line: str, line_no: int) -> dict[str, Any] | None:
            if not line.strip():
                return None
            if len(line) > 16 * 1024 * 1024:
                raise ValueError(f"Line {line_no} exceeds 16 MiB safety limit")
            def reject_constant(value: str):
                raise ValueError(f"Line {line_no} contains non-finite JSON value {value}")
            try:
                obj = json.loads(line, parse_constant=reject_constant)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Line {line_no} contains invalid JSON: {exc.msg}") from exc
            if not isinstance(obj, dict) or obj.get("schema_version") != 1:
                raise ValueError(f"Line {line_no} has unsupported or invalid snapshot schema")
            timestamp = obj.get("timestamp")
            if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)) or not math.isfinite(float(timestamp)):
                raise ValueError(f"Line {line_no} timestamp must be a finite number")
            if "host" in obj and not isinstance(obj["host"], dict):
                raise ValueError(f"Line {line_no} host metadata must be an object")
            raw = json.dumps(obj, separators=(",", ":"), allow_nan=False).encode("utf-8")
            if len(raw) > MAX_SNAPSHOT_BYTES:
                raise ValueError(f"Line {line_no} exceeds decoded snapshot size limit")
            return obj

        # Validate the complete stream before inserting anything. This prevents a
        # malformed trailing row from leaving a partially imported history.
        count = 0
        with path.open("r", encoding="utf-8") as stream:
            for line_no, line in enumerate(stream, 1):
                if parse(line, line_no) is not None:
                    count += 1
        with path.open("r", encoding="utf-8") as stream:
            for line_no, line in enumerate(stream, 1):
                obj = parse(line, line_no)
                if obj is not None:
                    self.add(obj)
        return count

    def verify(self) -> dict[str, Any]:
        """Check SQLite structure and decode every retained snapshot record."""
        with self._connection() as db:
            quick_check = db.execute("PRAGMA quick_check").fetchone()[0]
            rows = db.execute("SELECT id,payload FROM snapshots ORDER BY id").fetchall()
            user_version = db.execute("PRAGMA user_version").fetchone()[0]
        corrupt = []
        for row_id, payload in rows:
            try:
                self._decode_payload(payload)
            except (ValueError, UnicodeError, json.JSONDecodeError, zlib.error) as exc:
                corrupt.append({"id": row_id, "error": str(exc)[:240]})
                if len(corrupt) >= 50:
                    break
        return {"status": "ok" if quick_check == "ok" and user_version == 1 and not corrupt else "degraded",
                "sqlite_check": quick_check, "user_version": user_version,
                "rows_checked": len(rows), "corrupt_rows": corrupt}

    def stats(self) -> dict[str, Any]:
        with self._connection() as db:
            row = db.execute("SELECT MIN(timestamp),MAX(timestamp),COUNT(*) FROM snapshots").fetchone()
        wal_path = self.path.with_name(self.path.name + "-wal")
        shm_path = self.path.with_name(self.path.name + "-shm")
        return {"path": str(self.path), "snapshots": row[2], "oldest_timestamp": row[0],
                "newest_timestamp": row[1], "database_bytes": self.path.stat().st_size if self.path.exists() else 0,
                "wal_bytes": wal_path.stat().st_size if wal_path.exists() else 0,
                "shm_bytes": shm_path.stat().st_size if shm_path.exists() else 0,
                "retention_days": self.retention_days, "max_snapshots": self.max_snapshots}
