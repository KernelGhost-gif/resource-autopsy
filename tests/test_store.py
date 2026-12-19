import json
import tempfile
import time
import unittest
from pathlib import Path
from resource_autopsy.store import HistoryStore


def snap(ts):
    return {"schema_version": 1, "timestamp": ts, "host": {"hostname": "fixture"}, "processes": []}


class HistoryStoreTests(unittest.TestCase):
    def test_add_latest_history_and_metadata_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = HistoryStore(Path(tmp) / "history.db")
            now = time.time()
            store.add(snap(now)); store.add(snap(now + 1))
            self.assertEqual(store.latest()["timestamp"], now + 1)
            self.assertEqual([x["timestamp"] for x in store.history(10)], [now, now + 1])
            baseline = {"samples": 2, "metrics": {"cpu": 3}}
            store.set_baseline(baseline)
            self.assertEqual(store.get_baseline(), baseline)

    def test_export_import_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = HistoryStore(Path(tmp) / "src.db")
            now = time.time()
            src.add(snap(now)); src.add(snap(now + 1))
            export = Path(tmp) / "snapshots.jsonl"
            self.assertEqual(src.export_jsonl(export), 2)
            dst = HistoryStore(Path(tmp) / "dst.db")
            self.assertEqual(dst.import_jsonl(export), 2)
            self.assertEqual(dst.count(), 2)

    def test_import_rejects_wrong_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.jsonl"
            path.write_text(json.dumps({"schema_version": 77, "timestamp": 1}) + "\n")
            store = HistoryStore(Path(tmp) / "history.db")
            with self.assertRaises(ValueError):
                store.import_jsonl(path)

    def test_import_rejects_non_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.jsonl"
            path.write_text('{"not":"a snapshot"}\n')
            store = HistoryStore(Path(tmp) / "history.db")
            with self.assertRaises(ValueError):
                store.import_jsonl(path)


    def test_long_running_history_is_bounded_by_snapshot_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = HistoryStore(Path(tmp) / "history.db", max_snapshots=100)
            now = time.time()
            for i in range(250):
                store.add(snap(now + i * .01))
            self.assertEqual(store.count(), 100)
            self.assertEqual(store.latest()["timestamp"], now + 249 * .01)


    def test_database_stores_compressed_snapshots_and_reads_them_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = HistoryStore(Path(tmp) / "history.db")
            obj = {"schema_version": 1, "timestamp": time.time(), "host": {"hostname": "host"},
                   "padding": "x" * 10000, "processes": []}
            store.add(obj)
            self.assertEqual(store.latest(), obj)
            with store._connection() as db:
                payload = db.execute("SELECT payload FROM snapshots LIMIT 1").fetchone()[0]
            self.assertIsInstance(payload, bytes)
            self.assertTrue(payload.startswith(b"RA1"))


if __name__ == "__main__":
    unittest.main()
