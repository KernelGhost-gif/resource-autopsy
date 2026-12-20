import io
import json
import unittest
from pathlib import Path
from contextlib import redirect_stdout
from unittest.mock import patch

from resource_autopsy.cli import build_parser, main, _duration


class TraceCliTests(unittest.TestCase):
    def test_trace_subcommand_parses_profile_and_duration(self):
        args = build_parser().parse_args(["trace", "--duration", "12", "--profile", "scheduler,network", "--json"])
        self.assertEqual(args.command, "trace")
        self.assertEqual(args.duration, 12)
        self.assertEqual(args.profile, "scheduler,network")
        self.assertTrue(args.json)

    def test_monitor_zero_duration_remains_an_unbounded_session(self):
        args = build_parser().parse_args(["monitor", "--duration", "0"])
        self.assertEqual(args.duration, 0)

    def test_extended_command_parses_json_mode(self):
        args = build_parser().parse_args(["extended", "--json"])
        self.assertEqual(args.command, "extended")
        self.assertTrue(args.json)

    def test_extended_command_serializes_inventory(self):
        sample = {"extended": {"cpu": {"topology": {"online_count": 8}},
                               "network": {"softnet": {"totals": {"dropped": 2}}},
                               "memory": {"hugepages": {"total": 4}},
                               "storage": {"devices": {}, "mounts": []},
                               "system": {"limits": {"pid_max": 32768}}}}
        output = io.StringIO()
        with patch("resource_autopsy.cli._latest_context", return_value=(sample, [], None)):
            with redirect_stdout(output):
                rc = main(["extended", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(output.getvalue())
        self.assertEqual(data["cpu"]["topology"]["online_count"], 8)

    def test_doctor_treats_missing_extended_interfaces_as_optional(self):
        from unittest.mock import Mock
        fake = Mock()
        fake.path = Path("/tmp/resource-autopsy-test.db")
        output = io.StringIO()
        def access(path, mode):
            return str(path) != "/proc/slabinfo"
        with patch("resource_autopsy.cli._store", return_value=fake):
            with patch("resource_autopsy.cli.os.access", side_effect=access):
                with redirect_stdout(output):
                    rc = main(["doctor", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(output.getvalue())
        self.assertEqual(data["status"], "ok")
        slab = next(x for x in data["checks"] if x["name"] == "kernel slab metrics")
        self.assertEqual(slab["status"], "unsupported")

    def test_history_command_reports_database_stats(self):
        from unittest.mock import Mock
        fake = Mock()
        fake.stats.return_value = {"snapshots": 12, "database_bytes": 4096, "wal_bytes": 1024, "shm_bytes": 512}
        output = io.StringIO()
        with patch("resource_autopsy.cli._store", return_value=fake):
            with redirect_stdout(output):
                rc = main(["history", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(output.getvalue())["snapshots"], 12)

    def test_verify_command_returns_nonzero_when_database_is_degraded(self):
        from unittest.mock import Mock
        fake = Mock()
        fake.verify.return_value = {"status": "degraded", "sqlite_check": "ok",
                                    "rows_checked": 2, "corrupt_rows": [{"id": 7, "error": "bad checksum"}]}
        output = io.StringIO()
        with patch("resource_autopsy.cli._store", return_value=fake):
            with redirect_stdout(output):
                rc = main(["verify", "--json"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(output.getvalue())["corrupt_rows"][0]["id"], 7)

    def test_verify_command_returns_zero_for_clean_database(self):
        from unittest.mock import Mock
        fake = Mock()
        fake.verify.return_value = {"status": "ok", "sqlite_check": "ok",
                                    "rows_checked": 2, "corrupt_rows": []}
        output = io.StringIO()
        with patch("resource_autopsy.cli._store", return_value=fake):
            with redirect_stdout(output):
                rc = main(["verify", "--json"])
        self.assertEqual(rc, 0)

    def test_devices_and_interfaces_commands_parse(self):
        devices = build_parser().parse_args(["devices", "--limit", "5", "--json"])
        interfaces = build_parser().parse_args(["interfaces", "--limit", "7", "--json"])
        self.assertEqual(devices.command, "devices")
        self.assertEqual(devices.limit, 5)
        self.assertEqual(interfaces.command, "interfaces")
        self.assertTrue(interfaces.json)

    def test_devices_command_emits_latest_device_data(self):
        sample = {"disk": {"devices": {"nvme0n1": {"busy_percent": 12.5, "read_bytes_per_second": 1000}}}}
        output = io.StringIO()
        with patch("resource_autopsy.cli._latest_context", return_value=(sample, [], None)):
            with redirect_stdout(output):
                rc = main(["devices", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(output.getvalue())[0]["device"], "nvme0n1")

    def test_interfaces_command_emits_link_metadata_and_rates(self):
        sample = {"network": {"interfaces": {"eth0": {"rx_bytes_per_second": 1000, "tx_bytes_per_second": 2000}},
                             "interface_metadata": {"eth0": {"operstate": "up", "speed_mbps": 1000}}}}
        output = io.StringIO()
        with patch("resource_autopsy.cli._latest_context", return_value=(sample, [], None)):
            with redirect_stdout(output):
                rc = main(["interfaces", "--json"])
        self.assertEqual(rc, 0)
        row = json.loads(output.getvalue())[0]
        self.assertEqual(row["operstate"], "up")
        self.assertEqual(row["speed_mbps"], 1000)

    def test_process_sort_wait_is_supported(self):
        args = build_parser().parse_args(["processes", "--sort", "wait"])
        self.assertEqual(args.sort, "wait")

    def test_duration_parser_rejects_negative_and_non_finite_values(self):
        for value in ("-2h", "nan", "inf"):
            with self.assertRaises(Exception):
                _duration(value)

    def test_nan_sample_interval_is_rejected(self):
        with self.assertRaises(SystemExit):
            main(["snapshot", "--sample-interval", "nan", "--json"])

    def test_nonpositive_output_limit_is_rejected(self):
        with self.assertRaises(SystemExit):
            main(["devices", "--limit", "0", "--json"])

    def test_trace_json_output_uses_backend_result(self):
        result = {"duration_seconds": 1.0, "probes_attached": [],
                  "probes_unavailable_or_failed": [], "scheduler": {"by_process": []},
                  "network": {"per_process_tcp_bytes": []}, "block": {"request_latency": None},
                  "locks": {"mutex": None, "rwsem_read": None, "rwsem_write": None}}
        output = io.StringIO()
        with patch("resource_autopsy.tracing.run_trace", return_value=result):
            with redirect_stdout(output):
                rc = main(["trace", "--duration", "1", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(output.getvalue()), result)


if __name__ == "__main__":
    unittest.main()
