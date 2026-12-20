import io
import json
import unittest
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
