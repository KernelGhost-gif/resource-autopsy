import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from resource_autopsy.cli import build_parser, main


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
