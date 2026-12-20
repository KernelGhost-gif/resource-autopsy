import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import resource_autopsy.tracing as tracing_module
from resource_autopsy.tracing import (
    TraceUnavailable, _attach, _histogram, build_probe_plan, missing_probe_symbols, read_kprobe_symbols, run_trace
)


class FakeStats:
    count = 4
    total_ns = 10_000_000
    max_ns = 5_000_000
    buckets = [0] * 16

    def __init__(self):
        self.buckets[11] = 3
        self.buckets[12] = 1


class FakeBPF:
    def __init__(self, fail_return=False):
        self.calls = []
        self.fail_return = fail_return

    def attach_kprobe(self, **kwargs):
        self.calls.append(("entry", kwargs["event"]))
    
    def attach_kretprobe(self, **kwargs):
        self.calls.append(("return", kwargs["event"]))
        if self.fail_return:
            raise RuntimeError("probe not attachable")

    def detach_kprobe(self, **kwargs):
        self.calls.append(("detach-entry", kwargs["event"]))

    def detach_kretprobe(self, **kwargs):
        self.calls.append(("detach-return", kwargs["event"]))


class TracingTests(unittest.TestCase):
    def test_read_kallsyms_ignores_short_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kallsyms"
            path.write_text("00000000 T tcp_sendmsg\n00000000 t finish_task_switch.isra.0\nmalformed\n")
            symbols = read_kprobe_symbols(path)
        self.assertIn("tcp_sendmsg", symbols)
        self.assertIn("finish_task_switch.isra.0", symbols)
        self.assertEqual(len(symbols), 2)

    def test_probe_plan_resolves_available_symbols(self):
        symbols = {
            "try_to_wake_up", "finish_task_switch.isra.0",
            "tcp_sendmsg", "tcp_recvmsg",
            "blk_mq_start_request", "blk_mq_end_request",
            "__mutex_lock", "rwsem_down_read_slowpath"
        }
        plan = build_probe_plan(symbols, "all")
        features = {entry["feature"] for entry in plan}
        self.assertEqual(features, {"scheduler", "network_tx", "network_rx", "block", "mutex", "rwsem_read"})
        scheduler = next(item for item in plan if item["feature"] == "scheduler")
        self.assertEqual(scheduler["return"], "finish_task_switch.isra.0")
    def test_missing_probe_symbols_are_reported_per_feature(self):
        missing = missing_probe_symbols({"tcp_sendmsg"}, "network,scheduler")
        by_feature = {item["feature"]: item["symbols"] for item in missing}
        self.assertEqual(by_feature["network_rx"], ["tcp_recvmsg"])
        self.assertIn("try_to_wake_up", by_feature["scheduler"])
        self.assertIn("finish_task_switch", by_feature["scheduler"])

    def test_probe_plan_requires_both_entry_and_return(self):
        plan = build_probe_plan({"try_to_wake_up"}, "scheduler")
        self.assertEqual(plan, [])

    def test_probe_plan_accepts_selected_modules_and_rejects_unknown(self):
        plan = build_probe_plan({"tcp_sendmsg", "tcp_recvmsg"}, "network")
        self.assertEqual({item["feature"] for item in plan}, {"network_tx", "network_rx"})
        with self.assertRaises(ValueError):
            build_probe_plan({"tcp_sendmsg"}, "network,magic")

    def test_attach_rolls_back_when_return_probe_fails(self):
        fake = FakeBPF(fail_return=True)
        plan = [{"feature": "network_tx", "entry": "tcp_sendmsg",
                 "return": "tcp_sendmsg", "entry_fn": "entry", "return_fn": "ret"}]
        attached, errors = _attach(fake, plan)
        self.assertEqual(attached, [])
        self.assertTrue(errors)
        self.assertIn(("detach-entry", "tcp_sendmsg"), fake.calls)

    def test_histogram_produces_approximate_percentiles(self):
        result = _histogram(FakeStats())
        self.assertEqual(result["count"], 4)
        self.assertEqual(result["total_duration_ms"], 10.0)
        self.assertEqual(result["mean_us"], 2500.0)
        self.assertEqual(result["p50_upper_bound_us"], 4096)
        self.assertEqual(result["p95_upper_bound_us"], 8192)

    def test_trace_reports_missing_bcc_without_affecting_base_package(self):
        with patch.object(tracing_module.platform, "system", return_value="Linux"):
            with patch.object(tracing_module.importlib, "import_module", side_effect=ImportError("not installed")):
                with self.assertRaisesRegex(TraceUnavailable, "BCC Python bindings are missing"):
                    run_trace(1, "scheduler")

    def test_trace_window_is_bounded(self):
        with self.assertRaisesRegex(ValueError, "between 0 and 300"):
            run_trace(301, "all")


if __name__ == "__main__":
    unittest.main()
