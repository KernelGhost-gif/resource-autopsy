import unittest
import time
from resource_autopsy.engine import baseline_regressions, build_baseline, compare_snapshots, investigate
from resource_autopsy.reports import html_report, text_report


def sample(ts=100, cpu=10, mem=50, mem_psi=0, io_psi=0):
    return {"schema_version": 1, "timestamp": ts,
            "host": {"cpu_count": 4},
            "cpu": {"utilization_percent": cpu, "run_queue": 1, "context_switches_per_second": 10,
                    "pressure": {"some": {"avg10": 0}}},
            "memory": {"used_percent": mem, "pressure": {"some": {"avg10": mem_psi}, "full": {"avg10": 0}},
                       "swap_in_bytes_per_second": 0, "swap_out_bytes_per_second": 0, "vm_events_delta": {"oom_kill": 0}},
            "disk": {"devices": {}, "filesystems": [], "pressure": {"some": {"avg10": io_psi}, "full": {"avg10": 0}}},
            "network": {"counters": {}, "tcp_states": {}}, "cgroups": {}, "processes": []}


class InvestigationTests(unittest.TestCase):
    def test_pressure_finding_has_separate_evidence_categories(self):
        result = investigate(sample(mem_psi=22))
        finding = next(x for x in result if x["code"] == "memory-pressure")
        self.assertTrue(finding["evidence"]["measured_facts"])
        self.assertTrue(finding["evidence"]["statistical_correlations"])
        self.assertTrue(finding["evidence"]["inferred_causes"])
        self.assertTrue(finding["evidence"]["unverified_hypotheses"])

    def test_oom_event_is_delta_not_lifetime_counter(self):
        previous = sample(ts=time.time())
        previous["cgroups"] = {"memory_events": {"oom_kill": 2}}
        current = sample(ts=previous["timestamp"] + 1)
        current["cgroups"] = {"memory_events": {"oom_kill": 2}}
        self.assertNotIn("oom-events", [f["code"] for f in investigate(current, previous)])
        current["cgroups"]["memory_events"]["oom_kill"] = 3
        self.assertIn("oom-events", [f["code"] for f in investigate(current, previous)])

    def test_cpu_saturation_requires_queue_or_pressure(self):
        current = sample(cpu=99)
        self.assertNotIn("cpu-saturation", [f["code"] for f in investigate(current)])
        current["cpu"]["run_queue"] = 8
        self.assertIn("cpu-saturation", [f["code"] for f in investigate(current)])

    def test_baseline_and_regression(self):
        rows = [sample(ts=i, cpu=20, mem=50) for i in range(1, 5)]
        baseline = build_baseline(rows)
        current = sample(cpu=60, mem=50)
        regressions = baseline_regressions(current, baseline)
        self.assertEqual(baseline["samples"], 4)
        self.assertIn("cpu_utilization_percent", [x["metric"] for x in regressions])

    def test_compare_timestamps_and_delta(self):
        older = sample(ts=10, cpu=20)
        newer = sample(ts=20, cpu=55)
        result = compare_snapshots(older, newer)
        self.assertEqual(result["elapsed_seconds"], 10)
        self.assertEqual(result["deltas"][0]["delta"], 35)


    def test_reports_escape_untrusted_host_and_include_findings(self):
        current = sample(cpu=99)
        current["host"] = {"hostname": "<host>"}
        current["cpu"]["run_queue"] = 12
        findings = investigate(current)
        html = html_report(current, findings, [current])
        text = text_report(current, findings)
        self.assertIn("&lt;host&gt;", html)
        self.assertIn("CPU saturation", text)
        self.assertIn("Measured facts", html)


    def test_network_drop_finding_uses_measured_interface_delta(self):
        current = sample()
        current["network"]["interfaces"] = {"eth0": {"rx_drops_delta": 3, "tx_drops_delta": 0,
            "rx_errors_delta": 0, "tx_errors_delta": 0}}
        finding = next(x for x in investigate(current) if x["code"] == "network-interface-loss")
        self.assertIn("eth0", finding["evidence"]["measured_facts"][0])
        self.assertTrue(finding["evidence"]["inferred_causes"])


if __name__ == "__main__":
    unittest.main()
