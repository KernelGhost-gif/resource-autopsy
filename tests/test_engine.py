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
        current["memory"]["pressure"]["some"]["avg10"] = "<script>bad()</script>"
        findings = investigate(current)
        html = html_report(current, findings, [current])
        text = text_report(current, findings)
        self.assertIn("&lt;host&gt;", html)
        self.assertIn("&lt;script&gt;bad()&lt;/script&gt;", html)
        self.assertNotIn("<script>bad()</script>", html)
        self.assertIn("CPU saturation", text)
        self.assertIn("Measured facts", html)


    def test_storage_pressure_includes_process_io_candidates_without_claiming_causality(self):
        current = sample(io_psi=12)
        current["processes"] = [
            {"pid": 77, "name": "writer", "read_bytes_per_second": 1024,
             "write_bytes_per_second": 3 * 1024 * 1024},
            {"pid": 88, "name": "reader", "read_bytes_per_second": 2 * 1024 * 1024,
             "write_bytes_per_second": 0},
        ]
        finding = next(x for x in investigate(current) if x["code"] == "storage-bottleneck")
        facts = finding["evidence"]["measured_facts"]
        self.assertTrue(any("PID 77 writer" in fact for fact in facts))
        self.assertTrue(any("PID 88 reader" in fact for fact in facts))
        self.assertTrue(any("do not prove" in fact for fact in facts))
        self.assertEqual(finding["confidence"], "medium")

    def test_cpu_steal_time_is_reported_separately(self):
        current = sample()
        current["cpu"]["steal_percent"] = 18.5
        finding = next(x for x in investigate(current) if x["code"] == "cpu-steal-time")
        self.assertIn("18.50%", finding["evidence"]["measured_facts"][0])
        self.assertEqual(finding["severity"], "high")

    def test_direct_reclaim_requires_pressure_context(self):
        current = sample(mem_psi=4)
        current["memory"]["direct_reclaim_pages_per_second"] = 250
        current["memory"]["direct_reclaim_reclaimed_pages_per_second"] = 80
        current["memory"]["major_faults_per_second"] = 2
        finding = next(x for x in investigate(current) if x["code"] == "memory-direct-reclaim")
        self.assertIn("250.0 pages/s", finding["evidence"]["measured_facts"][0])
        quiet = sample()
        quiet["memory"]["direct_reclaim_pages_per_second"] = 250
        self.assertNotIn("memory-direct-reclaim", {x["code"] for x in investigate(quiet)})

    def test_inode_exhaustion_is_distinct_from_byte_capacity(self):
        current = sample()
        current["disk"]["filesystems"] = [{
            "mount": "/var", "used_percent": 45, "inode_used_percent": 99,
            "inode_available": 100, "inode_total": 10000,
        }]
        finding = next(x for x in investigate(current) if x["code"] == "filesystem-inode-exhaustion")
        self.assertEqual(finding["severity"], "high")
        self.assertIn("100 available", finding["evidence"]["measured_facts"][0])

    def test_high_thermal_zone_is_not_mislabeled_as_cpu_throttling(self):
        current = sample()
        current["cpu"]["thermal"] = {"maximum_celsius": 91, "zones": [
            {"zone": "thermal_zone0", "type": "cpu", "celsius": 91}
        ]}
        finding = next(x for x in investigate(current) if x["code"] == "thermal-temperature-elevated")
        self.assertNotIn("throttling", finding["title"].lower())
        self.assertIn("91.0", finding["evidence"]["measured_facts"][0])

    def test_cgroup_io_deltas_are_reported_when_storage_pressure_exists(self):
        previous = sample(ts=100, io_psi=8)
        previous["cgroups"] = {"io_devices": [{"device": "8:0", "rbytes": 1000, "wbytes": 2000}]}
        current = sample(ts=110, io_psi=8)
        current["cgroups"] = {"io_devices": [{"device": "8:0", "rbytes": 20_000_000, "wbytes": 30_000_000}]}
        finding = next(x for x in investigate(current, previous) if x["code"] == "cgroup-io-activity")
        self.assertIn("8:0", finding["evidence"]["measured_facts"][0])

    def test_softnet_drop_counter_delta_produces_network_finding(self):
        previous = sample(ts=100)
        previous["extended"] = {"network": {"softnet": {"totals": {"dropped": 10, "time_squeeze": 0}}}}
        current = sample(ts=105)
        current["extended"] = {"network": {"softnet": {"totals": {"dropped": 25, "time_squeeze": 5}}}}
        finding = next(x for x in investigate(current, previous) if x["code"] == "network-softnet-drops")
        self.assertIn("15", finding["evidence"]["measured_facts"][0])

    def test_tcp_listen_overflows_are_reported_as_kernel_counter_deltas(self):
        previous = sample(ts=10)
        previous["extended"] = {"network": {"protocol_counters": {"TcpExt.ListenOverflows": 5}}}
        current = sample(ts=20)
        current["extended"] = {"network": {"protocol_counters": {"TcpExt.ListenOverflows": 20}}}
        finding = next(x for x in investigate(current, previous) if x["code"] == "network-tcpext-listenoverflows")
        self.assertIn("15", finding["evidence"]["measured_facts"][0])

    def test_tcp_send_queue_finding_requires_material_queue_bytes(self):
        current = sample()
        current["extended"] = {"network": {"tcp_queues": {
            "tx_queue_bytes": 5 * 1024 * 1024, "rx_queue_bytes": 0,
            "queued_socket_count": 3}}}
        finding = next(x for x in investigate(current) if x["code"] == "network-tcp-send-queues")
        self.assertIn("5242880", finding["evidence"]["measured_facts"][0])
        quiet = sample()
        quiet["extended"] = {"network": {"tcp_queues": {"tx_queue_bytes": 1024}}}
        self.assertNotIn("network-tcp-send-queues", {x["code"] for x in investigate(quiet)})

    def test_per_core_cpu_imbalance_is_not_hidden_by_aggregate(self):
        current = sample(cpu=55)
        current["cpu"]["per_core_percent"] = {"cpu0": 97.0, "cpu1": 20.0, "cpu2": 35.0}
        current["extended"] = {"cpu": {"topology": {"online_count": 3}}}
        finding = next(x for x in investigate(current) if x["code"] == "cpu-per-core-imbalance")
        self.assertIn("20.0%–97.0%", finding["evidence"]["measured_facts"][0])

    def test_dirty_writeback_requires_concurrent_io_pressure(self):
        current = sample(io_psi=4)
        current["memory"]["MemTotal"] = 8 * 1024 * 1024 * 1024
        current["extended"] = {"memory": {
            "dirty_writeback_bytes": 600 * 1024 * 1024,
            "writeback_bytes": 200 * 1024 * 1024}}
        finding = next(x for x in investigate(current) if x["code"] == "memory-dirty-writeback")
        self.assertIn("600.0 MiB", finding["evidence"]["measured_facts"][0])
        quiet = sample(io_psi=0)
        quiet["memory"]["MemTotal"] = 8 * 1024 * 1024 * 1024
        quiet["extended"] = {"memory": {"dirty_writeback_bytes": 600 * 1024 * 1024}}
        self.assertNotIn("memory-dirty-writeback", {x["code"] for x in investigate(quiet)})

    def test_kernel_slab_dominance_is_reported_separately_from_process_rss(self):
        current = sample()
        current["memory"]["MemTotal"] = 8 * 1024 * 1024 * 1024
        current["extended"] = {"memory": {"slab_total_active_bytes": 3 * 1024 * 1024 * 1024}}
        finding = next(x for x in investigate(current) if x["code"] == "memory-slab-dominance")
        self.assertEqual(finding["severity"], "medium")
        self.assertIn("37.5%", finding["evidence"]["measured_facts"][1])

    def test_empty_hugepage_pool_is_informational_not_a_host_failure(self):
        current = sample()
        current["extended"] = {"memory": {"hugepages": {"total": 4, "free": 0, "size_kb": 2048}}}
        finding = next(x for x in investigate(current) if x["code"] == "memory-hugepage-pool-empty")
        self.assertEqual(finding["severity"], "info")

    def test_file_handle_capacity_uses_allocated_not_unused_file_nr_field(self):
        current = sample()
        current["extended"] = {"system": {"limits": {"file_nr": [90, 0, 100], "file_max": 100}}}
        finding = next(x for x in investigate(current) if x["code"] == "system-file-descriptor-capacity")
        self.assertIn("90.0%", finding["evidence"]["measured_facts"][0])

    def test_global_task_capacity_uses_loadavg_task_count(self):
        current = sample()
        current["extended"] = {"system": {
            "limits": {"threads_max": 1000},
            "loadavg": {"total_entities": 900}}}
        finding = next(x for x in investigate(current) if x["code"] == "system-thread-capacity")
        self.assertIn("90.0%", finding["evidence"]["measured_facts"][0])

    def test_cgroup_pids_limit_reads_extended_current_cgroup_controls(self):
        current = sample()
        current["extended"] = {"cgroups": {"pids_current": 90, "pids_max": "100"}}
        finding = next(x for x in investigate(current) if x["code"] == "cgroup-pids-limit")
        self.assertIn("90.0%", finding["evidence"]["measured_facts"][2])

    def test_network_drop_finding_uses_measured_interface_delta(self):
        current = sample()
        current["network"]["interfaces"] = {"eth0": {"rx_drops_delta": 3, "tx_drops_delta": 0,
            "rx_errors_delta": 0, "tx_errors_delta": 0}}
        finding = next(x for x in investigate(current) if x["code"] == "network-interface-loss")
        self.assertIn("eth0", finding["evidence"]["measured_facts"][0])
        self.assertTrue(finding["evidence"]["inferred_causes"])

    def test_temporal_correlations_are_reported_as_non_causal(self):
        rows = []
        for i in range(10):
            row = sample(ts=100 + i * 5, mem_psi=float(i), io_psi=float(i * 2))
            rows.append(row)
        findings = investigate(rows[-1], rows[-2], rows)
        finding = next(x for x in findings if x["code"] == "temporal-correlations")
        self.assertTrue(finding["evidence"]["statistical_correlations"])
        self.assertIn("caused", finding["summary"])
        self.assertEqual(finding["confidence"], "low")

    def test_scheduler_runqueue_wait_uses_pid_incarnation_and_deltas(self):
        previous = sample(ts=100)
        current = sample(ts=105)
        previous["processes"] = [{"pid": 44, "starttime_ticks": 99, "name": "worker",
                                  "schedstat_runtime_ns": 1000000000, "schedstat_wait_ns": 0,
                                  "schedstat_timeslices": 10}]
        current["processes"] = [{"pid": 44, "starttime_ticks": 99, "name": "worker",
                                 "schedstat_runtime_ns": 1200000000, "schedstat_wait_ns": 100000000,
                                 "schedstat_timeslices": 20}]
        findings = investigate(current, previous, [previous, current])
        finding = next(x for x in findings if x["code"] == "scheduler-runqueue-wait")
        self.assertIn("100.0 ms", finding["evidence"]["measured_facts"][0])
        # A recycled PID must not inherit the previous process's scheduler counters.
        current["processes"][0]["starttime_ticks"] = 100
        self.assertNotIn("scheduler-runqueue-wait", [x["code"] for x in investigate(current, previous)])

    def test_process_fd_limit_finding_uses_opt_in_descriptor_census(self):
        current = sample()
        current["process_fd_scan"] = {"enabled": True, "fd_entries_scanned": 128}
        current["processes"] = [{"pid": 42, "name": "worker", "fd_count": 920,
            "fd_limit_soft": 1024, "fd_utilization_percent": 89.84,
            "fd_count_is_lower_bound": False, "deleted_open_files": 0}]
        finding = next(x for x in investigate(current) if x["code"] == "process-fd-limit")
        self.assertEqual(finding["severity"], "medium")
        self.assertIn("89.8%", finding["evidence"]["measured_facts"][0])
        self.assertIn("not identify", finding["summary"])

    def test_process_fd_limit_finding_marks_truncated_counts_as_lower_bounds(self):
        current = sample()
        current["process_fd_scan"] = {"enabled": True}
        current["processes"] = [{"pid": 43, "name": "truncated", "fd_count": 950,
            "fd_limit_soft": 1000, "fd_utilization_percent": 95.0,
            "fd_count_is_lower_bound": True, "deleted_open_files": 0}]
        finding = next(x for x in investigate(current) if x["code"] == "process-fd-limit")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["confidence"], "medium")
        self.assertIn("at least", finding["evidence"]["measured_facts"][0])

    def test_deleted_open_file_finding_is_informational(self):
        current = sample()
        current["process_fd_scan"] = {"enabled": True}
        current["processes"] = [{"pid": 44, "name": "log-writer", "deleted_open_files": 6}]
        finding = next(x for x in investigate(current) if x["code"] == "process-deleted-open-files")
        self.assertEqual(finding["severity"], "info")
        self.assertIn("not by itself evidence", finding["summary"])

    def test_cgroup_v1_failcnt_is_not_mislabeled_as_oom_kill(self):
        previous = sample(ts=200)
        previous["cgroups"] = {"version": 1, "memory_current": 900, "memory_max": 1000,
                               "memory_events": {"failcnt": 2}}
        current = sample(ts=205)
        current["cgroups"] = {"version": 1, "memory_current": 990, "memory_max": 1000,
                              "memory_events": {"failcnt": 5}}
        findings = investigate(current, previous)
        codes = {finding["code"] for finding in findings}
        self.assertIn("cgroup-memory-limit-events", codes)
        self.assertNotIn("oom-events", codes)
        finding = next(x for x in findings if x["code"] == "cgroup-memory-limit-events")
        self.assertIn("not proof", finding["summary"])


if __name__ == "__main__":
    unittest.main()
