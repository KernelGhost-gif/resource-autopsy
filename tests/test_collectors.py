import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resource_autopsy.collectors import (_cpu_rate, _process_rates, _select_processes, parse_psi,
    read_cpu_stat, read_meminfo, read_netdev, read_processes, read_process_counters, collect_snapshot, read_process_socket_owners)


class CollectorParsingTests(unittest.TestCase):
    def test_psi_parses_some_and_full(self):
        parsed = parse_psi("some avg10=12.50 avg60=8.00 avg300=4.00 total=1234\nfull avg10=2.0 avg60=1.0 avg300=0.5 total=90\n")
        self.assertEqual(parsed["some"]["avg10"], 12.5)
        self.assertEqual(parsed["some"]["total"], 1234)
        self.assertEqual(parsed["full"]["avg10"], 2.0)

    def test_cpu_parser_and_rate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "stat").write_text("cpu 100 0 50 800 10 0 0 0 5 0\ncpu0 100 0 50 800 10 0 0 0 5 0\nctxt 1000\nprocesses 50\nprocs_running 3\nprocs_blocked 1\n")
            (root / "loadavg").write_text("2.0 1.0 0.5 3/100 111\n")
            a = read_cpu_stat(root)
            (root / "stat").write_text("cpu 150 0 70 880 20 0 0 0 15 0\ncpu0 150 0 70 880 20 0 0 0 15 0\nctxt 1100\nprocesses 60\nprocs_running 4\nprocs_blocked 2\n")
            b = read_cpu_stat(root)
        result = _cpu_rate(a, b, 1.0)
        # Guest counters are excluded because Linux includes them in user/nice.
        self.assertAlmostEqual(result["utilization_percent"], 43.75, places=2)
        self.assertEqual(result["context_switches_per_second"], 100)
        self.assertEqual(result["run_queue"], 3)
        self.assertEqual(result["blocked_processes"], 2)

    def test_meminfo_converts_kib_and_calculates_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 500 kB\n")
            data = read_meminfo(root)
        self.assertEqual(data["MemTotal"], 1_024_000)
        self.assertEqual(data["used_bytes"], 768_000)
        self.assertEqual(data["used_percent"], 75.0)

    def test_netdev_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "net"
            root.mkdir()
            (root / "dev").write_text("Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\neth0: 100 2 3 4 0 0 0 0 200 3 1 2 0 0 0 0\n")
            data = read_netdev(Path(tmp))
        self.assertEqual(data["eth0"]["rx_bytes"], 100)
        self.assertEqual(data["eth0"]["tx_drops"], 2)

    def test_process_disappearance_is_not_attributed(self):
        before = [{"pid": 10, "starttime_ticks": 1, "utime_ticks": 100, "stime_ticks": 10, "read_bytes": 500, "write_bytes": 900, "rss_bytes": 10}]
        after = [{"pid": 11, "starttime_ticks": 2, "utime_ticks": 100, "stime_ticks": 10, "read_bytes": 500, "write_bytes": 900, "rss_bytes": 10}]
        result = _process_rates(before, after, 1)
        self.assertEqual(result[0]["cpu_percent"], 0)
        self.assertEqual(result[0]["read_bytes_per_second"], 0)

    def test_process_retention_preserves_cpu_io_and_memory_leaders(self):
        processes = [
            {"pid": 1, "starttime_ticks": 11, "cpu_percent": 90, "rss_bytes": 100,
             "read_bytes_per_second": 0, "write_bytes_per_second": 0},
            {"pid": 2, "starttime_ticks": 22, "cpu_percent": 5, "rss_bytes": 200,
             "read_bytes_per_second": 2_000_000, "write_bytes_per_second": 3_000_000},
            {"pid": 3, "starttime_ticks": 33, "cpu_percent": 10, "rss_bytes": 900,
             "read_bytes_per_second": 0, "write_bytes_per_second": 0},
            {"pid": 4, "starttime_ticks": 44, "cpu_percent": 1, "rss_bytes": 1,
             "read_bytes_per_second": 1, "write_bytes_per_second": 1},
        ]
        selected = _select_processes(processes, 3)
        self.assertEqual({p["pid"] for p in selected}, {1, 2, 3})
        self.assertLessEqual(len(_select_processes(processes, 2)), 2)
        self.assertEqual(_select_processes(processes, 1)[0]["pid"], 1)

    def test_process_stat_handles_parentheses_in_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root / "123"
            p.mkdir()
            # Fields following ')' begin at kernel stat field 3 (state).
            tail = ["S", "1", "1", "0", "-1", "0", "0", "0", "0", "0", "0", "10", "5", "0", "0", "20", "0", "1", "0", "999", "4096", "12"]
            (p / "stat").write_text("123 (worker (pool)) " + " ".join(tail) + "\n")
            (p / "status").write_text("VmSize:\t4096 kB\nThreads:\t3\nvoluntary_ctxt_switches:\t4\nnonvoluntary_ctxt_switches:\t2\n")
            (p / "io").write_text("read_bytes: 100\nwrite_bytes: 200\n")
            (p / "schedstat").write_text("500000000 25000000 150\n")
            rows = read_processes(root)
        self.assertEqual(rows[0]["name"], "worker (pool)")
        self.assertEqual(rows[0]["threads"], 3)
        self.assertEqual(rows[0]["read_bytes"], 100)
        self.assertEqual(rows[0]["schedstat_runtime_ns"], 500000000)
        self.assertEqual(rows[0]["schedstat_wait_ns"], 25000000)
        self.assertEqual(rows[0]["schedstat_timeslices"], 150)

    def test_process_limit_bounds_retained_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for pid in range(1, 25):
                p = root / str(pid)
                p.mkdir()
                tail = ["S", "1", "1", "0", "-1", "0", "0", "0", "0", "0", "0", "10", "5", "0", "0", "20", "0", "1", "0", "999", "4096", str(pid)]
                (p / "stat").write_text(f"{pid} (p{pid}) " + " ".join(tail) + "\n")
            rows = read_processes(root, limit=7)
        self.assertEqual(len(rows), 7)


    def test_missing_kernel_interfaces_are_nonfatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "stat").write_text("cpu 1 0 1 10 0 0 0 0 0 0\nctxt 1\nprocesses 1\n")
            (root / "loadavg").write_text("0.0 0.0 0.0 0/1 1\n")
            (root / "meminfo").write_text("MemTotal: 0 kB\n")
            (root / "vmstat").write_text("")
            (root / "net").mkdir()
            (root / "net" / "dev").write_text("Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n")
            result = collect_snapshot(proc_root=root, sys_root=root, interval=0, process_limit=2)
        self.assertEqual(result["memory"]["used_percent"], 0)
        self.assertEqual(result["cpu"]["pressure"], {})
        self.assertEqual(result["disk"]["pressure"], {})
        self.assertEqual(result["network"]["tcp_states"], {})

    def test_process_counter_scan_has_hard_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for pid in range(1, 8):
                p = root / str(pid)
                p.mkdir()
                tail = ["S", "1", "1", "0", "-1", "0", "0", "0", "0", "0", "0", "10", "5", "0", "0", "20", "0", "1", "0", "999", "4096", str(pid)]
                (p / "stat").write_text(f"{pid} (p{pid}) " + " ".join(tail) + "\n")
            rows, seen, truncated = read_process_counters(root, max_processes=3)
        self.assertEqual(len(rows), 3)
        self.assertTrue(truncated)
        self.assertGreaterEqual(seen, 4)


    def test_optional_socket_inode_owner_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            net = root / "net"
            net.mkdir()
            row = "0: 0100007F:0016 0100007F:9C40 01 00000000:00000000 00:00000000 00000000 1000 0 12345\n"
            (net / "tcp").write_text("header\n" + row)
            (net / "tcp6").write_text("header\n")
            (net / "udp").write_text("header\n")
            (net / "udp6").write_text("header\n")
            fd = root / "321" / "fd"
            fd.mkdir(parents=True)
            (fd / "3").symlink_to("socket:[12345]")
            processes = [{"pid": 321, "name": "server"}]
            attribution = read_process_socket_owners(root, processes)
        self.assertTrue(attribution["enabled"])
        self.assertFalse(attribution["traffic_bytes_available"])
        self.assertEqual(attribution["owners"][0]["tcp"], 1)
        self.assertEqual(processes[0]["network_sockets"]["tcp"], 1)

    def test_cgroup_v1_memory_cpu_and_blkio_controllers(self):
        from resource_autopsy.collectors import _cgroups
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            proc = base / "proc"
            sysroot = base / "sys"
            (proc / "self").mkdir(parents=True)
            (proc / "self" / "cgroup").write_text("2:memory:/docker/app\n3:cpu,cpuacct:/docker/app\n4:blkio:/docker/app\n")
            mounts = []
            for idx, controller in enumerate(("memory", "cpu,cpuacct", "blkio"), 30):
                mount = sysroot / "fs" / "cgroup" / controller.replace(",", "_")
                target = mount / "docker" / "app"
                target.mkdir(parents=True)
                mounts.append(f"{idx} 20 0:{idx} / {mount} rw,nosuid - cgroup cgroup rw,{controller}")
            (proc / "self" / "mountinfo").write_text("\n".join(mounts) + "\n")
            mem = sysroot / "fs" / "cgroup" / "memory" / "docker" / "app"
            (mem / "memory.usage_in_bytes").write_text("1500000\n")
            (mem / "memory.limit_in_bytes").write_text("2000000\n")
            (mem / "memory.max_usage_in_bytes").write_text("1750000\n")
            (mem / "memory.failcnt").write_text("2\n")
            (mem / "memory.stat").write_text("cache 1000\nrss 2000\n")
            cpu = sysroot / "fs" / "cgroup" / "cpu_cpuacct" / "docker" / "app"
            (cpu / "cpu.stat").write_text("nr_periods 100\nnr_throttled 25\nthrottled_time 900000\n")
            (cpu / "cpu.cfs_quota_us").write_text("50000\n")
            (cpu / "cpu.cfs_period_us").write_text("100000\n")
            (cpu / "cpuacct.usage").write_text("987654321\n")
            (cpu / "cpuacct.stat").write_text("user 20\nsystem 10\n")
            blk = sysroot / "fs" / "cgroup" / "blkio" / "docker" / "app"
            (blk / "blkio.throttle.io_service_bytes").write_text("8:0 Read 1024\n8:0 Write 2048\n")
            result = _cgroups(proc, sysroot)
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["memory_current"], 1500000)
        self.assertEqual(result["memory_max"], 2000000)
        self.assertEqual(result["memory_events"]["failcnt"], 2)
        self.assertEqual(result["cpu_stat"]["nr_throttled"], 25)
        self.assertEqual(result["cpu_max"], "50000 100000")
        self.assertIn("blkio", result["controllers"])

    def test_detailed_process_scan_has_hard_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for pid in range(1, 8):
                p = root / str(pid)
                p.mkdir()
                tail = ["S", "1", "1", "0", "-1", "0", "0", "0", "0", "0", "0", "10", "5", "0", "0", "20", "0", "1", "0", "999", "4096", str(pid)]
                (p / "stat").write_text(f"{pid} (p{pid}) " + " ".join(tail) + "\\n")
            rows = read_processes(root, limit=7, max_scan=3)
        self.assertEqual(len(rows), 3)


if __name__ == "__main__":
    unittest.main()
