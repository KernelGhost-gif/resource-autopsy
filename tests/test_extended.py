import tempfile
import unittest
from pathlib import Path

from resource_autopsy.extended import (
    _cpulist, read_loadavg, read_cpu_topology, read_interrupts, read_softirqs,
    read_softnet_stat, read_sockstat, read_tcp_queues, read_protocol_counters,
    read_network_sysctls, read_memory_extended, read_block_metadata,
    read_mount_options, read_system_limits, read_cgroup_extended, collect_extended,
)


class ExtendedTelemetryTests(unittest.TestCase):
    def test_cpulist_expands_ranges_and_ignores_invalid_fragments(self):
        self.assertEqual(_cpulist("0-3,6,8-9,bad,12-11"), [0, 1, 2, 3, 6, 8, 9])

    def test_loadavg_parses_load_and_process_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "loadavg").write_text("1.25 0.75 0.50 4/321 789\n")
            result = read_loadavg(root)
        self.assertTrue(result["available"])
        self.assertEqual(result["load_1m"], 1.25)
        self.assertEqual(result["runnable_entities"], 4)
        self.assertEqual(result["total_entities"], 321)
        self.assertEqual(result["last_pid"], 789)

    def test_cpu_topology_reports_online_and_physical_core_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cpu_root = root / "devices/system/cpu"
            cpu_root.mkdir(parents=True)
            (cpu_root / "online").write_text("0-3\n")
            (cpu_root / "possible").write_text("0-7\n")
            (cpu_root / "present").write_text("0-3\n")
            for cpu, core, siblings in ((0, 0, "0,1"), (1, 0, "0,1"),
                                         (2, 1, "2,3"), (3, 1, "2,3")):
                topology = cpu_root / f"cpu{cpu}/topology"
                topology.mkdir(parents=True)
                (topology / "physical_package_id").write_text("0\n")
                (topology / "core_id").write_text(f"{core}\n")
                (topology / "thread_siblings_list").write_text(siblings + "\n")
                (topology / "core_siblings_list").write_text("0-3\n")
            result = read_cpu_topology(root)
        self.assertEqual(result["online_count"], 4)
        self.assertEqual(result["possible_count"], 8)
        self.assertEqual(result["physical_core_count"], 2)
        self.assertEqual(result["logical_per_physical_ratio"], 2.0)

    def test_interrupts_aggregate_per_cpu_and_rank_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "interrupts").write_text(
                "           CPU0       CPU1\n"
                "  1:        100        200 IO-APIC 1-edge timer\n"
                "  2:        900        800 PCI-MSI device\n"
            )
            result = read_interrupts(root)
        self.assertEqual(result["total"], 2000)
        self.assertEqual(result["per_cpu"]["CPU0"], 1000)
        self.assertEqual(result["top"][0]["irq"], "2")

    def test_softirqs_aggregate_named_vectors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "softirqs").write_text(
                "                    CPU0       CPU1\n"
                "          HI:          1          2\n"
                "       TIMER:         10         20\n"
                "       NET_RX:        100        200\n"
            )
            result = read_softirqs(root)
        self.assertEqual(result["total"], 333)
        self.assertEqual(result["top"][0]["name"], "NET_RX")
        self.assertEqual(result["per_cpu"]["CPU1"], 222)

    def test_softnet_stat_hexadecimal_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "net").mkdir()
            (root / "net/softnet_stat").write_text(
                "00000010 00000002 00000003 00000004 00000005 00000006\n"
                "00000020 00000001 00000007\n"
            )
            result = read_softnet_stat(root)
        self.assertEqual(result["totals"]["processed"], 48)
        self.assertEqual(result["totals"]["dropped"], 3)
        self.assertEqual(result["totals"]["time_squeeze"], 10)
        self.assertEqual(result["cpus"][0]["flow_limit"], 6)

    def test_sockstat_sections_parse_named_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "net").mkdir()
            (root / "net/sockstat").write_text(
                "sockets: used 100\n"
                "TCP: inuse 20 orphan 2 tw 10 alloc 30 mem 4\n"
                "UDP: inuse 5\n"
            )
            (root / "net/sockstat6").write_text("TCP6: inuse 3\n")
            result = read_sockstat(root)
        self.assertEqual(result["sockstat"]["TCP"]["orphan"], 2)
        self.assertEqual(result["sockstat6"]["TCP6"]["inuse"], 3)

    def test_tcp_queue_bytes_and_state_counts_are_summarized(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "net").mkdir()
            (root / "net/tcp").write_text(
                "sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode\n"
                "0: 0100007F:1F90 0100007F:0050 01 00000010:00000020 00:00000000 00000000 1000 0 55\n"
            )
            (root / "net/tcp6").write_text("header\n")
            result = read_tcp_queues(root)
        self.assertEqual(result["states"]["established"], 1)
        self.assertEqual(result["tx_queue_bytes"], 16)
        self.assertEqual(result["rx_queue_bytes"], 32)
        self.assertEqual(result["queued_socket_count"], 1)

    def test_protocol_counter_pairs_are_joined_by_protocol(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "net").mkdir()
            (root / "net/snmp").write_text(
                "Tcp: RtoAlgorithm RtoMin InSegs\nTcp: 1 200 300\n"
                "Udp: InDatagrams InErrors RcvbufErrors\nUdp: 10 2 1\n"
            )
            (root / "net/netstat").write_text(
                "TcpExt: ListenOverflows ListenDrops\nTcpExt: 7 8\n"
            )
            result = read_protocol_counters(root)
        self.assertEqual(result["Tcp.InSegs"], 300)
        self.assertEqual(result["Udp.InErrors"], 2)
        self.assertEqual(result["TcpExt.ListenOverflows"], 7)

    def test_network_sysctls_preserve_ranges_and_scalar_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for relative, value in (
                ("net/core/somaxconn", "4096\n"),
                ("net/core/netdev_max_backlog", "1000\n"),
                ("net/ipv4/tcp_rmem", "4096 131072 6291456\n"),
                ("net/ipv4/tcp_syncookies", "1\n"),
                ("net/ipv4/ip_local_port_range", "32768 60999\n"),
            ):
                path = root / "sys" / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value)
            result = read_network_sysctls(root)
        self.assertEqual(result["somaxconn"], 4096)
        self.assertEqual(result["tcp_rmem_min"], [4096, 131072, 6291456])
        self.assertEqual(result["tcp_syncookies"], 1)
        self.assertEqual(result["ip_local_port_range"], [32768, 60999])

    def test_memory_extended_reads_hugepages_thp_ksm_slab_and_buddy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "meminfo").write_text(
                "MemTotal: 1048576 kB\nDirty: 1024 kB\nWriteback: 512 kB\n"
                "HugePages_Total: 4\nHugePages_Free: 1\nHugePages_Rsvd: 1\n"
                "Hugepagesize: 2048 kB\nAnonHugePages: 2048 kB\n"
            )
            (root / "slabinfo").write_text(
                "slabinfo - version: 2.1\n# name active_objs num_objs objsize objperslab pagesperslab\n"
                "dentry 100 200 192 21 1\n"
            )
            (root / "buddyinfo").write_text("Node 0, zone Normal 1 2 3 4\n")
            sysroot = root / "sys"
            thp = sysroot / "kernel/mm/transparent_hugepage"
            thp.mkdir(parents=True)
            (thp / "enabled").write_text("always [madvise] never\n")
            (thp / "defrag").write_text("always defer [madvise] never\n")
            ksm = sysroot / "kernel/mm/ksm"
            ksm.mkdir(parents=True)
            (ksm / "run").write_text("1\n")
            (ksm / "pages_shared").write_text("25\n")
            vm = root / "sys/vm/swappiness"
            vm.parent.mkdir(parents=True)
            vm.write_text("60\n")
            result = read_memory_extended(root, sysroot)
        self.assertEqual(result["hugepages"]["total"], 4)
        self.assertEqual(result["hugepages"]["free"], 1)
        self.assertEqual(result["transparent_hugepage"]["enabled"], "always [madvise] never")
        self.assertEqual(result["ksm"]["pages_shared"], 25)
        self.assertEqual(result["vm_settings"]["swappiness"], 60)
        self.assertEqual(result["slab_top"][0]["name"], "dentry")
        self.assertEqual(result["buddyinfo"][0]["free_pages_by_order"], [1, 4, 12, 32])

    def test_block_metadata_collects_queue_geometry_without_serial_numbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "class/block/nvme0n1"
            queue = base / "queue"
            queue.mkdir(parents=True)
            values = {
                "dev": ("dev", "259:0"), "size": ("size", "100000"),
                "queue/rotational": ("rotational", "0"), "queue/scheduler": ("scheduler", "none [mq-deadline]"),
                "queue/nr_requests": ("nr_requests", "128"), "queue/read_ahead_kb": ("read_ahead_kb", "128"),
                "queue/logical_block_size": ("logical_block_size", "512"),
                "queue/physical_block_size": ("physical_block_size", "4096"),
                "queue/minimum_io_size": ("minimum_io_size", "4096"),
                "queue/optimal_io_size": ("optimal_io_size", "0"), "queue/write_cache": ("write_cache", "write back"),
                "removable": ("removable", "0"), "ro": ("ro", "0"),
            }
            for relative, (name, value) in values.items():
                (base / relative).write_text(value + "\n")
            result = read_block_metadata(root, ["nvme0n1"])
        self.assertEqual(result["nvme0n1"]["device_number"], "259:0")
        self.assertFalse(result["nvme0n1"]["rotational"])
        self.assertEqual(result["nvme0n1"]["logical_block_size"], 512)
        self.assertEqual(result["nvme0n1"]["scheduler"], "none [mq-deadline]")
        self.assertNotIn("serial", result["nvme0n1"])

    def test_mount_options_expose_safe_boolean_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "mounts").write_text("/dev/root / ext4 rw,nosuid,nodev,relatime 0 0\n")
            result = read_mount_options(root)
        self.assertFalse(result[0]["read_only"])
        self.assertTrue(result[0]["nosuid"])
        self.assertTrue(result[0]["nodev"])
        self.assertTrue(result[0]["relatime"])

    def test_system_limits_parse_scalar_and_multi_value_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for relative, value in (
                ("kernel/pid_max", "4194304\n"), ("kernel/threads-max", "123456\n"),
                ("fs/file-max", "922337\n"), ("fs/file-nr", "100 0 922337\n"),
                ("kernel/sem", "250 32000 32 128\n"), ("kernel/core_pattern", "|/usr/bin/core %p\n"),
            ):
                path = root / "sys" / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value)
            result = read_system_limits(root)
        self.assertEqual(result["pid_max"], 4194304)
        self.assertEqual(result["file_nr"], [100, 0, 922337])
        self.assertEqual(result["sem"], [250, 32000, 32, 128])
        self.assertEqual(result["core_pattern"], "|/usr/bin/core %p")

    def test_cgroup_extended_rejects_parent_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = read_cgroup_extended({"version": 2, "path": "/../../etc"}, root, root)
        self.assertEqual(result, {})

    def test_collect_extended_keeps_optional_interfaces_nonfatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = collect_extended(root, root, {"per_core_percent": {}},
                                      {"interfaces": {}}, {"devices": {}}, {"version": None})
        self.assertIn("topology", result["cpu"])
        self.assertIn("softnet", result["network"])
        self.assertIn("hugepages", result["memory"])
        self.assertIn("mounts", result["storage"])
        self.assertEqual(result["cgroups"], {})


if __name__ == "__main__":
    unittest.main()
