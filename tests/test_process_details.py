"""Large deterministic regression matrix for the optional process descriptor census."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from resource_autopsy.process_details import (
    classify_fd_target,
    enrich_process_fd_details,
    parse_fdinfo,
    parse_open_file_limit,
    read_process_fd_details,
)


class ProcessDescriptorTests(unittest.TestCase):
    def test_fd_target_classification_matrix_has_256_cases(self):
        fixtures = (
            ("socket:[{}]", "socket", False),
            ("pipe:[{}]", "pipe", False),
            ("anon_inode:[eventpoll-{}]", "anon_inode", False),
            ("/tmp/resource-autopsy-{}", "path", False),
            ("/tmp/resource-autopsy-{} (deleted)", "path", True),
            ("memfd:resource-autopsy-{} (deleted)", "memfd", True),
            ("/dev/resource-autopsy-{}", "device", False),
            ("pidfd:[{}]", "pidfd", False),
        )
        cases = 0
        for template, expected_kind, expected_deleted in fixtures:
            for index in range(32):
                target = template.format(index + 100)
                with self.subTest(target_kind=expected_kind, index=index):
                    self.assertEqual(classify_fd_target(target), (expected_kind, expected_deleted))
                cases += 1
        self.assertEqual(cases, 256)

    def test_open_file_limit_matrix_has_256_soft_hard_pairs(self):
        cases = 0
        for soft in range(16):
            for hard in range(16):
                text = (
                    "Limit                     Soft Limit           Hard Limit           Units\n"
                    f"Max open files            {soft}                 {hard + 1000}              files\n"
                )
                with self.subTest(soft=soft, hard=hard):
                    self.assertEqual(parse_open_file_limit(text),
                                     {"soft": soft, "hard": hard + 1000})
                cases += 1
        self.assertEqual(cases, 256)

    def test_fdinfo_flag_matrix_has_256_access_mode_cases(self):
        expected = {0: "read-only", 1: "write-only", 2: "read-write", 3: "other"}
        cases = 0
        for mode in range(4):
            for upper_bits in range(64):
                flags = (upper_bits << 2) | mode
                raw = format(flags, "08o")
                with self.subTest(mode=mode, upper_bits=upper_bits):
                    self.assertEqual(parse_fdinfo(f"pos:\t0\nflags:\t{raw}\nmnt_id:\t4\n"),
                                     {"access_mode": expected[mode]})
                cases += 1
        self.assertEqual(cases, 256)

    def test_scan_boundary_matrix_has_256_distinct_budgets(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            process = proc / "4242"
            fd_dir = process / "fd"
            fd_dir.mkdir(parents=True)
            (process / "limits").write_text(
                "Limit                     Soft Limit           Hard Limit           Units\n"
                "Max open files            4096                 8192                 files\n")
            for index in range(257):
                os.symlink(f"socket:[{10000 + index}]", fd_dir / str(index))
            cases = 0
            for budget in range(1, 257):
                with self.subTest(fd_budget=budget):
                    detail = read_process_fd_details(proc, 4242, max_fds=budget)
                    self.assertTrue(detail["fd_scan_available"])
                    self.assertEqual(detail["fd_count"], budget)
                    self.assertEqual(detail["fd_entries_scanned"], budget)
                    self.assertTrue(detail["fd_scan_truncated"])
                    self.assertTrue(detail["fd_count_is_lower_bound"])
                    self.assertEqual(detail["fd_type_counts"]["socket"], budget)
                    self.assertEqual(detail["fd_limit_soft"], 4096)
                cases += 1
            self.assertEqual(cases, 256)

    def test_scan_is_path_and_inode_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            process = proc / "7"
            (process / "fd").mkdir(parents=True)
            (process / "limits").write_text(
                "Max open files            100                 200                 files\n")
            os.symlink("/home/private/customer-data.db", process / "fd" / "0")
            os.symlink("socket:[987654321]", process / "fd" / "1")
            result = read_process_fd_details(proc, 7)
            serialized = repr(result)
            self.assertNotIn("customer-data", serialized)
            self.assertNotIn("987654321", serialized)
            self.assertEqual(result["fd_type_counts"]["path"], 1)
            self.assertEqual(result["fd_type_counts"]["socket"], 1)

    def test_unlimited_and_missing_open_file_limits_are_not_guessed(self):
        self.assertEqual(parse_open_file_limit("Max open files unlimited unlimited files"),
                         {"soft": None, "hard": None})
        self.assertEqual(parse_open_file_limit("Name Soft Hard\nMax processes 100 200 processes"), {})

    def test_global_budget_is_shared_across_processes(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            processes = []
            for pid in (11, 12):
                root = proc / str(pid)
                (root / "fd").mkdir(parents=True)
                (root / "limits").write_text("Max open files 100 200 files\n")
                for index in range(3):
                    os.symlink(f"pipe:[{pid * 10 + index}]", root / "fd" / str(index))
                processes.append({"pid": pid, "name": f"worker-{pid}"})
            result = enrich_process_fd_details(proc, processes, per_process_limit=3, total_budget=4)
            self.assertEqual(result["fd_entries_scanned"], 4)
            self.assertEqual(result["processes_scanned"], 2)
            self.assertEqual(result["processes_truncated"], 1)
            self.assertTrue(result["fd_budget_exhausted"])
            self.assertEqual(processes[0]["fd_count"], 3)
            self.assertEqual(processes[1]["fd_count"], 1)
            self.assertTrue(processes[1]["fd_scan_truncated"])

    def test_invalid_or_inaccessible_pid_is_nonfatal(self):
        result = read_process_fd_details("/missing/proc", 0)
        self.assertFalse(result["fd_scan_available"])
        result = read_process_fd_details("/missing/proc", 555)
        self.assertFalse(result["fd_scan_available"])

    def test_deleted_descriptors_and_access_modes_are_aggregated(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp)
            process = proc / "13"
            (process / "fd").mkdir(parents=True)
            (process / "fdinfo").mkdir()
            (process / "limits").write_text("Max open files 100 200 files\n")
            os.symlink("/tmp/rotated.log (deleted)", process / "fd" / "0")
            os.symlink("pipe:[13]", process / "fd" / "1")
            (process / "fdinfo" / "0").write_text("flags:\t0100002\n")
            (process / "fdinfo" / "1").write_text("flags:\t0100001\n")
            result = read_process_fd_details(proc, 13)
            self.assertEqual(result["deleted_open_files"], 1)
            self.assertEqual(result["fd_access_modes"]["read-write"], 1)
            self.assertEqual(result["fd_access_modes"]["write-only"], 1)


if __name__ == "__main__":
    unittest.main()
