"""CLI parser coverage for new process resource inspection modes."""
import unittest

from resource_autopsy.cli import build_parser


class ProcessDescriptorCliTests(unittest.TestCase):
    def test_process_fd_sort_is_available(self):
        args = build_parser().parse_args(["processes", "--sort", "fd"])
        self.assertEqual(args.sort, "fd")

    def test_process_thread_sort_is_available(self):
        args = build_parser().parse_args(["processes", "--sort", "threads"])
        self.assertEqual(args.sort, "threads")

    def test_snapshot_fd_census_is_opt_in(self):
        args = build_parser().parse_args(["snapshot", "--fd-attribution", "--json"])
        self.assertTrue(args.fd_attribution)
        self.assertTrue(args.json)

    def test_monitor_fd_census_is_opt_in(self):
        args = build_parser().parse_args(["monitor", "--fd-attribution"])
        self.assertTrue(args.fd_attribution)

    def test_investigate_fd_census_is_opt_in(self):
        args = build_parser().parse_args(["investigate", "--fd-attribution"])
        self.assertTrue(args.fd_attribution)


if __name__ == "__main__":
    unittest.main()
