"""Command-line interface for Resource Autopsy."""
from __future__ import annotations

import argparse
import json
import math
import importlib.util
import os
import sys
import time
import resource
import zlib
from pathlib import Path
from typing import Any

from . import __version__
from .collectors import collect_snapshot
from .engine import baseline_regressions, build_baseline, compare_snapshots, investigate
from .reports import dashboard, html_report, text_report
from .store import DEFAULT_DB, HistoryStore


def _store(args: argparse.Namespace) -> HistoryStore:
    return HistoryStore(args.db or DEFAULT_DB,
                        retention_days=getattr(args, "retention_days", 14),
                        max_snapshots=getattr(args, "max_snapshots", 100_000))


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True, allow_nan=False)


def _snapshot(store: HistoryStore, interval: float, process_limit: int, network_attribution: bool = False,
              fd_attribution: bool = False) -> dict[str, Any]:
    sample = collect_snapshot(interval=interval, process_limit=process_limit,
                              network_attribution=network_attribution, fd_attribution=fd_attribution)
    store.add(sample)
    return sample


def cmd_doctor(args: argparse.Namespace) -> int:
    store = _store(args)
    proc = Path("/proc")
    checks = []
    for name, path in (("procfs", proc / "stat"), ("memory metrics", proc / "meminfo"),
                       ("process metrics", proc / "self" / "stat"), ("disk metrics", proc / "diskstats"),
                       ("network metrics", proc / "net" / "dev")):
        checks.append({"name": name, "status": "ok" if os.access(path, os.R_OK) else "unavailable", "path": str(path)})
    for name, path in (("interrupt counters", proc / "interrupts"),
                       ("softirq counters", proc / "softirqs"),
                       ("network backlog counters", proc / "net" / "softnet_stat"),
                       ("socket memory counters", proc / "net" / "sockstat"),
                       ("kernel slab metrics", proc / "slabinfo"),
                       ("allocator fragmentation metrics", proc / "buddyinfo")):
        checks.append({"name": name, "status": "available" if os.access(path, os.R_OK) else "unsupported", "path": str(path)})
    for resource in ("cpu", "memory", "io"):
        path = proc / "pressure" / resource
        exists = path.is_file()
        checks.append({"name": f"PSI {resource}", "status": "ok" if exists else "unsupported", "path": str(path)})
    cgroup_v2 = (Path("/sys/fs/cgroup/cgroup.controllers")).exists()
    try:
        cgroup_v1 = " - cgroup " in (Path("/proc/self/mountinfo")).read_text(errors="replace")
    except OSError:
        cgroup_v1 = False
    checks.append({"name": "cgroup", "status": ("v2 available" if cgroup_v2 else ("v1 available" if cgroup_v1 else "not detected")), "path": "/sys/fs/cgroup and /proc/self/mountinfo"})
    bcc_installed = importlib.util.find_spec("bcc") is not None
    kallsyms_readable = os.access("/proc/kallsyms", os.R_OK)
    checks.append({"name": "BCC Python bindings", "status": "available" if bcc_installed else "optional / not installed", "path": "python module: bcc"})
    checks.append({"name": "eBPF kernel symbols", "status": "readable" if kallsyms_readable else "restricted / unavailable", "path": "/proc/kallsyms"})
    checks.append({"name": "eBPF privilege", "status": ("root or delegated capabilities" if hasattr(os, "geteuid") and os.geteuid() == 0 else "capability-dependent"), "path": "CAP_BPF/CAP_PERFMON or CAP_SYS_ADMIN depending on kernel"})
    checks.append({"name": "history database", "status": "ok", "path": str(store.path)})
    checks.append({"name": "effective privileges", "status": ("root (not required)" if hasattr(os, "getuid") and os.getuid() == 0 else "non-root"), "path": f"uid={os.getuid() if hasattr(os, 'getuid') else 'unknown'}"})
    status = "ok" if all(c["status"] not in ("unavailable",) for c in checks) else "degraded"
    output = {"status": status, "version": __version__, "checks": checks,
              "limitations": ["Process visibility and process I/O depend on procfs permissions and hidepid settings.",
                              "Precise per-process TCP byte tracing and scheduler/block/lock probes require the optional BCC backend and suitable kernel capabilities. Procfs socket-owner mapping remains available without BCC.",
                              "PSI and cgroup metrics depend on kernel configuration and mount namespaces."]}
    print(_json(output) if args.json else "\n".join([f"Resource Autopsy doctor: {status.upper()}"] + [f"  [{c['status']}] {c['name']} — {c['path']}" for c in checks] + ["\nLimitations:"] + [f"  - {x}" for x in output["limitations"]]))
    return 0 if status == "ok" else 1


def cmd_snapshot(args: argparse.Namespace) -> int:
    store = _store(args)
    sample = _snapshot(store, args.sample_interval, args.process_limit,
                       getattr(args, "network_attribution", False), getattr(args, "fd_attribution", False))
    if args.json:
        print(_json(sample))
    else:
        print(text_report(sample, investigate(sample)))
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    store = _store(args)
    started = time.monotonic()
    next_tick = started
    try:
        while True:
            now = time.monotonic()
            if args.duration and now - started >= args.duration:
                break
            sample = _snapshot(store, min(0.5, max(0.05, args.interval / 3)), args.process_limit,
                               args.network_attribution, getattr(args, "fd_attribution", False))
            history = store.history(12)
            prev = history[-2] if len(history) > 1 else None
            findings = investigate(sample, prev, history)
            baseline = baseline_regressions(sample, store.get_baseline())
            if args.json:
                print(_json({"snapshot": sample, "findings": findings, "baseline_regressions": baseline}), flush=True)
            else:
                if args.clear and sys.stdout.isatty():
                    print("\033[2J\033[H", end="")
                print(dashboard(sample, findings, store.count(), str(store.path)), flush=True)
                print("\n" + "-" * 76, flush=True)
            next_tick += args.interval
            time.sleep(max(0, next_tick - time.monotonic()))
    except KeyboardInterrupt:
        print("\nMonitoring stopped.", file=sys.stderr)
    return 0


def _latest_context(store: HistoryStore, sample_interval: float = 0.15, process_limit: int = 200,
                    fd_attribution: bool = False):
    latest = store.latest()
    if latest is None or (fd_attribution and not latest.get("process_fd_scan", {}).get("enabled")):
        latest = _snapshot(store, sample_interval, process_limit, fd_attribution=fd_attribution)
    history = store.history(100)
    previous = history[-2] if len(history) > 1 else None
    return latest, history, previous


def cmd_investigate(args: argparse.Namespace) -> int:
    store = _store(args)
    sample, history, previous = _latest_context(store, args.sample_interval, args.process_limit,
                                               getattr(args, "fd_attribution", False))
    findings = investigate(sample, previous, history)
    regressions = baseline_regressions(sample, store.get_baseline())
    if args.json:
        print(_json({"snapshot": sample, "findings": findings, "baseline_regressions": regressions,
                     "evidence_policy": "facts, correlations and hypotheses are reported separately"}))
    else:
        print(text_report(sample, findings, regressions))
    return 0


def cmd_trace(args: argparse.Namespace) -> int:
    from .tracing import run_trace, TraceUnavailable
    try:
        result = run_trace(args.duration, args.profile)
    except TraceUnavailable as exc:
        print(f"autopsy trace: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"autopsy trace failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(_json(result))
    else:
        print(f"RESOURCE AUTOPSY eBPF TRACE — {result['duration_seconds']:.1f}s")
        print("Attached probes:")
        for probe in result["probes_attached"]:
            print(f"  {probe['feature']}: {probe['entry']} -> {probe['return']}")
        if result.get("probes_missing_symbols"):
            print("Missing kernel symbols:")
            for item in result["probes_missing_symbols"]:
                print(f"  {item['feature']}: {', '.join(item['symbols'])}")
        if result["probes_unavailable_or_failed"]:
            print("Unavailable probes:")
            for item in result["probes_unavailable_or_failed"]:
                print(f"  {item}")
        scheduler = result["scheduler"]["by_process"]
        if scheduler:
            print("\nScheduler run-queue wait (per process):")
            for row in scheduler[:15]:
                print(f"  PID {row['pid']:>7} {row['comm'][:24]:<24} count={row['count']:>7} mean={row['mean_us']:>9.2f}us p95<={row['p95_upper_bound_us']}us")
        network = result["network"]["per_process_tcp_bytes"]
        if network:
            from .reports import format_bytes
            print("\nTCP bytes by process (successful send/receive calls):")
            for row in network[:15]:
                print(f"  PID {row['pid']:>7} {row['comm'][:24]:<24} TX {format_bytes(row['tx_bytes']):>10} RX {format_bytes(row['rx_bytes']):>10}")
            print("  " + result["network"]["accounting_note"])
        if result.get("collection_errors"):
            print("Collection warnings:")
            for error in result["collection_errors"]:
                print(f"  {error}")
        block = result["block"].get("request_latency")
        if block and block.get("count"):
            print(f"\nBlock request latency: count={block['count']} mean={block['mean_us']:.2f}us p95<={block['p95_upper_bound_us']}us max={block['max_us']:.2f}us")
        print("\nLock contention wait:")
        for kind, row in result["locks"].items():
            if row and row.get("count"):
                print(f"  {kind}: count={row['count']} mean={row['mean_us']:.2f}us p95<={row['p95_upper_bound_us']}us")
    return 0


def cmd_processes(args: argparse.Namespace) -> int:
    store = _store(args)
    sample, _, _ = _latest_context(store, args.sample_interval, args.process_limit, args.sort == "fd")
    processes = sample.get("processes", [])
    if args.sort == "memory":
        processes = sorted(processes, key=lambda p: p.get("rss_bytes", 0), reverse=True)
    elif args.sort == "io":
        processes = sorted(processes, key=lambda p: p.get("read_bytes_per_second", 0) + p.get("write_bytes_per_second", 0), reverse=True)
    elif args.sort == "wait":
        processes = sorted(processes, key=lambda p: p.get("schedstat_wait_ns", 0), reverse=True)
    elif args.sort == "fd":
        processes = sorted(processes, key=lambda p: (p.get("fd_utilization_percent") or -1, p.get("fd_count", 0)), reverse=True)
    elif args.sort == "threads":
        processes = sorted(processes, key=lambda p: p.get("threads", 0), reverse=True)
    else:
        processes = sorted(processes, key=lambda p: p.get("cpu_percent", 0), reverse=True)
    if args.json:
        print(_json(processes))
    else:
        print(f"{'PID':>7} {'CPU%':>7} {'RSS':>12} {'READ/s':>12} {'WRITE/s':>12} {'THR':>5} {'FD':>6} {'FD%':>6} NAME")
        for p in processes[:args.limit]:
            from .reports import format_bytes
            fd_pct = p.get('fd_utilization_percent')
            fd_pct_text = f"{fd_pct:.1f}" if isinstance(fd_pct, (int, float)) else "n/a"
            print(f"{p.get('pid', 0):>7} {p.get('cpu_percent', 0):>6.1f} {format_bytes(p.get('rss_bytes')):>12} {format_bytes(p.get('read_bytes_per_second')):>12} {format_bytes(p.get('write_bytes_per_second')):>12} {p.get('threads', 0):>5} {p.get('fd_count', 0):>6} {fd_pct_text:>6} {p.get('name', '')[:36]}")
    return 0


def cmd_devices(args: argparse.Namespace) -> int:
    store = _store(args)
    sample, _, _ = _latest_context(store, args.sample_interval, args.process_limit)
    rows = [{"device": name, **values} for name, values in sample.get("disk", {}).get("devices", {}).items()]
    rows.sort(key=lambda x: (_number_for_cli(x.get("busy_percent")), _number_for_cli(x.get("io_operations_per_second"))), reverse=True)
    if args.json:
        print(_json(rows)); return 0
    if not rows:
        print("No block-device counters were exposed by /proc/diskstats."); return 0
    from .reports import format_bytes
    print(f"{'DEVICE':<18} {'READ/s':>12} {'WRITE/s':>12} {'BUSY':>8} {'IOPS':>10} {'QUEUE':>8} {'R LAT':>9} {'W LAT':>9} {'DISCARD/s':>12}")
    for row in rows[:args.limit]:
        print(f"{row['device']:<18.18} {format_bytes(row.get('read_bytes_per_second')):>12} "
              f"{format_bytes(row.get('write_bytes_per_second')):>12} {row.get('busy_percent', 0):>7.1f}% "
              f"{row.get('io_operations_per_second', 0):>10.1f} {row.get('average_queue_depth', 0):>8.2f} "
              f"{str(row.get('read_latency_ms') if row.get('read_latency_ms') is not None else 'n/a'):>9} "
              f"{str(row.get('write_latency_ms') if row.get('write_latency_ms') is not None else 'n/a'):>9} "
              f"{format_bytes(row.get('discard_bytes_per_second')):>12}")
    return 0


def cmd_interfaces(args: argparse.Namespace) -> int:
    store = _store(args)
    sample, _, _ = _latest_context(store, args.sample_interval, args.process_limit)
    network = sample.get("network", {})
    rates, metadata = network.get("interfaces", {}), network.get("interface_metadata", {})
    rows = [{"interface": name, **metadata.get(name, {}), **rates.get(name, {})}
            for name in sorted(set(rates) | set(metadata))]
    rows.sort(key=lambda x: _number_for_cli(x.get("rx_bytes_per_second")) +
              _number_for_cli(x.get("tx_bytes_per_second")), reverse=True)
    if args.json:
        print(_json(rows)); return 0
    if not rows:
        print("No network interfaces were exposed by procfs/sysfs."); return 0
    from .reports import format_bytes
    print(f"{'INTERFACE':<16} {'STATE':<10} {'SPEED':>10} {'RX/s':>12} {'TX/s':>12} {'DROPS':>8} {'DRIVER':<16}")
    for row in rows[:args.limit]:
        speed = f"{row['speed_mbps']} Mb/s" if row.get("speed_mbps") is not None else "n/a"
        drops = row.get("rx_drops_delta", 0) + row.get("tx_drops_delta", 0)
        print(f"{row['interface']:<16.16} {row.get('operstate', 'unknown'):<10.10} {speed:>10} "
              f"{format_bytes(row.get('rx_bytes_per_second')):>12} {format_bytes(row.get('tx_bytes_per_second')):>12} "
              f"{drops:>8} {str(row.get('driver') or 'n/a'):<16.16}")
    return 0


def _number_for_cli(value: Any) -> float:
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError, OverflowError):
        return 0.0


def cmd_extended(args: argparse.Namespace) -> int:
    store = _store(args)
    sample, _, _ = _latest_context(store, args.sample_interval, args.process_limit)
    data = sample.get("extended", {})
    if args.json:
        print(_json(data))
        return 0
    cpu = data.get("cpu", {})
    network = data.get("network", {})
    memory = data.get("memory", {})
    storage = data.get("storage", {})
    system = data.get("system", {})
    topology = cpu.get("topology", {})
    interrupts = cpu.get("interrupts", {})
    softnet = network.get("softnet", {}).get("totals", {})
    tcp = network.get("tcp_queues", {})
    huge = memory.get("hugepages", {})
    limits = system.get("limits", {})
    print("RESOURCE AUTOPSY — EXTENDED KERNEL INVENTORY")
    print(f"CPU topology: {topology.get('online_count', 0)} online / {topology.get('possible_count', 0)} possible; "
          f"{topology.get('physical_core_count', 'n/a')} physical cores")
    print(f"Interrupts: {interrupts.get('total', 0)} cumulative; "
          f"top sources={', '.join(x.get('irq', '') for x in interrupts.get('top', [])[:5]) or 'unavailable'}")
    print(f"SoftIRQs: {cpu.get('softirq_total', 0)} cumulative; "
          f"softnet drops={softnet.get('dropped', 0)}; time_squeeze={softnet.get('time_squeeze', 0)}")
    print(f"TCP sockets: {tcp.get('socket_count', 0)}; queued TX={tcp.get('tx_queue_bytes', 0)} B; "
          f"queued RX={tcp.get('rx_queue_bytes', 0)} B")
    print(f"Memory: slab(active)={memory.get('slab_total_active_bytes', 0)} B; "
          f"dirty+writeback={memory.get('dirty_writeback_bytes', 0)} B")
    print(f"Hugepages: {huge.get('free', 0)} free / {huge.get('total', 0)} total")
    print(f"Storage: {len(storage.get('devices', {}))} block devices; {len(storage.get('mounts', []))} mounts")
    print(f"Kernel limits: pid_max={limits.get('pid_max', 'n/a')}; "
          f"threads_max={limits.get('threads_max', 'n/a')}; file_max={limits.get('file_max', 'n/a')}")
    print("Full structured inventory: use 'autopsy extended --json'.")
    return 0


def cmd_pressure(args: argparse.Namespace) -> int:
    store = _store(args)
    sample, _, _ = _latest_context(store, args.sample_interval, args.process_limit)
    result = {"cpu": sample.get("cpu", {}).get("pressure", {}),
              "memory": sample.get("memory", {}).get("pressure", {}),
              "io": sample.get("disk", {}).get("pressure", {})}
    print(_json(result) if args.json else "\n".join([f"{resource.upper()} PSI"] + [f"  {scope}: " + ", ".join(f"{k}={v}" for k, v in vals.items()) for resource, scopes in result.items() for scope, vals in scopes.items()]))
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    store = _store(args)
    end = time.time()
    history = store.history(args.limit, end - args.since)
    if len(history) < 2:
        print("Need at least two stored snapshots in the requested time window. Run `autopsy monitor` first.", file=sys.stderr)
        return 2
    comparison = compare_snapshots(history[0], history[-1])
    baseline = store.get_baseline()
    regressions = baseline_regressions(history[-1], baseline)
    out = {"comparison": comparison, "baseline_regressions": regressions}
    if args.json:
        print(_json(out))
    else:
        print(f"Snapshot comparison over {comparison['elapsed_seconds']:.1f}s ({comparison['classification']})")
        for row in comparison["deltas"]:
            sign = "+" if row["delta"] >= 0 else ""
            print(f"  {row['metric']:<28} {row['older']:>8} -> {row['newer']:>8} ({sign}{row['delta']})")
        if regressions:
            print("\nBaseline regression candidates:")
            for row in regressions:
                print(f"  {row['metric']}: {row['baseline']} -> {row['current']} (+{row['delta']})")
    return 0


def cmd_baseline(args: argparse.Namespace) -> int:
    store = _store(args)
    snapshots = store.history(args.count, time.time() - args.window)
    if not snapshots:
        print("No snapshots found. Run `autopsy monitor` to collect a history window first.", file=sys.stderr)
        return 2
    baseline = build_baseline(snapshots)
    store.set_baseline(baseline)
    print(_json(baseline) if args.json else f"Baseline saved from {baseline['samples']} snapshots using median values.\nWindow: {baseline['window_start']} .. {baseline['window_end']}\nMetrics: {_json(baseline['metrics'])}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    store = _store(args)
    sample, history, previous = _latest_context(store, args.sample_interval, args.process_limit)
    findings = investigate(sample, previous, history)
    regressions = baseline_regressions(sample, store.get_baseline())
    if args.format == "json":
        content = _json({"snapshot": sample, "findings": findings, "baseline_regressions": regressions})
    elif args.format == "html":
        content = html_report(sample, findings, history, regressions)
    else:
        content = text_report(sample, findings, regressions)
    if args.output:
        path = Path(args.output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"Report written to {path}")
    else:
        print(content)
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    stats = _store(args).stats()
    if args.json:
        print(_json(stats))
    else:
        print("RESOURCE AUTOPSY HISTORY")
        print(f"Database: {stats['path']}")
        print(f"Snapshots: {stats['snapshots']}")
        print(f"Oldest timestamp: {stats['oldest_timestamp']}")
        print(f"Newest timestamp: {stats['newest_timestamp']}")
        print(f"Database: {stats['database_bytes']} bytes; WAL: {stats['wal_bytes']} bytes; SHM: {stats['shm_bytes']} bytes")
        print(f"Retention: {stats['retention_days']} days; cap: {stats['max_snapshots']} snapshots")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    result = _store(args).verify()
    if args.json:
        print(_json(result))
    else:
        print(f"History verification: {result['status'].upper()}")
        print(f"SQLite quick_check: {result['sqlite_check']}")
        print(f"Snapshot rows checked: {result['rows_checked']}")
        for row in result["corrupt_rows"]:
            print(f"  Corrupt row {row['id']}: {row['error']}")
    return 0 if result["status"] == "ok" else 1


def cmd_export(args: argparse.Namespace) -> int:
    store = _store(args)
    count = store.export_jsonl(args.output, time.time() - args.since if args.since else None)
    print(f"Exported {count} snapshots to {args.output}")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    store = _store(args)
    count = store.import_jsonl(args.input)
    print(f"Imported {count} snapshots into {store.path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="autopsy", description="Investigate why a Linux machine is slow using low-overhead kernel telemetry.")
    parser.add_argument("--version", action="version", version=f"Resource Autopsy {__version__}")
    parser.add_argument("--db", help=f"SQLite history database (default: {DEFAULT_DB})")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("doctor", help="Check kernel interfaces and local setup")
    p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("snapshot", help="Capture one bounded system snapshot")
    p.add_argument("--sample-interval", type=float, default=.15); p.add_argument("--process-limit", type=int, default=200)
    p.add_argument("--fd-attribution", action="store_true", help="Run the bounded, path-free per-process file-descriptor census")
    p.add_argument("--json", action="store_true"); p.add_argument("--network-attribution", action="store_true", help="Map visible socket inodes to selected process IDs (no byte counters)"); p.set_defaults(func=cmd_snapshot)

    p = sub.add_parser("monitor", help="Record a time series and show the live dashboard")
    p.add_argument("--interval", type=float, default=5.0); p.add_argument("--duration", type=float, default=0, help="Stop after N seconds (default: run until interrupted)")
    p.add_argument("--process-limit", type=int, default=200); p.add_argument("--retention-days", type=int, default=14)
    p.add_argument("--max-snapshots", type=int, default=100000); p.add_argument("--json", action="store_true")
    p.add_argument("--clear", action="store_true", help="Redraw terminal dashboard when attached to a TTY"); p.add_argument("--network-attribution", action="store_true", help="Map visible socket inodes to selected process IDs (no byte counters)")
    p.add_argument("--fd-attribution", action="store_true", help="Collect bounded descriptor counts/types and open-file limits per selected process")
    p.set_defaults(func=cmd_monitor)

    p = sub.add_parser("benchmark", help="Measure collector CPU, memory and snapshot storage overhead")
    p.add_argument("--samples", type=int, default=5); p.add_argument("--sample-interval", type=float, default=.1)
    p.add_argument("--process-limit", type=int, default=200); p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_benchmark)

    p = sub.add_parser("trace", help="Run optional BCC/eBPF scheduler, TCP, block and lock probes")
    p.add_argument("--duration", type=float, default=10.0, help="Trace window in seconds (1–300)")
    p.add_argument("--profile", default="all", help="all or comma-separated scheduler,network,block,locks")
    p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_trace)

    p = sub.add_parser("investigate", help="Explain current bottleneck indicators")
    p.add_argument("--sample-interval", type=float, default=.15); p.add_argument("--process-limit", type=int, default=200)
    p.add_argument("--fd-attribution", action="store_true", help="Include bounded per-process descriptor census in this investigation")
    p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_investigate)

    p = sub.add_parser("processes", help="Show per-process CPU, memory, I/O, scheduler wait, thread count or file-descriptor usage")
    p.add_argument("--sort", choices=("cpu", "memory", "io", "wait", "threads", "fd"), default="cpu"); p.add_argument("--limit", type=int, default=30)
    p.add_argument("--sample-interval", type=float, default=.15); p.add_argument("--process-limit", type=int, default=500)
    p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_processes)

    p = sub.add_parser("devices", help="Show per-device block I/O rates, queueing, latency and discard activity")
    p.add_argument("--limit", type=int, default=20); p.add_argument("--sample-interval", type=float, default=.15)
    p.add_argument("--process-limit", type=int, default=200); p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_devices)

    p = sub.add_parser("interfaces", help="Show network interface rates and link properties")
    p.add_argument("--limit", type=int, default=30); p.add_argument("--sample-interval", type=float, default=.15)
    p.add_argument("--process-limit", type=int, default=200); p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_interfaces)

    p = sub.add_parser("extended", help="Show extended CPU, memory, network, storage and kernel telemetry")
    p.add_argument("--sample-interval", type=float, default=.15); p.add_argument("--process-limit", type=int, default=200)
    p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_extended)

    p = sub.add_parser("pressure", help="Show CPU, memory and I/O PSI stall data")
    p.add_argument("--sample-interval", type=float, default=.15); p.add_argument("--process-limit", type=int, default=200)
    p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_pressure)

    p = sub.add_parser("compare", help="Compare earliest and latest snapshots in a window")
    p.add_argument("--since", type=_duration, default=3600, help="History window, e.g. 30m, 2h or 1d")
    p.add_argument("--limit", type=int, default=10000); p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_compare)

    p = sub.add_parser("baseline", help="Generate a median baseline from recorded history")
    p.add_argument("--window", type=_duration, default=86400); p.add_argument("--count", type=int, default=1000)
    p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_baseline)

    p = sub.add_parser("report", help="Generate text, JSON or standalone HTML report")
    p.add_argument("--format", choices=("text", "json", "html"), default="html"); p.add_argument("--output")
    p.add_argument("--sample-interval", type=float, default=.15); p.add_argument("--process-limit", type=int, default=200)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("history", help="Show history database size, retention and record counts")
    p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_history)

    p = sub.add_parser("verify", help="Check SQLite integrity and decode every stored snapshot")
    p.add_argument("--json", action="store_true"); p.set_defaults(func=cmd_verify)

    p = sub.add_parser("export", help="Export recorded history as JSON Lines")
    p.add_argument("output"); p.add_argument("--since", type=_duration, default=0); p.set_defaults(func=cmd_export)

    p = sub.add_parser("import", help="Import validated Resource Autopsy JSON Lines")
    p.add_argument("input"); p.set_defaults(func=cmd_import)
    return parser



def cmd_benchmark(args: argparse.Namespace) -> int:
    """Measure sampler CPU duty, wall time, RSS high-water mark and payload size."""
    samples = []
    cpu_before = time.process_time()
    wall_start = time.monotonic()
    rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    for _ in range(args.samples):
        samples.append(collect_snapshot(interval=args.sample_interval, process_limit=args.process_limit))
    wall_seconds = max(0.001, time.monotonic() - wall_start)
    cpu_seconds = max(0.0, time.process_time() - cpu_before)
    rss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    payload_sizes = [len(json.dumps(item, separators=(",", ":")).encode("utf-8")) for item in samples]
    mean_payload = sum(payload_sizes) / max(1, len(payload_sizes))
    mean_compressed = sum(3 + len(zlib.compress(json.dumps(x, separators=(",", ":")).encode("utf-8"), level=3)) for x in samples) / max(1, len(samples))
    # ru_maxrss is KiB on Linux; report the process lifetime high-water mark.
    peak_rss_bytes = int(rss_after * 1024)
    output = {"samples": len(samples), "wall_seconds": round(wall_seconds, 4),
              "collector_cpu_seconds": round(cpu_seconds, 4),
              "cpu_percent_of_one_core": round(100 * cpu_seconds / wall_seconds, 2),
              "effective_samples_per_second": round(len(samples) / wall_seconds, 3),
              "mean_collection_seconds": round(sum(x["sample"]["collection_seconds"] for x in samples) / len(samples), 4),
              "process_peak_rss_bytes": peak_rss_bytes,
              "process_peak_rss_delta_bytes": max(0, int((rss_after - rss_before) * 1024)),
              "mean_snapshot_json_bytes": round(mean_payload),
              "mean_compressed_payload_bytes": round(mean_compressed),
              "estimated_uncompressed_json_bytes_per_day_at_this_rate": round(mean_payload * len(samples) / wall_seconds * 86400),
              "estimated_compressed_payload_bytes_per_day_at_this_rate": round(mean_compressed * len(samples) / wall_seconds * 86400),
              "method": "in-process wall/CPU time, process peak RSS and serialized snapshot size; not an isolated benchmark"}
    print(_json(output) if args.json else "\n".join(f"{k.replace('_', ' ')}: {v}" for k, v in output.items()))
    return 0


def _duration(value: str) -> float:
    text = str(value).strip().lower()
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    number = float(text[:-1]) * units[text[-1]] if text[-1:] in units else float(text)
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError("duration must be a finite, non-negative number")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        sample_interval = getattr(args, "sample_interval", .15)
        process_limit = getattr(args, "process_limit", 1)
        samples = getattr(args, "samples", 1)
        if not math.isfinite(sample_interval) or sample_interval < 0:
            parser.error("sample interval must be finite and non-negative")
        if process_limit < 1 or process_limit > 10000 or samples < 1:
            parser.error("process limit must be between 1 and 10000; sample count must be positive")
        if getattr(args, "limit", 1) < 1:
            parser.error("output limit must be positive")
        if getattr(args, "command", "") == "monitor" and (not math.isfinite(args.interval) or args.interval <= 0):
            parser.error("monitor interval must be finite and positive")
        if getattr(args, "command", "") == "monitor" and (not math.isfinite(args.duration) or args.duration < 0):
            parser.error("monitor duration must be finite and non-negative")
        if getattr(args, "command", "") == "trace" and (not math.isfinite(args.duration) or args.duration <= 0 or args.duration > 300):
            parser.error("trace duration must be between 0 and 300 seconds")
        return int(args.func(args))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"autopsy: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
