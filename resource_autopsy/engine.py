"""Evidence-based, deliberately conservative performance diagnosis rules."""
from __future__ import annotations

from typing import Any


def _number(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _psi(snapshot: dict[str, Any], resource: str, scope: str = "some") -> float:
    block = snapshot.get(resource, {}).get("pressure", {})
    return _number(block.get(scope, {}).get("avg10"))


def _finding(code: str, severity: str, title: str, summary: str,
             facts: list[str], correlations: list[str] | None = None,
             hypotheses: list[str] | None = None, confidence: str = "medium",
             inferences: list[str] | None = None) -> dict[str, Any]:
    return {"code": code, "severity": severity, "title": title, "summary": summary,
            "confidence": confidence, "evidence": {"measured_facts": facts,
            "statistical_correlations": correlations or [], "inferred_causes": inferences or [],
            "unverified_hypotheses": hypotheses or []}}


def investigate(snapshot: dict[str, Any], previous: dict[str, Any] | None = None,
                history: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Return findings with explicit separation of measurements and inference."""
    findings: list[dict[str, Any]] = []
    cpu = snapshot.get("cpu", {})
    mem = snapshot.get("memory", {})
    disk = snapshot.get("disk", {})
    net = snapshot.get("network", {})
    cgroup = snapshot.get("cgroups", {})
    cpu_pct = _number(cpu.get("utilization_percent"), -1)
    cpu_psi = _psi(snapshot, "cpu")
    cores = max(1, _number(snapshot.get("host", {}).get("cpu_count"), 1))
    runq = _number(cpu.get("run_queue"))
    if cpu_pct >= 88 and (runq >= cores * 1.25 or cpu_psi >= 5):
        facts = [f"Total CPU busy time: {cpu_pct:.1f}%.", f"Runnable queue: {runq:g} on {cores:g} logical CPUs."]
        if cpu_psi:
            facts.append(f"CPU PSI some avg10: {cpu_psi:.2f}%.")
        findings.append(_finding("cpu-saturation", "high", "CPU saturation",
            "CPU demand is high and runnable work is accumulating; CPU scheduling delay is a credible bottleneck.", facts,
            ["High CPU utilization coincides with a run queue above available CPU capacity."],
            ["A CPU-heavy workload, a burst of runnable workers, or a constrained CPU quota may be responsible."], "high",
            ["CPU execution capacity is likely adding scheduler delay while runnable work waits."]))
    elif cpu_pct >= 95:
        findings.append(_finding("cpu-busy", "medium", "CPU is heavily occupied",
            "CPU is busy, but the available run-queue/pressure evidence does not establish a scheduling bottleneck.",
            [f"Total CPU busy time: {cpu_pct:.1f}%.", f"Runnable queue: {runq:g}."] ,
            hypotheses=["Check per-core imbalance, interrupt load, and workload latency before attributing the slowdown to CPU saturation."], confidence="medium"))

    mem_pct = _number(mem.get("used_percent"))
    mem_psi = _psi(snapshot, "memory")
    mem_full = _psi(snapshot, "memory", "full")
    if mem_psi >= 10 or mem_full >= 2:
        findings.append(_finding("memory-pressure", "critical" if mem_full >= 5 else "high", "Memory pressure",
            "Tasks are spending measurable time stalled on memory availability/reclaim.",
            [f"Memory PSI some avg10: {mem_psi:.2f}%.", f"Memory PSI full avg10: {mem_full:.2f}%.", f"RAM used: {mem_pct:.1f}%."] ,
            ["PSI stall time is direct evidence of memory-related task delay; it is more diagnostic than occupancy alone."],
            ["A working set larger than available RAM, reclaim churn, or a restrictive memory cgroup may be involved."], "high",
            ["Memory availability/reclaim is directly stalling tasks during this observation window."]))
    elif mem_pct >= 92:
        findings.append(_finding("memory-near-capacity", "medium", "RAM is nearly exhausted",
            "Available RAM is low, but current PSI does not show substantial task stalls.",
            [f"RAM used: {mem_pct:.1f}%.", f"Memory PSI some avg10: {mem_psi:.2f}%."] ,
            hypotheses=["High occupancy may be page cache; verify reclaim and PSI before calling it a bottleneck."], confidence="medium"))

    swap_in = _number(mem.get("swap_in_bytes_per_second"))
    swap_out = _number(mem.get("swap_out_bytes_per_second"))
    if swap_in + swap_out >= 1024 * 1024 and (mem_psi >= 2 or mem_pct >= 85):
        findings.append(_finding("swap-thrashing", "high", "Active swap churn",
            "Swap traffic is sustained while memory pressure is elevated; paging may be contributing to latency.",
            [f"Swap-in rate: {swap_in / 1048576:.2f} MiB/s.", f"Swap-out rate: {swap_out / 1048576:.2f} MiB/s.", f"Memory PSI some avg10: {mem_psi:.2f}%."] ,
            ["Concurrent swap traffic and memory pressure are consistent with reclaim/paging stalls."],
            ["A large or rapidly changing working set may be exceeding RAM."], "high",
            ["Active paging is likely contributing to the observed memory stalls."]))
    vm = mem.get("vm_events_delta", {})
    oom = _number(vm.get("oom_kill"))
    cgroup_oom_now = _number(cgroup.get("memory_events", {}).get("oom_kill"))
    cgroup_oom_before = _number((previous or {}).get("cgroups", {}).get("memory_events", {}).get("oom_kill"))
    cgroup_oom = max(0, cgroup_oom_now - cgroup_oom_before) if previous else 0
    if oom > 0 or cgroup_oom > 0:
        findings.append(_finding("oom-events", "critical", "Out-of-memory kills detected",
            "The kernel or observed cgroup OOM event counter increased during the sample.",
            [f"Global vmstat oom_kill delta: {oom:g}.", f"Cgroup memory.events oom_kill: {cgroup_oom:g}."] ,
            hypotheses=["Identify the affected process from service logs/audit records; these counters do not identify the victim PID."], confidence="high"))

    io_psi = _psi(snapshot, "disk")
    io_full = _psi(snapshot, "disk", "full")
    devices = disk.get("devices", {})
    busiest = sorted(devices.items(), key=lambda x: _number(x[1].get("busy_percent")), reverse=True)
    max_busy = _number(busiest[0][1].get("busy_percent")) if busiest else 0
    if io_psi >= 10 or io_full >= 2 or max_busy >= 90:
        facts = [f"I/O PSI some avg10: {io_psi:.2f}%.", f"I/O PSI full avg10: {io_full:.2f}%."]
        if busiest:
            facts.append(f"Highest observed device busy time: {busiest[0][0]} at {max_busy:.1f}%.")
            facts.append(f"Device read/write rates: {busiest[0][1].get('read_bytes_per_second', 0):.0f}/{busiest[0][1].get('write_bytes_per_second', 0):.0f} B/s.")
        findings.append(_finding("storage-bottleneck", "high", "Storage I/O pressure",
            "I/O stall time or device busy time is high enough to investigate storage latency and queueing.", facts,
            ["PSI and/or device utilization indicate storage-side waiting; busy time alone is not proof of slow media."],
            ["Queue depth, synchronous I/O, a saturated device, or a network-backed filesystem may be responsible."], "medium",
            ["I/O waiting is a likely contributor to task delay during this sample."]))
    full_fs = [x for x in disk.get("filesystems", []) if _number(x.get("used_percent")) >= 92]
    if full_fs:
        findings.append(_finding("filesystem-capacity", "high", "Filesystem nearly full",
            "At least one mounted filesystem has less than roughly eight percent free space.",
            [f"{x.get('mount')}: {x.get('used_percent')}% used ({x.get('free_bytes', 0)} bytes free)." for x in full_fs[:5]],
            hypotheses=["Low free space can trigger allocation failures and amplify write amplification; it is not by itself proof of current I/O latency."], confidence="high"))

    ctx = _number(cpu.get("context_switches_per_second"))
    if ctx >= 50000 and runq >= max(2, cores):
        findings.append(_finding("process-contention", "medium", "Heavy scheduler contention",
            "Context-switch rate and runnable work are both elevated.",
            [f"Context switches: {ctx:.0f}/s.", f"Runnable queue: {runq:g}.", f"Logical CPUs: {cores:g}."],
            ["High context-switch activity coincides with queued runnable tasks."],
            ["Too many runnable threads, lock contention, or very short timeslices may be contributing."], "medium"))

    cpu_stat = cgroup.get("cpu_stat", {})
    if cpu_stat.get("nr_throttled", 0) > 0 and previous:
        old_cpu_stat = (previous or {}).get("cgroups", {}).get("cpu_stat", {})
        throttled = max(0, _number(cpu_stat.get("nr_throttled")) - _number(old_cpu_stat.get("nr_throttled")))
        periods = max(0, _number(cpu_stat.get("nr_periods")) - _number(old_cpu_stat.get("nr_periods")))
        ratio = 100 * throttled / periods if periods else 0
        if periods > 0 and ratio >= 10:
            findings.append(_finding("cgroup-cpu-throttling", "high", "Cgroup CPU quota throttling",
                "The observed cgroup reports throttled CPU periods; the workload may be restricted below host capacity.",
                [f"Cgroup throttled periods: {throttled:g} of {periods:g} ({ratio:.1f}%).", f"cpu.max: {cgroup.get('cpu_max', 'not exposed')}."] ,
                hypotheses=["A container CPU quota or parent cgroup limit may explain high application latency despite idle host CPUs."], confidence="high",
            inferences=["The observed cgroup is losing CPU periods to quota throttling during the recorded interval."]))
    mem_max = cgroup.get("memory_max")
    mem_cur = _number(cgroup.get("memory_current"))
    if isinstance(mem_max, (int, float)) and mem_max > 0:
        ratio = 100 * mem_cur / mem_max
        if ratio >= 90:
            findings.append(_finding("cgroup-memory-limit", "high", "Cgroup memory limit near exhaustion",
                "The observed cgroup is close to its configured memory.max, regardless of host-wide free RAM.",
                [f"Cgroup memory.current: {mem_cur:.0f} bytes.", f"Cgroup memory.max: {mem_max:.0f} bytes ({ratio:.1f}% used)."] ,
                hypotheses=["The workload may be reclaiming or failing allocations due to its container limit while the host still has free memory."], confidence="high"))

    retrans = sum(v for k, v in net.get("counters", {}).items() if k.endswith(".RetransSegs"))
    if previous:
        old_retrans = sum(v for k, v in previous.get("network", {}).get("counters", {}).items() if k.endswith(".RetransSegs"))
        retrans_delta = max(0, retrans - old_retrans)
        if retrans_delta >= 20:
            findings.append(_finding("network-retransmissions", "medium", "TCP retransmissions increased",
                "The TCP retransmission counter grew between recorded snapshots; this indicates packet loss or path congestion, not its location.",
                [f"TCP RetransSegs delta: {retrans_delta:g}.", f"TCP states: {net.get('tcp_states', {})}."],
                hypotheses=["Inspect interface errors/drops, NIC counters, route/path quality and remote endpoint behavior."], confidence="medium"))

    interface_errors = []
    for name, counters in net.get("interfaces", {}).items():
        errors = _number(counters.get("rx_errors_delta")) + _number(counters.get("tx_errors_delta"))
        drops = _number(counters.get("rx_drops_delta")) + _number(counters.get("tx_drops_delta"))
        if errors + drops > 0:
            interface_errors.append(f"{name}: errors delta={errors:g}, drops delta={drops:g}.")
    if interface_errors:
        findings.append(_finding("network-interface-loss", "medium", "Network interface errors or drops",
            "The interface counters increased during the sampling interval; packet loss may affect network performance.",
            interface_errors[:8],
            hypotheses=["Inspect NIC/driver counters, link health, kernel backlog drops and switch/router telemetry to locate the loss."],
            confidence="high", inferences=["The host recorded packet errors or drops on at least one interface; the physical or logical cause is not identified."]))

    # Attribute measured process CPU and memory, but do not claim a process is causal merely because it is large.
    top_cpu = sorted(snapshot.get("processes", []), key=lambda p: _number(p.get("cpu_percent")), reverse=True)[:3]
    if top_cpu and cpu_pct >= 70:
        facts = [f"PID {p.get('pid')} {p.get('name')}: {p.get('cpu_percent', 0):.1f}% CPU." for p in top_cpu if _number(p.get("cpu_percent")) > 0]
        if facts:
            findings.append(_finding("cpu-consumers", "info", "Largest observed CPU consumers",
                "These processes accounted for the highest measured per-process CPU rates in this sample.", facts,
                hypotheses=["A high consumer is a candidate to profile, not proof that it is the root cause."], confidence="high"))

    # Resource growth requires repeated observations of the same PID incarnation.
    if history and len(history) >= 3:
        oldest = history[0]
        old_map = {(p.get("pid"), p.get("starttime_ticks")): p for p in oldest.get("processes", [])}
        latest_growth = []
        for p in snapshot.get("processes", []):
            old = old_map.get((p.get("pid"), p.get("starttime_ticks")))
            if old and _number(old.get("rss_bytes")) > 0:
                growth = _number(p.get("rss_bytes")) - _number(old.get("rss_bytes"))
                if growth > 128 * 1024 * 1024 and growth / _number(old.get("rss_bytes")) > .5:
                    latest_growth.append((growth, p))
        if latest_growth:
            latest_growth.sort(reverse=True, key=lambda x: x[0])
            findings.append(_finding("process-memory-growth", "medium", "Large process memory growth observed",
                "A process incarnation increased resident memory materially across the available history window. This is a leak candidate, not a leak diagnosis.",
                [f"PID {p.get('pid')} {p.get('name')}: RSS grew by {growth / 1048576:.1f} MiB." for growth, p in latest_growth[:5]],
                hypotheses=["Repeat the observation under comparable workload and inspect allocation profiles before classifying this as a leak."], confidence="medium"))

    severity_order = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    findings.sort(key=lambda f: (severity_order.get(f["severity"], 9), f["code"]))
    return findings


def compare_snapshots(older: dict[str, Any], newer: dict[str, Any]) -> dict[str, Any]:
    """Compare point-in-time values and explicitly label them as a snapshot delta."""
    fields = [("CPU busy %", older.get("cpu", {}).get("utilization_percent"), newer.get("cpu", {}).get("utilization_percent")),
              ("RAM used %", older.get("memory", {}).get("used_percent"), newer.get("memory", {}).get("used_percent")),
              ("Memory PSI some avg10 %", _psi(older, "memory"), _psi(newer, "memory")),
              ("I/O PSI some avg10 %", _psi(older, "disk"), _psi(newer, "disk"))]
    deltas = []
    for label, a, b in fields:
        if a is None or b is None:
            continue
        deltas.append({"metric": label, "older": a, "newer": b, "delta": round(_number(b) - _number(a), 2)})
    return {"older_timestamp": older.get("timestamp"), "newer_timestamp": newer.get("timestamp"),
            "elapsed_seconds": max(0, _number(newer.get("timestamp")) - _number(older.get("timestamp"))),
            "classification": "descriptive snapshot comparison; not a controlled benchmark",
            "deltas": deltas}


def build_baseline(snapshots: list[dict[str, Any]]) -> dict[str, Any]:
    """Build medians from recorded observations to reduce sensitivity to outliers."""
    if not snapshots:
        raise ValueError("Cannot build a baseline without snapshots")
    metrics = {
        "cpu_utilization_percent": [s.get("cpu", {}).get("utilization_percent") for s in snapshots],
        "memory_used_percent": [s.get("memory", {}).get("used_percent") for s in snapshots],
        "memory_psi_some_avg10": [_psi(s, "memory") for s in snapshots],
        "io_psi_some_avg10": [_psi(s, "disk") for s in snapshots],
    }
    def median(values: list[Any]) -> float | None:
        nums = sorted(_number(x) for x in values if x is not None)
        if not nums:
            return None
        mid = len(nums) // 2
        return round(nums[mid] if len(nums) % 2 else (nums[mid - 1] + nums[mid]) / 2, 2)
    return {"created_at": __import__("time").time(), "samples": len(snapshots),
            "window_start": snapshots[0].get("timestamp"), "window_end": snapshots[-1].get("timestamp"),
            "method": "median of recorded snapshots", "metrics": {k: median(v) for k, v in metrics.items()}}


def baseline_regressions(snapshot: dict[str, Any], baseline: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not baseline:
        return []
    current = {"cpu_utilization_percent": snapshot.get("cpu", {}).get("utilization_percent"),
               "memory_used_percent": snapshot.get("memory", {}).get("used_percent"),
               "memory_psi_some_avg10": _psi(snapshot, "memory"),
               "io_psi_some_avg10": _psi(snapshot, "disk")}
    limits = {"cpu_utilization_percent": 20, "memory_used_percent": 15,
              "memory_psi_some_avg10": 5, "io_psi_some_avg10": 5}
    out = []
    for key, now in current.items():
        base = baseline.get("metrics", {}).get(key)
        if now is not None and base is not None and _number(now) - _number(base) >= limits[key]:
            out.append({"metric": key, "baseline": base, "current": now,
                        "delta": round(_number(now) - _number(base), 2),
                        "interpretation": "potential regression versus historical median; workload comparability is not guaranteed"})
    return out
