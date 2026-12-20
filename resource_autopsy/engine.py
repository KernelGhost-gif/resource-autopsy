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



def temporal_correlations(history: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Find strong co-movement in recorded metrics; this is descriptive, not causal."""
    rows = history or []
    if len(rows) < 8:
        return []
    timestamps = [_number(row.get("timestamp")) for row in rows]
    window = max(timestamps) - min(timestamps)
    if window < 30:
        return []

    def metric(row: dict[str, Any], name: str) -> float:
        if name == "cpu_busy":
            return _number(row.get("cpu", {}).get("utilization_percent"))
        if name == "run_queue":
            return _number(row.get("cpu", {}).get("run_queue"))
        if name == "memory_psi":
            return _psi(row, "memory")
        if name == "io_psi":
            return _psi(row, "disk")
        if name == "swap_out_mib":
            return _number(row.get("memory", {}).get("swap_out_bytes_per_second")) / 1048576
        if name == "io_device_busy":
            devices = row.get("disk", {}).get("devices", {})
            return max((_number(item.get("busy_percent")) for item in devices.values()), default=0.0)
        if name == "memory_used":
            return _number(row.get("memory", {}).get("used_percent"))
        return 0.0

    candidates = [
        ("memory_psi", "swap_out_mib", "memory PSI", "swap-out MiB/s", 0.5, 0.05),
        ("memory_psi", "io_psi", "memory PSI", "I/O PSI", 0.5, 0.5),
        ("memory_psi", "io_device_busy", "memory PSI", "device busy time", 0.5, 5.0),
        ("cpu_busy", "run_queue", "CPU busy time", "run queue", 10.0, 1.0),
        ("io_psi", "io_device_busy", "I/O PSI", "device busy time", 0.5, 5.0),
        ("memory_used", "memory_psi", "RAM used", "memory PSI", 5.0, 0.5),
    ]
    output = []
    for left, right, left_label, right_label, left_min, right_min in candidates:
        xs = [metric(row, left) for row in rows]
        ys = [metric(row, right) for row in rows]
        if max(xs) - min(xs) < left_min or max(ys) - min(ys) < right_min:
            continue
        mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
        dx = sum((x - mx) ** 2 for x in xs)
        dy = sum((y - my) ** 2 for y in ys)
        if dx <= 0 or dy <= 0:
            continue
        corr = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / (dx * dy) ** 0.5
        if abs(corr) >= 0.80:
            output.append({"left_metric": left, "right_metric": right,
                           "left_label": left_label, "right_label": right_label,
                           "pearson_r": round(corr, 3), "samples": len(rows),
                           "window_seconds": round(window, 1),
                           "interpretation": "strong temporal co-movement in recorded samples; direction and causality are not established"})
    return output


def _scheduler_wait_finding(snapshot: dict[str, Any],
                            previous: dict[str, Any] | None) -> dict[str, Any] | None:
    if not previous:
        return None
    elapsed = max(0.001, _number(snapshot.get("timestamp")) - _number(previous.get("timestamp")))
    old = {(p.get("pid"), p.get("starttime_ticks")): p
           for p in previous.get("processes", [])}
    facts = []
    for process in snapshot.get("processes", []):
        prior = old.get((process.get("pid"), process.get("starttime_ticks")))
        if not prior:
            continue
        wait_ns = max(0, _number(process.get("schedstat_wait_ns")) - _number(prior.get("schedstat_wait_ns")))
        runtime_ns = max(0, _number(process.get("schedstat_runtime_ns")) - _number(prior.get("schedstat_runtime_ns")))
        slices = max(0, _number(process.get("schedstat_timeslices")) - _number(prior.get("schedstat_timeslices")))
        total = wait_ns + runtime_ns
        wait_ratio = 100 * wait_ns / total if total else 0
        avg_wait_us = wait_ns / slices / 1000 if slices else 0
        if wait_ns >= 50_000_000 and (wait_ratio >= 5 or avg_wait_us >= 1000):
            facts.append(f"PID {process.get('pid')} {process.get('name')}: run-queue wait {wait_ns / 1e6:.1f} ms over {elapsed:.1f}s; wait share {wait_ratio:.1f}%; mean per-slice wait {avg_wait_us:.1f} µs.")
    if not facts:
        return None
    return _finding("scheduler-runqueue-wait", "medium", "Processes waited on the CPU run queue",
        "Per-process schedstat counters increased materially between recorded samples. This directly measures run-queue waiting for visible processes, not time spent sleeping or blocked on I/O.",
        facts,
        ["The listed processes accumulated measurable scheduler run-queue wait within the observation interval."],
        ["A CPU quota, runnable-thread burst, CPU affinity restriction, or competing workload may explain the waiting."],
        "medium",
        ["These process incarnations experienced scheduler queue delay during the sampled interval."])



def investigate(snapshot: dict[str, Any], previous: dict[str, Any] | None = None,
                history: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Return findings with explicit separation of measurements and inference."""
    findings: list[dict[str, Any]] = []
    cpu = snapshot.get("cpu", {})
    mem = snapshot.get("memory", {})
    disk = snapshot.get("disk", {})
    net = snapshot.get("network", {})
    cgroup = snapshot.get("cgroups", {})
    extended = snapshot.get("extended", {})
    old_extended = (previous or {}).get("extended", {})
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

    steal_pct = _number(cpu.get("steal_percent"))
    if steal_pct >= 5:
        findings.append(_finding(
            "cpu-steal-time", "high" if steal_pct >= 15 else "medium",
            "CPU time is being taken by the hypervisor",
            "The guest's virtual CPUs reported measurable steal time. This can reduce guest execution capacity even when the guest run queue is modest.",
            [f"CPU steal time: {steal_pct:.2f}% of aggregate CPU ticks."],
            hypotheses=["On a virtual machine, compare host contention, instance family, noisy-neighbor activity and provider CPU-credit or quota telemetry."],
            confidence="medium",
            inferences=["The guest did not receive all requested CPU execution time during this sample."],
        ))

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
    direct_reclaim = _number(mem.get("direct_reclaim_pages_per_second"))
    if direct_reclaim >= 100 and (_psi(snapshot, "memory") >= 2 or _number(mem.get("major_faults_per_second")) >= 1):
        findings.append(_finding(
            "memory-direct-reclaim", "medium", "Direct memory reclaim is active",
            "The kernel scanned pages in the allocating task's direct-reclaim path while memory pressure or major faults were also observed.",
            [f"Direct-reclaim scan rate: {direct_reclaim:.1f} pages/s.",
             f"Direct-reclaim reclaimed rate: {_number(mem.get('direct_reclaim_reclaimed_pages_per_second')):.1f} pages/s.",
             f"Major page faults: {_number(mem.get('major_faults_per_second')):.1f}/s.",
             f"Memory PSI some avg10: {_psi(snapshot, 'memory'):.2f}%."],
            hypotheses=["Check working-set size, cgroup memory limits, allocation patterns and reclaimable page-cache pressure."],
            confidence="medium",
        ))

    vm = mem.get("vm_events_delta", {})
    oom = _number(vm.get("oom_kill"))
    current_memory_events = cgroup.get("memory_events", {})
    previous_memory_events = (previous or {}).get("cgroups", {}).get("memory_events", {})
    cgroup_oom_now = _number(current_memory_events.get("oom_kill"))
    cgroup_oom_before = _number(previous_memory_events.get("oom_kill"))
    cgroup_oom = max(0, cgroup_oom_now - cgroup_oom_before) if previous else 0
    cgroup_failcnt_now = _number(current_memory_events.get("failcnt"))
    cgroup_failcnt_before = _number(previous_memory_events.get("failcnt"))
    cgroup_failcnt = max(0, cgroup_failcnt_now - cgroup_failcnt_before) if previous else 0
    if oom > 0 or cgroup_oom > 0:
        facts = []
        if oom > 0:
            facts.append(f"Global vmstat oom_kill delta: {oom:g}.")
        if cgroup_oom > 0:
            facts.append(f"Cgroup memory.events oom_kill delta: {cgroup_oom:g}.")
        findings.append(_finding("oom-events", "critical", "Out-of-memory kills detected",
            "The kernel or observed cgroup OOM-kill counter increased during the sample.",
            facts,
            hypotheses=["Identify the affected process from service logs/audit records; these counters do not identify the victim PID."], confidence="high"))
    if cgroup_failcnt > 0:
        findings.append(_finding("cgroup-memory-limit-events", "medium", "Cgroup memory limit events increased",
            "The cgroup v1 memory.failcnt counter increased. This records memory-limit charge failures/retries; it is not proof that the OOM killer terminated a process.",
            [f"Cgroup v1 memory.failcnt delta: {cgroup_failcnt:g}.",
             f"Cgroup memory current: {_number(cgroup.get('memory_current')):.0f} bytes.",
             f"Cgroup memory limit: {cgroup.get('memory_max', 'not exposed')}."],
            hypotheses=["Check memory.stat, application allocation failures and kernel/service logs to determine whether the limit event caused user-visible failures."],
            confidence="medium"))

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
        io_processes = sorted(
            snapshot.get("processes", []),
            key=lambda p: (_number(p.get("read_bytes_per_second")) +
                           _number(p.get("write_bytes_per_second"))),
            reverse=True,
        )
        attributed = 0
        for process in io_processes:
            read_rate = max(0.0, _number(process.get("read_bytes_per_second")))
            write_rate = max(0.0, _number(process.get("write_bytes_per_second")))
            if read_rate + write_rate <= 0:
                continue
            facts.append(
                f"PID {process.get('pid')} {process.get('name')}: procfs read/write rates "
                f"{read_rate:.0f}/{write_rate:.0f} B/s."
            )
            attributed += 1
            if attributed >= 3:
                break
        if attributed:
            facts.append("Process rates are attribution candidates from the retained, visible PID set; they do not prove which process caused storage stalls.")
        if snapshot.get("sample", {}).get("process_scan_truncated"):
            facts.append("The process scan reached its configured cap; additional PIDs may not be represented.")
        findings.append(_finding("storage-bottleneck", "high", "Storage I/O pressure",
            "I/O stall time or device busy time is high enough to investigate storage latency and queueing. Listed process I/O rates are measured attribution candidates, not causal proof.", facts,
            ["PSI and/or device utilization indicate storage-side waiting; busy time alone is not proof of slow media."],
            ["Queue depth, synchronous I/O, a saturated device, or a network-backed filesystem may be responsible."], "medium",
            ["I/O waiting is a likely contributor to task delay during this sample."]))
    inode_fs = [x for x in disk.get("filesystems", [])
                 if x.get("inode_used_percent") is not None and _number(x.get("inode_used_percent")) >= 90]
    if inode_fs:
        inode_fs.sort(key=lambda x: _number(x.get("inode_used_percent")), reverse=True)
        findings.append(_finding(
            "filesystem-inode-exhaustion", "high" if _number(inode_fs[0].get("inode_used_percent")) >= 98 else "medium",
            "Filesystem inode capacity is running low",
            "A filesystem has consumed most of its available inodes. File creation can fail even when free disk space remains.",
            [f"{x.get('mount')}: {x.get('inode_used_percent')}% inodes used "
             f"({x.get('inode_available', 0)} available of {x.get('inode_total', 0)})." for x in inode_fs[:5]],
            hypotheses=["Inspect small-file populations, mail queues, caches, container overlay layers and application temporary directories."],
            confidence="high",
        ))

    full_fs = [x for x in disk.get("filesystems", []) if _number(x.get("used_percent")) >= 92]
    if full_fs:
        findings.append(_finding("filesystem-capacity", "high", "Filesystem nearly full",
            "At least one mounted filesystem has less than roughly eight percent free space.",
            [f"{x.get('mount')}: {x.get('used_percent')}% used ({x.get('free_bytes', 0)} bytes free)." for x in full_fs[:5]],
            hypotheses=["Low free space can trigger allocation failures and amplify write amplification; it is not by itself proof of current I/O latency."], confidence="high"))

    thermal = cpu.get("thermal", {})
    thermal_max = _number(thermal.get("maximum_celsius"), -1)
    if thermal_max >= 85:
        findings.append(_finding(
            "thermal-temperature-elevated", "medium", "Thermal sensor reports elevated temperature",
            "At least one exposed thermal zone is reporting a high temperature. Zone labels and trip points are platform-specific, so this is not by itself proof of CPU throttling.",
            [f"Maximum exposed thermal-zone temperature: {thermal_max:.1f} °C."] +
            [f"{zone.get('zone')} ({zone.get('type')}): {zone.get('celsius')} °C."
             for zone in thermal.get("zones", []) if _number(zone.get("celsius")) >= 85][:5],
            hypotheses=["Check the sensor's hardware meaning, cooling path, fan control, workload and CPU frequency telemetry before diagnosing thermal throttling."],
            confidence="medium",
        ))

    cgroup_io = cgroup.get("io_devices", [])
    previous_cgroup_io = {x.get("device"): x for x in
                          (previous or {}).get("cgroups", {}).get("io_devices", [])}
    cgroup_io_activity = []
    for item in cgroup_io:
        prior = previous_cgroup_io.get(item.get("device"))
        if not prior:
            continue
        read_delta = max(0, _number(item.get("rbytes")) - _number(prior.get("rbytes")))
        write_delta = max(0, _number(item.get("wbytes")) - _number(prior.get("wbytes")))
        if read_delta + write_delta >= 10 * 1024 * 1024:
            cgroup_io_activity.append(
                f"Cgroup device {item.get('device')}: read {read_delta:.0f} bytes, write {write_delta:.0f} bytes between snapshots."
            )
    if cgroup_io_activity and (io_psi >= 5 or max_busy >= 80):
        findings.append(_finding(
            "cgroup-io-activity", "info", "Observed cgroup is performing substantial block I/O",
            "The current cgroup's cumulative io.stat counters increased substantially. This is scoped to the observed cgroup and does not identify an individual process.",
            cgroup_io_activity[:8],
            hypotheses=["Compare this cgroup's I/O with sibling cgroups and the underlying device queue to locate the workload responsible."],
            confidence="medium",
        ))

    # Extended scheduler, interrupt and network-stack evidence.
    softnet = extended.get("network", {}).get("softnet", {})
    old_softnet = old_extended.get("network", {}).get("softnet", {})
    softnet_now = softnet.get("totals", {})
    softnet_old = old_softnet.get("totals", {})
    softnet_drops = max(0, _number(softnet_now.get("dropped")) - _number(softnet_old.get("dropped"))) if previous else 0
    softnet_squeezes = max(0, _number(softnet_now.get("time_squeeze")) - _number(softnet_old.get("time_squeeze"))) if previous else 0
    if softnet_drops >= 10:
        findings.append(_finding(
            "network-softnet-drops", "high", "Kernel network receive backlog dropped packets",
            "Per-CPU softnet_stat drop counters increased during the comparison interval. These drops occur in the host receive-processing path and do not identify a remote network fault.",
            [f"softnet_stat dropped delta: {softnet_drops:g}.",
             f"softnet time_squeeze delta: {softnet_squeezes:g}.",
             f"Configured netdev_max_backlog: {extended.get('network', {}).get('sysctls', {}).get('netdev_max_backlog', 'unavailable')}."],
            hypotheses=["Inspect CPU saturation, IRQ affinity, receive queue distribution, RPS/RFS configuration and NIC ring statistics."],
            confidence="high",
        ))
    elif softnet_squeezes >= 100:
        findings.append(_finding(
            "network-softnet-budget", "medium", "Network receive processing is exhausting its per-cycle budget",
            "The kernel softnet time_squeeze counter increased substantially. This indicates receive work was deferred, not necessarily packet loss.",
            [f"softnet time_squeeze delta: {softnet_squeezes:g}."],
            hypotheses=["Inspect softirq scheduling, CPU contention, IRQ distribution and receive packet rates."],
            confidence="medium",
        ))

    old_tcp = old_extended.get("network", {}).get("protocol_counters", {})
    new_tcp = extended.get("network", {}).get("protocol_counters", {})
    for metric, label in (("TcpExt.ListenOverflows", "listen overflows"),
                          ("TcpExt.ListenDrops", "listen drops"),
                          ("TcpExt.RcvbufErrors", "receive-buffer errors"),
                          ("Udp.RcvbufErrors", "UDP receive-buffer errors"),
                          ("Udp.InErrors", "UDP input errors")):
        delta = max(0, _number(new_tcp.get(metric)) - _number(old_tcp.get(metric))) if previous else 0
        if delta >= 10:
            findings.append(_finding(
                "network-" + metric.lower().replace(".", "-"),
                "medium", f"Network stack recorded {label}",
                "A protocol counter increased between snapshots. This is a kernel-side symptom; its upstream cause is not identified by this counter alone.",
                [f"{metric} delta: {delta:g}."],
                hypotheses=["Correlate with application accept/read rates, socket buffers, interface drops, CPU scheduling and peer behavior."],
                confidence="medium",
            ))

    tcp_queues = extended.get("network", {}).get("tcp_queues", {})
    if _number(tcp_queues.get("tx_queue_bytes")) >= 4 * 1024 * 1024:
        findings.append(_finding(
            "network-tcp-send-queues", "medium", "TCP send queues contain substantial queued data",
            "The visible TCP socket table reports a sizeable amount of data queued for transmission. This may indicate slow peers, congestion or application send bursts.",
            [f"Aggregate TCP transmit queue: {_number(tcp_queues.get('tx_queue_bytes')):.0f} bytes.",
             f"Queued sockets: {_number(tcp_queues.get('queued_socket_count')):.0f}."],
            hypotheses=["Inspect per-socket diagnostics, congestion-control state, peer receive windows and retransmission counters."],
            confidence="medium",
        ))

    cpu_topology = extended.get("cpu", {}).get("topology", {})
    per_core = [v for v in cpu.get("per_core_percent", {}).values() if isinstance(v, (int, float))]
    if len(per_core) >= 2 and max(per_core) >= 90 and min(per_core) <= 40:
        findings.append(_finding(
            "cpu-per-core-imbalance", "medium", "CPU activity is uneven across online cores",
            "At least one logical CPU is heavily occupied while another is mostly idle. Aggregate utilization can hide affinity or serial-work bottlenecks.",
            [f"Per-core busy range: {min(per_core):.1f}%–{max(per_core):.1f}% across {len(per_core)} observed CPUs.",
             f"Online logical CPUs: {cpu_topology.get('online_count', len(per_core))}."],
            hypotheses=["Inspect thread affinity, single-threaded critical paths, IRQ placement and NUMA locality."],
            confidence="medium",
        ))

    old_irqs = old_extended.get("cpu", {}).get("interrupts", {}).get("per_cpu", {})
    new_irqs = extended.get("cpu", {}).get("interrupts", {}).get("per_cpu", {})
    irq_deltas = {key: max(0, _number(value) - _number(old_irqs.get(key)))
                  for key, value in new_irqs.items()} if previous else {}
    irq_values = list(irq_deltas.values())
    if len(irq_values) >= 2 and sum(irq_values) >= 1000 and min(irq_values) == 0 and max(irq_values) >= 1000:
        findings.append(_finding(
            "cpu-interrupt-imbalance", "info", "Interrupt activity is concentrated on a subset of CPUs",
            "Cumulative interrupt counters changed unevenly across CPUs. This can be normal for device-specific IRQ affinity and is not itself proof of a bottleneck.",
            [f"Per-CPU IRQ delta range: {min(irq_values):.0f}–{max(irq_values):.0f}."],
            hypotheses=["Compare /proc/interrupts with NIC/storage queue affinity and irqbalance policy."],
            confidence="low",
        ))

    # Extended memory pressure and capacity evidence.
    memory_ext = extended.get("memory", {})
    total_ram = _number(mem.get("MemTotal"))
    dirty_writeback = _number(memory_ext.get("dirty_writeback_bytes"))
    if total_ram and dirty_writeback >= max(256 * 1024 * 1024, total_ram * .05) and io_psi >= 2:
        findings.append(_finding(
            "memory-dirty-writeback", "medium", "Dirty pages and writeback are elevated during I/O stalls",
            "Dirty plus writeback page counts occupy a material share of RAM while I/O PSI indicates tasks are waiting.",
            [f"Dirty plus writeback: {dirty_writeback / 1048576:.1f} MiB ({100 * dirty_writeback / total_ram:.1f}% of RAM).",
             f"Writeback bytes: {_number(memory_ext.get('writeback_bytes')) / 1048576:.1f} MiB.",
             f"I/O PSI some avg10: {io_psi:.2f}%."],
            hypotheses=["Inspect writeback throttling, filesystem behavior, storage latency and application sync/write patterns."],
            confidence="medium",
        ))

    slab_bytes = _number(memory_ext.get("slab_total_active_bytes"))
    if total_ram and slab_bytes >= total_ram * .25:
        findings.append(_finding(
            "memory-slab-dominance", "medium", "Kernel slab allocations occupy a large share of RAM",
            "The largest visible active slab caches account for at least one quarter of reported physical memory. This is kernel memory, not process RSS.",
            [f"Active slab bytes (parsed caches): {slab_bytes / 1048576:.1f} MiB.",
             f"Share of MemTotal: {100 * slab_bytes / total_ram:.1f}%."],
            hypotheses=["Inspect top slab cache names, object churn, filesystem metadata and networking workload before diagnosing a kernel leak."],
            confidence="medium",
        ))

    hugepages = memory_ext.get("hugepages", {})
    huge_total = _number(hugepages.get("total"))
    huge_free = _number(hugepages.get("free"))
    if huge_total > 0 and huge_free == 0:
        findings.append(_finding(
            "memory-hugepage-pool-empty", "info", "Configured hugepage pool has no free pages",
            "The reserved hugepage pool is fully allocated. This matters only to workloads configured to require hugepages; ordinary page allocation may be unaffected.",
            [f"HugePages_Total: {huge_total:g}.", f"HugePages_Free: {huge_free:g}.",
             f"Hugepage size: {_number(hugepages.get('size_kb')):g} KiB."],
            hypotheses=["Check the workload's hugepage configuration, reservations and hugetlb cgroup limits."],
            confidence="medium",
        ))

    system_limits = extended.get("system", {}).get("limits", {})
    file_nr = system_limits.get("file_nr", [])
    file_max = _number(system_limits.get("file_max"))
    if isinstance(file_nr, list) and len(file_nr) >= 1 and file_max > 0:
        file_usage = 100 * _number(file_nr[0]) / file_max
        if file_usage >= 85:
            findings.append(_finding(
                "system-file-descriptor-capacity", "high" if file_usage >= 95 else "medium",
                "System-wide file handle capacity is running low",
                "Allocated file handles are approaching the kernel file-max limit. Applications may fail to open files or sockets.",
                [f"Allocated file handles: {_number(file_nr[0]):.0f} of {file_max:.0f} ({file_usage:.1f}%)."],
                hypotheses=["Identify services with unusually high descriptor counts and inspect leaks or connection pooling."],
                confidence="high",
            ))

    load_entities = _number(extended.get("system", {}).get("limits", {}).get("threads_max"))
    load_total = _number(extended.get("system", {}).get("loadavg", {}).get("total_entities"))
    if load_entities > 0 and load_total / load_entities >= .85:
        findings.append(_finding(
            "system-thread-capacity", "high", "System task count is approaching threads-max",
            "The load-average task count is nearing the kernel threads-max limit; new threads or processes may fail to start.",
            [f"Loadavg task count: {load_total:.0f} of threads-max {load_entities:.0f} ({100 * load_total / load_entities:.1f}%)."],
            hypotheses=["Inspect runaway thread creation, worker pools and process supervisor limits."],
            confidence="high",
        ))

    cgroup_extended = extended.get("cgroups", {})
    pids_current = _number(cgroup_extended.get("pids_current"))
    pids_max_raw = cgroup_extended.get("pids_max")
    pids_max = _number(pids_max_raw, -1)
    if pids_current > 0 and pids_max > 0 and pids_current / pids_max >= .9:
        findings.append(_finding(
            "cgroup-pids-limit", "high", "Cgroup task limit is nearly exhausted",
            "The observed cgroup is close to its pids.max limit. Forks and thread creation can fail even when host capacity remains.",
            [f"Cgroup pids.current: {pids_current:.0f}.", f"Cgroup pids.max: {pids_max:.0f}.",
             f"Limit utilization: {100 * pids_current / pids_max:.1f}%."],
            hypotheses=["Inspect thread counts, process churn and the configured container/service task limit."],
            confidence="high",
        ))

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

    # Per-process descriptor limits are meaningful only when the opt-in census ran.
    fd_risks = []
    deleted_open = []
    if snapshot.get("process_fd_scan", {}).get("enabled"):
        for process in snapshot.get("processes", []):
            fd_count = _number(process.get("fd_count"))
            soft_limit = _number(process.get("fd_limit_soft"), -1)
            utilization = _number(process.get("fd_utilization_percent"), -1)
            if soft_limit > 0 and fd_count >= 32 and utilization >= 85:
                fd_risks.append((utilization, process))
            deleted_count = _number(process.get("deleted_open_files"))
            if deleted_count >= 4:
                deleted_open.append((deleted_count, process))
    if fd_risks:
        fd_risks.sort(key=lambda item: item[0], reverse=True)
        peak = fd_risks[0][0]
        severity = "high" if peak >= 95 else "medium"
        facts = []
        for _, process in fd_risks[:5]:
            qualifier = "at least " if process.get("fd_count_is_lower_bound") else ""
            facts.append(
                f"PID {process.get('pid')} {process.get('name')}: {qualifier}"
                f"{int(process.get('fd_count', 0))} descriptors against a soft limit of "
                f"{int(process.get('fd_limit_soft'))} "
                f"({float(process.get('fd_utilization_percent', 0)):.1f}% observed utilization)."
            )
        findings.append(_finding(
            "process-fd-limit", severity, "A process is approaching its open-file limit",
            "A visible process has consumed most of its soft RLIMIT_NOFILE allowance. New opens, sockets, pipes or accepts may fail for that process; this does not identify the failing call site.",
            facts,
            hypotheses=["Inspect the service's descriptor lifecycle and the process-specific LimitNOFILE configuration before raising the limit."],
            confidence="medium" if any(p.get("fd_count_is_lower_bound") for _, p in fd_risks) else "high",
            inferences=["The listed process is close to its configured per-process descriptor ceiling."],
        ))
    if deleted_open:
        deleted_open.sort(key=lambda item: item[0], reverse=True)
        findings.append(_finding(
            "process-deleted-open-files", "info", "Processes retain deleted files",
            "Some open descriptors still reference unlinked files. Space or other resources may remain allocated until the final descriptor closes; this is not by itself evidence of a leak.",
            [f"PID {process.get('pid')} {process.get('name')}: {int(count)} deleted open descriptors."
             for count, process in deleted_open[:5]],
            hypotheses=["Use service lifecycle tools to identify intentionally rotated logs, replaced binaries or stale temporary files; file paths are deliberately not collected."],
            confidence="high",
        ))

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

    scheduler = _scheduler_wait_finding(snapshot, previous)
    if scheduler:
        findings.append(scheduler)
    correlations = temporal_correlations(history)
    if correlations:
        findings.append(_finding("temporal-correlations", "info", "Resources moved together over time",
            "Recorded metrics show strong co-movement. This helps prioritize investigation but does not identify which metric led or caused the other.",
            [f"{item['left_label']} range and {item['right_label']} range varied across {item['samples']} samples over {item['window_seconds']:.0f}s." for item in correlations],
            [f"{item['left_label']} and {item['right_label']} Pearson r={item['pearson_r']:+.3f}." for item in correlations],
            ["Check timestamps, workload changes, service latency and independent traces before inferring a causal chain."],
            "low"))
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
