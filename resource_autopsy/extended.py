"""Extended, bounded Linux telemetry from procfs and sysfs.

These collectors deliberately avoid network addresses, hardware serials and
unbounded directory walks. Missing kernel interfaces are represented as
empty/None values rather than guessed.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any


def _read(path: Path, default: str = "") -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return default


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip(), 0)
    except (TypeError, ValueError, OverflowError):
        try:
            return int(str(value).strip())
        except (TypeError, ValueError, OverflowError):
            return default


def _kv(text: str) -> dict[str, int]:
    result = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 2:
            result[fields[0].rstrip(":")] = _int(fields[1])
    return result


def _cpulist(text: str) -> list[int]:
    cpus: set[int] = set()
    for item in text.strip().split(","):
        if not item:
            continue
        match = re.fullmatch(r"(\d+)(?:-(\d+))?", item)
        if not match:
            continue
        first = int(match.group(1))
        last = int(match.group(2) or first)
        if last >= first and last - first <= 4096:
            cpus.update(range(first, last + 1))
    return sorted(cpus)


def read_loadavg(proc: Path) -> dict[str, Any]:
    fields = _read(proc / "loadavg").split()
    if len(fields) < 5:
        return {"available": False}
    running, total = (fields[3].split("/") + ["0", "0"])[:2]
    return {
        "available": True,
        "load_1m": _float(fields[0]),
        "load_5m": _float(fields[1]),
        "load_15m": _float(fields[2]),
        "runnable_entities": _int(running),
        "total_entities": _int(total),
        "last_pid": _int(fields[4]),
    }


def _float(value: Any, default: float = 0.0) -> float:
    try:
        import math
        parsed = float(value)
        return parsed if math.isfinite(parsed) else default
    except (TypeError, ValueError, OverflowError):
        return default


def read_cpu_topology(sys: Path) -> dict[str, Any]:
    root = sys / "devices" / "system" / "cpu"
    online_raw = _read(root / "online").strip()
    possible_raw = _read(root / "possible").strip()
    present_raw = _read(root / "present").strip()
    online = _cpulist(online_raw)
    possible = _cpulist(possible_raw)
    present = _cpulist(present_raw)
    cores = []
    for cpu in online[:512]:
        base = root / f"cpu{cpu}" / "topology"
        cores.append({
            "cpu": cpu,
            "package_id": _int(_read(base / "physical_package_id"), -1),
            "core_id": _int(_read(base / "core_id"), -1),
            "thread_siblings": _cpulist(_read(base / "thread_siblings_list")),
            "core_siblings": _cpulist(_read(base / "core_siblings_list")),
        })
    packages = sorted({x["package_id"] for x in cores if x["package_id"] >= 0})
    physical_cores = len({(x["package_id"], x["core_id"]) for x in cores
                          if x["package_id"] >= 0 and x["core_id"] >= 0})
    return {
        "available": bool(online_raw or possible_raw or present_raw),
        "online": online, "possible": possible, "present": present,
        "online_count": len(online), "possible_count": len(possible),
        "present_count": len(present), "package_count": len(packages),
        "physical_core_count": physical_cores or None,
        "logical_per_physical_ratio": round(len(online) / physical_cores, 2) if physical_cores else None,
        "cores": cores,
    }


def read_interrupts(proc: Path, top_n: int = 24) -> dict[str, Any]:
    lines = _read(proc / "interrupts").splitlines()
    if not lines:
        return {"available": False, "total": 0, "top": [], "per_cpu": {}}
    cpu_headers = [x for x in lines[0].split() if re.fullmatch(r"CPU\d+", x)]
    per_cpu = {cpu: 0 for cpu in cpu_headers}
    rows = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < len(cpu_headers) + 1:
            continue
        label = fields[0].rstrip(":")
        counts = [_int(x) for x in fields[1:1 + len(cpu_headers)]]
        total = sum(counts)
        if not total:
            continue
        for cpu, count in zip(cpu_headers, counts):
            per_cpu[cpu] += count
        rows.append({"irq": label, "count": total, "per_cpu": dict(zip(cpu_headers, counts)),
                     "description": " ".join(fields[1 + len(cpu_headers):])[:160]})
    rows.sort(key=lambda x: x["count"], reverse=True)
    return {"available": True, "total": sum(x["count"] for x in rows),
            "per_cpu": per_cpu, "top": rows[:max(1, min(top_n, 100))]}


def read_softirqs(proc: Path, top_n: int = 24) -> dict[str, Any]:
    lines = _read(proc / "softirqs").splitlines()
    if not lines:
        return {"available": False, "total": 0, "top": [], "per_cpu": {}}
    cpu_headers = [x for x in lines[0].split() if re.fullmatch(r"CPU\d+", x)]
    per_cpu = {cpu: 0 for cpu in cpu_headers}
    rows = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, values = line.split(":", 1)
        counts = [_int(x) for x in values.split()[:len(cpu_headers)]]
        total = sum(counts)
        for cpu, count in zip(cpu_headers, counts):
            per_cpu[cpu] += count
        rows.append({"name": name.strip(), "count": total,
                     "per_cpu": dict(zip(cpu_headers, counts))})
    rows.sort(key=lambda x: x["count"], reverse=True)
    return {"available": True, "total": sum(x["count"] for x in rows),
            "per_cpu": per_cpu, "top": rows[:max(1, min(top_n, 100))]}


def read_softnet_stat(proc: Path) -> dict[str, Any]:
    rows = []
    totals = {"processed": 0, "dropped": 0, "time_squeeze": 0,
              "cpu_collision": 0, "received_rps": 0, "flow_limit": 0}
    for index, line in enumerate(_read(proc / "net" / "softnet_stat").splitlines()):
        fields = line.split()
        if len(fields) < 3:
            continue
        # softnet_stat fields are hexadecimal even when composed of digits only.
        values = []
        for item in fields[:13]:
            try:
                values.append(int(item, 16))
            except ValueError:
                values.append(0)
        names = ("processed", "dropped", "time_squeeze", "cpu_collision",
                 "received_rps", "flow_limit")
        row = {"cpu_index": index, **{name: values[i] if i < len(values) else 0
                                     for i, name in enumerate(names)}}
        rows.append(row)
        for name in names:
            totals[name] += row[name]
    return {"available": bool(rows), "cpus": rows[:512], "totals": totals}


def read_sockstat(proc: Path) -> dict[str, Any]:
    result = {}
    for filename in ("sockstat", "sockstat6"):
        sections = {}
        for line in _read(proc / "net" / filename).splitlines():
            fields = line.split()
            if len(fields) < 2:
                continue
            section = fields[0].rstrip(":")
            counters = {}
            for key, value in zip(fields[1::2], fields[2::2]):
                counters[key] = _int(value)
            sections[section] = counters
        result[filename.removesuffix(".") if filename.endswith(".") else filename] = sections
    return result


def read_tcp_queues(proc: Path) -> dict[str, Any]:
    states: dict[str, int] = {}
    rx_total = tx_total = rows = 0
    top = []
    labels = {"01": "established", "02": "syn_sent", "03": "syn_recv", "04": "fin_wait1",
              "05": "fin_wait2", "06": "time_wait", "07": "closed", "08": "close_wait",
              "09": "last_ack", "0A": "listen", "0B": "closing"}
    for filename in ("tcp", "tcp6"):
        for line in _read(proc / "net" / filename).splitlines()[1:]:
            fields = line.split()
            if len(fields) < 10:
                continue
            state = labels.get(fields[3].upper(), "unknown")
            try:
                tx_hex, rx_hex = fields[4].split(":", 1)
                tx, rx = int(tx_hex, 16), int(rx_hex, 16)
            except (ValueError, IndexError):
                tx = rx = 0
            states[state] = states.get(state, 0) + 1
            tx_total += tx
            rx_total += rx
            rows += 1
            if tx or rx:
                top.append({"state": state, "tx_queue_bytes": tx, "rx_queue_bytes": rx})
    top.sort(key=lambda x: x["tx_queue_bytes"] + x["rx_queue_bytes"], reverse=True)
    return {"available": bool(rows), "socket_count": rows, "states": states,
            "tx_queue_bytes": tx_total, "rx_queue_bytes": rx_total,
            "queued_socket_count": sum(1 for x in top if x["tx_queue_bytes"] or x["rx_queue_bytes"]),
            "top_queued": top[:10]}


def read_protocol_counters(proc: Path) -> dict[str, int]:
    result = {}
    for filename in ("snmp", "netstat"):
        lines = _read(proc / "net" / filename).splitlines()
        for index in range(0, len(lines) - 1, 2):
            keys, values = lines[index].split(), lines[index + 1].split()
            if not keys or not values or keys[0].rstrip(":") != values[0].rstrip(":"):
                continue
            protocol = keys[0].rstrip(":")
            for key, value in zip(keys[1:], values[1:]):
                result[f"{protocol}.{key}"] = _int(value)
    return result


def read_network_sysctls(proc: Path) -> dict[str, int]:
    paths = {
        "somaxconn": "net/core/somaxconn",
        "netdev_max_backlog": "net/core/netdev_max_backlog",
        "rmem_default": "net/core/rmem_default",
        "rmem_max": "net/core/rmem_max",
        "wmem_default": "net/core/wmem_default",
        "wmem_max": "net/core/wmem_max",
        "tcp_rmem": "net/ipv4/tcp_rmem",
        "tcp_wmem": "net/ipv4/tcp_wmem",
        "tcp_max_syn_backlog": "net/ipv4/tcp_max_syn_backlog",
        "tcp_max_orphans": "net/ipv4/tcp_max_orphans",
        "tcp_fin_timeout": "net/ipv4/tcp_fin_timeout",
        "tcp_keepalive_time": "net/ipv4/tcp_keepalive_time",
        "tcp_tw_reuse": "net/ipv4/tcp_tw_reuse",
        "tcp_syncookies": "net/ipv4/tcp_syncookies",
        "ip_local_port_range": "net/ipv4/ip_local_port_range",
        "ip_local_reserved_ports": "net/ipv4/ip_local_reserved_ports",
    }
    result = {}
    for key, relative in paths.items():
        raw = _read(proc / "sys" / relative).strip()
        if not raw:
            continue
        if "," in raw:
            result[key] = raw[:4096]
            continue
        nums = [_int(x) for x in raw.split()]
        if len(nums) == 1:
            result[key] = nums[0]
        else:
            result[key] = nums
    return result


def read_memory_extended(proc: Path, sys: Path) -> dict[str, Any]:
    meminfo = {}
    for line in _read(proc / "meminfo").splitlines():
        fields = line.split()
        if len(fields) >= 2:
            meminfo[fields[0].rstrip(":")] = _int(fields[1]) * (1024 if len(fields) > 2 and fields[2] == "kB" else 1)
    hugepages = {
        "total": meminfo.get("HugePages_Total", 0),
        "free": meminfo.get("HugePages_Free", 0),
        "reserved": meminfo.get("HugePages_Rsvd", 0),
        "surplus": meminfo.get("HugePages_Surp", 0),
        "size_kb": meminfo.get("Hugepagesize", 0) // 1024,
        "anonymous_hugepages_bytes": meminfo.get("AnonHugePages", 0),
        "shmem_hugepages_bytes": meminfo.get("ShmemHugePages", 0),
        "shmem_pmd_mapped_bytes": meminfo.get("ShmemPmdMapped", 0),
    }
    thp_root = sys / "kernel" / "mm" / "transparent_hugepage"
    thp = {
        "enabled": _read(thp_root / "enabled").strip(),
        "defrag": _read(thp_root / "defrag").strip(),
        "shmem_enabled": _read(thp_root / "shmem_enabled").strip(),
        "use_zero_page": _int(_read(thp_root / "use_zero_page"), -1),
        "khugepaged_defrag": _int(_read(thp_root / "khugepaged" / "defrag"), -1),
        "pages_to_scan": _int(_read(thp_root / "khugepaged" / "pages_to_scan"), -1),
        "scan_sleep_millisecs": _int(_read(thp_root / "khugepaged" / "scan_sleep_millisecs"), -1),
        "alloc_sleep_millisecs": _int(_read(thp_root / "khugepaged" / "alloc_sleep_millisecs"), -1),
    }
    ksm_root = sys / "kernel" / "mm" / "ksm"
    ksm = {key: _int(_read(ksm_root / filename), -1) for key, filename in (
        ("run", "run"), ("pages_shared", "pages_shared"), ("pages_sharing", "pages_sharing"),
        ("pages_unshared", "pages_unshared"), ("pages_volatile", "pages_volatile"),
        ("full_scans", "full_scans"), ("pages_to_scan", "pages_to_scan"),
        ("sleep_millisecs", "sleep_millisecs"),
    )}
    vm_settings = {}
    sysctl_paths = {
        "swappiness": "vm/swappiness",
        "dirty_ratio": "vm/dirty_ratio",
        "dirty_background_ratio": "vm/dirty_background_ratio",
        "dirty_bytes": "vm/dirty_bytes",
        "dirty_background_bytes": "vm/dirty_background_bytes",
        "dirty_expire_centisecs": "vm/dirty_expire_centisecs",
        "dirty_writeback_centisecs": "vm/dirty_writeback_centisecs",
        "vfs_cache_pressure": "vm/vfs_cache_pressure",
        "min_free_kbytes": "vm/min_free_kbytes",
        "overcommit_memory": "vm/overcommit_memory",
        "overcommit_ratio": "vm/overcommit_ratio",
        "admin_reserve_kbytes": "vm/admin_reserve_kbytes",
        "user_reserve_kbytes": "vm/user_reserve_kbytes",
        "watermark_scale_factor": "vm/watermark_scale_factor",
        "watermark_boost_factor": "vm/watermark_boost_factor",
        "zone_reclaim_mode": "vm/zone_reclaim_mode",
        "page-cluster": "vm/page-cluster",
    }
    for key, filename in sysctl_paths.items():
        raw = _read(proc / "sys" / filename).strip()
        if raw:
            vm_settings[key] = _int(raw, -1)
    numa = []
    node_root = sys / "devices" / "system" / "node"
    try:
        nodes = sorted((x for x in node_root.iterdir() if re.fullmatch(r"node\d+", x.name)),
                       key=lambda x: int(x.name[4:]))
    except OSError:
        nodes = []
    for node in nodes[:64]:
        raw = _read(node / "meminfo")
        values = {}
        for line in raw.splitlines():
            match = re.search(r"(Node \d+ )?(\w+):\s+(\d+)", line)
            if match:
                values[match.group(2)] = int(match.group(3)) * 1024
        numa.append({"node": node.name, "memory_bytes": values})
    slab = []
    slab_lines = _read(proc / "slabinfo").splitlines()[2:]
    for line in slab_lines:
        fields = line.split()
        if len(fields) < 7:
            continue
        active, total, size = _int(fields[1]), _int(fields[2]), _int(fields[3])
        slab.append({"name": fields[0], "active_objects": active, "total_objects": total,
                     "object_size_bytes": size, "active_bytes": active * size,
                     "total_bytes": total * size})
    slab.sort(key=lambda x: x["active_bytes"], reverse=True)
    buddy = []
    for line in _read(proc / "buddyinfo").splitlines():
        match = re.match(r"Node\s+(\d+),\s+zone\s+(\w+)\s+(.*)", line)
        if not match:
            continue
        counts = [_int(x) for x in match.group(3).split()]
        buddy.append({"node": int(match.group(1)), "zone": match.group(2),
                      "free_blocks_by_order": counts[:16],
                      "free_pages_by_order": [count * (1 << order) for order, count in enumerate(counts[:16])]})
    return {
        "hugepages": hugepages, "transparent_hugepage": thp, "ksm": ksm,
        "vm_settings": vm_settings, "numa_nodes": numa,
        "slab_top": slab[:24], "slab_total_active_bytes": sum(x["active_bytes"] for x in slab),
        "buddyinfo": buddy[:128],
        "dirty_writeback_bytes": meminfo.get("Dirty", 0) + meminfo.get("Writeback", 0),
        "writeback_bytes": meminfo.get("Writeback", 0),
        "dirty_bytes": meminfo.get("Dirty", 0),
        "unevictable_bytes": meminfo.get("Unevictable", 0),
        "mlocked_bytes": meminfo.get("Mlocked", 0),
        "sreclaimable_bytes": meminfo.get("SReclaimable", 0),
        "sunreclaim_bytes": meminfo.get("SUnreclaim", 0),
        "kernel_stack_bytes": meminfo.get("KernelStack", 0),
        "page_tables_bytes": meminfo.get("PageTables", 0),
        "vmalloc_used_bytes": meminfo.get("VmallocUsed", 0),
        "commit_limit_bytes": meminfo.get("CommitLimit", 0),
        "committed_as_bytes": meminfo.get("Committed_AS", 0),
        "hardware_corrupted_bytes": meminfo.get("HardwareCorrupted", 0),
    }


def read_block_metadata(sys: Path, device_names: list[str]) -> dict[str, dict[str, Any]]:
    root = sys / "class" / "block"
    result = {}
    for name in device_names[:256]:
        base = root / name
        if not base.exists():
            continue
        queue = base / "queue"
        dev = _read(base / "dev").strip()
        scheduler = _read(queue / "scheduler").strip()
        result[name] = {
            "device_number": dev or None,
            "size_sectors": _int(_read(base / "size")),
            "rotational": bool(_int(_read(queue / "rotational"))) if (queue / "rotational").exists() else None,
            "scheduler": scheduler or None,
            "nr_requests": _int(_read(queue / "nr_requests"), -1),
            "read_ahead_kb": _int(_read(queue / "read_ahead_kb"), -1),
            "logical_block_size": _int(_read(queue / "logical_block_size"), -1),
            "physical_block_size": _int(_read(queue / "physical_block_size"), -1),
            "minimum_io_size": _int(_read(queue / "minimum_io_size"), -1),
            "optimal_io_size": _int(_read(queue / "optimal_io_size"), -1),
            "write_cache": _read(queue / "write_cache").strip() or None,
            "model": _read(base / "device" / "model").strip() or None,
            "vendor": _read(base / "device" / "vendor").strip() or None,
            "removable": bool(_int(_read(base / "removable"))) if (base / "removable").exists() else None,
            "ro": bool(_int(_read(base / "ro"))) if (base / "ro").exists() else None,
        }
    return result


def read_mount_options(proc: Path) -> list[dict[str, Any]]:
    result = []
    for line in _read(proc / "mounts").splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        options = set(fields[3].split(","))
        result.append({
            "device": fields[0], "mount": fields[1].replace("\\040", " "),
            "filesystem": fields[2], "options": sorted(options),
            "read_only": "ro" in options, "noexec": "noexec" in options,
            "nosuid": "nosuid" in options, "nodev": "nodev" in options,
            "relatime": "relatime" in options, "lazytime": "lazytime" in options,
        })
    return result[:256]


def read_system_limits(proc: Path) -> dict[str, Any]:
    values = {
        "pid_max": "sys/kernel/pid_max",
        "threads_max": "sys/kernel/threads-max",
        "file_max": "sys/fs/file-max",
        "file_nr": "sys/fs/file-nr",
        "max_map_count": "sys/vm/max_map_count",
        "aio_max_nr": "sys/fs/aio-max-nr",
        "aio_nr": "sys/fs/aio-nr",
        "msgmax": "sys/kernel/msgmax",
        "msgmnb": "sys/kernel/msgmnb",
        "msgmni": "sys/kernel/msgmni",
        "shmmax": "sys/kernel/shmmax",
        "shmall": "sys/kernel/shmall",
        "sem": "sys/kernel/sem",
        "rp_filter": "sys/net/ipv4/conf/all/rp_filter",
        "tcp_congestion_control": "sys/net/ipv4/tcp_congestion_control",
        "default_qdisc": "sys/net/core/default_qdisc",
        "somaxconn": "sys/net/core/somaxconn",
        "panic": "sys/kernel/panic",
        "panic_on_oops": "sys/kernel/panic_on_oops",
        "core_pattern": "sys/kernel/core_pattern",
    }
    result = {}
    for key, relative in values.items():
        raw = _read(proc / relative).strip()
        if not raw:
            continue
        numbers = [_int(x, -1) for x in raw.split()]
        result[key] = numbers[0] if len(numbers) == 1 else (numbers if all(x >= 0 for x in numbers) else raw[:256])
    return result


def read_cgroup_extended(cgroup: dict[str, Any], proc: Path, sys: Path) -> dict[str, Any]:
    """Collect selected pids and memory controller limits using current cgroup path."""
    result = {}
    version = cgroup.get("version")
    path = cgroup.get("path")
    if version == 2 and path:
        from pathlib import PurePosixPath
        relative = PurePosixPath(str(path))
        if not relative.is_absolute() or ".." in relative.parts:
            return result
        root = (sys / "fs" / "cgroup").resolve()
        target = root.joinpath(*relative.parts[1:])
        try:
            target.resolve().relative_to(root)
        except (OSError, ValueError):
            return result
        for key, filename in (("memory_high", "memory.high"), ("memory_low", "memory.low"),
                              ("memory_min", "memory.min"), ("memory_swap_current", "memory.swap.current"),
                              ("memory_swap_max", "memory.swap.max"), ("pids_current", "pids.current"),
                              ("pids_max", "pids.max"), ("io_weight", "io.weight"),
                              ("cpuset_cpus", "cpuset.cpus.effective"),
                              ("cpuset_mems", "cpuset.mems.effective")):
            raw = _read(root / filename).strip()
            if not raw:
                continue
            result[key] = _int(raw, -1) if raw.isdigit() else raw[:1024]
    return result


def collect_extended(proc: Path, sys: Path, cpu: dict[str, Any], net: dict[str, Any],
                     disk: dict[str, Any], cgroup: dict[str, Any]) -> dict[str, Any]:
    topology = read_cpu_topology(sys)
    interrupts = read_interrupts(proc)
    softirqs = read_softirqs(proc)
    softnet = read_softnet_stat(proc)
    sockets = read_sockstat(proc)
    tcp = read_tcp_queues(proc)
    protocols = read_protocol_counters(proc)
    network_sysctls = read_network_sysctls(proc)
    memory = read_memory_extended(proc, sys)
    device_names = list(disk.get("devices", {}))
    block = read_block_metadata(sys, device_names)
    mounts = read_mount_options(proc)
    limits = read_system_limits(proc)
    cgroup_more = read_cgroup_extended(cgroup, proc, sys)
    loadavg = read_loadavg(proc)
    return {
        "cpu": {
            "topology": topology, "interrupts": interrupts,
            "softirqs": softirqs,
            "irq_total": interrupts.get("total", 0),
            "softirq_total": softirqs.get("total", 0),
            "interrupt_skew": _skew(interrupts.get("per_cpu", {})),
            "softirq_skew": _skew(softirqs.get("per_cpu", {})),
        },
        "network": {
            "softnet": softnet, "socket_memory": sockets,
            "tcp_queues": tcp, "protocol_counters": protocols,
            "sysctls": network_sysctls,
        },
        "memory": memory,
        "storage": {"devices": block, "mounts": mounts},
        "system": {"limits": limits, "loadavg": loadavg},
        "cgroups": cgroup_more,
    }


def _skew(counts: dict[str, int]) -> dict[str, Any]:
    values = [_int(x) for x in counts.values()]
    if len(values) < 2 or sum(values) <= 0:
        return {"available": False, "max_min_ratio": None, "spread": 0}
    minimum, maximum = min(values), max(values)
    return {"available": True,
            "max_min_ratio": round(maximum / minimum, 2) if minimum else None,
            "spread": maximum - minimum}
