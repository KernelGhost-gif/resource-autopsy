"""Low-dependency Linux telemetry collectors backed by procfs and sysfs."""
from __future__ import annotations

import os
import platform
import re
import shutil
import socket
import time
from pathlib import Path
from typing import Any, Iterable

from .extended import collect_extended
from .process_details import enrich_process_fd_details

SCHEMA_VERSION = 1


def _read(path: Path, default: str = "") -> str:
    try:
        return path.read_text(errors="replace")
    except (OSError, PermissionError):
        return default


def _int(value: str, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_psi(text: str) -> dict[str, dict[str, float | int]]:
    """Parse Linux PSI files; missing files are represented by an empty mapping."""
    result: dict[str, dict[str, float | int]] = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        values: dict[str, float | int] = {}
        for item in parts[1:]:
            if "=" not in item:
                continue
            key, raw = item.split("=", 1)
            try:
                values[key] = float(raw) if key.startswith("avg") else int(raw)
            except ValueError:
                continue
        result[parts[0]] = values
    return result


def read_cpu_stat(proc: Path) -> dict[str, Any]:
    aggregate: dict[str, int] = {}
    cores: dict[str, dict[str, int]] = {}
    ctxt = processes = running = blocked = 0
    for line in _read(proc / "stat").splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "cpu" or re.fullmatch(r"cpu\d+", fields[0]):
            values = [_int(v) for v in fields[1:]]
            row = {"user": values[0] if len(values) > 0 else 0,
                   "nice": values[1] if len(values) > 1 else 0,
                   "system": values[2] if len(values) > 2 else 0,
                   "idle": values[3] if len(values) > 3 else 0,
                   "iowait": values[4] if len(values) > 4 else 0,
                   "irq": values[5] if len(values) > 5 else 0,
                   "softirq": values[6] if len(values) > 6 else 0,
                   "steal": values[7] if len(values) > 7 else 0,
                   "guest": values[8] if len(values) > 8 else 0,
                   "guest_nice": values[9] if len(values) > 9 else 0}
            if fields[0] == "cpu":
                aggregate = row
            else:
                cores[fields[0]] = row
        elif fields[0] == "ctxt" and len(fields) > 1:
            ctxt = _int(fields[1])
        elif fields[0] == "processes" and len(fields) > 1:
            processes = _int(fields[1])
        elif fields[0] == "procs_running" and len(fields) > 1:
            running = _int(fields[1])
        elif fields[0] == "procs_blocked" and len(fields) > 1:
            blocked = _int(fields[1])
    load = _read(proc / "loadavg").split()
    return {"counters": aggregate, "cores_counters": cores,
            "context_switches": ctxt, "forks": processes,
            "run_queue": _int(load[3].split("/")[0]) if len(load) > 3 else running,
            "runnable_processes": running, "blocked_processes": blocked,
            "load_average": [float(x) for x in load[:3]] if len(load) >= 3 else []}


def _cpu_rate(before: dict[str, Any], after: dict[str, Any], elapsed: float) -> dict[str, Any]:
    def deltas(a: dict[str, int], b: dict[str, int]) -> dict[str, int]:
        # guest and guest_nice are already included in user/nice in /proc/stat.
        keys = (set(a) | set(b)) - {"guest", "guest_nice"}
        return {k: max(0, b.get(k, 0) - a.get(k, 0)) for k in keys}

    def calculate(a: dict[str, int], b: dict[str, int]) -> float | None:
        delta = deltas(a, b)
        total = sum(delta.values())
        idle = delta.get("idle", 0) + delta.get("iowait", 0)
        return round(100.0 * (total - idle) / total, 2) if total > 0 else None

    aggregate_delta = deltas(before.get("counters", {}), after.get("counters", {}))
    total_ticks = sum(aggregate_delta.values())
    def share(keys: tuple[str, ...]) -> float | None:
        return round(100.0 * sum(aggregate_delta.get(key, 0) for key in keys) / total_ticks, 2) if total_ticks else None
    cores = {}
    old = before.get("cores_counters", {})
    new = after.get("cores_counters", {})
    for name in sorted(set(old) & set(new)):
        cores[name] = calculate(old[name], new[name])
    ctxt_delta = max(0, after.get("context_switches", 0) - before.get("context_switches", 0))
    return {"utilization_percent": calculate(before.get("counters", {}), after.get("counters", {})),
            "user_percent": share(("user", "nice")),
            "system_percent": share(("system", "irq", "softirq")),
            "iowait_percent": share(("iowait",)),
            "steal_percent": share(("steal",)),
            "per_core_percent": cores,
            "context_switches_per_second": round(ctxt_delta / max(elapsed, 0.001), 2),
            "forks_per_second": round(max(0, after.get("forks", 0) - before.get("forks", 0)) / max(elapsed, 0.001), 2),
            "run_queue": after.get("run_queue", 0),
            "runnable_processes": after.get("runnable_processes", 0),
            "blocked_processes": after.get("blocked_processes", 0),
            "load_average": after.get("load_average", [])}


def read_meminfo(proc: Path) -> dict[str, int]:
    result = {}
    for line in _read(proc / "meminfo").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            result[parts[0].rstrip(":")] = _int(parts[1]) * (1024 if len(parts) > 2 and parts[2] == "kB" else 1)
    total = result.get("MemTotal", 0)
    available = result.get("MemAvailable", result.get("MemFree", 0))
    result["used_bytes"] = max(0, total - available)
    result["used_percent"] = round(100 * result["used_bytes"] / total, 2) if total else 0.0
    return result

def read_vmstat(proc: Path) -> dict[str, int]:
    result = {}
    for line in _read(proc / "vmstat").splitlines():
        parts = line.split()
        if len(parts) == 2:
            result[parts[0]] = _int(parts[1])
    return result


def read_netdev(proc: Path) -> dict[str, dict[str, int]]:
    result = {}
    lines = _read(proc / "net/dev").splitlines()[2:]
    for line in lines:
        if ":" not in line:
            continue
        name, values = line.split(":", 1)
        fields = values.split()
        if len(fields) >= 16:
            result[name.strip()] = {"rx_bytes": _int(fields[0]), "rx_packets": _int(fields[1]),
                                    "rx_errors": _int(fields[2]), "rx_drops": _int(fields[3]),
                                    "tx_bytes": _int(fields[8]), "tx_packets": _int(fields[9]),
                                    "tx_errors": _int(fields[10]), "tx_drops": _int(fields[11])}
    return result


def read_network_metadata(sys: Path) -> dict[str, dict[str, Any]]:
    """Read interface link properties from sysfs without collecting MAC addresses."""
    result: dict[str, dict[str, Any]] = {}
    try:
        entries = list((sys / "class" / "net").iterdir())
    except OSError:
        return result
    for entry in entries:
        speed = _int(_read(entry / "speed", "-1"), -1)
        driver = ""
        driver_link = entry / "device" / "driver"
        try:
            if driver_link.is_symlink():
                driver = os.readlink(driver_link).rstrip("/").split("/")[-1]
        except OSError:
            pass
        result[entry.name] = {
            "speed_mbps": speed if speed >= 0 else None,
            "duplex": _read(entry / "duplex").strip() or None,
            "operstate": _read(entry / "operstate").strip() or "unknown",
            "mtu": _int(_read(entry / "mtu")) or None,
            "driver": driver or None,
        }
    return result


def read_platform_telemetry(sys: Path) -> dict[str, Any]:
    """Read optional cpufreq and thermal-zone properties from sysfs."""
    frequencies = []
    cpu_root = sys / "devices" / "system" / "cpu"
    try:
        cpu_entries = sorted((x for x in cpu_root.iterdir()
                              if re.fullmatch(r"cpu\d+", x.name)),
                             key=lambda x: int(x.name[3:]))
    except OSError:
        cpu_entries = []
    for cpu in cpu_entries:
        path = cpu / "cpufreq"
        current = _int(_read(path / "scaling_cur_freq") or _read(path / "cpuinfo_cur_freq"))
        minimum = _int(_read(path / "scaling_min_freq"))
        maximum = _int(_read(path / "scaling_max_freq"))
        governor = _read(path / "scaling_governor").strip()
        if current or minimum or maximum or governor:
            frequencies.append({
                "cpu": cpu.name,
                "current_mhz": round(current / 1000, 2) if current else None,
                "min_mhz": round(minimum / 1000, 2) if minimum else None,
                "max_mhz": round(maximum / 1000, 2) if maximum else None,
                "governor": governor or None,
            })
    current_values = [x["current_mhz"] for x in frequencies if x["current_mhz"] is not None]
    frequency = {
        "available": bool(frequencies), "cpus": frequencies[:256],
        "average_current_mhz": round(sum(current_values) / len(current_values), 2) if current_values else None,
        "minimum_current_mhz": min(current_values) if current_values else None,
        "maximum_current_mhz": max(current_values) if current_values else None,
    }

    zones = []
    thermal_root = sys / "class" / "thermal"
    try:
        thermal_entries = sorted(thermal_root.glob("thermal_zone*"))
    except OSError:
        thermal_entries = []
    for zone in thermal_entries[:128]:
        try:
            temp_millic = int(_read(zone / "temp").strip())
        except ValueError:
            continue
        trip_points = []
        for trip in zone.glob("trip_point_*_temp"):
            try:
                trip_millic = int(_read(trip).strip())
            except ValueError:
                continue
            type_path = trip.with_name(trip.name[:-4] + "type")
            trip_points.append({"type": _read(type_path).strip() or "unknown",
                                "celsius": round(trip_millic / 1000, 2)})
        zones.append({"zone": zone.name,
                      "type": _read(zone / "type").strip() or "unknown",
                      "celsius": round(temp_millic / 1000, 2),
                      "trip_points": trip_points})
    temperatures = [x["celsius"] for x in zones]
    return {
        "cpu_frequency": frequency,
        "thermal": {"available": bool(zones), "zones": zones,
                    "maximum_celsius": max(temperatures) if temperatures else None},
    }


def read_diskstats(proc: Path) -> dict[str, dict[str, int]]:
    result = {}
    for line in _read(proc / "diskstats").splitlines():
        f = line.split()
        if len(f) < 14:
            continue
        name = f[2]
        # Ignore partitions; retain whole disks and device-mapper/loop devices.
        is_partition = (bool(re.fullmatch(r"(?:sd|vd|xvd)[a-z]+\d+", name)) or
                        bool(re.fullmatch(r"(?:nvme\d+n\d+p|mmcblk\d+p)\d+", name)))
        if is_partition:
            continue
        row = {"reads_completed": _int(f[3]), "reads_merged": _int(f[4]),
               "sectors_read": _int(f[5]), "read_ms": _int(f[6]),
               "writes_completed": _int(f[7]), "writes_merged": _int(f[8]),
               "sectors_written": _int(f[9]), "write_ms": _int(f[10]),
               "io_in_progress": _int(f[11]), "io_ms": _int(f[12]),
               "weighted_io_ms": _int(f[13])}
        if len(f) >= 18:
            row.update({"discards_completed": _int(f[14]), "discards_merged": _int(f[15]),
                        "sectors_discarded": _int(f[16]), "discard_ms": _int(f[17])})
        if len(f) >= 20:
            row.update({"flushes_completed": _int(f[18]), "flush_ms": _int(f[19])})
        result[name] = row
    return result


def _parse_proc_stat(pid: int, proc: Path, details: bool = True) -> dict[str, Any] | None:
    base = proc / str(pid)
    raw = _read(base / "stat")
    close = raw.rfind(")")
    if close < 0:
        return None
    fields = raw[close + 2:].split()
    if len(fields) < 22:
        return None
    status = {}
    if details:
        for line in _read(base / "status").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                status[key] = value.strip()
    sched = _read(base / "schedstat").split() if details else []
    sched_runtime_ns = _int(sched[0]) if len(sched) > 0 else 0
    sched_wait_ns = _int(sched[1]) if len(sched) > 1 else 0
    sched_timeslices = _int(sched[2]) if len(sched) > 2 else 0
    io = {}
    for line in _read(base / "io").splitlines():
        parts = line.split(":", 1)
        if len(parts) == 2:
            io[parts[0]] = _int(parts[1].strip())
    try:
        rss_pages = int(fields[21])
    except (IndexError, ValueError):
        rss_pages = 0
    name = raw[raw.find("(") + 1:close]
    return {"pid": pid, "name": name[:256], "state": fields[0],
            "utime_ticks": _int(fields[11]), "stime_ticks": _int(fields[12]),
            "starttime_ticks": _int(fields[19]), "rss_bytes": max(0, rss_pages) * os.sysconf("SC_PAGE_SIZE"),
            "vms_bytes": _parse_kb(status.get("VmSize", "")) if details else 0,
            "threads": _int(status.get("Threads", "0")) if details else 0,
            "voluntary_ctxt_switches": _int(status.get("voluntary_ctxt_switches", "0")) if details else 0,
            "nonvoluntary_ctxt_switches": _int(status.get("nonvoluntary_ctxt_switches", "0")) if details else 0,
            "schedstat_runtime_ns": sched_runtime_ns if details else 0,
            "schedstat_wait_ns": sched_wait_ns if details else 0,
            "schedstat_timeslices": sched_timeslices if details else 0,
            "read_bytes": io.get("read_bytes", 0), "write_bytes": io.get("write_bytes", 0),
            "cmdline": (_read(base / "cmdline").replace("\0", " ").strip()[:512] or name[:256]) if details else name[:256]}


def _parse_kb(raw: str) -> int:
    parts = raw.split()
    return _int(parts[0]) * (1024 if len(parts) > 1 and parts[1] == "kB" else 1) if parts else 0


def read_process_counters(proc: Path, max_processes: int = 20000) -> tuple[list[dict[str, Any]], int, bool]:
    """Read lightweight stat+I/O counters, with a hard cap on retained process records."""
    max_processes = max(1, min(int(max_processes), 100000))
    rows = []
    seen = 0
    truncated = False
    try:
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            seen += 1
            if len(rows) >= max_processes:
                truncated = True
                break
            row = _parse_proc_stat(int(entry.name), proc, details=False)
            if row:
                rows.append(row)
    except OSError:
        pass
    return rows, seen, truncated


def read_processes(proc: Path, limit: int = 200, max_scan: int = 20000) -> list[dict[str, Any]]:
    """Read detailed process records with independent output and scan bounds."""
    limit = max(1, min(int(limit), 10000))
    max_scan = max(1, min(int(max_scan), 100000))
    rows = []
    scanned = 0
    try:
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            scanned += 1
            if scanned > max_scan:
                break
            row = _parse_proc_stat(int(entry.name), proc)
            if row:
                rows.append(row)
    except OSError:
        pass
    rows.sort(key=lambda r: (r["rss_bytes"], r["utime_ticks"]), reverse=True)
    return rows[:limit]


def _process_rates(before: list[dict[str, Any]], after: list[dict[str, Any]], elapsed: float) -> list[dict[str, Any]]:
    old = {(p["pid"], p["starttime_ticks"]): p for p in before}
    hz = os.sysconf("SC_CLK_TCK")
    output = []
    for p in after:
        prev = old.get((p["pid"], p["starttime_ticks"]))
        row = dict(p)
        row["cpu_percent"] = round(100 * max(0, p["utime_ticks"] + p["stime_ticks"] - (prev["utime_ticks"] + prev["stime_ticks"]) if prev else 0) / hz / max(elapsed, 0.001), 2)
        if prev:
            row["read_bytes_per_second"] = round(max(0, p["read_bytes"] - prev["read_bytes"]) / max(elapsed, 0.001), 1)
            row["write_bytes_per_second"] = round(max(0, p["write_bytes"] - prev["write_bytes"]) / max(elapsed, 0.001), 1)
        else:
            row["read_bytes_per_second"] = 0.0
            row["write_bytes_per_second"] = 0.0
        output.append(row)
    output.sort(key=lambda r: (r["cpu_percent"], r["rss_bytes"]), reverse=True)
    return output


def _select_processes(process_rates: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """Retain leaders across CPU, storage I/O and resident memory within a hard bound."""
    retained = max(1, min(int(limit), 10000))
    rankings = (
        sorted(process_rates, key=lambda p: _number_for_selection(p.get("cpu_percent")), reverse=True),
        sorted(process_rates, key=lambda p: (
            _number_for_selection(p.get("read_bytes_per_second")) +
            _number_for_selection(p.get("write_bytes_per_second"))
        ), reverse=True),
        sorted(process_rates, key=lambda p: _number_for_selection(p.get("rss_bytes")), reverse=True),
    )
    selected: dict[tuple[int, int], dict[str, Any]] = {}
    positions = [0, 0, 0]
    while len(selected) < retained:
        added = False
        for index, ranking in enumerate(rankings):
            while positions[index] < len(ranking):
                row = ranking[positions[index]]
                positions[index] += 1
                identity = (int(row.get("pid", -1)), int(row.get("starttime_ticks", -1)))
                if identity in selected:
                    continue
                selected[identity] = row
                added = True
                break
            if len(selected) >= retained:
                break
        if not added:
            break
    return list(selected.values())


def _number_for_selection(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return number if number > 0 else 0.0


def read_process_socket_owners(proc: Path, processes: list[dict[str, Any]]) -> dict[str, Any]:
    """Map visible socket inodes to selected PIDs; this is ownership, not byte accounting."""
    inode_protocol: dict[str, str] = {}
    for filename, protocol in (("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")):
        for line in _read(proc / "net" / filename).splitlines()[1:]:
            fields = line.split()
            if len(fields) > 9 and fields[9].isdigit():
                inode_protocol[fields[9]] = protocol
    owners = []
    inaccessible = 0
    for process in processes:
        pid = int(process.get("pid", -1))
        fd_dir = proc / str(pid) / "fd"
        counts = {"tcp": 0, "udp": 0, "other": 0}
        visible = True
        try:
            for fd in fd_dir.iterdir():
                try:
                    target = os.readlink(fd)
                except OSError:
                    continue
                match = re.fullmatch(r"socket:\[(\d+)\]", target)
                if match:
                    protocol = inode_protocol.get(match.group(1), "other")
                    counts[protocol] += 1
        except OSError:
            visible = False
            inaccessible += 1
        if visible:
            process["network_sockets"] = counts
            owners.append({"pid": pid, "name": process.get("name", ""), **counts,
                           "total": sum(counts.values())})
    return {"enabled": True, "method": "procfs socket inode to /proc/PID/fd ownership mapping",
            "traffic_bytes_available": False, "visible_processes": len(owners),
            "inaccessible_processes": inaccessible, "owners": owners}


def _parse_snmp(proc: Path) -> dict[str, int]:
    result = {}
    for filename, key_prefix in (("snmp", ""), ("netstat", "")):
        lines = _read(proc / "net" / filename).splitlines()
        for i in range(0, len(lines) - 1, 2):
            keys, vals = lines[i].split(), lines[i + 1].split()
            if keys and vals and keys[0].rstrip(":") == vals[0].rstrip(":"):
                for key, value in zip(keys[1:], vals[1:]):
                    result[key_prefix + keys[0].rstrip(":") + "." + key] = _int(value)
    return result


def _tcp_states(proc: Path) -> dict[str, int]:
    states: dict[str, int] = {}
    labels = {"01": "established", "02": "syn_sent", "03": "syn_recv", "04": "fin_wait1",
              "05": "fin_wait2", "06": "time_wait", "07": "closed", "08": "close_wait",
              "09": "last_ack", "0A": "listen", "0B": "closing"}
    for name in ("tcp", "tcp6"):
        for line in _read(proc / "net" / name).splitlines()[1:]:
            f = line.split()
            if len(f) > 3:
                state = labels.get(f[3].upper(), "unknown")
                states[state] = states.get(state, 0) + 1
    return states


def _mount_unescape(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)


def _cgroup_mounts(proc: Path) -> list[dict[str, Any]]:
    """Discover cgroup mountpoints and the subtree represented by each mount."""
    known = {"cpu", "cpuacct", "memory", "blkio", "cpuset", "devices", "freezer",
             "pids", "net_cls", "net_prio", "hugetlb", "perf_event", "rdma"}
    mounts: list[dict[str, Any]] = []
    for line in _read(proc / "self" / "mountinfo").splitlines():
        fields = line.split()
        try:
            sep = fields.index("-")
            fs_type = fields[sep + 1]
            if fs_type not in ("cgroup", "cgroup2"):
                continue
            options = set(fields[5].split(",")) | set(fields[sep + 3].split(","))
            controllers = options & known
            mounts.append({"version": 2 if fs_type == "cgroup2" else 1,
                           "root": _mount_unescape(fields[3]),
                           "mountpoint": _mount_unescape(fields[4]),
                           "controllers": controllers})
        except (ValueError, IndexError):
            continue
    if mounts:
        return mounts
    # Older/minimal proc fixtures may expose only /proc/mounts.
    for line in _read(proc / "mounts").splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[2] not in ("cgroup", "cgroup2"):
            continue
        options = set(fields[3].split(","))
        mounts.append({"version": 2 if fields[2] == "cgroup2" else 1,
                       "root": "/", "mountpoint": _mount_unescape(fields[1]),
                       "controllers": options & known})
    return mounts


def _cgroup_target(mount: dict[str, Any], cgroup_path: str) -> Path | None:
    from pathlib import PurePosixPath
    cg = PurePosixPath(cgroup_path)
    root = PurePosixPath(mount.get("root", "/"))
    if not cg.is_absolute() or ".." in cg.parts or ".." in root.parts:
        return None
    # In a cgroup namespace, /proc/self/cgroup commonly reports "/" while
    # mountinfo.root points at the host subtree that is mounted as the namespace root.
    if str(cg) == "/":
        relative = PurePosixPath(".")
    elif str(root) == "/":
        relative = cg.relative_to("/")
    elif cg == root:
        relative = PurePosixPath(".")
    elif root in cg.parents:
        relative = cg.relative_to(root)
    else:
        return None
    target = Path(mount["mountpoint"])
    if str(relative) != ".":
        target = target.joinpath(*relative.parts)
    return target


def _key_values(text: str) -> dict[str, int]:
    result = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            result[parts[0]] = _int(parts[1])
    return result


def _cgroups(proc: Path, sys: Path) -> dict[str, Any]:
    lines = _read(proc / "self" / "cgroup").splitlines()
    entries = []
    unified_path = None
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        if parts[1] == "":
            unified_path = parts[2]
        else:
            entries.append({"controllers": set(parts[1].split(",")), "path": parts[2]})
    if unified_path is not None:
        result: dict[str, Any] = {"version": 2, "path": unified_path}
        mounts = [m for m in _cgroup_mounts(proc) if m["version"] == 2]
        mount = mounts[0] if mounts else {"root": "/", "mountpoint": str(sys / "fs" / "cgroup")}
        target = _cgroup_target(mount, unified_path)
        if target is not None:
            for key, filename in (("memory_current", "memory.current"), ("memory_max", "memory.max"),
                                  ("memory_peak", "memory.peak"), ("memory_events", "memory.events"),
                                  ("cpu_stat", "cpu.stat"), ("cpu_max", "cpu.max"),
                                  ("io_stat", "io.stat")):
                raw = _read(target / filename).strip()
                if not raw:
                    continue
                if key in ("memory_current", "memory_peak"):
                    result[key] = _int(raw)
                elif key == "memory_max":
                    result[key] = None if raw == "max" else _int(raw)
                elif key in ("memory_events", "cpu_stat"):
                    result[key] = _key_values(raw)
                elif key == "cpu_max":
                    result[key] = raw
                elif key == "io_stat":
                    result[key] = raw.splitlines()[:64]
                    devices = []
                    for line in raw.splitlines()[:64]:
                        fields = line.split()
                        if not fields or not re.fullmatch(r"\d+:\d+", fields[0]):
                            continue
                        major, minor = fields[0].split(":", 1)
                        counters = {}
                        for item in fields[1:]:
                            if "=" in item:
                                counter, value = item.split("=", 1)
                                if counter in {"rbytes", "wbytes", "rios", "wios", "dbytes", "dios"}:
                                    counters[counter] = _int(value)
                        devices.append({"device": fields[0], "major": _int(major),
                                        "minor": _int(minor), **counters})
                    result["io_devices"] = devices
                else:
                    result[key] = raw.splitlines()[:64]
        return result

    result = {"version": 1 if entries else None, "controllers": {}}
    mounts = [m for m in _cgroup_mounts(proc) if m["version"] == 1]
    if not entries or not mounts:
        return result

    def find_controller(controller: str) -> tuple[dict[str, Any], str] | None:
        for entry in entries:
            if controller not in entry["controllers"]:
                continue
            for mount in mounts:
                if controller in mount["controllers"]:
                    return mount, entry["path"]
        return None

    memory_match = find_controller("memory")
    if memory_match:
        mount, path = memory_match
        target = _cgroup_target(mount, path)
        if target is not None:
            memory: dict[str, Any] = {"path": path}
            usage = _read(target / "memory.usage_in_bytes").strip()
            limit = _read(target / "memory.limit_in_bytes").strip()
            peak = _read(target / "memory.max_usage_in_bytes").strip()
            failcnt = _read(target / "memory.failcnt").strip()
            if usage:
                memory["memory_current"] = _int(usage)
            if limit:
                parsed_limit = _int(limit)
                # Kernel reports a very large sentinel for an unlimited v1 limit.
                memory["memory_max"] = None if parsed_limit >= (1 << 60) else parsed_limit
            if peak:
                memory["memory_peak"] = _int(peak)
            events = {}
            if failcnt:
                events["failcnt"] = _int(failcnt)
            oom = _key_values(_read(target / "memory.oom_control"))
            if "oom_kill" in oom:
                events["oom_kill"] = oom["oom_kill"]
            memory["memory_events"] = events
            memory["memory_stat"] = _key_values(_read(target / "memory.stat"))
            result["controllers"]["memory"] = memory
            result.update({k: v for k, v in memory.items() if k.startswith("memory_")})

    cpu_match = find_controller("cpu")
    if cpu_match:
        mount, path = cpu_match
        target = _cgroup_target(mount, path)
        if target is not None:
            cpu_stat = _key_values(_read(target / "cpu.stat"))
            quota = _read(target / "cpu.cfs_quota_us").strip()
            period = _read(target / "cpu.cfs_period_us").strip()
            if cpu_stat:
                result["cpu_stat"] = cpu_stat
            if quota and period:
                q, p = _int(quota, -1), _int(period)
                result["cpu_max"] = "max " + str(p) if q < 0 else f"{q} {p}"
            result["controllers"]["cpu"] = {"path": path, "cpu_stat": cpu_stat,
                "cpu_quota_us": _int(quota, -1), "cpu_period_us": _int(period)}

    cpuacct_match = find_controller("cpuacct")
    if cpuacct_match:
        mount, path = cpuacct_match
        target = _cgroup_target(mount, path)
        if target is not None:
            result["controllers"]["cpuacct"] = {"path": path,
                "usage_ns": _int(_read(target / "cpuacct.usage").strip()),
                "stat": _key_values(_read(target / "cpuacct.stat"))}

    blkio_match = find_controller("blkio")
    if blkio_match:
        mount, path = blkio_match
        target = _cgroup_target(mount, path)
        if target is not None:
            raw = _read(target / "blkio.throttle.io_service_bytes") or _read(target / "blkio.io_service_bytes")
            result["controllers"]["blkio"] = {"path": path, "io_service_bytes": raw.splitlines()[:128]}
    return result

def _filesystems(proc: Path = Path("/proc")) -> list[dict[str, Any]]:
    result = []
    seen = set()
    for line in _read(proc / "mounts").splitlines():
        f = line.split()
        if len(f) < 3 or f[2] in {"proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "overlay", "squashfs", "tracefs", "securityfs"}:
            continue
        mount = f[1].replace("\\040", " ")
        if mount in seen:
            continue
        seen.add(mount)
        try:
            usage = os.statvfs(mount)
            block_size = usage.f_frsize or usage.f_bsize
            total_bytes = usage.f_blocks * block_size
            free_bytes = usage.f_bfree * block_size
            available_bytes = usage.f_bavail * block_size
            used_bytes = max(0, total_bytes - free_bytes)
            inode_total = usage.f_files
            inode_free = usage.f_ffree
            result.append({
                "mount": mount, "device": f[0], "filesystem": f[2],
                "total_bytes": total_bytes, "used_bytes": used_bytes,
                "free_bytes": free_bytes, "available_bytes": available_bytes,
                "used_percent": round(100 * used_bytes / total_bytes, 2) if total_bytes else 0.0,
                "inode_total": inode_total, "inode_free": inode_free,
                "inode_available": usage.f_favail,
                "inode_used_percent": round(100 * max(0, inode_total - inode_free) / inode_total, 2) if inode_total else None,
            })
        except OSError:
            continue
        if len(result) >= 48:
            break
    return result


def _delta_map(before: dict[str, Any], after: dict[str, Any], elapsed: float, unit: int = 1) -> dict[str, Any]:
    result = {}
    for name in set(before) | set(after):
        a, b = before.get(name, {}), after.get(name, {})
        rx = max(0, b.get("rx_bytes", 0) - a.get("rx_bytes", 0))
        tx = max(0, b.get("tx_bytes", 0) - a.get("tx_bytes", 0))
        result[name] = {"rx_bytes_per_second": round(rx / max(elapsed, .001), 1),
                        "tx_bytes_per_second": round(tx / max(elapsed, .001), 1),
                        "rx_errors_delta": max(0, b.get("rx_errors", 0) - a.get("rx_errors", 0)),
                        "tx_errors_delta": max(0, b.get("tx_errors", 0) - a.get("tx_errors", 0)),
                        "rx_drops_delta": max(0, b.get("rx_drops", 0) - a.get("rx_drops", 0)),
                        "tx_drops_delta": max(0, b.get("tx_drops", 0) - a.get("tx_drops", 0))}
    return result


def _disk_rates(before: dict[str, Any], after: dict[str, Any], elapsed: float) -> dict[str, Any]:
    result = {}
    for name in set(before) | set(after):
        a, b = before.get(name, {}), after.get(name, {})
        rd = max(0, b.get("sectors_read", 0) - a.get("sectors_read", 0)) * 512
        wd = max(0, b.get("sectors_written", 0) - a.get("sectors_written", 0)) * 512
        io_ms = max(0, b.get("io_ms", 0) - a.get("io_ms", 0))
        total_ms = elapsed * 1000
        ios = max(0, (b.get("reads_completed", 0) + b.get("writes_completed", 0)) - (a.get("reads_completed", 0) + a.get("writes_completed", 0)))
        result[name] = {"read_bytes_per_second": round(rd / max(elapsed, .001), 1),
                        "write_bytes_per_second": round(wd / max(elapsed, .001), 1),
                        "busy_percent": round(min(100.0, io_ms / max(total_ms, .001) * 100), 2),
                        "io_operations_per_second": round(ios / max(elapsed, .001), 2),
                        "average_queue_depth": round(max(0, b.get("weighted_io_ms", 0) - a.get("weighted_io_ms", 0)) / max(total_ms, .001), 3),
                        "io_in_progress": b.get("io_in_progress", 0),
                        "read_latency_ms": round(max(0, b.get("read_ms", 0) - a.get("read_ms", 0)) / max(1, max(0, b.get("reads_completed", 0) - a.get("reads_completed", 0))), 2) if b.get("reads_completed", 0) > a.get("reads_completed", 0) else None,
                        "write_latency_ms": round(max(0, b.get("write_ms", 0) - a.get("write_ms", 0)) / max(1, max(0, b.get("writes_completed", 0) - a.get("writes_completed", 0))), 2) if b.get("writes_completed", 0) > a.get("writes_completed", 0) else None,
                        "discard_bytes_per_second": round(max(0, b.get("sectors_discarded", 0) - a.get("sectors_discarded", 0)) * 512 / max(elapsed, .001), 1),
                        "discard_operations_per_second": round(max(0, b.get("discards_completed", 0) - a.get("discards_completed", 0)) / max(elapsed, .001), 2),
                        "flush_operations_per_second": round(max(0, b.get("flushes_completed", 0) - a.get("flushes_completed", 0)) / max(elapsed, .001), 2),
                        "discard_latency_ms": round(max(0, b.get("discard_ms", 0) - a.get("discard_ms", 0)) / max(1, b.get("discards_completed", 0) - a.get("discards_completed", 0)), 2) if b.get("discards_completed", 0) > a.get("discards_completed", 0) else None,
                        "flush_latency_ms": round(max(0, b.get("flush_ms", 0) - a.get("flush_ms", 0)) / max(1, b.get("flushes_completed", 0) - a.get("flushes_completed", 0)), 2) if b.get("flushes_completed", 0) > a.get("flushes_completed", 0) else None}
    return result


def collect_snapshot(proc_root: str | Path = "/proc", sys_root: str | Path = "/sys", interval: float = 0.15,
                     process_limit: int = 200, network_attribution: bool = False,
                     fd_attribution: bool = False) -> dict[str, Any]:
    """Collect one bounded snapshot and calculate rates across a short sampling window."""
    proc, sys = Path(proc_root), Path(sys_root)
    started = time.monotonic()
    cpu_a = read_cpu_stat(proc)
    net_a = read_netdev(proc)
    net_counters_a = _parse_snmp(proc)
    tcp_states_a = _tcp_states(proc)
    disk_a = read_diskstats(proc)
    proc_a, process_count_a, process_truncated_a = read_process_counters(proc)
    vm_a = read_vmstat(proc)
    time.sleep(max(0.0, min(interval, 5.0)))
    elapsed = max(0.001, time.monotonic() - started)
    cpu_b = read_cpu_stat(proc)
    net_b = read_netdev(proc)
    net_counters_b = _parse_snmp(proc)
    tcp_states_b = _tcp_states(proc)
    disk_b = read_diskstats(proc)
    proc_b, process_count_b, process_truncated_b = read_process_counters(proc)
    vm_b = read_vmstat(proc)
    memory = read_meminfo(proc)
    cpu = _cpu_rate(cpu_a, cpu_b, elapsed)
    cpu["pressure"] = parse_psi(_read(proc / "pressure" / "cpu"))
    mem_pressure = parse_psi(_read(proc / "pressure" / "memory"))
    io_pressure = parse_psi(_read(proc / "pressure" / "io"))
    vm_keys = ("pgfault", "pgmajfault", "pswpin", "pswpout", "oom_kill", "pgscan_kswapd", "pgscan_direct", "pgsteal_kswapd", "pgsteal_direct")
    vm_delta = {key: max(0, vm_b.get(key, 0) - vm_a.get(key, 0)) for key in vm_keys}
    memory["swap_total_bytes"] = memory.get("SwapTotal", 0)
    memory["swap_free_bytes"] = memory.get("SwapFree", 0)
    memory["swap_used_bytes"] = max(0, memory["swap_total_bytes"] - memory["swap_free_bytes"])
    memory["pressure"] = mem_pressure
    memory["vm_events_delta"] = vm_delta
    memory["page_faults_per_second"] = round(vm_delta["pgfault"] / elapsed, 2)
    memory["major_faults_per_second"] = round(vm_delta["pgmajfault"] / elapsed, 2)
    memory["direct_reclaim_pages_per_second"] = round(vm_delta["pgscan_direct"] / elapsed, 2)
    memory["direct_reclaim_reclaimed_pages_per_second"] = round(vm_delta["pgsteal_direct"] / elapsed, 2)
    memory["kswapd_reclaim_pages_per_second"] = round(vm_delta["pgscan_kswapd"] / elapsed, 2)
    memory["swap_in_bytes_per_second"] = round(vm_delta["pswpin"] * os.sysconf("SC_PAGE_SIZE") / elapsed, 1)
    memory["swap_out_bytes_per_second"] = round(vm_delta["pswpout"] * os.sysconf("SC_PAGE_SIZE") / elapsed, 1)
    net_counter_deltas = {key: max(0, net_counters_b.get(key, 0) - net_counters_a.get(key, 0))
                          for key in set(net_counters_a) | set(net_counters_b)}
    tcp_state_delta = {key: tcp_states_b.get(key, 0) - tcp_states_a.get(key, 0)
                       for key in set(tcp_states_a) | set(tcp_states_b)}
    net = {"interfaces": _delta_map(net_a, net_b, elapsed),
           "interface_metadata": read_network_metadata(sys),
           "counters": net_counters_b, "counter_deltas": net_counter_deltas,
           "tcp_states": tcp_states_b, "tcp_state_delta": tcp_state_delta}
    disk = {"devices": _disk_rates(disk_a, disk_b, elapsed), "filesystems": _filesystems(proc),
            "pressure": io_pressure}
    platform_telemetry = read_platform_telemetry(sys)
    cpu["frequency"] = platform_telemetry["cpu_frequency"]
    cpu["thermal"] = platform_telemetry["thermal"]
    process_rates = _process_rates(proc_a, proc_b, elapsed)
    retained = max(1, min(process_limit, 10000))
    selected = _select_processes(process_rates, retained)
    processes = []
    for row in selected:
        enriched = _parse_proc_stat(row["pid"], proc, details=True)
        if enriched and enriched["starttime_ticks"] == row["starttime_ticks"]:
            enriched.update({k: row[k] for k in ("cpu_percent", "read_bytes_per_second", "write_bytes_per_second")})
            processes.append(enriched)
        else:
            processes.append(row)
    processes.sort(key=lambda p: (p.get("cpu_percent", 0), p.get("rss_bytes", 0)), reverse=True)
    if network_attribution:
        net["process_attribution"] = read_process_socket_owners(proc, processes)
    else:
        net["process_attribution"] = {"enabled": False, "reason": "Pass --network-attribution to map visible process socket ownership."}
    fd_scan = (enrich_process_fd_details(proc, processes, per_process_limit=128, total_budget=8192)
                if fd_attribution else {
                    "enabled": False,
                    "reason": "Pass --fd-attribution to enable the bounded per-process descriptor census."
                })
    cgroups = _cgroups(proc, sys)
    extended = collect_extended(proc, sys, cpu, net, disk, cgroups)
    elapsed_total = max(0.001, time.monotonic() - started)
    return {"schema_version": SCHEMA_VERSION, "timestamp": time.time(),
            "host": {"hostname": socket.gethostname(), "kernel": platform.release(),
                     "platform": platform.platform(), "architecture": platform.machine(),
                     "cpu_count": os.cpu_count() or 1, "python": platform.python_version()},
            "sample": {"interval_seconds": round(elapsed, 4), "collection_seconds": round(elapsed_total, 4),
                       "process_limit": process_limit, "process_records": len(processes), "processes_scanned": max(process_count_a, process_count_b),
                       "process_scan_truncated": process_truncated_a or process_truncated_b},
            "process_fd_scan": fd_scan,
            "cpu": cpu, "memory": memory, "disk": disk, "network": net,
            "cgroups": cgroups, "extended": extended, "processes": processes,
            "collector": {"backend": "procfs+sysfs", "ebpf": {"backend_enabled": False,
             "bpftrace_present": shutil.which("bpftrace") is not None,
             "kernel_btf_present": (sys / "kernel" / "btf" / "vmlinux").exists(),
             "bpffs_present": (sys / "fs" / "bpf").exists(),
             "reason": "Snapshot collection stays procfs/sysfs-only; use the opt-in 'autopsy trace' command for BCC/eBPF probes."}}}
