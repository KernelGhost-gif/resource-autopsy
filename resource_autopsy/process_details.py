"""Opt-in, bounded and privacy-preserving per-process file-descriptor census."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

_FD_TYPES = ("socket", "pipe", "anon_inode", "pidfd", "memfd", "device", "path", "unknown")
_ACCESS_MODES = ("read-only", "write-only", "read-write", "other")
_DELETED_SUFFIX = " (deleted)"


def _read(path: Path, default: str = "") -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return default


def _limit_value(raw: str) -> int | None:
    value = raw.strip().lower()
    if value in {"unlimited", "infinity", "-1"}:
        return None
    try:
        number = int(value, 10)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if number >= 0 else None


def parse_open_file_limit(text: str) -> dict[str, int | None]:
    """Parse the Max open files soft/hard pair from /proc/PID/limits."""
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 5 and fields[:3] == ["Max", "open", "files"]:
            return {"soft": _limit_value(fields[3]), "hard": _limit_value(fields[4])}
    return {}


def parse_fdinfo(text: str) -> dict[str, Any]:
    """Return non-identifying access-mode metadata from one /proc/PID/fdinfo file."""
    for line in text.splitlines():
        key, separator, raw = line.partition(":")
        if separator and key.strip() == "flags":
            token = raw.strip()
            try:
                flags = int(token, 8)
            except ValueError:
                return {}
            if flags & 0o10000000:  # Linux O_PATH
                mode = "path-only"
            else:
                mode = {0: "read-only", 1: "write-only", 2: "read-write"}.get(flags & 3, "other")
            return {"access_mode": mode}
    return {}


def classify_fd_target(target: str) -> tuple[str, bool]:
    """Classify an fd symlink target without returning or retaining the target."""
    value = str(target)
    deleted = value.endswith(_DELETED_SUFFIX)
    base = value[:-len(_DELETED_SUFFIX)] if deleted else value
    lower = base.lower()
    if re.fullmatch(r"socket:\[\d+\]", base):
        kind = "socket"
    elif re.fullmatch(r"pipe:\[\d+\]", base):
        kind = "pipe"
    elif re.fullmatch(r"pidfd:\[\d+\]", base):
        kind = "pidfd"
    elif lower.startswith("anon_inode:"):
        kind = "anon_inode"
    elif lower.startswith("memfd:") or lower.startswith("/memfd:"):
        kind = "memfd"
    elif lower.startswith("/dev/"):
        kind = "device"
    elif base.startswith("/"):
        kind = "path"
    else:
        kind = "unknown"
    return kind, deleted


def read_process_fd_details(proc: str | Path, pid: int, max_fds: int = 128) -> dict[str, Any]:
    """Read at most max_fds descriptors for one PID; never return names, paths or inodes."""
    try:
        process_id = int(pid)
    except (TypeError, ValueError, OverflowError):
        return {"fd_scan_available": False, "fd_scan_reason": "invalid PID"}
    if process_id <= 0:
        return {"fd_scan_available": False, "fd_scan_reason": "invalid PID"}
    cap = max(1, min(int(max_fds), 1024))
    base = Path(proc) / str(process_id)
    limits = parse_open_file_limit(_read(base / "limits"))
    counts = {kind: 0 for kind in _FD_TYPES}
    access_modes = {mode: 0 for mode in (*_ACCESS_MODES, "path-only")}
    scanned = total = deleted = unreadable = 0
    truncated = False
    fd_dir = base / "fd"
    if not fd_dir.is_dir():
        return {
            "fd_scan_available": False, "fd_scan_reason": "descriptor directory is not visible",
            "fd_count": 0, "fd_entries_scanned": 0, "fd_scan_limit": cap,
            "fd_scan_truncated": False, "fd_type_counts": counts,
            "fd_access_modes": access_modes, "deleted_open_files": 0,
            "fd_limit_soft": limits.get("soft"), "fd_limit_hard": limits.get("hard"),
            "fd_utilization_percent": None,
        }
    try:
        for entry in fd_dir.iterdir():
            if scanned >= cap:
                truncated = True
                break
            scanned += 1
            try:
                target = os.readlink(entry)
            except OSError:
                unreadable += 1
                counts["unknown"] += 1
                total += 1
                continue
            kind, is_deleted = classify_fd_target(target)
            counts[kind] += 1
            total += 1
            deleted += int(is_deleted)
            mode = parse_fdinfo(_read(base / "fdinfo" / entry.name)).get("access_mode")
            if mode in access_modes:
                access_modes[mode] += 1
    except OSError:
        truncated = True
    soft = limits.get("soft")
    utilization = round(100.0 * total / soft, 2) if isinstance(soft, int) and soft > 0 else None
    return {
        "fd_scan_available": True, "fd_count": total,
        "fd_entries_scanned": scanned, "fd_scan_limit": cap,
        "fd_scan_truncated": truncated, "fd_count_is_lower_bound": truncated,
        "fd_unreadable_entries": unreadable, "fd_type_counts": counts,
        "fd_access_modes": access_modes, "deleted_open_files": deleted,
        "fd_limit_soft": soft, "fd_limit_hard": limits.get("hard"),
        "fd_utilization_percent": utilization,
    }


def enrich_process_fd_details(proc: str | Path, processes: list[dict[str, Any]],
                              per_process_limit: int = 128,
                              total_budget: int = 8192) -> dict[str, Any]:
    """Enrich selected processes under both per-process and global descriptor budgets."""
    per_limit = max(1, min(int(per_process_limit), 1024))
    budget = max(1, min(int(total_budget), 65536))
    remaining = budget
    scanned_processes = truncated_processes = skipped_processes = total_scanned = 0
    total_observed = deleted_total = 0
    aggregate = {kind: 0 for kind in _FD_TYPES}
    for process in processes:
        pid = process.get("pid")
        if remaining <= 0:
            process.update({"fd_scan_available": False, "fd_scan_skipped": True,
                            "fd_scan_reason": "global descriptor scan budget exhausted"})
            skipped_processes += 1
            continue
        detail = read_process_fd_details(proc, pid, min(per_limit, remaining))
        process.update(detail)
        if not detail.get("fd_scan_available"):
            continue
        scanned_processes += 1
        used = int(detail.get("fd_entries_scanned", 0))
        remaining = max(0, remaining - used)
        total_scanned += used
        total_observed += int(detail.get("fd_count", 0))
        deleted_total += int(detail.get("deleted_open_files", 0))
        if detail.get("fd_scan_truncated"):
            truncated_processes += 1
        for kind, count in detail.get("fd_type_counts", {}).items():
            if kind in aggregate:
                aggregate[kind] += int(count)
    return {
        "enabled": True, "processes_scanned": scanned_processes,
        "processes_truncated": truncated_processes, "processes_skipped": skipped_processes,
        "fd_entries_scanned": total_scanned, "fd_scan_budget": budget,
        "fd_budget_exhausted": remaining <= 0, "observed_descriptors": total_observed,
        "deleted_open_files": deleted_total, "fd_type_counts": aggregate,
        "privacy": "descriptor targets, paths, descriptor numbers and socket inodes are not retained",
    }
