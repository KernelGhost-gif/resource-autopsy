"""Optional BCC/eBPF tracing backend.

The default procfs collector never imports BCC. This module is loaded only by
the trace command and attaches bounded, explicitly selected kernel probes.
"""
from __future__ import annotations

import ctypes
import importlib
import platform
import time
from pathlib import Path
from typing import Any


class TraceUnavailable(RuntimeError):
    """Raised when optional eBPF prerequisites or probes are unavailable."""


BPF_TEXT = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct stats_t {
    u64 count;
    u64 total_ns;
    u64 max_ns;
    u64 buckets[16];
};
struct tcp_t {
    u64 tx_bytes;
    u64 rx_bytes;
    u64 tx_calls;
    u64 rx_calls;
};

BPF_HASH(wake_ts, u32, u64);
BPF_HASH(sched_stats, u32, struct stats_t, 10240);
BPF_HASH(send_inflight, u64, u64, 10240);
BPF_HASH(recv_inflight, u64, u64, 10240);
BPF_HASH(tcp_stats, u32, struct tcp_t, 10240);
BPF_HASH(block_start, u64, u64, 10240);
BPF_ARRAY(block_stats, struct stats_t, 1);
BPF_HASH(lock_start, u64, u64, 10240);
BPF_HASH(lock_stats, u32, struct stats_t, 8);

static inline void record_latency(struct stats_t *stats, u64 delta_ns) {
    if (!stats) return;
    __sync_fetch_and_add(&stats->count, 1);
    __sync_fetch_and_add(&stats->total_ns, delta_ns);
    if (delta_ns > stats->max_ns) stats->max_ns = delta_ns;
    u64 usec = delta_ns / 1000;
    u32 bucket = 0;
    #pragma unroll
    for (int i = 0; i < 15; i++) {
        if (usec > 1) {
            usec >>= 1;
            bucket++;
        }
    }
    __sync_fetch_and_add(&stats->buckets[bucket], 1);
}

int trace_wakeup(struct pt_regs *ctx) {
    struct task_struct *task = (struct task_struct *)PT_REGS_PARM1(ctx);
    u32 pid = 0;
    if (bpf_probe_read(&pid, sizeof(pid), &task->pid) != 0 || pid == 0) return 0;
    u64 now = bpf_ktime_get_ns();
    wake_ts.update(&pid, &now);
    return 0;
}

int trace_finish_switch(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    u32 tid = (u32)id;
    u32 tgid = id >> 32;
    u64 *started = wake_ts.lookup(&tid);
    if (!started) return 0;
    u64 now = bpf_ktime_get_ns();
    u64 delta = now > *started ? now - *started : 0;
    wake_ts.delete(&tid);
    struct stats_t zero = {};
    struct stats_t *stats = sched_stats.lookup(&tgid);
    if (!stats) {
        sched_stats.update(&tgid, &zero);
        stats = sched_stats.lookup(&tgid);
    }
    record_latency(stats, delta);
    return 0;
}

int trace_tcp_send_entry(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    u64 requested = (u64)PT_REGS_PARM3(ctx);
    send_inflight.update(&id, &requested);
    return 0;
}

int trace_tcp_send_return(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    u64 *requested = send_inflight.lookup(&id);
    if (!requested) return 0;
    long ret = (long)PT_REGS_RC(ctx);
    send_inflight.delete(&id);
    if (ret <= 0) return 0;
    u32 tgid = id >> 32;
    struct tcp_t zero = {};
    struct tcp_t *stats = tcp_stats.lookup(&tgid);
    if (!stats) {
        tcp_stats.update(&tgid, &zero);
        stats = tcp_stats.lookup(&tgid);
    }
    if (stats) {
        __sync_fetch_and_add(&stats->tx_bytes, (u64)ret);
        __sync_fetch_and_add(&stats->tx_calls, 1);
    }
    return 0;
}

int trace_tcp_recv_entry(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    u64 requested = (u64)PT_REGS_PARM3(ctx);
    recv_inflight.update(&id, &requested);
    return 0;
}

int trace_tcp_recv_return(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    u64 *requested = recv_inflight.lookup(&id);
    if (!requested) return 0;
    long ret = (long)PT_REGS_RC(ctx);
    recv_inflight.delete(&id);
    if (ret <= 0) return 0;
    u32 tgid = id >> 32;
    struct tcp_t zero = {};
    struct tcp_t *stats = tcp_stats.lookup(&tgid);
    if (!stats) {
        tcp_stats.update(&tgid, &zero);
        stats = tcp_stats.lookup(&tgid);
    }
    if (stats) {
        __sync_fetch_and_add(&stats->rx_bytes, (u64)ret);
        __sync_fetch_and_add(&stats->rx_calls, 1);
    }
    return 0;
}

int trace_block_start(struct pt_regs *ctx) {
    u64 request = (u64)PT_REGS_PARM1(ctx);
    u64 now = bpf_ktime_get_ns();
    block_start.update(&request, &now);
    return 0;
}

int trace_block_end(struct pt_regs *ctx) {
    u64 request = (u64)PT_REGS_PARM1(ctx);
    u64 *started = block_start.lookup(&request);
    if (!started) return 0;
    u64 now = bpf_ktime_get_ns();
    u64 delta = now > *started ? now - *started : 0;
    block_start.delete(&request);
    u32 zero = 0;
    struct stats_t *stats = block_stats.lookup(&zero);
    record_latency(stats, delta);
    return 0;
}

static inline int lock_begin(void) {
    u64 id = bpf_get_current_pid_tgid();
    u64 now = bpf_ktime_get_ns();
    lock_start.update(&id, &now);
    return 0;
}

static inline int lock_finish(u32 kind) {
    u64 id = bpf_get_current_pid_tgid();
    u64 *started = lock_start.lookup(&id);
    if (!started) return 0;
    u64 now = bpf_ktime_get_ns();
    u64 delta = now > *started ? now - *started : 0;
    lock_start.delete(&id);
    struct stats_t zero = {};
    struct stats_t *stats = lock_stats.lookup(&kind);
    if (!stats) {
        lock_stats.update(&kind, &zero);
        stats = lock_stats.lookup(&kind);
    }
    record_latency(stats, delta);
    return 0;
}

int trace_mutex_begin(struct pt_regs *ctx) { return lock_begin(); }
int trace_mutex_end(struct pt_regs *ctx) { return lock_finish(1); }
int trace_rwsem_read_begin(struct pt_regs *ctx) { return lock_begin(); }
int trace_rwsem_read_end(struct pt_regs *ctx) { return lock_finish(2); }
int trace_rwsem_write_begin(struct pt_regs *ctx) { return lock_begin(); }
int trace_rwsem_write_end(struct pt_regs *ctx) { return lock_finish(3); }
"""


def read_kprobe_symbols(path: str | Path = "/proc/kallsyms") -> set[str]:
    symbols: set[str] = set()
    try:
        with Path(path).open("r", encoding="ascii", errors="replace") as stream:
            for line in stream:
                fields = line.split()
                if len(fields) >= 3:
                    symbols.add(fields[2])
    except OSError:
        return set()
    return symbols


def _resolve_symbol(symbols: set[str], base: str) -> str | None:
    if base in symbols:
        return base
    candidates = sorted(symbol for symbol in symbols if symbol.startswith(base + "."))
    return candidates[0] if candidates else None


def build_probe_plan(symbols: set[str], profile: str = "all") -> list[dict[str, str]]:
    """Resolve only symbols that exist; callers can inspect the plan without BCC."""
    valid = {"scheduler", "network", "block", "locks"}
    selected = valid if profile.strip().lower() == "all" else {
        part.strip().lower() for part in profile.split(",") if part.strip()
    }
    unknown = selected - valid
    if unknown:
        raise ValueError(f"Unknown trace profile(s): {', '.join(sorted(unknown))}")
    specs = [
        ("scheduler", "try_to_wake_up", "finish_task_switch", "trace_wakeup", "trace_finish_switch"),
        ("network_tx", "tcp_sendmsg", "tcp_sendmsg", "trace_tcp_send_entry", "trace_tcp_send_return"),
        ("network_rx", "tcp_recvmsg", "tcp_recvmsg", "trace_tcp_recv_entry", "trace_tcp_recv_return"),
        ("block", "blk_mq_start_request", "blk_mq_end_request", "trace_block_start", "trace_block_end"),
        ("mutex", "__mutex_lock", "__mutex_lock", "trace_mutex_begin", "trace_mutex_end"),
        ("rwsem_read", "rwsem_down_read_slowpath", "rwsem_down_read_slowpath", "trace_rwsem_read_begin", "trace_rwsem_read_end"),
        ("rwsem_write", "rwsem_down_write_slowpath", "rwsem_down_write_slowpath", "trace_rwsem_write_begin", "trace_rwsem_write_end"),
    ]
    owner = {
        "scheduler": "scheduler", "network_tx": "network", "network_rx": "network",
        "block": "block", "mutex": "locks", "rwsem_read": "locks", "rwsem_write": "locks"
    }
    plan = []
    for name, entry_base, return_base, entry_fn, return_fn in specs:
        if owner[name] not in selected:
            continue
        entry = _resolve_symbol(symbols, entry_base)
        ret = _resolve_symbol(symbols, return_base)
        if entry and ret:
            plan.append({"feature": name, "entry": entry, "return": ret,
                         "entry_fn": entry_fn, "return_fn": return_fn})
    return plan



def missing_probe_symbols(symbols: set[str], profile: str = "all") -> list[dict[str, Any]]:
    """List requested probe pairs that cannot be resolved on this kernel."""
    valid = {"scheduler", "network", "block", "locks"}
    selected = valid if profile.strip().lower() == "all" else {
        part.strip().lower() for part in profile.split(",") if part.strip()
    }
    unknown = selected - valid
    if unknown:
        raise ValueError(f"Unknown trace profile(s): {', '.join(sorted(unknown))}")
    specs = [
        ("scheduler", "scheduler", "try_to_wake_up", "finish_task_switch"),
        ("network_tx", "network", "tcp_sendmsg", "tcp_sendmsg"),
        ("network_rx", "network", "tcp_recvmsg", "tcp_recvmsg"),
        ("block", "block", "blk_mq_start_request", "blk_mq_end_request"),
        ("mutex", "locks", "__mutex_lock", "__mutex_lock"),
        ("rwsem_read", "locks", "rwsem_down_read_slowpath", "rwsem_down_read_slowpath"),
        ("rwsem_write", "locks", "rwsem_down_write_slowpath", "rwsem_down_write_slowpath"),
    ]
    missing = []
    for name, owner, entry, ret in specs:
        if owner not in selected:
            continue
        absent = [symbol for symbol in (entry, ret) if _resolve_symbol(symbols, symbol) is None]
        if absent:
            missing.append({"feature": name, "symbols": sorted(set(absent))})
    return missing


def _read_comm(pid: int) -> str:
    try:
        return Path("/proc", str(pid), "comm").read_text(errors="replace").strip()[:64]
    except OSError:
        return "[exited or hidden]"


def _histogram(value: Any) -> dict[str, Any]:
    buckets = [int(value.buckets[i]) for i in range(16)]
    count = int(value.count)
    def percentile(p: float) -> int | None:
        if count <= 0:
            return None
        target = max(1, int((count * p) + 0.999999))
        running = 0
        for index, amount in enumerate(buckets):
            running += amount
            if running >= target:
                return 1 << (index + 1)
        return 1 << 16
    return {"count": count, "total_duration_ms": round(int(value.total_ns) / 1e6, 3),
            "mean_us": round(int(value.total_ns) / max(1, count) / 1000, 2),
            "max_us": round(int(value.max_ns) / 1000, 2),
            "p50_upper_bound_us": percentile(0.50),
            "p95_upper_bound_us": percentile(0.95),
            "p99_upper_bound_us": percentile(0.99),
            "histogram_upper_bound_us": [1 << (i + 1) for i in range(16)],
            "histogram_buckets": buckets}


def _map_value(value: Any) -> dict[str, int]:
    return {name: int(getattr(value, name)) for name in
            ("tx_bytes", "rx_bytes", "tx_calls", "rx_calls")}


def _attach(bpf: Any, plan: list[dict[str, str]]) -> tuple[list[dict[str, str]], list[str]]:
    attached: list[dict[str, str]] = []
    errors: list[str] = []
    for probe in plan:
        entry_ok = ret_ok = False
        try:
            bpf.attach_kprobe(event=probe["entry"], fn_name=probe["entry_fn"])
            entry_ok = True
            bpf.attach_kretprobe(event=probe["return"], fn_name=probe["return_fn"])
            ret_ok = True
            attached.append(probe)
        except Exception as exc:
            errors.append(f"{probe['feature']}: {exc}")
            if ret_ok:
                try:
                    bpf.detach_kretprobe(event=probe["return"])
                except Exception:
                    pass
            if entry_ok:
                try:
                    bpf.detach_kprobe(event=probe["entry"])
                except Exception:
                    pass
    return attached, errors


def run_trace(duration: float = 10.0, profile: str = "all") -> dict[str, Any]:
    """Run optional BCC probes and return aggregated scheduler/network/block/lock data."""
    if platform.system() != "Linux":
        raise TraceUnavailable("eBPF tracing is supported only on Linux")
    if duration <= 0 or duration > 300:
        raise ValueError("trace duration must be between 0 and 300 seconds")
    try:
        bcc = importlib.import_module("bcc")
        BPF = bcc.BPF
    except (ImportError, AttributeError) as exc:
        raise TraceUnavailable("BCC Python bindings are missing; install the distribution's python3-bpfcc package") from exc

    symbols = read_kprobe_symbols()
    if not symbols:
        raise TraceUnavailable("Kernel probe symbols are unavailable in /proc/kallsyms")
    plan = build_probe_plan(symbols, profile)
    missing_symbols = missing_probe_symbols(symbols, profile)
    if not plan:
        raise TraceUnavailable("No requested eBPF probes are available in this kernel; missing symbols: " + str(missing_symbols[:8]))

    try:
        bpf = BPF(text=BPF_TEXT)
    except Exception as exc:
        raise TraceUnavailable(f"BCC could not compile/load the probe program: {exc}") from exc

    attached, errors = _attach(bpf, plan)
    if not attached:
        try:
            bpf.cleanup()
        except Exception:
            pass
        raise TraceUnavailable("No eBPF probes could be attached: " + "; ".join(errors[:4]))

    started_wall = time.time()
    started_mono = time.monotonic()
    interrupted = False
    try:
        time.sleep(duration)
    except KeyboardInterrupt:
        interrupted = True
    elapsed = max(0.001, time.monotonic() - started_mono)

    output: dict[str, Any] = {
        "schema_version": 1, "timestamp": time.time(), "duration_seconds": round(elapsed, 3),
        "interrupted": interrupted,
        "backend": "BCC/eBPF",
        "map_capacity_hint": 10240,
        "limitations": [
            "BPF hash maps are bounded; updates can fail silently if a map reaches capacity.",
            "Block request latency is aggregated globally, without process or device attribution.",
            "TCP accounting covers successful TCP send/receive syscall return bytes, not wire bytes or UDP.",
            "Scheduler latency is wakeup-to-switch-in for tasks observed by the selected probes."
        ],
        "collection_errors": [],
        "probes_attached": attached,
        "probes_missing_symbols": missing_symbols,
        "probes_unavailable_or_failed": errors,
        "requirements": {"bcc_python": True, "kernel_symbols": True,
                         "effective_privileges": "CAP_BPF/CAP_PERFMON where supported, otherwise commonly root/CAP_SYS_ADMIN"},
        "scheduler": {"by_process": []},
        "network": {"per_process_tcp_bytes": []},
        "block": {"request_latency": None},
        "locks": {"mutex": None, "rwsem_read": None, "rwsem_write": None},
    }

    try:
        if any(p["feature"] == "scheduler" for p in attached):
            try:
                rows = []
                for key, value in bpf["sched_stats"].items():
                    pid = int(key.value)
                    rows.append({"pid": pid, "comm": _read_comm(pid), **_histogram(value)})
                rows.sort(key=lambda row: row["total_duration_ms"], reverse=True)
                output["scheduler"]["by_process"] = rows[:100]
            except Exception as exc:
                output["collection_errors"].append(f"scheduler map read: {exc}")

        if any(p["feature"].startswith("network_") for p in attached):
            try:
                rows = []
                for key, value in bpf["tcp_stats"].items():
                    pid = int(key.value)
                    rows.append({"pid": pid, "comm": _read_comm(pid), **_map_value(value)})
                rows.sort(key=lambda row: row["tx_bytes"] + row["rx_bytes"], reverse=True)
                output["network"]["per_process_tcp_bytes"] = rows[:100]
            except Exception as exc:
                output["collection_errors"].append(f"TCP map read: {exc}")
            output["network"]["accounting_note"] = (
                "Counts successful tcp_sendmsg/tcp_recvmsg return bytes by process TGID. "
                "It excludes UDP, retransmitted wire bytes and kernel-only traffic; shared socket work is charged to the calling process."
            )

        if any(p["feature"] == "block" for p in attached):
            try:
                output["block"]["request_latency"] = _histogram(bpf["block_stats"][ctypes.c_int(0)])
            except Exception as exc:
                output["block"]["read_error"] = str(exc)

        lock_kinds = {1: "mutex", 2: "rwsem_read", 3: "rwsem_write"}
        if any(p["feature"] in lock_kinds.values() for p in attached):
            try:
                for key, value in bpf["lock_stats"].items():
                    kind = lock_kinds.get(int(key.value))
                    if kind:
                        output["locks"][kind] = _histogram(value)
            except Exception as exc:
                output["collection_errors"].append(f"lock map read: {exc}")
    finally:
        try:
            bpf.cleanup()
        except Exception:
            pass

    output["collection_started_at"] = started_wall
    return output
