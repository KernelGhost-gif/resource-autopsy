# Resource Autopsy

**Find evidence for why a Linux machine is slow.** Resource Autopsy samples Linux kernel interfaces, correlates resource pressure, retains history and emits investigations that explicitly distinguish measured facts from correlations and hypotheses.

> Status: early, usable implementation (`0.6.0`). It is a diagnostics aid, not a causal profiler or a replacement for workload-specific tracing.

## What it measures

| Area | Measurements | Source |
|---|---|---|
| CPU | Aggregate and per-core busy time, user/system/iowait/steal decomposition, process CPU rate, context-switch/fork rates, runnable and blocked queues, load average, CPU PSI, optional frequency and thermal zones | `/proc/stat`, `/proc/loadavg`, `/proc/[pid]/*`, `/proc/pressure/cpu`, sysfs cpufreq/thermal |
| Memory | RAM and swap, per-process RSS/virtual size, page-fault and swap activity, reclaim counters, OOM counter deltas, memory PSI | `/proc/meminfo`, `/proc/vmstat`, `/proc/[pid]/status`, `/proc/pressure/memory` |
| Cgroups | v2 and v1 memory current/maximum/peak/events, CPU quota and throttling counters, CPU accounting and blkio service data where mounted | `/proc/self/cgroup`, `/proc/self/mountinfo`, cgroupfs |
| Storage | Block-device read/write throughput, discard/flush rates and latency where exposed, operation rate, busy time, queue depth, read/write completion latency, per-process read/write byte rates, filesystem byte and inode capacity, I/O PSI | `/proc/diskstats`, `/proc/[pid]/io`, `/proc/mounts`, `statvfs`, `/proc/pressure/io` |
| Network | Per-interface byte rates, packet errors/drops, TCP states and retransmission counters; optional process socket-owner mapping | `/proc/net/dev`, `/proc/net/snmp`, `/proc/net/netstat`, `/proc/net/tcp*`, `/proc/PID/fd` |

The default backend is Python standard library plus procfs/sysfs. It does not need `psutil`, a daemon, eBPF, or permanent root. Collection is read-only. Process visibility, I/O counters, cgroup views and PSI depend on kernel configuration, namespaces and permissions.

## Install

Python 3.10 or newer on Linux is required.

```bash
python -m pip install .
autopsy doctor
autopsy snapshot
autopsy investigate
```

For a source checkout without installation:

```bash
python -m resource_autopsy doctor
```

## Common workflows

```bash
# One sample and machine-readable snapshot
autopsy snapshot --json > snapshot.json

# Optional process-to-socket ownership mapping (not per-process byte accounting)
autopsy snapshot --network-attribution --json > sockets.json

# Explain the latest observation (takes a fresh sample if history is empty)
autopsy investigate

# Keep a rolling history and watch findings; Ctrl-C stops cleanly
autopsy monitor --interval 5 --retention-days 14

# Bounded monitoring session for a reproducible window
autopsy monitor --interval 5 --duration 300

# Inspect top processes by CPU, memory, or I/O
autopsy processes --sort cpu --limit 25
autopsy processes --sort memory
autopsy processes --sort io

# Inspect per-process file-descriptor utilization (opt-in census)
autopsy snapshot --fd-attribution --json > descriptors.json
autopsy monitor --interval 5 --fd-attribution
autopsy processes --sort fd --limit 30
autopsy investigate --fd-attribution

# Inspect pressure stall information
autopsy pressure

# Inspect extended CPU, network, memory, storage and kernel telemetry
autopsy extended --json

# Inspect history database size and retention
autopsy history

# Verify SQLite integrity and decode every stored snapshot
autopsy verify

# Inspect block-device rates, queueing, latency, discard and flush counters
autopsy devices --limit 10

# Inspect interface link properties and traffic rates
autopsy interfaces

# Inspect processes accumulating scheduler wait time
autopsy processes --sort wait

# Measure collector overhead (CPU duty, peak RSS and serialized storage)
autopsy benchmark --samples 5

# Compare observations from the last two hours
autopsy compare --since 2h

# Build a median baseline from the latest day's observations
autopsy baseline --window 1d --count 1000

# Generate a self-contained HTML report with historical SVG graphs
autopsy report --format html --output report.html

# Export/import recorded snapshots as JSON Lines
autopsy export history.jsonl --since 7d
autopsy import history.jsonl

# Use a dedicated database (place global --db before the command)
autopsy --db ./incident.sqlite3 monitor --interval 1 --duration 60
```

The default database is `${XDG_STATE_HOME:-~/.local/state}/resource-autopsy/history.sqlite3`. Retention defaults to 14 days and monitor defaults to 100,000 records maximum. Use a separate database for incident captures. JSONL import validates the complete stream before inserting records, rejects non-finite values and applies file, line and decoded-snapshot size limits; only import files you trust. `autopsy history` reports database/WAL/SHM sizes and `autopsy verify` runs SQLite quick_check plus a decode pass over retained snapshots.

## How investigations work

The collector reads counters twice over a short configurable sampling window. Rates are computed from counter deltas, not guessed from cumulative counters. `monitor` persists compressed timestamped samples in SQLite. `compare` describes changes between recorded points; `baseline` stores median values to reduce sensitivity to outliers.

The rule engine looks for patterns such as high CPU utilization together with a queued run queue or CPU PSI, guest CPU steal time, per-core imbalance, IRQ concentration, network softnet drops/time-squeeze, TCP listener overflow and socket queue growth, per-process scheduler run-queue wait deltas from `/proc/PID/schedstat`, memory PSI stalls and direct reclaim, dirty/writeback pressure, slab dominance, hugepage pool exhaustion, system file-handle and task-count limits, cgroup pids limits, simultaneous swap traffic and memory pressure, OOM counter increments, I/O PSI/device busy time with per-process I/O attribution candidates, filesystem byte and inode capacity pressure, elevated thermal-zone readings, high context-switch activity with runnable work, cgroup CPU throttling, cgroup memory limits, cgroup block-I/O deltas and growing process RSS across repeated samples. With at least eight observations over 30 seconds, it also reports strong Pearson co-movement between selected resource signals. These temporal correlations are descriptive only: they do not establish direction or causality.

Each finding includes:

- **Measured facts:** values read directly from kernel interfaces or calculated from counter deltas.
- **Statistical correlations:** co-occurring observations that make a bottleneck plausible.
- **Inferred causes:** qualified, evidence-based explanations ranked as likely; these are inferences, not proof of causality.
- **Unverified hypotheses:** plausible next checks requiring independent verification.

Thresholds are transparent heuristics. A full filesystem does not prove current I/O latency. High memory occupancy does not prove memory pressure. A process consuming CPU is a candidate for profiling, not automatically the root cause. A baseline comparison is not a controlled benchmark; compare similar workload, host and time windows.


## Per-process file-descriptor census

Use --fd-attribution on snapshot, monitor or investigate to collect a bounded descriptor census for the selected process records. The processes --sort fd command automatically takes a fresh census when the latest stored snapshot does not contain one. The collector reports descriptor counts by broad type (socket, pipe, anonymous inode, pidfd, memfd, device, path or unknown), aggregate access modes, the process soft/hard RLIMIT_NOFILE, observed utilization and the number of deleted-but-still-open files. It does not retain descriptor numbers, link targets, file paths, inode numbers or socket inodes.

The default ceiling is 128 descriptors per process and 8,192 inspected descriptors per snapshot; both limits are hard bounded in the implementation. A truncated count is explicitly marked as a lower bound. Visibility and counts depend on procfs permissions and processes can open/close descriptors during the scan. Deleted-open-file counts are informational and do not establish a leak. The feature is opt-in because reading /proc/PID/fd and fdinfo adds system-call overhead; benchmark representative hosts before enabling it in tight monitoring loops.

## Optional eBPF tracing

The normal snapshot and monitor commands remain procfs/sysfs-only. For short, targeted investigations, `autopsy trace` loads the optional BCC backend and attaches only the kernel probes available on the running kernel:

| Trace profile | Measurements | Probe family |
|---|---|---|
| `scheduler` | Wakeup-to-run delay by process, count, mean, max and logarithmic p50/p95/p99 upper bounds | `try_to_wake_up`, `finish_task_switch` |
| `network` | Successful TCP send/receive bytes and call counts by process | `tcp_sendmsg`, `tcp_recvmsg` entry/return probes |
| `block` | Block request start-to-completion latency histogram | `blk_mq_start_request`, `blk_mq_end_request` |
| `locks` | Slow-path wait histograms for mutex and rwsem read/write paths | `__mutex_lock`, `rwsem_down_*_slowpath` |

Install the distribution's BCC Python bindings and matching kernel build headers (package names vary; commonly `python3-bpfcc` and `linux-headers-$(uname -r)`). Then run a bounded capture:

```bash
sudo autopsy trace --duration 15 --profile all
autopsy trace --duration 10 --profile scheduler,network --json
```

The trace duration is limited to 300 seconds. It is an explicit, foreground operation; it is not started by normal monitoring and does not require a permanently privileged daemon. Kernel versions commonly require root or delegated `CAP_BPF`/`CAP_PERFMON` (older kernels may require `CAP_SYS_ADMIN`). The `doctor` command reports whether the BCC module and kernel symbols are visible, but only an actual attach can verify the active capability set and kernel headers. The BCC bindings must be importable from the same Python interpreter that runs `autopsy` (a system BCC module may not be visible inside an isolated virtual environment).

Tracing qualifications:

- A probe is attached only if its kernel symbol exists and BCC accepts the attach. Reports list attached probes, missing symbols and attach failures for partial profiles.
- Scheduler delay is measured from a task wakeup to its next observed switch-in. It does not measure time spent sleeping, blocked on I/O or voluntarily yielding.
- TCP byte counts use positive return values from `tcp_sendmsg`/`tcp_recvmsg`, grouped by process TGID. This is useful syscall-level attribution, not wire-byte accounting: UDP, retransmissions, headers, kernel-only traffic and work performed by another process are excluded.
- Block latency is a global histogram from `blk_mq_start_request` to `blk_mq_end_request`; the current trace backend does not attribute these requests to a process or device.
- Lock measurements cover the available mutex/rwsem slow paths. They do not include uncontended fast paths, all spinlocks, or every kernel lock implementation.
- BPF maps are bounded and the command stops after its requested interval. Tracing can still add overhead and should be used for focused windows rather than left running continuously.
- eBPF compilation and attach depend on the running kernel, architecture, BCC build, symbols, headers, security policy and capabilities. CI validates plan resolution and aggregation logic, but does not load privileged probes on its hosted runners.

## Extended kernel telemetry

Resource Autopsy 0.6 adds more than 120 structured telemetry points covering
CPU topology, IRQ/softirq distribution, softnet backlog counters, TCP socket
queues, protocol counters, network sysctls, hugepages, THP, KSM, slab caches,
NUMA and buddy allocator data, block queue properties, mount flags, kernel
resource ceilings and additional cgroup controls. The inventory is exposed at
`snapshot.extended`; use `autopsy extended` for a summary and
`autopsy extended --json` for the full data structure. The full field-by-field
reference is in [Extended telemetry reference](docs/EXTENDED_TELEMETRY.md).

These fields are optional and platform-dependent. Cumulative counters must be
compared across snapshots before treating them as rates or new events. Extended
telemetry does not capture socket addresses, MAC addresses, hardware serial
numbers or sibling-container internals.

## Privileges and limitations

- Ordinary users can collect host-level procfs counters on standard Linux configurations. No permanent root privileges are requested.
- `/proc` mounted with `hidepid`, container PID namespaces, restricted `/proc/[pid]/io`, cgroup namespaces and LSM policy can reduce visibility.
- PSI is available on supported kernels/configurations; absent files are reported as unsupported rather than replaced with fabricated values.
- Cgroup v2 is read when exposed for the collector's current cgroup. Cgroup v1 memory, CPU/cpuacct and blkio controllers are decoded when their mounts and controller files are visible. Hybrid/misconfigured hierarchies or nonstandard mount layouts may expose only part of the data.
- Network interface throughput and TCP retransmission counters in the default procfs snapshots are system-wide. Optional `--network-attribution` maps visible socket inodes to selected PIDs through `/proc/PID/fd`; it reports socket ownership counts, not byte throughput. The optional `autopsy trace --profile network` BCC backend adds successful TCP send/receive syscall byte counts by process TGID, with the accounting limitations documented above.
- OOM evidence is based on vmstat/cgroup event counter deltas. Cgroup v1 `memory.failcnt` is reported as a memory-limit event, not as an OOM kill. Counters do not identify the victim PID or replace kernel/service logs.
- Process records retained in snapshots are bounded by `--process-limit` (default 200, hard maximum 10,000). Retention round-robins the leading CPU, I/O and resident-memory consumers so `autopsy processes --sort io` can include I/O-heavy PIDs that are not CPU or RSS leaders. The lightweight procfs PID scan itself is capped at 20,000 by default. Process I/O rates are deltas from `/proc/PID/io` and are limited to visible PIDs; the scan can be truncated, permissions can hide counters, and buffered or child-process activity may not map neatly to the process doing useful work. Processes can start or exit during sampling; PID plus start-time identity avoids attributing counters across PID reuse. Per-process scheduler wait is available only for processes retained in consecutive samples and kernels exposing `/proc/PID/schedstat`.
- Device utilization and average completion latency are derived from `/proc/diskstats` deltas where the kernel provides those fields. Extended kernels may also expose discard and flush counters. `autopsy devices` shows these rates, and `autopsy interfaces` shows sysfs link metadata without collecting MAC addresses. Filesystem inode capacity is calculated through `statvfs`; a filesystem can run out of inodes while retaining free bytes. Storage-pressure findings include the highest observed per-process read/write rates from the retained PID set as investigation leads, not proof of causality. Device-mapper, RAID, virtual disks and network filesystems can make attribution ambiguous.
- The optional BCC/eBPF trace backend provides bounded scheduler wake-to-run, TCP syscall-byte, block-request and mutex/rwsem slow-path measurements. The default procfs collector remains usable without BCC or elevated privileges. The trace backend does not yet provide UDP accounting, per-device/per-process block attribution, spinlock profiling or comprehensive tracepoint coverage.
- CPU steal time is derived from `/proc/stat` and indicates time a guest vCPU was not scheduled by its hypervisor; it does not expose the host-side cause. Optional CPU frequency and thermal-zone readings come from sysfs and vary by platform. A high thermal-zone temperature is not automatically proof of CPU throttling, and sensor labels/trip points must be interpreted for the hardware.
- Direct-reclaim rates use vmstat page counters and are a pressure clue only when considered alongside PSI, major faults and workload context. Cgroup v2 `io.stat` counters are retained both as raw lines and parsed per-device cumulative counters; cross-snapshot deltas refer to the observed cgroup, not individual processes.
- The sampler itself consumes CPU and memory. Keep collection intervals sensible on overloaded hosts; use 2–5 seconds for routine monitoring and short intervals only during focused diagnosis. `sample.collection_seconds` exposes the time spent in a sample. `autopsy benchmark` measures in-process CPU duty, peak RSS and serialized snapshot size; it is a practical estimate, not an isolated hardware benchmark.
- SQLite retention bounds the number and age of logical records. The SQLite file may retain unused pages after pruning; use `sqlite3 history.sqlite3 'VACUUM;'` during maintenance if filesystem space must be reclaimed. Do not run VACUUM during a live incident capture.

## Validation and development

```bash
python -m unittest discover -s tests -v
python -m compileall -q resource_autopsy tests
python -m resource_autopsy doctor
python -m resource_autopsy snapshot --json
```

CI runs the test suite on Python 3.10–3.13, compiles the package and verifies installation/CLI entry point. Tests use synthetic procfs fixtures for parsing, missing/disappearing processes, high process counts, cgroup v1/v2 data, timestamp handling, pressure rules, OOM and memory-limit deltas, baselines, history import/export, optional probe planning and trace aggregation helpers. The live smoke test should be run on the target Linux distribution because kernel interfaces differ.

## License

GPL-3.0. See [`LICENSE`](LICENSE).
