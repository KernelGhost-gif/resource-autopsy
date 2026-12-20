# Changelog

## 0.4.0

- Preserve CPU, process-I/O and resident-memory leaders in bounded snapshots so I/O-heavy processes remain visible to `processes --sort io`.
- Add measured per-process read/write rate candidates to storage-pressure findings, explicitly separated from causal claims.
- Correct the snapshot metadata description of the optional BCC/eBPF trace command.

## 0.3.0

- Add optional BCC/eBPF tracing for scheduler wake-to-run delay, TCP successful send/receive bytes by process, block request latency and mutex/rwsem slow-path waits.
- Add kernel-symbol probe planning, missing-symbol/partial-attach reporting, bounded trace durations and BCC diagnostics without adding BCC to base dependencies.
- Detect and report cgroup v1 memory.failcnt increments separately from OOM-kill events.
- Expand tests for probe selection/rollback, histogram percentiles, missing BCC and cgroup v1 memory-limit events.

## 0.2.0

- Decode cgroup v1 memory, CPU/cpuacct and blkio controller files where mounted.
- Collect selected-process scheduler runtime, run-queue wait and timeslice counters from procfs schedstat.
- Report scheduler run-queue wait deltas across recorded samples.
- Add minimum-window temporal Pearson correlation analysis, explicitly non-causal.
- Bound detailed process scans and harden HTML reports against unsafe imported metric values.

## 0.1.0

- Initial procfs/sysfs collectors, PSI/cgroup v2 diagnostics, history, baselines, comparisons and reports.
- Introduced evidence categories separating measurements, correlations, inferences and hypotheses.
