# Changelog

## 0.7.0

- Add an opt-in per-process file-descriptor census with per-process RLIMIT_NOFILE soft/hard limits, descriptor type counts, access-mode aggregates, deleted-open-file counts and descriptor utilization.
- Bound descriptor inspection to 128 entries per selected process and 8,192 entries per snapshot by default; record lower-bound/truncation metadata instead of implying a complete scan.
- Add process-level open-file pressure and deleted-open-file findings, plus processes sort modes fd and threads.
- Keep descriptor targets, paths, descriptor numbers and socket inodes out of stored snapshots.
- Add 1,024 deterministic parser and scan-boundary regression vectors, alongside focused privacy, budget and investigation tests.


## 0.6.0

- Keep extended procfs interfaces optional in `doctor`; permission-restricted slab/allocator files no longer downgrade the required collector health status.

- Correct the slabinfo fixture shape, use the canonical TCP receive-buffer key and ensure JSONL import fixtures contain actual line boundaries.

- Add 120 documented extended telemetry points spanning CPU topology, IRQ/softirq, softnet, socket queues, protocol counters, kernel sysctls, hugepages, THP, KSM, NUMA, slab, buddy allocator, block queue geometry, mount flags, kernel limits and cgroup controls.
- Add the `autopsy extended` structured inventory command and expand doctor checks for interrupt, softirq, softnet, slab and buddy interfaces.
- Add ten conservative investigation paths for receive backlog loss/budget exhaustion, TCP queue/listen overflow, per-core and IRQ imbalance, dirty/writeback pressure, slab dominance, empty hugepage pools, system handle/task ceilings and cgroup pids limits.
- Add historical report trends for softnet drops, TCP transmit queues and dirty/writeback memory.
- Harden history writes and imports against invalid schemas, non-finite timestamps, oversized decoded snapshots and partial imports after a malformed trailing record.
- Add database integrity verification and history/WAL/SHM size reporting via `autopsy verify` and `autopsy history`.
- Add 38 regression tests across extended parsers, investigation rules, history integrity and new CLI workflows.

## 0.5.0

- Fix sysfs thermal trip-point type lookup so critical/hot trip metadata is retained alongside temperatures.

- Extend diskstats parsing with discard and flush rates/latencies and add a dedicated per-device inspection command.
- Add sysfs interface link properties and a separate interface-inspection command without collecting MAC addresses.
- Add filesystem inode capacity, CPU user/system/iowait/steal breakdown, optional CPU frequency and thermal-zone telemetry.
- Parse cgroup v2 io.stat device counters and report cross-snapshot cgroup I/O activity.
- Calculate direct-reclaim and kswapd scan rates; add CPU-steal, direct-reclaim, inode-exhaustion and elevated thermal-zone findings.
- Add scheduler-wait process sorting, richer terminal reports and finite-value CLI validation.
- Expand fixture-based collector, investigation and CLI regression coverage.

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
