# Changelog

## 0.2.0

- Decode cgroup v1 memory, CPU/cpuacct and blkio controller files where mounted.
- Collect selected-process scheduler runtime, run-queue wait and timeslice counters from procfs schedstat.
- Report scheduler run-queue wait deltas across consecutive samples, keyed by PID and process start time.
- Add conservative, minimum-window temporal Pearson correlation analysis for selected resource signals. Results are labeled as co-movement, never causal proof.
- Bound standalone detailed process scans independently from result limits.
- Harden HTML reports against unsafe imported metric and baseline strings and non-finite historical graph values.

## 0.1.0

- Initial procfs/sysfs collectors, PSI/cgroup v2 diagnostics, history, baselines, comparisons and reports.
- Introduced evidence categories separating measurements, correlations, inferences and hypotheses.
