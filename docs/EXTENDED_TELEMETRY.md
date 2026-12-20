# Extended telemetry reference

Resource Autopsy 0.6 adds a bounded, optional-field inventory under
`snapshot.extended`. It uses procfs and sysfs only; absent kernel interfaces
produce empty or unavailable values. Counters described as cumulative are not
rates. Compare snapshots before using them for incident conclusions.

Run `autopsy extended` for a human summary or `autopsy extended --json` for
the complete structured inventory. All values are host/namespace scoped to
the procfs and sysfs mounts visible to the collector.

## 120 telemetry points

### CPU, topology, interrupts and load

1. `cpu.topology.online` — online logical CPU IDs.
2. `cpu.topology.possible` — possible logical CPU IDs.
3. `cpu.topology.present` — physically present logical CPU IDs.
4. `cpu.topology.online_count` — online CPU count.
5. `cpu.topology.possible_count` — possible CPU count.
6. `cpu.topology.present_count` — present CPU count.
7. `cpu.topology.package_count` — distinct physical package IDs.
8. `cpu.topology.physical_core_count` — distinct package/core pairs.
9. `cpu.topology.logical_per_physical_ratio` — online logical-to-physical ratio.
10. `cpu.topology.cores[].cpu` — logical CPU identity.
11. `cpu.topology.cores[].package_id` — package identifier.
12. `cpu.topology.cores[].core_id` — physical core identifier.
13. `cpu.topology.cores[].thread_siblings` — SMT sibling list.
14. `cpu.topology.cores[].core_siblings` — package sibling list.
15. `cpu.interrupts.total` — cumulative hardware interrupt count.
16. `cpu.interrupts.per_cpu` — cumulative interrupt count by CPU.
17. `cpu.interrupts.top[].irq` — highest-volume IRQ identifier.
18. `cpu.interrupts.top[].count` — cumulative count for that IRQ.
19. `cpu.interrupts.top[].per_cpu` — IRQ distribution by CPU.
20. `cpu.interrupts.top[].description` — bounded source/driver description.
21. `cpu.softirqs.total` — cumulative softirq count.
22. `cpu.softirqs.per_cpu` — cumulative softirq count by CPU.
23. `cpu.softirqs.top[].name` — softirq vector name.
24. `cpu.softirqs.top[].count` — cumulative vector count.
25. `cpu.softirqs.top[].per_cpu` — vector distribution by CPU.
26. `cpu.irq_total` — summary IRQ total.
27. `cpu.softirq_total` — summary softirq total.
28. `cpu.interrupt_skew.max_min_ratio` — IRQ distribution ratio.
29. `cpu.interrupt_skew.spread` — IRQ maximum-minus-minimum spread.
30. `cpu.softirq_skew.max_min_ratio` — softirq distribution ratio.
31. `cpu.softirq_skew.spread` — softirq maximum-minus-minimum spread.
32. `system.loadavg.load_1m` — one-minute load average.
33. `system.loadavg.load_5m` — five-minute load average.
34. `system.loadavg.load_15m` — fifteen-minute load average.
35. `system.loadavg.runnable_entities` — runnable entity count.
36. `system.loadavg.total_entities` — total task count in loadavg.
37. `system.loadavg.last_pid` — last allocated PID reported by loadavg.

### Network stack and socket pressure

38. `network.softnet.totals.processed` — packets processed by softnet.
39. `network.softnet.totals.dropped` — receive backlog drops.
40. `network.softnet.totals.time_squeeze` — receive work deferred by budget.
41. `network.softnet.totals.cpu_collision` — per-CPU processing collisions.
42. `network.softnet.totals.received_rps` — RPS-processed packet count.
43. `network.softnet.totals.flow_limit` — flow-limit drops.
44. `network.softnet.cpus[].cpu_index` — softnet CPU index.
45. `network.socket_memory.sockstat.sockets.used` — allocated socket count.
46. `network.socket_memory.sockstat.TCP.inuse` — TCP sockets in use.
47. `network.socket_memory.sockstat.TCP.orphan` — orphaned TCP sockets.
48. `network.socket_memory.sockstat.TCP.tw` — TCP TIME_WAIT count.
49. `network.socket_memory.sockstat.TCP.alloc` — allocated TCP sockets.
50. `network.socket_memory.sockstat.TCP.mem` — TCP memory pages.
51. `network.socket_memory.sockstat.UDP.inuse` — UDP sockets in use.
52. `network.tcp_queues.socket_count` — visible TCP socket count.
53. `network.tcp_queues.states` — visible TCP sockets by state.
54. `network.tcp_queues.tx_queue_bytes` — aggregate TCP send queue bytes.
55. `network.tcp_queues.rx_queue_bytes` — aggregate TCP receive queue bytes.
56. `network.tcp_queues.queued_socket_count` — sockets with queued data.
57. `network.tcp_queues.top_queued[].state` — state of a queued socket.
58. `network.tcp_queues.top_queued[].tx_queue_bytes` — send queue bytes.
59. `network.tcp_queues.top_queued[].rx_queue_bytes` — receive queue bytes.
60. `network.protocol_counters.Tcp.InSegs` — TCP input segments.
61. `network.protocol_counters.Tcp.OutSegs` — TCP output segments.
62. `network.protocol_counters.Tcp.RetransSegs` — TCP retransmitted segments.
63. `network.protocol_counters.TcpExt.ListenOverflows` — listen queue overflows.
64. `network.protocol_counters.TcpExt.ListenDrops` — listen queue drops.
65. `network.protocol_counters.TcpExt.SyncookiesSent` — SYN cookies sent.
66. `network.protocol_counters.TcpExt.RcvPruned` — TCP receive queue pruning.
67. `network.protocol_counters.TcpExt.TCPAbortOnTimeout` — TCP aborts due to timeout.
68. `network.protocol_counters.Udp.InDatagrams` — UDP datagrams received.
69. `network.protocol_counters.Udp.OutDatagrams` — UDP datagrams sent.
70. `network.protocol_counters.Udp.InErrors` — UDP input errors.
71. `network.protocol_counters.Udp.RcvbufErrors` — UDP receive buffer errors.
72. `network.protocol_counters.Udp.SndbufErrors` — UDP send buffer errors.
73. `network.sysctls.somaxconn` — configured accept backlog cap.
74. `network.sysctls.netdev_max_backlog` — input packet backlog cap.
75. `network.sysctls.rmem_default` — default receive buffer.
76. `network.sysctls.rmem_max` — maximum receive buffer.
77. `network.sysctls.wmem_default` — default send buffer.
78. `network.sysctls.wmem_max` — maximum send buffer.
79. `network.sysctls.tcp_rmem` — TCP receive buffer triplet.
80. `network.sysctls.tcp_wmem` — TCP send buffer triplet.
81. `network.sysctls.tcp_max_syn_backlog` — SYN queue limit.
82. `network.sysctls.tcp_max_orphans` — orphan socket limit.
83. `network.sysctls.tcp_fin_timeout` — FIN-WAIT-2 timeout.
84. `network.sysctls.tcp_keepalive_time` — TCP keepalive idle interval.
85. `network.sysctls.tcp_tw_reuse` — TIME_WAIT reuse setting.
86. `network.sysctls.tcp_syncookies` — SYN cookie setting.
87. `network.sysctls.ip_local_port_range` — ephemeral port range.
88. `network.sysctls.ip_local_reserved_ports` — reserved local port list.

### Memory management, hugepages and NUMA

89. `memory.hugepages.total` — configured hugepage count.
90. `memory.hugepages.free` — free hugepage count.
91. `memory.hugepages.reserved` — reserved hugepage count.
92. `memory.hugepages.surplus` — surplus hugepage count.
93. `memory.hugepages.size_kb` — hugepage size.
94. `memory.hugepages.anonymous_hugepages_bytes` — anonymous hugepage memory.
95. `memory.hugepages.shmem_hugepages_bytes` — shared-memory hugepages.
96. `memory.transparent_hugepage.enabled` — THP enabled policy.
97. `memory.transparent_hugepage.defrag` — THP defragmentation policy.
98. `memory.transparent_hugepage.shmem_enabled` — shmem THP policy.
99. `memory.transparent_hugepage.use_zero_page` — THP zero-page switch.
100. `memory.transparent_hugepage.khugepaged_defrag` — khugepaged defrag policy.
101. `memory.transparent_hugepage.pages_to_scan` — khugepaged scan batch.
102. `memory.transparent_hugepage.scan_sleep_millisecs` — scan sleep.
103. `memory.transparent_hugepage.alloc_sleep_millisecs` — allocation-failure sleep.
104. `memory.ksm.run` — KSM run state.
105. `memory.ksm.pages_shared` — shared KSM pages.
106. `memory.ksm.pages_sharing` — sharing savings count.
107. `memory.ksm.pages_unshared` — unshared KSM pages.
108. `memory.ksm.pages_volatile` — volatile KSM pages.
109. `memory.ksm.full_scans` — completed KSM scans.
110. `memory.vm_settings.swappiness` — swap preference.
111. `memory.vm_settings.dirty_ratio` — dirty page ratio limit.
112. `memory.vm_settings.dirty_background_ratio` — background writeback ratio.
113. `memory.vm_settings.dirty_bytes` — dirty byte limit.
114. `memory.vm_settings.dirty_background_bytes` — background dirty byte limit.
115. `memory.vm_settings.dirty_expire_centisecs` — dirty page expiry.
116. `memory.vm_settings.dirty_writeback_centisecs` — writeback wake interval.
117. `memory.vm_settings.vfs_cache_pressure` — VFS cache reclaim pressure.
118. `memory.vm_settings.min_free_kbytes` — low-watermark reserve.
119. `memory.vm_settings.overcommit_memory` — overcommit policy.
120. `memory.vm_settings.overcommit_ratio` — overcommit ratio.

The full schema also includes NUMA node memory, top slab caches, slab byte totals,
buddy allocator free-block orders, dirty/writeback/unevictable/mlocked bytes,
kernel stacks, page tables, vmalloc use, commit limit, committed address space,
hardware-corrupted memory, block queue geometry, mount flags, PID/thread/file/AIO/
IPC limits, and cgroup memory/swap/pids/I/O controls.

## Interpretation and boundaries

- Many counters (IRQ, softnet, protocol, sockstat, KSM and slab activity) are
  cumulative or point-in-time gauges. Compare two snapshots before calling a
  value a rate or a new event.
- TCP queue data is a host-wide snapshot of visible sockets. It omits process
  ownership, connection addresses and remote endpoint identity.
- `/proc/net/softnet_stat` fields vary with kernel version; unrecognized trailing
  fields are ignored. IRQ names and descriptions are driver-specific.
- NUMA, KSM, THP, slab, buddy and cpufreq interfaces are optional. Missing data
  is not replaced with inferred values.
- Sysctl values describe the current network/memory namespace where exposed.
  They are configuration context, not automatic tuning recommendations.
- Block metadata excludes serial numbers and hardware addresses. Mount options
  are descriptive; the collector does not change them.
- Cgroup extensions are read-only and scoped to the current cgroup namespace.
  They do not enumerate sibling containers or processes outside the visible PID
  namespace.
- None of these additional counters proves causality by itself. Investigations
  use conservative thresholds and combine counters with PSI, time deltas and
  existing process/device observations.
