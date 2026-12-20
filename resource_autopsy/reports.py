"""Human-readable terminal, JSON and self-contained HTML reporting."""
from __future__ import annotations

import html
import json
import math
from typing import Any


def format_bytes(value: Any) -> str:
    try:
        n = float(value)
    except (TypeError, ValueError):
        return "n/a"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TiB"


def _finite_number(value: Any, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return number if math.isfinite(number) else default


def _bar(percent: float, width: int = 24) -> str:
    p = max(0.0, min(100.0, percent))
    fill = round(width * p / 100)
    return "[" + "#" * fill + "-" * (width - fill) + f"] {p:5.1f}%"


def text_report(snapshot: dict[str, Any], findings: list[dict[str, Any]],
                baseline_deltas: list[dict[str, Any]] | None = None) -> str:
    cpu, mem = snapshot.get("cpu", {}), snapshot.get("memory", {})
    lines = [f"RESOURCE AUTOPSY — {snapshot.get('host', {}).get('hostname', 'unknown host')}",
             f"Captured: {__import__('datetime').datetime.fromtimestamp(snapshot.get('timestamp', 0)).astimezone().isoformat(timespec='seconds')}",
             f"Kernel: {snapshot.get('host', {}).get('kernel', 'unknown')} | CPUs: {snapshot.get('host', {}).get('cpu_count', 'n/a')}", "",
             "RESOURCE SUMMARY", f"  CPU       {_bar(float(cpu.get('utilization_percent') or 0))}  run queue={cpu.get('run_queue', 'n/a')}  steal={cpu.get('steal_percent', 'n/a')}%",
             f"  Memory    {_bar(float(mem.get('used_percent') or 0))}  {format_bytes(mem.get('used_bytes'))} / {format_bytes(mem.get('MemTotal'))}",
             f"  Swap      {format_bytes(mem.get('swap_used_bytes'))} / {format_bytes(mem.get('swap_total_bytes'))}",
             f"  PSI       CPU some={cpu.get('pressure', {}).get('some', {}).get('avg10', 'n/a')}% | memory some={mem.get('pressure', {}).get('some', {}).get('avg10', 'n/a')}% | I/O some={snapshot.get('disk', {}).get('pressure', {}).get('some', {}).get('avg10', 'n/a')}%",
             f"  Sample    {snapshot.get('sample', {}).get('collection_seconds', 'n/a')}s collector time | {snapshot.get('sample', {}).get('process_records', 0)} processes observed", ""]
    thermal_max = cpu.get("thermal", {}).get("maximum_celsius")
    if thermal_max is not None:
        lines.append(f"  Thermal   highest exposed zone={thermal_max} °C")
    frequency = cpu.get("frequency", {}).get("average_current_mhz")
    if frequency is not None:
        lines.append(f"  Frequency average current={frequency} MHz")
    extended = snapshot.get("extended", {})
    topology = extended.get("cpu", {}).get("topology", {})
    if topology:
        lines.append(f"  Topology  {topology.get('online_count', 0)} online / {topology.get('possible_count', 0)} possible CPUs; "
                     f"{topology.get('physical_core_count', 'n/a')} physical cores")
    softnet = extended.get("network", {}).get("softnet", {}).get("totals", {})
    if softnet:
        lines.append(f"  Net stack processed={softnet.get('processed', 0)} dropped={softnet.get('dropped', 0)} "
                     f"time_squeeze={softnet.get('time_squeeze', 0)} (cumulative)")
    tcp_queues = extended.get("network", {}).get("tcp_queues", {})
    if tcp_queues:
        lines.append(f"  TCP queues TX={tcp_queues.get('tx_queue_bytes', 0)} B RX={tcp_queues.get('rx_queue_bytes', 0)} B")
    limits = extended.get("system", {}).get("limits", {})
    if limits:
        lines.append(f"  Kernel caps pid_max={limits.get('pid_max', 'n/a')} threads_max={limits.get('threads_max', 'n/a')} "
                     f"file_max={limits.get('file_max', 'n/a')}")
    lines.append("INVESTIGATION FINDINGS")
    if not findings:
        lines.append("  No configured investigation threshold was crossed in this sample. This is not proof that no performance issue exists.")
    for finding in findings:
        lines.extend([f"  [{finding['severity'].upper()}] {finding['title']}", f"    {finding['summary']}"])
        for fact in finding["evidence"].get("measured_facts", []):
            lines.append(f"    FACT: {fact}")
        for corr in finding["evidence"].get("statistical_correlations", []):
            lines.append(f"    CORRELATION: {corr}")
        for hyp in finding["evidence"].get("unverified_hypotheses", []):
            lines.append(f"    HYPOTHESIS: {hyp}")
    if baseline_deltas:
        lines.extend(["", "BASELINE REGRESSION CANDIDATES (not a controlled benchmark)"])
        for item in baseline_deltas:
            lines.append(f"  {item['metric']}: baseline {item['baseline']} -> current {item['current']} (delta +{item['delta']})")
    devices = snapshot.get("disk", {}).get("devices", {})
    if devices:
        lines.extend(["", "BLOCK DEVICES (sampled)"])
        for name, metrics in sorted(devices.items(), key=lambda item: _finite_number(item[1].get("busy_percent")), reverse=True)[:5]:
            lines.append(f"  {name:<14} busy={metrics.get('busy_percent', 0):>5.1f}% "
                         f"read={format_bytes(metrics.get('read_bytes_per_second'))}/s "
                         f"write={format_bytes(metrics.get('write_bytes_per_second'))}/s "
                         f"discard={format_bytes(metrics.get('discard_bytes_per_second'))}/s")
    interfaces = snapshot.get("network", {}).get("interfaces", {})
    if interfaces:
        lines.extend(["", "NETWORK INTERFACES (sampled)"])
        for name, metrics in sorted(interfaces.items(), key=lambda item: _finite_number(item[1].get("rx_bytes_per_second")) + _finite_number(item[1].get("tx_bytes_per_second")), reverse=True)[:5]:
            metadata = snapshot.get("network", {}).get("interface_metadata", {}).get(name, {})
            lines.append(f"  {name:<14} {metadata.get('operstate', 'unknown'):<8} "
                         f"RX={format_bytes(metrics.get('rx_bytes_per_second'))}/s "
                         f"TX={format_bytes(metrics.get('tx_bytes_per_second'))}/s")
    processes = snapshot.get("processes", [])[:8]
    if processes:
        lines.extend(["", "TOP PROCESSES (sampled)", "  PID      CPU%    RSS          READ/s       WRITE/s    PROCESS"])
        for p in sorted(processes, key=lambda x: (x.get("cpu_percent", 0), x.get("rss_bytes", 0)), reverse=True)[:8]:
            lines.append(f"  {p.get('pid', 0):<8} {p.get('cpu_percent', 0):>5.1f}  {format_bytes(p.get('rss_bytes')):<12} {format_bytes(p.get('read_bytes_per_second')):<12} {format_bytes(p.get('write_bytes_per_second')):<12} {p.get('name', '')[:32]}")
    lines.extend(["", "Interpretation: measured facts are direct observations; correlations are co-occurrences; hypotheses require independent verification."])
    return "\n".join(lines)


def _svg_sparkline(values: list[float], label: str, width: int = 680, height: int = 120) -> str:
    vals = [_finite_number(value) for value in values[-120:]]
    if not vals:
        vals = [0.0]
    maximum = max(100.0, max(vals))
    points = []
    for i, value in enumerate(vals):
        x = 8 + (width - 16) * i / max(1, len(vals) - 1)
        y = height - 18 - (height - 34) * max(0, min(maximum, value)) / maximum
        points.append(f"{x:.1f},{y:.1f}")
    return (f'<div class="chart"><h3>{html.escape(label)}</h3><svg viewBox="0 0 {width} {height}" role="img" aria-label="{html.escape(label)} historical series">'
            f'<line x1="8" y1="{height-18}" x2="{width-8}" y2="{height-18}" stroke="#64748b" opacity=".5"/>'
            f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{" ".join(points)}"/></svg></div>')


def html_report(snapshot: dict[str, Any], findings: list[dict[str, Any]], history: list[dict[str, Any]] | None = None,
                baseline_deltas: list[dict[str, Any]] | None = None) -> str:
    history = history or [snapshot]
    charts = "".join([
        _svg_sparkline([_finite_number(s.get("cpu", {}).get("utilization_percent")) for s in history], "CPU busy (%)"),
        _svg_sparkline([_finite_number(s.get("memory", {}).get("used_percent")) for s in history], "RAM used (%)"),
        _svg_sparkline([_finite_number(s.get("memory", {}).get("pressure", {}).get("some", {}).get("avg10")) for s in history], "Memory PSI some avg10 (%)"),
        _svg_sparkline([_finite_number(s.get("disk", {}).get("pressure", {}).get("some", {}).get("avg10")) for s in history], "I/O PSI some avg10 (%)"),
        _svg_sparkline([_finite_number(s.get("extended", {}).get("network", {}).get("softnet", {}).get("totals", {}).get("dropped")) for s in history], "Cumulative softnet drops"),
        _svg_sparkline([_finite_number(s.get("extended", {}).get("network", {}).get("tcp_queues", {}).get("tx_queue_bytes")) for s in history], "TCP transmit queue bytes"),
        _svg_sparkline([_finite_number(s.get("extended", {}).get("memory", {}).get("dirty_writeback_bytes")) / 1048576 for s in history], "Dirty + writeback MiB")])
    finding_html = "".join(f'<article class="finding {html.escape(f["severity"])}"><h3>{html.escape(f["severity"].upper())} · {html.escape(f["title"])}</h3><p>{html.escape(f["summary"])}</p><h4>Measured facts</h4><ul>{"".join("<li>"+html.escape(x)+"</li>" for x in f["evidence"]["measured_facts"])}</ul><h4>Correlations</h4><ul>{"".join("<li>"+html.escape(x)+"</li>" for x in f["evidence"]["statistical_correlations"])}</ul><h4>Unverified hypotheses</h4><ul>{"".join("<li>"+html.escape(x)+"</li>" for x in f["evidence"]["unverified_hypotheses"])}</ul></article>' for f in findings)
    if not findings:
        finding_html = '<p>No configured investigation threshold was crossed. This does not prove the absence of a performance problem.</p>'
    regressions = "".join(f'<li>{html.escape(str(x["metric"]))}: baseline {html.escape(str(x["baseline"]))}, current {html.escape(str(x["current"]))}, delta +{html.escape(str(x["delta"]))}</li>' for x in (baseline_deltas or []))
    try:
        ts = __import__('datetime').datetime.fromtimestamp(_finite_number(snapshot.get('timestamp'))).astimezone().isoformat(timespec='seconds')
    except (OverflowError, OSError, ValueError):
        ts = "unknown time"
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Resource Autopsy report</title><style>
:root{{color-scheme:dark;--bg:#0b1220;--panel:#111c2e;--muted:#9aaac0;--text:#e7eef8;--line:#27364b}}*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,sans-serif}}main{{max-width:1080px;margin:auto;padding:32px 20px}}h1{{font-size:2rem;margin:0}}.muted{{color:var(--muted)}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin:22px 0}}.panel,.chart,.finding{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}}.charts{{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px}}svg{{width:100%;height:auto}}.finding{{margin:12px 0}}.finding.critical{{border-left:4px solid #fb7185}}.finding.high{{border-left:4px solid #f59e0b}}.finding.medium{{border-left:4px solid #60a5fa}}.finding.info{{border-left:4px solid #64748b}}h2{{margin-top:32px}}h3{{margin:0 0 8px}}h4{{margin:14px 0 4px;color:var(--muted)}}ul{{margin-top:4px}}footer{{margin-top:36px;color:var(--muted);font-size:.9rem}}</style></head><body><main>
<h1>Resource Autopsy</h1><p class="muted">{html.escape(str(snapshot.get('host',{}).get('hostname','unknown')))} · {html.escape(ts)} · kernel {html.escape(str(snapshot.get('host',{}).get('kernel','unknown')))}</p>
<div class="grid"><section class="panel"><h3>CPU busy</h3><strong>{html.escape(str(snapshot.get('cpu',{}).get('utilization_percent','n/a')))}%</strong><p class="muted">Run queue {html.escape(str(snapshot.get('cpu',{}).get('run_queue','n/a')))}</p></section><section class="panel"><h3>RAM used</h3><strong>{html.escape(str(snapshot.get('memory',{}).get('used_percent','n/a')))}%</strong><p class="muted">{format_bytes(snapshot.get('memory',{}).get('used_bytes'))} / {format_bytes(snapshot.get('memory',{}).get('MemTotal'))}</p></section><section class="panel"><h3>Memory PSI</h3><strong>{html.escape(str(snapshot.get('memory',{}).get('pressure',{}).get('some',{}).get('avg10','n/a')))}%</strong><p class="muted">avg10 task stall time</p></section></div>
<h2>Historical trends</h2><div class="charts">{charts}</div><h2>Investigation</h2>{finding_html}<h2>Baseline regression candidates</h2><ul>{regressions or '<li>No baseline regression threshold crossed or no baseline available.</li>'}</ul>
<footer>Resource Autopsy separates measured facts from correlations and unverified hypotheses. Thresholds are heuristics, not causal proof. Per-process network byte attribution is not available in the procfs backend.</footer></main></body></html>'''


def dashboard(snapshot: dict[str, Any], findings: list[dict[str, Any]], count: int, db_path: str) -> str:
    cpu = snapshot.get("cpu", {})
    mem = snapshot.get("memory", {})
    out = ["RESOURCE AUTOPSY  |  live host investigation", f"{snapshot.get('host', {}).get('hostname')}  kernel {snapshot.get('host', {}).get('kernel')}",
           "=" * 76, f"CPU     {_bar(float(cpu.get('utilization_percent') or 0))}  run queue {cpu.get('run_queue')}  steal {cpu.get('steal_percent', 'n/a')}%",
           f"RAM     {_bar(float(mem.get('used_percent') or 0))}  PSI some {_psi_text(mem)}%",
           f"I/O PSI some {snapshot.get('disk', {}).get('pressure', {}).get('some', {}).get('avg10', 'n/a')}%    CPU PSI some {cpu.get('pressure', {}).get('some', {}).get('avg10', 'n/a')}%",
           f"Recorded snapshots: {count}  | DB: {db_path}",
           f"IRQ {snapshot.get('extended', {}).get('cpu', {}).get('irq_total', 'n/a')} | "
           f"softnet drops {snapshot.get('extended', {}).get('network', {}).get('softnet', {}).get('totals', {}).get('dropped', 'n/a')} | "
           f"TCP queued TX {snapshot.get('extended', {}).get('network', {}).get('tcp_queues', {}).get('tx_queue_bytes', 'n/a')} B",
           "", "CURRENT FINDINGS"]
    if not findings:
        out.append("  No configured thresholds crossed. Absence of findings is not proof of health.")
    for f in findings[:6]:
        out.append(f"  [{f['severity'].upper():8}] {f['title']}")
    out.extend(["", "TOP PROCESSES"])
    for p in sorted(snapshot.get("processes", []), key=lambda x: x.get("cpu_percent", 0), reverse=True)[:6]:
        out.append(f"  {p.get('pid'):>7} {p.get('cpu_percent', 0):>6.1f}% {format_bytes(p.get('rss_bytes')):>10}  {p.get('name','')[:28]}")
    return "\n".join(out)


def _psi_text(memory: dict[str, Any]) -> Any:
    return memory.get("pressure", {}).get("some", {}).get("avg10", "n/a")
