"""CLI reporter for NetPulse analysis results."""

from __future__ import annotations

from collections import Counter
from typing import Sequence

from netpulse.core.models import AnalysisSummary, AnomalyAlert


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def _fmt_ts(dt):
    return dt.isoformat() if dt else "n/a"


def render_summary(summary: AnalysisSummary) -> str:
    lines: list[str] = []
    lines.append("NetPulse DNS/Flow Anomaly Inspection Report")
    lines.append("=" * 46)
    lines.append(f"Events analyzed : {summary.total_events}")
    lines.append(f"Unique clients  : {summary.unique_clients}")
    lines.append(f"Unique domains  : {summary.unique_domains}")
    lines.append(f"Time window     : {_fmt_ts(summary.start_time)}  ->  {_fmt_ts(summary.end_time)}")
    lines.append(f"Duration (s)    : {summary.duration_seconds if summary.duration_seconds is not None else 'n/a'}")
    lines.append(f"NXDOMAIN count  : {summary.nxdomain_count}")
    lines.append(f"Baseline used   : {'yes' if summary.baseline_used else 'no'}")
    lines.append("")
    lines.append("Top domains:")
    if summary.top_domains:
        for item in summary.top_domains[:8]:
            lines.append(f"  - {item['domain']}: {item['count']}")
    else:
        lines.append("  - (none)")
    lines.append("")
    lines.append("Top clients:")
    if summary.top_clients:
        for item in summary.top_clients[:8]:
            lines.append(f"  - {item['client_ip']}: {item['count']}")
    else:
        lines.append("  - (none)")
    if summary.notes:
        lines.append("")
        lines.append("Notes:")
        for note in summary.notes:
            lines.append(f"  - {note}")
    return "\n".join(lines)


def render_alerts(alerts: Sequence[AnomalyAlert], *, max_rows: int = 50) -> str:
    lines: list[str] = []
    lines.append("")
    lines.append("Alerts")
    lines.append("-" * 46)
    if not alerts:
        lines.append("No anomalies detected by the configured heuristics.")
        lines.append("Note: absence of alerts is not proof of safety.")
        return "\n".join(lines)

    counts = Counter(a.severity for a in alerts)
    lines.append(
        "Severity counts: "
        + ", ".join(f"{k}={counts.get(k, 0)}" for k in ["high", "medium", "low"])
    )
    lines.append("")
    header = f"{'SEV':<7} {'CONF':<6} {'DETECTOR':<24} {'CLIENT':<15} INDICATOR"
    lines.append(header)
    lines.append("-" * len(header))
    for alert in sorted(alerts, key=lambda a: (SEVERITY_ORDER.get(a.severity, 9), -a.confidence))[:max_rows]:
        indicator = alert.indicator
        if len(indicator) > 60:
            indicator = indicator[:57] + "..."
        lines.append(
            f"{alert.severity.upper():<7} {alert.confidence:>0.2f}   {alert.detector:<24} {alert.client_ip:<15} {indicator}"
        )
        lines.append(f"        -> {alert.description}")
    if len(alerts) > max_rows:
        lines.append(f"... ({len(alerts) - max_rows} more alerts omitted)")
    lines.append("")
    lines.append("Triage reminder: validate alerts against known benign services (CDNs, updates, automation).")
    return "\n".join(lines)


def render_report(summary: AnalysisSummary, alerts: Sequence[AnomalyAlert], *, max_rows: int = 50) -> str:
    return render_summary(summary) + "\n" + render_alerts(alerts, max_rows=max_rows) + "\n"
