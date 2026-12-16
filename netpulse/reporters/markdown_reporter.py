"""Markdown reporter for NetPulse analysis results."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Sequence

from netpulse.core.models import AnalysisSummary, AnomalyAlert


def _esc(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_markdown(summary: AnalysisSummary, alerts: Sequence[AnomalyAlert]) -> str:
    lines: list[str] = []
    lines.append("# NetPulse Investigation Report")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- **Events analyzed:** {summary.total_events}")
    lines.append(f"- **Unique clients:** {summary.unique_clients}")
    lines.append(f"- **Unique domains:** {summary.unique_domains}")
    lines.append(f"- **Time window:** {summary.start_time.isoformat() if summary.start_time else 'n/a'} -> {summary.end_time.isoformat() if summary.end_time else 'n/a'}")
    lines.append(f"- **Duration (seconds):** {summary.duration_seconds if summary.duration_seconds is not None else 'n/a'}")
    lines.append(f"- **NXDOMAIN count:** {summary.nxdomain_count}")
    lines.append(f"- **Baseline used:** {'yes' if summary.baseline_used else 'no'}")
    lines.append("")

    lines.append("## Top Domains")
    lines.append("")
    if summary.top_domains:
        lines.append("| Domain | Count |")
        lines.append("|---|---:|")
        for item in summary.top_domains[:10]:
            lines.append(f"| {_esc(item['domain'])} | {item['count']} |")
    else:
        lines.append("_No domains observed._")
    lines.append("")

    lines.append("## Top Clients")
    lines.append("")
    if summary.top_clients:
        lines.append("| Client IP | Count |")
        lines.append("|---|---:|")
        for item in summary.top_clients[:10]:
            lines.append(f"| {_esc(item['client_ip'])} | {item['count']} |")
    else:
        lines.append("_No clients observed._")
    lines.append("")

    lines.append("## Alerts")
    lines.append("")
    if not alerts:
        lines.append("No anomalies detected by the configured heuristics. This is not proof of safety; tune thresholds to your environment.")
    else:
        counts = Counter(a.severity for a in alerts)
        lines.append(
            f"**Severity counts:** high={counts.get('high', 0)}, medium={counts.get('medium', 0)}, low={counts.get('low', 0)}"
        )
        lines.append("")
        lines.append("| Severity | Confidence | Detector | Client | Indicator | Description | Recommended action |")
        lines.append("|---|---:|---|---|---|---|---|")
        for a in alerts:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _esc(a.severity.upper()),
                        f"{a.confidence:.2f}",
                        _esc(a.detector),
                        _esc(a.client_ip),
                        _esc(a.indicator),
                        _esc(a.description),
                        _esc(a.recommended_action),
                    ]
                )
                + " |"
            )
    lines.append("")

    if summary.notes:
        lines.append("## Notes")
        lines.append("")
        for note in summary.notes:
            lines.append(f"- {note}")
        lines.append("")

    lines.append("## Analyst Triage Guidance")
    lines.append("")
    lines.append("- Validate high-entropy domains against known CDN/cloud/vendor patterns before escalating.")
    lines.append("- Periodic DNS intervals can be benign (updates, health checks, sync agents); confirm owning process/service.")
    lines.append("- NXDOMAIN bursts may indicate misconfiguration or stale discovery as well as suspicious generation patterns.")
    lines.append("- Correlate with endpoint/process, resolver, proxy, and DHCP logs for context.")
    lines.append("")
    return "\n".join(lines)


def write_markdown(path: str | Path, summary: AnalysisSummary, alerts: Sequence[AnomalyAlert]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(summary, alerts), encoding="utf-8")
    return path
