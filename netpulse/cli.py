"""Command-line interface for NetPulse.

Defensive/offline-only DNS telemetry inspection.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Sequence

from netpulse import __version__
from netpulse.core.baseline import BaselineProfile, build_baseline
from netpulse.core.detectors import DetectorConfig, run_all_detectors
from netpulse.core.generator import generate_sample_dataset, write_csv, write_jsonl
from netpulse.core.models import AnalysisSummary, DnsEvent
from netpulse.parsers.dns_log_parser import ParseResult, parse_file
from netpulse.reporters.cli_reporter import render_report
from netpulse.reporters.json_reporter import write_json
from netpulse.reporters.markdown_reporter import write_markdown


def _build_summary(events: Sequence[DnsEvent], alerts, *, baseline: Optional[BaselineProfile], parse_result: Optional[ParseResult] = None) -> AnalysisSummary:
    if events:
        start = min(e.timestamp for e in events)
        end = max(e.timestamp for e in events)
    else:
        start = end = None
    domain_counts = Counter(e.base_domain for e in events)
    client_counts = Counter(e.client_ip for e in events)
    alert_counts = Counter(a.severity for a in alerts)
    notes: List[str] = []
    if parse_result and parse_result.errors:
        notes.append(f"Skipped {len(parse_result.errors)} malformed/unparsed line(s). See --verbose for details in logs.")
    if not events:
        notes.append("No events were parsed; check input format/path.")
    notes.append("Heuristic detections require analyst validation; benign services can resemble anomalies.")
    return AnalysisSummary(
        total_events=len(events),
        unique_clients=len(client_counts),
        unique_domains=len(domain_counts),
        start_time=start,
        end_time=end,
        nxdomain_count=sum(1 for e in events if e.is_nxdomain),
        top_domains=[{"domain": d, "count": c} for d, c in domain_counts.most_common(10)],
        top_clients=[{"client_ip": ip, "count": c} for ip, c in client_counts.most_common(10)],
        alert_counts=dict(alert_counts),
        baseline_used=baseline is not None,
        notes=notes,
    )


def _load_baseline(path: Optional[str]) -> Optional[BaselineProfile]:
    if not path:
        return None
    result = parse_file(path)
    profile = build_baseline(result.events, notes=[f"Baseline learned from {path} ({len(result.events)} events)."])
    if result.errors:
        profile.notes.append(f"Baseline input had {len(result.errors)} parse error(s) that were skipped.")
    return profile


def _config_from_args(args: argparse.Namespace) -> DetectorConfig:
    return DetectorConfig(
        rate_window_seconds=args.rate_window_seconds,
        rate_min_count=args.rate_min_count,
        rate_multiplier=args.rate_multiplier,
        rate_absolute_qpm=args.rate_absolute_qpm,
        beacon_min_events=args.beacon_min_events,
        beacon_interval_tolerance_seconds=args.beacon_tolerance_seconds,
        beacon_max_jitter_ratio=args.beacon_max_jitter_ratio,
        entropy_threshold=args.entropy_threshold,
        entropy_score_threshold=args.entropy_score_threshold,
        nxdomain_window_seconds=args.nxdomain_window_seconds,
        nxdomain_min_count=args.nxdomain_min_count,
        nxdomain_ratio_threshold=args.nxdomain_ratio_threshold,
    )


def cmd_inspect(args: argparse.Namespace) -> int:
    parse_result = parse_file(args.input, fmt=args.format)
    events = parse_result.events
    baseline = _load_baseline(args.baseline)
    config = _config_from_args(args)
    alerts = run_all_detectors(events, baseline=baseline, config=config)
    summary = _build_summary(events, alerts, baseline=baseline, parse_result=parse_result)

    report_text = render_report(summary, alerts, max_rows=args.max_alerts)
    print(report_text)

    if args.verbose and parse_result.errors:
        print("Parse errors (skipped lines):")
        for err in parse_result.errors[:50]:
            print(f"  line {err.line_number}: {err.error} :: {err.line}")
        if len(parse_result.errors) > 50:
            print(f"  ... {len(parse_result.errors) - 50} more")

    if args.json_out:
        out = write_json(args.json_out, summary, alerts)
        print(f"JSON report written to: {out}")
    if args.markdown_out:
        out = write_markdown(args.markdown_out, summary, alerts)
        print(f"Markdown report written to: {out}")

    # Exit code: 2 if high-severity alerts, 1 if any alerts, 0 if none.
    if any(a.severity == "high" for a in alerts):
        return 2 if args.strict_exit else 0
    if alerts:
        return 1 if args.strict_exit else 0
    return 0


def cmd_generate_samples(args: argparse.Namespace) -> int:
    events = generate_sample_dataset(seed=args.seed)
    out = Path(args.output)
    if out.suffix.lower() == ".jsonl":
        path = write_jsonl(events, out)
    else:
        # default to csv
        if out.suffix.lower() != ".csv":
            out = out.with_suffix(".csv")
        path = write_csv(events, out)
    print(f"Wrote {len(events)} synthetic DNS events to: {path}")
    print("Note: data is synthetic and for defensive testing only.")
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    parse_result = parse_file(args.input, fmt=args.format)
    events = parse_result.events
    summary = _build_summary(events, [], baseline=None, parse_result=parse_result)
    # Print only summary portion via reporter (no alerts)
    print(render_report(summary, [], max_rows=0))
    if args.json_out:
        out = write_json(args.json_out, summary, [])
        print(f"JSON report written to: {out}")
    if args.markdown_out:
        out = write_markdown(args.markdown_out, summary, [])
        print(f"Markdown report written to: {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netpulse",
        description="NetPulse - Defensive DNS & Network Flow Anomaly Inspector (offline log analysis).",
    )
    parser.add_argument("--version", action="version", version=f"netpulse {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect a DNS log file for anomalies")
    p_inspect.add_argument("input", help="Path to DNS log file (csv/jsonl/log)")
    p_inspect.add_argument("--format", choices=["csv", "jsonl", "log"], help="Input format (auto-detected by default)")
    p_inspect.add_argument("--baseline", help="Optional baseline DNS log (benign) used for deviation-aware thresholds")
    p_inspect.add_argument("--json-out", help="Write JSON report to this path")
    p_inspect.add_argument("--markdown-out", help="Write Markdown report to this path")
    p_inspect.add_argument("--max-alerts", type=int, default=50, help="Max alerts to display in CLI output")
    p_inspect.add_argument("--verbose", action="store_true", help="Show parse errors/details")
    p_inspect.add_argument("--strict-exit", action="store_true", help="Use non-zero exit code when alerts are found (CI/useful for scripted checks)")

    # Detector thresholds
    p_inspect.add_argument("--rate-window-seconds", type=int, default=60)
    p_inspect.add_argument("--rate-min-count", type=int, default=20)
    p_inspect.add_argument("--rate-multiplier", type=float, default=4.0)
    p_inspect.add_argument("--rate-absolute-qpm", type=float, default=60.0)
    p_inspect.add_argument("--beacon-min-events", type=int, default=8)
    p_inspect.add_argument("--beacon-tolerance-seconds", type=float, default=5.0)
    p_inspect.add_argument("--beacon-max-jitter-ratio", type=float, default=0.15)
    p_inspect.add_argument("--entropy-threshold", type=float, default=3.5)
    p_inspect.add_argument("--entropy-score-threshold", type=float, default=0.65)
    p_inspect.add_argument("--nxdomain-window-seconds", type=int, default=120)
    p_inspect.add_argument("--nxdomain-min-count", type=int, default=10)
    p_inspect.add_argument("--nxdomain-ratio-threshold", type=float, default=0.35)
    p_inspect.set_defaults(func=cmd_inspect)

    p_gen = sub.add_parser("generate-samples", help="Generate synthetic DNS sample data (safe/offline)")
    p_gen.add_argument("--output", "-o", default="sample_data/sample_dns.csv", help="Output file (.csv or .jsonl)")
    p_gen.add_argument("--seed", type=int, default=42, help="Random seed for deterministic output")
    p_gen.set_defaults(func=cmd_generate_samples)

    p_sum = sub.add_parser("summary", help="Show summary metrics for a DNS log without running detectors")
    p_sum.add_argument("input", help="Path to DNS log file")
    p_sum.add_argument("--format", choices=["csv", "jsonl", "log"], help="Input format (auto-detected by default)")
    p_sum.add_argument("--json-out", help="Write JSON summary report")
    p_sum.add_argument("--markdown-out", help="Write Markdown summary report")
    p_sum.set_defaults(func=cmd_summary)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
