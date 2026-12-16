"""Modular anomaly detectors for DNS telemetry.

Detectors are defensive and explainable. They emit AnomalyAlert objects with
evidence and confidence scores rather than definitive verdicts. All analysis
is performed on provided logs (offline) - no network activity is performed.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from statistics import mean, pstdev
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .baseline import BaselineProfile
from .entropy import score_domain_for_suspicious_subdomain
from .models import AnomalyAlert, DnsEvent


@dataclass(slots=True)
class DetectorConfig:
    """Configuration/thresholds for detectors.

    Defaults are conservative and meant to be tuned per environment.
    """

    # Rate spike
    rate_window_seconds: int = 60
    rate_min_count: int = 20
    rate_multiplier: float = 4.0
    rate_absolute_qpm: float = 60.0  # fallback when no baseline

    # Beaconing
    beacon_min_events: int = 8
    beacon_interval_tolerance_seconds: float = 5.0
    beacon_min_interval_seconds: float = 10.0
    beacon_max_interval_seconds: float = 1800.0
    beacon_max_jitter_ratio: float = 0.15

    # High entropy / suspicious subdomains
    entropy_threshold: float = 3.5
    entropy_score_threshold: float = 0.65
    entropy_min_label_length: int = 12

    # NXDOMAIN burst
    nxdomain_window_seconds: int = 120
    nxdomain_min_count: int = 10
    nxdomain_ratio_threshold: float = 0.35
    nxdomain_baseline_multiplier: float = 5.0


def _severity_from_confidence(confidence: float) -> str:
    if confidence >= 0.85:
        return "high"
    if confidence >= 0.65:
        return "medium"
    return "low"


from datetime import timedelta


def _fixed_windows(events: Sequence[DnsEvent], window_seconds: int) -> List[Tuple[datetime, datetime, List[DnsEvent]]]:
    """Split events into non-overlapping fixed windows."""
    if not events:
        return []
    ordered = sorted(events, key=lambda e: e.timestamp)
    windows: List[Tuple[datetime, datetime, List[DnsEvent]]] = []
    start = ordered[0].timestamp
    end_limit = ordered[-1].timestamp
    while start <= end_limit:
        end = start + timedelta(seconds=window_seconds)
        bucket = [e for e in ordered if start <= e.timestamp < end]
        windows.append((start, end, bucket))
        start = end
    return windows


def detect_query_rate_spikes(
    events: Sequence[DnsEvent],
    *,
    baseline: Optional[BaselineProfile] = None,
    config: Optional[DetectorConfig] = None,
) -> List[AnomalyAlert]:
    """Detect clients with unusually high query rates.

    Compares per-client queries-per-minute in fixed windows against either a
    learned baseline or an absolute fallback threshold.
    """
    cfg = config or DetectorConfig()
    alerts: List[AnomalyAlert] = []
    if not events:
        return alerts

    by_client: Dict[str, List[DnsEvent]] = defaultdict(list)
    for e in events:
        by_client[e.client_ip].append(e)

    window_minutes = max(cfg.rate_window_seconds / 60.0, 1 / 60)
    for client, client_events in by_client.items():
        for start, end, window_events in _fixed_windows(client_events, cfg.rate_window_seconds):
            count = len(window_events)
            if count == 0:
                continue
            qpm = count / window_minutes
            baseline_qpm = None
            if baseline and client in baseline.per_client_qpm:
                baseline_qpm = baseline.per_client_qpm[client]
            elif baseline and baseline.per_client_qpm:
                baseline_qpm = baseline.avg_client_qpm
            elif baseline:
                baseline_qpm = baseline.global_qpm / max(len(baseline.known_clients), 1)

            triggered = False
            reason = ""
            threshold_desc = ""
            if count >= cfg.rate_min_count:
                if baseline_qpm is not None and baseline_qpm > 0:
                    if qpm >= max(baseline_qpm * cfg.rate_multiplier, baseline_qpm + 10):
                        triggered = True
                        reason = "exceeds baseline-derived rate"
                        threshold_desc = f"baseline_qpm={baseline_qpm:.2f}, multiplier={cfg.rate_multiplier}"
                elif qpm >= cfg.rate_absolute_qpm:
                    triggered = True
                    reason = "exceeds absolute fallback rate threshold"
                    threshold_desc = f"absolute_qpm_threshold={cfg.rate_absolute_qpm:.2f}"

            if triggered:
                ratio = (qpm / baseline_qpm) if baseline_qpm else (qpm / max(cfg.rate_absolute_qpm, 1.0))
                confidence = min(0.99, 0.55 + min(ratio / 10.0, 0.35) + min(count / 200.0, 0.1))
                alerts.append(
                    AnomalyAlert(
                        detector="query_rate_spike",
                        severity=_severity_from_confidence(confidence),
                        confidence=confidence,
                        client_ip=client,
                        indicator=client,
                        description=(
                            f"Client {client} produced {count} DNS queries in {cfg.rate_window_seconds}s "
                            f"({qpm:.1f} qpm), which {reason}."
                        ),
                        evidence={
                            "window_start": start.isoformat(),
                            "window_end": end.isoformat(),
                            "query_count": count,
                            "qpm": round(qpm, 3),
                            "baseline_qpm": round(baseline_qpm, 3) if baseline_qpm is not None else None,
                            "threshold": threshold_desc,
                            "top_domains": [d for d, _ in Counter(e.base_domain for e in window_events).most_common(5)],
                        },
                        recommended_action=(
                            "Review the source host/process for legitimate bulk lookups (updates, scans by admins, "
                            "misconfigured resolvers). Correlate with endpoint and DNS resolver logs."
                        ),
                        mitre_hint="T1071.004 (DNS) - observe only; validate context",
                    )
                )
    return alerts


def _interval_stats(timestamps: List[datetime]) -> Optional[Dict[str, float]]:
    if len(timestamps) < 3:
        return None
    ordered = sorted(timestamps)
    deltas = [(ordered[i] - ordered[i - 1]).total_seconds() for i in range(1, len(ordered))]
    if not deltas:
        return None
    avg = mean(deltas)
    sd = pstdev(deltas) if len(deltas) > 1 else 0.0
    jitter_ratio = (sd / avg) if avg > 0 else 1.0
    return {
        "count": float(len(ordered)),
        "avg_interval_seconds": avg,
        "stddev_seconds": sd,
        "jitter_ratio": jitter_ratio,
        "min_interval_seconds": min(deltas),
        "max_interval_seconds": max(deltas),
    }


def detect_periodic_beaconing(
    events: Sequence[DnsEvent],
    *,
    baseline: Optional[BaselineProfile] = None,
    config: Optional[DetectorConfig] = None,
) -> List[AnomalyAlert]:
    """Detect regular, machine-like query intervals per client+domain pair.

    This looks for low-jitter periodicity. Legitimate automation (NTP-adjacent
    checks, update agents, health probes) can also be periodic, so alerts are
    confidence-scored and should be validated against known software.
    """
    cfg = config or DetectorConfig()
    alerts: List[AnomalyAlert] = []
    groups: Dict[str, List[DnsEvent]] = defaultdict(list)
    for e in events:
        groups[f"{e.client_ip}|{e.base_domain}"] += [e]

    for key, group in groups.items():
        if len(group) < cfg.beacon_min_events:
            continue
        stats = _interval_stats([e.timestamp for e in group])
        if not stats:
            continue
        avg = stats["avg_interval_seconds"]
        jitter = stats["jitter_ratio"]
        if not (cfg.beacon_min_interval_seconds <= avg <= cfg.beacon_max_interval_seconds):
            continue
        if jitter > cfg.beacon_max_jitter_ratio:
            continue
        client, domain = key.split("|", 1)
        # Confidence increases with more samples and lower jitter.
        confidence = 0.6 + min((stats["count"] - cfg.beacon_min_events) / 40.0, 0.25)
        confidence += max(0.0, (cfg.beacon_max_jitter_ratio - jitter) / max(cfg.beacon_max_jitter_ratio, 0.001)) * 0.15
        # Discount when the domain is a known baseline domain (common benign automation).
        if baseline and domain in baseline.known_domains:
            confidence *= 0.75
        # Discount very common low-rate "once per minute/hour" patterns when jitter is exactly zero
        # but volume is tiny; still report but lower confidence.
        if stats["count"] <= cfg.beacon_min_events + 2 and jitter == 0.0 and baseline and domain in baseline.known_domains:
            confidence *= 0.8
        confidence = min(confidence, 0.98)
        alerts.append(
            AnomalyAlert(
                detector="periodic_beaconing",
                severity=_severity_from_confidence(confidence),
                confidence=confidence,
                client_ip=client,
                indicator=domain,
                description=(
                    f"Client {client} queried {domain} at regular intervals (~{avg:.1f}s avg, "
                    f"jitter ratio {jitter:.3f}) over {int(stats['count'])} events."
                ),
                evidence={
                    "domain": domain,
                    "event_count": int(stats["count"]),
                    "avg_interval_seconds": round(avg, 3),
                    "stddev_seconds": round(stats["stddev_seconds"], 3),
                    "jitter_ratio": round(jitter, 4),
                    "min_interval_seconds": round(stats["min_interval_seconds"], 3),
                    "max_interval_seconds": round(stats["max_interval_seconds"], 3),
                    "first_seen": min(e.timestamp for e in group).isoformat(),
                    "last_seen": max(e.timestamp for e in group).isoformat(),
                    "known_in_baseline": bool(baseline and domain in baseline.known_domains),
                },
                recommended_action=(
                    "Confirm whether the domain/interval matches known benign automation or update checks. "
                    "If unknown, review the originating host and resolver logs for related activity."
                ),
                mitre_hint="T1071.004 / T1568 (pattern observation only)",
            )
        )
    return alerts


def detect_high_entropy_domains(
    events: Sequence[DnsEvent],
    *,
    baseline: Optional[BaselineProfile] = None,
    config: Optional[DetectorConfig] = None,
) -> List[AnomalyAlert]:
    """Detect unusually high-entropy or long subdomain labels.

    Uses transparent heuristics (entropy, length, digit ratio). Known baseline
    domains are discounted to reduce false positives.
    """
    cfg = config or DetectorConfig()
    alerts: List[AnomalyAlert] = []
    seen: set[str] = set()
    for e in events:
        if e.base_domain in seen:
            # still analyze unique full queries to avoid noisy duplicates, but keep cheap
            pass
        if baseline and e.base_domain in baseline.known_domains and len(e.subdomain) < cfg.entropy_min_label_length:
            continue
        score = score_domain_for_suspicious_subdomain(
            e.query_lower,
            entropy_threshold=cfg.entropy_threshold,
            min_label_length=cfg.entropy_min_label_length,
        )
        if score.score < cfg.entropy_score_threshold or not score.suspicious_label:
            continue
        # Discount if domain is explicitly in baseline top domains.
        confidence = score.score
        if baseline and e.base_domain in baseline.known_domains:
            confidence *= 0.75
        confidence = min(max(confidence, 0.0), 0.99)
        key = f"{e.client_ip}|{e.query_lower}|{score.suspicious_label}"
        if key in seen:
            continue
        seen.add(key)
        alerts.append(
            AnomalyAlert(
                detector="high_entropy_subdomain",
                severity=_severity_from_confidence(confidence),
                confidence=confidence,
                client_ip=e.client_ip,
                indicator=e.query_lower,
                description=(
                    f"Query '{e.query_lower}' contains suspicious subdomain label '{score.suspicious_label}' "
                    f"(score {score.score:.2f}). Reasons: {', '.join(score.reasons) if score.reasons else 'n/a'}."
                ),
                evidence={
                    "query": e.query_lower,
                    "base_domain": e.base_domain,
                    "suspicious_label": score.suspicious_label,
                    "score": score.score,
                    "reasons": score.reasons,
                    "features": score.features,
                    "first_seen": e.timestamp.isoformat(),
                    "known_in_baseline": bool(baseline and e.base_domain in baseline.known_domains),
                    "note": "High entropy alone is not malicious; verify against CDN/cloud/vendor patterns.",
                },
                recommended_action=(
                    "Check if the base domain belongs to a known CDN/cloud provider or vendor. "
                    "If unfamiliar, review host/process context and related DNS queries."
                ),
                mitre_hint="T1071.004 / T1568.002 (heuristic indicator)",
            )
        )
    return alerts


def detect_nxdomain_bursts(
    events: Sequence[DnsEvent],
    *,
    baseline: Optional[BaselineProfile] = None,
    config: Optional[DetectorConfig] = None,
) -> List[AnomalyAlert]:
    """Detect bursts of NXDOMAIN responses for a client.

    NXDOMAIN bursts can indicate DGA-like behavior, misconfiguration, or stale
    service discovery. The detector uses both absolute thresholds and baseline
    NXDOMAIN ratio when available.
    """
    cfg = config or DetectorConfig()
    alerts: List[AnomalyAlert] = []
    from datetime import timedelta

    by_client: Dict[str, List[DnsEvent]] = defaultdict(list)
    for e in events:
        by_client[e.client_ip].append(e)

    baseline_ratio = baseline.nxdomain_ratio if baseline else 0.0
    for client, client_events in by_client.items():
        ordered = sorted(client_events, key=lambda e: e.timestamp)
        # Use non-overlapping windows anchored at each NXDOMAIN event to avoid
        # producing dozens of overlapping alerts for the same burst.
        consumed_until = None
        for e in ordered:
            if consumed_until is not None and e.timestamp < consumed_until:
                continue
            window_start = e.timestamp
            window_end = window_start + timedelta(seconds=cfg.nxdomain_window_seconds)
            window = [ev for ev in ordered if window_start <= ev.timestamp < window_end]
            if not window:
                continue
            nx = [ev for ev in window if ev.is_nxdomain]
            ratio = len(nx) / len(window)
            threshold_ratio = max(cfg.nxdomain_ratio_threshold, baseline_ratio * cfg.nxdomain_baseline_multiplier)
            if len(nx) >= cfg.nxdomain_min_count and ratio >= threshold_ratio:
                confidence = 0.6 + min(len(nx) / 50.0, 0.2) + min(max(ratio - threshold_ratio, 0) / 0.5, 0.15)
                confidence = min(confidence, 0.98)
                distinct_domains = len({ev.base_domain for ev in nx})
                alerts.append(
                    AnomalyAlert(
                        detector="nxdomain_burst",
                        severity=_severity_from_confidence(confidence),
                        confidence=confidence,
                        client_ip=client,
                        indicator=client,
                        description=(
                            f"Client {client} produced {len(nx)} NXDOMAIN responses out of {len(window)} queries "
                            f"({ratio:.0%}) in a {cfg.nxdomain_window_seconds}s window."
                        ),
                        evidence={
                            "window_start": window_start.isoformat(),
                            "window_end": window_end.isoformat(),
                            "nxdomain_count": len(nx),
                            "total_count": len(window),
                            "nxdomain_ratio": round(ratio, 4),
                            "threshold_ratio": round(threshold_ratio, 4),
                            "baseline_nxdomain_ratio": round(baseline_ratio, 4),
                            "distinct_nxdomain_base_domains": distinct_domains,
                            "sample_queries": [ev.query_lower for ev in nx[:10]],
                        },
                        recommended_action=(
                            "Check for mistyped domains, stale service discovery, or misconfigured applications. "
                            "If many distinct/random domains are involved, escalate for endpoint review."
                        ),
                        mitre_hint="T1568.002 (DGA) - heuristic only",
                    )
                )
                # Skip events already covered by this window to prevent duplicate alerts.
                consumed_until = window_end
    return alerts


def run_all_detectors(
    events: Sequence[DnsEvent],
    *,
    baseline: Optional[BaselineProfile] = None,
    config: Optional[DetectorConfig] = None,
) -> List[AnomalyAlert]:
    """Run all configured detectors and return combined alerts."""
    cfg = config or DetectorConfig()
    alerts: List[AnomalyAlert] = []
    alerts.extend(detect_query_rate_spikes(events, baseline=baseline, config=cfg))
    alerts.extend(detect_periodic_beaconing(events, baseline=baseline, config=cfg))
    alerts.extend(detect_high_entropy_domains(events, baseline=baseline, config=cfg))
    alerts.extend(detect_nxdomain_bursts(events, baseline=baseline, config=cfg))
    # Sort by severity/confidence then time-insensitive fields.
    sev_order = {"high": 0, "medium": 1, "low": 2}
    alerts.sort(key=lambda a: (sev_order.get(a.severity, 9), -a.confidence, a.detector, a.client_ip))
    return alerts
