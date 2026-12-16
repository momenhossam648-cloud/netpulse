"""Baseline profiling for DNS telemetry.

A baseline captures "normal" behavior observed in benign traffic so detectors
can flag deviations with better context (and fewer false positives).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from .models import DnsEvent


@dataclass(slots=True)
class BaselineProfile:
    """Summary of benign/expected DNS behavior."""

    total_events: int
    window_seconds: float
    global_qpm: float
    per_client_qpm: Dict[str, float]
    per_client_domain_qpm: Dict[str, float]  # key: client|domain
    nxdomain_ratio: float
    known_domains: set[str] = field(default_factory=set)
    known_clients: set[str] = field(default_factory=set)
    top_domains: List[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_events": self.total_events,
            "window_seconds": round(self.window_seconds, 3),
            "global_qpm": round(self.global_qpm, 4),
            "per_client_qpm": {k: round(v, 4) for k, v in self.per_client_qpm.items()},
            "nxdomain_ratio": round(self.nxdomain_ratio, 4),
            "known_domain_count": len(self.known_domains),
            "known_client_count": len(self.known_clients),
            "top_domains": self.top_domains[:10],
            "generated_at": self.generated_at.isoformat(),
            "notes": self.notes,
        }

    @property
    def avg_client_qpm(self) -> float:
        if not self.per_client_qpm:
            return 0.0
        return sum(self.per_client_qpm.values()) / len(self.per_client_qpm)

    @property
    def max_client_qpm(self) -> float:
        if not self.per_client_qpm:
            return 0.0
        return max(self.per_client_qpm.values())


def _window_seconds(events: Sequence[DnsEvent]) -> float:
    if len(events) < 2:
        return 60.0
    start = min(e.timestamp for e in events)
    end = max(e.timestamp for e in events)
    span = (end - start).total_seconds()
    # Avoid zero/near-zero windows; floor to 60s for stability.
    return max(span, 60.0)


def build_baseline(events: Sequence[DnsEvent], *, notes: Optional[List[str]] = None) -> BaselineProfile:
    """Build a baseline profile from observed (ideally benign) events."""
    if not events:
        return BaselineProfile(
            total_events=0,
            window_seconds=60.0,
            global_qpm=0.0,
            per_client_qpm={},
            per_client_domain_qpm={},
            nxdomain_ratio=0.0,
            notes=(notes or []) + ["Empty baseline: no events provided."],
        )

    window = _window_seconds(events)
    minutes = window / 60.0
    client_counts: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    client_domain_counts: Counter[str] = Counter()
    nxdomain = 0
    for e in events:
        client_counts[e.client_ip] += 1
        domain_counts[e.base_domain] += 1
        client_domain_counts[f"{e.client_ip}|{e.base_domain}"] += 1
        if e.is_nxdomain:
            nxdomain += 1

    per_client_qpm = {ip: count / minutes for ip, count in client_counts.items()}
    per_client_domain_qpm = {k: count / minutes for k, count in client_domain_counts.items()}
    global_qpm = len(events) / minutes
    nxdomain_ratio = nxdomain / len(events)

    profile = BaselineProfile(
        total_events=len(events),
        window_seconds=window,
        global_qpm=global_qpm,
        per_client_qpm=per_client_qpm,
        per_client_domain_qpm=per_client_domain_qpm,
        nxdomain_ratio=nxdomain_ratio,
        known_domains=set(domain_counts.keys()),
        known_clients=set(client_counts.keys()),
        top_domains=[d for d, _ in domain_counts.most_common(10)],
        notes=notes or [],
    )
    return profile


def baseline_from_domain_counts(
    domain_counts: Dict[str, int],
    *,
    window_seconds: float = 3600.0,
    nxdomain_ratio: float = 0.01,
) -> BaselineProfile:
    """Convenience constructor for tests/tuning with aggregate counts."""
    minutes = max(window_seconds / 60.0, 1.0)
    total = sum(domain_counts.values())
    return BaselineProfile(
        total_events=total,
        window_seconds=window_seconds,
        global_qpm=total / minutes,
        per_client_qpm={},
        per_client_domain_qpm={},
        nxdomain_ratio=nxdomain_ratio,
        known_domains=set(domain_counts.keys()),
        known_clients=set(),
        top_domains=sorted(domain_counts, key=domain_counts.get, reverse=True)[:10],
        notes=["Constructed from aggregate domain counts."],
    )
