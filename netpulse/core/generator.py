"""Deterministic synthetic DNS telemetry generator.

Generates safe, offline sample data that mixes benign baseline traffic with
clearly labeled/simulated anomaly scenarios for testing and demos. The output
is synthetic and does not perform any network activity.
"""

from __future__ import annotations

import csv
import json
import random
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence

from .models import DnsEvent


BENIGN_DOMAINS = [
    "example.com",
    "intranet.example.com",
    "mail.example.com",
    "www.example.com",
    "api.example.com",
    "update.service.local",
    "ntp.service.local",
    "docs.example.org",
    "cdn.assets.example.com",
    "portal.example.net",
]

CLIENTS = ["10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.20"]
DNS_SERVER = "10.0.0.53"


def _event(ts: datetime, client: str, query: str, qtype: str = "A", rcode: str = "NOERROR", answer: str = "93.184.216.34") -> DnsEvent:
    return DnsEvent(
        timestamp=ts,
        client_ip=client,
        query=query,
        qtype=qtype,
        response_code=rcode,
        server_ip=DNS_SERVER,
        answer=answer if rcode == "NOERROR" else "",
        source="synthetic",
    )


def generate_normal_traffic(
    *,
    start: datetime,
    duration_minutes: int = 60,
    seed: int = 42,
    clients: Sequence[str] = CLIENTS[:3],
    domains: Sequence[str] = BENIGN_DOMAINS,
    qpm_per_client: int = 3,
) -> List[DnsEvent]:
    """Generate benign-looking DNS traffic with mild randomness."""
    rng = random.Random(seed)
    events: List[DnsEvent] = []
    for minute in range(duration_minutes):
        base = start + timedelta(minutes=minute)
        for client in clients:
            for _ in range(qpm_per_client):
                offset = rng.randint(0, 59)
                domain = rng.choice(list(domains))
                # occasional www/api variation
                if rng.random() < 0.1:
                    domain = f"www.{domain}" if not domain.startswith("www.") else domain
                events.append(_event(base + timedelta(seconds=offset), client, domain))
    events.sort(key=lambda e: e.timestamp)
    return events


def inject_rate_spike(
    events: List[DnsEvent],
    *,
    client: str = "10.0.0.66",
    start: datetime,
    count: int = 120,
    domain: str = "api.example.com",
) -> List[DnsEvent]:
    """Inject a burst of queries from a single client within one minute."""
    spike = [_event(start + timedelta(seconds=i % 60, milliseconds=(i * 10) % 1000), client, domain) for i in range(count)]
    return sorted(events + spike, key=lambda e: e.timestamp)


def inject_periodic_beaconing(
    events: List[DnsEvent],
    *,
    client: str = "10.0.0.77",
    start: datetime,
    interval_seconds: int = 60,
    count: int = 20,
    domain: str = "status.beacon-sim.example.net",
) -> List[DnsEvent]:
    """Inject regular-interval queries (simulated beacon-like cadence).

    This is synthetic and uses a documentation-only domain name.
    """
    beacon = []
    for i in range(count):
        # tiny deterministic jitter to mimic real schedulers but keep periodicity
        jitter = (i % 2) * 1
        beacon.append(_event(start + timedelta(seconds=i * interval_seconds + jitter), client, domain))
    return sorted(events + beacon, key=lambda e: e.timestamp)


def inject_high_entropy_subdomains(
    events: List[DnsEvent],
    *,
    client: str = "10.0.0.88",
    start: datetime,
    count: int = 12,
    base_domain: str = "telemetry-sim.example.net",
) -> List[DnsEvent]:
    """Inject queries with long/high-entropy labels (synthetic)."""
    rng = random.Random(99)
    injected = []
    for i in range(count):
        label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(28))
        q = f"{label}.{i:02d}.{base_domain}"
        injected.append(_event(start + timedelta(seconds=i * 30), client, q))
    return sorted(events + injected, key=lambda e: e.timestamp)


def inject_nxdomain_burst(
    events: List[DnsEvent],
    *,
    client: str = "10.0.0.99",
    start: datetime,
    count: int = 30,
    base: str = "lookup-sim.example.net",
) -> List[DnsEvent]:
    """Inject many NXDOMAIN responses (synthetic DGA-like/misconfig simulation)."""
    rng = random.Random(123)
    injected = []
    for i in range(count):
        label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(10))
        q = f"{label}{i}.{base}"
        injected.append(_event(start + timedelta(seconds=i * 5), client, q, rcode="NXDOMAIN", answer=""))
    return sorted(events + injected, key=lambda e: e.timestamp)


def generate_sample_dataset(*, seed: int = 42) -> List[DnsEvent]:
    """Generate a mixed dataset: normal traffic plus simulated anomalies."""
    start = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    events = generate_normal_traffic(start=start, duration_minutes=60, seed=seed, qpm_per_client=2)
    events = inject_rate_spike(events, start=start + timedelta(minutes=20), count=120)
    events = inject_periodic_beaconing(events, start=start + timedelta(minutes=5), interval_seconds=60, count=25)
    events = inject_high_entropy_subdomains(events, start=start + timedelta(minutes=10), count=12)
    events = inject_nxdomain_burst(events, start=start + timedelta(minutes=35), count=30)
    return events


def write_csv(events: Sequence[DnsEvent], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["timestamp", "client_ip", "query", "qtype", "response_code", "server_ip", "answer"]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for e in events:
            writer.writerow(
                {
                    "timestamp": e.timestamp.isoformat(),
                    "client_ip": e.client_ip,
                    "query": e.query,
                    "qtype": e.qtype,
                    "response_code": e.response_code,
                    "server_ip": e.server_ip or "",
                    "answer": e.answer or "",
                }
            )
    return path


def write_jsonl(events: Sequence[DnsEvent], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for e in events:
            row = {
                "timestamp": e.timestamp.isoformat(),
                "client_ip": e.client_ip,
                "query": e.query,
                "qtype": e.qtype,
                "response_code": e.response_code,
                "server_ip": e.server_ip,
                "answer": e.answer,
            }
            f.write(json.dumps(row, sort_keys=True) + "\n")
    return path
