from __future__ import annotations

from datetime import datetime, timedelta, timezone

from netpulse.core.baseline import build_baseline
from netpulse.core.models import DnsEvent


def _ev(ts, client, query, rcode="NOERROR"):
    return DnsEvent(timestamp=ts, client_ip=client, query=query, response_code=rcode, qtype="A")


def test_build_baseline_profiles_clients_and_domains():
    start = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    events = []
    for i in range(30):
        events.append(_ev(start + timedelta(seconds=i * 10), "10.0.0.10", "www.example.com"))
        events.append(_ev(start + timedelta(seconds=i * 10), "10.0.0.11", "api.example.com"))
    events.append(_ev(start + timedelta(seconds=5), "10.0.0.10", "missing.example.com", rcode="NXDOMAIN"))

    profile = build_baseline(events)
    assert profile.total_events == 61
    assert "10.0.0.10" in profile.known_clients
    assert "example.com" in profile.known_domains
    assert profile.global_qpm > 0
    assert profile.per_client_qpm["10.0.0.10"] > 0
    assert 0 < profile.nxdomain_ratio < 0.1


def test_build_baseline_empty():
    profile = build_baseline([])
    assert profile.total_events == 0
    assert profile.global_qpm == 0.0
    assert profile.notes
