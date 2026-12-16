from __future__ import annotations

from datetime import datetime, timedelta, timezone

from netpulse.core.baseline import build_baseline
from netpulse.core.detectors import DetectorConfig, detect_high_entropy_domains, detect_nxdomain_bursts, detect_periodic_beaconing, detect_query_rate_spikes, run_all_detectors
from netpulse.core.models import DnsEvent


def _ev(ts, client, query, rcode="NOERROR"):
    return DnsEvent(timestamp=ts, client_ip=client, query=query, response_code=rcode, qtype="A")


def test_rate_spike_detector_flags_burst():
    start = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    normal = []
    # baseline: 2 qpm per client
    for i in range(60):
        normal.append(_ev(start + timedelta(seconds=i * 30), "10.0.0.10", "www.example.com"))
        normal.append(_ev(start + timedelta(seconds=i * 30), "10.0.0.11", "api.example.com"))
    baseline = build_baseline(normal)

    # burst for 10.0.0.66 in one minute
    observed = list(normal)
    burst_start = start + timedelta(minutes=10)
    for i in range(120):
        observed.append(_ev(burst_start + timedelta(seconds=i % 60), "10.0.0.66", "api.example.com"))

    alerts = detect_query_rate_spikes(observed, baseline=baseline, config=DetectorConfig(rate_window_seconds=60, rate_min_count=20, rate_multiplier=4.0))
    assert any(a.detector == "query_rate_spike" and a.client_ip == "10.0.0.66" for a in alerts)


def test_periodic_beaconing_detector_flags_regular_interval():
    start = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    events = []
    for i in range(20):
        jitter = 1 if i % 3 == 0 else 0
        events.append(_ev(start + timedelta(seconds=i * 60 + jitter), "10.0.0.77", "status.example.net"))
    # add some irregular noise
    for i in range(10):
        events.append(_ev(start + timedelta(seconds=i * 17), "10.0.0.10", "www.example.com"))

    alerts = detect_periodic_beaconing(events, config=DetectorConfig(beacon_min_events=8, beacon_max_jitter_ratio=0.2))
    assert any(a.detector == "periodic_beaconing" and a.client_ip == "10.0.0.77" and a.indicator == "example.net" for a in alerts)


def test_high_entropy_detector_flags_random_subdomain_and_ignores_normal():
    start = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    baseline = build_baseline([
        _ev(start + timedelta(minutes=i), "10.0.0.10", "www.example.com") for i in range(20)
    ])
    events = [
        _ev(start, "10.0.0.10", "www.example.com"),
        _ev(start, "10.0.0.88", "k3j9f8s7d6h5g4q2p1z0x9c8v7b6n5m4.telemetry-sim.example.net"),
    ]
    alerts = detect_high_entropy_domains(events, baseline=baseline, config=DetectorConfig(entropy_threshold=3.2, entropy_score_threshold=0.6, entropy_min_label_length=10))
    assert any(a.detector == "high_entropy_subdomain" and a.client_ip == "10.0.0.88" for a in alerts)
    assert not any(a.indicator == "www.example.com" for a in alerts)


def test_nxdomain_burst_detector_flags_burst():
    start = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    normal = [_ev(start + timedelta(minutes=i), "10.0.0.10", "www.example.com") for i in range(30)]
    baseline = build_baseline(normal)

    observed = list(normal)
    for i in range(25):
        observed.append(_ev(start + timedelta(minutes=5, seconds=i * 2), "10.0.0.99", f"rand{i}.missing.example.net", rcode="NXDOMAIN"))

    alerts = detect_nxdomain_bursts(observed, baseline=baseline, config=DetectorConfig(nxdomain_window_seconds=120, nxdomain_min_count=10, nxdomain_ratio_threshold=0.3))
    assert any(a.detector == "nxdomain_burst" and a.client_ip == "10.0.0.99" for a in alerts)


def test_run_all_detectors_on_normal_baseline_has_low_false_positives():
    start = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
    events = []
    for i in range(60):
        events.append(_ev(start + timedelta(minutes=i), "10.0.0.10", "www.example.com"))
        events.append(_ev(start + timedelta(minutes=i, seconds=10), "10.0.0.10", "api.example.com"))
        events.append(_ev(start + timedelta(minutes=i, seconds=20), "10.0.0.11", "mail.example.com"))
    baseline = build_baseline(events)
    alerts = run_all_detectors(events, baseline=baseline, config=DetectorConfig())
    # Expect no high-confidence/high-severity storm on plain normal traffic.
    assert not any(a.severity == "high" and a.confidence >= 0.9 for a in alerts)
    assert len([a for a in alerts if a.detector in {"nxdomain_burst", "high_entropy_subdomain"}]) == 0
