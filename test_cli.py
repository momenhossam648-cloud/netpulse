from __future__ import annotations

import json
from pathlib import Path

from netpulse.cli import main


def test_cli_generate_and_inspect(tmp_path: Path, capsys):
    sample = tmp_path / "sample.csv"
    rc = main(["generate-samples", "--output", str(sample), "--seed", "42"])
    captured = capsys.readouterr()
    assert rc == 0
    assert sample.exists()
    assert "synthetic DNS events" in captured.out

    json_out = tmp_path / "report.json"
    md_out = tmp_path / "report.md"
    rc2 = main([
        "inspect",
        str(sample),
        "--json-out", str(json_out),
        "--markdown-out", str(md_out),
        "--rate-min-count", "20",
        "--nxdomain-min-count", "10",
    ])
    captured2 = capsys.readouterr()
    assert rc2 == 0
    assert json_out.exists()
    assert md_out.exists()
    assert "NetPulse DNS/Flow Anomaly Inspection Report" in captured2.out

    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["summary"]["total_events"] > 100
    detectors = {a["detector"] for a in report["alerts"]}
    # The generated sample includes these simulated scenarios.
    assert "query_rate_spike" in detectors
    assert "periodic_beaconing" in detectors
    assert "high_entropy_subdomain" in detectors
    assert "nxdomain_burst" in detectors


def test_cli_summary_command(tmp_path: Path, capsys):
    p = tmp_path / "dns.csv"
    p.write_text(
        "timestamp,client_ip,query,qtype,response_code\n"
        "2026-01-15T12:00:00Z,10.0.0.10,www.example.com,A,NOERROR\n"
        "2026-01-15T12:00:10Z,10.0.0.10,api.example.com,A,NOERROR\n",
        encoding="utf-8",
    )
    rc = main(["summary", str(p)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Events analyzed : 2" in out
    assert "No anomalies detected" in out
