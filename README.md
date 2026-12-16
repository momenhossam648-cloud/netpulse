# NetPulse — DNS & Network Flow Anomaly Inspector (Defensive / Offline)

NetPulse is a **production-grade, modular, 100% offline** Python project for inspecting DNS telemetry logs and surfacing **defensive anomaly signals**. It is designed for blue-team detection engineering practice, academic portfolio demonstration, and safe local analysis of DNS/network flow records.

> **Strictly defensive scope**
> - NetPulse analyzes **provided logs only** (CSV/JSONL/common DNS log lines).
> - It does **not** perform packet injection, traffic spoofing, denial-of-service, credential capture, exploitation, or unauthorized active scanning.
> - The included sample data is **synthetic** and safe for offline testing.

## Why DNS telemetry matters

DNS is a foundational control plane for most networks. Endpoints and services resolve names constantly (web, updates, APIs, service discovery), which makes DNS logs valuable for:

- **Visibility:** mapping which clients look up which domains and when.
- **Baselining:** understanding normal query rates, common domains, and NXDOMAIN behavior.
- **Detection engineering:** identifying deviations that may warrant investigation (misconfiguration, malware-like periodicity, or suspicious naming patterns).

DNS telemetry is also noisy. Legitimate cloud/CDN infrastructure, randomized vendor subdomains, and automated software can look “weird” without being malicious. NetPulse emphasizes **explainable heuristics** and **triage context** over definitive claims.

## Features

- **Baseline-aware anomaly detection**
  - Learns benign profiles (per-client QPM, known domains, NXDOMAIN ratio) from a baseline log.
  - Compares observed traffic to baseline when available, with configurable fallback thresholds.
- **Modular detectors (defensive heuristics)**
  - **Query rate spikes:** unusually high per-client query volume in fixed windows.
  - **Periodic beaconing cadence:** low-jitter, regular query intervals per client+domain pair.
  - **High-entropy / suspicious subdomains:** Shannon-entropy + structural label checks (length, digit ratio, vowel ratio, hex-like tokens) with transparent reasons.
  - **NXDOMAIN bursts:** elevated NXDOMAIN volume/ratio in a time window.
- **Explainable alerts**
  - Each alert includes severity, confidence, evidence, and a recommended analyst action.
- **Report exports**
  - Clean terminal report, structured JSON, and Markdown investigation report.
- **Safe synthetic sample data**
  - `sample_data/sample_dns.csv` contains normal traffic plus simulated anomaly scenarios.
- **Tests & CI**
  - `pytest` unit/CLI tests and a GitHub Actions workflow.

## Project structure

```text
netpulse/
├── netpulse/
│   ├── __init__.py
│   ├── core/
│   │   ├── __init__.py
│   │   ├── models.py          # Dataclasses: DnsEvent, FlowRecord, AnomalyAlert, AnalysisSummary
│   │   ├── entropy.py         # Shannon entropy + structural label heuristics
│   │   ├── baseline.py        # Benign baseline profiling (rates/domains/NXDOMAIN ratio)
│   │   ├── detectors.py       # Modular detectors (spike, beaconing, entropy, NXDOMAIN)
│   │   └── generator.py       # Deterministic synthetic DNS/flow log generator
│   ├── parsers/
│   │   ├── __init__.py
│   │   └── dns_log_parser.py  # CSV/JSONL/common DNS log line parsing
│   ├── reporters/
│   │   ├── __init__.py
│   │   ├── cli_reporter.py    # Terminal summary + alert table
│   │   ├── json_reporter.py   # JSON report export
│   │   └── markdown_reporter.py # Markdown investigation report
│   └── cli.py                 # CLI: inspect, generate-samples, summary
├── sample_data/
│   └── sample_dns.csv         # Safe synthetic DNS log with normal + anomaly scenarios
├── tests/
│   ├── __init__.py
│   ├── test_parser.py
│   ├── test_detectors.py
│   ├── test_baseline.py
│   └── test_cli.py
├── .github/
│   └── workflows/
│       └── ci.yml             # GitHub Actions: pytest
├── pyproject.toml
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

### Requirements
- Python **3.10+** (standard library only for runtime; `pytest` for tests)

### Local setup

```bash
# from the project root (D:\netpulse)
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
pip install -e .
```

You can also run without installing via `python -m netpulse.cli ...` from the project root.

## Usage

### 1) Generate synthetic sample data (safe/offline)

```bash
python -m netpulse.cli generate-samples --output sample_data/sample_dns.csv --seed 42
```

This creates deterministic synthetic DNS events including:
- normal baseline traffic
- a query-rate spike scenario
- periodic beacon-like cadence (simulated)
- high-entropy subdomain queries (simulated)
- an NXDOMAIN burst scenario (simulated)

### 2) Inspect a log for anomalies

```bash
python -m netpulse.cli inspect sample_data/sample_dns.csv
```

With a baseline (recommended for deviation-aware detection):

```bash
python -m netpulse.cli inspect sample_data/sample_dns.csv --baseline sample_data/sample_dns.csv
```

> Tip: In real use, the baseline should be a **known-benign** capture from the same environment/time profile. Using the same mixed file as baseline is only a demo convenience.

Export reports:

```bash
python -m netpulse.cli inspect sample_data/sample_dns.csv \
  --json-out reports/netpulse_report.json \
  --markdown-out reports/netpulse_report.md
```

### 3) Summary only (no detectors)

```bash
python -m netpulse.cli summary sample_data/sample_dns.csv
```

### Useful CLI options (inspection tuning)

```bash
python -m netpulse.cli inspect sample_data/sample_dns.csv \
  --rate-window-seconds 60 \
  --rate-min-count 20 \
  --rate-multiplier 4.0 \
  --entropy-threshold 3.5 \
  --entropy-score-threshold 0.65 \
  --nxdomain-window-seconds 120 \
  --nxdomain-min-count 10 \
  --nxdomain-ratio-threshold 0.35
```

Use `--strict-exit` if you want non-zero exit codes when alerts are found (useful in scripted checks). By default, NetPulse prints findings but exits `0` unless an execution/parsing-input error occurs.

## Detection heuristics (how they work)

### 1. Query rate spike detection
- Groups events by client and fixed time windows.
- Computes QPM (queries per minute).
- Flags when count/QPM exceeds a baseline-derived threshold (or an absolute fallback).
- **Evidence:** window, QPM, baseline QPM, top domains in the window.

### 2. Periodic beaconing cadence
- Groups events by `(client_ip, base_domain)`.
- Measures inter-arrival intervals and computes mean/stddev/jitter ratio.
- Flags low-jitter intervals over a minimum number of observations.
- **Important:** legitimate automation can be periodic (updates, health checks). Treat as a lead, not a verdict.

### 3. High-entropy / suspicious subdomain structure
- Computes Shannon entropy and structural features for subdomain labels:
  - label length, entropy, digit ratio, vowel ratio, hex-like pattern.
- Produces an explainable score with reasons.
- Discounts obvious common CDN/service tokens and known baseline domains to reduce noise.

### 4. NXDOMAIN bursts
- Counts NXDOMAIN responses in a window per client.
- Flags when both count and ratio exceed thresholds (ratio can be baseline-aware).
- Reports distinct NXDOMAIN base domains and sample queries for triage.

## False positives & analyst caveats

NetPulse is intentionally conservative but **false positives are possible**:

- **CDNs / cloud providers:** randomized host labels (e.g., cache nodes, edge shards) can appear high-entropy.
- **Legitimate automation:** software updaters, telemetry agents, monitoring probes, and sync tools may create periodic DNS patterns.
- **NXDOMAIN != malicious:** typos, stale service discovery, decommissioned hosts, or misconfigured apps can cause bursts.
- **Shared resolvers/NAT:** client IPs may represent forwarders, not end hosts; correlate with resolver logs.
- **Encrypted/modern DNS:** DoH/DoT can change where visibility exists; this tool analyzes the logs you provide.

**Recommended triage workflow:**
1. Confirm the source identity (host, user, resolver, NAT context).
2. Check whether the domain is known-benign/business-related.
3. Correlate timing with process/service activity (EDR, proxy, DHCP, auth logs).
4. Escalate only when evidence remains unexplained after benign validation.

## Input formats

NetPulse auto-detects format (or use `--format`):

- **CSV** with headers like: `timestamp,client_ip,query,qtype,response_code,...`
- **JSONL/NDJSON** objects with equivalent keys (`timestamp`, `client_ip`, `query`, etc.)
- **Common log lines** (best-effort), including key-value and simple space-delimited forms

Malformed lines are skipped and counted; use `--verbose` during inspection to see parse errors.

## Development & testing

Run tests:

```bash
pytest -q
```

The test suite covers:
- parser behavior (CSV/JSONL/log lines, malformed input)
- baseline profiling
- detector behavior (normal traffic, spikes, beaconing, entropy, NXDOMAIN bursts)
- CLI report generation and exports

## Ethics and safe-use notice

This repository is for **defensive security analysis, education, and portfolio demonstration**. It is intentionally limited to offline log inspection and synthetic sample generation. Do not adapt it for unauthorized monitoring, interception, or offensive network activity.

## License

MIT (see `pyproject.toml` license metadata; add a `LICENSE` file if you plan to publish).
