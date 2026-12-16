"""JSON reporter for NetPulse analysis results."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Sequence

from netpulse.core.models import AnalysisSummary, AnomalyAlert


def build_report(summary: AnalysisSummary, alerts: Sequence[AnomalyAlert]) -> Dict[str, Any]:
    return {
        "tool": "netpulse",
        "version": "0.1.0",
        "summary": summary.to_dict(),
        "alerts": [a.to_dict() for a in alerts],
    }


def render_json(summary: AnalysisSummary, alerts: Sequence[AnomalyAlert], *, indent: int = 2) -> str:
    return json.dumps(build_report(summary, alerts), indent=indent, sort_keys=False) + "\n"


def write_json(path: str | Path, summary: AnalysisSummary, alerts: Sequence[AnomalyAlert], *, indent: int = 2) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_json(summary, alerts, indent=indent), encoding="utf-8")
    return path
