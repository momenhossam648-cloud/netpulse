"""Data models for NetPulse.

These dataclasses represent normalized telemetry and analysis outputs.
They are intentionally defensive/observational: they describe DNS/flow
events and alerts, not any active network interaction.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


def _to_iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value is not None else None


@dataclass(slots=True)
class DnsEvent:
    """A normalized DNS query observation."""

    timestamp: datetime
    client_ip: str
    query: str
    qtype: str = "A"
    response_code: str = "NOERROR"
    server_ip: Optional[str] = None
    answer: Optional[str] = None
    source: str = "dns_log"
    raw: Optional[str] = None

    @property
    def query_lower(self) -> str:
        return self.query.lower().rstrip(".")

    @property
    def base_domain(self) -> str:
        """Best-effort base domain (last two labels) for grouping."""
        labels = [p for p in self.query_lower.split(".") if p]
        if len(labels) <= 2:
            return self.query_lower
        # Handle common two-part public suffixes in a lightweight, offline way.
        two_part_suffixes = {
            "co.uk",
            "org.uk",
            "ac.uk",
            "gov.uk",
            "co.jp",
            "com.au",
            "net.au",
            "com.br",
        }
        suffix2 = ".".join(labels[-2:])
        if suffix2 in two_part_suffixes and len(labels) >= 3:
            return ".".join(labels[-3:])
        return suffix2

    @property
    def subdomain(self) -> str:
        labels = [p for p in self.query_lower.split(".") if p]
        base = self.base_domain
        base_labels = base.split(".") if base else []
        if len(labels) <= len(base_labels):
            return ""
        return ".".join(labels[: len(labels) - len(base_labels)])

    @property
    def is_nxdomain(self) -> bool:
        return self.response_code.upper() in {"NXDOMAIN", "NX_DOMAIN", "NXD"}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": _to_iso(self.timestamp),
            "client_ip": self.client_ip,
            "query": self.query_lower,
            "qtype": self.qtype.upper(),
            "response_code": self.response_code.upper(),
            "server_ip": self.server_ip,
            "answer": self.answer,
            "base_domain": self.base_domain,
            "subdomain": self.subdomain,
            "source": self.source,
        }


@dataclass(slots=True)
class FlowRecord:
    """A normalized network flow summary (optional/contextual)."""

    timestamp: datetime
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str = "UDP"
    bytes_sent: int = 0
    bytes_received: int = 0
    duration_seconds: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": _to_iso(self.timestamp),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol.upper(),
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "duration_seconds": self.duration_seconds,
        }


@dataclass(slots=True)
class AnomalyAlert:
    """A defensive alert raised by a detector."""

    detector: str
    severity: str
    confidence: float
    client_ip: str
    indicator: str
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    recommended_action: str = "Review the event in context and validate against known benign activity."
    mitre_hint: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detector": self.detector,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "client_ip": self.client_ip,
            "indicator": self.indicator,
            "description": self.description,
            "evidence": self.evidence,
            "recommended_action": self.recommended_action,
            "mitre_hint": self.mitre_hint,
        }


@dataclass(slots=True)
class AnalysisSummary:
    """Aggregate summary of an analyzed telemetry set."""

    total_events: int
    unique_clients: int
    unique_domains: int
    start_time: Optional[datetime]
    end_time: Optional[datetime]
    nxdomain_count: int
    top_domains: List[Dict[str, Any]] = field(default_factory=list)
    top_clients: List[Dict[str, Any]] = field(default_factory=list)
    alert_counts: Dict[str, int] = field(default_factory=dict)
    baseline_used: bool = False
    notes: List[str] = field(default_factory=list)

    @property
    def duration_seconds(self) -> Optional[float]:
        if self.start_time is None or self.end_time is None:
            return None
        return max((self.end_time - self.start_time).total_seconds(), 0.0)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_events": self.total_events,
            "unique_clients": self.unique_clients,
            "unique_domains": self.unique_domains,
            "start_time": _to_iso(self.start_time),
            "end_time": _to_iso(self.end_time),
            "duration_seconds": self.duration_seconds,
            "nxdomain_count": self.nxdomain_count,
            "top_domains": self.top_domains,
            "top_clients": self.top_clients,
            "alert_counts": self.alert_counts,
            "baseline_used": self.baseline_used,
            "notes": self.notes,
        }
