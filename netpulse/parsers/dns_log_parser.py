"""Parsers for DNS telemetry logs.

Supports:
- CSV (structured)
- JSONL / NDJSON (structured)
- Common DNS query log lines (best-effort)

Parsing is defensive: malformed lines are skipped and reported via ParseResult.
No network activity is performed.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Sequence, TextIO

from netpulse.core.models import DnsEvent


_TIMESTAMP_FORMATS = [
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%d-%b-%Y %H:%M:%S.%f",
    "%d-%b-%Y %H:%M:%S",
    "%b %d %H:%M:%S",
]


# Common DNS query log patterns (BIND/Unbound-like, simplified)
# Example: "15-Jan-2026 12:00:00.000 queries: info: client 10.0.0.10#5353 (www.example.com): query: www.example.com IN A + (10.0.0.53)"
_BINDISH_RE = re.compile(
    r"^(?P<ts>(?:\d{1,2}-[A-Za-z]{3}-\d{4}\s+)?\d{2}:\d{2}:\d{2}(?:\.\d+)?)"
    r".*?\bclient\s+(?P<client>[^#\s]+)(?:#\d+)?\s*"
    r"(?:\((?P<q_in_paren>[^)]+)\))?.*?\bquery:\s+"
    r"(?P<query>[A-Za-z0-9_.-]+)\s+"
    r"(?:IN\s+)?(?P<qtype>[A-Z0-9]+)\b"
    r".*?(?:\((?P<server>[^)]+)\))?\s*$"
)

# Simpler line: "2026-01-15T12:00:00Z client=10.0.0.10 query=www.example.com qtype=A rcode=NOERROR"
_KV_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+"
    r".*?\b(?:client|src|ip)=(?P<client>[^\s,]+).*?"
    r"\b(?:query|qname|domain)=(?P<query>[^\s,]+).*?"
    r"(?:\b(?:qtype|type)=(?P<qtype>[^\s,]+))?.*?"
    r"(?:\b(?:rcode|response|response_code|status)=(?P<rcode>[^\s,]+))?.*?$"
)

# Fallback: "timestamp client_ip query qtype rcode"
_SPACE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+"
    r"(?P<client>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)\s+"
    r"(?P<query>[A-Za-z0-9_.-]+)\s+"
    r"(?P<qtype>[A-Z0-9]+)\s+"
    r"(?P<rcode>[A-Z0-9_]+)\b"
)


@dataclass(slots=True)
class ParseError:
    line_number: int
    line: str
    error: str


@dataclass(slots=True)
class ParseResult:
    events: List[DnsEvent] = field(default_factory=list)
    errors: List[ParseError] = field(default_factory=list)
    source: Optional[str] = None

    @property
    def ok(self) -> bool:
        return len(self.events) > 0 and len(self.errors) == 0

    @property
    def error_count(self) -> int:
        return len(self.errors)


def parse_timestamp(value: str, *, default_year: Optional[int] = None) -> datetime:
    """Parse a timestamp string into a timezone-aware datetime (UTC if naive)."""
    raw = value.strip()
    if not raw:
        raise ValueError("empty timestamp")
    # Normalize Z
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    # Try ISO first
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        dt = None
        for fmt in _TIMESTAMP_FORMATS:
            try:
                dt = datetime.strptime(value.strip(), fmt)
                break
            except ValueError:
                continue
        if dt is None:
            # Try syslog-like "Jan 15 12:00:00" (no year)
            for fmt in ("%b %d %H:%M:%S", "%b %d %H:%M:%S.%f"):
                try:
                    dt = datetime.strptime(value.strip(), fmt)
                    dt = dt.replace(year=default_year or datetime.now(timezone.utc).year)
                    break
                except ValueError:
                    continue
        if dt is None:
            raise ValueError(f"unsupported timestamp format: {value!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_rcode(value: Optional[str]) -> str:
    if not value:
        return "NOERROR"
    v = value.strip().upper()
    mapping = {
        "NO_ERROR": "NOERROR",
        "NX_DOMAIN": "NXDOMAIN",
        "NODATA": "NOERROR",  # keep simple; still a response
        "SERV_FAIL": "SERVFAIL",
    }
    return mapping.get(v, v)


def _normalize_qtype(value: Optional[str]) -> str:
    if not value:
        return "A"
    return value.strip().upper()


def _clean_domain(value: str) -> str:
    v = value.strip().strip(".").lower()
    # remove trailing dot artifacts
    if not v:
        raise ValueError("empty domain")
    if not re.fullmatch(r"[a-z0-9_.-]+", v):
        raise ValueError(f"invalid domain characters: {value!r}")
    if ".." in v:
        raise ValueError(f"invalid domain: {value!r}")
    return v


def parse_csv_file(path: str | Path) -> ParseResult:
    path = Path(path)
    result = ParseResult(source=str(path))
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        # Peek to detect if it's actually CSV
        sample = f.read(4096)
        f.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",\t;")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(f, dialect=dialect)
        if not reader.fieldnames:
            return result
        # normalize fieldnames
        field_map = {name.strip().lower(): name for name in reader.fieldnames if name}
        def get(row: dict, *names: str) -> Optional[str]:
            for name in names:
                key = field_map.get(name.lower())
                if key is not None:
                    val = row.get(key)
                    if val is not None and str(val).strip() != "":
                        return str(val).strip()
            return None

        for i, row in enumerate(reader, start=2):  # header is line 1
            try:
                ts_raw = get(row, "timestamp", "time", "ts", "date")
                client = get(row, "client_ip", "client", "src_ip", "source_ip", "ip")
                query = get(row, "query", "qname", "domain", "name")
                if not ts_raw or not client or not query:
                    raise ValueError("missing required field(s): timestamp/client_ip/query")
                event = DnsEvent(
                    timestamp=parse_timestamp(ts_raw),
                    client_ip=client.strip(),
                    query=_clean_domain(query),
                    qtype=_normalize_qtype(get(row, "qtype", "type", "rrtype")),
                    response_code=_normalize_rcode(get(row, "response_code", "rcode", "status", "response")),
                    server_ip=get(row, "server_ip", "server", "resolver"),
                    answer=get(row, "answer", "response_data", "rdata"),
                    source=str(path),
                )
                result.events.append(event)
            except Exception as exc:  # noqa: BLE001 - defensive parsing
                result.errors.append(ParseError(line_number=i, line=str(row)[:500], error=str(exc)))
    return result


def parse_jsonl_file(path: str | Path) -> ParseResult:
    path = Path(path)
    result = ParseResult(source=str(path))
    with path.open("r", encoding="utf-8-sig") as f:
        for i, line in enumerate(f, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
                if not isinstance(obj, dict):
                    raise ValueError("JSONL line must be an object")
                ts_raw = obj.get("timestamp") or obj.get("time") or obj.get("ts")
                client = obj.get("client_ip") or obj.get("client") or obj.get("src_ip") or obj.get("ip")
                query = obj.get("query") or obj.get("qname") or obj.get("domain")
                if not ts_raw or not client or not query:
                    raise ValueError("missing required field(s): timestamp/client_ip/query")
                event = DnsEvent(
                    timestamp=parse_timestamp(str(ts_raw)),
                    client_ip=str(client).strip(),
                    query=_clean_domain(str(query)),
                    qtype=_normalize_qtype(obj.get("qtype") or obj.get("type")),
                    response_code=_normalize_rcode(obj.get("response_code") or obj.get("rcode") or obj.get("status")),
                    server_ip=(str(obj["server_ip"]) if obj.get("server_ip") else None),
                    answer=(str(obj["answer"]) if obj.get("answer") else None),
                    source=str(path),
                    raw=stripped[:1000],
                )
                result.events.append(event)
            except Exception as exc:  # noqa: BLE001
                result.errors.append(ParseError(line_number=i, line=stripped[:500], error=str(exc)))
    return result


def parse_log_line(line: str, *, line_number: int = 1, source: str = "<line>", default_year: Optional[int] = None) -> DnsEvent:
    """Parse a single common DNS query log line into a DnsEvent.

    Raises ValueError if the line cannot be parsed.
    """
    raw = line.rstrip("\n")
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
        raise ValueError("empty/comment line")

    m = _KV_RE.match(stripped)
    if m:
        return DnsEvent(
            timestamp=parse_timestamp(m.group("ts"), default_year=default_year),
            client_ip=m.group("client"),
            query=_clean_domain(m.group("query")),
            qtype=_normalize_qtype(m.group("qtype")),
            response_code=_normalize_rcode(m.group("rcode")),
            server_ip=None,
            answer=None,
            source=source,
            raw=raw[:1000],
        )

    m = _SPACE_RE.match(stripped)
    if m:
        return DnsEvent(
            timestamp=parse_timestamp(m.group("ts"), default_year=default_year),
            client_ip=m.group("client"),
            query=_clean_domain(m.group("query")),
            qtype=_normalize_qtype(m.group("qtype")),
            response_code=_normalize_rcode(m.group("rcode")),
            source=source,
            raw=raw[:1000],
        )

    m = _BINDISH_RE.match(stripped)
    if m:
        query = m.group("q_in_paren") or m.group("query")
        return DnsEvent(
            timestamp=parse_timestamp(m.group("ts"), default_year=default_year),
            client_ip=m.group("client"),
            query=_clean_domain(query),
            qtype=_normalize_qtype(m.group("qtype")),
            response_code="NOERROR",
            server_ip=m.group("server"),
            answer=None,
            source=source,
            raw=raw[:1000],
        )

    raise ValueError("unrecognized DNS log line format")


def parse_log_file(path: str | Path) -> ParseResult:
    path = Path(path)
    result = ParseResult(source=str(path))
    with path.open("r", encoding="utf-8-sig", errors="replace") as f:
        for i, line in enumerate(f, start=1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                result.events.append(parse_log_line(line, line_number=i, source=str(path)))
            except Exception as exc:  # noqa: BLE001
                result.errors.append(ParseError(line_number=i, line=line.rstrip("\n")[:500], error=str(exc)))
    return result


def detect_format(path: str | Path) -> str:
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return "csv"
    if suffix in {".jsonl", ".ndjson"}:
        return "jsonl"
    # content sniff
    with path.open("r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            if s.startswith("{") and s.endswith("}"):
                return "jsonl"
            if "," in s and "timestamp" in s.lower() and "query" in s.lower():
                return "csv"
            return "log"
    return "log"


def parse_file(path: str | Path, *, fmt: Optional[str] = None) -> ParseResult:
    """Parse a DNS log file by format (auto-detected by default)."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")
    kind = (fmt or detect_format(path)).lower()
    if kind == "csv":
        return parse_csv_file(path)
    if kind in {"jsonl", "ndjson"}:
        return parse_jsonl_file(path)
    if kind in {"log", "text", "txt"}:
        return parse_log_file(path)
    raise ValueError(f"Unsupported format: {fmt!r}")
