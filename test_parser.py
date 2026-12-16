from __future__ import annotations

from pathlib import Path

from netpulse.parsers.dns_log_parser import detect_format, parse_csv_file, parse_file, parse_jsonl_file, parse_log_line


def test_parse_csv_file(tmp_path: Path):
    p = tmp_path / "dns.csv"
    p.write_text(
        "timestamp,client_ip,query,qtype,response_code,server_ip,answer\n"
        "2026-01-15T12:00:00Z,10.0.0.10,www.example.com,A,NOERROR,10.0.0.53,93.184.216.34\n"
        "2026-01-15T12:00:01Z,10.0.0.10,missing.example.com,A,NXDOMAIN,10.0.0.53,\n",
        encoding="utf-8",
    )
    result = parse_csv_file(p)
    assert len(result.events) == 2
    assert result.error_count == 0
    assert result.events[0].query_lower == "www.example.com"
    assert result.events[1].is_nxdomain is True


def test_parse_jsonl_file(tmp_path: Path):
    p = tmp_path / "dns.jsonl"
    p.write_text(
        '{"timestamp":"2026-01-15T12:00:00Z","client_ip":"10.0.0.10","query":"api.example.com","qtype":"A","response_code":"NOERROR"}\n'
        '{"timestamp":"2026-01-15T12:00:01Z","client_ip":"10.0.0.10","query":"bad..example.com","qtype":"A","response_code":"NOERROR"}\n',
        encoding="utf-8",
    )
    result = parse_jsonl_file(p)
    assert len(result.events) == 1
    assert result.error_count == 1
    assert "invalid domain" in result.errors[0].error


def test_parse_log_line_kv_and_space():
    e1 = parse_log_line("2026-01-15T12:00:00Z client=10.0.0.10 query=www.example.com qtype=A rcode=NOERROR")
    assert e1.client_ip == "10.0.0.10"
    assert e1.query_lower == "www.example.com"
    assert e1.response_code == "NOERROR"

    e2 = parse_log_line("2026-01-15T12:00:00Z 10.0.0.10 www.example.com A NXDOMAIN")
    assert e2.is_nxdomain is True


def test_detect_format_and_parse_file(tmp_path: Path):
    p = tmp_path / "weird.log"
    p.write_text(
        "# comment\n"
        "2026-01-15T12:00:00Z client=10.0.0.10 query=www.example.com qtype=A rcode=NOERROR\n",
        encoding="utf-8",
    )
    assert detect_format(p) == "log"
    res = parse_file(p)
    assert len(res.events) == 1
    assert res.error_count == 0
