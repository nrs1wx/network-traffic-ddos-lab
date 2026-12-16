from io import StringIO

import pytest

from src.flow_parser import parse_flow_stream, validate_ipv4


def test_ipv4_validation_normalizes_and_rejects_ipv6():
    assert validate_ipv4(" 192.0.2.10 ") == "192.0.2.10"
    with pytest.raises(ValueError, match="must be IPv4"):
        validate_ipv4("2001:db8::1")


def test_parses_tcp_and_udp_and_syn_count():
    text = (
        "timestamp,src_ip,dst_ip,src_port,dst_port,protocol,packets,bytes,syn_packets\n"
        "2026-01-01T00:00:01Z,192.0.2.1,198.51.100.2,50000,443,tcp,3,1800,2\n"
        "2026-01-01T00:00:02Z,192.0.2.2,198.51.100.2,53000,53,udp,4,2400,0\n"
    )
    rows, errors = parse_flow_stream(StringIO(text))
    assert errors == []
    assert [row.protocol for row in rows] == ["TCP", "UDP"]
    assert rows[0].syn_packets == 2
    assert rows[0].timestamp.tzinfo is not None


def test_rejects_nonzero_syn_count_for_udp():
    text = (
        "timestamp,src_ip,dst_ip,src_port,dst_port,protocol,packets,bytes,syn_packets\n"
        "2026-01-01T00:00:01Z,192.0.2.1,198.51.100.2,50000,53,UDP,2,1200,1\n"
    )
    rows, errors = parse_flow_stream(StringIO(text))
    assert rows == []
    assert len(errors) == 1
    assert "syn_packets must be zero for UDP records" in errors[0]


def test_skips_malformed_rows_with_line_numbers():
    text = (
        "timestamp,src_ip,dst_ip,src_port,dst_port,protocol,packets,bytes\n"
        "2026-01-01T00:00:01Z,not-an-ip,198.51.100.2,50000,443,TCP,3,1800\n"
        "2026-01-01T00:00:02Z,192.0.2.2,198.51.100.2,53000,53,UDP,4,2400\n"
    )
    rows, errors = parse_flow_stream(StringIO(text))
    assert len(rows) == 1
    assert len(errors) == 1
    assert errors[0].startswith("line 2:")
    assert "src_ip" in errors[0]


def test_rejects_missing_columns_and_bad_counts():
    with pytest.raises(ValueError, match="missing required columns"):
        parse_flow_stream(StringIO("src_ip,dst_ip\n192.0.2.1,198.51.100.2\n"))

    text = (
        "timestamp,src_ip,dst_ip,src_port,dst_port,protocol,packets,bytes\n"
        "2026-01-01T00:00:01Z,192.0.2.1,198.51.100.2,50000,443,TCP,0,1800\n"
    )
    rows, errors = parse_flow_stream(StringIO(text))
    assert rows == []
    assert "packets must be at least 1" in errors[0]
