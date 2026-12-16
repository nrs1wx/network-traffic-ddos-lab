from datetime import datetime, timezone

from src.analyzer import summarize_flows
from src.models import FlowRecord


def test_summary_counts_packets_bytes_protocols_and_ip_groups():
    rows = [
        FlowRecord(datetime(2026, 1, 1, tzinfo=timezone.utc), "192.0.2.2", "203.0.113.5", 5000, 443, "TCP", 3, 1500),
        FlowRecord(datetime(2026, 1, 1, tzinfo=timezone.utc), "192.0.2.1", "203.0.113.5", 5001, 53, "UDP", 2, 800),
    ]
    result = summarize_flows(rows)
    assert result["total_flows"] == 2
    assert result["total_packets"] == 5
    assert result["total_bytes"] == 2300
    assert result["protocol_packets"] == {"TCP": 3, "UDP": 2}
    assert result["by_source_ip"][0] == {"ip": "192.0.2.2", "flows": 1, "packets": 3, "bytes": 1500}
    assert result["by_destination_ip"][0]["ip"] == "203.0.113.5"
    assert result["by_source_port"][0] == {
        "protocol": "TCP", "port": 5000, "flows": 1, "packets": 3, "bytes": 1500
    }
    assert result["by_destination_port"][0]["port"] == 443
