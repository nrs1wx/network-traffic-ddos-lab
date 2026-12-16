from datetime import datetime, timedelta, timezone

import pytest

from src.ddos_detector import detect_suspicious_patterns
from src.models import DetectionThresholds, FlowRecord


def flow(src, dst="203.0.113.10", *, minute=0, packets=1, bytes_count=100, protocol="TCP", syn=0):
    return FlowRecord(
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=minute),
        src_ip=src,
        dst_ip=dst,
        src_port=50000,
        dst_port=443,
        protocol=protocol,
        packets=packets,
        bytes=bytes_count,
        syn_packets=syn,
    )


def test_flags_source_volume_with_configurable_threshold_and_explanation():
    limits = DetectionThresholds(max_source_packets=10, max_source_bytes=5000)
    alerts = detect_suspicious_patterns([flow("192.0.2.1", packets=10)], limits)
    alert = next(item for item in alerts if item.kind == "high_source_volume")
    assert alert.evidence["packets"] == 10
    assert alert.evidence["window_seconds"] == 60
    assert "within the 60-second window" in alert.message


def test_source_volume_is_not_added_across_separate_windows():
    rows = [
        flow("192.0.2.1", minute=0, packets=6, bytes_count=1000),
        flow("192.0.2.1", minute=1, packets=6, bytes_count=1000),
    ]
    limits = DetectionThresholds(max_source_packets=10, max_source_bytes=5000)
    alerts = detect_suspicious_patterns(rows, limits)
    assert not any(item.kind == "high_source_volume" for item in alerts)


def test_flags_unusual_packet_spike_against_other_windows():
    rows = [flow("192.0.2.1", minute=0, packets=10), flow("192.0.2.2", minute=1, packets=100)]
    limits = DetectionThresholds(spike_factor=3, min_spike_packets=50)
    alerts = detect_suspicious_patterns(rows, limits)
    alert = next(item for item in alerts if item.kind == "traffic_spike")
    assert alert.evidence["packets"] == 100
    assert "possible anomaly" in alert.message


def test_flags_many_sources_to_one_destination():
    rows = [flow(f"192.0.2.{number}") for number in range(1, 5)]
    limits = DetectionThresholds(multi_source_count=4)
    alerts = detect_suspicious_patterns(rows, limits)
    alert = next(item for item in alerts if item.kind == "many_sources_one_destination")
    assert alert.evidence["source_count"] == 4
    assert alert.evidence["window_seconds"] == 60
    assert "does not establish" in alert.message


def test_sources_to_one_destination_are_counted_per_window():
    rows = [
        *(flow(f"192.0.2.{number}", minute=0) for number in range(1, 4)),
        *(flow(f"192.0.2.{number}", minute=1) for number in range(1, 4)),
    ]
    limits = DetectionThresholds(multi_source_count=5)
    alerts = detect_suspicious_patterns(rows, limits)
    assert not any(item.kind == "many_sources_one_destination" for item in alerts)


def test_flags_syn_counts_when_present():
    rows = [flow("192.0.2.1", packets=20, syn=20), flow("192.0.2.2", packets=15, syn=15)]
    limits = DetectionThresholds(syn_packet_threshold=30)
    alerts = detect_suspicious_patterns(rows, limits)
    alert = next(item for item in alerts if item.kind == "high_tcp_syn_count")
    assert alert.evidence["syn_packets"] == 35


def test_thresholds_reject_invalid_values():
    with pytest.raises(ValueError, match="greater than zero"):
        DetectionThresholds(window_seconds=0)
    with pytest.raises(ValueError, match="greater than 1"):
        DetectionThresholds(spike_factor=1)
