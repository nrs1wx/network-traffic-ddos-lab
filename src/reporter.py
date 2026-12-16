"""Terminal and JSON report helpers."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from src.analyzer import summarize_flows
from src.models import Alert, DetectionThresholds, FlowRecord


def build_report(
    records: Iterable[FlowRecord],
    alerts: Iterable[Alert],
    *,
    input_format: str,
    parse_errors: list[str] | None = None,
    thresholds: DetectionThresholds | None = None,
) -> dict[str, object]:
    """Build the same report structure used for terminal and JSON output."""

    limits = thresholds or DetectionThresholds()
    rows = list(records)
    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "input_format": input_format,
        "summary": summarize_flows(rows),
        "traffic_windows": _summarize_windows(rows, limits.window_seconds),
        "alerts": [alert.to_dict() for alert in alerts],
        "parse_errors": parse_errors or [],
        "thresholds": {
            "max_source_packets": limits.max_source_packets,
            "max_source_bytes": limits.max_source_bytes,
            "spike_factor": limits.spike_factor,
            "min_spike_packets": limits.min_spike_packets,
            "window_seconds": limits.window_seconds,
            "multi_source_count": limits.multi_source_count,
            "syn_packet_threshold": limits.syn_packet_threshold,
            "udp_packet_threshold": limits.udp_packet_threshold,
            "udp_byte_threshold": limits.udp_byte_threshold,
        },
        "false_positive_review": {
            "status": "not_evaluated",
            "false_positive_count": None,
            "false_positive_rate": None,
            "reason": "Input records have no ground-truth labels; alerts require manual review.",
        },
        "note": "Rule-based indicators are suspicious patterns, not proof of a DDoS attack.",
    }


def write_json_report(report: dict[str, object], path: str | Path) -> Path:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output_path


def format_terminal_summary(report: dict[str, object]) -> str:
    summary = report["summary"]
    if not isinstance(summary, dict):
        raise ValueError("report has no summary")
    protocols = summary["protocol_packets"]
    assert isinstance(protocols, dict)
    sources = summary["by_source_ip"]
    destinations = summary["by_destination_ip"]
    destination_ports = summary["by_destination_port"]
    alerts = report["alerts"]
    assert isinstance(alerts, list)
    parse_errors = report["parse_errors"]
    assert isinstance(parse_errors, list)
    windows = report.get("traffic_windows", [])
    assert isinstance(windows, list)

    lines = [
        "NETWORK TRAFFIC SUMMARY",
        f"Input format: {report['input_format']}",
        f"Valid records: {summary['total_flows']}",
        f"Packets: {summary['total_packets']:,}",
        f"Bytes: {summary['total_bytes']:,}",
        f"Protocol packets: TCP {protocols.get('TCP', 0):,} | UDP {protocols.get('UDP', 0):,}",
        f"Malformed rows skipped: {len(parse_errors)}",
        f"Time windows: {len(windows)} ({report['thresholds']['window_seconds']} seconds each)",
        "Top source IPs:",
    ]
    lines.extend(
        f"- {item['ip']}: {item['packets']:,} packets, {item['bytes']:,} bytes"
        for item in sources[:3]
    )
    lines.append("Top destination IPs:")
    lines.extend(
        f"- {item['ip']}: {item['packets']:,} packets, {item['bytes']:,} bytes"
        for item in destinations[:3]
    )
    lines.append("Top destination ports:")
    lines.extend(
        f"- {item['protocol']}/{item['port']}: {item['packets']:,} packets"
        for item in destination_ports[:3]
    )
    lines.extend([
        "",
        "SUSPICIOUS PATTERNS (not confirmation of DDoS)",
    ])
    if alerts:
        lines.extend(f"- [{alert['kind']}] {alert['message']}" for alert in alerts)
    else:
        lines.append("- None crossed the configured thresholds.")
    lines.extend([
        "",
        "False-positive review: not evaluated (no ground-truth labels in the input).",
    ])
    return "\n".join(lines)


def _summarize_windows(records: list[FlowRecord], window_seconds: int) -> list[dict[str, object]]:
    windows: dict[int, dict[str, object]] = {}
    for row in records:
        timestamp = row.timestamp
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        else:
            timestamp = timestamp.astimezone(timezone.utc)
        number = int(timestamp.timestamp()) // window_seconds
        window = windows.setdefault(
            number,
            {
                "window_start_utc": datetime.fromtimestamp(
                    number * window_seconds, tz=timezone.utc
                ).isoformat(timespec="seconds"),
                "window_seconds": window_seconds,
                "records": 0,
                "packets": 0,
                "bytes": 0,
                "tcp_packets": 0,
                "udp_packets": 0,
                "_sources": set(),
                "_destinations": set(),
                "_timestamps": [],
            },
        )
        window["records"] = int(window["records"]) + 1
        window["packets"] = int(window["packets"]) + row.packets
        window["bytes"] = int(window["bytes"]) + row.bytes
        protocol_key = "tcp_packets" if row.protocol == "TCP" else "udp_packets"
        window[protocol_key] = int(window[protocol_key]) + row.packets
        sources = window["_sources"]
        destinations = window["_destinations"]
        timestamps = window["_timestamps"]
        assert isinstance(sources, set) and isinstance(destinations, set)
        assert isinstance(timestamps, list)
        sources.add(row.src_ip)
        destinations.add(row.dst_ip)
        timestamps.append(timestamp)

    result: list[dict[str, object]] = []
    for _, window in sorted(windows.items()):
        timestamps = window.pop("_timestamps")
        sources = window.pop("_sources")
        destinations = window.pop("_destinations")
        assert isinstance(timestamps, list) and isinstance(sources, set) and isinstance(destinations, set)
        window["distinct_sources"] = len(sources)
        window["distinct_destinations"] = len(destinations)
        window["packets_per_second"] = round(int(window["packets"]) / window_seconds, 2)
        window["observed_record_span_seconds"] = (
            round((max(timestamps) - min(timestamps)).total_seconds(), 2)
            if len(timestamps) > 1
            else 0.0
        )
        result.append(window)
    return result
