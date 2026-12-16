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

    lines = [
        "NETWORK TRAFFIC SUMMARY",
        f"Input format: {report['input_format']}",
        f"Valid records: {summary['total_flows']}",
        f"Packets: {summary['total_packets']:,}",
        f"Bytes: {summary['total_bytes']:,}",
        f"Protocol packets: TCP {protocols.get('TCP', 0):,} | UDP {protocols.get('UDP', 0):,}",
        f"Malformed rows skipped: {len(parse_errors)}",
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
    return "\n".join(lines)
