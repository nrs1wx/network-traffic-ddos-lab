"""Simple rule-based checks for suspicious traffic patterns."""

from collections import defaultdict
from datetime import datetime, timezone
from statistics import mean
from typing import Iterable

from src.models import Alert, DetectionThresholds, FlowRecord


def detect_suspicious_patterns(
    records: Iterable[FlowRecord],
    thresholds: DetectionThresholds | None = None,
) -> list[Alert]:
    """Flag threshold-based patterns; alerts are not proof of a DDoS attack."""

    rows = list(records)
    limits = thresholds or DetectionThresholds()
    alerts: list[Alert] = []

    source_totals: dict[str, dict[str, int]] = defaultdict(lambda: {"packets": 0, "bytes": 0})
    destination_sources: dict[str, set[str]] = defaultdict(set)
    destination_syn: dict[str, int] = defaultdict(int)
    windows: dict[int, int] = defaultdict(int)

    for row in rows:
        source_totals[row.src_ip]["packets"] += row.packets
        source_totals[row.src_ip]["bytes"] += row.bytes
        destination_sources[row.dst_ip].add(row.src_ip)
        destination_syn[row.dst_ip] += row.syn_packets
        window = _window_number(row.timestamp, limits.window_seconds)
        windows[window] += row.packets

    for source_ip, totals in sorted(source_totals.items()):
        reasons: list[str] = []
        if totals["packets"] >= limits.max_source_packets:
            reasons.append(f"{totals['packets']} packets >= {limits.max_source_packets}")
        if totals["bytes"] >= limits.max_source_bytes:
            reasons.append(f"{totals['bytes']} bytes >= {limits.max_source_bytes}")
        if reasons:
            alerts.append(
                Alert(
                    kind="high_source_volume",
                    message=(
                        f"Source {source_ip} crossed the configured traffic limit "
                        f"({'; '.join(reasons)}). Review this suspicious pattern; it does not confirm an attack."
                    ),
                    evidence={"src_ip": source_ip, **totals, "reasons": reasons},
                )
            )

    if len(windows) > 1:
        for window, packets in sorted(windows.items()):
            other_windows = [value for other, value in windows.items() if other != window]
            baseline = mean(other_windows)
            if packets >= limits.min_spike_packets and packets >= baseline * limits.spike_factor:
                window_start = datetime.fromtimestamp(
                    window * limits.window_seconds, tz=timezone.utc
                ).isoformat(timespec="seconds")
                alerts.append(
                    Alert(
                        kind="traffic_spike",
                        message=(
                            f"Window starting {window_start} contains {packets} packets versus "
                            f"{baseline:.1f} packets in the other windows (configured factor: "
                            f"{limits.spike_factor:g}x). This possible anomaly needs review."
                        ),
                        evidence={
                            "window_start_utc": window_start,
                            "packets": packets,
                            "other_window_average": round(baseline, 2),
                            "spike_factor": limits.spike_factor,
                        },
                    )
                )

    for destination_ip, sources in sorted(destination_sources.items()):
        if len(sources) >= limits.multi_source_count:
            alerts.append(
                Alert(
                    kind="many_sources_one_destination",
                    message=(
                        f"{len(sources)} distinct source IPs sent traffic to {destination_ip} "
                        f"(configured threshold: {limits.multi_source_count}). This pattern alone "
                        "does not establish a distributed attack."
                    ),
                    evidence={
                        "dst_ip": destination_ip,
                        "source_count": len(sources),
                        "threshold": limits.multi_source_count,
                        "source_ips": sorted(sources),
                    },
                )
            )

    for destination_ip, syn_count in sorted(destination_syn.items()):
        if syn_count >= limits.syn_packet_threshold:
            alerts.append(
                Alert(
                    kind="high_tcp_syn_count",
                    message=(
                        f"{syn_count} TCP SYN packets were observed for {destination_ip} "
                        f"(configured threshold: {limits.syn_packet_threshold}). Inspect the capture "
                        "and surrounding traffic before drawing conclusions."
                    ),
                    evidence={
                        "dst_ip": destination_ip,
                        "syn_packets": syn_count,
                        "threshold": limits.syn_packet_threshold,
                    },
                )
            )

    return alerts


def _window_number(timestamp: datetime, window_seconds: int) -> int:
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return int(timestamp.timestamp()) // window_seconds
