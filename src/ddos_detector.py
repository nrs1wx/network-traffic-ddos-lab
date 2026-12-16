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

    source_window_totals: dict[tuple[str, int], dict[str, int]] = defaultdict(
        lambda: {"packets": 0, "bytes": 0}
    )
    destination_window_sources: dict[tuple[str, int], set[str]] = defaultdict(set)
    destination_window_totals: dict[tuple[str, int], dict[str, int]] = defaultdict(
        lambda: {
            "packets": 0,
            "bytes": 0,
            "tcp_packets": 0,
            "tcp_bytes": 0,
            "udp_packets": 0,
            "udp_bytes": 0,
            "syn_packets": 0,
        }
    )
    source_window_times: dict[tuple[str, int], list[datetime]] = defaultdict(list)
    destination_window_times: dict[tuple[str, int], list[datetime]] = defaultdict(list)
    destination_tcp_times: dict[tuple[str, int], list[datetime]] = defaultdict(list)
    destination_udp_times: dict[tuple[str, int], list[datetime]] = defaultdict(list)
    window_packets: dict[int, int] = defaultdict(int)
    window_times: dict[int, list[datetime]] = defaultdict(list)

    for row in rows:
        window = _window_number(row.timestamp, limits.window_seconds)
        source_window_totals[(row.src_ip, window)]["packets"] += row.packets
        source_window_totals[(row.src_ip, window)]["bytes"] += row.bytes
        destination_window_sources[(row.dst_ip, window)].add(row.src_ip)
        destination_totals = destination_window_totals[(row.dst_ip, window)]
        destination_totals["packets"] += row.packets
        destination_totals["bytes"] += row.bytes
        destination_totals[f"{row.protocol.lower()}_packets"] += row.packets
        if row.protocol == "TCP":
            destination_totals["tcp_bytes"] += row.bytes
        else:
            destination_totals["udp_bytes"] += row.bytes
        destination_totals["syn_packets"] += row.syn_packets
        normalized_timestamp = _normalize_timestamp(row.timestamp)
        source_window_times[(row.src_ip, window)].append(normalized_timestamp)
        destination_window_times[(row.dst_ip, window)].append(normalized_timestamp)
        protocol_times = destination_tcp_times if row.protocol == "TCP" else destination_udp_times
        protocol_times[(row.dst_ip, window)].append(normalized_timestamp)
        window_packets[window] += row.packets
        window_times[window].append(normalized_timestamp)

    for (source_ip, window), totals in sorted(source_window_totals.items()):
        reasons: list[str] = []
        if totals["packets"] >= limits.max_source_packets:
            reasons.append(f"{totals['packets']} packets >= {limits.max_source_packets}")
        if totals["bytes"] >= limits.max_source_bytes:
            reasons.append(f"{totals['bytes']} bytes >= {limits.max_source_bytes}")
        if reasons:
            window_start = _window_start_iso(window, limits.window_seconds)
            alerts.append(
                Alert(
                    kind="high_source_volume",
                    message=(
                        f"Source {source_ip} crossed a configured traffic limit within the "
                        f"{limits.window_seconds}-second window starting {window_start} "
                        f"({'; '.join(reasons)}). Review this suspicious pattern; it does not confirm an attack."
                    ),
                    evidence={
                        "src_ip": source_ip,
                        "window_start_utc": window_start,
                        "window_seconds": limits.window_seconds,
                        **totals,
                        "packets_per_second": round(totals["packets"] / limits.window_seconds, 2),
                        "observed_record_span_seconds": _record_span_seconds(
                            source_window_times[(source_ip, window)]
                        ),
                        "reasons": reasons,
                    },
                )
            )

    if len(window_packets) > 1:
        for window, packets in sorted(window_packets.items()):
            other_windows = [value for other, value in window_packets.items() if other != window]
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
                            "packets_per_second": round(packets / limits.window_seconds, 2),
                            "observed_record_span_seconds": _record_span_seconds(window_times[window]),
                            "other_window_average": round(baseline, 2),
                            "spike_factor": limits.spike_factor,
                        },
                    )
                )

    for (destination_ip, window), sources in sorted(destination_window_sources.items()):
        if len(sources) >= limits.multi_source_count:
            window_start = _window_start_iso(window, limits.window_seconds)
            totals = destination_window_totals[(destination_ip, window)]
            alerts.append(
                Alert(
                    kind="many_sources_one_destination",
                    message=(
                        f"{len(sources)} distinct source IPs sent traffic to {destination_ip} "
                        f"within the {limits.window_seconds}-second window starting {window_start} "
                        f"(configured threshold: {limits.multi_source_count}). This pattern alone "
                        "does not establish a distributed attack."
                    ),
                    evidence={
                        "dst_ip": destination_ip,
                        "window_start_utc": window_start,
                        "window_seconds": limits.window_seconds,
                        "source_count": len(sources),
                        "threshold": limits.multi_source_count,
                        "source_ips": sorted(sources),
                        "packets": totals["packets"],
                        "bytes": totals["bytes"],
                        "packets_per_second": round(totals["packets"] / limits.window_seconds, 2),
                        "observed_record_span_seconds": _record_span_seconds(
                            destination_window_times[(destination_ip, window)]
                        ),
                    },
                )
            )

    for (destination_ip, window), totals in sorted(destination_window_totals.items()):
        window_start = _window_start_iso(window, limits.window_seconds)
        syn_span = _record_span_seconds(destination_tcp_times[(destination_ip, window)])
        if totals["syn_packets"] >= limits.syn_packet_threshold:
            alerts.append(
                Alert(
                    kind="high_tcp_syn_count",
                    message=(
                        f"{totals['syn_packets']} TCP SYN packets were observed for {destination_ip} "
                        f"within the {limits.window_seconds}-second window starting {window_start} "
                        f"(configured threshold: {limits.syn_packet_threshold}). This is a possible "
                        "SYN-flood-like pattern; review surrounding traffic before drawing conclusions."
                    ),
                    evidence={
                        "pattern_type": "possible_syn_flood",
                        "dst_ip": destination_ip,
                        "window_start_utc": window_start,
                        "window_seconds": limits.window_seconds,
                        "syn_packets": totals["syn_packets"],
                        "packets": totals["tcp_packets"],
                        "bytes": totals["tcp_bytes"],
                        "packets_per_second": round(totals["tcp_packets"] / limits.window_seconds, 2),
                        "observed_record_span_seconds": syn_span,
                        "threshold": limits.syn_packet_threshold,
                    },
                )
            )

        if (
            totals["udp_packets"] >= limits.udp_packet_threshold
            or totals["udp_bytes"] >= limits.udp_byte_threshold
        ):
            udp_span = _record_span_seconds(destination_udp_times[(destination_ip, window)])
            alerts.append(
                Alert(
                    kind="high_udp_volume",
                    message=(
                        f"UDP traffic to {destination_ip} crossed a configured volume threshold "
                        f"within the {limits.window_seconds}-second window starting {window_start} "
                        f"({totals['udp_packets']} packets, {totals['udp_bytes']} bytes). This is a "
                        "possible UDP-flood-like pattern, not confirmation of an attack."
                    ),
                    evidence={
                        "pattern_type": "possible_udp_flood",
                        "dst_ip": destination_ip,
                        "window_start_utc": window_start,
                        "window_seconds": limits.window_seconds,
                        "udp_packets": totals["udp_packets"],
                        "udp_bytes": totals["udp_bytes"],
                        "packets": totals["udp_packets"],
                        "bytes": totals["udp_bytes"],
                        "packets_per_second": round(totals["udp_packets"] / limits.window_seconds, 2),
                        "observed_record_span_seconds": udp_span,
                        "packet_threshold": limits.udp_packet_threshold,
                        "byte_threshold": limits.udp_byte_threshold,
                    },
                )
            )

    return alerts


def _window_number(timestamp: datetime, window_seconds: int) -> int:
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return int(timestamp.timestamp()) // window_seconds


def _window_start_iso(window: int, window_seconds: int) -> str:
    return datetime.fromtimestamp(window * window_seconds, tz=timezone.utc).isoformat(
        timespec="seconds"
    )


def _normalize_timestamp(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def _record_span_seconds(timestamps: list[datetime]) -> float:
    if len(timestamps) < 2:
        return 0.0
    return round((max(timestamps) - min(timestamps)).total_seconds(), 2)
