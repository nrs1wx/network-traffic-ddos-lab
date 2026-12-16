"""Packet, byte, protocol, and IP-grouped traffic summaries."""

from collections import defaultdict
from ipaddress import ip_address
from typing import Iterable

from src.models import FlowRecord


def summarize_flows(records: Iterable[FlowRecord]) -> dict[str, object]:
    """Return deterministic totals and groupings for the supplied records."""

    rows = list(records)
    protocols = {"TCP": 0, "UDP": 0}
    by_source: dict[str, dict[str, int]] = defaultdict(_empty_group)
    by_destination: dict[str, dict[str, int]] = defaultdict(_empty_group)
    by_source_port: dict[tuple[str, int], dict[str, int]] = defaultdict(_empty_group)
    by_destination_port: dict[tuple[str, int], dict[str, int]] = defaultdict(_empty_group)

    for row in rows:
        protocols[row.protocol] = protocols.get(row.protocol, 0) + row.packets
        for table, address in ((by_source, row.src_ip), (by_destination, row.dst_ip)):
            stats = table[address]
            stats["flows"] += 1
            stats["packets"] += row.packets
            stats["bytes"] += row.bytes
        for table, port in ((by_source_port, row.src_port), (by_destination_port, row.dst_port)):
            stats = table[(row.protocol, port)]
            stats["flows"] += 1
            stats["packets"] += row.packets
            stats["bytes"] += row.bytes

    return {
        "total_flows": len(rows),
        "total_packets": sum(row.packets for row in rows),
        "total_bytes": sum(row.bytes for row in rows),
        "protocol_packets": dict(sorted(protocols.items())),
        "by_source_ip": _sorted_groups(by_source),
        "by_destination_ip": _sorted_groups(by_destination),
        "by_source_port": _sorted_port_groups(by_source_port),
        "by_destination_port": _sorted_port_groups(by_destination_port),
    }


def _empty_group() -> dict[str, int]:
    return {"flows": 0, "packets": 0, "bytes": 0}


def _sorted_groups(groups: dict[str, dict[str, int]]) -> list[dict[str, object]]:
    ordered = sorted(groups.items(), key=lambda item: (-item[1]["packets"], int(ip_address(item[0]))))
    return [{"ip": address, **stats} for address, stats in ordered]


def _sorted_port_groups(groups: dict[tuple[str, int], dict[str, int]]) -> list[dict[str, object]]:
    ordered = sorted(groups.items(), key=lambda item: (-item[1]["packets"], item[0][0], item[0][1]))
    return [
        {"protocol": protocol, "port": port, **stats}
        for (protocol, port), stats in ordered
    ]
