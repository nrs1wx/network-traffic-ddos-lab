"""CSV parsing and basic validation for simplified network flow rows."""

import csv
import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

from src.models import FlowRecord

REQUIRED_COLUMNS = {
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "packets",
    "bytes",
}


def validate_ipv4(value: str, field_name: str = "IP address") -> str:
    """Return a normalized IPv4 address or raise a clear ValueError."""

    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError(f"invalid {field_name}: {value!r}") from exc
    if address.version != 4:
        raise ValueError(f"{field_name} must be IPv4: {value!r}")
    return str(address)


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO 8601 timestamp; naive times are treated as UTC."""

    text = value.strip()
    if not text:
        raise ValueError("timestamp is empty")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"invalid ISO 8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_flow_stream(stream: TextIO) -> tuple[list[FlowRecord], list[str]]:
    """Read valid rows and return row-level warnings for malformed records."""

    reader = csv.DictReader(stream)
    if not reader.fieldnames:
        raise ValueError("CSV file is empty or has no header")

    normalized_fields = [field.strip().lower() for field in reader.fieldnames]
    if len(set(normalized_fields)) != len(normalized_fields):
        raise ValueError("CSV header contains duplicate column names")
    reader.fieldnames = normalized_fields

    missing = sorted(REQUIRED_COLUMNS - set(normalized_fields))
    if missing:
        raise ValueError("CSV is missing required columns: " + ", ".join(missing))

    records: list[FlowRecord] = []
    errors: list[str] = []
    for line_number, row in enumerate(reader, start=2):
        if row is None or not any(str(value or "").strip() for value in row.values()):
            continue
        if None in row:
            errors.append(f"line {line_number}: too many CSV fields")
            continue

        try:
            records.append(_record_from_row(row))
        except (TypeError, ValueError) as exc:
            errors.append(f"line {line_number}: {exc}")
    return records, errors


def parse_flow_csv(path: str | Path) -> tuple[list[FlowRecord], list[str]]:
    """Load a simplified NetFlow-style CSV from a local file."""

    with Path(path).open("r", encoding="utf-8-sig", newline="") as stream:
        return parse_flow_stream(stream)


def _record_from_row(row: dict[str, str | list[str] | None]) -> FlowRecord:
    def value(name: str) -> str:
        raw = row.get(name)
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"{name} is required")
        return raw.strip()

    src_port = _parse_integer(value("src_port"), "src_port", minimum=0)
    dst_port = _parse_integer(value("dst_port"), "dst_port", minimum=0)
    if src_port > 65535 or dst_port > 65535:
        raise ValueError("ports must be between 0 and 65535")

    packets = _parse_integer(value("packets"), "packets", minimum=1)
    byte_count = _parse_integer(value("bytes"), "bytes", minimum=0)
    raw_syn = row.get("syn_packets")
    syn_packets = 0 if raw_syn is None or not str(raw_syn).strip() else _parse_integer(str(raw_syn).strip(), "syn_packets", minimum=0)
    if syn_packets > packets:
        raise ValueError("syn_packets cannot be greater than packets")

    protocol = value("protocol").upper()
    if protocol not in {"TCP", "UDP"}:
        raise ValueError(f"unsupported protocol {protocol!r}; use TCP or UDP")
    if protocol == "UDP" and syn_packets:
        raise ValueError("syn_packets must be zero for UDP records")

    return FlowRecord(
        timestamp=parse_timestamp(value("timestamp")),
        src_ip=validate_ipv4(value("src_ip"), "src_ip"),
        dst_ip=validate_ipv4(value("dst_ip"), "dst_ip"),
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        packets=packets,
        bytes=byte_count,
        syn_packets=syn_packets,
    )


def _parse_integer(value: str, field_name: str, *, minimum: int) -> int:
    try:
        result = int(value)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be an integer") from exc
    if result < minimum:
        raise ValueError(f"{field_name} must be at least {minimum}")
    return result
