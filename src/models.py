"""Small data classes shared by the traffic lab modules."""

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class FlowRecord:
    """One CSV flow row or one packet read from an offline PCAP."""

    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packets: int
    bytes: int
    syn_packets: int = 0


@dataclass(frozen=True, slots=True)
class DetectionThresholds:
    """Editable thresholds for the basic rule-based detector."""

    max_source_packets: int = 1_000
    max_source_bytes: int = 1_000_000
    spike_factor: float = 3.0
    min_spike_packets: int = 100
    window_seconds: int = 60
    multi_source_count: int = 5
    syn_packet_threshold: int = 100
    udp_packet_threshold: int = 1_000
    udp_byte_threshold: int = 1_000_000

    def __post_init__(self) -> None:
        positive_values = {
            "max_source_packets": self.max_source_packets,
            "max_source_bytes": self.max_source_bytes,
            "min_spike_packets": self.min_spike_packets,
            "window_seconds": self.window_seconds,
            "multi_source_count": self.multi_source_count,
            "syn_packet_threshold": self.syn_packet_threshold,
            "udp_packet_threshold": self.udp_packet_threshold,
            "udp_byte_threshold": self.udp_byte_threshold,
        }
        for name, value in positive_values.items():
            if value <= 0:
                raise ValueError(f"{name} must be greater than zero")
        if self.spike_factor <= 1:
            raise ValueError("spike_factor must be greater than 1")


@dataclass(frozen=True, slots=True)
class Alert:
    """A suspicious pattern with a short explanation and supporting values."""

    kind: str
    message: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
