"""Optional offline IPv4 PCAP reader powered by Scapy."""

from datetime import datetime, timezone
from pathlib import Path

from src.models import FlowRecord


class PcapReadError(RuntimeError):
    """Raised when the optional Scapy dependency or a PCAP file is unavailable."""


def _load_scapy():
    """Load only what offline parsing needs, without discovering local interfaces."""

    from scapy.config import conf

    # This tool reads files only. Scapy's normal initialization probes routes
    # and interfaces for packet sending, which is unnecessary for this reader.
    conf.route_autoload = False
    conf.route6_autoload = False
    if conf.ifaces is None:
        from scapy.interfaces import NetworkInterfaceDict

        interfaces = NetworkInterfaceDict()
        interfaces.reload = lambda: None
        conf.ifaces = interfaces

    from scapy.layers.inet import IP, TCP, UDP
    from scapy.utils import PcapReader

    return IP, TCP, UDP, PcapReader


def read_pcap(path: str | Path) -> list[FlowRecord]:
    """Read existing local packets; this function never sends traffic."""

    try:
        IP, TCP, UDP, PcapReader = _load_scapy()
    except ImportError as exc:
        raise PcapReadError(
            "PCAP support needs Scapy. Install it with: python -m pip install -r requirements-pcap.txt"
        ) from exc

    records: list[FlowRecord] = []
    try:
        with PcapReader(str(path)) as capture:
            for packet in capture:
                if IP not in packet:
                    continue
                ip_layer = packet[IP]
                if TCP in packet:
                    transport = packet[TCP]
                    protocol = "TCP"
                    flags = int(transport.flags)
                    # Count initial SYN packets, not SYN-ACK responses.
                    syn_packets = int(bool(flags & 0x02) and not bool(flags & 0x10))
                elif UDP in packet:
                    transport = packet[UDP]
                    protocol = "UDP"
                    syn_packets = 0
                else:
                    continue

                records.append(
                    FlowRecord(
                        timestamp=datetime.fromtimestamp(float(packet.time), tz=timezone.utc),
                        src_ip=str(ip_layer.src),
                        dst_ip=str(ip_layer.dst),
                        src_port=int(transport.sport),
                        dst_port=int(transport.dport),
                        protocol=protocol,
                        packets=1,
                        bytes=len(packet),
                        syn_packets=syn_packets,
                    )
                )
    except Exception as exc:
        raise PcapReadError(f"Could not read PCAP file {path}: {exc}") from exc
    return records
