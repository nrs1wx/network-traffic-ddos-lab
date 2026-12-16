import pytest

scapy = pytest.importorskip("scapy")

from src.pcap_reader import _load_scapy, read_pcap

IP, TCP, UDP, _ = _load_scapy()
from scapy.utils import wrpcap


def test_reads_existing_ipv4_tcp_syn_and_udp_packets(tmp_path):
    pcap = tmp_path / "offline-sample.pcap"
    wrpcap(
        str(pcap),
        [
            IP(src="192.0.2.1", dst="198.51.100.2") / TCP(sport=50000, dport=443, flags="S"),
            IP(src="192.0.2.2", dst="198.51.100.2") / UDP(sport=53000, dport=53),
        ],
    )
    rows = read_pcap(pcap)
    assert [row.protocol for row in rows] == ["TCP", "UDP"]
    assert rows[0].syn_packets == 1
    assert rows[1].syn_packets == 0
    assert rows[0].src_ip == "192.0.2.1"
