# Network Traffic Monitoring & DDoS Detection Lab

A small Python lab for summarizing local IPv4 flow records and flagging a few traffic patterns that may need review. It uses CSV files by default. Reading an existing offline PCAP is optional and needs Scapy.

This is a learning tool. A threshold alert is a suspicious pattern, not proof of a DDoS attack. The project does not create traffic, scan networks, or investigate live incidents.

## Setup on Ubuntu

```bash
cd network-traffic-ddos-lab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The CSV analyzer uses only Python's standard library. `requirements.txt` installs pytest for the tests.

## Run the sample

```bash
python main.py --csv samples/sample_flows.csv --json-report reports/sample-report.json
```

The sample uses documentation-only IPv4 ranges and synthetic rows. A run prints totals and any rules that crossed their defaults, and writes a JSON report.

Example output from the included sample:

```text
NETWORK TRAFFIC SUMMARY
Input format: CSV
Valid records: 6
Packets: 1,375
Bytes: 706,500
Protocol packets: TCP 1,300 | UDP 75
Malformed rows skipped: 0
Top source IPs:
- 198.51.100.20: 1,100 packets, 550,000 bytes
- 198.51.100.21: 80 packets, 40,000 bytes
- 198.51.100.22: 75 packets, 54,000 bytes
Top destination IPs:
- 203.0.113.10: 1,375 packets, 706,500 bytes
Top destination ports:
- TCP/443: 1,300 packets
- UDP/53: 75 packets

SUSPICIOUS PATTERNS (not confirmation of DDoS)
- [high_source_volume] Source 198.51.100.20 crossed a configured traffic limit within the 60-second window starting 2026-12-16T11:01:00+00:00 (1100 packets >= 1000). Review this suspicious pattern; it does not confirm an attack.
- [traffic_spike] Window starting 2026-12-16T11:01:00+00:00 contains 1365 packets versus 10.0 packets in the other windows (configured factor: 3x). This possible anomaly needs review.
- [many_sources_one_destination] 5 distinct source IPs sent traffic to 203.0.113.10 within the 60-second window starting 2026-12-16T11:01:00+00:00 (configured threshold: 5). This pattern alone does not establish a distributed attack.
- [high_tcp_syn_count] 1256 TCP SYN packets were observed for 203.0.113.10 (configured threshold: 100). Inspect the capture and surrounding traffic before drawing conclusions.

JSON report written to: reports/sample-report.json
```

## CSV format

Required columns:

```text
timestamp,src_ip,dst_ip,src_port,dst_port,protocol,packets,bytes
```

`timestamp` is ISO 8601. IPs must be IPv4, protocol must be `TCP` or `UDP`, and packet and byte counts must be non-negative integers (each flow must have at least one packet). An optional `syn_packets` column lets a flow file include packet-level SYN counts for TCP rows; non-zero SYN counts on UDP rows are rejected. Malformed rows are skipped and listed in the terminal and JSON report.

This is a simplified NetFlow-style CSV parser. It is not a NetFlow or IPFIX collector.

## Checks and thresholds

The CLI groups packets and bytes by source and destination IP, source and destination port, and protocol. It checks for:

- High packet or byte totals from one source within a time window.
- A packet-count spike in a time window compared with the other windows in the input.
- Several distinct sources sending records to one destination within the same time window.
- A high TCP SYN count when the CSV provides `syn_packets` or when reading a PCAP.

Thresholds can be adjusted per run. For example:

```bash
python main.py --csv samples/sample_flows.csv \
  --max-source-packets 500 --multi-source-count 4 --syn-packet-threshold 50
```

Source-volume and multiple-source checks use the configured window (60 seconds by default). The spike comparison needs at least two time windows. These fixed windows and defaults are simple examples, not universal network thresholds.

## Optional offline PCAP support

Install Scapy in the same virtual environment:

```bash
python -m pip install -r requirements-pcap.txt
python main.py --pcap path/to/authorized-capture.pcap \
  --json-report reports/pcap-report.json
```

The reader examines existing local captures only. It counts IPv4 TCP and UDP packets and counts initial TCP SYN packets (SYN set without ACK). It does not transmit packets. Captures without IPv4 TCP/UDP packets are ignored.

## Tests

```bash
pytest -q
```

The tests cover IPv4 validation, TCP/UDP parsing, rejecting UDP SYN counts, malformed CSV rows, counts and grouping, configurable thresholds, per-window source volume and multi-source rules, spikes, SYN counts, and JSON output. The PCAP reader test runs when Scapy is installed; otherwise pytest reports it as skipped.

## Limitations

- The rules are intentionally small and can produce false positives or miss patterns.
- Volume and source-count rules use fixed, non-overlapping windows; traffic on opposite sides of a window boundary is evaluated separately.
- This does not estimate a normal baseline across long-term real traffic; the spike rule only compares windows present in the same input.
- No live capture, NetFlow/IPFIX ingestion, DNS analysis, TCP connection tracking, or response action is included.
- Do not treat the report as proof of an attack or as a substitute for investigating authorized data.
