# Network Traffic Monitoring & DDoS Detection Lab

A small Python learning project for summarizing IPv4 flow records and inspecting existing offline PCAP captures. It applies configurable rules to fixed time windows and flags **possible** traffic patterns for review. An alert is not proof that an attack occurred.

The lab does not create or transmit packets, capture live traffic, scan networks, or apply mitigations.

## Setup

```bash
cd network-traffic-ddos-lab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

CSV analysis and the HTML dashboard use the Python standard library. The default requirements install pytest for the existing test suite. Optional PCAP reading needs Scapy:

```bash
python -m pip install -r requirements-pcap.txt
```

## Run the included synthetic sample

```bash
python main.py \
  --csv samples/sample_flows.csv \
  --json-report reports/sample-report.json \
  --html-report reports/sample-dashboard.html
```

The command prints a terminal summary and writes both a JSON report and a self-contained HTML dashboard. Open `reports/sample-dashboard.html` in a browser to inspect the time-window chart, alert evidence, traffic volume, observed record span, and false-positive review status. The sample uses documentation-only IPv4 addresses and synthetic data.

## CSV input

Required columns:

```text
timestamp,src_ip,dst_ip,src_port,dst_port,protocol,packets,bytes
```

`timestamp` is ISO 8601. Addresses must be IPv4, protocol must be `TCP` or `UDP`, ports must be in the valid range, and packet/byte counts must be non-negative integers (each record must contain at least one packet). An optional `syn_packets` column can provide TCP SYN counts. Non-zero SYN counts on UDP rows are rejected. Malformed rows are skipped and reported.

This is a simplified NetFlow-style CSV format, **not** a NetFlow or IPFIX collector.

## Rules and thresholds

The analyzer summarizes packets and bytes by source, destination, port, protocol, and fixed time window. It flags:

- High packet or byte volume from one source within a window.
- A packet-count spike compared with other windows in the same input.
- Several distinct source addresses sending to one destination in one window.
- **Possible SYN-flood-like traffic** when the TCP SYN count for one destination crosses its threshold in a window.
- **Possible UDP-flood-like traffic** when UDP packets or bytes to one destination cross a threshold in a window.

These are simple threshold indicators. Legitimate bursts can trigger them; the tool does not distinguish an attack from benign activity by itself. The default window is 60 seconds. SYN and UDP checks are grouped by destination and window.

Adjust thresholds per run:

```bash
python main.py --csv samples/sample_flows.csv \
  --window-seconds 60 \
  --max-source-packets 500 \
  --multi-source-count 4 \
  --syn-packet-threshold 50 \
  --udp-packet-threshold 800 \
  --udp-byte-threshold 750000
```

## Report fields

The JSON report includes totals per time window, packets and bytes, protocol counts, the configured rule thresholds, and evidence for each alert. Alert evidence includes the window start, packet/byte volume, average packets per second within the configured window, and the span between the first and last input-record timestamps when available.

The observed record span is not necessarily the true duration of an event. CSV flow records may summarize traffic over an unknown period. **False-positive counts and rates are reported as not evaluated** because the input format has no ground-truth labels. They cannot be inferred reliably from the alerts alone.

The HTML dashboard is generated locally and uses no external scripts or services. Alert values originating from input data are escaped before rendering.

## Optional offline PCAP input

```bash
python main.py --pcap path/to/authorized-capture.pcap \
  --json-report reports/pcap-report.json \
  --html-report reports/pcap-dashboard.html
```

The reader examines an existing local capture only. It counts IPv4 TCP and UDP packets and initial TCP SYN packets (SYN set without ACK). No packets are sent. Captures without IPv4 TCP/UDP packets are ignored.

## Triage notes

For a short offline review sequence for possible SYN and UDP flood-like alerts, see [`docs/incident-response.md`](docs/incident-response.md). It is a study checklist, not a production response procedure.

## Limitations

- Alerts can be false positives or miss patterns; no baseline from long-term traffic is learned.
- Fixed non-overlapping windows can split activity at a boundary.
- Traffic spikes are compared only with other windows present in the same input.
- The tool does not analyze DNS behavior, connection state, BGP, NetFlow/IPFIX, application-layer floods, or live network traffic.
- It does not calculate false-positive rates without labeled ground truth, and it does not confirm or mitigate DDoS attacks.
