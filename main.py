"""Command-line entry point for the local network traffic lab."""

import argparse
from pathlib import Path

from src.ddos_detector import detect_suspicious_patterns
from src.dashboard import write_html_dashboard
from src.flow_parser import parse_flow_csv
from src.models import DetectionThresholds
from src.pcap_reader import PcapReadError, read_pcap
from src.reporter import build_report, format_terminal_summary, write_json_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Summarize local CSV flows or an offline PCAP and flag suspicious patterns."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--csv", type=Path, help="local simplified flow CSV")
    source.add_argument("--pcap", type=Path, help="local offline PCAP file (requires Scapy)")
    parser.add_argument("--json-report", type=Path, default=Path("reports/traffic-report.json"))
    parser.add_argument("--html-report", type=Path, default=Path("reports/traffic-dashboard.html"))
    parser.add_argument("--max-source-packets", type=int, default=1_000)
    parser.add_argument("--max-source-bytes", type=int, default=1_000_000)
    parser.add_argument("--spike-factor", type=float, default=3.0)
    parser.add_argument("--min-spike-packets", type=int, default=100)
    parser.add_argument("--window-seconds", type=int, default=60)
    parser.add_argument("--multi-source-count", type=int, default=5)
    parser.add_argument("--syn-packet-threshold", type=int, default=100)
    parser.add_argument("--udp-packet-threshold", type=int, default=1_000)
    parser.add_argument("--udp-byte-threshold", type=int, default=1_000_000)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        thresholds = DetectionThresholds(
            max_source_packets=args.max_source_packets,
            max_source_bytes=args.max_source_bytes,
            spike_factor=args.spike_factor,
            min_spike_packets=args.min_spike_packets,
            window_seconds=args.window_seconds,
            multi_source_count=args.multi_source_count,
            syn_packet_threshold=args.syn_packet_threshold,
            udp_packet_threshold=args.udp_packet_threshold,
            udp_byte_threshold=args.udp_byte_threshold,
        )
        if args.csv:
            records, parse_errors = parse_flow_csv(args.csv)
            input_format = "CSV"
        else:
            records = read_pcap(args.pcap)
            parse_errors = []
            input_format = "PCAP"
    except (OSError, ValueError, PcapReadError) as exc:
        parser.error(str(exc))

    alerts = detect_suspicious_patterns(records, thresholds)
    report = build_report(
        records,
        alerts,
        input_format=input_format,
        parse_errors=parse_errors,
        thresholds=thresholds,
    )
    output_path = write_json_report(report, args.json_report)
    dashboard_path = write_html_dashboard(report, args.html_report)

    print(format_terminal_summary(report))
    print(f"\nJSON report written to: {output_path}")
    print(f"HTML dashboard written to: {dashboard_path}")
    if parse_errors:
        print("First parse warnings:")
        for warning in parse_errors[:5]:
            print(f"- {warning}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
