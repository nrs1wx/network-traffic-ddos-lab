import json
from datetime import datetime, timezone

from src.models import Alert, FlowRecord
from src.reporter import build_report, format_terminal_summary, write_json_report


def test_json_report_writes_summary_alerts_and_parse_warnings(tmp_path):
    rows = [FlowRecord(datetime(2026, 1, 1, tzinfo=timezone.utc), "192.0.2.1", "198.51.100.2", 50000, 443, "TCP", 2, 900)]
    alert = Alert("example", "A test explanation", {"count": 2})
    report = build_report(rows, [alert], input_format="CSV", parse_errors=["line 4: invalid row"])
    output = write_json_report(report, tmp_path / "nested" / "report.json")
    saved = json.loads(output.read_text(encoding="utf-8"))
    assert saved["summary"]["total_packets"] == 2
    assert saved["alerts"][0]["message"] == "A test explanation"
    assert saved["parse_errors"] == ["line 4: invalid row"]
    assert "not proof of a DDoS attack" in saved["note"]
    terminal = format_terminal_summary(saved)
    assert "Packets: 2" in terminal
    assert "[example] A test explanation" in terminal
