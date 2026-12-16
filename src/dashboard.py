"""Self-contained HTML dashboard for a generated traffic report."""

from html import escape
from pathlib import Path


ALERT_TITLES = {
    "high_source_volume": "High source volume",
    "traffic_spike": "Traffic spike",
    "many_sources_one_destination": "Many sources to one destination",
    "high_tcp_syn_count": "Possible SYN-flood-like pattern",
    "high_udp_volume": "Possible UDP-flood-like pattern",
}


def build_html_dashboard(report: dict[str, object]) -> str:
    """Render an offline, dependency-free view of a JSON report."""

    summary = report.get("summary", {})
    if not isinstance(summary, dict):
        summary = {}
    alerts = report.get("alerts", [])
    if not isinstance(alerts, list):
        alerts = []
    windows = report.get("traffic_windows", [])
    if not isinstance(windows, list):
        windows = []
    false_positive_review = report.get("false_positive_review", {})
    if not isinstance(false_positive_review, dict):
        false_positive_review = {}

    cards = [
        _metric_card("Input", report.get("input_format", "Unknown")),
        _metric_card("Valid records", summary.get("total_flows", 0)),
        _metric_card("Packets", summary.get("total_packets", 0)),
        _metric_card("Bytes", summary.get("total_bytes", 0)),
        _metric_card("Alerts", len(alerts)),
        _metric_card("Time windows", len(windows)),
    ]

    numeric_packets = [
        _as_nonnegative_int(window.get("packets", 0))
        for window in windows
        if isinstance(window, dict)
    ]
    maximum_packets = max(numeric_packets, default=0)
    window_rows: list[str] = []
    for window in windows:
        if not isinstance(window, dict):
            continue
        packets = _as_nonnegative_int(window.get("packets", 0))
        bytes_count = _as_nonnegative_int(window.get("bytes", 0))
        rate = _format_metric(window.get("packets_per_second"), suffix=" pps")
        width = (packets / maximum_packets * 100) if maximum_packets else 0
        start = escape(str(window.get("window_start_utc", "Unknown")))
        window_rows.append(
            "<div class='window-row'>"
            f"<span class='window-time'>{start}</span>"
            f"<div class='bar-track' role='img' aria-label='{packets} packets'>"
            f"<div class='bar-fill' style='width:{width:.2f}%'></div></div>"
            f"<span class='window-value'>{packets:,} packets · {bytes_count:,} bytes · {escape(rate)}</span>"
            "</div>"
        )
    if not window_rows:
        window_rows.append("<p class='muted'>No valid records produced a time window.</p>")

    alert_rows: list[str] = []
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        kind = str(alert.get("kind", "unknown"))
        evidence = alert.get("evidence", {})
        if not isinstance(evidence, dict):
            evidence = {}
        target = evidence.get("dst_ip") or evidence.get("src_ip") or "Traffic window"
        packets = evidence.get("packets", evidence.get("udp_packets", evidence.get("syn_packets")))
        bytes_count = evidence.get("bytes", evidence.get("udp_bytes"))
        duration = evidence.get("observed_record_span_seconds")
        rate = evidence.get("packets_per_second")
        alert_rows.append(
            "<tr>"
            f"<td><strong>{escape(ALERT_TITLES.get(kind, kind))}</strong><br>"
            f"<span class='muted'>{escape(kind)}</span></td>"
            f"<td>{escape(str(target))}</td>"
            f"<td>{escape(str(evidence.get('window_start_utc', '—')))}</td>"
            f"<td>{escape(_format_metric(packets))} pkts<br>{escape(_format_metric(bytes_count))} bytes</td>"
            f"<td>{escape(_format_metric(duration, suffix=' s'))}</td>"
            f"<td>{escape(_format_metric(rate, suffix=' pps'))}</td>"
            "<td><span class='status'>Not assessed</span></td>"
            "</tr>"
        )
    if not alert_rows:
        alert_rows.append("<tr><td colspan='7' class='muted'>No configured rule was crossed.</td></tr>")

    parse_errors = report.get("parse_errors", [])
    malformed = len(parse_errors) if isinstance(parse_errors, list) else 0
    fp_reason = escape(str(false_positive_review.get("reason", "Not assessed.")))
    generated_at = escape(str(report.get("generated_at_utc", "Unknown")))
    note = escape(str(report.get("note", "Rule-based alerts need review.")))

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Network Traffic Lab Dashboard</title>
  <style>
    :root {{ color-scheme: light; --ink:#17212b; --muted:#607080; --line:#dce3e8; --blue:#1769aa; --pale:#edf5fc; --amber:#8a5200; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; background:#f5f7f9; color:var(--ink); font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }}
    main {{ max-width:1200px; margin:32px auto; padding:0 20px 40px; }}
    h1 {{ margin:0 0 4px; font-size:clamp(24px,4vw,34px); }}
    h2 {{ margin:28px 0 12px; font-size:20px; }}
    .subtitle,.muted {{ color:var(--muted); }}
    .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:12px; margin:24px 0; }}
    .card,section {{ background:#fff; border:1px solid var(--line); border-radius:12px; }}
    .card {{ min-height:92px; padding:15px; }}
    .card-label {{ display:block; color:var(--muted); font-size:13px; }}
    .card-value {{ display:block; margin-top:6px; font-size:22px; font-weight:700; overflow-wrap:anywhere; }}
    section {{ padding:18px; margin:16px 0; overflow:hidden; }}
    .window-row {{ display:grid; grid-template-columns:minmax(175px,230px) minmax(80px,1fr) minmax(200px,260px); gap:12px; align-items:center; margin:12px 0; }}
    .window-time,.window-value {{ font-size:13px; color:var(--muted); overflow-wrap:anywhere; }}
    .bar-track {{ height:14px; background:#edf0f3; border-radius:99px; overflow:hidden; }}
    .bar-fill {{ height:100%; background:linear-gradient(90deg,#2d8acb,#71b6e4); border-radius:99px; }}
    .table-wrap {{ overflow-x:auto; }}
    table {{ width:100%; border-collapse:collapse; min-width:880px; }}
    th,td {{ padding:11px 10px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }}
    th {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.04em; }}
    .status {{ color:var(--amber); background:#fff4db; padding:3px 7px; border-radius:99px; white-space:nowrap; font-size:12px; }}
    .notice {{ border-left:4px solid #d59a24; background:#fff9eb; padding:12px 14px; border-radius:5px; }}
    footer {{ margin-top:22px; color:var(--muted); font-size:13px; }}
    @media(max-width:700px) {{ .window-row {{ grid-template-columns:1fr; gap:5px; }} main {{ margin-top:20px; }} }}
  </style>
</head>
<body>
  <main>
    <header>
      <h1>Network Traffic Lab</h1>
      <div class="subtitle">Offline rule-based summary · generated {generated_at}</div>
    </header>
    <div class="cards">{''.join(cards)}</div>
    <section>
      <h2>Traffic by time window</h2>
      {''.join(window_rows)}
    </section>
    <section>
      <h2>Rule alerts</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Pattern</th><th>Target</th><th>Window (UTC)</th><th>Volume</th><th>Observed span</th><th>Window rate</th><th>False-positive review</th></tr></thead>
          <tbody>{''.join(alert_rows)}</tbody>
        </table>
      </div>
    </section>
    <section>
      <h2>Review notes</h2>
      <p class="notice"><strong>False positives:</strong> {fp_reason}</p>
      <p>{note}</p>
      <p class="muted">Malformed rows skipped: {malformed}. Observed record span is based on timestamps in the input; it is not necessarily the actual duration of an attack.</p>
    </section>
    <footer>Local HTML file. No external scripts, services, or live traffic collection.</footer>
  </main>
</body>
</html>
"""


def write_html_dashboard(report: dict[str, object], path: str | Path) -> Path:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(build_html_dashboard(report), encoding="utf-8")
    return output_path


def _metric_card(label: str, value: object) -> str:
    return (
        "<div class='card'>"
        f"<span class='card-label'>{escape(label)}</span>"
        f"<strong class='card-value'>{escape(_format_metric(value))}</strong>"
        "</div>"
    )


def _format_metric(value: object, *, suffix: str = "") -> str:
    if value is None:
        return "—"
    if isinstance(value, (int, float)):
        if isinstance(value, float):
            text = f"{value:,.2f}".rstrip("0").rstrip(".")
        else:
            text = f"{value:,}"
        return text + suffix
    return str(value) + suffix


def _as_nonnegative_int(value: object) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0
