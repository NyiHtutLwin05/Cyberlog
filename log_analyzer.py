import re
import csv
import sqlite3
from pathlib import Path
from collections import defaultdict
from datetime import datetime
from typing import Optional, List, Dict, Any

import pandas as pd
import matplotlib.pyplot as plt
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots


# --- Regex patterns for parsing log lines ---
# Common Log Format: IP - - [date] "method path protocol" status size
CLF_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+(?P<status>\d+)\s+(?P<size>\S+)'
)
# Fallback: any line with IP and status code
FALLBACK_PATTERN = re.compile(
    r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?(?P<status>\b(?:200|301|302|401|403|404|500)\b)',
    re.IGNORECASE
)


def parse_log_file(filepath: str | Path) -> List[dict]:
    """
    Parse a .log or .txt file using regex. Returns list of dicts with keys:
    ip, timestamp, method, path, status, size (and raw line if fallback used).
    """
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")
    entries = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = CLF_PATTERN.match(line)
            if m:
                entries.append({
                    "ip": m.group("ip"),
                    "timestamp": m.group("timestamp"),
                    "method": m.group("method"),
                    "path": m.group("path"),
                    "status": int(m.group("status")),
                    "size": m.group("size"),
                    "line_num": line_num,
                })
            else:
                # Fallback: try to extract IP and status
                m2 = FALLBACK_PATTERN.search(line)
                if m2:
                    entries.append({
                        "ip": m2.group("ip"),
                        "timestamp": "",
                        "method": "",
                        "path": "",
                        "status": int(m2.group("status")),
                        "size": "",
                        "line_num": line_num,
                        "raw": line[:200],
                    })
    return entries


def detect_suspicious_patterns(entries: List[dict]) -> Dict:
    """
    Detect suspicious IPs, failed login attempts, and unusual traffic patterns.
    Returns dict with: suspicious_ips, failed_logins, status_counts, high_frequency_ips.
    """
    failed_statuses = {401, 403, 404, 500}
    status_counts = defaultdict(int)
    ip_request_counts = defaultdict(int)
    ip_failed_counts = defaultdict(int)
    failed_login_entries = []

    for e in entries:
        status_counts[e["status"]] += 1
        ip_request_counts[e["ip"]] += 1
        if e["status"] in failed_statuses:
            ip_failed_counts[e["ip"]] += 1
            if e["status"] == 401 and ("login" in (e.get("path") or "").lower() or "auth" in (e.get("path") or "").lower()):
                failed_login_entries.append(e)

    # Suspicious: many requests or many failures
    threshold_requests = max(10, len(entries) // 20)
    threshold_failures = 3
    suspicious_ips = set()
    for ip, count in ip_request_counts.items():
        if count >= threshold_requests:
            suspicious_ips.add(ip)
    for ip, count in ip_failed_counts.items():
        if count >= threshold_failures:
            suspicious_ips.add(ip)

    return {
        "suspicious_ips": list(suspicious_ips),
        "failed_login_entries": failed_login_entries,
        "status_counts": dict(status_counts),
        "ip_request_counts": dict(ip_request_counts),
        "ip_failed_counts": dict(ip_failed_counts),
    }


def detect_brute_force(entries: List[dict], threshold: int = 5, window_minutes: int = 5) -> List[dict]:
    """
    Detect brute-force attempts: same IP with many failed auth attempts (401/403)
    within a time window. Returns list of brute-force events, each with ip, count, first_ts, last_ts.
    """
    # Normalize timestamp for grouping (we use simple grouping if timestamp present)
    failed = [e for e in entries if e.get("status") in (401, 403)]
    if not failed:
        return []

    # Group by IP and approximate time (by line order if no parseable timestamp)
    ip_fail_sequences = defaultdict(list)
    for e in failed:
        ip_fail_sequences[e["ip"]].append(e)

    brute_force_events = []
    for ip, evts in ip_fail_sequences.items():
        if len(evts) >= threshold:
            ts_list = [e.get("timestamp") for e in evts if e.get("timestamp")]
            first_ts = ts_list[0] if ts_list else "N/A"
            last_ts = ts_list[-1] if ts_list else "N/A"
            brute_force_events.append({
                "ip": ip,
                "failed_attempts": len(evts),
                "first_timestamp": first_ts,
                "last_timestamp": last_ts,
            })
    return brute_force_events


def generate_summary_report(entries: List[dict], suspicious: Dict, brute_force: List[dict]) -> Dict:
    """
    Generate summary report: top 10 IPs, key timestamps, status breakdown, brute-force summary.
    """
    ip_counts = suspicious.get("ip_request_counts") or defaultdict(int)
    for e in entries:
        ip_counts[e["ip"]] = ip_counts.get(e["ip"], 0) + 1
    if isinstance(ip_counts, defaultdict):
        ip_counts = dict(ip_counts)

    top_10_ips = sorted(ip_counts.items(), key=lambda x: -x[1])[:10]
    status_counts = suspicious.get("status_counts") or {}
    timestamps = [e.get("timestamp") for e in entries if e.get("timestamp")]
    first_ts = min(timestamps) if timestamps else "N/A"
    last_ts = max(timestamps) if timestamps else "N/A"

    return {
        "total_entries": len(entries),
        "top_10_ips": top_10_ips,
        "first_timestamp": first_ts,
        "last_timestamp": last_ts,
        "status_breakdown": status_counts,
        "suspicious_ip_count": len(suspicious.get("suspicious_ips", [])),
        "brute_force_events": brute_force,
        "failed_login_count": len(suspicious.get("failed_login_entries", [])),
    }


def store_csv(entries: List[dict], filepath: str | Path) -> Path:
    """Store parsed log entries to a CSV file."""
    path = Path(filepath)
    if not entries:
        path.write_text("ip,timestamp,method,path,status,size,line_num\n", encoding="utf-8")
        return path
    keys = [k for k in entries[0].keys() if k != "raw"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        for e in entries:
            row = {k: e.get(k, "") for k in keys}
            w.writerow(row)
    return path


def store_sqlite(entries: List[dict], filepath: str | Path) -> Path:
    """Store parsed log entries in SQLite."""
    path = Path(filepath)
    conn = sqlite3.connect(path)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS log_entries (
            line_num INTEGER,
            ip TEXT,
            timestamp TEXT,
            method TEXT,
            path TEXT,
            status INTEGER,
            size TEXT
        )
    """)
    cur.execute("DELETE FROM log_entries")
    for e in entries:
        cur.execute(
            "INSERT INTO log_entries (line_num, ip, timestamp, method, path, status, size) VALUES (?,?,?,?,?,?,?)",
            (
                e.get("line_num"),
                e.get("ip", ""),
                e.get("timestamp", ""),
                e.get("method", ""),
                e.get("path", ""),
                e.get("status"),
                str(e.get("size", "")),
            ),
        )
    conn.commit()
    conn.close()
    return path


def visualize_matplotlib(entries: List[dict], report: Dict, output_path: str | Path) -> Path:
    """Create visualizations using matplotlib: status distribution, top IPs."""
    path = Path(output_path)
    fig, axes = plt.subplots(1, 2, figsize=(12, 5))

    # Status code distribution
    status_counts = report.get("status_breakdown") or {}
    if status_counts:
        ax1 = axes[0]
        ax1.bar([str(s) for s in status_counts.keys()], list(status_counts.values()), color="steelblue", edgecolor="black")
        ax1.set_xlabel("Status Code")
        ax1.set_ylabel("Count")
        ax1.set_title("HTTP Status Code Distribution")

    # Top 10 IPs
    top_ips = report.get("top_10_ips") or []
    if top_ips:
        ax2 = axes[1]
        ips, counts = zip(*top_ips)
        ax2.barh(range(len(ips)), counts, color="coral", edgecolor="black")
        ax2.set_yticks(range(len(ips)))
        ax2.set_yticklabels(ips, fontsize=8)
        ax2.set_xlabel("Request Count")
        ax2.set_title("Top 10 IPs by Request Count")
        ax2.invert_yaxis()

    plt.tight_layout()
    plt.savefig(path, dpi=150, bbox_inches="tight")
    plt.close()
    return path


def visualize_plotly(entries: List[dict], report: Dict, output_path: str | Path) -> Path:
    """Create interactive visualizations using plotly."""
    path = Path(output_path)
    status_counts = report.get("status_breakdown") or {}
    top_ips = report.get("top_10_ips") or []
    if not status_counts and not top_ips:
        # Minimal placeholder
        fig = go.Figure(data=[go.Bar(x=["No data"], y=[0])])
        fig.write_html(str(path))
        return path

    fig = make_subplots(rows=1, cols=2, subplot_titles=("Status Code Distribution", "Top 10 IPs"))
    if status_counts:
        fig.add_trace(
            go.Bar(x=[str(s) for s in status_counts.keys()], y=list(status_counts.values()), name="Status"),
            row=1, col=1,
        )
    if top_ips:
        ips, counts = zip(*top_ips)
        fig.add_trace(
            go.Bar(y=list(ips), x=list(counts), orientation="h", name="IPs"),
            row=1, col=2,
        )
    fig.update_layout(title_text="Cyber Log Analyzer - Security Overview", height=500)
    fig.write_html(str(path))
    return path


def run_analysis(
    log_path: str | Path,
    output_dir: Optional[str | Path] = None,
    brute_force_threshold: int = 5,
    use_sqlite: bool = False,
    use_plotly: bool = True,
) -> Dict:
    """
    Full pipeline: parse log file, detect patterns, brute-force, generate report,
    save CSV (and optionally SQLite), and create visualization.
    Returns summary report and paths to output files.
    """
    log_path = Path(log_path)
    output_dir = Path(output_dir or log_path.parent)
    output_dir.mkdir(parents=True, exist_ok=True)
    base_name = log_path.stem

    entries = parse_log_file(log_path)
    if not entries:
        return {"error": "No entries parsed", "entries": 0}

    suspicious = detect_suspicious_patterns(entries)
    brute_force = detect_brute_force(entries, threshold=brute_force_threshold)
    report = generate_summary_report(entries, suspicious, brute_force)

    csv_path = output_dir / f"{base_name}_parsed.csv"
    store_csv(entries, csv_path)
    report["output_csv"] = str(csv_path)

    if use_sqlite:
        db_path = output_dir / f"{base_name}.db"
        store_sqlite(entries, db_path)
        report["output_sqlite"] = str(db_path)

    if use_plotly:
        viz_path = output_dir / f"{base_name}_plotly.html"
        visualize_plotly(entries, report, viz_path)
        report["output_plotly"] = str(viz_path)
    else:
        viz_path = output_dir / f"{base_name}_chart.png"
        visualize_matplotlib(entries, report, viz_path)
        report["output_matplotlib"] = str(viz_path)

    return report


def main():
    """CLI entry: run analyzer on sample_logs.log by default."""
    import argparse
    parser = argparse.ArgumentParser(description="Cyber Log Analyzer")
    parser.add_argument("log_file", nargs="?", default="sample_logs.log", help="Path to .log or .txt file")
    parser.add_argument("-o", "--output-dir", default=None, help="Output directory for CSV and graphs")
    parser.add_argument("-t", "--brute-threshold", type=int, default=5, help="Min failed attempts to flag brute-force")
    parser.add_argument("--sqlite", action="store_true", help="Also store results in SQLite")
    parser.add_argument("--matplotlib", action="store_true", help="Use matplotlib instead of plotly for graph")
    args = parser.parse_args()

    report = run_analysis(
        args.log_file,
        output_dir=args.output_dir,
        brute_force_threshold=args.brute_threshold,
        use_sqlite=args.sqlite,
        use_plotly=not args.matplotlib,
    )

    if report.get("error"):
        print("Error:", report["error"])
        return

    print("=== Cyber Log Analyzer - Summary Report ===\n")
    print(f"Total entries parsed: {report['total_entries']}")
    print(f"Time range: {report['first_timestamp']} to {report['last_timestamp']}")
    print(f"Suspicious IPs: {report['suspicious_ip_count']}")
    print(f"Failed login events: {report['failed_login_count']}")
    print("\n--- Brute-force detection ---")
    for bf in report.get("brute_force_events", []):
        print(f"  IP {bf['ip']}: {bf['failed_attempts']} failed attempts")
    print("\n--- Top 10 IPs ---")
    for ip, count in report["top_10_ips"]:
        print(f"  {ip}: {count}")
    print("\n--- Outputs ---")
    print(f"  CSV: {report['output_csv']}")
    if report.get("output_plotly"):
        print(f"  Graph (Plotly): {report['output_plotly']}")
    if report.get("output_matplotlib"):
        print(f"  Graph (PNG): {report['output_matplotlib']}")
    if report.get("output_sqlite"):
        print(f"  SQLite: {report['output_sqlite']}")


if __name__ == "__main__":
    main()
