# Cyber Log Analyzer – Step-by-Step Guide

This guide walks you through building and using the **Cyber Log Analyzer**: parsing logs, detecting suspicious patterns (including brute-force), storing data, and creating visualizations.

---

## What You Have in This Project

| File | Purpose |
|------|--------|
| `log_analyzer.py` | Main script: parsing, brute-force detection, summary reports, CSV/SQLite, visualization |
| `sample_logs.log` | Sample web server log (Common Log Format) for testing |
| `requirements.txt` | Python dependencies (matplotlib, plotly, pandas) |
| `STEP_BY_STEP_GUIDE.md` | This guide |

---

## Step 1: Set Up Your Environment

1. **Use Python 3.8+** (3.9 or 3.10 recommended).
2. **Create a virtual environment** (optional but recommended):
   ```bash
   python3 -m venv venv
   source venv/bin/activate   # On Windows: venv\Scripts\activate
   ```
3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

---

## Step 2: Parse Large Log Files

- **Input:** `.log` or `.txt` files.
- **How it works:** The script uses **regex** to parse each line:
  - **Common Log Format (CLF):** `IP - - [date] "method path protocol" status size`
  - **Fallback:** Lines that contain an IP and a status code (200, 401, 403, etc.) are still parsed.
- **Output:** A list of dicts with: `ip`, `timestamp`, `method`, `path`, `status`, `size`, `line_num`.

**Try it in code:**
```python
from log_analyzer import parse_log_file
entries = parse_log_file("sample_logs.log")
print(f"Parsed {len(entries)} entries")
print(entries[0])
```

---

## Step 3: Detect Suspicious Patterns

The analyzer identifies:

- **Suspicious IPs:** High request count or many failed responses (401/403/404/500).
- **Failed login attempts:** Entries with status 401 and path containing `login` or `auth`.
- **Status and per-IP counts:** For reports and charts.

**Try it:**
```python
from log_analyzer import parse_log_file, detect_suspicious_patterns
entries = parse_log_file("sample_logs.log")
suspicious = detect_suspicious_patterns(entries)
print("Suspicious IPs:", suspicious["suspicious_ips"])
print("Status counts:", suspicious["status_counts"])
```

---

## Step 4: Brute-Force Detection

- **What it does:** Finds IPs with **many failed auth attempts** (401/403) in the log.
- **Parameters:** `threshold` (default 5) = minimum number of failed attempts to flag.
- **Returns:** List of events: `ip`, `failed_attempts`, `first_timestamp`, `last_timestamp`.

**Try it:**
```python
from log_analyzer import parse_log_file, detect_brute_force
entries = parse_log_file("sample_logs.log")
bf = detect_brute_force(entries, threshold=5)
for event in bf:
    print(f"Brute-force: {event['ip']} — {event['failed_attempts']} failed attempts")
```

---

## Step 5: Store Parsed Data (CSV and SQLite)

- **CSV:** Always written (e.g. `sample_logs_parsed.csv`) with columns: `ip`, `timestamp`, `method`, `path`, `status`, `size`, `line_num`.
- **SQLite:** Optional. Use `--sqlite` when running the script, or call `store_sqlite(entries, "output.db")` in code.

**Command line:**
```bash
python log_analyzer.py sample_logs.log --sqlite
```
This produces `sample_logs_parsed.csv` and `sample_logs.db` in the same directory (or in `-o output_dir`).

---

## Step 6: Summary Reports

The script builds a **summary report** with:

- **Total entries** and **time range** (first/last timestamp).
- **Top 10 IPs** by request count.
- **Status code breakdown** (count per status).
- **Suspicious IP count** and **failed login count**.
- **Brute-force events** (IP + failed attempt count).

This is printed when you run the script and is also used for the visualizations.

---

## Step 7: Visualize Data

- **Plotly (default):** Generates an **interactive HTML** chart (e.g. `sample_logs_plotly.html`) with:
  - Status code distribution (bar chart).
  - Top 10 IPs (horizontal bar chart).
- **Matplotlib:** Use `--matplotlib` to get a **PNG** instead (e.g. `sample_logs_chart.png`).

**Commands:**
```bash
# Default: CSV + Plotly HTML
python log_analyzer.py sample_logs.log

# CSV + SQLite + Plotly
python log_analyzer.py sample_logs.log --sqlite

# CSV + PNG (matplotlib)
python log_analyzer.py sample_logs.log --matplotlib

# Custom output directory
python log_analyzer.py sample_logs.log -o ./results
```

---

## Step 8: Run the Full Pipeline

One command runs everything: parse → detect patterns → brute-force → report → CSV → graph.

```bash
python log_analyzer.py sample_logs.log -o ./output --sqlite
```

Then check:

- **Output CSV:** `output/sample_logs_parsed.csv`
- **Output graph:** `output/sample_logs_plotly.html` (open in browser)
- **Output DB (if used):** `output/sample_logs.db`

---

## Deliverables Checklist

| Deliverable | Location / How to get it |
|------------|---------------------------|
| **log_analyzer.py** | Root of project (main script). |
| **Sample log input** | `sample_logs.log`. |
| **Output CSV** | After run: `sample_logs_parsed.csv` (or in `-o` dir). |
| **Visualization** | `sample_logs_plotly.html` or `sample_logs_chart.png`. |
| **GitHub / demo** | Create a repo, push code + sample log + outputs, record a short demo video if required, and share the link. |

---

## Optional: Use Your Own Logs

- **Format:** Prefer **Common Log Format** (CLF). Example line:
  ```
  192.168.1.1 - - [15/Mar/2026:12:00:00] "GET /page HTTP/1.1" 200 1234
  ```
- **Custom logs:** If your lines have IP and status code, the fallback regex will still extract them; you may get empty `timestamp`/`path` for those lines.
- **Large files:** The script reads line-by-line, so large `.log` or `.txt` files are supported.

```bash
python log_analyzer.py /path/to/your/access.log -o ./my_results --sqlite
```

---

## Quick Reference – Main Functions

| Function | Purpose |
|----------|--------|
| `parse_log_file(path)` | Parse .log/.txt → list of entry dicts. |
| `detect_suspicious_patterns(entries)` | Suspicious IPs, failed logins, status counts. |
| `detect_brute_force(entries, threshold=5)` | Brute-force attempts by IP. |
| `generate_summary_report(entries, suspicious, brute_force)` | Full summary (top IPs, timestamps, etc.). |
| `store_csv(entries, path)` | Write entries to CSV. |
| `store_sqlite(entries, path)` | Write entries to SQLite. |
| `run_analysis(log_path, ...)` | Run full pipeline (parse, detect, report, CSV, graph). |

You’re ready to run the analyzer, inspect the CSV and graph, and share your repo or demo link to complete the mission.
