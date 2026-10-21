**Created and maintained by [Sergio Rodriguez (SSH-PuR66)](https://github.com/SSH-PuR66).**

**Find the new pattern inside the familiar noise.** LogSwift / LogSift clusters repeated log shapes and exposes novelty and bursts through one Python file. Start with [the implementation](logswift_0.py), [configuration](config.example.json), and [tests](test_logswift.py).

```sh
python logswift_0.py app.log
python -m pip install pytest
python -m pytest test_logswift.py
```

Python 3.8+; the analyzer uses the standard library. The clustering and alert thresholds are inspectable heuristics, not proof of an incident.

---

LogSift
Log pattern intelligence in a single Python file. Zero dependencies. Python 3.8+.

What It Does
Application logs contain millions of lines, but those lines are really a few dozen templates repeated with different variables. LogSift discovers those templates, ranks them by importance, and in follow mode alerts you when a never-seen pattern appears or a known pattern suddenly spikes -- typically the first sign of an incident.

Installation
git clone https://github.com/SSH-PuR66/logswift.git
cd logswift
No pip install. Uses only the Python standard library.

Requirement: Python 3.8 or higher.

Quick Start:
# Analyze a log file
python logswift_0.py app.log

# Only errors and warnings
python logswift_0.py app.log --errors-only

# Export formats
python logswift_0.py app.log --json > report.json
python logswift_0.py app.log --csv > report.csv
python logswift_0.py app.log --markdown > report.md

# Live monitoring with anomaly detection
python logswift_0.py /var/log/app.log --follow

# Build baseline from known-good traffic, then alert on new patterns
python logswift_0.py normal_traffic.log --save-baseline baseline.json
python logswift_0.py live_traffic.log --baseline baseline.json --follow

# Read from stdin
cat /var/log/syslog | python logswift_0.py -

Output Example:

  50,000 lines → 127 patterns (compression 394×)

     COUNT      %  LEVEL   TEMPLATE
  ───────────────────────────────────────────────────────────────────────────
     12,450  24.9%  ERROR   <TIMESTAMP> ERROR <IP> Request timeout after <NUM>ms *
      8,230  16.5%  WARN    <TIMESTAMP> WARN  High memory usage <NUM>%
      5,100  10.2%  INFO    <TIMESTAMP> INFO  User <NUM> logged in from <IP>

  * 3 rare error patterns (≤3 hits) — these are usually the bugs:
    · 2024-01-15 03:22:11 ERROR Null pointer exception in AuthService.init()
    · 2024-01-14 17:45:03 FATAL Database connection pool exhausted

  Analyzed in 0.23s (217,391 lines/sec)

  How It Works
1. Templatization
Each log line passes through regex substitutions that replace variables with tokens:

| Token | Matches |
|-------|---------|
| `<TIMESTAMP>` | ISO dates/times (`2024-01-15 10:23:45`) |
| `<TIME>` | Time-only (`10:23:45`, `10:23:45.123`) |
| `<UUID>` | Standard UUIDs |
| `<IP>` | IPv4 addresses (optional port) |
| `<EMAIL>` | Email addresses |
| `<URL>` | HTTP/FTP URLs |
| `<PATH>` | Unix-style file paths |
| `<HEX>` | Hex strings (12+ chars) |
| `<MEASURE>` | Numbers with units (`245ms`, `87%`, `150MB`) |
| `<NUM>` | Plain numbers |
| `<STR>` | Quoted strings |

Masks apply most-specific-first so UUIDs aren't eaten by generic hex matching.

2. Clustering
Lines producing the same template group into a cluster tracking: count, severity level, first/last seen timestamps, an example line, and a sliding window of arrival times.

3. Ranking
Clusters sort by severity first, then frequency within each tier:

FATAL / CRITICAL / PANIC  (rank 4)
ERROR                     (rank 3)
WARN / WARNING            (rank 2)
INFO                      (rank 1)
DEBUG / TRACE             (rank 0)

4. Burst Detection
Each cluster maintains a 60-second sliding window. If the recent rate (last 10 seconds) exceeds the historical average by 3x (configurable), a burst is flagged. Requires 30+ samples before activating.

5. Novelty Detection
Load a baseline via --save-baseine. When running with --baseline, any pattern not in the baseline triggers a NOVEL alert.

6. Log Rotation Resilience
In --follow mode, the tool monitors the file inode and reopens automatically when logrotate swaps the file.

Command Reference

usage: logswift_0.py [-h] [--follow] [--errors-only] [--top N] [--json] [--csv]
                     [--markdown] [--baseline FILE] [--save-baseline FILE]
                     [--config FILE] [--verbose] path

Arguments:
  path                  Log file path, or '-' for stdin

Options:
  --follow, -f          Live tail with novelty/burst alerts
  --errors-only         Only WARN/ERROR/FATAL/CRITICAL/PANIC
  --top N               Patterns to display (default: 25)
  --json                JSON output
  --csv                 CSV output
  --markdown            Markdown output
  --baseline FILE       Known templates JSON (suppresses novelty)
  --save-baseline FILE  Save learned templates to JSON
  --config FILE         Custom configuration JSON
  --verbose, -v         Debug logging


  Custom Configuration
Create a JSON config file for custom masks and thresholds:

{
  "custom_masks": [
    {"pattern": "\\border_[A-Z0-9]{10}\\b", "token": "<ORDER_ID>"},
    {"pattern": "\\btrace_id-[a-f0-9]{32}\\b", "token": "<TRACE_ID>"}
  ],
  "burst_threshold": 3.0,
  "burst_min_samples": 30,
  "window_size_seconds": 60,
  "burst_window_seconds": 10,
  "default_top": 25,
  "max_template_length": 400
}

Use with: python logswift_0.py app.log --config my_config.json

Custom masks insert at highest priority (before built-in masks).

Use Cases
Incident Response
python logswift_0.py /var/log/application.log --follow --errors-only


Burst detection shows which error is spiraling before dashboards refresh.

Security Monitoring

# During known-good period:
python logswift_0.py /var/log/auth.log --save-baseline auth_base.json

# During monitoring:
python logswift_0.py /var/log/auth.log --baseline auth_base.json --follow

Novelty alerts flag probing attempts, injection patterns, or unauthorized access.

Post-Mortem Analysis

python logswift_0.py incident.log --json --errors-only > incident.json

Export for downstream correlation and timeline analysis.

CI/CD Quality Gates

python logswift_0.py test_run.log --errors-only --json | \
  python -c "import json,sys; d=json.load(sys.stdin); \
  errs=[c for c in d['clusters'] if c['level'] in ('ERROR','FATAL')]; \
  exit(1 if errs else 0)"

  Running Tests


pip install pytest
pytest test_logsift.py -v

# With coverage
pip install pytest-cov
pytest test_logsift.py -v --cov=logswift_0 --cov-report=term-missing


Performance
Roughly 200,000-500,000 lines/sec on modern hardware. A 1GB file (~5M lines) analyzes in 10-20 seconds. Throughput reported after each run.

Requirements
Python 3.8+
No external dependencies
Tested on Linux, macOS, Windows (WSL)
Limitations
Single-threaded (no async I/O)
Baseline must be manually generated
No persistent state between runs unless saved/loaded
Burst detection needs volume (>30 occurrences/min per pattern)
License
MIT

Author
Sergio Rodriguez

GitHub: SSH-PuR66
Portfolio: sergrdz.pages.dev
LinkedIn: serg-rodriguez-453551275
Iona University '26 -- B.S. Cybersecurity (Security Threat & Analysis)