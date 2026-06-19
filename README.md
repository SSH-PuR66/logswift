# LogSift

Lightweight log pattern intelligence in a single Python file — zero dependencies. Fast, portable, and designed to help incident responders and security engineers find the important patterns in millions of log lines.

[![GitHub](https://img.shields.io/badge/GitHub-SSH--PuR66-181717?logo=github)](https://github.com/SSH-PuR66)
[![Portfolio](https://img.shields.io/badge/Portfolio-sergrdz.pages.dev-F78166?logo=cloudflare)](https://sergrdz.pages.dev)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-serg--rodriguez--453551275-0A66C2?logo=linkedin)](https://www.linkedin.com/in/serg-rodriguez-453551275/)
[![License](https://img.shields.io/badge/License-MIT-blue)](./LICENSE)

Table of contents
- What is LogSift?
- Key features
- Quick start
- Examples and output
- How it works (overview)
- Configuration
- Use cases
- Performance & limitations
- Tests
- Contributing
- License & author

What is LogSift?
----------------
LogSift collapses noisy application logs into templates (patterns), ranks them by importance, and alerts on novel or bursting patterns. It is distributed as a single Python file with no external dependencies and runs on Python 3.8+.

Why use LogSift?
- Understand the signal in large logs quickly (e.g., millions of lines → a few dozen templates).
- Detect spikes (bursts) in error patterns before dashboards catch up.
- Detect novel patterns vs. a known “good” baseline for security monitoring.
- Export results for automation and downstream analysis (JSON / CSV / Markdown).

Key features
------------
- Single-file tool: logswift_0.py (no pip install required)
- Template extraction with typed tokens (timestamps, IPs, UUIDs, paths, measures, etc.)
- Severity-ranked clustering (FATAL→DEBUG)
- Burst detection (sliding windows, configurable thresholds)
- Novelty/baseline mode (save and load baseline templates)
- Multiple output formats: JSON, CSV, Markdown
- Follow mode with logrotate resilience (inode monitoring)
- Configurable masks and thresholds via JSON

Quick start
-----------
Requirements: Python 3.8+

Clone and run:
```bash
git clone https://github.com/SSH-PuR66/logswift.git
cd logswift

# Analyze a log file
python logswift_0.py /path/to/app.log

# Only errors and warnings
python logswift_0.py /path/to/app.log --errors-only

# Export formats
python logswift_0.py /path/to/app.log --json > report.json
python logswift_0.py /path/to/app.log --csv > report.csv
python logswift_0.py /path/to/app.log --markdown > report.md

# Live tail with anomaly detection
python logswift_0.py /var/log/app.log --follow

# Build and use a baseline
python logswift_0.py normal_traffic.log --save-baseline baseline.json
python logswift_0.py live_traffic.log --baseline baseline.json --follow

# Read from stdin
cat /var/log/syslog | python logswift_0.py -
```

Examples & sample output
------------------------
Summary line:
```
50,000 lines → 127 patterns (compression 394×)
```

Top clusters:
```
   COUNT      %  LEVEL   TEMPLATE
────────────────────────────────────────────────────
 12,450  24.9%  ERROR   <TIMESTAMP> ERROR <IP> Request timeout after <NUM>ms *
  8,230  16.5%  WARN    <TIMESTAMP> WARN  High memory usage <NUM>%
  5,100  10.2%  INFO    <TIMESTAMP> INFO  User <NUM> logged in from <IP>
```

Rare errors (helpful for debugging):
```
* 3 rare error patterns (≤3 hits) — these are usually the bugs:
  · 2024-01-15 03:22:11 ERROR Null pointer exception in AuthService.init()
  · 2024-01-14 17:45:03 FATAL Database connection pool exhausted
```

Performance summary:
```
Analyzed in 0.23s (217,391 lines/sec)
```

How it works (overview)
-----------------------
1. Templatization
   - Each line is normalized through a set of regex masks that replace variable parts with typed tokens.
   - Built-in tokens include:
     - `<TIMESTAMP>` — ISO dates/times (e.g., `2024-01-15 10:23:45`)
     - `<TIME>` — time-only (e.g., `10:23:45.123`)
     - `<UUID>` — standard UUIDs
     - `<IP>` — IPv4 addresses (with optional port)
     - `<EMAIL>` — email addresses
     - `<URL>` — HTTP/FTP URLs
     - `<PATH>` — Unix-style file paths
     - `<HEX>` — long hex strings (12+ chars)
     - `<MEASURE>` — numbers with units (`245ms`, `87%`, `150MB`)
     - `<NUM>` — plain numbers
     - `<STR>` — quoted strings
   - Masks are applied most-specific-first to avoid overmatching.

2. Clustering
   - Lines that produce the same template are grouped into a cluster tracking count, severity, example line, first/last seen, and arrival timestamps.

3. Ranking
   - Clusters are sorted by severity tier, then by frequency:
     - FATAL/CRITICAL/PANIC (rank 4)
     - ERROR (rank 3)
     - WARN/WARNING (rank 2)
     - INFO (rank 1)
     - DEBUG/TRACE (rank 0)

4. Burst detection
   - Each cluster keeps a sliding window (default 60s). If recent rate (default: last 10s) exceeds historical average by a configurable multiplier (default 3×) and a minimum number of samples exist, the pattern is flagged as a burst.

5. Novelty detection
   - Save a baseline (known-good patterns). When run with `--baseline`, any pattern not in the baseline triggers a NOVEL alert.

6. Follow mode & rotation resilience
   - In `--follow` mode the tool monitors file inode and automatically reopens rotated logs.

Command reference
-----------------
Usage:
```
usage: logswift_0.py [-h] [--follow] [--errors-only] [--top N] [--json] [--csv]
                     [--markdown] [--baseline FILE] [--save-baseline FILE]
                     [--config FILE] [--verbose] path
```

Key flags:
- `--follow, -f`        Live tail with novelty/burst alerts
- `--errors-only`       Only WARN/ERROR/FATAL/CRITICAL/PANIC
- `--top N`             Patterns to display (default: 25)
- `--json`/`--csv`/`--markdown`  Output formats
- `--baseline FILE`     Known templates JSON (suppress novelty for baseline items)
- `--save-baseline FILE` Save learned templates
- `--config FILE`       Custom mask/threshold config JSON
- `--verbose, -v`       Enable debug logging

Custom configuration
--------------------
Create a JSON config to add custom masks or change thresholds. Custom masks are applied before built-in masks.

Example:
```json
{
  "custom_masks": [
    {"pattern": "\\order_[A-Z0-9]{10}\\b", "token": "<ORDER_ID>"},
    {"pattern": "\\btrace_id-[a-f0-9]{32}\\b", "token": "<TRACE_ID>"}
  ],
  "burst_threshold": 3.0,
  "burst_min_samples": 30,
  "window_size_seconds": 60,
  "burst_window_seconds": 10,
  "default_top": 25,
  "max_template_length": 400
}
```

Use cases
---------
- Incident response — find the error causing the outage.
- Security monitoring — baseline known-good traffic and alert on novel templates.
- Post-mortem analysis — reduce logs to meaningful events for timelines.
- CI quality gates — fail builds if new ERROR/FATAL templates appear.

Performance & limitations
-------------------------
- Typical throughput: 200k–500k lines/sec on modern hardware.
- A 1GB file (~5M lines) processes in ~10–20s (hardware dependent).
- Single-threaded (no async I/O).
- Burst detection needs volume (configurable; defaults require ≥30 samples).
- Baseline must be built manually with `--save-baseline`.

Testing
-------
Unit tests are included:
```bash
# run unit tests
pip install pytest
pytest test_logsift.py -v

# with coverage
pip install pytest-cov
pytest test_logsift.py -v --cov=logswift_0 --cov-report=term-missing
```

Contributing
------------
Contributions, bug reports, and feature requests are welcome. If you'd like me to help with a PR (tests included), open an issue or a draft PR and I can assist.

License
-------
This project is licensed under the MIT License — see the LICENSE file for details.

Author & links
--------------
Sergio Rodriguez  
Iona University '26 — B.S. Cybersecurity (Security Threat & Analysis)

- GitHub: https://github.com/SSH-PuR66
- Portfolio: https://sergrdz.pages.dev
- LinkedIn: https://www.linkedin.com/in/serg-rodriguez-453551275/

Built with focus on blue team ops, security tooling, and making incident response faster.
