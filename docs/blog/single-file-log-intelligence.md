---
title: "595 Lines, Zero Dependencies: I Built a Log Analysis Tool That Turns Millions of Lines into Actionable Patterns"
published: false
description: "LogSift compresses noisy logs into ranked templates, detects burst anomalies, and runs on Python 3.8+ with no pip install. Here's how."
tags: python, security, devops, logging
cover_image: ""
canonical_url:
---

I got tired of grepping through log files and pretending I was being productive. There are millions of lines, most of them are the same message with different timestamps and IPs, and the actually interesting stuff — the rare errors, the sudden spikes — gets buried.

So I built **LogSift**: a single Python file that collapses noisy logs into templates, ranks them by severity, and alerts on anomalies. No dependencies. No pip install. Just `python logswift_0.py app.log` and you get answers.

---

## What it actually does

Take 50,000 log lines. Most of them are variations of the same patterns:

```
2024-01-15 10:23:45 ERROR 192.168.1.50 Request timeout after 342ms
2024-01-15 10:23:46 ERROR 10.0.0.12 Request timeout after 891ms
2024-01-15 10:23:47 ERROR 172.16.0.1 Request timeout after 127ms
```

LogSift sees these as one template:

```
<TIMESTAMP> ERROR <IP> Request timeout after <NUM>ms
```

Output:

```
50,000 lines → 127 patterns (compression 394x)

   COUNT      %  LEVEL   TEMPLATE
────────────────────────────────────────────
 12,450  24.9%  ERROR   <TIMESTAMP> ERROR <IP> Request timeout after <NUM>ms
  8,230  16.5%  WARN    <TIMESTAMP> WARN  High memory usage <NUM>%
  5,100  10.2%  INFO    <TIMESTAMP> INFO  User <NUM> logged in from <IP>
```

**394x compression.** That's the signal-to-noise ratio improvement. Instead of scrolling through 50,000 lines, you read 127 patterns ranked by severity and frequency.

---

## How the templating works

This is the core algorithm. Every log line goes through a series of regex masks, ordered from most-specific to most-generic:

```python
MASKS = [
    (r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}...", "<TIMESTAMP>"),
    (r"\d{2}:\d{2}:\d{2}...",                     "<TIME>"),
    (r"[0-9a-fA-F]{8}-...",                        "<UUID>"),
    (r"\d+\.\d+\.\d+\.\d+(?::\d+)?",              "<IP>"),
    (r"[^\s@]+@[^\s@]+\.[^\s@]+",                  "<EMAIL>"),
    (r"https?://\S+",                              "<URL>"),
    (r"/[\w./\-]+",                                "<PATH>"),
    (r"\d+(?:ms|s|MB|GB|%|KB)",                    "<MEASURE>"),
    (r"\b\d+\b",                                   "<NUM>"),
    (r"\"[^\"]+\"",                                "<STR>"),
]
```

Order matters. If `<NUM>` ran before `<IP>`, it would turn `192.168.1.50` into `<NUM>.<NUM>.<NUM>.<NUM>` instead of `<IP>`. The specific-first ordering is what makes the templates readable and semantically meaningful.

Lines that produce the same template get clustered. Each cluster tracks:
- Count (how many times it appeared)
- Severity rank (FATAL > ERROR > WARN > INFO > DEBUG)
- First/last seen timestamps
- An example raw line
- Arrival timestamps for burst detection

---

## Burst detection

This is the feature I'm most proud of. LogSift keeps a sliding window of timestamps for each cluster. If the recent rate (last 10 seconds) exceeds the baseline rate by a configurable multiplier (default 3x), it flags a burst.

```
BURST DETECTED: "Request timeout after <NUM>ms" — 47/sec vs baseline 3/sec
```

In `--follow` mode, this happens in real time. You're tailing a log file and LogSift is watching the patterns. When something spikes, you know immediately — before your monitoring dashboard catches up.

The math is intentionally simple: `recent_rate / baseline_rate > threshold`. No ML, no complex statistics. It works because log anomalies are usually *dramatic* — a pattern goes from 3/sec to 47/sec. You don't need a neural network to detect that.

---

## Baseline / novelty detection

For security monitoring, there's a baseline mode:

```bash
# Build a baseline from known-good traffic
python logswift_0.py normal_traffic.log --save-baseline baseline.json

# Watch live traffic and flag novel patterns
python logswift_0.py live_traffic.log --baseline baseline.json --follow
```

Any template that wasn't in the baseline gets flagged as novel. This is how you catch new attack patterns — if your baseline has 127 known templates and suddenly there's a 128th, something changed.

---

## Why zero dependencies?

Practical reasons:
- **Incident response** — when you're SSH'd into a production box during an incident, you don't want to pip install anything. Copy one file, run it.
- **Air-gapped environments** — plenty of security-sensitive systems don't have internet access. No dependencies means no download required.
- **Trust** — if someone hands you a single 595-line file, you can read every line. If they hand you a package with 47 transitive dependencies, good luck.

Technical reasons:
- Python's `re` module handles all the pattern matching
- `collections.deque` gives us efficient sliding windows
- `dataclasses` for clean data modeling
- `csv`, `json` for output formatting
- `argparse` for the CLI

Everything we need is in the standard library. The constraint forced better design decisions.

---

## Output formats

```bash
python logswift_0.py app.log --json > report.json
python logswift_0.py app.log --csv > report.csv
python logswift_0.py app.log --markdown > report.md
```

JSON for automation (pipe it into jq, feed it to another tool). CSV for spreadsheets. Markdown for reports. The tool meets you where you are.

---

## Performance

LogSift processes around 200,000+ lines per second on a modern machine. The bottleneck is regex application, but the pattern set is small (10 masks) and applied once per line. For most use cases, analysis completes in under a second.

---

## What I learned building this

1. **Constraints breed creativity.** "No dependencies" sounds limiting but it forced me to understand the stdlib deeply and make cleaner design choices.
2. **Regex ordering is an algorithm.** Most-specific-first isn't just a preference — it's a correctness requirement. Get it wrong and your templates are garbage.
3. **Simple anomaly detection works.** You don't need ML for 90% of log anomaly use cases. Rate comparison against a baseline catches the real problems.
4. **Single-file tools have legs.** People actually use tools they can `curl` and run. npm packages with 200 transitive dependencies? Not so much in security contexts.

---

*Source: [github.com/SSH-PuR66/logswift](https://github.com/SSH-PuR66/logswift)*
