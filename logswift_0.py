#!/usr/bin/env python3
"""
LogSift — Log pattern intelligence in a single file.
Python 3.8+, stdlib only. No external dependencies.

WHAT IT SOLVES
  Millions of log lines are really a few dozen *templates* repeated with
  different variables. LogSift discovers those templates, ranks them by
  severity and frequency, and in --follow mode alerts when a never-seen
  pattern appears or a known pattern suddenly bursts.

USAGE
  python logswift_0.py app.log                      # summarize a file
  cat *.log | python logswift_0.py -                # summarize stdin
  python logswift_0.py app.log --errors-only        # only WARN/ERROR/FATAL
  python logswift_0.py app.log --json > report.json
  python logswift_0.py app.log --csv > report.csv
  python logswift_0.py app.log --markdown > report.md
  python logswift_0.py /var/log/app.log --follow    # live tail with alerts
  python logswift_0.py app.log --baseline base.json --follow

AUTHOR
  Sergio Rodriguez <sergio.w.rdz@gmail.com>
  Iona University '26 — B.S. Cybersecurity (Security Threat & Analysis)
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import math
import os
import re
import signal
import sys
import time
import io
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, TextIO, Tuple

# ── Internal Logging Setup ────────────────────────────────────────────────
logger = logging.getLogger("logsift")


def setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


# ── Configuration Defaults ────────────────────────────────────────────────
DEFAULT_CONFIG = {
    "burst_threshold": 3.0,
    "burst_min_samples": 30,
    "window_size_seconds": 60,
    "burst_window_seconds": 10,
    "default_top": 25,
    "max_template_length": 400,
}


# ── Pattern Masks (order matters: specific before generic) ───────────────
MASKS: List[Tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}"
            r"(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?\b"
        ),
        "<TIMESTAMP>",
    ),
    (re.compile(r"\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\b"), "<TIME>"),
    (
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
            r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
        "<UUID>",
    ),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "<EMAIL>"),
    (re.compile(r"(?:https?|ftp)://\S+"), "<URL>"),
    (re.compile(r"(?<![\w/])(?:/[\w.\-]+){2,}"), "<PATH>"),
    (re.compile(r"\b[0-9a-fA-F]{12,}\b"), "<HEX>"),
    (
        # (?!\w) instead of \b: '%' is not a word char, so '87%' at end of
        # line has no word boundary after it and \b would fail to match.
        re.compile(r"\b\d+(?:\.\d+)?(?:ms|s|us|µs|kb|mb|gb|KB|MB|GB|%)(?!\w)"),
        "<MEASURE>",
    ),
    # Mask numbers only after punctuation (id=54892, Status: 200) so that
    # naturally-distinct messages ("event 5" vs "event 6") stay distinct.
    (re.compile(r"(?P<pre>[:=#\[(,]\s*)\d+(?:\.\d+)?\b"), r"\g<pre><NUM>"),
    (re.compile(r'"[^"]*"'), "<STR>"),
]

# ── Level Detection ───────────────────────────────────────────────────────
LEVEL_RE: re.Pattern[str] = re.compile(
    r"\b(TRACE|DEBUG|INFO|WARN(?:ING)?|ERROR|FATAL|CRITICAL|PANIC)\b",
    re.I,
)

SEVERITY_RANK: Dict[str, int] = {
    "TRACE": 0,
    "DEBUG": 0,
    "INFO": 1,
    "WARN": 2,
    "WARNING": 2,
    "ERROR": 3,
    "FATAL": 4,
    "CRITICAL": 4,
    "PANIC": 4,
}

# ── Color Output ─────────────────────────────────────────────────────────
ANSI: bool = sys.stdout.isatty()


def paint(s: str, code: str) -> str:
    return f"\033[{code}m{s}\033[0m" if ANSI else s


LEVEL_COLOR: Dict[str, str] = {
    "ERROR": "91",
    "FATAL": "95",
    "CRITICAL": "95",
    "WARN": "93",
    "WARNING": "93",
    "INFO": "36",
    "DEBUG": "90",
    "TRACE": "90",
}


# ══════════════════════════════════════════════════════════════════════════
# TEMPLATE ENGINE
# ══════════════════════════════════════════════════════════════════════════


def templatize(line: str) -> str:
    """
    Collapse a raw log line into its structural template.

    Variable portions are replaced with semantic tokens (<IP>, <TIMESTAMP>,
    etc.) so that lines differing only in variable values produce identical
    template strings.

    Args:
        line: A single raw log line.

    Returns:
        Templatized string truncated to max_template_length characters.
    """
    s = line.strip()
    for rx, token in MASKS:
        s = rx.sub(token, s)
    return re.sub(r"\s+", " ", s)[: DEFAULT_CONFIG["max_template_length"]]


def detect_level(line: str) -> str:
    """
    Extract log severity level from a line.

    Searches for common level keywords case-insensitively.
    Returns 'INFO' if no level is found.

    Args:
        line: Raw log line string.

    Returns:
        Uppercase level string or 'INFO'.
    """
    m = LEVEL_RE.search(line)
    return m.group(1).upper() if m else "INFO"


# ══════════════════════════════════════════════════════════════════════════
# CLUSTER MODEL
# ══════════════════════════════════════════════════════════════════════════


@dataclass
class Cluster:
    """Represents a group of log lines sharing the same template."""

    template: str
    level: str = "INFO"
    count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    example: str = ""
    window: deque = field(default_factory=lambda: deque(maxlen=5000))


class Sifter:
    """
    Core analysis engine.

    Ingests log lines, builds clusters, detects bursts, and checks novelty
    against an optional baseline of known patterns.
    """

    def __init__(self, baseline_templates: Optional[List[str]] = None) -> None:
        self.clusters: Dict[str, Cluster] = {}
        self.total: int = 0
        self.baseline: Set[str] = set(baseline_templates or [])

    def ingest(
        self, line: str, now: float
    ) -> Tuple[Optional[Cluster], bool, float]:
        """
        Process a single log line.

        Returns:
            (cluster_or_None, is_novel, burst_factor)
        """
        if not line.strip():
            return None, False, 0.0

        self.total += 1
        tpl = templatize(line)
        c = self.clusters.get(tpl)
        is_novel = c is None and tpl not in self.baseline

        if c is None:
            c = self.clusters[tpl] = Cluster(
                template=tpl,
                level=detect_level(line),
                first_seen=now,
                example=line.strip()[:200],
            )

        c.count += 1
        c.last_seen = now
        c.window.append(now)

        # Burst detection
        burst = 0.0
        recent = sum(
            1 for t in c.window if now - t <= DEFAULT_CONFIG["burst_window_seconds"]
        )
        older = sum(
            1 for t in c.window if now - t <= DEFAULT_CONFIG["window_size_seconds"]
        )

        if older >= DEFAULT_CONFIG["burst_min_samples"]:
            # Baseline rate must exclude the burst window itself, otherwise a
            # genuine spike inflates its own average and masks the burst.
            baseline_count = older - recent
            baseline_windows = (
                DEFAULT_CONFIG["window_size_seconds"] - DEFAULT_CONFIG["burst_window_seconds"]
            ) / DEFAULT_CONFIG["burst_window_seconds"]
            avg_per_window = baseline_count / baseline_windows if baseline_windows > 0 else 0.0
            if avg_per_window > 0 and recent / avg_per_window >= DEFAULT_CONFIG["burst_threshold"]:
                burst = recent / avg_per_window

        logger.debug("ingest: tpl=%s novel=%s burst=%.1f", tpl[:80], is_novel, burst)
        return c, is_novel, burst

    def ranked(self, errors_only: bool = False) -> List[Cluster]:
        """Return clusters sorted by severity desc, then count desc."""
        items = list(self.clusters.values())
        if errors_only:
            items = [c for c in items if SEVERITY_RANK.get(c.level, 1) >= 2]
        return sorted(items, key=lambda c: (-SEVERITY_RANK.get(c.level, 1), -c.count))


# ══════════════════════════════════════════════════════════════════════════
# OUTPUT RENDERERS
# ══════════════════════════════════════════════════════════════════════════


def render_report(sifter: Sifter, errors_only: bool, top: int) -> None:
    """Print human-readable analysis report to stdout."""
    rows = sifter.ranked(errors_only)[:top]
    uniq = len(sifter.clusters)
    ratio = sifter.total / uniq if uniq else 0

    print(
        paint(
            f"\n  {sifter.total:,} lines -> {uniq} patterns "
            f"(compression {ratio:,.0f}x)\n",
            "1",
        )
    )
    print(f'  {"COUNT":>9}  {"%":>5}  {"LEVEL":<8} TEMPLATE')
    print("  " + "-" * 100)

    for c in rows:
        pct = 100 * c.count / max(sifter.total, 1)
        lvl = paint(f"{c.level:<8}", LEVEL_COLOR.get(c.level, "0"))
        surprise = SEVERITY_RANK.get(c.level, 1) * -math.log10(max(pct, 1e-6) / 100)
        flag = paint(" *", "91") if surprise > 6 else "  "
        print(f"  {c.count:>9,}  {pct:>4.1f}%  {lvl} {c.template[:90]}{flag}")

    rare = [c for c in sifter.ranked(True) if c.count <= 3]
    if rare and not errors_only:
        print(
            paint(
                f"\n  * {len(rare)} rare error patterns (<=3 hits):\n", "1;91"
            )
        )
        for c in rare[:5]:
            print(f"    . {c.example[:110]}")
    print()


def to_json(sifter: Sifter) -> str:
    """Export as JSON string."""
    return json.dumps(
        {
            "total_lines": sifter.total,
            "unique_patterns": len(sifter.clusters),
            "clusters": [
                {
                    "template": c.template,
                    "level": c.level,
                    "count": c.count,
                    "first_seen": c.first_seen,
                    "last_seen": c.last_seen,
                    "example": c.example,
                }
                for c in sifter.ranked()
            ],
        },
        indent=2,
    )


def to_csv(sifter: Sifter) -> str:
    """Export as CSV string."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Rank", "Count", "Percentage", "Level", "Template", "Example"])
    for rank, c in enumerate(sifter.ranked(), 1):
        pct = 100 * c.count / max(sifter.total, 1)
        writer.writerow([rank, c.count, f"{pct:.1f}%", c.level, c.template[:200], c.example[:200]])
    return output.getvalue()


def to_markdown(sifter: Sifter, errors_only: bool = False, top: int = 25) -> str:
    """Export as Markdown formatted report."""
    rows = sifter.ranked(errors_only)[:top]
    lines = [
        "# LogSift Report\n",
        f"**Total Lines:** {sifter.total:,}",
        f"**Unique Patterns:** {len(sifter.clusters)}",
        f"**Compression:** {sifter.total / max(len(sifter.clusters), 1):,.0f}x\n",
        "| Rank | Count | % | Level | Template |",
        "|------|-------|---|-------|----------|",
    ]
    for rank, c in enumerate(rows, 1):
        pct = 100 * c.count / max(sifter.total, 1)
        lines.append(f"| {rank} | {c.count:,} | {pct:.1f}% | {c.level} | `{c.template[:100]}` |")
    return "\n".join(lines)


# ══════════════════════════════════════════════════════════════════════════
# CONFIGURATION LOADING
# ══════════════════════════════════════════════════════════════════════════


def load_baseline(path: Optional[str]) -> Optional[List[str]]:
    """
    Load baseline templates from JSON file.

    Accepts a list of template strings or a full JSON export (extracts
    templates from clusters array).
    """
    if not path:
        return None

    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"Error: Baseline file not found: {path}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in baseline: {e}", file=sys.stderr)
        sys.exit(1)

    if isinstance(data, list):
        return data
    elif isinstance(data, dict) and "clusters" in data:
        return [c["template"] for c in data["clusters"]]
    else:
        print(f"Error: Unexpected baseline format: {path}", file=sys.stderr)
        sys.exit(1)


def load_config(path: Optional[str]) -> None:
    """
    Load custom configuration from JSON file.

    Applies custom masks at the front of MASKS so they take priority.
    Overrides default threshold values.
    """
    if not path:
        return

    global MASKS, DEFAULT_CONFIG

    try:
        with open(path) as f:
            config = json.load(f)
    except FileNotFoundError:
        print(f"Error: Config file not found: {path}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in config: {e}", file=sys.stderr)
        sys.exit(1)

    # Insert custom masks at front (highest priority)
    for mask_def in reversed(config.get("custom_masks", [])):
        try:
            compiled = re.compile(mask_def["pattern"])
            MASKS.insert(0, (compiled, mask_def["token"]))
            logger.debug("custom mask: %s -> %s", mask_def["pattern"], mask_def["token"])
        except re.error as e:
            print(f"Error: Bad regex '{mask_def['pattern']}': {e}", file=sys.stderr)
            sys.exit(1)

    # Override defaults
    for key in (
        "burst_threshold", "burst_min_samples", "window_size_seconds",
        "burst_window_seconds", "default_top", "max_template_length"
    ):
        if key in config:
            DEFAULT_CONFIG[key] = config[key]


# ══════════════════════════════════════════════════════════════════════════
# ANALYSIS MODES
# ══════════════════════════════════════════════════════════════════════════


def analyze(path: str, args: argparse.Namespace) -> None:
    """Analyze a log file (or stdin) and output results."""
    start_time = time.time()
    sifter = Sifter(load_baseline(args.baseline))

    # Open file or use stdin
    if path == "-":
        stream: TextIO = sys.stdin
    else:
        try:
            stream = open(path, errors="replace")
        except FileNotFoundError:
            print(f"Error: File not found: {path}", file=sys.stderr)
            sys.exit(1)
        except PermissionError:
            print(f"Error: Permission denied: {path}", file=sys.stderr)
            sys.exit(1)
        except IsADirectoryError:
            print(f"Error: Path is a directory: {path}", file=sys.stderr)
            sys.exit(1)

    try:
        with stream if path != "-" else sys.stdin as fh:
            now = time.time()
            for line in fh:
                sifter.ingest(line, now)
    except KeyboardInterrupt:
        print("\nAnalysis interrupted.", file=sys.stderr)
        sys.exit(130)

    elapsed = time.time() - start_time

    # Output in requested format
    if args.json:
        print(to_json(sifter))
    elif args.csv:
        print(to_csv(sifter))
    elif args.markdown:
        print(to_markdown(sifter, args.errors_only, args.top))
    else:
        render_report(sifter, args.errors_only, args.top)
        if elapsed > 0:
            print(paint(f"  Analyzed in {elapsed:.2f}s ({sifter.total / elapsed:,.0f} lines/sec)", "90"))

    # Save baseline if requested
    if args.save_baseline:
        try:
            with open(args.save_baseline, "w") as f:
                json.dump(sorted(sifter.clusters.keys()), f, indent=2)
            print(paint(f"  Baseline saved -> {args.save_baseline}\n", "90"))
        except IOError as e:
            print(f"Error: Cannot write baseline: {e}", file=sys.stderr)
            sys.exit(1)


def follow(path: str, args: argparse.Namespace) -> None:
    """
    Live tail mode with novelty + burst alerting.
    Survives log rotation via inode monitoring.
    """
    sifter = Sifter(load_baseline(args.baseline))
    print(paint(f"  Following {path} -- alerts on novel patterns & bursts (Ctrl-C for summary)\n", "1"))

    try:
        fh: TextIO = open(path, errors="replace")
        ino: int = os.fstat(os.open(path, os.O_RDONLY)).st_ino
    except FileNotFoundError:
        print(f"Error: File not found: {path}", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(f"Error: Permission denied: {path}", file=sys.stderr)
        sys.exit(1)

    fh.seek(0, os.SEEK_END)

    try:
        while True:
            line = fh.readline()
            if not line:
                # Handle log rotation
                try:
                    if os.stat(path).st_ino != ino:
                        fh.close()
                        fh = open(path, errors="replace")
                        ino = os.fstat(fh.fileno()).st_ino
                        logger.info("detected log rotation, reopened file")
                except FileNotFoundError:
                    pass
                time.sleep(0.25)
                continue

            now = time.time()
            c, novel, burst = sifter.ingest(line, now)

            if c is None:
                continue

            sev = SEVERITY_RANK.get(c.level, 1)

            if novel and (sev >= 2 or not args.errors_only):
                print(paint(f"  NOVEL [{c.level}] ", "1;95") + c.template[:100])
                print(paint(f"           e.g. {c.example[:110]}", "90"))

            if burst:
                print(
                    paint(f"  BURST x{burst:.1f} [{c.level}] ", "1;93")
                    + f"{c.template[:90]}  ({c.count:,} total)"
                )

    except KeyboardInterrupt:
        print(paint("\n  -- session summary --", "1"))
        render_report(sifter, args.errors_only, args.top)
    finally:
        fh.close()


# ══════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════


def main() -> None:
    ap = argparse.ArgumentParser(
        description="LogSift -- log pattern intelligence",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  %(prog)s app.log                     Summarize a log file
  %(prog)s app.log --errors-only       Show only warnings and errors
  %(prog)s app.log --json              Export as JSON
  %(prog)s app.log --follow            Live tail with anomaly alerts
  %(prog)s app.log --baseline base.json --follow""",
    )

    ap.add_argument("path", help="Log file path, or '-' for stdin")
    ap.add_argument("--follow", "-f", action="store_true", help="Live tail with alerts")
    ap.add_argument("--errors-only", action="store_true", help="Only WARN/ERROR/FATAL clusters")
    ap.add_argument("--top", type=int, default=DEFAULT_CONFIG["default_top"], help="Patterns to display (default: 25)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--csv", action="store_true", help="CSV output")
    ap.add_argument("--markdown", action="store_true", help="Markdown output")
    ap.add_argument("--baseline", metavar="FILE", help="Known templates JSON (suppresses novelty)")
    ap.add_argument("--save-baseline", metavar="FILE", help="Save learned templates to JSON")
    ap.add_argument("--config", metavar="FILE", help="Custom configuration JSON")
    ap.add_argument("--verbose", "-v", action="store_true", help="Debug logging")

    args = argparse.Namespace(**vars(ap.parse_args()))

    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)

    setup_logging(args.verbose)
    load_config(args.config)
    logger.debug("start: path=%s follow=%s errors_only=%s", args.path, args.follow, args.errors_only)

    if args.follow:
        follow(args.path, args)
    else:
        analyze(args.path, args)


if __name__ == "__main__":
    main()