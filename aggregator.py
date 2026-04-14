#!/usr/bin/env python3
"""
============================================================
LOG AGGREGATOR — DevOps Home Lab Project #4
Author: Chip Sineath
GitHub: github.com/Chippa88/devops-log-aggregator
============================================================
WHAT THIS SCRIPT DOES:
    Scans multiple log files from your system, parses them,
    identifies errors and warnings, counts occurrences, and
    generates a clean daily summary report.

    In real DevOps, log aggregation is critical. When something
    breaks at 3am, you need to quickly answer:
    - WHAT failed?
    - WHEN did it start failing?
    - HOW many times has it failed?
    - WHERE did the error come from?

    Tools like the ELK Stack (Elasticsearch, Logstash, Kibana)
    or Grafana Loki do this at massive scale. This script teaches
    you the CONCEPTS those tools are built on.

HOW TO RUN:
    python3 aggregator.py
    python3 aggregator.py --log-dir /var/log --output ./report.txt
============================================================
"""

# 'import' brings in Python's built-in libraries.
# A library is a collection of pre-written code you can use.
import os           # Operating system functions (file paths, directories)
import re           # Regular expressions (pattern matching in text)
import sys          # System-specific functions (exit, argv)
import json         # JSON encode/decode
import argparse     # Command-line argument parsing
import gzip         # Read compressed (.gz) log files
from datetime import datetime, timedelta    # Date and time handling
from collections import defaultdict, Counter  # Specialized data structures
from pathlib import Path                    # Modern file path handling

# ── CONFIGURATION ─────────────────────────────────────────
# In Python, constants are usually ALL_CAPS by convention
# A 'list' stores multiple values: [item1, item2, item3]
# A 'tuple' is like a list but unchangeable: (item1, item2)

# Log files we want to monitor
# Path objects handle cross-platform path differences automatically
DEFAULT_LOG_SOURCES = [
    "/var/log/syslog",
    "/var/log/auth.log",
    "/var/log/nginx/access.log",
    "/var/log/nginx/error.log",
    "/var/log/docker.log",
    "/var/log/kern.log",
]

# Regex patterns that identify error-level log entries
# re.compile() pre-compiles the pattern for better performance
# re.IGNORECASE means uppercase/lowercase both match
# The | character means OR in regex
ERROR_PATTERNS = [
    re.compile(r'\b(error|critical|fatal|exception|traceback)\b', re.IGNORECASE),
    re.compile(r'\b(failed|failure|denied|refused)\b', re.IGNORECASE),
    re.compile(r'\b(out of memory|oom|killed)\b', re.IGNORECASE),
    re.compile(r'\b(connection refused|timeout|unreachable)\b', re.IGNORECASE),
]

# Patterns for warning-level entries
WARNING_PATTERNS = [
    re.compile(r'\b(warn|warning|deprecated|slow|high)\b', re.IGNORECASE),
    re.compile(r'\b(retry|retrying|reconnect)\b', re.IGNORECASE),
]

# Patterns we should IGNORE (too noisy, not useful)
IGNORE_PATTERNS = [
    re.compile(r'logrotate', re.IGNORECASE),
    re.compile(r'started session|closed session', re.IGNORECASE),
    re.compile(r'-- MARK --'),
]

# ── DATA CLASSES ──────────────────────────────────────────
# A 'class' is a blueprint for creating objects.
# An object bundles data (attributes) and behavior (methods) together.
class LogEntry:
    """
    Represents a single parsed line from a log file.
    
    Python docstrings (triple-quoted strings) document what a class
    or function does. Good docstrings = good code documentation.
    """
    
    # __init__ is the constructor — runs when you create a new LogEntry()
    # 'self' refers to the specific instance being created
    def __init__(self, source_file, line_number, raw_line, timestamp=None,
                 level="INFO", message=""):
        self.source_file = source_file    # Which log file this came from
        self.line_number = line_number    # Line number in that file
        self.raw_line = raw_line.strip()  # The original text (strip removes trailing newline)
        self.timestamp = timestamp         # When this event happened (datetime object)
        self.level = level                 # ERROR, WARNING, INFO, etc.
        self.message = message             # The parsed message text

    # __repr__ defines how this object looks when printed
    def __repr__(self):
        return f"LogEntry(level={self.level}, source={os.path.basename(self.source_file)})"


# ── PARSER FUNCTIONS ──────────────────────────────────────

def parse_timestamp(line):
    """
    Try to extract a timestamp from a log line.
    Different log formats use different timestamp formats, so we try several.
    
    Args:
        line (str): A single log line
    
    Returns:
        datetime object if found, None if no timestamp detected
    """
    # List of (regex_pattern, datetime_format) tuples to try
    # We try them in order until one works
    timestamp_formats = [
        # Syslog format: "Apr 14 03:45:22"
        (r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})', '%b %d %H:%M:%S'),
        # ISO 8601 format: "2026-04-14T03:45:22"
        (r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})', '%Y-%m-%dT%H:%M:%S'),
        # Common log format: "14/Apr/2026:03:45:22"
        (r'(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})', '%d/%b/%Y:%H:%M:%S'),
        # Date only: "2026-04-14"
        (r'(\d{4}-\d{2}-\d{2})', '%Y-%m-%d'),
    ]
    
    for pattern, fmt in timestamp_formats:
        # re.search: finds the pattern ANYWHERE in the string (not just start)
        match = re.search(pattern, line)
        if match:
            try:
                # strptime: "string parse time" — converts a string to a datetime
                # match.group(1): returns the first captured group from the regex
                ts = datetime.strptime(match.group(1), fmt)
                # If year not in format, assume current year
                if ts.year == 1900:
                    ts = ts.replace(year=datetime.now().year)
                return ts
            except ValueError:
                # If parsing fails, try the next format
                continue
    
    return None  # No timestamp found


def classify_line(line):
    """
    Determine the severity level of a log line.
    Returns: "ERROR", "WARNING", "IGNORE", or "INFO"
    """
    # Check ignore patterns first
    for pattern in IGNORE_PATTERNS:
        if pattern.search(line):
            return "IGNORE"
    
    # Check error patterns
    for pattern in ERROR_PATTERNS:
        if pattern.search(line):
            return "ERROR"
    
    # Check warning patterns
    for pattern in WARNING_PATTERNS:
        if pattern.search(line):
            return "WARNING"
    
    return "INFO"


def read_log_file(filepath):
    """
    Read a log file and yield its lines.
    Handles both regular files and compressed .gz files.
    
    'yield' makes this a "generator function" — instead of returning
    all lines at once (which could crash your RAM on huge log files),
    it yields one line at a time. The 'for' loop calling this function
    gets one line at a time without loading everything into memory.
    
    Args:
        filepath (str): Path to the log file
    
    Yields:
        str: Individual lines from the file
    """
    path = Path(filepath)
    
    # Check if file exists and is readable
    if not path.exists():
        print(f"  ⚠️  File not found: {filepath}")
        return
    
    if not os.access(filepath, os.R_OK):
        print(f"  ⚠️  Permission denied: {filepath}")
        return
    
    try:
        # Handle .gz compressed log files (logrotate often compresses old logs)
        if filepath.endswith('.gz'):
            # gzip.open works just like open() but decompresses on the fly
            # 'rt' = read text mode (as opposed to 'rb' = read bytes)
            opener = gzip.open(filepath, 'rt', encoding='utf-8', errors='replace')
        else:
            # encoding='utf-8': how to interpret the bytes in the file as text
            # errors='replace': if there's a character we can't decode, use ?
            opener = open(filepath, 'r', encoding='utf-8', errors='replace')
        
        # 'with' statement: automatically closes the file when done (even on errors)
        with opener as f:
            # enumerate: gives us both an index (i) and the value (line) 
            for i, line in enumerate(f, start=1):
                yield i, line.rstrip('\n')  # yield the line number and text
    
    except PermissionError:
        print(f"  ❌ Cannot read {filepath}: Permission denied")
    except Exception as e:
        print(f"  ❌ Error reading {filepath}: {e}")


def aggregate_logs(log_sources, hours_back=24):
    """
    Main aggregation function. Processes all log sources and
    returns a structured summary of what was found.
    
    Args:
        log_sources (list): List of log file paths
        hours_back (int): How many hours back to analyze
    
    Returns:
        dict: Aggregated statistics and entries
    """
    # cutoff_time: only analyze logs from the last N hours
    cutoff_time = datetime.now() - timedelta(hours=hours_back)
    
    # defaultdict(list): like a regular dict but auto-creates empty lists
    # for keys that don't exist yet (avoids KeyError)
    results = {
        "summary": {
            "generated_at": datetime.now().isoformat(),
            "hours_analyzed": hours_back,
            "files_scanned": 0,
            "total_lines": 0,
            "errors": 0,
            "warnings": 0,
            "ignored": 0,
        },
        "errors_by_source": defaultdict(list),      # {filename: [error_lines]}
        "warnings_by_source": defaultdict(list),
        "error_patterns": Counter(),                  # {pattern: count}
        "timeline": defaultdict(int),                 # {hour: error_count}
        "top_errors": [],
    }
    
    print(f"\n🔍 Scanning {len(log_sources)} log sources (last {hours_back}h)...\n")
    
    for source in log_sources:
        print(f"  📄 {source}")
        file_errors = 0
        file_lines = 0
        
        for line_num, line in read_log_file(source):
            file_lines += 1
            results["summary"]["total_lines"] += 1
            
            # Parse timestamp to check if it's in our time window
            ts = parse_timestamp(line)
            if ts and ts < cutoff_time:
                continue  # Skip old entries
            
            # Classify this line
            level = classify_line(line)
            
            if level == "IGNORE":
                results["summary"]["ignored"] += 1
                continue
            
            elif level == "ERROR":
                results["summary"]["errors"] += 1
                file_errors += 1
                
                # Store in errors_by_source (cap at 50 per file to avoid huge reports)
                source_name = os.path.basename(source)
                if len(results["errors_by_source"][source_name]) < 50:
                    results["errors_by_source"][source_name].append({
                        "line": line_num,
                        "text": line[:200],  # Truncate very long lines
                        "timestamp": ts.isoformat() if ts else None
                    })
                
                # Track error pattern frequency for "top errors" section
                # Extract key phrase from line for grouping similar errors
                key_phrase = re.sub(r'\d+', 'N', line[:80])  # Replace numbers with N
                results["error_patterns"][key_phrase] += 1
                
                # Track by hour for timeline
                if ts:
                    hour_key = ts.strftime('%Y-%m-%d %H:00')
                    results["timeline"][hour_key] += 1
            
            elif level == "WARNING":
                results["summary"]["warnings"] += 1
                source_name = os.path.basename(source)
                if len(results["warnings_by_source"][source_name]) < 20:
                    results["warnings_by_source"][source_name].append({
                        "line": line_num,
                        "text": line[:200],
                        "timestamp": ts.isoformat() if ts else None
                    })
        
        results["summary"]["files_scanned"] += 1
        print(f"     Lines: {file_lines} | Errors: {file_errors}")
    
    # Get top 10 most frequent error patterns
    # Counter.most_common(n) returns the n most common items as (item, count) tuples
    results["top_errors"] = results["error_patterns"].most_common(10)
    
    return results


def generate_report(results, output_file=None):
    """
    Format the aggregation results as a human-readable report.
    Prints to terminal and optionally saves to a file.
    """
    lines = []  # We'll build the report as a list of lines, then join them
    
    def add(text=""):
        """Helper: add a line to the report and print it"""
        lines.append(text)
        print(text)
    
    s = results["summary"]  # Shorthand reference
    
    add()
    add("╔══════════════════════════════════════════════════════╗")
    add("║           LOG AGGREGATION DAILY REPORT              ║")
    add(f"║   Generated: {s['generated_at'][:19]}              ║")
    add("╚══════════════════════════════════════════════════════╝")
    add()
    add("── SUMMARY ──────────────────────────────────────────")
    add(f"  Files scanned  : {s['files_scanned']}")
    add(f"  Total lines    : {s['total_lines']:,}")  # :, adds thousands separator
    add(f"  Errors found   : {s['errors']}")
    add(f"  Warnings found : {s['warnings']}")
    add(f"  Ignored (noise): {s['ignored']}")
    add(f"  Time window    : Last {s['hours_analyzed']} hours")
    add()
    
    # Health assessment
    if s['errors'] == 0:
        add("  ✅ HEALTH: System looks clean — no errors detected")
    elif s['errors'] < 10:
        add(f"  ⚠️  HEALTH: Minor — {s['errors']} errors worth investigating")
    elif s['errors'] < 100:
        add(f"  🔴 HEALTH: Elevated error rate — {s['errors']} errors in last {s['hours_analyzed']}h")
    else:
        add(f"  🚨 HEALTH: CRITICAL — {s['errors']} errors detected — immediate attention needed")
    
    add()
    add("── TOP 10 ERROR PATTERNS ───────────────────────────")
    if results["top_errors"]:
        for i, (pattern, count) in enumerate(results["top_errors"], 1):
            # Truncate very long patterns for readability
            display = pattern[:70] + "..." if len(pattern) > 70 else pattern
            add(f"  {i:2}. [{count:4}x] {display}")
    else:
        add("  No errors found.")
    
    add()
    add("── ERRORS BY SOURCE ─────────────────────────────────")
    for source, errors in results["errors_by_source"].items():
        add(f"\n  📄 {source} ({len(errors)} errors):")
        # Show first 5 errors for each source
        for err in errors[:5]:
            ts_str = err["timestamp"][:19] if err["timestamp"] else "no timestamp"
            add(f"     Line {err['line']:6}: [{ts_str}] {err['text'][:100]}")
        if len(errors) > 5:
            add(f"     ... and {len(errors) - 5} more")
    
    add()
    add("── ERROR TIMELINE (last 24h by hour) ────────────────")
    if results["timeline"]:
        # Sort by time
        sorted_timeline = sorted(results["timeline"].items())
        max_count = max(results["timeline"].values()) if results["timeline"] else 1
        for hour, count in sorted_timeline[-12:]:  # Show last 12 hours
            # Visual bar chart using ASCII characters
            bar_length = int((count / max_count) * 30)
            bar = "█" * bar_length
            add(f"  {hour}: {bar} {count}")
    else:
        add("  No timestamped errors found.")
    
    add()
    add("════════════════════════════════════════════════════════")
    add(f"  Report generated at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    add("════════════════════════════════════════════════════════")
    
    # Save to file if requested
    if output_file:
        with open(output_file, 'w') as f:
            f.write('\n'.join(lines))
        print(f"\n📁 Report saved to: {output_file}")


# ── ENTRY POINT ───────────────────────────────────────────
# This is a Python convention:
# When Python runs a file directly, __name__ == "__main__"
# When a file is imported as a module, __name__ == the module name
# This check ensures our main() only runs when we RUN this file,
# not when someone imports it as a library
if __name__ == "__main__":
    
    # argparse: parses command-line arguments
    # This lets users pass options like: python3 aggregator.py --hours 48
    parser = argparse.ArgumentParser(
        description="Log Aggregator — DevOps Home Lab Project #4",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 aggregator.py
  python3 aggregator.py --hours 48
  python3 aggregator.py --logs /var/log/syslog /var/log/auth.log
  python3 aggregator.py --output /tmp/daily_report.txt
  python3 aggregator.py --json /tmp/report.json
        """
    )
    
    # add_argument: defines an optional flag
    # --hours: how many hours of logs to analyze
    parser.add_argument('--hours', type=int, default=24,
                        help='Hours of log history to analyze (default: 24)')
    
    # nargs='+': accept one or more values
    parser.add_argument('--logs', nargs='+', default=DEFAULT_LOG_SOURCES,
                        help='Log files to analyze')
    
    parser.add_argument('--output', type=str, default=None,
                        help='Save report to this file')
    
    parser.add_argument('--json', type=str, default=None,
                        help='Save raw data as JSON to this file')
    
    # parse_args(): reads sys.argv (command line arguments) and returns a Namespace object
    args = parser.parse_args()
    
    print(f"\n🚀 Log Aggregator starting...")
    print(f"   Analyzing last {args.hours} hours")
    print(f"   Sources: {len(args.logs)} log files")
    
    # Run the aggregation
    results = aggregate_logs(args.logs, hours_back=args.hours)
    
    # Save JSON if requested (useful for piping into other tools)
    if args.json:
        # json.dumps converts Python objects to JSON strings
        # default=str handles non-serializable objects like datetime
        # indent=2 makes it pretty-printed (readable)
        with open(args.json, 'w') as f:
            json.dump(results, f, default=str, indent=2)
        print(f"\n📊 JSON data saved to: {args.json}")
    
    # Generate the human-readable report
    generate_report(results, output_file=args.output)
