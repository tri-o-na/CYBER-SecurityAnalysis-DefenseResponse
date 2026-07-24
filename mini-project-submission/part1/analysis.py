"""
analysis.py

Parses an OpenSSH-style auth.log extract, classifies authentication-related
events, and produces a clean structured dataset for downstream analysis
(visualisations, risk matrix, etc.).
"""

import argparse
import csv
import re
from collections import Counter
from pathlib import Path
from datetime import datetime

# ---------------------------------------------------------------------------
# ASSUMPTIONS (justifications in README
# ---------------------------------------------------------------------------
# justification 1: separated pattern to know exact amount of events logged
COUNT_INVALID_USER_LINE_AS_SEPARATE_ATTEMPT = True 

# justification 2: exclusion of cron sessions as they are not authentication events
EXCLUDE_CRON_SESSIONS = True 

# justification 3: keeping sudo lines to show what authenticated users did
KEEP_SUDO_LINES = True 
ASSUMED_YEAR = 2026  # reused only internally for time-delta/window calculations

# ---------------------------------------------------------------------------
# Regex patterns for each known event type.
# Each pattern captures the fields we care about: pid, username, ip, port.
# Order matters where patterns could otherwise overlap (e.g. the "invalid
# user" failed-password variant must be checked before the generic one).
# ---------------------------------------------------------------------------
GENERAL_LINE_RE = re.compile(
    r"^(?P<timestamp>\w{3} \d{1,2} \d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) "
    r"(?P<process>\w+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.+)$"
)
# ---------------------------------------------------------------------------
# Shared fragments: parts that repeat identically across multiple event types.
# ---------------------------------------------------------------------------

# eg. "alice from 192.0.2.21 port 45553"
USER_FROM_IP_PORT = (
    r"(?P<username>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
)

# eg. "ops 192.0.2.31 port 48834", no "from"
USER_IP_PORT = (
    r"(?P<username>\S+) (?P<ip>[\d.]+) port (?P<port>\d+)"
)

# Sub-patterns matched against just the "message" part of a line.
MESSAGE_PATTERNS = [
    (
        "failed_password_invalid_user",
        re.compile(rf"^Failed password for invalid user {USER_FROM_IP_PORT}"),
    ),
    (
        "failed_password",
        re.compile(rf"^Failed password for {USER_FROM_IP_PORT}"),
    ),
    (
        "accepted_password",
        re.compile(rf"^Accepted password for {USER_FROM_IP_PORT}"),
    ),
    (
        "invalid_user",
        re.compile(rf"^Invalid user {USER_FROM_IP_PORT}"),
    ),
    (
        "max_auth_exceeded",
        re.compile(
            rf"^error: maximum authentication attempts exceeded for {USER_FROM_IP_PORT}"
        ),
    ),
    (
        "preauth_disconnect",
        re.compile(
            rf"^Connection closed by authenticating user {USER_IP_PORT} \[preauth\]"
        ),
    ),
    (
        "session_opened",
        re.compile(
            r"^pam_unix\((?:sshd|cron):session\): session opened for user (?P<username>\S+)"
        ),
    ),
    (
        "session_closed",
        re.compile(
            r"^pam_unix\((?:sshd|cron):session\): session closed for user (?P<username>\S+)"
        ),
    ),
    (
        "sudo_command",
        re.compile(
            r"^(?P<username>\S+) : TTY=\S+ ; PWD=(?P<pwd>\S+) ; "
            r"USER=(?P<target_user>\S+) ; COMMAND=(?P<command>.+)"
        ),
    ),
]


def classify_line(line: str):
    envelope_match = GENERAL_LINE_RE.match(line.rstrip("\r\n"))
    if not envelope_match:
        return None, None 

    envelope = envelope_match.groupdict()
    message = envelope["message"]

    for event_type, pattern in MESSAGE_PATTERNS:
        msg_match = pattern.match(message)
        if msg_match:
            fields = {**envelope, **msg_match.groupdict()}
            fields["event_type"] = event_type
            return event_type, fields

    return "unrecognised", envelope


"""Read the raw log file and return (records, unparsed_lines, type_tally)."""
def parse_log(input_path: Path):    
    records = []
    unparsed = []
    type_tally = Counter()  # tracks EVERY classified line, even excluded ones

    with open(input_path, "r", encoding="utf-8", errors="replace") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.rstrip("\n").rstrip("\r")
            if not line.strip():
                continue

            event_type, fields = classify_line(line)

            if event_type is None or event_type == "unrecognised":
                unparsed.append((line_no, line))
                continue

            # tally under a distinct label if it's a cron session line,
            # so cron and sshd sessions don't get merged in the count
            tally_key = event_type
            if event_type in ("session_opened", "session_closed") and fields.get("process") == "CRON":
                tally_key = "cron_session"
            type_tally[tally_key] += 1

            if EXCLUDE_CRON_SESSIONS and fields.get("process") == "CRON":
                continue
            if not KEEP_SUDO_LINES and event_type == "sudo_command":
                continue

            timestamp = fields["timestamp"]
            is_invalid_user = event_type in ("failed_password_invalid_user", "invalid_user")

            records.append({
                "line_no": line_no,
                "timestamp": timestamp,
                "pid": fields.get("pid", ""),
                "event_type": event_type,
                "username": fields.get("username", ""),
                "reported_as_invalid_user": is_invalid_user,
                "src_ip": fields.get("ip", ""),
                "port": fields.get("port", ""),
                "raw_line": line,
            })

    return records, unparsed, type_tally

def parsed_dt(record):
    return datetime.strptime(f"{ASSUMED_YEAR} {record['timestamp']}", "%Y %b %d %H:%M:%S")

"""Decide which event types count towards 'failed authentication attempt'."""
def is_failed_attempt(record) -> bool:    
    if record["event_type"] == "failed_password":
        return True
    if record["event_type"] == "failed_password_invalid_user":
        return True
    if record["event_type"] == "invalid_user":
        return COUNT_INVALID_USER_LINE_AS_SEPARATE_ATTEMPT
    if record["event_type"] == "max_auth_exceeded":
        return True
    return False


def write_csv(path: Path, rows, fieldnames):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


"""Generate the summary tables"""
def build_summaries(records, outdir: Path):
    # Counts by event type (sanity check / overview).
    type_counts = Counter(r["event_type"] for r in records)
    write_csv(
        outdir / "summary_by_type.csv",
        [{"event_type": k, "count": v} for k, v in type_counts.most_common()],
        ["event_type", "count"],
    )

    failed_records = [r for r in records if is_failed_attempt(r)]

    # Failed attempts by source IP (required chart #1).
    ip_counts = Counter(r["src_ip"] for r in failed_records if r["src_ip"])
    write_csv(
        outdir / "summary_by_ip.csv",
        [{"src_ip": k, "failed_attempts": v} for k, v in ip_counts.most_common()],
        ["src_ip", "failed_attempts"],
    )

    # Failed attempts by username (candidate for chart #2 — targeted
    # usernames — but the group should pick which second view to use).
    user_counts = Counter(r["username"] for r in failed_records if r["username"])
    write_csv(
        outdir / "summary_by_user.csv",
        [{"username": k, "failed_attempts": v} for k, v in user_counts.most_common()],
        ["username", "failed_attempts"],
    )

    return type_counts, ip_counts, user_counts


def main():
    parser = argparse.ArgumentParser(description="Parse an auth.log extract.")
    parser.add_argument("--input", required=True, help="Path to the raw log file")
    parser.add_argument("--outdir", default="output", help="Directory to write outputs into")
    args = parser.parse_args()

    input_path = Path(args.input)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    records, unparsed, type_tally = parse_log(input_path)

    write_csv(outdir / "parsed_events.csv", records, [
        "line_no", "timestamp", "pid", "event_type", "username",
        "reported_as_invalid_user", "src_ip", "port", "raw_line",
    ])
    write_csv(outdir / "unparsed_lines.csv",
              [{"line_no": n, "raw_line": l} for n, l in unparsed],
              ["line_no", "raw_line"])

    build_summaries(records, outdir)

    print("Event type breakdown:")
    running_total = 0
    for i, (event_type, count) in enumerate(type_tally.most_common(), start=1):
        print(f"  {i:>2}. {event_type}: {count}")
        running_total += count

    print(f"\nLines that didn't fit any event type (unparsed): {len(unparsed)}")
    running_total += len(unparsed)

    total_lines_in_file = sum(1 for _ in open(input_path, encoding="utf-8", errors="replace") if _.strip())
    print(f"\nSum of all categories + unparsed: {running_total}")
    print(f"Total non-blank lines in file:     {total_lines_in_file}")
    print(f"Match: {running_total == total_lines_in_file}")


if __name__ == "__main__":
    main()