"""
run_pipeline.py

Single entry point. Parses the log once, runs all 9 deeper checks, prints a
readable summary (small tables in full, large ones summarised), classifies
each source IP as suspicious ("fraud") or normal based on combined signals,
and writes separate CSVs.

Usage:
    python run_pipeline.py --input 2_auth.log --outdir output

Outputs (in output/parsingResults/ by default):
    1_initial_counts_by_type.csv
    1_initial_counts_by_ip.csv
    1_initial_counts_by_user.csv
    2_checks_combined.csv
    3_classification_summary.csv
    3_fraud_log.csv
    3_normal_log.csv
"""

import argparse
import statistics
from collections import Counter
from pathlib import Path

from analysis import parse_log, is_failed_attempt, parsed_dt, write_csv
import checks as ck


# ---------------------------------------------------------------------------
# CLASSIFICATION THRESHOLDS
# JUSTIFY: starting-point cutoffs for "looks automated." Document
# the group's reasoning for these specific numbers in the README.
# ---------------------------------------------------------------------------
TIMING_STDEV_THRESHOLD = 5
PID_GAP_THRESHOLD = 5
RAPID_TRANSITION_MIN_COUNT = 1
SUSPICION_SCORE_CUTOFF = 2
USERNAME_TARGETING_CUTOFF = 3  # >>> JUSTIFY <<<: pick a cutoff

# ---------------------------------------------------------------------------
# Which event types count as a "login attempt" at all, and what result each
# one represents. Anything not in this map (session open/close, sudo,
# preauth disconnect) is tagged as "other" / not a login attempt.
# ---------------------------------------------------------------------------
LOGIN_ATTEMPT_RESULTS = {
    "failed_password": "failed",
    "failed_password_invalid_user": "failed",
    "invalid_user": "failed",
    "max_auth_exceeded": "failed",
    "accepted_password": "successful",
}


def label_login_attempt(record):
    """Return (record_type, login_result) for one parsed record."""
    event_type = record["event_type"]
    if event_type in LOGIN_ATTEMPT_RESULTS:
        return "login_attempt", LOGIN_ATTEMPT_RESULTS[event_type]
    return "other", "n_a"


def classify_ips(pid_gaps, rapid, username_targeting):
    scores = Counter()
    signals = {}

    all_ips = {r["src_ip"] for r in username_targeting}

    pid_gap_threshold = ck.compute_percentile_threshold(
        [r["avg_pid_gap"] for r in pid_gaps], percentile=25
    )
    username_threshold = ck.compute_percentile_threshold(
        [r["unique_usernames_targeted"] for r in username_targeting], percentile=75
    )
    volume_threshold = ck.compute_natural_break_threshold(
        [r["total_attempts"] for r in username_targeting]
    )

    for r in pid_gaps:
        if r["avg_pid_gap"] < pid_gap_threshold:
            scores[r["src_ip"]] += 1
            signals.setdefault(r["src_ip"], []).append("tight_pid_gaps")

    rapid_ips = Counter(r["src_ip"] for r in rapid)
    for ip in rapid_ips:
        scores[ip] += 1
        signals.setdefault(ip, []).append("rapid_transitions")

    for r in username_targeting:
        if r["unique_usernames_targeted"] >= username_threshold:
            scores[r["src_ip"]] += 1
            signals.setdefault(r["src_ip"], []).append("wide_username_targeting")
        if r["total_attempts"] >= volume_threshold:  # NEW
            scores[r["src_ip"]] += 1
            signals.setdefault(r["src_ip"], []).append("high_attempt_volume")

    verdicts = {}
    for ip in all_ips:
        score = scores.get(ip, 0)
        verdicts[ip] = {
            "score": score,
            "verdict": "fraud" if score >= 2 else "normal",
            "signals": ", ".join(signals.get(ip, [])),
        }
    return verdicts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--outdir", default="output/parsingResults")
    parser.add_argument("--verify-thresholds", action="store_true",
                         help="Print threshold calibration diagnostics (dev/justification tool, not part of normal output)")
    args = parser.parse_args()

    input_path = Path(args.input)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    # 1. Parse once
    records, unparsed, type_tally = parse_log(input_path)
    failed_records = [r for r in records if is_failed_attempt(r)]

    # tag every record with login attempt info up front, so it's available
    # everywhere downstream (checks_combined, fraud_log, normal_log)
    for r in records:
        record_type, login_result = label_login_attempt(r)
        r["record_type"] = record_type
        r["login_result"] = login_result

    # --- GROUP 1: initial counts ---
    type_counts = Counter(r["event_type"] for r in records)
    write_csv(outdir / "1_initial_counts_by_type.csv",
              [{"event_type": k, "count": v} for k, v in type_counts.most_common()],
              ["event_type", "count"])

    ip_counts = Counter(r["src_ip"] for r in failed_records if r["src_ip"])
    write_csv(outdir / "1_initial_counts_by_ip.csv",
              [{"src_ip": k, "failed_attempts": v} for k, v in ip_counts.most_common()],
              ["src_ip", "failed_attempts"])

    user_counts = Counter(r["username"] for r in failed_records if r["username"])
    write_csv(outdir / "1_initial_counts_by_user.csv",
              [{"username": k, "failed_attempts": v} for k, v in user_counts.most_common()],
              ["username", "failed_attempts"])

    # --- Run all 9 checks ---
    username_targeting = ck.check_username_targeting(failed_records)
    ip_targeting = ck.check_ip_targeting(failed_records)
    time_windows = ck.check_time_windows(failed_records, parsed_dt, window_minutes=30)
    failed_before_success = ck.check_failed_before_success(records, parsed_dt)
    failed_only = ck.check_failed_only(records, failed_records)
    pid_gaps = ck.check_pid_gaps(records, failed_records, parsed_dt)
    port_reuse = ck.check_port_reuse(records)
    rapid = ck.check_rapid_transitions(records, parsed_dt, threshold_seconds=5)
    timing_reg = ck.check_timing_regularity(failed_records, parsed_dt)

    all_checks = {
        "username_targeting": username_targeting,
        "ip_targeting": ip_targeting,
        "time_windows": time_windows,
        "failed_before_success": failed_before_success,
        "failed_only": failed_only,
        "pid_gaps": pid_gaps,
        "port_reuse": port_reuse,
        "rapid_transitions": rapid,
        "timing_regularity": timing_reg,
    }

    # --- GROUP 2: checks combined ---
    combined_rows = []
    for check_name, rows in all_checks.items():
        for row in rows:
            combined_rows.append({"check_name": check_name, **row})
    all_fieldnames = ["check_name"]
    seen = {"check_name"}
    for row in combined_rows:
        for key in row:
            if key not in seen:
                seen.add(key)
                all_fieldnames.append(key)
    write_csv(outdir / "2_checks_combined.csv", combined_rows, all_fieldnames)

    # --- Condensed printing (1-2 lines per check) ---
    print("\n--- username_targeting (see 2_checks_combined.csv for full list) ---")
    ut_counts = [r["unique_usernames_targeted"] for r in username_targeting]
    print(f"  n={len(username_targeting)}  usernames_targeted: avg={statistics.mean(ut_counts):.1f} min={min(ut_counts)} max={max(ut_counts)}")
    for r in sorted(username_targeting, key=lambda r: -r["unique_usernames_targeted"])[:5]:
        print(f"    {r['src_ip']}: {r['total_attempts']} attempts / {r['unique_usernames_targeted']} usernames")

    print("\n--- ip_targeting (see 2_checks_combined.csv for full list) ---")
    it_counts = [r["total_attempts"] for r in ip_targeting]
    print(f"  n={len(ip_targeting)}  attempts per username: avg={statistics.mean(it_counts):.1f} min={min(it_counts)} max={max(it_counts)}")
    for r in sorted(ip_targeting, key=lambda r: -r["total_attempts"])[:5]:
        print(f"    {r['username']}: {r['total_attempts']} attempts / {r['unique_ips_used']} IPs")

    print("\n--- pid_gaps (see 2_checks_combined.csv for full list) ---")
    pg_values = [r["avg_pid_gap"] for r in pid_gaps]
    print(f"  n={len(pid_gaps)}  avg_pid_gap: avg={statistics.mean(pg_values):.1f} min={min(pg_values):.1f} max={max(pg_values):.1f}")
    for r in sorted(pid_gaps, key=lambda r: r["avg_pid_gap"])[:5]:
        print(f"    {r['src_ip']}: avg PID gap {r['avg_pid_gap']} ({r['event_count']} events)")

    print("\n--- timing_regularity (see 2_checks_combined.csv for full list) ---")
    cv_values = [r["cv_gap"] for r in timing_reg]
    print(f"  n={len(timing_reg)}  cv_gap: avg={statistics.mean(cv_values):.2f} min={min(cv_values):.2f} max={max(cv_values):.2f}")
    for r in sorted(timing_reg, key=lambda r: r["cv_gap"])[:5]:
        print(f"    {r['src_ip']}: mean {r['mean_gap_seconds']}s, stdev {r['stdev_gap_seconds']}s, cv {r['cv_gap']}")

    tw_counts = [r["failed_attempts"] for r in time_windows]
    print(f"\n--- time_windows ({len(time_windows)} windows) ---")
    print(f"  avg={statistics.mean(tw_counts):.1f} min={min(tw_counts)} max={max(tw_counts)} stdev={statistics.stdev(tw_counts):.1f}")

    fbs_counts = [r["failed_before_success"] for r in failed_before_success]
    print(f"\n--- failed_before_success ({len(failed_before_success)} logins) ---")
    print(f"  avg={statistics.mean(fbs_counts):.2f} min={min(fbs_counts)} max={max(fbs_counts)}")

    print(f"\n--- port_reuse ({len(port_reuse)} pairs) ---")
    for r in sorted(port_reuse, key=lambda r: -r["times_seen"])[:5]:
        print(f"  {r['src_ip']}:{r['port']} -> {r['times_seen']}x")

    print(f"\n--- rapid_transitions ({len(rapid)} events) ---")
    for ip, count in Counter(r["src_ip"] for r in rapid).most_common(5):
        print(f"  {ip}: {count} rapid transitions")

    # --- GROUP 3: classification + split logs ---
    verdicts = classify_ips(pid_gaps, rapid, username_targeting)

    classification_rows = [
        {"src_ip": ip, "score": v["score"], "verdict": v["verdict"], "signals": v["signals"]}
        for ip, v in verdicts.items()
    ]
    write_csv(outdir / "3_classification_summary.csv", classification_rows,
              ["src_ip", "score", "verdict", "signals"])

    verdict_counts = Counter(v["verdict"] for v in verdicts.values())
    print("\n" + "=" * 60)
    print("FRAUD VS NORMAL CLASSIFICATION (by source IP)")
    print("=" * 60)
    print(f"  fraud={verdict_counts.get('fraud', 0)}  normal={verdict_counts.get('normal', 0)}")

    fraud_ips = {ip for ip, v in verdicts.items() if v["verdict"] == "fraud"}
    fraud_log = [r for r in records if r["src_ip"] in fraud_ips]
    normal_log = [r for r in records if r["src_ip"] and r["src_ip"] not in fraud_ips]

    record_fields = [
        "line_no", "timestamp", "pid", "event_type", "record_type", "login_result",
        "username", "reported_as_invalid_user", "src_ip", "port", "raw_line",
    ]
    write_csv(outdir / "3_fraud_log.csv", fraud_log, record_fields)
    write_csv(outdir / "3_normal_log.csv", normal_log, record_fields)

    print(f"\n3_fraud_log.csv: {len(fraud_log)} rows")
    print(f"3_normal_log.csv: {len(normal_log)} rows")
    if args.verify_thresholds:
        ck.run_threshold_diagnostics(pid_gaps, username_targeting, timing_reg, rapid, verdicts, records)
    print(f"\nAll outputs written to: {outdir.resolve()}")


if __name__ == "__main__":
    main()