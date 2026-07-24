"""
checks.py

The 9 deeper behavioural checks. Pure computation only -- each function
takes already-parsed records/failed_records and returns a list of dicts.
No printing, no file writing here -- that all happens in run_pipeline.py.
"""

from collections import defaultdict, Counter
import statistics


def check_username_targeting(failed_records):
    ip_username_attempts = defaultdict(Counter)
    for r in failed_records:
        ip_username_attempts[r["src_ip"]][r["username"]] += 1

    return [
        {
            "src_ip": ip,
            "total_attempts": sum(uc.values()),
            "unique_usernames_targeted": len(uc),
        }
        for ip, uc in ip_username_attempts.items()
    ]


def check_ip_targeting(failed_records):
    username_ip_attempts = defaultdict(Counter)
    for r in failed_records:
        username_ip_attempts[r["username"]][r["src_ip"]] += 1

    return [
        {
            "username": username,
            "total_attempts": sum(ic.values()),
            "unique_ips_used": len(ic),
        }
        for username, ic in username_ip_attempts.items()
    ]


def check_time_windows(failed_records, parsed_dt, window_minutes=30):
    def bucket(dt):
        mins = dt.hour * 60 + dt.minute
        start = (mins // window_minutes) * window_minutes
        return dt.replace(hour=start // 60, minute=start % 60, second=0)

    window_counts = Counter()
    for r in failed_records:
        window_counts[bucket(parsed_dt(r))] += 1

    return [
        {"window_start": str(b), "failed_attempts": count}
        for b, count in sorted(window_counts.items())
    ]


def check_failed_before_success(records, parsed_dt):
    events_by_key = defaultdict(list)
    for r in records:
        if r["event_type"] in ("failed_password", "failed_password_invalid_user", "accepted_password"):
            events_by_key[(r["username"], r["src_ip"])].append(r)

    rows = []
    for (username, ip), events in events_by_key.items():
        events.sort(key=parsed_dt)
        streak = 0
        for r in events:
            if r["event_type"] == "accepted_password":
                rows.append({"username": username, "src_ip": ip, "failed_before_success": streak})
                streak = 0
            else:
                streak += 1
    return rows


def check_failed_only(records, failed_records):
    users_with_success = {r["username"] for r in records if r["event_type"] == "accepted_password"}
    users_failed_only = {r["username"] for r in failed_records} - users_with_success

    ips_with_success = {r["src_ip"] for r in records if r["event_type"] == "accepted_password"}
    ips_failed_only = {r["src_ip"] for r in failed_records} - ips_with_success

    return (
        [{"type": "username", "value": u} for u in sorted(users_failed_only)]
        + [{"type": "src_ip", "value": ip} for ip in sorted(ips_failed_only)]
    )


def check_pid_gaps(records, failed_records, parsed_dt):
    rows = []
    for ip in sorted({r["src_ip"] for r in failed_records}):
        ip_events = [r for r in records if r["src_ip"] == ip and r["pid"]]
        ip_events.sort(key=parsed_dt)
        pids = [int(r["pid"]) for r in ip_events]
        gaps = [abs(b - a) for a, b in zip(pids, pids[1:])]
        if gaps:
            rows.append({
                "src_ip": ip,
                "event_count": len(pids),
                "avg_pid_gap": round(sum(gaps) / len(gaps), 2),
            })
    return rows


def check_port_reuse(records):
    ip_port_events = defaultdict(list)
    for r in records:
        if r["src_ip"] and r["port"]:
            ip_port_events[(r["src_ip"], r["port"])].append(r)

    return [
        {
            "src_ip": ip,
            "port": port,
            "times_seen": len(events),
            "timestamps": "; ".join(e["timestamp"] for e in events),
        }
        for (ip, port), events in ip_port_events.items()
        if len(events) > 1
    ]

# JUSTIFY WHY 5 SECONDS
def check_rapid_transitions(records, parsed_dt, threshold_seconds=5):
    events_by_ip = defaultdict(list)
    for r in records:
        if r["event_type"] in ("failed_password", "failed_password_invalid_user", "accepted_password") and r["src_ip"]:
            events_by_ip[r["src_ip"]].append(r)

    rows = []
    for ip, ip_events in events_by_ip.items():
        ip_events.sort(key=parsed_dt)
        for prev, curr in zip(ip_events, ip_events[1:]):
            gap = (parsed_dt(curr) - parsed_dt(prev)).total_seconds()
            if 0 <= gap < threshold_seconds:
                rows.append({
                    "src_ip": ip,
                    "gap_seconds": round(gap, 2),
                    "from_event": prev["event_type"],
                    "to_event": curr["event_type"],
                    "from_user": prev["username"],
                    "to_user": curr["username"],
                })
    return rows


def check_timing_regularity(failed_records, parsed_dt):
    events_by_ip = defaultdict(list)
    for r in failed_records:
        if r["src_ip"]:
            events_by_ip[r["src_ip"]].append(r)

    rows = []
    for ip, ip_events in events_by_ip.items():
        ip_events.sort(key=parsed_dt)
        gaps = [(parsed_dt(b) - parsed_dt(a)).total_seconds() for a, b in zip(ip_events, ip_events[1:])]
        if len(gaps) > 1 and statistics.mean(gaps) > 0:
            mean_gap = statistics.mean(gaps)
            stdev_gap = statistics.stdev(gaps)
            rows.append({
                "src_ip": ip,
                "mean_gap_seconds": round(mean_gap, 2),
                "stdev_gap_seconds": round(stdev_gap, 2),
                "cv_gap": round(stdev_gap / mean_gap, 3),
            })
    return rows

def compute_percentile_threshold(values, percentile=75):
    # Returns a cutoff value from the actual data distribution, rather than a guessed constant number. 75 percentile = top 25%
    if not values:
        return 0
    return statistics.quantiles(values, n=100)[percentile - 1]

def compute_natural_break_threshold(values):
    # Finds largest gap between consecutive sorted values and returns the midpoint as a threshold.
    if len(values) < 2:
        return values[0] if values else 0
    sorted_vals = sorted(values)
    gaps = [(sorted_vals[i+1] - sorted_vals[i], i) for i in range(len(sorted_vals) - 1)]
    biggest_gap, idx = max(gaps)
    return (sorted_vals[idx] + sorted_vals[idx + 1]) / 2













# =============================================================================
# THRESHOLD CALIBRATION / JUSTIFICATION HELPERS
# Only for justifying why specific threshold were picked
# =============================================================================

def print_distribution(values, label):
    """1: min/max/mean/median for any metric (pid_gap, usernames, volume, cv)."""
    if not values:
        print(f"{label}: no data")
        return
    print(f"{label}: n={len(values)} "
          f"min={min(values):.2f} max={max(values):.2f} "
          f"mean={statistics.mean(values):.2f} median={statistics.median(values):.2f}")


def count_rapid_transitions_per_ip(rapid_rows):
    """5: how many rapid transitions each IP has, sorted highest first."""
    counts = Counter(r["src_ip"] for r in rapid_rows)
    print("rapid_transitions per IP:")
    for ip, count in counts.most_common():
        print(f"  {ip}: {count}")
    return counts


def check_percentile_cutoff(values, percentile, label):
    """6: shows where a percentile cutoff actually falls vs the real values,
    so you can see if it's landing somewhere sensible or arbitrary."""
    sorted_vals = sorted(values)
    threshold = compute_percentile_threshold(values, percentile)
    above = [v for v in sorted_vals if v >= threshold]
    below = [v for v in sorted_vals if v < threshold]
    print(f"{label}: {percentile}th percentile = {threshold:.2f}")
    print(f"  {len(below)} values below, {len(above)} values above")
    print(f"  values just below cutoff: {below[-3:]}")
    print(f"  values just above cutoff: {above[:3]}")


def check_natural_break_cutoff(values, label):
    """7: shows the size of the gap at the natural-break point, so you can
    see if the split is a real cluster boundary or a weak/arbitrary one."""
    sorted_vals = sorted(values)
    threshold = compute_natural_break_threshold(values)
    gaps = [(sorted_vals[i+1] - sorted_vals[i], i) for i in range(len(sorted_vals) - 1)]
    biggest_gap, idx = max(gaps)
    avg_gap = statistics.mean(g for g, _ in gaps)
    print(f"{label}: natural break at {threshold:.2f} "
          f"(gap size {biggest_gap:.1f}, vs average gap {avg_gap:.1f})")
    print(f"  -> {'strong' if biggest_gap > avg_gap * 3 else 'weak'} natural cluster boundary")


def cross_check_signal_vs_volume(username_targeting, signals_by_ip):
    """8: does high attempt volume actually correlate with being flagged?
    If flagged IPs don't have higher volume on average, volume isn't
    actually driving the classification the way you'd expect."""
    volume_by_ip = {r["src_ip"]: r["total_attempts"] for r in username_targeting}
    flagged_volumes = [volume_by_ip[ip] for ip in signals_by_ip if ip in volume_by_ip]
    unflagged_volumes = [v for ip, v in volume_by_ip.items() if ip not in signals_by_ip]

    print("Volume comparison: flagged vs unflagged IPs")
    if flagged_volumes:
        print(f"  flagged   avg={statistics.mean(flagged_volumes):.1f}")
    if unflagged_volumes:
        print(f"  unflagged avg={statistics.mean(unflagged_volumes):.1f}")


def run_threshold_diagnostics(pid_gaps, username_targeting, timing_reg, rapid, verdicts, records):
    """Runs all calibration checks in one go. Call manually, not from the
    normal pipeline run -- this is a development/justification tool."""
    print("\n" + "=" * 60)
    print("THRESHOLD CALIBRATION DIAGNOSTICS (for report justification)")
    print("=" * 60)

    print_distribution([r["avg_pid_gap"] for r in pid_gaps], "avg_pid_gap")
    print_distribution([r["unique_usernames_targeted"] for r in username_targeting], "unique_usernames_targeted")
    print_distribution([r["total_attempts"] for r in username_targeting], "total_attempts")
    print_distribution([r["cv_gap"] for r in timing_reg], "cv_gap")

    print()
    count_rapid_transitions_per_ip(rapid)

    print()
    check_percentile_cutoff([r["avg_pid_gap"] for r in pid_gaps], 25, "avg_pid_gap")
    check_percentile_cutoff([r["unique_usernames_targeted"] for r in username_targeting], 75, "unique_usernames_targeted")

    print()
    check_natural_break_cutoff([r["total_attempts"] for r in username_targeting], "total_attempts")

    print()
    signals_by_ip = {ip: v["signals"] for ip, v in verdicts.items() if v["score"] > 0}
    cross_check_signal_vs_volume(username_targeting, signals_by_ip)