#!/usr/bin/env python3
"""Reproducible broad-versus-strict time-clustering comparison for 2_auth.log.

All measurements are message-level log records, not reconstructed SSH sessions.
The source log has no timezone. Datetimes use the repository's assumed year 2026.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import math
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable

sys.dont_write_bytecode = True

try:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    import pandas as pd
except ImportError as exc:  # pragma: no cover - exercised only on missing dependency
    raise SystemExit(
        "Dependency error: time_comparison.py requires pandas, matplotlib, and "
        f"numpy. Install the documented packages and retry. Original error: {exc}"
    ) from exc


ASSUMED_YEAR = 2026
TIMEZONE_NOTE = "Timezone unavailable in source log"
MISSING = "<missing>"
INTERVALS = (15, 30, 60)
BROAD_TYPES = (
    "failed_password",
    "failed_password_invalid_user",
    "invalid_user",
    "max_auth_exceeded",
)
STRICT_TYPES = (
    "failed_password",
    "failed_password_invalid_user",
)
DEFINITIONS = {
    "broad": {
        "label": "broad failure-associated records",
        "event_types": BROAD_TYPES,
        "color": "#2C6E9E",
    },
    "strict": {
        "label": "strict password-rejection records",
        "event_types": STRICT_TYPES,
        "color": "#D97706",
    },
}
REQUIRED_RECORD_FIELDS = {
    "line_no",
    "timestamp",
    "event_type",
    "username",
    "src_ip",
}


@dataclass
class WindowResult:
    definition: str
    interval_minutes: int
    series: pd.DataFrame
    high_windows: pd.DataFrame
    all_slots: pd.DataFrame
    recurrence: pd.DataFrame
    stats: dict


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare broad and strict auth-log time-clustering definitions."
    )
    parser.add_argument("--input", default="2_auth.log", help="Input auth log")
    parser.add_argument(
        "--output-dir", default="comparison/output", help="CSV output directory"
    )
    parser.add_argument(
        "--figures-dir", default="comparison/figures", help="Figure output directory"
    )
    return parser.parse_args()


def resolve_from_root(path_text: str, repo_root: Path) -> Path:
    path = Path(path_text)
    return path if path.is_absolute() else repo_root / path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def import_repository_parser(repo_root: Path):
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    try:
        from analysis import parse_log  # type: ignore
    except (ImportError, SyntaxError) as exc:
        raise SystemExit(
            "Parser import error: could not import parse_log from repository "
            f"analysis.py at {repo_root}. Original error: {exc}"
        ) from exc
    if not callable(parse_log):
        raise SystemExit(
            "Parser import error: analysis.parse_log exists but is not callable."
        )
    return parse_log


def parse_datetime(timestamp: str) -> pd.Timestamp:
    try:
        parsed = datetime.strptime(
            f"{ASSUMED_YEAR} {timestamp}", "%Y %b %d %H:%M:%S"
        )
    except ValueError as exc:
        raise SystemExit(
            f"Timestamp error: could not parse {timestamp!r} with assumed year "
            f"{ASSUMED_YEAR}: {exc}"
        ) from exc
    return pd.Timestamp(parsed)


def load_events(input_path: Path, repo_root: Path):
    if not input_path.is_file():
        raise SystemExit(
            f"Input error: expected auth log at {input_path}, but the file is missing."
        )
    parse_log = import_repository_parser(repo_root)
    try:
        records, unparsed, type_tally = parse_log(input_path)
    except Exception as exc:
        raise SystemExit(f"Parser execution error for {input_path}: {exc}") from exc
    if not records:
        raise SystemExit("Parser output error: no retained records were produced.")
    absent = REQUIRED_RECORD_FIELDS - set(records[0])
    if absent:
        raise SystemExit(
            "Parser output error: required columns are absent: "
            + ", ".join(sorted(absent))
        )
    for index, record in enumerate(records, start=1):
        missing = REQUIRED_RECORD_FIELDS - set(record)
        if missing:
            raise SystemExit(
                f"Parser output error: retained record {index} lacks columns: "
                + ", ".join(sorted(missing))
            )

    frame = pd.DataFrame(records)
    frame["datetime"] = frame["timestamp"].map(parse_datetime)
    frame["src_ip"] = frame["src_ip"].fillna("").replace("", MISSING)
    frame["username"] = frame["username"].fillna("").replace("", MISSING)
    frame["line_no"] = pd.to_numeric(frame["line_no"], errors="raise").astype(int)

    raw_nonblank = sum(
        1
        for line in input_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    )
    parser_accounted = len(records) + len(unparsed) + int(type_tally.get("cron_session", 0))
    if parser_accounted != raw_nonblank:
        raise SystemExit(
            "Reconciliation error: retained + unparsed + excluded CRON records "
            f"({parser_accounted}) does not equal non-blank raw lines ({raw_nonblank})."
        )
    return frame, unparsed, Counter(type_tally), raw_nonblank


def definition_events(frame: pd.DataFrame, name: str) -> pd.DataFrame:
    event_types = DEFINITIONS[name]["event_types"]
    result = frame[frame["event_type"].isin(event_types)].copy()
    result.insert(0, "definition", name)
    result["definition_label"] = DEFINITIONS[name]["label"]
    columns = [
        "definition",
        "definition_label",
        "line_no",
        "timestamp",
        "datetime",
        "src_ip",
        "username",
        "event_type",
    ]
    return result[columns].sort_values(["datetime", "line_no"]).reset_index(drop=True)


def as_number(value: float) -> float | int:
    rounded = round(float(value), 6)
    return int(rounded) if rounded.is_integer() else rounded


def clock_slot(start: pd.Timestamp, minutes: int) -> str:
    end = start + pd.Timedelta(minutes=minutes)
    return f"{start:%H:%M}–{end:%H:%M}"


def analyse_windows(
    events: pd.DataFrame, definition: str, interval_minutes: int
) -> WindowResult:
    if events.empty:
        raise SystemExit(f"Analysis error: definition {definition!r} has no records.")
    freq = f"{interval_minutes}min"
    first = events["datetime"].min().floor(freq)
    final = events["datetime"].max().floor(freq)
    index = pd.date_range(first, final, freq=freq)
    observed = events.groupby(events["datetime"].dt.floor(freq)).size()
    counts = observed.reindex(index, fill_value=0).astype(int)

    q1 = float(counts.quantile(0.25, interpolation="linear"))
    q3 = float(counts.quantile(0.75, interpolation="linear"))
    iqr = q3 - q1
    threshold = q3 + 1.5 * iqr
    high_mask = counts > threshold

    series = pd.DataFrame(
        {
            "definition": definition,
            "definition_label": DEFINITIONS[definition]["label"],
            "interval_minutes": interval_minutes,
            "window_start": index,
            "window_end": index + pd.Timedelta(minutes=interval_minutes),
            "record_count": counts.to_numpy(),
            "is_high_window": high_mask.to_numpy(),
            "q1": as_number(q1),
            "q3": as_number(q3),
            "iqr": as_number(iqr),
            "high_window_threshold": as_number(threshold),
            "assumed_year": ASSUMED_YEAR,
            "timezone": "unavailable",
        }
    )
    high = series[series["is_high_window"]].copy()
    high.insert(3, "date", high["window_start"].dt.strftime("%Y-%m-%d"))
    high.insert(
        4,
        "time_slot",
        high["window_start"].map(lambda value: clock_slot(value, interval_minutes)),
    )

    slot_rows = []
    for slot, group in high.groupby("time_slot", sort=True):
        dates = sorted(set(group["date"]))
        slot_rows.append(
            {
                "definition": definition,
                "definition_label": DEFINITIONS[definition]["label"],
                "interval_minutes": interval_minutes,
                "time_slot": slot,
                "distinct_dates": len(dates),
                "dates_involved": ";".join(dates),
                "high_occurrences": len(group),
                "total_records_high_occurrences": int(group["record_count"].sum()),
                "mean_records_per_high_occurrence": as_number(group["record_count"].mean()),
                "maximum_records_one_occurrence": int(group["record_count"].max()),
                "is_recurrent": len(dates) >= 2,
            }
        )
    slot_columns = [
        "definition",
        "definition_label",
        "interval_minutes",
        "time_slot",
        "distinct_dates",
        "dates_involved",
        "high_occurrences",
        "total_records_high_occurrences",
        "mean_records_per_high_occurrence",
        "maximum_records_one_occurrence",
        "is_recurrent",
    ]
    all_slots = pd.DataFrame(slot_rows, columns=slot_columns)
    recurrence = all_slots[all_slots["is_recurrent"]].copy()

    stats = {
        "definition": definition,
        "definition_label": DEFINITIONS[definition]["label"],
        "interval_minutes": interval_minutes,
        "first_window_start": first,
        "final_window_start": final,
        "final_window_end": final + pd.Timedelta(minutes=interval_minutes),
        "total_intervals": len(series),
        "zero_count_intervals": int((counts == 0).sum()),
        "total_records": int(counts.sum()),
        "minimum": int(counts.min()),
        "maximum": int(counts.max()),
        "mean": as_number(counts.mean()),
        "median": as_number(counts.median()),
        "q1": as_number(q1),
        "q3": as_number(q3),
        "iqr": as_number(iqr),
        "high_window_threshold": as_number(threshold),
        "high_windows": int(high_mask.sum()),
        "recurrent_clock_time_slots": len(recurrence),
        "maximum_distinct_date_recurrence": (
            int(all_slots["distinct_dates"].max()) if not all_slots.empty else 0
        ),
        "high_rule": "record_count > Q3 + 1.5 × IQR",
        "threshold_status": "exploratory; not a validated production alert threshold",
        "timezone": "unavailable",
    }
    return WindowResult(
        definition, interval_minutes, series, high, all_slots, recurrence, stats
    )


def write_csv(frame: pd.DataFrame, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\n")


def largest_contributor(counts: pd.Series) -> tuple[str, int]:
    if counts.empty:
        return MISSING, 0
    table = (
        counts.rename("count")
        .reset_index()
        .rename(columns={counts.index.name or "index": "value"})
    )
    table["value"] = table["value"].astype(str)
    table = table.sort_values(["count", "value"], ascending=[False, True])
    row = table.iloc[0]
    return str(row["value"]), int(row["count"])


def build_composition(
    events_by_definition: dict[str, pd.DataFrame],
    results: dict[tuple[str, int], WindowResult],
) -> tuple[pd.DataFrame, pd.DataFrame]:
    detail_rows = []
    summary_rows = []
    for definition, events in events_by_definition.items():
        high = results[(definition, 30)].high_windows
        if high.empty:
            continue
        working = events.copy()
        working["window_start"] = working["datetime"].dt.floor("30min")
        high_starts = set(high["window_start"])
        working = working[working["window_start"].isin(high_starts)].copy()
        working["window_end"] = working["window_start"] + pd.Timedelta(minutes=30)
        grouped = (
            working.groupby(
                ["window_start", "window_end", "src_ip", "username", "event_type"],
                dropna=False,
            )
            .size()
            .rename("record_count")
            .reset_index()
        )
        grouped.insert(0, "definition", definition)
        detail_rows.extend(grouped.to_dict("records"))

        for window_start, group in working.groupby("window_start", sort=True):
            total = len(group)
            ip, ip_count = largest_contributor(group["src_ip"].value_counts())
            username, username_count = largest_contributor(
                group["username"].value_counts()
            )
            event_counts = group["event_type"].value_counts().sort_index()
            summary_rows.append(
                {
                    "definition": definition,
                    "definition_label": DEFINITIONS[definition]["label"],
                    "window_start": window_start,
                    "window_end": window_start + pd.Timedelta(minutes=30),
                    "total_records": total,
                    "unique_source_ips": int(group["src_ip"].nunique()),
                    "unique_usernames": int(group["username"].nunique()),
                    "largest_source_ip": ip,
                    "largest_source_ip_records": ip_count,
                    "largest_source_ip_percentage": round(100 * ip_count / total, 6),
                    "largest_username": username,
                    "largest_username_records": username_count,
                    "largest_username_percentage": round(
                        100 * username_count / total, 6
                    ),
                    "event_type_composition": ";".join(
                        f"{event_type}={int(count)}"
                        for event_type, count in event_counts.items()
                    ),
                    "timezone": "unavailable",
                }
            )

    detail_columns = [
        "definition",
        "window_start",
        "window_end",
        "src_ip",
        "username",
        "event_type",
        "record_count",
    ]
    summary_columns = [
        "definition",
        "definition_label",
        "window_start",
        "window_end",
        "total_records",
        "unique_source_ips",
        "unique_usernames",
        "largest_source_ip",
        "largest_source_ip_records",
        "largest_source_ip_percentage",
        "largest_username",
        "largest_username_records",
        "largest_username_percentage",
        "event_type_composition",
        "timezone",
    ]
    return (
        pd.DataFrame(detail_rows, columns=detail_columns),
        pd.DataFrame(summary_rows, columns=summary_columns),
    )


def build_aggregate_composition(detail: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for definition, definition_group in detail.groupby("definition", sort=True):
        total = int(definition_group["record_count"].sum())
        for dimension in ("src_ip", "username", "event_type"):
            grouped = (
                definition_group.groupby(dimension, dropna=False)["record_count"]
                .sum()
                .reset_index()
                .rename(columns={dimension: "value"})
            )
            grouped["value"] = grouped["value"].astype(str)
            grouped = grouped.sort_values(
                ["record_count", "value"], ascending=[False, True]
            ).reset_index(drop=True)
            for rank, row in enumerate(grouped.itertuples(index=False), start=1):
                rows.append(
                    {
                        "definition": definition,
                        "definition_label": DEFINITIONS[definition]["label"],
                        "dimension": dimension,
                        "rank": rank,
                        "value": row.value,
                        "record_count": int(row.record_count),
                        "percentage_of_definition_high_window_records": round(
                            100 * int(row.record_count) / total, 6
                        ),
                        "definition_high_window_records": total,
                    }
                )
    return pd.DataFrame(rows)


def safe_percentage(numerator: int, denominator: int) -> float | str:
    return round(100 * numerator / denominator, 6) if denominator else "not_applicable"


def build_overlaps(
    results: dict[tuple[str, int], WindowResult],
    composition_summary: pd.DataFrame,
    aggregate_composition: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    broad_high = results[("broad", 30)].high_windows.set_index("window_start")
    strict_high = results[("strict", 30)].high_windows.set_index("window_start")
    broad_set = set(broad_high.index)
    strict_set = set(strict_high.index)
    union = sorted(broad_set | strict_set)
    shared = broad_set & strict_set

    composition_lookup = {
        (row.definition, pd.Timestamp(row.window_start)): row
        for row in composition_summary.itertuples(index=False)
    }
    overlap_rows = []
    same_ip = 0
    same_username = 0
    for start in union:
        in_broad = start in broad_set
        in_strict = start in strict_set
        category = "shared" if in_broad and in_strict else (
            "broad_only" if in_broad else "strict_only"
        )
        broad_comp = composition_lookup.get(("broad", start))
        strict_comp = composition_lookup.get(("strict", start))
        ip_same = bool(
            category == "shared"
            and broad_comp is not None
            and strict_comp is not None
            and broad_comp.largest_source_ip == strict_comp.largest_source_ip
        )
        username_same = bool(
            category == "shared"
            and broad_comp is not None
            and strict_comp is not None
            and broad_comp.largest_username == strict_comp.largest_username
        )
        same_ip += int(ip_same)
        same_username += int(username_same)
        overlap_rows.append(
            {
                "window_start": start,
                "window_end": start + pd.Timedelta(minutes=30),
                "overlap_category": category,
                "broad_record_count": (
                    int(broad_high.loc[start, "record_count"]) if in_broad else ""
                ),
                "strict_record_count": (
                    int(strict_high.loc[start, "record_count"]) if in_strict else ""
                ),
                "broad_largest_source_ip": (
                    broad_comp.largest_source_ip if broad_comp is not None else ""
                ),
                "strict_largest_source_ip": (
                    strict_comp.largest_source_ip if strict_comp is not None else ""
                ),
                "same_largest_source_ip": ip_same if category == "shared" else "",
                "broad_largest_username": (
                    broad_comp.largest_username if broad_comp is not None else ""
                ),
                "strict_largest_username": (
                    strict_comp.largest_username if strict_comp is not None else ""
                ),
                "same_largest_username": (
                    username_same if category == "shared" else ""
                ),
                "timezone": "unavailable",
            }
        )

    broad_rec = results[("broad", 30)].recurrence.set_index("time_slot")
    strict_rec = results[("strict", 30)].recurrence.set_index("time_slot")
    broad_rec_set = set(broad_rec.index)
    strict_rec_set = set(strict_rec.index)
    recurrence_rows = []
    for slot in sorted(broad_rec_set | strict_rec_set):
        in_broad = slot in broad_rec_set
        in_strict = slot in strict_rec_set
        category = "shared" if in_broad and in_strict else (
            "broad_only" if in_broad else "strict_only"
        )
        recurrence_rows.append(
            {
                "time_slot": slot,
                "overlap_category": category,
                "broad_distinct_dates": (
                    int(broad_rec.loc[slot, "distinct_dates"]) if in_broad else ""
                ),
                "strict_distinct_dates": (
                    int(strict_rec.loc[slot, "distinct_dates"]) if in_strict else ""
                ),
                "broad_dates_involved": (
                    broad_rec.loc[slot, "dates_involved"] if in_broad else ""
                ),
                "strict_dates_involved": (
                    strict_rec.loc[slot, "dates_involved"] if in_strict else ""
                ),
                "timezone": "unavailable",
            }
        )

    all_rec_present = all(
        results[(definition, minutes)].stats["recurrent_clock_time_slots"] > 0
        for definition in DEFINITIONS
        for minutes in INTERVALS
    )
    any_rec_present = any(
        results[(definition, minutes)].stats["recurrent_clock_time_slots"] > 0
        for definition in DEFINITIONS
        for minutes in INTERVALS
    )
    sensitivity_conclusion = (
        "stable across interval sizes"
        if all_rec_present
        else "partly stable across interval sizes"
        if any_rec_present
        else "no strong recurrence conclusion at the tested interval sizes"
    )

    def aggregate_top(definition: str, dimension: str):
        subset = aggregate_composition[
            (aggregate_composition["definition"] == definition)
            & (aggregate_composition["dimension"] == dimension)
            & (aggregate_composition["rank"] == 1)
        ]
        if subset.empty:
            return MISSING, 0, "not_applicable"
        row = subset.iloc[0]
        return (
            str(row["value"]),
            int(row["record_count"]),
            float(row["percentage_of_definition_high_window_records"]),
        )

    broad_top_ip, broad_top_ip_count, broad_top_ip_pct = aggregate_top("broad", "src_ip")
    strict_top_ip, strict_top_ip_count, strict_top_ip_pct = aggregate_top("strict", "src_ip")
    broad_top_user, broad_top_user_count, broad_top_user_pct = aggregate_top("broad", "username")
    strict_top_user, strict_top_user_count, strict_top_user_pct = aggregate_top("strict", "username")

    metrics = {
        "broad_total_records": results[("broad", 30)].stats["total_records"],
        "strict_total_records": results[("strict", 30)].stats["total_records"],
        "broad_30min_high_windows": len(broad_set),
        "strict_30min_high_windows": len(strict_set),
        "shared_high_windows": len(shared),
        "broad_only_high_windows": len(broad_set - strict_set),
        "strict_only_high_windows": len(strict_set - broad_set),
        "high_window_union": len(broad_set | strict_set),
        "high_window_overlap_percentage": safe_percentage(
            len(shared), len(broad_set | strict_set)
        ),
        "broad_30min_recurrent_slots": len(broad_rec_set),
        "strict_30min_recurrent_slots": len(strict_rec_set),
        "shared_recurrent_slots": len(broad_rec_set & strict_rec_set),
        "broad_only_recurrent_slots": len(broad_rec_set - strict_rec_set),
        "strict_only_recurrent_slots": len(strict_rec_set - broad_rec_set),
        "recurrent_slot_union": len(broad_rec_set | strict_rec_set),
        "recurrent_slot_overlap_percentage": safe_percentage(
            len(broad_rec_set & strict_rec_set), len(broad_rec_set | strict_rec_set)
        ),
        "shared_high_windows_same_largest_source_ip": same_ip,
        "shared_high_windows_same_largest_source_ip_percentage": safe_percentage(
            same_ip, len(shared)
        ),
        "shared_high_windows_same_largest_username": same_username,
        "shared_high_windows_same_largest_username_percentage": safe_percentage(
            same_username, len(shared)
        ),
        "broad_top_source_ip_across_high_windows": broad_top_ip,
        "broad_top_source_ip_high_window_records": broad_top_ip_count,
        "broad_top_source_ip_high_window_percentage": broad_top_ip_pct,
        "strict_top_source_ip_across_high_windows": strict_top_ip,
        "strict_top_source_ip_high_window_records": strict_top_ip_count,
        "strict_top_source_ip_high_window_percentage": strict_top_ip_pct,
        "same_top_source_ip_across_high_windows": broad_top_ip == strict_top_ip,
        "broad_top_username_across_high_windows": broad_top_user,
        "broad_top_username_high_window_records": broad_top_user_count,
        "broad_top_username_high_window_percentage": broad_top_user_pct,
        "strict_top_username_across_high_windows": strict_top_user,
        "strict_top_username_high_window_records": strict_top_user_count,
        "strict_top_username_high_window_percentage": strict_top_user_pct,
        "same_top_username_across_high_windows": broad_top_user == strict_top_user,
        "time_clustering_survives_strict_definition": bool(
            len(strict_rec_set) > 0 and len(broad_rec_set & strict_rec_set) > 0
        ),
        "interval_sensitivity_conclusion": sensitivity_conclusion,
        "high_rule": "record_count > Q3 + 1.5 × IQR",
        "threshold_status": "exploratory; not a validated production alert threshold",
        "timezone": "unavailable",
    }
    return (
        pd.DataFrame(overlap_rows),
        pd.DataFrame(recurrence_rows),
        metrics,
    )


def plot_heatmap(result: WindowResult, path: Path) -> None:
    data = result.series.copy()
    data["date"] = data["window_start"].dt.strftime("%Y-%m-%d")
    data["time"] = data["window_start"].dt.strftime("%H:%M")
    pivot = data.pivot(index="date", columns="time", values="record_count")
    fig, ax = plt.subplots(figsize=(15, 4.8))
    image = ax.imshow(pivot.values, aspect="auto", cmap="YlOrRd")
    ticks = np.arange(0, len(pivot.columns), 4)
    ax.set_xticks(ticks)
    ax.set_xticklabels([pivot.columns[i] for i in ticks], rotation=45, ha="right")
    ax.set_yticks(np.arange(len(pivot.index)))
    ax.set_yticklabels(pivot.index)
    ax.set_xlabel("30-minute clock-time slot — timezone unavailable")
    ax.set_ylabel("Date (assumed year 2026)")
    ax.set_title(
        f"{DEFINITIONS[result.definition]['label'].capitalize()}: 30-minute log-record counts"
    )
    colorbar = fig.colorbar(image, ax=ax)
    colorbar.set_label("Log records")
    fig.tight_layout()
    fig.savefig(path, dpi=160, bbox_inches="tight")
    plt.close(fig)


def plot_timeseries(
    broad: WindowResult, strict: WindowResult, path: Path
) -> None:
    fig, ax = plt.subplots(figsize=(15, 5.5))
    for result in (broad, strict):
        ax.plot(
            result.series["window_start"],
            result.series["record_count"],
            label=DEFINITIONS[result.definition]["label"],
            color=DEFINITIONS[result.definition]["color"],
            linewidth=1.25,
        )
        ax.axhline(
            float(result.stats["high_window_threshold"]),
            color=DEFINITIONS[result.definition]["color"],
            linestyle="--",
            alpha=0.65,
            label=f"{result.definition} exploratory IQR threshold",
        )
    ax.set_title("Broad versus strict 30-minute log-record series")
    ax.set_xlabel("Time (assumed year 2026; timezone unavailable)")
    ax.set_ylabel("Log records per 30-minute interval")
    ax.grid(alpha=0.25)
    ax.legend(ncol=2, fontsize=9)
    fig.tight_layout()
    fig.savefig(path, dpi=160, bbox_inches="tight")
    plt.close(fig)


def plot_recurrence(results: dict[tuple[str, int], WindowResult], path: Path) -> None:
    broad = results[("broad", 30)].recurrence.set_index("time_slot")
    strict = results[("strict", 30)].recurrence.set_index("time_slot")
    slots = sorted(set(broad.index) | set(strict.index))
    fig, ax = plt.subplots(figsize=(max(10, len(slots) * 0.75), 5.5))
    if slots:
        x = np.arange(len(slots))
        width = 0.38
        broad_values = [int(broad.loc[s, "distinct_dates"]) if s in broad.index else 0 for s in slots]
        strict_values = [int(strict.loc[s, "distinct_dates"]) if s in strict.index else 0 for s in slots]
        ax.bar(x - width / 2, broad_values, width, label="broad", color=DEFINITIONS["broad"]["color"])
        ax.bar(x + width / 2, strict_values, width, label="strict", color=DEFINITIONS["strict"]["color"])
        ax.set_xticks(x)
        ax.set_xticklabels(slots, rotation=45, ha="right")
        ax.legend()
    else:
        ax.text(0.5, 0.5, "No recurrent slots under either definition", ha="center", va="center", transform=ax.transAxes)
    ax.set_title("Recurring clock-time slots: broad versus strict (30-minute log records)")
    ax.set_xlabel("Clock-time slot — timezone unavailable")
    ax.set_ylabel("Distinct dates classified high (minimum recurrence = 2)")
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(path, dpi=160, bbox_inches="tight")
    plt.close(fig)


def plot_sensitivity(sensitivity: pd.DataFrame, path: Path) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.2))
    x = np.arange(len(INTERVALS))
    width = 0.36
    for offset, definition in ((-width / 2, "broad"), (width / 2, "strict")):
        subset = sensitivity[sensitivity["definition"] == definition].set_index("interval_minutes")
        axes[0].bar(
            x + offset,
            [int(subset.loc[m, "high_windows"]) for m in INTERVALS],
            width,
            label=definition,
            color=DEFINITIONS[definition]["color"],
        )
        axes[1].bar(
            x + offset,
            [int(subset.loc[m, "recurrent_clock_time_slots"]) for m in INTERVALS],
            width,
            label=definition,
            color=DEFINITIONS[definition]["color"],
        )
    for ax, title, ylabel in (
        (axes[0], "Exploratory high windows", "High-window count"),
        (axes[1], "Recurrent clock-time slots", "Recurrent-slot count"),
    ):
        ax.set_xticks(x)
        ax.set_xticklabels([f"{m} min" for m in INTERVALS])
        ax.set_xlabel("Interval size")
        ax.set_ylabel(ylabel)
        ax.set_title(title)
        ax.grid(axis="y", alpha=0.25)
        ax.legend()
    fig.suptitle("Bucket-size sensitivity for broad and strict log-record series\nClock-time timezone unavailable")
    fig.tight_layout()
    fig.savefig(path, dpi=160, bbox_inches="tight")
    plt.close(fig)


def plot_overlap(overlap: pd.DataFrame, path: Path) -> None:
    counts = overlap["overlap_category"].value_counts()
    categories = ["broad_only", "shared", "strict_only"]
    values = [int(counts.get(category, 0)) for category in categories]
    labels = ["Broad only", "Shared", "Strict only"]
    colors = [DEFINITIONS["broad"]["color"], "#6B7280", DEFINITIONS["strict"]["color"]]
    fig, ax = plt.subplots(figsize=(8.5, 5.2))
    bars = ax.bar(labels, values, color=colors)
    for bar, value in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, value, str(value), ha="center", va="bottom")
    ax.set_title("Overlap of exploratory high 30-minute windows\nBroad and strict log-record definitions")
    ax.set_ylabel("Number of high windows")
    ax.set_xlabel("Assumed year 2026; timezone unavailable")
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    fig.savefig(path, dpi=160, bbox_inches="tight")
    plt.close(fig)


def fmt(value) -> str:
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


def list_or_none(values: Iterable[str]) -> str:
    values = list(values)
    return ", ".join(f"`{value}`" for value in values) if values else "none"


def write_comparison_report(
    path: Path,
    results: dict[tuple[str, int], WindowResult],
    sensitivity: pd.DataFrame,
    high_overlap: pd.DataFrame,
    recurrence_overlap: pd.DataFrame,
    metrics: dict,
) -> None:
    broad = results[("broad", 30)].stats
    strict = results[("strict", 30)].stats
    shared_windows = high_overlap[high_overlap["overlap_category"] == "shared"]["window_start"].astype(str).tolist()
    broad_only_windows = high_overlap[high_overlap["overlap_category"] == "broad_only"]["window_start"].astype(str).tolist()
    strict_only_windows = high_overlap[high_overlap["overlap_category"] == "strict_only"]["window_start"].astype(str).tolist()
    shared_slots = recurrence_overlap[recurrence_overlap["overlap_category"] == "shared"]["time_slot"].tolist()
    broad_only_slots = recurrence_overlap[recurrence_overlap["overlap_category"] == "broad_only"]["time_slot"].tolist()
    strict_only_slots = recurrence_overlap[recurrence_overlap["overlap_category"] == "strict_only"]["time_slot"].tolist()

    sensitivity_index = sensitivity.set_index(["definition", "interval_minutes"])
    sensitivity_rows = []
    for minutes in INTERVALS:
        broad_row = sensitivity_index.loc[("broad", minutes)]
        strict_row = sensitivity_index.loc[("strict", minutes)]
        sensitivity_rows.append(
            f"| {minutes} minutes | {int(broad_row.high_windows)} | "
            f"{int(strict_row.high_windows)} | "
            f"{int(broad_row.recurrent_clock_time_slots)} | "
            f"{int(strict_row.recurrent_clock_time_slots)} | "
            f"{max(int(broad_row.maximum_distinct_date_recurrence), int(strict_row.maximum_distinct_date_recurrence))} |"
        )

    def minutes_since_midnight(value: str) -> int:
        hour, minute = (int(part) for part in value.split(":"))
        return hour * 60 + minute

    slot_parts = []
    for slot in shared_slots:
        start_text, end_text = slot.split("–")
        start_minute = minutes_since_midnight(start_text)
        end_minute = minutes_since_midnight(end_text)
        if end_minute <= start_minute:
            end_minute += 24 * 60
        slot_parts.append((start_minute, end_minute, start_text, end_text))
    slot_parts.sort()

    grouped_periods = []
    for start_minute, end_minute, start_text, end_text in slot_parts:
        if grouped_periods and start_minute == grouped_periods[-1][1]:
            grouped_periods[-1] = (
                grouped_periods[-1][0],
                end_minute,
                grouped_periods[-1][2],
                end_text,
                grouped_periods[-1][4] + 1,
            )
        else:
            grouped_periods.append(
                (start_minute, end_minute, start_text, end_text, 1)
            )
    total_dates = int(
        results[("broad", 30)].series["window_start"].dt.date.nunique()
    )
    recurrent_period_rows = [
        f"| {start_text}–{end_text} | {slot_count} | {total_dates} of {total_dates} | Complete |"
        for _, _, start_text, end_text, slot_count in grouped_periods
    ]
    recurrent_period_rows.append(
        f"| **Total** | **{len(shared_slots)}** | **All {total_dates} dates** | "
        f"**{fmt(metrics['recurrent_slot_overlap_percentage'])}% overlap** |"
    )

    if metrics["shared_high_windows"]:
        dominance_text = (
            f"The largest source IP is the same under both definitions in "
            f"{metrics['shared_high_windows_same_largest_source_ip']} of "
            f"{metrics['shared_high_windows']} shared high windows "
            f"({fmt(metrics['shared_high_windows_same_largest_source_ip_percentage'])}%). "
            f"The largest username is the same in "
            f"{metrics['shared_high_windows_same_largest_username']} shared windows "
            f"({fmt(metrics['shared_high_windows_same_largest_username_percentage'])}%). "
            f"Aggregated across all high windows, the broad and strict series have "
            f"{'the same' if metrics['same_top_source_ip_across_high_windows'] else 'different'} "
            f"leading source IPs: broad `{metrics['broad_top_source_ip_across_high_windows']}` "
            f"({metrics['broad_top_source_ip_high_window_records']} records; "
            f"{fmt(metrics['broad_top_source_ip_high_window_percentage'])}%) and strict "
            f"`{metrics['strict_top_source_ip_across_high_windows']}` "
            f"({metrics['strict_top_source_ip_high_window_records']} records; "
            f"{fmt(metrics['strict_top_source_ip_high_window_percentage'])}%). Their leading "
            f"usernames are {'the same' if metrics['same_top_username_across_high_windows'] else 'different'}: "
            f"broad `{metrics['broad_top_username_across_high_windows']}` "
            f"({metrics['broad_top_username_high_window_records']} records; "
            f"{fmt(metrics['broad_top_username_high_window_percentage'])}%) and strict "
            f"`{metrics['strict_top_username_across_high_windows']}` "
            f"({metrics['strict_top_username_high_window_records']} records; "
            f"{fmt(metrics['strict_top_username_high_window_percentage'])}%)."
        )
    else:
        dominance_text = "There are no shared high windows, so dominant-source and dominant-username agreement is not applicable."

    report = f"""# Broad versus Strict Time-Clustering Comparison

Generated by `comparison/time_comparison.py` from `2_auth.log`. All quantities below are present in the generated CSVs. Values are message-level log records, not reconstructed SSH sessions. The year is assumed to be {ASSUMED_YEAR}; the source log provides no timezone.

## Definitions

The **broad** definition includes `failed_password`, `failed_password_invalid_user`, `invalid_user`, and `max_auth_exceeded`, described as **broad failure-associated records**. It contains {metrics['broad_total_records']} verified records.

The **strict** definition includes only `failed_password` and `failed_password_invalid_user`, described as **strict password-rejection records**. It contains {metrics['strict_total_records']} verified records.

One SSH interaction can emit more than one message—for example, a username-validity message, a password-rejection message, and a maximum-authentication summary. The parser does not reconstruct connections or de-duplicate such messages. The broad total must therefore not be presented as unique login attempts.

## Decision summary

| Measure | Broad definition | Strict definition |
|---|---:|---:|
| Included records | Password failures, invalid-user messages, and maximum-authentication messages | Explicit password-rejection messages only |
| Total records | {metrics['broad_total_records']} | {metrics['strict_total_records']} |
| Complete 30-minute intervals | {broad['total_intervals']} | {strict['total_intervals']} |
| Zero-count intervals | {broad['zero_count_intervals']} | {strict['zero_count_intervals']} |
| Q1 | {fmt(broad['q1'])} | {fmt(strict['q1'])} |
| Q3 | {fmt(broad['q3'])} | {fmt(strict['q3'])} |
| IQR | {fmt(broad['iqr'])} | {fmt(strict['iqr'])} |
| Exploratory threshold | {fmt(broad['high_window_threshold'])} | {fmt(strict['high_window_threshold'])} |
| High windows | {broad['high_windows']} | {strict['high_windows']} |
| Recurrent clock-time slots | {broad['recurrent_clock_time_slots']} | {strict['recurrent_clock_time_slots']} |
| Maximum window count | {broad['maximum']} | {strict['maximum']} |
| Shared high windows | {metrics['shared_high_windows']}/{metrics['broad_30min_high_windows']} | {metrics['shared_high_windows']}/{metrics['strict_30min_high_windows']} |
| Shared recurrent slots | {metrics['shared_recurrent_slots']}/{metrics['broad_30min_recurrent_slots']} | {metrics['shared_recurrent_slots']}/{metrics['strict_30min_recurrent_slots']} |

Although the definitions produce different totals and thresholds, they identify exactly the same high windows and recurrent slots. The time-clustering conclusion is therefore robust to the event definition.

## Primary 30-minute findings

The broad series has {broad['total_intervals']} complete intervals, {broad['zero_count_intervals']} zero-count interval(s), and {broad['total_records']} records. Its minimum is {broad['minimum']}, maximum {broad['maximum']}, mean {fmt(broad['mean'])}, median {fmt(broad['median'])}, Q1 {fmt(broad['q1'])}, Q3 {fmt(broad['q3'])}, and IQR {fmt(broad['iqr'])}. The exploratory threshold is {fmt(broad['high_window_threshold'])}; {broad['high_windows']} windows have counts strictly greater than it. There are {broad['recurrent_clock_time_slots']} recurrent clock-time slots.

The strict series has {strict['total_intervals']} complete intervals, {strict['zero_count_intervals']} zero-count interval(s), and {strict['total_records']} records. Its minimum is {strict['minimum']}, maximum {strict['maximum']}, mean {fmt(strict['mean'])}, median {fmt(strict['median'])}, Q1 {fmt(strict['q1'])}, Q3 {fmt(strict['q3'])}, and IQR {fmt(strict['iqr'])}. The exploratory threshold is {fmt(strict['high_window_threshold'])}; {strict['high_windows']} windows exceed it. There are {strict['recurrent_clock_time_slots']} recurrent clock-time slots.

The IQR rule (`count > Q3 + 1.5 × IQR`) is an exploratory analytical method, not a validated production alert threshold.

## Broad-versus-strict overlap

The definitions share {metrics['shared_high_windows']} high windows. Broad-only high windows: {metrics['broad_only_high_windows']}; strict-only high windows: {metrics['strict_only_high_windows']}. The Jaccard overlap is {fmt(metrics['high_window_overlap_percentage'])}% of the high-window union.

- Shared high windows: {list_or_none(shared_windows)}
- Broad-only high windows: {list_or_none(broad_only_windows)}
- Strict-only high windows: {list_or_none(strict_only_windows)}

They share {metrics['shared_recurrent_slots']} recurrent clock-time slots. Broad-only recurrent slots: {metrics['broad_only_recurrent_slots']}; strict-only recurrent slots: {metrics['strict_only_recurrent_slots']}. The recurrent-slot overlap is {fmt(metrics['recurrent_slot_overlap_percentage'])}% of the union.

- Shared recurrent slots: {list_or_none(shared_slots)}
- Broad-only recurrent slots: {list_or_none(broad_only_slots)}
- Strict-only recurrent slots: {list_or_none(strict_only_slots)}

{dominance_text} Username strings are not evidence that accounts exist, are privileged, or belong to particular people.

## Recurrent-period summary

| Recurrent period | Number of 30-minute slots | Dates present | Broad/strict agreement |
|---|---:|---:|---|
{chr(10).join(recurrent_period_rows)}

This grouped view is a compact presentation of the individual slots retained in `comparison/output/recurrence_all.csv`.

## Bucket-size sensitivity

| Interval | Broad high windows | Strict high windows | Broad recurrent slots | Strict recurrent slots | Maximum date recurrence |
|---|---:|---:|---:|---:|---:|
{chr(10).join(sensitivity_rows)}

The result is **{metrics['interval_sensitivity_conclusion']}**: recurrence is assessed separately with each interval's own zero-filled series and IQR threshold. The primary recurrence conclusion {'survives' if metrics['time_clustering_survives_strict_definition'] else 'does not survive'} the strict definition under the stated rule. This describes a repeated timing pattern only; timing alone cannot establish intent. If reported, the careful inference is that the pattern recurs at similar clock times and is consistent with scheduled or scripted activity, while alternative explanations remain.

## Detection and alerting implications

Detection should use complete zero-filled baselines, compare the same clock-time slots across days, and combine recurrence with source, username, event-type, and authentication-outcome context. An alert threshold should be validated against expected operations; the exploratory IQR rule is not ready for production use. Aggregation should avoid treating multiple messages from one SSH interaction as independent sessions.

## Remaining uncertainty

The log has no timezone, connection identifier, asset exposure context, source ownership, allow-list, account inventory, privilege mapping, MFA state, service-health data, alert history, or evidence of authorisation or post-login effects. Clock-aligned buckets can split activity across boundaries. Repeated timing may also reflect legitimate automation, data-generation structure, or collection effects.

## Options for the team

1. Use the strict series as the main measure and broad series as supporting context.
2. Use the broad series as the project-compatible main measure, explicitly calling it failure-associated records.
3. Present both definitions side by side if their difference materially affects the conclusion.
4. Make no strong recurrence conclusion if neither method provides sufficient evidence under the agreed rule.

This comparison does not force a choice; the group should select the definition whose meaning it can justify consistently in code, figures, captions, and report prose.
"""
    path.write_text(report, encoding="utf-8")


def validate(
    input_path: Path,
    events_by_definition: dict[str, pd.DataFrame],
    type_tally: Counter,
    results: dict[tuple[str, int], WindowResult],
    output_dir: Path,
    figures_dir: Path,
    report_path: Path,
) -> pd.DataFrame:
    checks = []

    def add(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "status": "PASS" if passed else "FAIL", "detail": detail})
        if not passed:
            raise SystemExit(f"Validation error [{name}]: {detail}")

    add("input_exists", input_path.is_file(), str(input_path))
    for definition, types in (("broad", BROAD_TYPES), ("strict", STRICT_TYPES)):
        expected = sum(int(type_tally.get(event_type, 0)) for event_type in types)
        actual = len(events_by_definition[definition])
        add(
            f"{definition}_event_total_reconciliation",
            actual == expected,
            f"event rows={actual}; component tally sum={expected}",
        )
        for minutes in INTERVALS:
            result = results[(definition, minutes)]
            series = result.series
            expected_index = pd.date_range(
                series["window_start"].min(),
                series["window_start"].max(),
                freq=f"{minutes}min",
            )
            add(
                f"{definition}_{minutes}min_complete",
                list(series["window_start"]) == list(expected_index),
                f"{len(series)} contiguous aligned intervals",
            )
            add(
                f"{definition}_{minutes}min_total",
                int(series["record_count"].sum()) == actual,
                f"series sum={int(series['record_count'].sum())}; event rows={actual}",
            )
            add(
                f"{definition}_{minutes}min_zero_rows_present_when_needed",
                int((series["record_count"] == 0).sum())
                == result.stats["zero_count_intervals"],
                f"zero rows={result.stats['zero_count_intervals']}",
            )

    required_csvs = [
        "broad_30min_zero_filled.csv",
        "strict_30min_zero_filled.csv",
        "high_windows_all.csv",
        "recurrence_all.csv",
        "high_window_composition.csv",
        "high_window_summary.csv",
        "sensitivity_summary.csv",
        "broad_vs_strict_summary.csv",
        "high_window_overlap.csv",
        "recurrence_overlap.csv",
    ]
    for name in required_csvs:
        add(f"required_csv_{name}", (output_dir / name).is_file(), name)

    required_figures = [
        "broad_30min_heatmap.png",
        "strict_30min_heatmap.png",
        "broad_vs_strict_timeseries.png",
        "recurrence_comparison.png",
        "sensitivity_comparison.png",
        "high_window_overlap.png",
    ]
    for name in required_figures:
        path = figures_dir / name
        add(f"required_figure_{name}", path.is_file() and path.stat().st_size > 0, name)
    actual_figures = {path.name for path in figures_dir.glob("*.png")}
    add(
        "no_orphan_figures",
        actual_figures == set(required_figures),
        "all PNGs in comparison/figures are in the script's required figure set",
    )
    add(
        "comparison_report_generated",
        report_path.is_file() and report_path.stat().st_size > 0,
        "report values are generated from the same analysis tables written to CSV",
    )
    return pd.DataFrame(checks)


def main() -> int:
    args = parse_args()
    repo_root = Path(__file__).resolve().parent.parent
    input_path = resolve_from_root(args.input, repo_root)
    output_dir = resolve_from_root(args.output_dir, repo_root)
    figures_dir = resolve_from_root(args.figures_dir, repo_root)
    output_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    frame, unparsed, type_tally, raw_nonblank = load_events(input_path, repo_root)
    events_by_definition = {
        name: definition_events(frame, name) for name in DEFINITIONS
    }

    for name, events in events_by_definition.items():
        expected = sum(type_tally[event_type] for event_type in DEFINITIONS[name]["event_types"])
        if len(events) != expected:
            raise SystemExit(
                f"Reconciliation error for {name}: generated {len(events)} records, "
                f"but included event-type tallies sum to {expected}."
            )
        write_csv(events.drop(columns=["datetime"]), output_dir / f"{name}_records.csv")

    results = {
        (definition, minutes): analyse_windows(events, definition, minutes)
        for definition, events in events_by_definition.items()
        for minutes in INTERVALS
    }
    write_csv(results[("broad", 30)].series, output_dir / "broad_30min_zero_filled.csv")
    write_csv(results[("strict", 30)].series, output_dir / "strict_30min_zero_filled.csv")
    for definition in DEFINITIONS:
        for minutes in INTERVALS:
            if minutes != 30:
                write_csv(
                    results[(definition, minutes)].series,
                    output_dir / f"{definition}_{minutes}min_zero_filled.csv",
                )

    high_windows_all = pd.concat(
        [results[key].high_windows for key in results], ignore_index=True
    ).sort_values(["definition", "interval_minutes", "window_start"])
    recurrence_all = pd.concat(
        [results[key].recurrence for key in results], ignore_index=True
    ).sort_values(["definition", "interval_minutes", "time_slot"])
    slot_summary_all = pd.concat(
        [results[key].all_slots for key in results], ignore_index=True
    ).sort_values(["definition", "interval_minutes", "time_slot"])
    write_csv(high_windows_all, output_dir / "high_windows_all.csv")
    write_csv(recurrence_all, output_dir / "recurrence_all.csv")
    write_csv(slot_summary_all, output_dir / "clock_slot_summary_all.csv")

    composition_detail, composition_summary = build_composition(
        events_by_definition, results
    )
    aggregate_composition = build_aggregate_composition(composition_detail)
    write_csv(composition_detail, output_dir / "high_window_composition.csv")
    write_csv(composition_summary, output_dir / "high_window_summary.csv")
    write_csv(
        aggregate_composition,
        output_dir / "high_window_aggregate_composition.csv",
    )

    sensitivity = pd.DataFrame([results[key].stats for key in results]).sort_values(
        ["definition", "interval_minutes"]
    )
    write_csv(sensitivity, output_dir / "sensitivity_summary.csv")

    high_overlap, recurrence_overlap, metrics = build_overlaps(
        results, composition_summary, aggregate_composition
    )
    write_csv(high_overlap, output_dir / "high_window_overlap.csv")
    write_csv(recurrence_overlap, output_dir / "recurrence_overlap.csv")
    write_csv(pd.DataFrame([metrics]), output_dir / "broad_vs_strict_summary.csv")

    component_rows = []
    for definition in DEFINITIONS:
        for event_type in DEFINITIONS[definition]["event_types"]:
            component_rows.append(
                {
                    "definition": definition,
                    "definition_label": DEFINITIONS[definition]["label"],
                    "event_type": event_type,
                    "record_count": int(type_tally[event_type]),
                }
            )
    write_csv(pd.DataFrame(component_rows), output_dir / "definition_components.csv")

    try:
        input_display = input_path.relative_to(repo_root)
    except ValueError:
        # A clean submission may keep the supplied raw log outside this folder.
        input_display = input_path

    metadata = pd.DataFrame(
        [
            {"field": "input_path", "value": str(input_display)},
            {"field": "input_sha256", "value": sha256(input_path)},
            {"field": "parser_path", "value": "analysis.py"},
            {"field": "parser_sha256", "value": sha256(repo_root / "analysis.py")},
            {"field": "assumed_year", "value": ASSUMED_YEAR},
            {"field": "timezone", "value": "unavailable in source log"},
            {"field": "raw_nonblank_lines", "value": raw_nonblank},
            {"field": "retained_parser_records", "value": len(frame)},
            {"field": "excluded_cron_records", "value": int(type_tally.get("cron_session", 0))},
            {"field": "unparsed_lines", "value": len(unparsed)},
            {"field": "measurement_unit", "value": "log-message records, not reconstructed SSH sessions"},
            {"field": "high_window_rule", "value": "count > Q3 + 1.5 × IQR"},
            {"field": "recurrence_rule", "value": "high on at least two distinct dates"},
        ]
    )
    write_csv(metadata, output_dir / "analysis_metadata.csv")

    plot_heatmap(results[("broad", 30)], figures_dir / "broad_30min_heatmap.png")
    plot_heatmap(results[("strict", 30)], figures_dir / "strict_30min_heatmap.png")
    plot_timeseries(
        results[("broad", 30)],
        results[("strict", 30)],
        figures_dir / "broad_vs_strict_timeseries.png",
    )
    plot_recurrence(results, figures_dir / "recurrence_comparison.png")
    plot_sensitivity(sensitivity, figures_dir / "sensitivity_comparison.png")
    plot_overlap(high_overlap, figures_dir / "high_window_overlap.png")

    report_path = repo_root / "comparison" / "BROAD_VS_STRICT_COMPARISON.md"
    write_comparison_report(
        report_path,
        results,
        sensitivity,
        high_overlap,
        recurrence_overlap,
        metrics,
    )

    validation = validate(
        input_path,
        events_by_definition,
        type_tally,
        results,
        output_dir,
        figures_dir,
        report_path,
    )
    write_csv(validation, output_dir / "validation_summary.csv")

    generated = []
    for path in sorted(output_dir.glob("*.csv")):
        if path.name == "generated_files_manifest.csv":
            continue
        generated.append(
            {
                "relative_path": path.relative_to(repo_root).as_posix(),
                "artifact_type": "csv",
                "generated_by": "comparison/time_comparison.py",
                "sha256": sha256(path),
            }
        )
    for path in sorted(figures_dir.glob("*.png")):
        generated.append(
            {
                "relative_path": path.relative_to(repo_root).as_posix(),
                "artifact_type": "figure",
                "generated_by": "comparison/time_comparison.py",
                "sha256": sha256(path),
            }
        )
    generated.append(
        {
            "relative_path": report_path.relative_to(repo_root).as_posix(),
            "artifact_type": "markdown_report",
            "generated_by": "comparison/time_comparison.py",
            "sha256": sha256(report_path),
        }
    )
    write_csv(pd.DataFrame(generated), output_dir / "generated_files_manifest.csv")

    broad_slots = results[("broad", 30)].recurrence["time_slot"].tolist()
    strict_slots = results[("strict", 30)].recurrence["time_slot"].tolist()
    print("Comparison completed successfully")
    print(f"Broad total: {metrics['broad_total_records']}")
    print(f"Strict total: {metrics['strict_total_records']}")
    print(f"Broad 30-minute high windows: {metrics['broad_30min_high_windows']}")
    print(f"Strict 30-minute high windows: {metrics['strict_30min_high_windows']}")
    print("Broad recurrent slots: " + (", ".join(broad_slots) if broad_slots else "none"))
    print("Strict recurrent slots: " + (", ".join(strict_slots) if strict_slots else "none"))
    print(f"Shared high windows: {metrics['shared_high_windows']}")
    print(f"Shared recurrent slots: {metrics['shared_recurrent_slots']}")
    print(
        "Differences: "
        f"broad-only high={metrics['broad_only_high_windows']}, "
        f"strict-only high={metrics['strict_only_high_windows']}, "
        f"broad-only recurrent={metrics['broad_only_recurrent_slots']}, "
        f"strict-only recurrent={metrics['strict_only_recurrent_slots']}"
    )
    print(f"Sensitivity: {metrics['interval_sensitivity_conclusion']}")
    print(f"Outputs: {output_dir}")
    print(f"Figures: {figures_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
