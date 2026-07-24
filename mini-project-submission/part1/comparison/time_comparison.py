#!/usr/bin/env python3
"""Create the broad-versus-strict 30-minute comparison used in the report."""

import argparse
import sys
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


ASSUMED_YEAR = 2026
INTERVAL_MINUTES = 30

DEFINITIONS = {
    "broad": {
        "label": "broad failure-associated records",
        "event_types": (
            "failed_password",
            "failed_password_invalid_user",
            "invalid_user",
            "max_auth_exceeded",
        ),
        "color": "#2C6E9E",
    },
    "strict": {
        "label": "strict password-rejection records",
        "event_types": (
            "failed_password",
            "failed_password_invalid_user",
        ),
        "color": "#D97706",
    },
}


def parse_args():
    parser = argparse.ArgumentParser(
        description="Generate the 30-minute broad-versus-strict comparison."
    )
    parser.add_argument("--input", default="2_auth.log", help="Input auth log")
    parser.add_argument(
        "--output-dir",
        default="comparison/output",
        help="Directory for the two supporting CSV files",
    )
    parser.add_argument(
        "--figure",
        default="output/chosen_visualisation.png",  # broad_vs_strict_timeseries
        help="Path for the report figure",
    )
    return parser.parse_args()


def resolve_path(path_text, project_root):
    path = Path(path_text)
    return path if path.is_absolute() else project_root / path


def load_records(input_path, project_root):
    if not input_path.is_file():
        raise SystemExit(f"Input log not found: {input_path}")

    sys.path.insert(0, str(project_root))
    from analysis import parse_log

    records, _, _ = parse_log(input_path)
    if not records:
        raise SystemExit("No authentication records were parsed.")

    frame = pd.DataFrame(records)
    frame["datetime"] = frame["timestamp"].map(
        lambda value: datetime.strptime(
            f"{ASSUMED_YEAR} {value}", "%Y %b %d %H:%M:%S"
        )
    )
    return frame


def clean_number(value):
    rounded = round(float(value), 6)
    return int(rounded) if rounded.is_integer() else rounded


def build_series(records, definition):
    details = DEFINITIONS[definition]
    selected = records[records["event_type"].isin(details["event_types"])].copy()
    if selected.empty:
        raise SystemExit(f"No records matched the {definition} definition.")

    frequency = f"{INTERVAL_MINUTES}min"
    first_window = selected["datetime"].min().floor(frequency)
    last_window = selected["datetime"].max().floor(frequency)
    window_index = pd.date_range(first_window, last_window, freq=frequency)

    observed = selected.groupby(selected["datetime"].dt.floor(frequency)).size()
    counts = observed.reindex(window_index, fill_value=0).astype(int)

    q1 = float(counts.quantile(0.25))
    q3 = float(counts.quantile(0.75))
    iqr = q3 - q1
    threshold = q3 + 1.5 * iqr

    return pd.DataFrame(
        {
            "definition": definition,
            "definition_label": details["label"],
            "interval_minutes": INTERVAL_MINUTES,
            "window_start": window_index,
            "window_end": window_index
            + pd.Timedelta(minutes=INTERVAL_MINUTES),
            "record_count": counts.to_numpy(),
            "is_high_window": (counts > threshold).to_numpy(),
            "q1": clean_number(q1),
            "q3": clean_number(q3),
            "iqr": clean_number(iqr),
            "high_window_threshold": clean_number(threshold),
            "assumed_year": ASSUMED_YEAR,
            "timezone": "unavailable",
        }
    )


def save_csv(frame, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(path, index=False, encoding="utf-8", lineterminator="\r\n")


def save_figure(broad, strict, path):
    fig, ax = plt.subplots(figsize=(15, 5.5))

    for definition, series in (("broad", broad), ("strict", strict)):
        details = DEFINITIONS[definition]
        ax.plot(
            series["window_start"],
            series["record_count"],
            label=details["label"],
            color=details["color"],
            linewidth=1.25,
        )
        ax.axhline(
            float(series["high_window_threshold"].iloc[0]),
            color=details["color"],
            linestyle="--",
            alpha=0.65,
            label=f"{definition} exploratory IQR threshold",
        )

    ax.set_title("Broad versus strict 30-minute log-record series")
    ax.set_xlabel("Time (assumed year 2026; timezone unavailable)")
    ax.set_ylabel("Log records per 30-minute interval")
    ax.grid(alpha=0.25)
    ax.legend(ncol=2, fontsize=9)
    fig.tight_layout()

    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=160, bbox_inches="tight")
    plt.close(fig)


def main():
    args = parse_args()
    project_root = Path(__file__).resolve().parent.parent
    input_path = resolve_path(args.input, project_root)
    output_dir = resolve_path(args.output_dir, project_root)
    figure_path = resolve_path(args.figure, project_root)

    records = load_records(input_path, project_root)
    broad = build_series(records, "broad")
    strict = build_series(records, "strict")

    broad_path = output_dir / "broad_30min_zero_filled.csv"
    strict_path = output_dir / "strict_30min_zero_filled.csv"
    save_csv(broad, broad_path)
    save_csv(strict, strict_path)
    save_figure(broad, strict, figure_path)

    print("Generated:")
    print(f"- {broad_path}")
    print(f"- {strict_path}")
    print(f"- {figure_path}")


if __name__ == "__main__":
    main()
