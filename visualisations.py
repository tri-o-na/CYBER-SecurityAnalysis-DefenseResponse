"""
visualisations.py
Run after run_pipeline.py has produced the CSVs in outputs/parsingResults/.
"""

import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
from matplotlib.patches import Patch
from pathlib import Path

# ---- config ----
INPUT_DIR = Path("output/parsingResults")
OUTPUT_DIR = Path("output/figures")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

TOP_N = 15

# fixed figure width (inches) for every chart, so a given point-size font
# takes up the same proportion of the image regardless of chart content —
# this is what keeps titles looking the same size across all charts.
FIG_WIDTH = 9
TITLE_FONTSIZE = 14

# consistent palette used across every chart
COLOR_FRAUD = "#C0392B"
COLOR_NORMAL = "#27AE60"
COLOR_UNCLASSIFIED = "#95A5A6"
COLOR_PRIVILEGED = "#E67E22"
COLOR_OTHER = "#2C6E9E"
COLOR_NEUTRAL = "#5B6D8C"
COLOR_GRID = "#DDDDDD"

plt.rcParams.update({
    "figure.dpi": 140,
    "font.size": 11,
    "axes.titlesize": 13,
    "axes.titleweight": "bold",
    "axes.labelsize": 11,
    "axes.edgecolor": "#888888",
    "axes.grid": True,
    "grid.color": COLOR_GRID,
    "grid.linewidth": 0.6,
    "axes.axisbelow": True,
    "font.family": "sans-serif",
})


def style_axes(ax, hide_top_right=True):
    if hide_top_right:
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
    ax.grid(axis="x", zorder=0)
    ax.set_axisbelow(True)


def save(fig, name):
    fig.tight_layout()
    path = OUTPUT_DIR / name
    fig.savefig(path, bbox_inches="tight")
    print(f"saved: {path}")
    plt.close(fig)


# ---- Chart 1: Top source IPs by failed attempts ----
def chart_top_ips():
    df = pd.read_csv(INPUT_DIR / "1_initial_counts_by_ip.csv")
    class_df = pd.read_csv(INPUT_DIR / "3_classification_summary.csv")

    df = df.merge(class_df[["src_ip", "verdict"]], on="src_ip", how="left")
    df["verdict"] = df["verdict"].fillna("unclassified")
    df = df.sort_values("failed_attempts", ascending=False).head(TOP_N)

    color_map = {"fraud": COLOR_FRAUD, "normal": COLOR_NORMAL, "unclassified": COLOR_UNCLASSIFIED}
    colors = df["verdict"].map(color_map)

    fig, ax = plt.subplots(figsize=(FIG_WIDTH, 6.5))
    bars = ax.barh(df["src_ip"], df["failed_attempts"], color=colors, zorder=3,
                    edgecolor="white", linewidth=0.5)
    ax.invert_yaxis()
    ax.set_xlabel("Failed authentication attempts")
    ax.set_title(f"Top {TOP_N} Source IPs by Failed Authentication Attempts",
                 fontsize=TITLE_FONTSIZE)
    style_axes(ax)

    # data labels
    max_val = df["failed_attempts"].max()
    for bar, val in zip(bars, df["failed_attempts"]):
        ax.text(bar.get_width() + max_val * 0.01, bar.get_y() + bar.get_height() / 2,
                f"{val:,}", va="center", fontsize=9, color="#333333")

    ax.set_xlim(0, max_val * 1.12)

    present_verdicts = df["verdict"].unique()
    legend_elems = [Patch(facecolor=color_map[v], label=v.capitalize())
                     for v in ["fraud", "normal", "unclassified"] if v in present_verdicts]
    ax.legend(handles=legend_elems, loc="lower right", frameon=False)

    save(fig, "chart1_top_source_ips.png")


# ---- Chart 2: Which behavioural signals fired for each fraud IP (heatmap) ----
def chart_fraud_signal_matrix():
    df = pd.read_csv(INPUT_DIR / "3_classification_summary.csv")
    fraud_df = df[df["verdict"] == "fraud"].copy()
    fraud_df["signals"] = fraud_df["signals"].fillna("")

    all_signals = sorted({
        s.strip() for row in fraud_df["signals"] for s in row.split(",") if s.strip()
    })

    # sort IPs by score descending, then by src_ip for stability
    fraud_df = fraud_df.sort_values(["score", "src_ip"], ascending=[False, True])

    matrix = pd.DataFrame(0, index=fraud_df["src_ip"], columns=all_signals)
    for _, row in fraud_df.iterrows():
        for s in row["signals"].split(","):
            s = s.strip()
            if s:
                matrix.loc[row["src_ip"], s] = 1

    fig, ax = plt.subplots(figsize=(FIG_WIDTH, max(4, 0.35 * len(matrix))))
    ax.imshow(matrix.values, cmap="Reds", vmin=0, vmax=1.4, aspect="auto")

    ax.set_xticks(range(len(matrix.columns)))
    # wrap long signal names onto a second line instead of rotating, same
    # treatment as chart 3, so labels stay horizontal and easy to read
    ax.set_xticklabels([c.replace("_", "\n") for c in matrix.columns], ha="center")
    ax.set_yticks(range(len(matrix.index)))
    ax.set_yticklabels(matrix.index)

    # gridlines between cells
    ax.set_xticks([x - 0.5 for x in range(1, len(matrix.columns))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(matrix.index))], minor=True)
    ax.grid(which="minor", color="white", linewidth=1.5)
    ax.grid(which="major", visible=False)
    ax.tick_params(which="minor", bottom=False, left=False)
    for spine in ax.spines.values():
        spine.set_visible(False)

    # score annotation on the right
    for i, (ip, score) in enumerate(zip(fraud_df["src_ip"], fraud_df["score"])):
        ax.text(len(matrix.columns) - 0.3, i, f"score {score}", va="center", ha="left",
                 fontsize=8, color="#555555")

    ax.set_title("Behavioural Signals Triggering Fraud Classification, by Source IP",
                 fontsize=TITLE_FONTSIZE)
    ax.set_xlim(-0.5, len(matrix.columns) + 1.1)

    save(fig, "chart2_fraud_signal_matrix.png")


# ---- Chart 3: Signal frequency across all fraud IPs ----
def chart_signal_frequency():
    df = pd.read_csv(INPUT_DIR / "3_classification_summary.csv")
    fraud_df = df[df["verdict"] == "fraud"].copy()

    all_signals = (
        fraud_df["signals"].dropna().astype(str)
        .apply(lambda s: [x.strip() for x in s.split(",") if x.strip()])
        .explode()
    )
    counts = all_signals.value_counts()

    fig, ax = plt.subplots(figsize=(FIG_WIDTH, 5))
    bars = ax.bar([c.replace("_", "\n") for c in counts.index], counts.values,
                   color=COLOR_NEUTRAL, zorder=3, width=0.6)
    ax.set_ylabel("Number of fraud-classified IPs")
    ax.set_title("Frequency of Behavioural Signals Across Fraud-Classified IPs",
                 fontsize=TITLE_FONTSIZE)
    style_axes(ax)
    ax.grid(axis="y", zorder=0)
    ax.grid(axis="x", visible=False)

    for bar, val in zip(bars, counts.values):
        ax.text(bar.get_x() + bar.get_width() / 2, val + 0.15, str(val),
                 ha="center", fontsize=10, color="#333333")

    ax.set_ylim(0, counts.values.max() * 1.15)
    save(fig, "chart3_signal_frequency.png")


# ---- Chart 4: Top targeted usernames ----
def chart_top_usernames():
    df = pd.read_csv(INPUT_DIR / "1_initial_counts_by_user.csv")
    df = df.sort_values("failed_attempts", ascending=False).head(TOP_N)

    privileged_hint = {"root", "admin", "administrator", "postgres", "mysql",
                        "oracle", "backup", "ops", "sysadmin", "service", "ftp"}
    colors = df["username"].apply(
        lambda u: COLOR_PRIVILEGED if u in privileged_hint else COLOR_OTHER
    )

    fig, ax = plt.subplots(figsize=(FIG_WIDTH, 6.5))
    bars = ax.barh(df["username"], df["failed_attempts"], color=colors, zorder=3,
                    edgecolor="white", linewidth=0.5)
    ax.invert_yaxis()
    ax.set_xlabel("Failed authentication attempts")
    ax.set_title(f"Top {TOP_N} Targeted Usernames by Failed Attempts",
                 fontsize=TITLE_FONTSIZE)
    style_axes(ax)

    max_val = df["failed_attempts"].max()
    for bar, val in zip(bars, df["failed_attempts"]):
        ax.text(bar.get_width() + max_val * 0.01, bar.get_y() + bar.get_height() / 2,
                 f"{val:,}", va="center", fontsize=9, color="#333333")
    ax.set_xlim(0, max_val * 1.12)

    legend_elems = [
        Patch(facecolor=COLOR_PRIVILEGED, label="Likely service/privileged account"),
        Patch(facecolor=COLOR_OTHER, label="Other"),
    ]
    ax.legend(handles=legend_elems, loc="lower right", frameon=False)

    save(fig, "chart4_top_usernames.png")


# ---- Chart 5: Event-type distribution ----
def chart_event_types():
    df = pd.read_csv(INPUT_DIR / "1_initial_counts_by_type.csv")
    df.columns = ["event_type", "count"]
    df = df.sort_values("count", ascending=True)  # ascending for horizontal bar top-to-bottom read

    fig, ax = plt.subplots(figsize=(FIG_WIDTH, 5.5))
    bars = ax.barh(df["event_type"].str.replace("_", " "), df["count"],
                    color="#7D5FA6", zorder=3, edgecolor="white", linewidth=0.5)
    ax.set_xlabel("Count (log scale)")
    ax.set_xscale("log")

    # log scale by default prints every minor tick in scientific/multiplier
    # notation (2x10^3, 3x10^3, ...), which is cluttered. Instead: pick a
    # small set of clean, round tick locations and format them as plain
    # integers, and turn off the auto-generated minor tick labels entirely.
    tick_locs = [200, 500, 1000, 2000, 5000, df["count"].max() + 1000]
    ax.xaxis.set_major_locator(ticker.FixedLocator(tick_locs))
    ax.xaxis.set_major_formatter(ticker.FuncFormatter(lambda x, _: f"{int(x):,}"))
    ax.xaxis.set_minor_locator(ticker.NullLocator())
    ax.xaxis.set_minor_formatter(ticker.NullFormatter())

    ax.set_title("Distribution of Classified Event Types", fontsize=TITLE_FONTSIZE)
    style_axes(ax)

    for bar, val in zip(bars, df["count"]):
        ax.text(bar.get_width() * 1.05, bar.get_y() + bar.get_height() / 2,
                 f"{val:,}", va="center", fontsize=9, color="#333333")

    save(fig, "chart5_event_types.png")


if __name__ == "__main__":
    chart_top_ips()
    chart_fraud_signal_matrix()
    chart_signal_frequency()
    chart_top_usernames()
    chart_event_types()
    print("\nAll charts generated.")