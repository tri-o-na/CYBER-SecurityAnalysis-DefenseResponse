# Part 1: Data-Driven Authentication Log Analysis

This folder contains the Python analysis pipeline and a curated set of outputs used to answer the project's focused security question.

## Requirements

- Python 3.10 or newer
- The packages listed in `requirements.txt`

Install the dependencies with:

```bash
python -m pip install -r requirements.txt
```

## Input data

The scripts expect the supplied authentication log, `2_auth.log`. The log is not included in this submission folder. Place it outside this folder or provide its path when running the commands below.

## Run the analysis

From this `part1` folder:

```bash
python run_pipeline.py --input <path-to-2_auth.log> --outdir output/parsingResults
python visualisations.py
```

For the broad-versus-strict time comparison:

```bash
python comparison/time_comparison.py --input <path-to-2_auth.log>
```

This comparison command refreshes only the two supporting 30-minute CSVs and `output/chosen_visualisation.png`. The main pipeline produces parsed summaries under `output/parsingResults`, and the visualization script produces the other charts used in the report.

## Curated submission outputs

- `output/summary_counts.csv` — record counts by event type.
- `output/top_source_ips.csv` — authentication-related records by source IP.
- `output/top_source_ips.png` — required overview of the highest-volume source IPs.
- `output/chosen_visualisation.png` — broad-versus-strict authentication activity over time; this is the strongest visualization for the focused question.
- `comparison/time_comparison.py` — reproducible script used to generate the broad-versus-strict time comparison.
- `comparison/output/broad_30min_zero_filled.csv` and `comparison/output/strict_30min_zero_filled.csv` — the two 30-minute time series supporting `chosen_visualisation.png`.
- `output/targeted_usernames.csv` and `output/targeted_usernames.png` — most frequently targeted usernames.
- `output/time_clustering_summary.csv` — comparison of broad and strict time-window results.
- `output/recurrence_summary.csv` and `output/recurrence_visualisation.png` — recurrence evidence across time periods.

## Interpretation notes

- Counts represent log records, not necessarily unique login attempts, because one SSH interaction can produce multiple related messages.
- The dataset does not provide a year or timezone. The analysis uses 2026 as an assumed year solely to create sortable timestamps.
- IQR-based anomalies and any `fraud` or `normal` labels are exploratory analytical labels, not proof of malicious or legitimate activity.
- Timing and volume can support an inference of recurring automated or scripted activity, but they do not by themselves prove scheduling, botnet coordination, password spraying, or account compromise.
