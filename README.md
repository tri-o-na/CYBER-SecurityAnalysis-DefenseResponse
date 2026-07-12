# 3106-mini-project
## for Part 1: Parsing and Extraction
###  Files

| File | Purpose |
|---|---|
| `analysis.py` | Parses the raw log and classifies each line into one of 9 event types. Not run directly: imported by `run_pipeline.py`. |
| `checks.py` | 9 behavioural analysis functions (targeting, time clustering, PID/port reuse, timing regularity) that run on top of the parsed data. Also contains threshold-calibration diagnostic helpers. |
| `run_pipeline.py` | The script you actually run. Parses the log once, runs every check, classifies each source IP, and writes all output CSVs. |
 
---
 
## How to run
 
From the project folder, with `2_auth.log` in the same directory:
 
```bash
python run_pipeline.py --input 2_auth.log
```
 
Optional flags:
 
```bash
python run_pipeline.py --input 2_auth.log --outdir outputs/parsingResults
python run_pipeline.py --input 2_auth.log --verify-thresholds
```
 
- `--outdir`: where CSVs are written. Defaults to `outputs/parsingResults/`.
- `--verify-thresholds`: prints the distribution diagnostics used to justify
  the classification thresholds below (development/justification tool, not
  required for normal use).
---

## Outputs (`outputs/parsingResults/`)
 
**Group 1: initial counts**
- `1_initial_counts_by_type.csv`: event counts by classified type
- `1_initial_counts_by_ip.csv`: failed attempts by source IP (required chart #1 source)
- `1_initial_counts_by_user.csv`: failed attempts by username

**Group 2: full checks**
- `2_checks_combined.csv`: results of all 9 behavioural checks, tagged by `check_name` (username targeting, IP targeting, 30-min time-window clustering, failed-before-success streaks, failed-only accounts, PID gap tightness, port reuse, rapid (<5s) transitions, timing regularity)

**Group 3: classification**
- `3_classification_summary.csv`: per-IP suspicion score, verdict (fraud/normal), and which signals fired
- `3_fraud_log.csv`: raw event rows from IPs classified as fraud
- `3_normal_log.csv`: raw event rows from IPs classified as normal
Every row in the fraud/normal logs is tagged with `record_type`
(`login_attempt` or `other`) and `login_result` (`failed`, `successful`, or
`n_a`), so it's clear which rows represent an actual login attempt and its
outcome.
 
---








