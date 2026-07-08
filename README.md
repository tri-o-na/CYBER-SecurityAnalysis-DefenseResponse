# 3106-mini-project
## Instructions to run
Usage:
```bash
    python analysis.py --input 2_auth.log --outdir output
```

Outputs (written to --outdir):
- parsed_events.csv   : one row per successfully classified log line
- unparsed_lines.csv  : any line that did not match a known pattern
- summary_by_type.csv : count of events by event_type
- summary_by_ip.csv   : count of failed attempts by source IP
- summary_by_user.csv : count of failed attempts by username







