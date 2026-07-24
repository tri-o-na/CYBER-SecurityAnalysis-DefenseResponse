# SIEM Detection Rule: Repeated SSH Password Rejections

## Purpose

Detect recurring high-volume SSH password-rejection activity and create one investigation-ready alert instead of requiring analysts to review every event individually. The underlying logs must still be retained.

## Platform-neutral rule logic

- Data source: SSH authentication logs.
- Matching event types: `failed_password` and `failed_password_invalid_user`.
- Group by: source IP address.
- Window: rolling five minutes.
- Alert threshold: five or more matching records.
- Suggested severity: medium, raised to high when a privileged or sensitive username is targeted.

## Pseudocode

```text
FROM authentication_logs
WHERE event_type IN ("failed_password", "failed_password_invalid_user")
GROUP BY source_ip
OVER ROLLING_WINDOW(5 minutes)
HAVING COUNT(*) >= 5
EMIT ALERT {
    source_ip,
    targeted_usernames,
    event_types,
    record_count,
    first_timestamp,
    last_timestamp
}
```

This is platform-neutral pseudocode and must be translated into the syntax of the deployed SIEM.

## Dataset validation

Exploratory testing found that the originally considered higher thresholds would not activate on the supplied dataset. A threshold of five matching records within five minutes identified all eight high-volume source IPs and did not trigger on the remaining twelve source IPs in this dataset. The maximum observed strict five-minute count per source IP was eight.

These results are dataset-specific. Counts are log records rather than confirmed unique login attempts, so the threshold must be tuned and monitored before production deployment.

## Investigation and response

When the rule activates:

1. Review the source IP, targeted usernames, timestamps, and related SSH events.
2. Check whether the source is approved infrastructure, a vulnerability scanner, or a shared network.
3. Correlate with successful authentication, asset ownership, geolocation, threat intelligence, and endpoint telemetry.
4. Escalate or block only according to the organization's response policy.

## Limitations and complementary detection

A source-IP rule can miss distributed activity, source rotation, and low-and-slow attempts. Add complementary rules grouped by username and by destination server, and monitor successful authentications following repeated failures. Allow-listing and exception handling are needed to reduce false positives from legitimate administrative activity.

