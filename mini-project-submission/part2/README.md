# Part 2: Technical Defensive Response

Part 2 addresses recurring high-volume authentication activity with two complementary controls:

1. `fail2ban_sshd_burst.local` is a host-level response that temporarily blocks a source IP after eight matching SSH authentication failures within ten minutes.
2. `siem_detection_rule.md` is a monitoring rule that alerts when a source IP produces at least five explicit password-rejection events within five minutes.

The values were selected through exploratory testing against the supplied dataset. They are not universal production defaults and must be validated against normal traffic, operational requirements, and an organization's tolerance for false positives.

The controls reduce repeated activity from a single source and improve analyst visibility. They do not fully address distributed attacks, low-and-slow attempts, source-IP rotation, legitimate users behind shared IP addresses, or already-compromised credentials. Raw logs should be retained for investigation even when alerts are aggregated.

