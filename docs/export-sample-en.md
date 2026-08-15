# RedLog Analysis Report

- **Generated At:** 2026-12-26T21:42:42.111322
- **Total Lines:** 16
- **Parsed Events:** 16
- **Skipped Lines:** 0

## Source Breakdown

| Source IP | Count |
|---|---:|
| auth | 7 |
| nginx | 6 |
| firewall | 3 |

## Severity Counts

| Severity | Count |
|---|---:|
| HIGH | 3 |
| MEDIUM | 1 |
| LOW | 0 |

## Findings

| Severity | Rule ID | Source IP | Count | Summary |
|---|---|---|---:|---|
| HIGH | IP-001 | 203.0.113.45 | 14 | 203.0.113.45 appeared across 3 log source(s) and probed sensitive paths. |
| HIGH | BF-001 | 203.0.113.45 | 11 | 11 authentication failures or 401/403 responses from 203.0.113.45 occurred within 60 seconds. |
| HIGH | UA-001 | 203.0.113.45 | 5 | 203.0.113.45 generated 5 Nginx request(s) with suspicious user-agent(s): Mozilla/5.0 hydra, nikto/2.5.0, python-requests/2.31.0, sqlmap/1.8.2. |
| MEDIUM | IP-001 | 198.51.100.27 | 2 | 198.51.100.27 appeared across 2 log source(s). |

## Top IPs

| Source IP | Count |
|---|---:|
| 203.0.113.45 | 14 |
| 198.51.100.27 | 2 |

## Timeline

| Timestamp | Count |
|---|---:|
| 2026-06-14T21:10:00 | 14 |
| 2026-06-14T21:11:00 | 2 |
