# Tuning Log

Every change made to a detection, and why. Each entry came from a real miss or false positive in the lab.

| Detection | Change | Why |
|---|---|---|
| All auth/API searches | Added `fillnull` before `stats ... by` | Events with empty fields were silently dropped, so the searches returned nothing |
| Access denied / DET-04 | Excluded `sourceIPAddress="*.amazonaws.com"` | Resource Explorer's background indexing produced benign denials |
| DET-04 and other CloudTrail alerts | Real-time changed to scheduled with `_index_earliest=-15m` | Ingestion delay of 30-45 min meant real-time never fired |
| DET-05 | Added a 24-hour version scoped with `cidrmatch` | A 9-hour, 30-port low-and-slow scan never hit the 10-minute threshold |
| DET-05 | Severity lowered to review-daily | Dozens of blocked scanners a day; none actionable without an ACCEPT |
| DET-06 | Split by `target_status_code` | 503s while targets were stopped are availability noise, not attacks |
| GuardDuty search | Scoped by `source=` instead of keyword | A keyword search matched CloudTrail `PutRule` events for the EventBridge rules |
| DET-02 | Optional `>= 3` threshold | CAPTCHA can block attempts before they're logged |

