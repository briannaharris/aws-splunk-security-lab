# AWS + Splunk Security Monitoring Lab

A hands-on cloud security monitoring lab I designed, built, attacked and investigated in my own AWS account. It covers log collection, SIEM integration, detection engineering and tuning, managed threat detection, and an end-to-end incident response drill.

## Full guides (PDF)

- [Step-by-step lab course (35 pages)](docs/AWS_Security_Monitoring_Lab_Course.pdf): build the whole lab in your own AWS account, one action per step.
- [Full lab guide (122 pages)](docs/AWS_Splunk_Cloud_Security_Lab_Guide%20%281%29.pdf): the in-depth version with concepts, searches, detections, and the incident drill.

![Lab architecture](images/architecture.png)

## What I built

| Layer | What's in it |
|---|---|
| Workload | 2 EC2 web servers (nginx) behind an Application Load Balancer across 2 Availability Zones. Security groups allow the internet to reach only the ALB, and only the ALB to reach the servers. IMDSv2 required, no SSH (Session Manager only). |
| Logging | CloudTrail (multi-region, log file validation, to S3 and CloudWatch Logs), VPC Flow Logs, ALB access logs, CloudWatch agent (memory, disk, nginx logs) |
| Alerting | CloudWatch alarms for unhealthy targets, CPU and traffic anomalies; CIS-style metric filters for root use, failed console logins and unauthorized API calls; SNS email |
| SIEM | Splunk Enterprise on EC2 with the Splunk Add-on for AWS, using an IAM instance role (no static access keys) |
| Threat detection | GuardDuty, with high-severity findings routed by EventBridge to SNS and all findings sent to Splunk through CloudWatch Logs |

## Splunk dashboard

One dashboard with lanes for authentication, API activity, network traffic and GuardDuty findings. Source: [`dashboards/aws-security-monitoring.xml`](dashboards/aws-security-monitoring.xml).

![Splunk dashboard](images/splunk-dashboard.jpg)

## Detections

All 7 detections were validated by triggering them on purpose. Full SPL and settings: [`detections/detections.md`](detections/detections.md).

| ID | Detection | Data source |
|---|---|---|
| DET-01 | Root console login | CloudTrail |
| DET-02 | Console brute force (5+ failures from one IP) | CloudTrail |
| DET-03 | Logging tampered (StopLogging, DeleteTrail, DeleteFlowLogs and more) | CloudTrail |
| DET-04 | Access-denied burst (10+ denied calls from one identity) | CloudTrail |
| DET-05 | Low-and-slow port scan (20+ ports over 24 hours) | VPC Flow Logs |
| DET-06 | ALB 5xx spike, split by target status | ALB access logs |
| DET-07 | Sensitive path served (`config.json`, `.env`, `/mcp`, `wp-content`) | ALB access logs |

Every change I made to a detection, and why, is in the [tuning log](docs/tuning-log.md).

## What I found

Within hours of going live, internet scanners were probing the environment. All of it was blocked. Highlights from the [threat-hunting casebook](docs/threat-hunting-casebook.md):

- **Web-shell hunters** requesting `/dd.php`, `/xox.php`, `/wsa.php` and similar, looking for servers someone had already compromised
- **AI-agent probes** for exposed MCP endpoints (`/mcp`, `/api/mcp`, `/sse`)
- **A low-and-slow port scan**: about 30 ports over 9 hours, designed to stay under short-window thresholds. My original 10-minute rule missed it, so I added a 24-hour version.

![Low-and-slow scan drilldown](images/low-and-slow-scan.jpg)

## Incident response drill: leaked access key

I created an IAM user with read-only access, treated its access key as leaked, and played both attacker and responder.

- **Attacker:** identity check, bucket and instance enumeration, then attempts to create a backdoor user and stop CloudTrail logging (both denied)
- **Detection:** the access-denied alert did not fire in time because CloudTrail reached Splunk 30 to 45 minutes late. I found the activity by hunting, then fixed the alert to window on index time.
- **Response:** scoped the key's full activity in Splunk, deactivated the key, applied a deny-all policy, verified containment and proved nothing was created

![Key activity timeline in Splunk](images/key-timeline.jpg)

Write-ups: [incident report](incident-response/incident-report.md) and [on-call runbook](incident-response/runbook-access-denied-burst.md).

## Lessons learned

1. **"No results" is not proof of safety.** Splunk's `stats ... by` silently drops events with an empty field. I trigger every detection on purpose before I trust it.
2. **Real-time alerts can't see delayed data.** CloudTrail arrives late; scheduled searches with `_index_earliest` catch it.
3. **Prove a zero before you trust it.** `NOT errorCode=*` always returned 0 because successful events carry `errorCode=success`.
4. **Least privilege drifts.** My own high-risk-changes panel showed I'd been doing setup work as root.

## Skills demonstrated

AWS (EC2, ALB, VPC, IAM, CloudTrail, CloudWatch, SNS, EventBridge, GuardDuty, S3) · Splunk (SPL, dashboards, alerts, Add-on for AWS) · detection engineering and tuning · threat hunting · incident response (NIST SP 800-61) · least privilege and IAM roles

## More

The full build is written up on Substack: [CISO Cybersecurity](https://substack.com/@cisocybersecurity).

All screenshots have account IDs, IP addresses, access keys and other identifiers blacked out. The lab environment has been torn down.
