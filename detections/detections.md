# Detections: AWS Security Monitoring Lab (Splunk)

All searches run against `index=aws`, populated by the Splunk Add-on for AWS
(CloudTrail, VPC Flow Logs and ALB access logs from S3; GuardDuty from CloudWatch Logs).
Scheduled alerts run every 15 minutes (cron `*/15 * * * *`).

## DET-01 Root console login
```
index=aws sourcetype=aws:cloudtrail eventName=ConsoleLogin userIdentity.type=Root
| eval result='responseElements.ConsoleLogin', mfa='additionalEventData.MFAUsed'
| fillnull value="-" result mfa
| table _time, sourceIPAddress, result, mfa
```
Trigger: results > 0. Validated with a test root login.

## DET-02 Console brute force
```
index=aws sourcetype=aws:cloudtrail eventName=ConsoleLogin "responseElements.ConsoleLogin"=Failure
| fillnull value="-" userIdentity.arn
| stats count as failures, values(userIdentity.arn) as targets by sourceIPAddress
| where failures >= 5
```
Trigger: for each result, throttled on sourceIPAddress for 1 hour.

## DET-03 Logging tampered
```
index=aws sourcetype=aws:cloudtrail eventName IN ("StopLogging","DeleteTrail","UpdateTrail","PutEventSelectors","DeleteFlowLogs","DeleteLogGroup")
| table _time, eventName, userIdentity.arn, sourceIPAddress, awsRegion
| sort -_time
```
Trigger: once, no throttle, severity Critical. Validated by stopping and restarting lab-trail.

## DET-04 Access denied burst (tuned)
```
index=aws sourcetype=aws:cloudtrail errorCode IN ("AccessDenied","*UnauthorizedOperation") NOT sourceIPAddress="*.amazonaws.com" _index_earliest=-15m
| fillnull value="-" userIdentity.arn
| stats count, dc(eventName) as distinct_actions, values(eventName) as actions by userIdentity.arn, sourceIPAddress
| where count >= 10
```
Tuning:
- Excluded AWS service principals (`*.amazonaws.com`); Resource Explorer was producing benign denies.
- Real-time never fired because of CloudTrail ingestion delay (30-45 min). Switched to a scheduled search with an index-time window (`_index_earliest=-15m`).
- Gap: `RunInstances` with `InvalidAMIID.NotFound` isn't counted.

## DET-05b Low-and-slow port scan
```
index=aws sourcetype=aws:cloudwatchlogs:vpcflow action IN ("REJECT","blocked")
| where cidrmatch("172.31.0.0/16", dest_ip) AND NOT cidrmatch("172.31.0.0/16", src_ip)
| stats dc(dest_port) as ports_tried, count as attempts by src_ip
| where ports_tried > 20
| sort -ports_tried
```
Run over 24 hours. A 10-minute window missed a scanner that tried about 30 ports over 9 hours.
Tuning: scoped to inbound external traffic only with `cidrmatch`.

## DET-06 ALB 5xx breakdown
```
index=aws sourcetype=aws:elb:accesslogs elb_status_code>=500
| fillnull value="-" target_status_code
| stats count by client_ip, elb_status_code, target_status_code
| sort -count
```
Tuning: `elb_status_code=503` with `target_status_code="-"` means the targets were stopped, so it's
an availability issue rather than an attack. Split on target_status_code.

## DET-07 Sensitive path served
```
index=aws sourcetype=aws:elb:accesslogs elb_status_code=200 (request="*config.json*" OR request="*/mcp*" OR request="*wp-content*" OR request="*.env*")
```
Trigger: results > 0 (a probe that got a 200 means something real was exposed).

## GuardDuty findings
```
index=aws source="*lab-guard*"
| spath
| where isnotnull('detail.severity')
| table _time, detail.type, detail.severity, detail.resource.resourceType
| sort -detail.severity
```
High-severity findings (7+) are also routed by EventBridge to SNS email.
