# On-Call Runbook: Access-Denied Burst (DET-04)

**Trigger:** DET-04 fires.

1. **Identify.** Note the identity (`userIdentity.arn`), source IP and the denied actions from the alert.
2. **Known or unknown?** Is the identity a known person or service? Check the allowlist and who owns it. Is the source IP expected (an office, a known server, an AWS service)?
3. **Scope.** Run the full-history search for that identity:

```
index=aws sourcetype=aws:cloudtrail userIdentity.arn="ARN-FROM-ALERT"
| table _time, eventSource, eventName, errorCode, sourceIPAddress, userAgent, userIdentity.accessKeyId
| sort _time
```

4. **Decide.**
   - **Escalate and contain** if any of these are true: unknown IP, unusual user agent (CLI or a script where you'd expect the console), attempts against IAM or CloudTrail, or successful reads of sensitive data.
   - **Close as benign** if a known person hit a permission they legitimately need. Note it, and fix their permissions through the normal process.
5. **Contain (for keys).** Deactivate the access key. Attach a Deny-all inline policy. Verify that the key fails.
6. **Contain (for roles on an instance).** Revoke active sessions for the role (IAM, then the role, then **Revoke sessions**), and isolate the instance by swapping it to a security group with no inbound or outbound rules.
7. **Eradicate.** Confirm, with a search you've proven can return results, that nothing was created or changed. Delete the key or user. Check for new users, keys, roles and policy changes.
8. **Document.** Open the incident report template and fill in the timeline in UTC.

