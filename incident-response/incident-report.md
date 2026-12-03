# Incident Report: Exposed IAM Access Key (Lab Exercise)

Identifiers have been replaced or removed. Times are UTC.

**Severity:** Medium. **Status:** Closed.

**Summary.** A long-lived access key for the IAM user `lab-victim` was used from an external host to run reconnaissance against the account. The attacker listed S3 buckets and EC2 instances, then tried to create a backdoor user, stop CloudTrail logging and launch an instance. All of those attempts failed. The key was deactivated, the user quarantined and deleted, and no persistence or changes were found.

**Timeline (UTC)**

| Time | Event |
|---|---|
| 06:42:59 | First malicious API call: `sts:GetCallerIdentity` |
| 06:43:16 | `s3:ListBuckets` succeeded (bucket names exposed) |
| 06:43:52 | `ec2:DescribeInstances` succeeded (instance IDs exposed) |
| 06:44:04 | `iam:ListUsers` denied |
| 06:46:01 | `iam:CreateUser` "backdoor" denied (persistence attempt) |
| 06:47:11 | `cloudtrail:StopLogging` denied (defense-evasion attempt) |
| 06:47:40 | `ec2:RunInstances` failed (`InvalidAMIID.NotFound`) |
| 06:55:56 to 06:56:06 | Second round: 12 more denied calls |
| 08:29 | Triage started: full key timeline pulled in Splunk |
| 08:49 | Access key deactivated |
| 08:54 | `quarantine-deny-all` inline policy applied |
| 08:57 | Containment verified (`GetCallerIdentity` with the key fails) |
| 09:30 | Access key and `lab-victim` user deleted (eradicated) |

**Detection.** DET-04 (access-denied burst, 10+ denied calls per identity in 15 minutes) did not fire in time. It was configured as a real-time alert, and CloudTrail-to-S3-to-Splunk ingestion ran 30 to 45 minutes behind, so the events arrived outside the alert window. The activity was found by hunting in Splunk on `userIdentity.userName=lab-victim`. Time from first malicious call to triage: about 1 hour 46 minutes.

**Scope and impact.**

- Key: a long-term `AKIA...` key for `lab-victim`, with `AmazonS3ReadOnlyAccess` and `AmazonEC2ReadOnlyAccess`.
- Succeeded: `GetCallerIdentity`, `ListBuckets` (twice), `DescribeInstances`. The attacker learned bucket names and instance IDs and had read access to S3 objects, including the CloudTrail log bucket.
- Attempted and denied: `ListUsers`, `CreateUser` (backdoor), `StopLogging`, `RunInstances`.
- Source: one external IP, user agent `aws-cli/2.x` on Amazon Linux 2023 (a human at a CLI).
- The same IP also showed `lab-splunk-role` activity. Reviewed by user agent: SSM agent and add-on polling, benign.
- Verified: 0 successful `Create*`/`Put*`/`Attach*`/`Run*` calls by `lab-victim`. CloudTrail logging stayed on throughout.

**Root cause.** A long-lived IAM user access key with no rotation was exposed (simulated leak to a public repository).

**Actions taken.**

- **Containment:** deactivated the access key, attached an explicit Deny-all inline policy, and confirmed the key could no longer call `sts:GetCallerIdentity`.
- **Eradication:** confirmed no successful changes or new identities, deleted the key and the user, and removed the attacker CLI profile from the host.
- **Recovery:** confirmed `lab-trail` logging was on and detections and dashboards were healthy.

**Lessons learned / improvements.**

- **Detection gap (timing):** a real-time alert on delayed CloudTrail data never fires. DET-04 was changed to a scheduled search every 15 minutes using `_index_earliest=-15m`, and the S3 input's polling interval was reduced to 300 seconds.
- **Detection gap (logic):** `RunInstances` returned `InvalidAMIID.NotFound`, not AccessDenied, so DET-04 didn't count it. Add failed `RunInstances` calls from user keys as their own signal.
- **Prevention:** no long-lived IAM user keys. Use roles and IAM Identity Center, alert on keys older than 90 days, and enable secret scanning on code repositories.
- **New detection idea:** alert when an `AKIA` key is used from a new source IP, and on `GetCallerIdentity` followed by `List*`/`Describe*` calls within 5 minutes (a recon pattern).

