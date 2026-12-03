# Threat-Hunting Casebook: Real Traffic From This Lab

Every public IP on the internet gets scanned within hours. These are real patterns that showed up in this lab's logs, with what they mean and how to close them out. IPs are replaced with example values.

## Case 1: The masscan-style UPnP sweep

- **What the flow logs showed:** one source hitting two of my public IPs (the Splunk server and an ALB interface) roughly **once an hour**, on a new port each time: 8010 (alternate web), 1900 (UPnP/SSDP) and 5431 (UPnP, used by routers and IoT gear). One packet, 52 bytes, REJECT, every time.
- **The fingerprint:** the **source port never changed** (61234). A fixed source port is a hallmark of mass-scanning tools like masscan and ZMap.
- **Where it came from:** a cloud provider's address range. Someone was renting a server to scan.
- **Verdict:** internet background noise, hunting for exposed routers and IoT devices. All blocked.
- **How to close it:** confirm it never got an ACCEPT (`action=ACCEPT` returns 0), check the IP on AbuseIPDB or VirusTotal, and note it in your log.

## Case 2: The low-and-slow port sweep

- **What I saw:** 178 rejected connections from one source against an ALB interface, walking through about 30 ports in the 6000s over **9 hours**.
- **Interesting ports:** 6379 (Redis), 6443 (Kubernetes API), 6666/6667 (IRC, used by old botnets).
- **Why it matters:** spreading attempts over hours keeps a scanner under short-window thresholds. A "20 ports in 10 minutes" rule never fired.
- **Response:** the 24-hour DET-05 (see `detections/detections.md`).

## Case 3: The web-shell hunter

- **What the ALB logs showed:** bursts of requests, several per second, for `/dd.php`, `/xox.php`, `/pri.php`, `/ho.php`, `/wsa.php`, `/03.php` and similar files.
- **What it means:** those are common **web shell** names, backdoors attackers leave on servers they've already compromised. The bot wasn't trying to break in. It was checking whether someone else already had, so it could take over for free.
- **Why the responses were 503:** the web servers were stopped. Target processing time `-1` and target status `-` prove the requests never reached a server.

## Case 4: WordPress, config files and AI agents

- **What the 404s showed:** probes for WordPress plugins with known vulnerabilities, `/config.json` and `/.env` (credential files), and `/mcp`, `/api/mcp` and `/sse`, which are endpoints for the Model Context Protocol that AI agents use to reach tools.
- **Takeaway:** attackers update their wordlists fast. Exposed AI-agent endpoints are now on the list alongside the old classics.
- **Response:** DET-07 alerts if any of those paths ever returns a 200.

## Case 5: The 4 a.m. access denied

- **What I saw:** an access-denied event in the middle of the night.
- **What it was:** AWS's Resource Explorer service role indexing the account in the background, from an `*.amazonaws.com` source, making a read-only call to a service the account doesn't use.
- **Verdict:** benign. **Tuning:** exclude AWS service principals from access-denied detections.

## Case 6: My own dashboard caught me

- **What I saw:** every row in "high-risk changes" (security group, bucket policy and role policy changes) was made by **root**.
- **What it was:** me, doing setup work in a root session I'd left open.
- **Lesson:** least privilege drifts. Your own detections will catch you, which is the point.

## Why can't cloud providers just stop the scanners?

Scanning by itself isn't illegal. Researchers, search engines for internet-connected devices, and companies checking their own exposure scan all day. Bad actors spin up servers with stolen cards or free trials, scan for a few hours and disappear before an abuse report is processed. And at cloud scale, one request for a PHP file looks like ordinary web traffic. What does help is reporting: submit abusive IPs to AbuseIPDB (which many firewalls pull from) or to the provider's abuse contact.

