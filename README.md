# Monitoring SaaS Application Access Logs for Account Takeover Indicators

**Blue Team project · CY376: Network Monitoring, Security and Auditing**
University of Mines and Technology, Department of Computer Science and Engineering

**Danso Adobea Josephine** · Index number FCM.41.018.120.23

---

## Summary

Account takeover is the compromise of a legitimate user account by an adversary who signs in with valid credentials. No malicious code runs, so endpoint protection and antivirus see nothing. The only reliable evidence is in the application's own access logs.

This project builds a detection capability for account takeover in a SaaS environment, using Microsoft 365 as the reference platform. It has three stages:

1. A Python generator produces a labelled dataset of 6,494 sign-in events and 122 audit events, covering 30 days for 50 users, with five attack scenarios embedded in realistic benign traffic.
2. A Python detection engine implements five detection rules with per-account alert correlation.
3. The same five rules are reimplemented as SPL queries in Splunk Enterprise and presented through a seven-panel monitoring dashboard.

**Result:** all five embedded attacks detected by both implementations, no false positives against the benign baseline.

---

## Detections

| ID | Detection | MITRE ATT&CK | Threshold |
|----|-----------|--------------|-----------|
| D1 | Password spray | T1110.003 | One source IP failing against ≥10 distinct accounts within 60 minutes |
| D2 | Impossible travel | T1078 | Implied velocity >900 km/h over a separation >500 km |
| D3 | MFA fatigue | T1621 | ≥5 denied push prompts within 30 minutes |
| D4 | New country and device | T1078 | Successful sign-in where both country and user agent are absent from a 20-day per-user baseline |
| D5 | Suspicious mailbox rule | T1114.003 | `New-InboxRule` or `Set-Mailbox` containing forward, delete, or redirect |

D5 escalates to critical when the affected account already carries an active alert from D1–D4. That correlation is what reconstructs the attack against `sara@contoso-nl.com` as a complete kill chain: spray at 03:00, successful login at 04:12, forwarding rule at 04:19, mailbox forwarding at 04:24.

---

## Tools

- **Python 3** (standard library only, no third-party dependencies) — log generation, detection engine, format conversion
- **Splunk Enterprise** (free licence, local install) — indexing, SPL detections, dashboard
- **Windows 11** host, Splunk accessed via Splunk Web at `127.0.0.1:8000`

---

## How to run

### 1. Generate the dataset

```bash
python src/generate_logs.py
```

Writes `logs/signin_logs.json` (6,494 events) and `logs/audit_logs.json` (122 events). The generator is seeded, so the dataset is reproducible byte for byte.

### 2. Run the Python detection engine

```bash
python src/detect.py
```

Prints the alert table and writes `alerts.json` with full evidence per alert. Expected output: 8 alerts covering all five embedded attacks.

### 3. Prepare the logs for Splunk

```bash
python scripts/convert_for_splunk.py
```

Rewrites the JSON arrays as newline-delimited JSON in `splunk/`, one event per line.

### 4. Load into Splunk and run the detections

Full procedure and all five SPL queries are in [`configs/splunk_detections.txt`](configs/splunk_detections.txt). In brief:

1. Create an index named `ato`
2. Upload `splunk/signin_logs.ndjson` with sourcetype `saas_signin`, and `splunk/audit_logs.ndjson` with sourcetype `saas_audit`, both into the `ato` index
3. Set the time range to **All time** — the events are dated June–July 2026, so relative ranges return nothing
4. Run each query and save it as a dashboard panel

Verify ingestion with:

```
index=ato | stats count by sourcetype
```

Expected: `saas_signin` 6,494 and `saas_audit` 122.

---

## Repository layout

```
src/          generate_logs.py, detect.py
scripts/      convert_for_splunk.py
configs/      splunk_detections.txt (Splunk setup procedure + all SPL queries)
docs/         ATO_report.pdf, ATO_presentation.pdf
evidence/     screenshots of every detection result and the dashboard
```

---

## Evidence

| Screenshot | Shows |
|---|---|
| [`ingestion_verified.png`](evidence/ingestion_verified.png) | 6,616 events indexed under both sourcetypes |
| [`d1_password_spray.png`](evidence/d1_password_spray.png) | One IP failing against 30 accounts in one hour |
| [`d1_compromised_login.png`](evidence/d1_compromised_login.png) | The successful login 72 minutes later |
| [`d2_impossible_travel.png`](evidence/d2_impossible_travel.png) | Amsterdam → Singapore, 10,492 km, implied 6,627 km/h |
| [`d3_mfa_fatigue.png`](evidence/d3_mfa_fatigue.png) | Nine denied MFA prompts in one 30-minute window |
| [`d4_new_country_device.png`](evidence/d4_new_country_device.png) | Two sign-ins outside every per-user baseline |
| [`d5_mailbox_rules.png`](evidence/d5_mailbox_rules.png) | Two forwarding mechanisms on the compromised mailbox |
| [`dashboard_upper.png`](evidence/dashboard_upper.png) · [`dashboard_lower.png`](evidence/dashboard_lower.png) | The full monitoring dashboard |
| [`lab_architecture.png`](evidence/lab_architecture.png) | Pipeline architecture diagram |

---

## Data and ethics

All data in this repository is **synthetic**. No live tenant was accessed, no real user was observed, and no credential belonging to any person or organisation was used or attempted. The IP addresses appearing in the dataset, including those used for the simulated attacks, were chosen to be representative in form only; they were never contacted.

---

## Development notes

The Python detection engine was built first, to work through the detection logic from first principles — sliding windows, the haversine calculation, and per-user baselines all had to be written explicitly. The Splunk implementation came second, after concluding that a standalone script demonstrates the logic but not the operational context: no indexed search, no dashboard, none of the environment a security analyst actually works in. Both are kept in the repository because they answer different questions.

The code here is original. No external script, template, or repository was used as a basis for the generator, the detection engine, or the Splunk searches.
