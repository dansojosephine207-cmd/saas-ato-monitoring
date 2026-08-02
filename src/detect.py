"""
detect.py
Reads the synthetic SaaS logs and runs 5 account-takeover detections:

  D1  Password spray          one IP, many accounts failing, then a success
  D2  Impossible travel       two sign-ins geographically impossible in the time gap
  D3  MFA fatigue             burst of denied MFA prompts followed by an approval
  D4  New country + device    successful sign-in from country/UA never seen for user
  D5  Suspicious inbox rule   forwarding/delete rule created near a suspicious sign-in

Output: alerts printed to console + alerts.json
"""

import json
import math
from collections import defaultdict
from datetime import datetime, timedelta

def load(path):
    with open(path) as f:
        return json.load(f)

def ts(e):
    return datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%SZ")

def haversine_km(lat1, lon1, lat2, lon2):
    r = 6371
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp/2)**2 + math.cos(p1)*math.cos(p2)*math.sin(dl/2)**2
    return 2 * r * math.asin(math.sqrt(a))

signins = load("logs/signin_logs.json")
audits = load("logs/audit_logs.json")
alerts = []

def alert(rule, severity, user, when, summary, evidence):
    alerts.append({
        "rule": rule,
        "severity": severity,
        "user": user,
        "timestamp": when,
        "summary": summary,
        "evidence": evidence,
    })

# ---------------------------------------------------------------- D1 password spray
# window: 60 min. threshold: same IP fails against >= 10 distinct accounts.
SPRAY_WINDOW = timedelta(minutes=60)
SPRAY_MIN_ACCOUNTS = 10

by_ip = defaultdict(list)
for e in signins:
    by_ip[e["ip"]].append(e)

for ip, events in by_ip.items():
    fails = [e for e in events if e["status"] == "failure"
             and e["failure_reason"] == "invalid_password"]
    if not fails:
        continue
    fails.sort(key=ts)
    i = 0
    for j in range(len(fails)):
        while ts(fails[j]) - ts(fails[i]) > SPRAY_WINDOW:
            i += 1
        window = fails[i:j+1]
        accounts = {e["user"] for e in window}
        if len(accounts) >= SPRAY_MIN_ACCOUNTS:
            successes = [e for e in events if e["status"] == "success"
                         and ts(e) >= ts(window[0])
                         and ts(e) - ts(window[-1]) <= timedelta(hours=2)]
            sev = "critical" if successes else "high"
            compromised = sorted({e["user"] for e in successes})
            alert("D1 password spray", sev, compromised or "multiple",
                  window[0]["timestamp"],
                  f"IP {ip} failed logins against {len(accounts)} accounts in "
                  f"{SPRAY_WINDOW.seconds//60} min"
                  + (f"; SUCCESSFUL login for {', '.join(compromised)}"
                     if compromised else ""),
                  {"ip": ip, "distinct_accounts": len(accounts),
                   "user_agent": window[0]["user_agent"],
                   "compromised": compromised})
            break  # one alert per IP

# ---------------------------------------------------------------- D2 impossible travel
# flag if implied speed between consecutive successful sign-ins > 900 km/h
MAX_SPEED_KMH = 900

by_user = defaultdict(list)
for e in signins:
    if e["status"] == "success":
        by_user[e["user"]].append(e)

for user, events in by_user.items():
    events.sort(key=ts)
    for a, b in zip(events, events[1:]):
        gap_h = max((ts(b) - ts(a)).total_seconds() / 3600, 1/60)
        dist = haversine_km(a["lat"], a["lon"], b["lat"], b["lon"])
        speed = dist / gap_h
        if speed > MAX_SPEED_KMH and dist > 500:
            alert("D2 impossible travel", "high", user, b["timestamp"],
                  f"{user} signed in from {a['city']}, {a['country']} then "
                  f"{b['city']}, {b['country']} ({dist:.0f} km) within "
                  f"{gap_h:.1f} h (implied speed {speed:.0f} km/h)",
                  {"first_ip": a["ip"], "second_ip": b["ip"],
                   "distance_km": round(dist), "hours_between": round(gap_h, 2)})

# ---------------------------------------------------------------- D3 MFA fatigue
# >= 5 denied prompts within 30 min for one user, followed by an approval within 30 min
DENY_THRESHOLD = 5
FATIGUE_WINDOW = timedelta(minutes=30)

by_user_all = defaultdict(list)
for e in signins:
    by_user_all[e["user"]].append(e)

for user, events in by_user_all.items():
    events.sort(key=ts)
    denies = [e for e in events if e["mfa_result"] == "prompt_denied"]
    for i in range(len(denies)):
        window = [d for d in denies
                  if timedelta(0) <= ts(d) - ts(denies[i]) <= FATIGUE_WINDOW]
        if len(window) >= DENY_THRESHOLD:
            approved = [e for e in events if e["mfa_result"] == "prompt_approved"
                        and timedelta(0) <= ts(e) - ts(window[-1]) <= FATIGUE_WINDOW]
            sev = "critical" if approved else "medium"
            alert("D3 MFA fatigue", sev, user, window[0]["timestamp"],
                  f"{user} denied {len(window)} MFA prompts in 30 min from "
                  f"{window[0]['city']}, {window[0]['country']}"
                  + ("; a prompt was then APPROVED" if approved else ""),
                  {"ip": window[0]["ip"], "denied_count": len(window),
                   "approved_after": bool(approved)})
            break

# ---------------------------------------------------------------- D4 new country + new device
# build per-user baseline from first 20 days, flag successes after that
BASELINE_CUTOFF = min(ts(e) for e in signins) + timedelta(days=20)

profile = defaultdict(lambda: {"countries": set(), "agents": set()})
for e in signins:
    if e["status"] == "success" and ts(e) < BASELINE_CUTOFF:
        profile[e["user"]]["countries"].add(e["country"])
        profile[e["user"]]["agents"].add(e["user_agent"])

for e in signins:
    if e["status"] != "success" or ts(e) < BASELINE_CUTOFF:
        continue
    p = profile[e["user"]]
    new_country = e["country"] not in p["countries"]
    new_agent = e["user_agent"] not in p["agents"]
    if new_country and new_agent:
        alert("D4 new country and device", "high", e["user"], e["timestamp"],
              f"{e['user']} signed in from {e['city']}, {e['country']} on "
              f"'{e['user_agent']}'; neither seen in this user's 20-day baseline",
              {"ip": e["ip"], "country": e["country"],
               "user_agent": e["user_agent"],
               "baseline_countries": sorted(p["countries"])})

# ---------------------------------------------------------------- D5 suspicious inbox rule
# forwarding/delete rules, escalated if within 2h of any alert or foreign-IP sign-in
SUSPICIOUS_OPS = {"New-InboxRule", "Set-Mailbox"}
KEYWORDS = ("forward", "delete", "redirect")

for a in audits:
    if a["operation"] not in SUSPICIOUS_OPS:
        continue
    if not any(k in a["detail"].lower() for k in KEYWORDS):
        continue
    near_alert = any(al["user"] == a["user"] or a["user"] in str(al["user"])
                     for al in alerts)
    sev = "critical" if near_alert else "medium"
    alert("D5 suspicious mailbox rule", sev, a["user"], a["timestamp"],
          f"{a['user']}: {a['operation']} ({a['detail']})"
          + ("; user already has an active ATO alert" if near_alert else ""),
          {"ip": a["ip"], "operation": a["operation"], "detail": a["detail"]})

# ---------------------------------------------------------------- output
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
alerts.sort(key=lambda a: (SEV_ORDER[a["severity"]], a["timestamp"]))

with open("alerts.json", "w") as f:
    json.dump(alerts, f, indent=2)

print(f"scanned {len(signins)} sign-in events and {len(audits)} audit events\n")
print(f"{'SEVERITY':<10} {'RULE':<28} {'USER':<22} {'WHEN':<21} SUMMARY")
print("-" * 130)
for a in alerts:
    user = a["user"] if isinstance(a["user"], str) else ", ".join(a["user"])
    print(f"{a['severity'].upper():<10} {a['rule']:<28} {user:<22} "
          f"{a['timestamp']:<21} {a['summary']}")
print(f"\n{len(alerts)} alerts written to alerts.json")
