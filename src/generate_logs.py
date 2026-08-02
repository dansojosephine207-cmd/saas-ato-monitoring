"""
generate_logs.py
Generates ~30 days of synthetic Microsoft 365 style sign-in and audit logs
for a fake company, with 5 account-takeover attack scenarios planted inside.

Output: logs/signin_logs.json  (sign-in events)
        logs/audit_logs.json   (mailbox/audit events)
"""

import json
import random
import uuid
import os
from datetime import datetime, timedelta

random.seed(42)

OUT_DIR = "logs"
DAYS = 30
END = datetime(2026, 7, 23, 23, 59, 59)
START = END - timedelta(days=DAYS)

# ---------------------------------------------------------------- users
FIRST = ["emma", "liam", "sofia", "noah", "mila", "lucas", "julia", "finn",
         "sara", "daan", "lena", "milan", "eva", "sem", "nora", "thijs",
         "anna", "ruben", "isa", "bram", "tess", "jens", "lotte", "koen",
         "fleur", "timo", "roos", "niels", "yara", "sven", "amber", "joost",
         "elin", "max", "vera", "stijn", "ines", "bas", "mare", "gijs",
         "noa", "teun", "suze", "wout", "féline", "cas", "puck", "mees",
         "linde", "jort"]
DOMAIN = "contoso-nl.com"
USERS = [f"{n}@{DOMAIN}" for n in FIRST]

# home geography per user: (city, country, base_ip_prefix, lat, lon)
HOME_LOCS = [
    ("Amsterdam", "NL", "84.86.", 52.37, 4.90),
    ("Rotterdam", "NL", "84.87.", 51.92, 4.48),
    ("Utrecht", "NL", "84.88.", 52.09, 5.12),
    ("Eindhoven", "NL", "84.89.", 51.44, 5.47),
    ("The Hague", "NL", "84.90.", 52.08, 4.30),
]
USER_HOME = {u: random.choice(HOME_LOCS) for u in USERS}

BROWSERS = ["Chrome 126 Windows", "Edge 126 Windows", "Chrome 126 macOS",
            "Safari 17 macOS", "Outlook Mobile iOS", "Outlook Mobile Android"]
USER_AGENTS = {u: random.sample(BROWSERS, k=2) for u in USERS}

APPS = ["Exchange Online", "SharePoint Online", "Microsoft Teams", "Azure Portal"]

def ip_for(user):
    city, country, prefix, lat, lon = USER_HOME[user]
    return prefix + f"{random.randint(1,254)}.{random.randint(1,254)}", city, country, lat, lon

def event(ts, user, ip, city, country, lat, lon, ua, app, status,
          mfa="none", failure_reason=None):
    return {
        "id": str(uuid.uuid4()),
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "user": user,
        "ip": ip,
        "city": city,
        "country": country,
        "lat": lat,
        "lon": lon,
        "user_agent": ua,
        "app": app,
        "status": status,               # success | failure
        "mfa_result": mfa,              # none | prompt_approved | prompt_denied
        "failure_reason": failure_reason,
    }

signins = []
audits = []

# ---------------------------------------------------------------- benign traffic
for day in range(DAYS):
    date = START + timedelta(days=day)
    weekday = date.weekday() < 5
    for user in USERS:
        n = random.randint(3, 8) if weekday else random.randint(0, 2)
        for _ in range(n):
            ts = date.replace(hour=random.randint(7, 19),
                              minute=random.randint(0, 59),
                              second=random.randint(0, 59))
            ip, city, country, lat, lon = ip_for(user)
            ua = random.choice(USER_AGENTS[user])
            # occasional benign failure (typo'd password)
            if random.random() < 0.03:
                signins.append(event(ts, user, ip, city, country, lat, lon, ua,
                                     random.choice(APPS), "failure",
                                     failure_reason="invalid_password"))
            else:
                mfa = "prompt_approved" if random.random() < 0.3 else "none"
                signins.append(event(ts, user, ip, city, country, lat, lon, ua,
                                     random.choice(APPS), "success", mfa))

# benign audit noise
for _ in range(120):
    user = random.choice(USERS)
    ts = START + timedelta(seconds=random.randint(0, DAYS * 86400))
    audits.append({
        "id": str(uuid.uuid4()),
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "user": user,
        "operation": random.choice(["FileAccessed", "SendMessage", "FileModified"]),
        "detail": "routine activity",
        "ip": ip_for(user)[0],
    })

# ================================================================ ATTACKS

# --- Scenario 1: password spray against many users, one success (victim: sara)
spray_ip = "185.220.101.45"   # known-bad looking IP, NL exit but foreign ASN
spray_day = START + timedelta(days=12)
for i, user in enumerate(random.sample(USERS, 30)):
    ts = spray_day.replace(hour=3, minute=(i * 2) % 60, second=random.randint(0, 59))
    signins.append(event(ts, user, spray_ip, "Frankfurt", "DE", 50.11, 8.68,
                         "Python-requests/2.31", "Exchange Online", "failure",
                         failure_reason="invalid_password"))
# the success
spray_victim = f"sara@{DOMAIN}"
ts = spray_day.replace(hour=4, minute=12)
signins.append(event(ts, spray_victim, spray_ip, "Frankfurt", "DE", 50.11, 8.68,
                     "Python-requests/2.31", "Exchange Online", "success"))

# --- Scenario 2: impossible travel (victim: liam)
it_victim = f"liam@{DOMAIN}"
it_day = START + timedelta(days=18)
ip, city, country, lat, lon = ip_for(it_victim)
signins.append(event(it_day.replace(hour=9, minute=5), it_victim, ip, city, country,
                     lat, lon, USER_AGENTS[it_victim][0], "Exchange Online", "success"))
signins.append(event(it_day.replace(hour=10, minute=40), it_victim, "103.87.44.9",
                     "Singapore", "SG", 1.35, 103.82, "Chrome 125 Linux",
                     "Exchange Online", "success"))

# --- Scenario 3: MFA fatigue (victim: emma)
mf_victim = f"emma@{DOMAIN}"
mf_day = START + timedelta(days=22)
for i in range(9):
    ts = mf_day.replace(hour=22, minute=10 + i * 2)
    signins.append(event(ts, mf_victim, "45.155.204.30", "Moscow", "RU",
                         55.75, 37.62, "Chrome 124 Windows", "Azure Portal",
                         "failure", mfa="prompt_denied",
                         failure_reason="mfa_denied"))
# user gives in
signins.append(event(mf_day.replace(hour=22, minute=31), mf_victim, "45.155.204.30",
                     "Moscow", "RU", 55.75, 37.62, "Chrome 124 Windows",
                     "Azure Portal", "success", mfa="prompt_approved"))

# --- Scenario 4: new country + new device (victim: noah)
nc_victim = f"noah@{DOMAIN}"
nc_day = START + timedelta(days=25)
signins.append(event(nc_day.replace(hour=2, minute=47), nc_victim, "196.204.10.77",
                     "Lagos", "NG", 6.52, 3.37, "Firefox 118 Linux",
                     "SharePoint Online", "success"))

# --- Scenario 5: post-compromise inbox rule (victim: sara, after the spray)
audits.append({
    "id": str(uuid.uuid4()),
    "timestamp": spray_day.replace(hour=4, minute=19).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "user": spray_victim,
    "operation": "New-InboxRule",
    "detail": "forward all mail to ext-archive@mail-relay-cdn.net; delete after forward",
    "ip": spray_ip,
})
audits.append({
    "id": str(uuid.uuid4()),
    "timestamp": spray_day.replace(hour=4, minute=24).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "user": spray_victim,
    "operation": "Set-Mailbox",
    "detail": "ForwardingSmtpAddress set to ext-archive@mail-relay-cdn.net",
    "ip": spray_ip,
})

# ---------------------------------------------------------------- write
signins.sort(key=lambda e: e["timestamp"])
audits.sort(key=lambda e: e["timestamp"])
os.makedirs(OUT_DIR, exist_ok=True)
with open(f"{OUT_DIR}/signin_logs.json", "w") as f:
    json.dump(signins, f, indent=1)
with open(f"{OUT_DIR}/audit_logs.json", "w") as f:
    json.dump(audits, f, indent=1)

print(f"wrote {len(signins)} sign-in events and {len(audits)} audit events "
      f"covering {DAYS} days for {len(USERS)} users")
