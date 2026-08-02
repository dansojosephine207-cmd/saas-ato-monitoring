"""
convert_for_splunk.py
Converts the generated JSON arrays into newline-delimited JSON (NDJSON),
which Splunk ingests as one event per line.

Run AFTER generate_logs.py, in the same folder:
    python convert_for_splunk.py

Output: splunk/signin_logs.ndjson
        splunk/audit_logs.ndjson
"""

import json
import os

os.makedirs("splunk", exist_ok=True)

for name in ("signin_logs", "audit_logs"):
    with open(f"logs/{name}.json") as f:
        events = json.load(f)
    with open(f"splunk/{name}.ndjson", "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    print(f"splunk/{name}.ndjson: {len(events)} events")
