import json
import re
import time
import math
import csv
from pathlib import Path
from urllib.request import Request, urlopen
from collections import defaultdict
from statistics import mean

home = Path.home()
token = (home / ".config/zabbix-ai/zabbix-api.token").read_text().strip()
from zabbix_data import ROLE_BY_ID as hosts
if not hosts:
    raise SystemExit("Missing site bindings")

def api(method, params):
    req = Request(
        "http://127.0.0.1/zabbix/api_jsonrpc.php",
        data=json.dumps({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1
        }).encode(),
        headers={
            "Content-Type": "application/json-rpc",
            "Authorization": f"Bearer {token}"
        }
    )
    with urlopen(req, timeout=30) as r:
        data = json.load(r)
    if "error" in data:
        raise RuntimeError(data["error"])
    return data["result"]

items = api("item.get", {
    "hostids": list(hosts),
    "webitems": True,
    "output": [
        "itemid", "hostid", "key_", "name",
        "params", "value_type", "units", "state", "status"
    ]
})

lookup = {(i["hostid"], i["key_"]): i for i in items}
forecasts = [
    i for i in items
    if i["key_"].startswith("lab.forecast.")
    and i["status"] == "0"
]

pairs = []
for f in forecasts:
    m = re.fullmatch(
        r'forecast\(//(.+),\s*\d+m,\s*(\d+)m,\s*"linear",\s*"value"\)',
        f["params"].strip()
    )
    if not m:
        print("FORMULA CHECK:", f["key_"])
        continue
    source = lookup.get((f["hostid"], m.group(1)))
    if source is None:
        print("SOURCE NOT FOUND:", f["key_"])
        continue
    pairs.append((f, source, int(m.group(2)) * 60))

now = int(time.time())
needed = {}
for f, s, h in pairs:
    needed[f["itemid"]] = f
    needed[s["itemid"]] = s

hist = defaultdict(list)

for vt in (0, 3):
    ids = [
        i["itemid"] for i in needed.values()
        if int(i["value_type"]) == vt
    ]
    if ids:
        rows = api("history.get", {
            "history": vt,
            "itemids": ids,
            "time_from": now - 3600,
            "time_till": now,
            "output": ["itemid", "clock", "value"]
        })
        for row in rows:
            hist[row["itemid"]].append(
                (int(row["clock"]), float(row["value"]))
            )

results = []
for f, s, horizon in pairs:
    errors = []
    invalid = 0
    pending = 0
    unmatched = 0
    actual = hist[s["itemid"]]

    for t, value in hist[f["itemid"]]:
        if not math.isfinite(value) or value < 0 or (
            f["units"] == "%" and value > 100
        ):
            invalid += 1
            continue

        target = t + horizon
        if target > now:
            pending += 1
            continue

        if not actual:
            unmatched += 1
            continue

        at, measured = min(actual, key=lambda x: abs(x[0] - target))
        if abs(at - target) > 90:
            unmatched += 1
            continue

        errors.append(abs(value - measured))

    results.append({
        "host": hosts[f["hostid"]],
        "key": f["key_"],
        "horizon_seconds": horizon,
        "unit": f["units"],
        "matched": len(errors),
        "invalid": invalid,
        "pending": pending,
        "unmatched": unmatched,
        "MAE": round(mean(errors), 6) if errors else ""
    })

out = home / "zabbix-ai-lab/forecast-evaluation.csv"
with out.open("w", newline="", encoding="utf-8") as file:
    fields = [
        "host", "key", "horizon_seconds", "unit",
        "matched", "invalid", "pending", "unmatched", "MAE"
    ]
    writer = csv.DictWriter(file, fieldnames=fields)
    writer.writeheader()
    writer.writerows(results)

print("\n=== FORECAST EVALUATION ===")
print("Forecast items:", len(forecasts))
print("Mapped sources:", len(pairs))

for name in hosts.values():
    group = [r for r in results if r["host"] == name]
    print("\n" + name)
    print("  Items:", len(group))
    print("  Evaluated:", sum(r["matched"] > 0 for r in group))
    print("  Matched samples:", sum(r["matched"] for r in group))
    print("  Invalid samples:", sum(r["invalid"] for r in group))

print("\nReport:", out)
print("=== CHECK COMPLETED ===")
