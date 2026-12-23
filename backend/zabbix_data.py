import json
import math
import time
from pathlib import Path
from urllib.request import Request, urlopen
from datetime import datetime

BASE = Path(__file__).resolve().parent
API_URL = "http://127.0.0.1/zabbix/api_jsonrpc.php"
TOKEN_FILE = Path.home() / ".config/zabbix-ai/zabbix-api.token"

from site_config import load, map_roles
ROLE_BY_ID, MEDIA_LABELS = load()
HOST_IDS = list(ROLE_BY_ID)

ALLOWED_METHODS = {
    "host.get", "hostgroup.get", "item.get",
    "history.get", "trend.get", "trigger.get",
    "problem.get", "event.get", "alert.get"
}

def api(method, params):
    if method not in ALLOWED_METHODS:
        raise ValueError("API method not allowed")

    token = TOKEN_FILE.read_text().strip()

    request = Request(
        API_URL,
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

    with urlopen(request, timeout=30) as response:
        result = json.load(response)

    if "error" in result:
        raise RuntimeError(f"{method}: {result['error']}")

    return map_roles(method, result["result"], ROLE_BY_ID)


def normalize_item(item, now):
    raw = item.pop("lastvalue", None)
    clock = int(item.get("lastclock") or 0)
    key = item["key_"]
    numeric = item["value_type"] in ("0", "3")

    item["sample_age_seconds"] = max(0, now - clock) if clock else None
    item["raw_numeric_value"] = raw if numeric and clock else None
    item["numeric_value"] = None

    if item["status"] != "0":
        quality = "disabled"
    elif item["state"] != "0":
        quality = "unsupported"
    elif not clock:
        quality = "no_data"
    elif not numeric:
        quality = "non_numeric"
    else:
        try:
            value = float(raw)

            if not math.isfinite(value):
                quality = "invalid"

            elif key.startswith("lab.forecast.") and (
                value < 0 or (item["units"] == "%" and value > 100)
            ):
                quality = "invalid_forecast"

            elif key.startswith("lab.timeleft.") and value < 0:
                quality = "prediction_error"

            elif key.startswith("lab.timeleft.") and value >= 86401:
                quality = "beyond_window_or_no_crossing"

            else:
                quality = "valid"
                item["numeric_value"] = (
                    int(raw) if item["value_type"] == "3" else value
                )

        except (ValueError, TypeError, OverflowError):
            quality = "invalid"

    item["quality"] = quality
    return item


def collect_snapshot():
    if len(HOST_IDS) != 4:
        raise RuntimeError("Run deploy/bootstrap.py via the new installation procedure")
    hosts = api("host.get", {
        "hostids": HOST_IDS,
        "output": ["hostid", "host", "name", "status"],
        "selectInterfaces": ["type", "available"],
        "sortfield": "name"
    })

    if {h["hostid"] for h in hosts} != set(HOST_IDS):
        raise RuntimeError("Some expected hosts are missing")

    items = api("item.get", {
        "hostids": HOST_IDS,
        "webitems": True,
        "output": [
            "itemid", "hostid", "name", "key_",
            "value_type", "units", "status",
            "state", "lastclock", "lastvalue"
        ],
        "selectTags": "extend"
    })

    problems = api("problem.get", {
        "hostids": HOST_IDS,
        "recent": False,
        "output": [
            "eventid", "objectid", "clock",
            "name", "severity", "suppressed"
        ],
        "selectTags": "extend"
    })

    now = int(time.time())

    events = api("event.get", {
        "hostids": HOST_IDS,
        "source": 0,
        "object": 0,
        "value": 1,
        "time_from": now - 86400,
        "time_till": now,
        "output": [
            "eventid", "objectid", "clock",
            "name", "severity", "r_eventid"
        ],
        "selectHosts": ["hostid", "name"],
        "selectTags": "extend",
        "sortfield": ["clock", "eventid"],
        "sortorder": "DESC",
        "limit": 200
    })


    ids = list({p["objectid"] for p in problems})

    known = set()
    monitored = set()
    trigger_hosts = {}

    if ids:
        known_triggers = api("trigger.get", {
            "triggerids": ids,
            "output": ["triggerid"],
            "selectHosts": ["hostid", "host", "name"],
        })
        known = {t["triggerid"] for t in known_triggers}
        for t in known_triggers:
            if t.get("hosts"):
                trigger_hosts[t["triggerid"]] = t["hosts"]

        monitored = {t["triggerid"] for t in api("trigger.get", {
            "triggerids": ids,
            "monitored": True,
            "output": ["triggerid"]
        })}

    # Fallback host lookup via event.get ONLY for problems whose trigger had no hosts
    missing_host_eids = [
        p["eventid"] for p in problems
        if p.get("eventid") and p.get("objectid") not in trigger_hosts
    ]
    event_hosts = {}
    if missing_host_eids:
        try:
            for ev in api("event.get", {
                "eventids": missing_host_eids,
                "output": ["eventid"],
                "selectHosts": ["hostid", "host", "name"],
            }):
                if ev.get("hosts"):
                    event_hosts[ev["eventid"]] = ev["hosts"]
        except Exception:
            pass

    for p in problems:
        hs = trigger_hosts.get(p["objectid"]) or event_hosts.get(p.get("eventid"))
        if hs:
            p["hosts"] = hs

    # Batch-fetch recovery timestamps for closed recent_events in 1 single API call
    r_ids = list({
        str(e["r_eventid"]) for e in events
        if e.get("r_eventid") and str(e["r_eventid"]) != "0"
    })
    if r_ids:
        try:
            rec_clocks = {
                str(ev["eventid"]): int(ev["clock"])
                for ev in api("event.get", {
                    "eventids": r_ids,
                    "output": ["eventid", "clock"],
                })
                if ev.get("eventid") and ev.get("clock")
            }
            for e in events:
                rid = str(e.get("r_eventid") or "0")
                if rid in rec_clocks:
                    rc = rec_clocks[rid]
                    e["recovery_clock"] = rc
                    try:
                        e["duration_seconds"] = max(0, rc - int(e["clock"]))
                    except Exception:
                        pass
        except Exception:
            pass

    active_problems = [
        p for p in problems if p["objectid"] in monitored
    ]
    unmonitored_problems = [
        p for p in problems
        if p["objectid"] in known and p["objectid"] not in monitored
    ]
    unverified_problems = [
        p for p in problems if p["objectid"] not in known
    ]

    items = [normalize_item(i, now) for i in items]


    return {
        "collected_at": datetime.fromtimestamp(now).astimezone().isoformat(),
        "hosts": hosts,
        "items": items,
        "active_problems": active_problems,
        "unmonitored_problems": unmonitored_problems,
        "unverified_problems": unverified_problems,
        "recent_events": events,
        "event_window_hours": 24,
        "event_limit": 200,
        "event_limit_reached": len(events) >= 200
    }


if __name__ == "__main__":
    snapshot = collect_snapshot()

    output = BASE / "system-snapshot.json"
    output.write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False, allow_nan=False),
        encoding="utf-8"
    )
    output.chmod(0o600)

    print("\n=== ZABBIX DATA COLLECTION ===")
    print("Hosts:", len(snapshot["hosts"]))

    for host in snapshot["hosts"]:
        rows = [
            i for i in snapshot["items"]
            if i["hostid"] == host["hostid"]
        ]

        print("\n" + host["name"])
        print("  Total items:", len(rows))
        print("  Valid numeric:", sum(i["quality"] == "valid" for i in rows))
        print("  Unsupported:", sum(i["quality"] == "unsupported" for i in rows))
        print("  Forecast:", sum(i["key_"].startswith("lab.forecast.") for i in rows))
        print("  Timeleft:", sum(i["key_"].startswith("lab.timeleft.") for i in rows))
        print("  Risk:", sum(i["key_"].startswith("lab.risk.") for i in rows))

    print("\nTotal items:", len(snapshot["items"]))
    print("Active problems:", len(snapshot["active_problems"]))
    print("Recent problem events:", len(snapshot["recent_events"]))
    print("Snapshot saved:", output)
    print("=== CHECK COMPLETED ===")
