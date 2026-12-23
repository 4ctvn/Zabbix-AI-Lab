#!/usr/bin/env python3
"""Hardened fixed-command root wrapper for WEB-SRV (192.168.120.10).

Enforces immutable whitelist and authorized TEST subnet inside root boundary.
Never executes arbitrary commands or touches pre-existing firewall tables.
"""
from datetime import datetime
import ipaddress
import json
import re
import subprocess
import sys
import time
from urllib.request import urlopen

ACTION_RE = re.compile(r"^[A-Z0-9_-]{4,40}$")
WHITELIST = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("192.168.110.0/24"),
    ipaddress.ip_network("192.168.120.10/32"),
    ipaddress.ip_network("192.168.120.254/32"),
    ipaddress.ip_network("192.168.130.10/32"),
    ipaddress.ip_network("192.168.130.254/32"),
    ipaddress.ip_network("192.168.140.254/32"),
)
ALLOWED_BLOCK_NET = ipaddress.ip_network("192.168.140.0/24")


def check_block_ip(ip_str: str) -> str:
    addr = ipaddress.ip_address(ip_str)
    if not isinstance(addr, ipaddress.IPv4Address):
        raise ValueError("Only IPv4 lab addresses supported")
    if any(addr in n for n in WHITELIST):
        raise ValueError(f"Refused: {ip_str} is protected by immutable whitelist")
    if addr not in ALLOWED_BLOCK_NET:
        raise ValueError(f"Refused: {ip_str} is outside authorized TEST lab subnet")
    return str(addr)


def safe_table_name(action_id: str) -> str:
    if not ACTION_RE.fullmatch(action_id):
        raise ValueError("Invalid action_id")
    slug = re.sub(r"[^a-zA-Z0-9_]", "_", action_id).lower()[:28]
    return f"zbx_resp_{slug}"


def run_cmd(cmd, *, input_bytes=None, check=True, timeout=15):
    raise RuntimeError("Reference only. System commands are disabled.")


def apache_status() -> dict:
    active = run_cmd(["systemctl", "is-active", "apache2"], check=False).stdout.decode().strip()
    stats = {"apache_active": active == "active", "service_state": active, "req_per_sec": None, "busy_workers": None}
    try:
        with urlopen("http://127.0.0.1/server-status?auto", timeout=3) as resp:
            for line in resp.read().decode("utf-8", errors="ignore").splitlines():
                if line.startswith("ReqPerSec:"):
                    stats["req_per_sec"] = float(line.split(":", 1)[1].strip())
                elif line.startswith("BusyWorkers:"):
                    stats["busy_workers"] = int(line.split(":", 1)[1].strip())
    except Exception:
        pass
    return stats


def list_zbx_tables() -> list[str]:
    p = run_cmd(["nft", "list", "tables"], check=False)
    out = []
    for line in p.stdout.decode().splitlines():
        parts = line.strip().split()
        if len(parts) == 3 and parts[0] == "table" and parts[1] == "ip" and parts[2].startswith("zbx_resp_"):
            out.append(parts[2])
    return out


def table_drops(table: str) -> int | None:
    p = run_cmd(["nft", "list", "table", "ip", table], check=False)
    if p.returncode != 0:
        return None
    m = re.search(r"counter packets (\d+) bytes \d+ drop", p.stdout.decode())
    return int(m.group(1)) if m else 0


def top_clients_port80() -> dict:
    conns = {}
    ss = run_cmd(["ss", "-Hnt", "sport = :80"], check=False).stdout.decode()
    for line in ss.splitlines():
        parts = line.split()
        if len(parts) >= 5:
            peer = parts[4].rsplit(":", 1)[0].strip("[]")
            if peer.startswith("::ffff:"):
                peer = peer[7:]
            conns[peer] = conns.get(peer, 0) + 1
    recent_log = {}
    try:
        with open("/var/log/apache2/access.log", "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 512 * 1024))
            tail = f.read().decode("utf-8", errors="ignore").splitlines()
        now = time.time()
        for line in tail[-4000:]:
            m = re.match(r"^(\S+) \S+ \S+ \[([^\]]+)\]", line)
            if not m:
                continue
            ip, ts_raw = m.group(1), m.group(2)
            try:
                t = datetime.strptime(ts_raw, "%d/%b/%Y:%H:%M:%S %z").timestamp()
            except ValueError:
                continue
            if now - t <= 60:
                recent_log[ip] = recent_log.get(ip, 0) + 1
    except OSError:
        pass
    return {"tcp80_connections": conns, "http_requests_60s": recent_log}


def apply_block(action_id: str, ip_str: str, seconds: int, *, rate_limit: bool = False) -> dict:
    ip = check_block_ip(ip_str)
    if not 30 <= seconds <= 1800:
        raise ValueError("Invalid duration")
    table = safe_table_name(action_id)
    if table in list_zbx_tables():
        raise ValueError(f"Table {table} already exists")
    extra_rule = ""
    if rate_limit:
        extra_rule = "\n        ip saddr 192.168.140.0/24 tcp dport 80 limit rate over 10/second counter drop"
    ruleset = f"""table ip {table} {{
    set blocked {{
        type ipv4_addr
        flags timeout
        elements = {{ {ip} timeout {seconds}s }}
    }}
    chain input {{
        type filter hook input priority -10; policy accept;
        ip saddr 192.168.110.0/24 accept
        ip saddr @blocked tcp dport 80 counter drop{extra_rule}
    }}
}}
"""
    run_cmd(["nft", "-f", "-"], input_bytes=ruleset.encode("utf-8"))
    unit_clean = f"zbx-clean-{table}"
    run_cmd([
        "systemd-run", "--unit", unit_clean, f"--on-active={seconds + 15}s",
        "--timer-property=AccuracySec=1s",
        "/usr/sbin/nft", "delete", "table", "ip", table,
    ], check=False)
    return {
        "table": table, "blocked_ip": ip, "expiry_seconds": seconds,
        "rate_limit": rate_limit, "verified": table in list_zbx_tables(),
    }


def undo_block(action_id: str) -> dict:
    table = safe_table_name(action_id)
    existed = table in list_zbx_tables()
    drops = table_drops(table) if existed else None
    if existed:
        run_cmd(["nft", "delete", "table", "ip", table])
    run_cmd(["systemctl", "stop", f"zbx-clean-{table}.timer"], check=False)
    still_present = table in list_zbx_tables()
    return {"table": table, "existed": existed, "drop_packets_before_undo": drops, "removed": not still_present}


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Usage: zbx-web-guard <inspect|apply-l2|apply-l3|undo|restart-apache-if-down> ...")
    cmd = sys.argv[1]
    if cmd == "inspect":
        out = {**apache_status(), **top_clients_port80(), "zbx_tables": list_zbx_tables()}
        out["table_drops"] = {t: table_drops(t) for t in out["zbx_tables"]}
        print(json.dumps(out))
    elif cmd == "apply-l2":
        print(json.dumps(apply_block(sys.argv[2], sys.argv[3], int(sys.argv[4]), rate_limit=False)))
    elif cmd == "apply-l3":
        print(json.dumps(apply_block(sys.argv[2], sys.argv[3], int(sys.argv[4]), rate_limit=True)))
    elif cmd == "undo":
        print(json.dumps(undo_block(sys.argv[2])))
    elif cmd == "restart-apache-if-down":
        before = apache_status()
        if before["apache_active"]:
            print(json.dumps({"restarted": False, "reason": "already_active", **before}))
        else:
            run_cmd(["systemctl", "restart", "apache2"])
            time.sleep(2)
            print(json.dumps({"restarted": True, **apache_status()}))
    else:
        raise SystemExit("Unknown command")


if __name__ == "__main__":
    raise SystemExit("Reference only. See docs/CONFIGURATION.md")
