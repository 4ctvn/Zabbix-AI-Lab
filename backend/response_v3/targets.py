"""Bounded SSH target executors for WEB-SRV and WIN-CLIENT (no system.run[*])."""
import json
import re
import socket
import struct
import subprocess
import time
import urllib.request

from response_v3 import config

SAFE_ID_RE = re.compile(r"^[A-Z0-9_-]{4,40}$")


def reference_only(function):
    """Keep the implementation for review while preventing external operations."""
    def disabled(*args, **kwargs):
        raise RuntimeError("External response disabled in public edition")
    disabled.__name__ = function.__name__
    return disabled


@reference_only
def _web_ssh(args: list[str], timeout: int = 20) -> dict:
    cmd = [
        *config.SSH_BASE,
        "-i", str(config.WEB_SSH_KEY),
        f"{config.WEB_SSH_USER}@{config.WEB_SRV_IP}",
        "sudo -n /usr/local/sbin/zbx-web-guard " + " ".join(args),
    ]
    res = subprocess.run(cmd, capture_output=True, timeout=timeout)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="ignore").strip()[:240]
        raise RuntimeError(f"WEB-SRV guard failed ({res.returncode}): {err}")
    return json.loads(res.stdout.decode("utf-8"))


@reference_only
def _win_ps(script: str, timeout: int = 25) -> str:
    if '"' in script or "\n" in script:
        raise ValueError("Disallowed characters in PowerShell command")
    cmd = [
        *config.SSH_BASE, "-T",
        "-i", str(config.WIN_SSH_KEY),
        f"{config.WIN_SSH_USER}@{config.WIN_CLIENT_IP}",
        f'powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference=\'Stop\'; {script}; exit 0"',
    ]
    res = subprocess.run(cmd, capture_output=True, timeout=timeout)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="ignore").strip()[:240]
        raise RuntimeError(f"WIN-CLIENT command rejected ({res.returncode}): {err}")
    return res.stdout.decode("utf-8", errors="ignore").strip()


# ====================== WEB-SRV (Scenario 1: DoS) ======================

def web_inspect() -> dict:
    return _web_ssh(["inspect"])


def web_pick_attacker_ip(state: dict) -> tuple[str | None, dict]:
    reqs = state.get("http_requests_60s") or {}
    conns = state.get("tcp80_connections") or {}
    candidates = {}
    for ip, cnt in reqs.items():
        if config.is_blockable_lab_ip(ip):
            candidates[ip] = {"requests_60s": int(cnt), "tcp80_connections": int(conns.get(ip, 0))}
    for ip, cnt in conns.items():
        if config.is_blockable_lab_ip(ip) and ip not in candidates:
            candidates[ip] = {"requests_60s": 0, "tcp80_connections": int(cnt)}
    if not candidates:
        return None, {}
    top_ip, info = max(candidates.items(), key=lambda kv: (kv[1]["requests_60s"], kv[1]["tcp80_connections"]))
    return top_ip, info


def web_apply_l2(action_id: str, ip: str, seconds: int = config.L2_TEMP_BLOCK_SECONDS) -> dict:
    if not SAFE_ID_RE.fullmatch(action_id) or not config.is_blockable_lab_ip(ip):
        raise ValueError("Invalid action_id or non-blockable IP")
    return _web_ssh(["apply-l2", action_id, ip, str(int(seconds))])


def web_apply_l3(action_id: str, ip: str, seconds: int = config.L3_FAILSAFE_SECONDS) -> dict:
    if not SAFE_ID_RE.fullmatch(action_id) or not config.is_blockable_lab_ip(ip):
        raise ValueError("Invalid action_id or non-blockable IP")
    return _web_ssh(["apply-l3", action_id, ip, str(int(seconds))])


def web_restart_apache_if_down() -> dict:
    return _web_ssh(["restart-apache-if-down"])


def web_undo(action_id: str) -> dict:
    if not SAFE_ID_RE.fullmatch(action_id):
        raise ValueError("Invalid action_id")
    return _web_ssh(["undo", action_id])


# ====================== WIN-CLIENT (Scenario 2: RDP) ======================

def win_inspect_rdp() -> dict:
    ps = (
        "$since=(Get-Date).AddMinutes(-5); "
        "$q=@{LogName='Security';Id=4625;StartTime=$since}; "
        "$evs=@(); try { $evs=@(Get-WinEvent -FilterHashtable $q -MaxEvents 400) } catch { "
        "if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }; "
        "$rows=@(); foreach($e in $evs){ $x=([xml]$e.ToXml()).Event.EventData.Data; "
        "$ip=($x|Where-Object Name -eq 'IpAddress').'#text'; "
        "$lt=($x|Where-Object Name -eq 'LogonType').'#text'; "
        "$u=($x|Where-Object Name -eq 'TargetUserName').'#text'; "
        "if($ip -and $ip -ne '-'){ $rows += [pscustomobject]@{ip=$ip;lt=$lt;user=$u;src='4625'} } }; "
        "$q2=@{LogName='Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational';Id=140;StartTime=$since}; "
        "$evs2=@(); try { $evs2=@(Get-WinEvent -FilterHashtable $q2 -MaxEvents 400) } catch {}; "
        "foreach($e in $evs2){ $m=[regex]::Match($e.Message,'(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})'); "
        "if($m.Success){ $rows += [pscustomobject]@{ip=$m.Groups[1].Value;lt='10';user='rdp';src='140'} } }; "
        "$rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Name -like 'ZbxResp-*' } | Select-Object -ExpandProperty Name); "
        "$rdp=(Get-NetTCPConnection -State Listen -LocalPort 3389 -ErrorAction SilentlyContinue | Measure-Object).Count; "
        "[pscustomobject]@{events=$rows;zbx_rules=$rules;rdp_listening=($rdp -gt 0)} | ConvertTo-Json -Compress -Depth 4"
    )
    raw = _win_ps(ps)
    data = json.loads(raw) if raw else {}
    events = data.get("events") or []
    if isinstance(events, dict):
        events = [events]
    rules = data.get("zbx_rules") or []
    if isinstance(rules, str):
        rules = [rules]
    by_ip = {}
    for ev in events:
        ip = str(ev.get("ip", "")).replace("::ffff:", "")
        lt = str(ev.get("lt", ""))
        user = str(ev.get("user", ""))
        if not config.is_blockable_lab_ip(ip):
            continue
        entry = by_ip.setdefault(ip, {"count": 0, "rdp_or_network_count": 0, "logon_types": {}, "users": {}})
        entry["count"] += 1
        if lt in ("10", "3"):
            entry["rdp_or_network_count"] += 1
        entry["logon_types"][lt] = entry["logon_types"].get(lt, 0) + 1
        if user:
            entry["users"][user] = entry["users"].get(user, 0) + 1
    return {
        "rdp_listening": bool(data.get("rdp_listening")),
        "zbx_rules": rules,
        "by_ip": by_ip,
        "total_4625_lab": sum(v["count"] for v in by_ip.values()),
    }


def _win_schedule_remove(rule_name: str, seconds: int) -> None:
    ps = (
        f"$t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds({int(seconds)}); "
        "$t.EndBoundary=(Get-Date).AddMinutes(45).ToString('s'); "
        "$s=New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; "
        "$a=New-ScheduledTaskAction -Execute 'powershell.exe' "
        f"-Argument '-NoProfile -NonInteractive -Command Remove-NetFirewallRule -PolicyStore ActiveStore -Name {rule_name} -ErrorAction SilentlyContinue'; "
        f"Register-ScheduledTask -TaskName '{rule_name}' -User SYSTEM -Action $a -Trigger $t -Settings $s -Force | Out-Null"
    )
    _win_ps(ps)


def win_apply_rdp_l2(action_id: str, ip: str, seconds: int = config.L2_TEMP_BLOCK_SECONDS) -> dict:
    if not SAFE_ID_RE.fullmatch(action_id) or not config.is_blockable_lab_ip(ip):
        raise ValueError("Invalid action_id or non-blockable IP")
    rule = f"ZbxResp-L2-{action_id}"
    _win_schedule_remove(rule, seconds)
    _win_ps(
        f"New-NetFirewallRule -Name '{rule}' -DisplayName '{rule}' -PolicyStore ActiveStore "
        f"-Enabled True -Direction Inbound -Action Block -Protocol TCP "
        f"-RemoteAddress {ip} -LocalAddress {config.WIN_CLIENT_IP} -LocalPort 3389,445,22 | Out-Null"
    )
    present = _win_ps(f"@(Get-NetFirewallRule -PolicyStore ActiveStore -Name '{rule}' -ErrorAction SilentlyContinue).Count") != "0"
    return {"rule": rule, "blocked_ip": ip, "ports": "3389,445,22", "expiry_seconds": seconds, "verified": present}


def win_apply_rdp_l3(action_id: str, seconds: int = config.L3_FAILSAFE_SECONDS) -> dict:
    if not SAFE_ID_RE.fullmatch(action_id):
        raise ValueError("Invalid action_id")
    rule = f"ZbxResp-L3-RDP-{action_id}"
    _win_schedule_remove(rule, seconds)
    _win_ps(
        f"New-NetFirewallRule -Name '{rule}' -DisplayName '{rule}' -PolicyStore ActiveStore "
        f"-Enabled True -Direction Inbound -Action Block -Protocol TCP "
        f"-RemoteAddress 192.168.140.0/24 -LocalAddress {config.WIN_CLIENT_IP} -LocalPort 3389 | Out-Null"
    )
    present = _win_ps(f"@(Get-NetFirewallRule -PolicyStore ActiveStore -Name '{rule}' -ErrorAction SilentlyContinue).Count") != "0"
    return {"rule": rule, "blocked_subnet": "192.168.140.0/24", "ports": "3389", "expiry_seconds": seconds, "verified": present}


def win_undo_rule(rule_name: str) -> dict:
    if not re.fullmatch(r"ZbxResp-[A-Za-z0-9_-]{4,60}", rule_name):
        raise ValueError("Refused: can only remove ZbxResp-* rules")
    existed = _win_ps(f"@(Get-NetFirewallRule -PolicyStore ActiveStore -Name '{rule_name}' -ErrorAction SilentlyContinue).Count") != "0"
    if existed:
        _win_ps(f"Remove-NetFirewallRule -PolicyStore ActiveStore -Name '{rule_name}' -ErrorAction SilentlyContinue")
    _win_ps(f"Unregister-ScheduledTask -TaskName '{rule_name}' -Confirm:$false -ErrorAction SilentlyContinue")
    still = _win_ps(f"@(Get-NetFirewallRule -PolicyStore ActiveStore -Name '{rule_name}' -ErrorAction SilentlyContinue).Count") != "0"
    return {"rule": rule_name, "existed": existed, "removed": not still}


# ====================== WIN-CLIENT (Scenario 3: Defender) ======================

def win_inspect_defender() -> dict:
    ps = (
        "$svc=(Get-Service WinDefend).Status.ToString(); "
        "$mp=Get-MpComputerStatus; "
        "$sc=(Get-CimInstance -Namespace root\\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | Select-Object -First 1).productState; "
        "$rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'ZbxResp-L3-Iso-*' } | Select-Object -ExpandProperty Name); "
        "$q=@{LogName='Microsoft-Windows-Windows Defender/Operational';Id=5000,5001}; "
        "$evs=@(); try { $evs=@(Get-WinEvent -FilterHashtable $q -MaxEvents 4 | ForEach-Object { @{id=$_.Id;ts=([DateTimeOffset]$_.TimeCreated).ToUnixTimeSeconds()} }) } catch {}; "
        "[pscustomobject]@{service=$svc;av=$mp.AntivirusEnabled;rtp=$mp.RealTimeProtectionEnabled;tamper=$mp.IsTamperProtected;product_state=$sc;iso_rules=$rules;recent_events=$evs} | ConvertTo-Json -Compress -Depth 4"
    )
    raw = _win_ps(ps)
    data = json.loads(raw) if raw else {}
    iso = data.get("iso_rules") or []
    if isinstance(iso, str):
        iso = [iso]
    evs = data.get("recent_events") or []
    if isinstance(evs, dict):
        evs = [evs]
    return {
        "service": data.get("service"),
        "antivirus_enabled": bool(data.get("av")),
        "rtp_enabled": bool(data.get("rtp")),
        "tamper_protected": bool(data.get("tamper")),
        "product_state": data.get("product_state"),
        "isolation_rules": iso,
        "recent_events": evs,
    }


def win_apply_defender_l2() -> dict:
    before = win_inspect_defender()
    if before["rtp_enabled"]:
        return {"changed": False, "reason": "already_enabled", **before}
    if before["tamper_protected"]:
        raise RuntimeError("Tamper Protection đang bật trên WIN-CLIENT, ngăn tự động bật lại Real-time Protection.")
    _win_ps("Set-MpPreference -DisableRealtimeMonitoring $false")
    time.sleep(3)
    after = win_inspect_defender()
    return {"changed": True, "verified": bool(after["rtp_enabled"]), "after": after}


def win_apply_defender_l3_isolate(action_id: str, seconds: int = config.L3_FAILSAFE_SECONDS) -> dict:
    if not SAFE_ID_RE.fullmatch(action_id):
        raise ValueError("Invalid action_id")
    prefix = f"ZbxResp-L3-Iso-{action_id}"
    r_in = f"{prefix}-InBlock"
    r_out = f"{prefix}-OutBlock"
    ps_task = (
        f"$t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds({int(seconds)}); "
        "$t.EndBoundary=(Get-Date).AddMinutes(45).ToString('s'); "
        "$s=New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; "
        "$a=New-ScheduledTaskAction -Execute 'powershell.exe' "
        f"-Argument '-NoProfile -NonInteractive -Command Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like ''{prefix}*'' }} | Remove-NetFirewallRule'; "
        f"Register-ScheduledTask -TaskName '{prefix}' -User SYSTEM -Action $a -Trigger $t -Settings $s -Force | Out-Null"
    )
    _win_ps(ps_task)
    # Block DMZ (192.168.120.0/24), TEST (192.168.140.0/24), and external internet;
    # NEVER touch 192.168.110.0/24 (Zabbix 192.168.110.10:10050/10051, SSH 22, MGMT) or local LAN gateway!
    blocked_ranges = "@('192.168.120.0/24','192.168.140.0/24','1.0.0.0-192.167.255.255','192.169.0.0-223.255.255.255')"
    _win_ps(
        f"New-NetFirewallRule -Name '{r_in}' -DisplayName '{r_in}' -PolicyStore ActiveStore "
        f"-Enabled True -Direction Inbound -Action Block -RemoteAddress {blocked_ranges} | Out-Null; "
        f"New-NetFirewallRule -Name '{r_out}' -DisplayName '{r_out}' -PolicyStore ActiveStore "
        f"-Enabled True -Direction Outbound -Action Block -RemoteAddress {blocked_ranges} | Out-Null"
    )
    cnt = int(_win_ps(f"@(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like '{prefix}*' }}).Count"))
    return {
        "rule_prefix": prefix,
        "rules": [r_in, r_out],
        "preserved_management": "192.168.110.0/24 (Zabbix 10050/10051, SSH 22)",
        "expiry_seconds": seconds,
        "verified": cnt == 2,
    }


def win_undo_isolation(prefix: str) -> dict:
    if not re.fullmatch(r"ZbxResp-L3-Iso-[A-Za-z0-9_-]{4,50}", prefix):
        raise ValueError("Refused: invalid isolation prefix")
    before_cnt = int(_win_ps(f"@(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like '{prefix}*' }}).Count"))
    if before_cnt > 0:
        _win_ps(f"Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like '{prefix}*' }} | Remove-NetFirewallRule")
    _win_ps(f"Unregister-ScheduledTask -TaskName '{prefix}' -Confirm:$false -ErrorAction SilentlyContinue")
    after_cnt = int(_win_ps(f"@(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like '{prefix}*' }}).Count"))
    return {"rule_prefix": prefix, "existed_rules": before_cnt, "removed": after_cnt == 0}


# ====================== Zabbix Trapper Sender (Pure Python, port 10051) ======================

@reference_only
def zabbix_trapper_send(host: str, key: str, value: int, timeout: int = 5) -> dict:
    """Push a single integer metric to Zabbix Server Trapper (ZBXD v1 protocol, zero external binaries)."""
    payload = json.dumps({
        "request": "sender data",
        "data": [{"host": str(host), "key": str(key), "value": str(int(value))}],
    }).encode("utf-8")
    packet = b"ZBXD\x01" + struct.pack("<Q", len(payload)) + payload
    with socket.create_connection((config.ZABBIX_TRAPPER_HOST, config.ZABBIX_TRAPPER_PORT), timeout=timeout) as sock:
        sock.sendall(packet)
        header = b""
        while len(header) < 13:
            chunk = sock.recv(13 - len(header))
            if not chunk:
                break
            header += chunk
        if len(header) < 13 or header[:5] != b"ZBXD\x01":
            return {"ok": False, "error": "invalid ZBXD header"}
        length = struct.unpack("<Q", header[5:13])[0]
        body = b""
        while len(body) < length:
            chunk = sock.recv(min(4096, length - len(body)))
            if not chunk:
                break
            body += chunk
    parsed = json.loads(body.decode("utf-8", errors="replace")) if body else {}
    info = str(parsed.get("info", ""))
    processed = 0
    m = re.search(r"processed:\s*(\d+)", info)
    if m:
        processed = int(m.group(1))
    return {"ok": parsed.get("response") == "success" and processed >= 1, "response": parsed.get("response"), "info": info, "processed": processed}


# ====================== Telegram Operator Notification ======================

@reference_only
def telegram_send(text: str, timeout: int = 10) -> dict:
    """Send operator action notification (L3 manual / Undo) using chmod-600 state credentials."""
    cred_path = config.TELEGRAM_CRED_FILE
    if not cred_path.is_file():
        return {"ok": False, "skipped": True, "reason": "no_credentials"}
    try:
        creds = json.loads(cred_path.read_text(encoding="utf-8"))
        token = str(creds.get("token") or "").strip()
        chat_id = str(creds.get("chat_id") or "").strip()
        if not token or not chat_id:
            return {"ok": False, "skipped": True, "reason": "incomplete_credentials"}
        body = json.dumps({"chat_id": chat_id, "text": str(text)[:4000]}).encode("utf-8")
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data=body,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            out = json.loads(resp.read().decode("utf-8", errors="replace"))
        return {"ok": bool(out.get("ok"))}
    except Exception as exc:
        return {"ok": False, "error": type(exc).__name__}
