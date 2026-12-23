#!/usr/bin/env python3
"""Idempotent Zabbix 7.0.32 Admin API provisioner for v3 3-Level Response & Manual Event Actions.

Reference only. The public edition disables administrative execution.
"""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from response_v3 import config

API_URL = "http://127.0.0.1/zabbix/api_jsonrpc.php"
STATE_FILE = config.STATE_DIR / "zabbix-v3-objects.json"

class ZbxAdmin:
    """Only a mock API may be injected when studying the reference definitions."""
    def call(self, method, params):
        raise RuntimeError("Administrative provisioning disabled in public edition")


def webhook_js(
    endpoint: str,
    token: str,
    *,
    include_action_id: bool = False,
    expected_scenario: str = "",
    host_scope: bool = False,
) -> str:
    extra = f', expected_scenario: "{expected_scenario}"' if expected_scenario else ""
    aid_line = '  body.action_id = params.action_id || "";\n' if include_action_id else ""
    base_body = (
        f'var body = {{ host_name: params.host_name || "", actor: params.actor || ""{extra} }};\n'
        if host_scope else
        f'var body = {{ event_id: params.event_id || "", actor: params.actor || ""{extra} }};\n'
    )
    return (
        "var params = JSON.parse(value);\n"
        "var req = new HttpRequest();\n"
        'req.addHeader("Content-Type: application/json");\n'
        f'req.addHeader("X-Zbx-Resp-Token: {token}");\n'
        f"{base_body}"
        f"{aid_line}"
        f'var raw = req.post("http://{config.LISTEN_HOST}:{config.LISTEN_PORT}{endpoint}", JSON.stringify(body));\n'
        "var out = JSON.parse(raw);\n"
        'return out.message || raw;\n'
    )


def ensure_item(zbx: ZbxAdmin, hostid: str, key_: str, spec: dict, *, saved_id: str | None = None) -> str:
    """Host+key lookup with optional saved_id verification and strict collision guard."""
    existing = zbx.call("item.get", {"hostids": [hostid], "filter": {"key_": key_}, "output": ["itemid", "key_", "hostid"]})
    if len(existing) > 1:
        raise RuntimeError(f"Ambiguous item lookup on host={hostid} key={key_}: {[e['itemid'] for e in existing]}")
    if saved_id:
        by_id = zbx.call("item.get", {"itemids": [str(saved_id)], "output": ["itemid", "key_", "hostid"]})
        if by_id:
            row = by_id[0]
            if str(row.get("hostid")) == str(hostid) and str(row.get("key_")) == str(key_):
                if existing and str(existing[0]["itemid"]) != str(saved_id):
                    raise RuntimeError(f"Collision: saved itemid={saved_id} conflicts with key match {existing[0]['itemid']}")
                iid = str(saved_id)
                upd = {k: v for k, v in spec.items() if k in ("name", "delay", "history", "trends", "units", "preprocessing", "trapper_hosts")}
                zbx.call("item.update", {"itemid": iid, "status": 0, **upd})
                return iid
    if existing:
        iid = str(existing[0]["itemid"])
        upd = {k: v for k, v in spec.items() if k in ("name", "delay", "history", "trends", "units", "preprocessing", "trapper_hosts")}
        zbx.call("item.update", {"itemid": iid, "status": 0, **upd})
        return iid
    res = zbx.call("item.create", {"hostid": hostid, "key_": key_, **spec})
    return str(res["itemids"][0])


def ensure_trigger(
    zbx: ZbxAdmin,
    description: str,
    spec: dict,
    *,
    saved_id: str | None = None,
    aliases: list[str] | None = None,
    hostid: str | None = None,
) -> str:
    """ID-first + alias trigger lookup with strict host & collision guard (never picks [0] blindly)."""
    cand_names = [description] + [a for a in (aliases or []) if a != description]
    found_by_name: dict[str, dict] = {}
    for nm in cand_names:
        q = {"filter": {"description": nm}, "output": ["triggerid", "description", "templateid"], "selectHosts": ["hostid"]}
        if hostid:
            q["hostids"] = [hostid]
        for row in zbx.call("trigger.get", q):
            if str(row.get("templateid", "0")) != "0":
                continue
            found_by_name[str(row["triggerid"])] = row

    if saved_id:
        q = {"triggerids": [str(saved_id)], "output": ["triggerid", "description", "templateid"], "selectHosts": ["hostid"]}
        by_id = zbx.call("trigger.get", q)
        if by_id:
            row = by_id[0]
            r_hosts = {str(h.get("hostid")) for h in (row.get("hosts") or [])}
            if str(row.get("templateid", "0")) != "0":
                raise RuntimeError(f"Saved triggerid={saved_id} is template-managed")
            if hostid and r_hosts and str(hostid) not in r_hosts:
                raise RuntimeError(f"Saved triggerid={saved_id} belongs to hosts={sorted(r_hosts)}, expected {hostid}")
            sid = str(row["triggerid"])
            other_matches = [tid for tid in found_by_name if tid != sid]
            if other_matches:
                raise RuntimeError(f"Collision: saved triggerid={sid} conflicts with named match {sorted(other_matches)}")
            zbx.call("trigger.update", {"triggerid": sid, "description": description, "status": 0, **spec})
            return sid

    if len(found_by_name) > 1:
        raise RuntimeError(f"Ambiguous trigger matches for {description!r}: {sorted(found_by_name)}")
    if len(found_by_name) == 1:
        tid = next(iter(found_by_name))
        zbx.call("trigger.update", {"triggerid": tid, "description": description, "status": 0, **spec})
        return tid
    res = zbx.call("trigger.create", {"description": description, **spec})
    return str(res["triggerids"][0])


def apply_all(zbx: ZbxAdmin, token: str, *, dry_run: bool = False, telegram_chat_id: str = ""):
    print("Checking Zabbix Admin API access & host/user groups...")
    hgroups = {g["name"]: str(g["groupid"]) for g in zbx.call("hostgroup.get", {"output": ["groupid", "name"]})}
    ugroups = {g["name"]: str(g["usrgrpid"]) for g in zbx.call("usergroup.get", {"output": ["usrgrpid", "name"]})}
    mts = {m["name"]: m for m in zbx.call("mediatype.get", {"output": ["mediatypeid", "name", "type", "status", "parameters"]})}
    print("Host groups:", {k: hgroups.get(k) for k in ("Linux servers", "Windows servers")})
    print("Admin user group:", ugroups.get("Zabbix administrators"))
    tg = mts.get("Telegram")
    print("Telegram Media Type:", {k: tg[k] for k in ("mediatypeid", "name", "status")} if tg else "Not found")

    if dry_run:
        print("\n=== DRY RUN PLAN (no changes applied) ===")
        print("4. Create/enable native items: Apache server-status, TCP:80 count, Defender WMI productState")
        print("5. Create 8 three-level triggers (DoS L1/L2/L3, RDP L1/L2/L3, Defender L2/L3) with Dependencies & Tags")
        print("6. Create L1/L2/L3 Trigger Actions (Problem is not suppressed -> Maintenance Window aware) + Media Type zbx-v3-l2")
        print("7. Create 5 Manual Event Action Global Scripts in Problems & History (AI Analysis URL + L3 DoS + L3 Win + History + Undo)")
        return

    prev_objs = {}
    if STATE_FILE.is_file():
        try:
            prev_objs = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            prev_objs = {}
    saved = {"items": {}, "triggers": {}, "mediatypes": {}, "actions": {}, "scripts": {}, "disabled_legacy": {}}

    # 2. Native Monitoring Items (NO system.run[*])
    web_if = zbx.call("hostinterface.get", {"hostids": ["90002"], "output": ["interfaceid"]})[0]["interfaceid"]
    win_if = zbx.call("hostinterface.get", {"hostids": ["90003"], "output": ["interfaceid"]})[0]["interfaceid"]

    prev_items = prev_objs.get("items") or {}
    # WEB-SRV: Apache server-status master (15s) + dependent real-time RPS & BusyWorkers + TCP:80 established count (15s)
    master_id = ensure_item(zbx, "90002", "web.page.get[127.0.0.1,server-status?auto,80]", {
        "name": "Apache – Dữ liệu server-status thô", "type": 0, "value_type": 4, "interfaceid": web_if, "delay": "15s", "history": "1d",
    }, saved_id=prev_items.get("apache_raw"))
    rps_id = ensure_item(zbx, "90002", "v3.apache.reqpersec", {
        "name": "Apache – Số yêu cầu mỗi giây", "type": 18, "value_type": 0, "master_itemid": master_id, "units": "req/s",
        "preprocessing": [
            {"type": 5, "params": "Total Accesses:\\s*([0-9]+)\n\\1", "error_handler": 0, "error_handler_params": ""},
            {"type": 10, "params": "", "error_handler": 0, "error_handler_params": ""},
        ],
    }, saved_id=prev_items.get("apache_rps"))
    bw_id = ensure_item(zbx, "90002", "v3.apache.busyworkers", {
        "name": "Apache – Số worker đang bận", "type": 18, "value_type": 3, "master_itemid": master_id,
        "preprocessing": [
            {"type": 5, "params": "BusyWorkers:\\s*([0-9]+)\n\\1", "error_handler": 0, "error_handler_params": ""},
        ],
    }, saved_id=prev_items.get("apache_busyworkers"))
    tcp80_id = ensure_item(zbx, "90002", "net.tcp.socket.count[,80,,,established]", {
        "name": "TCP cổng 80 – Số kết nối đã thiết lập", "type": 0, "value_type": 3, "interfaceid": web_if, "delay": "15s",
    }, saved_id=prev_items.get("tcp80"))
    # WIN-CLIENT: Continuous Windows Defender productState via WMI (15s; bit 0x1000=4096 => RTP ON)
    wmi_def_id = ensure_item(zbx, "90003", 'wmi.get[root\\SecurityCenter2,"SELECT productState FROM AntiVirusProduct"]', {
        "name": "Windows Defender – Trạng thái sản phẩm qua WMI", "type": 0, "value_type": 3, "interfaceid": win_if, "delay": "15s",
    }, saved_id=prev_items.get("defender_wmi"))
    # WIN-CLIENT: RDP-specific failed connection Event ID 140 (RdpCoreTS/Operational, Active agent check)
    key_rdp140 = "eventlog.count[Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational,,,,^140$,,skip]"
    rdp140_id = ensure_item(zbx, "90003", key_rdp140, {
        "name": "RDP – Số kết nối thất bại (Event 140)", "type": 7, "value_type": 3, "delay": "15s",
    }, saved_id=prev_items.get("rdp_event140"))
    # WIN-CLIENT: Keep Security Event 4625 under unified clean label
    ev4625_id = ensure_item(zbx, "90003", "eventlog.count[Security,,,,^4625$,,skip]", {
        "name": "Xác thực Windows – Số lượt đăng nhập thất bại (ID 4625)", "type": 7, "value_type": 3, "delay": "15s",
    }, saved_id=prev_items.get("win_event4625"))
    # Keep existing Event 5001 (Defender RTP disabled) active item at 15s for accurate repeat-disable detection
    key_def5001 = "eventlog.count[Microsoft-Windows-Windows Defender/Operational,,,,^5001$,,skip]"
    def5001_id = ensure_item(zbx, "90003", key_def5001, {
        "name": "Windows Defender – Số sự kiện tắt bảo vệ thời gian thực (ID 5001)", "type": 7, "value_type": 3, "delay": "15s",
    }, saved_id=prev_items.get("defender_event5001"))
    # Zabbix Trapper repeat-offense counters (pushed by response_v3 ONLY on verified L2 actions; disarmed with 0 on L3)
    # NOTE: The DoS counter intentionally keeps "DoS" to preserve NativeAI validator metric-family grouping!
    dos_blocks_id = ensure_item(zbx, "90002", "v3.dos.l2.blocks", {
        "name": "Phản ứng DoS – Bộ đếm can thiệp cấp 2 (Trapper)", "type": 2, "value_type": 3,
        "history": "30d", "trends": "0", "trapper_hosts": "127.0.0.1,192.168.110.10",
    }, saved_id=prev_items.get("dos_l2_blocks"))
    rdp_blocks_id = ensure_item(zbx, "90003", "v3.rdp.l2.blocks", {
        "name": "Phản ứng RDP – Bộ đếm can thiệp cấp 2 (Trapper)", "type": 2, "value_type": 3,
        "history": "30d", "trends": "0", "trapper_hosts": "127.0.0.1,192.168.110.10",
    }, saved_id=prev_items.get("rdp_l2_blocks"))
    def_restores_id = ensure_item(zbx, "90003", "v3.def.l2.restores", {
        "name": "Phản ứng Windows Defender – Bộ đếm khôi phục cấp 2 (Trapper)", "type": 2, "value_type": 3,
        "history": "30d", "trends": "0", "trapper_hosts": "127.0.0.1,192.168.110.10",
    }, saved_id=prev_items.get("def_l2_restores"))
    saved["items"] = {
        "apache_raw": master_id, "apache_rps": rps_id, "apache_busyworkers": bw_id,
        "tcp80": tcp80_id, "defender_wmi": wmi_def_id, "defender_event5001": def5001_id,
        "rdp_event140": rdp140_id, "win_event4625": ev4625_id,
        "dos_l2_blocks": dos_blocks_id, "rdp_l2_blocks": rdp_blocks_id, "def_l2_restores": def_restores_id,
    }

    # Three-level trigger definitions
    # Look up WEB-SRV "Linux: Zabbix agent is not available" with exact filter & single-candidate guard
    web_unavail_tr = zbx.call("trigger.get", {
        "hostids": ["90002"],
        "filter": {"description": "Linux: Zabbix agent is not available"},
        "output": ["triggerid", "description"],
    })
    if len(web_unavail_tr) > 1:
        raise RuntimeError(f"Ambiguous WEB-SRV agent-unavailable triggers: {[r['triggerid'] for r in web_unavail_tr]}")
    web_unavail_dep = [{"triggerid": str(web_unavail_tr[0]["triggerid"])}] if len(web_unavail_tr) == 1 else []

    # --- Scenario 1: DoS WEB-SRV ---
    # L2 has NO dependency on L3 -> L2 ALWAYS temp-blocks & auto-resolves in 45s when traffic is normal.
    # L3 has recovery_mode=2 (None) + manual_close=1 -> stays RED on Problems until admin manually closes it!
    # Repeat-offense branch uses last(v3.dos.l2.blocks)>=2 (engine.py pushes 1 -> 2 -> auto-disarms to 0 after 2s),
    # so closing L3 manually NEVER re-fires a ghost L3 event, and starting a brand-new demo cycle starts fresh at 1!
    prev_tr = prev_objs.get("triggers") or {}
    dos_l3 = ensure_trigger(zbx, "WEB-SRV [Cấp 3 - DoS]: Tấn công HTTP kéo dài hoặc quá tải nghiêm trọng", {
        "expression": (
            "last(/WEB-SRV/zabbix[host,agent,available])=1 and ("
            "last(/WEB-SRV/v3.dos.l2.blocks)>=2 or "
            "last(/WEB-SRV/v3.apache.reqpersec)>=180 or "
            "last(/WEB-SRV/v3.apache.busyworkers)>=40 or "
            "last(/WEB-SRV/net.tcp.socket.count[,80,,,established])>=40 or "
            "(count(/WEB-SRV/v3.apache.reqpersec,90s)>=4 and min(/WEB-SRV/v3.apache.reqpersec,90s)>=80) or "
            "(count(/WEB-SRV/v3.apache.busyworkers,90s)>=4 and min(/WEB-SRV/v3.apache.busyworkers,90s)>=35) or "
            "(count(/WEB-SRV/net.tcp.socket.count[,80,,,established],90s)>=4 and min(/WEB-SRV/net.tcp.socket.count[,80,,,established],90s)>=30) or "
            "(count(/WEB-SRV/web.test.time[WEB-SRV HTTP Monitoring,Homepage,resp],120s)>=3 and "
            "min(/WEB-SRV/web.test.time[WEB-SRV HTTP Monitoring,Homepage,resp],120s)>0.2 and "
            "(last(/WEB-SRV/v3.apache.reqpersec)>=25 or last(/WEB-SRV/v3.apache.busyworkers)>=15 or last(/WEB-SRV/net.tcp.socket.count[,80,,,established])>=10))"
            ")"
        ),
        "recovery_mode": 2,  # None -> stays RED until admin finishes L3 action & clicks Update -> Close problem
        "recovery_expression": "",
        "manual_close": 1,
        "priority": 5,  # Disaster
        "comments": "Tái phạm mức 2 nhiều lần hoặc lưu lượng HTTP đạt ngưỡng mức 3. Chờ quản trị viên xử lý thủ công Cấp 3.",
        "dependencies": web_unavail_dep,
        "tags": [{"tag": "scenario", "value": "dos"}, {"tag": "level", "value": "3"}],
    }, saved_id=prev_tr.get("dos_l3"), hostid="90002")
    dos_l2 = ensure_trigger(zbx, "WEB-SRV [Cấp 2 - DoS]: Lưu lượng HTTP hoặc lỗi vượt ngưỡng tấn công", {
        "expression": (
            "last(/WEB-SRV/zabbix[host,agent,available])=1 and ("
            "last(/WEB-SRV/v3.apache.reqpersec)>=60 or "
            "last(/WEB-SRV/v3.apache.busyworkers)>=25 or "
            "last(/WEB-SRV/net.tcp.socket.count[,80,,,established])>=20 or "
            "(count(/WEB-SRV/web.test.time[WEB-SRV HTTP Monitoring,Homepage,resp],90s)>=2 and "
            "min(/WEB-SRV/web.test.time[WEB-SRV HTTP Monitoring,Homepage,resp],90s)>0.08 and "
            "(last(/WEB-SRV/v3.apache.reqpersec)>=25 or last(/WEB-SRV/v3.apache.busyworkers)>=15 or last(/WEB-SRV/net.tcp.socket.count[,80,,,established])>=10))"
            ")"
        ),
        "recovery_mode": 1,
        "recovery_expression": (
            "max(/WEB-SRV/v3.apache.reqpersec,45s)<20 and "
            "max(/WEB-SRV/v3.apache.busyworkers,45s)<10 and "
            "max(/WEB-SRV/net.tcp.socket.count[,80,,,established],45s)<10 and "
            "max(/WEB-SRV/web.test.time[WEB-SRV HTTP Monitoring,Homepage,resp],60s)<0.03"
        ),
        "priority": 4,  # High
        "comments": "Lưu lượng HTTP vượt ngưỡng tấn công. Đang kích hoạt tự động chặn tạm IP nguồn (180s).",
        "dependencies": web_unavail_dep,  # Independent of L3 so L2 always temp-blocks & auto-resolves cleanly!
        "tags": [{"tag": "scenario", "value": "dos"}, {"tag": "level", "value": "2"}],
    }, saved_id=prev_tr.get("dos_l2"), hostid="90002")
    dos_l1 = ensure_trigger(zbx, "WEB-SRV [Cấp 1 - DoS]: Dấu hiệu tăng lưu lượng/độ trễ HTTP", {
        "expression": (
            "last(/WEB-SRV/zabbix[host,agent,available])=1 and ("
            "last(/WEB-SRV/v3.apache.reqpersec)>=25 or "
            "last(/WEB-SRV/v3.apache.busyworkers)>=15 or "
            "last(/WEB-SRV/net.tcp.socket.count[,80,,,established])>=10 or "
            "(count(/WEB-SRV/web.test.time[WEB-SRV HTTP Monitoring,Homepage,resp],60s)>=2 and "
            "min(/WEB-SRV/web.test.time[WEB-SRV HTTP Monitoring,Homepage,resp],60s)>0.04 and "
            "last(/WEB-SRV/v3.apache.reqpersec)>=10)"
            ")"
        ),
        "recovery_mode": 1,
        "recovery_expression": (
            "max(/WEB-SRV/v3.apache.reqpersec,45s)<15 and "
            "max(/WEB-SRV/v3.apache.busyworkers,45s)<8 and "
            "max(/WEB-SRV/net.tcp.socket.count[,80,,,established],45s)<8 and "
            "max(/WEB-SRV/web.test.time[WEB-SRV HTTP Monitoring,Homepage,resp],60s)<0.025"
        ),
        "priority": 2,  # Warning
        "comments": "Lưu lượng HTTP tăng vượt ngưỡng cảnh báo sớm. Hệ thống chỉ theo dõi, chưa chặn nguồn.",
        "dependencies": [{"triggerid": dos_l2}] + web_unavail_dep,
        "tags": [{"tag": "scenario", "value": "dos"}, {"tag": "level", "value": "1"}],
    }, saved_id=prev_tr.get("dos_l1"), hostid="90002")

    # --- Scenario 2: Brute-force RDP WIN-CLIENT (Security 4625 + RDP-specific RdpCoreTS 140) ---
    # 60s detection & 45s recovery window -> fast brute-force detection and clean ~60s auto-resolve after L2 block!
    # L2 is independent of L3 -> auto-blocks & auto-resolves cleanly.
    # L3 stays RED until manually closed; uses last(blocks)>=2 (auto-disarmed to 0) and last(event)>=1 on burst so closing NEVER re-fires!
    key_4625 = "eventlog.count[Security,,,,^4625$,,skip]"
    rdp_l3 = ensure_trigger(zbx, "WIN-CLIENT [Cấp 3 - RDP]: Tấn công vét cạn mật khẩu kéo dài", {
        "expression": (
            "last(/WIN-CLIENT/v3.rdp.l2.blocks)>=2 or "
            f"(last(/WIN-CLIENT/{key_rdp140})>=1 and sum(/WIN-CLIENT/{key_rdp140},90s)>=12) or "
            f"(last(/WIN-CLIENT/{key_4625})>=1 and sum(/WIN-CLIENT/{key_4625},90s)>=12)"
        ),
        "recovery_mode": 2,
        "recovery_expression": "",
        "manual_close": 1,
        "priority": 5,  # Disaster
        "comments": "Tái phạm mức 2 nhiều lần hoặc đăng nhập thất bại đạt ngưỡng mức 3. Chờ quản trị viên khóa truy cập RDP thủ công.",
        "dependencies": [],
        "tags": [{"tag": "scenario", "value": "rdp"}, {"tag": "level", "value": "3"}],
    }, saved_id=prev_tr.get("rdp_l3"), hostid="90003")
    rdp_l2 = ensure_trigger(zbx, "WIN-CLIENT [Cấp 2 - RDP]: Đăng nhập thất bại vượt ngưỡng phản ứng", {
        "expression": f"sum(/WIN-CLIENT/{key_rdp140},60s)>=6 or sum(/WIN-CLIENT/{key_4625},60s)>=6",
        "recovery_mode": 1,
        "recovery_expression": f"sum(/WIN-CLIENT/{key_rdp140},45s)=0 and sum(/WIN-CLIENT/{key_4625},45s)=0",
        "priority": 4,  # High
        "comments": "Đăng nhập RDP thất bại vượt ngưỡng tấn công. Đang kích hoạt tự động chặn tạm IP nguồn trên Windows Firewall (180s).",
        "dependencies": [],  # Independent of L3
        "tags": [{"tag": "scenario", "value": "rdp"}, {"tag": "level", "value": "2"}],
    }, saved_id=prev_tr.get("rdp_l2"), hostid="90003")
    rdp_l1 = ensure_trigger(zbx, "WIN-CLIENT [Cấp 1 - RDP]: Cảnh báo sớm đăng nhập thất bại", {
        "expression": f"sum(/WIN-CLIENT/{key_rdp140},60s)>=3 or sum(/WIN-CLIENT/{key_4625},60s)>=3",
        "recovery_mode": 1,
        "recovery_expression": f"sum(/WIN-CLIENT/{key_rdp140},45s)=0 and sum(/WIN-CLIENT/{key_4625},45s)=0",
        "priority": 2,  # Warning
        "comments": "Số lần đăng nhập RDP thất bại vượt ngưỡng cảnh báo sớm. Hệ thống chỉ theo dõi, chưa chặn nguồn.",
        "dependencies": [{"triggerid": rdp_l2}],
        "tags": [{"tag": "scenario", "value": "rdp"}, {"tag": "level", "value": "1"}],
    }, saved_id=prev_tr.get("rdp_l1"), hostid="90003")

    # --- Scenario 3: Windows Defender RTP WIN-CLIENT (No L1 -> straight to L2 @15s & L3 @~60s or >=2 real disables in 5m) ---
    key_wmi = 'wmi.get[root\\SecurityCenter2,"SELECT productState FROM AntiVirusProduct"]'
    # L2 is independent of L3 -> auto-restores & auto-resolves when RTP=ON.
    # L3 stays RED until manually closed; uses 4 polls RTP=OFF (~60s, e.g. Tamper ON) OR last(v3.def.l2.restores)>=2 (auto-disarmed to 0).
    def_l3 = ensure_trigger(zbx, "WIN-CLIENT [Cấp 3 - Defender]: Khôi phục thất bại hoặc tắt/bật lặp lại", {
        "expression": (
            f"(bitand(last(/WIN-CLIENT/{key_wmi}),4096)=0 and "
            f"bitand(last(/WIN-CLIENT/{key_wmi},#2),4096)=0 and "
            f"bitand(last(/WIN-CLIENT/{key_wmi},#3),4096)=0 and "
            f"bitand(last(/WIN-CLIENT/{key_wmi},#4),4096)=0) or "
            "last(/WIN-CLIENT/v3.def.l2.restores)>=2"
        ),
        "recovery_mode": 2,
        "recovery_expression": "",
        "manual_close": 1,
        "priority": 5,  # Disaster
        "comments": "Tự bật lại Real-time Protection thất bại hoặc bị tắt lặp lại nhiều lần. Chờ quản trị viên cô lập mạng thủ công.",
        "dependencies": [],
        "tags": [{"tag": "scenario", "value": "defender"}, {"tag": "level", "value": "3"}],
    }, saved_id=prev_tr.get("def_l3"), hostid="90003")
    def_l2 = ensure_trigger(zbx, "WIN-CLIENT [Cấp 2 - Defender]: Bảo vệ thời gian thực (RTP) bị tắt", {
        "expression": f"bitand(last(/WIN-CLIENT/{key_wmi}),4096)=0",
        "recovery_mode": 1,
        "recovery_expression": f"bitand(last(/WIN-CLIENT/{key_wmi}),4096)=4096",
        "priority": 4,  # High
        "comments": "Real-time Protection bị tắt. Đang kích hoạt tự động bật lại Windows Defender.",
        "dependencies": [],  # Independent of L3
        "tags": [{"tag": "scenario", "value": "defender"}, {"tag": "level", "value": "2"}],
    }, saved_id=prev_tr.get("def_l2"), hostid="90003")
    saved["triggers"] = {
        "dos_l1": dos_l1, "dos_l2": dos_l2, "dos_l3": dos_l3,
        "rdp_l1": rdp_l1, "rdp_l2": rdp_l2, "rdp_l3": rdp_l3,
        "def_l2": def_l2, "def_l3": def_l3,
    }

    # 4. Media Type Webhook for Level 2 Automatic Execution (plus internal log fallback)
    def ensure_mt(name: str, spec: dict, *, saved_id: str | None = None, aliases: list[str] | None = None) -> str:
        cand_names = [name] + [a for a in (aliases or []) if a != name]
        found: dict[str, dict] = {}
        for nm in cand_names:
            for row in zbx.call("mediatype.get", {"filter": {"name": nm}, "output": ["mediatypeid", "name", "type"]}):
                found[str(row["mediatypeid"])] = row
        if saved_id:
            by_id = zbx.call("mediatype.get", {"mediatypeids": [str(saved_id)], "output": ["mediatypeid", "name", "type"]})
            if by_id:
                sid = str(by_id[0]["mediatypeid"])
                others = [mid for mid in found if mid != sid]
                if others:
                    raise RuntimeError(f"Collision: saved mediatypeid={sid} conflicts with named match {sorted(others)}")
                zbx.call("mediatype.update", {"mediatypeid": sid, "name": name, "status": 0, **spec})
                return sid
        if len(found) > 1:
            raise RuntimeError(f"Ambiguous mediatype matches for {name!r}: {sorted(found)}")
        if len(found) == 1:
            mid = next(iter(found))
            zbx.call("mediatype.update", {"mediatypeid": mid, "name": name, "status": 0, **spec})
            return mid
        return str(zbx.call("mediatype.create", {"name": name, "status": 0, **spec})["mediatypeids"][0])

    default_templates = [
        {
            "eventsource": 0, "recovery": 0,
            "subject": "[{EVENT.SEVERITY}] {HOST.NAME}: {EVENT.NAME}",
            "message": "Event #{EVENT.ID} | Host: {HOST.NAME} | Severity: {EVENT.SEVERITY} | Time: {EVENT.DATE} {EVENT.TIME} | {EVENT.NAME}",
        },
        {
            "eventsource": 0, "recovery": 1,
            "subject": "[RESOLVED] {HOST.NAME}: {EVENT.NAME}",
            "message": "Resolved Event #{EVENT.ID} | Host: {HOST.NAME} | Duration: {EVENT.DURATION} | {EVENT.NAME}",
        },
    ]

    prev_mt = prev_objs.get("mediatypes") or {}
    mt_l2 = ensure_mt("Phản ứng tự động cấp 2", {
        "type": 4,  # Webhook
        "script": webhook_js("/api/l2-auto", token),
        "parameters": [
            {"name": "event_id", "value": "{EVENT.ID}"},
            {"name": "actor", "value": "zabbix-action-auto"},
        ],
        "message_templates": default_templates,
        "timeout": "30s",
        "maxsessions": 1,
        "maxattempts": 1,
    }, saved_id=prev_mt.get("l2_auto"), aliases=["V3 - Phản ứng tự động Cấp 2"])
    mt_log = ensure_mt("Nhật ký cảnh báo nội bộ", {
        "type": 4,
        "script": 'var p=JSON.parse(value); Zabbix.log(3, "[V3-ALERT] level=" + p.level + " event=" + p.event + " host=" + p.host + " name=" + p.name); return "logged";',
        "parameters": [
            {"name": "level", "value": "{EVENT.SEVERITY}"},
            {"name": "event", "value": "{EVENT.ID}"},
            {"name": "host", "value": "{HOST.NAME}"},
            {"name": "name", "value": "{EVENT.NAME}"},
        ],
        "message_templates": default_templates,
        "timeout": "10s",
    }, saved_id=prev_mt.get("alert_log"), aliases=["V3 - Nhật ký cảnh báo nội bộ"])
    saved["mediatypes"] = {"l2_auto": mt_l2, "alert_log": mt_log}

    # If --telegram-chat-id provided: inspect recent Telegram alert errors & configure clean self-contained Bot API script
    if tg and telegram_chat_id:
        try:
            recent_tg_alerts = zbx.call("alert.get", {
                "mediatypeids": [str(tg["mediatypeid"])],
                "output": ["alertid", "eventid", "clock", "sendto", "status", "error", "subject"],
                "sortfield": "alertid",
                "sortorder": "DESC",
                "limit": 5,
            })
            if recent_tg_alerts:
                print("Recent Telegram alerts (diagnostic):")
                for a in recent_tg_alerts:
                    print(f"  alert={a['alertid']} ev={a['eventid']} status={a['status']} sendto={a['sendto']!r} err={a['error']!r}")
        except Exception as e:
            print("Note reading recent Telegram alerts:", e)

        existing_tg_params = {p["name"]: p["value"] for p in (tg.get("parameters") or []) if "name" in p}
        has_token = bool(existing_tg_params.get("Token", "").strip())
        tg_params = [
            {"name": "Message", "value": "{ALERT.MESSAGE}"},
            {"name": "ParseMode", "value": ""},
            {"name": "Subject", "value": "{ALERT.SUBJECT}"},
            {"name": "To", "value": "{ALERT.SENDTO}"},
            {"name": "Token", "value": existing_tg_params.get("Token", "")},
        ]
        tg_script = (
            "var p = JSON.parse(value);\n"
            'if (!p.Token) { throw "Missing Telegram Bot Token"; }\n'
            'if (!p.To) { throw "Missing Telegram Chat ID (To)"; }\n'
            'var text = (p.Subject ? p.Subject + "\\n\\n" : "") + (p.Message || "");\n'
            "var body = { chat_id: String(p.To).trim(), text: text.substring(0, 4000) };\n"
            "if (p.ParseMode) { body.parse_mode = p.ParseMode; }\n"
            "var req = new HttpRequest();\n"
            'req.addHeader("Content-Type: application/json; charset=utf-8");\n'
            'var raw = req.post("https://api.telegram.org/bot" + String(p.Token).trim() + "/sendMessage", JSON.stringify(body));\n'
            "var out = JSON.parse(raw);\n"
            'if (req.getStatus() !== 200 || !out.ok) { throw "Telegram API error: " + raw; }\n'
            'return JSON.stringify({ok: true});\n'
        )
        zbx.call("mediatype.update", {
            "mediatypeid": str(tg["mediatypeid"]),
            "status": 0,
            "process_tags": 0,
            "show_event_menu": 0,
            "timeout": "20s",
            "maxattempts": 3,
            "script": tg_script,
            "parameters": tg_params,
            "message_templates": default_templates,
        })
        tg["status"] = "0"
        print(f"Enabled Telegram media type #{tg['mediatypeid']} (Token present={has_token}, process_tags=0) & attaching chat {telegram_chat_id} to Admin.")
        if has_token and telegram_chat_id:
            config.STATE_DIR.mkdir(parents=True, exist_ok=True)
            config.TELEGRAM_CRED_FILE.write_text(
                json.dumps({"token": existing_tg_params.get("Token", "").strip(), "chat_id": telegram_chat_id}) + "\n",
                encoding="utf-8",
            )
            config.TELEGRAM_CRED_FILE.chmod(0o600)
            print("Synced Telegram credentials (chmod 600) for L3 manual/Undo notifications.")
        if not has_token:
            print("WARNING: Telegram Bot Token is EMPTY in Zabbix DB! Please paste it into Alerts -> Media types -> Telegram -> Token -> Update.")

    # Attach media types to Admin (userid=1) without overwriting existing unrelated media
    admin_user = zbx.call("user.get", {"userids": ["1"], "selectMedias": "extend", "output": ["userid"]})[0]
    existing_medias = admin_user.get("medias") or []
    existing_mtids = {str(m["mediatypeid"]) for m in existing_medias}
    new_medias = []
    tg_mid = str(tg["mediatypeid"]) if tg else ""
    tg_updated = False
    for m in existing_medias:
        mid_s = str(m["mediatypeid"])
        if telegram_chat_id and tg_mid and mid_s == tg_mid:
            new_medias.append({"mediatypeid": tg_mid, "sendto": telegram_chat_id, "active": "0", "severity": "63", "period": "1-7,00:00-24:00"})
            tg_updated = True
        else:
            new_medias.append({"mediatypeid": m["mediatypeid"], "sendto": m["sendto"], "active": m["active"], "severity": m["severity"], "period": m["period"]})
    if telegram_chat_id and tg_mid and not tg_updated:
        new_medias.append({"mediatypeid": tg_mid, "sendto": telegram_chat_id, "active": "0", "severity": "63", "period": "1-7,00:00-24:00"})
    for mid in (mt_l2, mt_log):
        if mid not in existing_mtids:
            new_medias.append({"mediatypeid": mid, "sendto": "local-v3", "active": "0", "severity": "63", "period": "1-7,00:00-24:00"})
    zbx.call("user.update", {"userid": "1", "medias": new_medias})

    # 5. Native Trigger Actions (with Problem is not suppressed -> honors Maintenance Window!)
    def ensure_action(
        name: str,
        filter_spec: dict,
        operations: list,
        recovery_ops: list | None = None,
        *,
        saved_id: str | None = None,
        aliases: list[str] | None = None,
    ) -> str:
        cand_names = [name] + [a for a in (aliases or []) if a != name]
        found: dict[str, dict] = {}
        for nm in cand_names:
            for row in zbx.call("action.get", {"filter": {"name": nm, "eventsource": 0}, "output": ["actionid", "name", "eventsource"]}):
                found[str(row["actionid"])] = row
        payload = {
            "name": name,
            "eventsource": 0,
            "status": 0,
            "esc_period": "1m",
            "filter": filter_spec,
            "operations": operations,
        }
        if recovery_ops:
            payload["recovery_operations"] = recovery_ops
        if saved_id:
            by_id = zbx.call("action.get", {"actionids": [str(saved_id)], "output": ["actionid", "name", "eventsource"]})
            if by_id:
                sid = str(by_id[0]["actionid"])
                if str(by_id[0].get("eventsource", "0")) != "0":
                    raise RuntimeError(f"Saved actionid={sid} has eventsource={by_id[0].get('eventsource')} != 0")
                others = [aid for aid in found if aid != sid]
                if others:
                    raise RuntimeError(f"Collision: saved actionid={sid} conflicts with named match {sorted(others)}")
                upd = dict(payload)
                upd.pop("eventsource")
                zbx.call("action.update", {"actionid": sid, **upd})
                return sid
        if len(found) > 1:
            raise RuntimeError(f"Ambiguous action matches for {name!r}: {sorted(found)}")
        if len(found) == 1:
            aid = next(iter(found))
            upd = dict(payload)
            upd.pop("eventsource")
            zbx.call("action.update", {"actionid": aid, **upd})
            return aid
        return str(zbx.call("action.create", payload)["actionids"][0])

    def notify_op(step_from=1, step_to=1, mediatypeid=None, *, recovery: bool = False, level_num: int = 0):
        if recovery:
            if level_num == 1:
                subj = "✅ [ĐÃ ỔN ĐỊNH - CẤP 1] {EVENT.NAME}"
                status_line = "Chỉ số cảnh báo sớm đã trở về mức bình thường."
            elif level_num == 2:
                subj = "✅ [ĐÃ PHỤC HỒI - CẤP 2] {EVENT.NAME}"
                status_line = "Phản ứng tự động đã đưa hệ thống về trạng thái bình thường."
            else:
                subj = "☑️ [ĐÃ ĐÓNG SỰ CỐ - CẤP 3] {EVENT.NAME}"
                status_line = "Quản trị viên đã đóng sự cố Cấp độ 3 trên Zabbix."
            msg = (
                "Sự kiện: #{EVENT.ID} | Thiết bị: {HOST.NAME}\n"
                "Kéo dài: {EVENT.DURATION} | Lúc: {EVENT.RECOVERY.DATE} {EVENT.RECOVERY.TIME}\n"
                f"Trạng thái: {status_line}"
            )
        elif level_num == 1:
            subj = "⚠️ [CẤP 1 - CẢNH BÁO] {EVENT.NAME}"
            msg = (
                "Sự kiện: #{EVENT.ID} | Thiết bị: {HOST.NAME}\n"
                "Thời điểm: {EVENT.DATE} {EVENT.TIME}\n"
                "Chi tiết: {TRIGGER.DESCRIPTION}"
            )
        elif level_num == 2:
            subj = "🟠 [CẤP 2 - PHẢN ỨNG TỰ ĐỘNG] {EVENT.NAME}"
            msg = (
                "Sự kiện: #{EVENT.ID} | Thiết bị: {HOST.NAME}\n"
                "Thời điểm: {EVENT.DATE} {EVENT.TIME}\n"
                "Chi tiết: {TRIGGER.DESCRIPTION}"
            )
        else:
            subj = "🔴 [CẤP 3 - NGHIÊM TRỌNG] {EVENT.NAME}"
            msg = (
                "Sự kiện: #{EVENT.ID} | Thiết bị: {HOST.NAME}\n"
                "Thời điểm: {EVENT.DATE} {EVENT.TIME}\n"
                "Chi tiết: {TRIGGER.DESCRIPTION}"
            )
        op = {
            "operationtype": 0,
            "opmessage_usr": [{"userid": "1"}],
            "opmessage": {
                "default_msg": 0,
                "subject": subj,
                "message": msg,
                "mediatypeid": mediatypeid or "0",
            },
        }
        if not recovery:
            op["esc_step_from"] = step_from
            op["esc_step_to"] = step_to
            op["esc_period"] = "0"
        return op

    def alert_ops(*, recovery: bool = False, level_num: int = 0):
        ops = [notify_op(1, 1, mt_log, recovery=recovery, level_num=level_num)]
        # Attach Telegram automatically ONLY when Telegram Media Type is actually enabled (status=="0")
        if tg and str(tg.get("status")) == "0":
            ops.append(notify_op(1, 1, str(tg["mediatypeid"]), recovery=recovery, level_num=level_num))
        return ops

    # ZBX_CONDITION_TYPE_SUPPRESSED (16) + CONDITION_OPERATOR_NO (11) => Problem is not suppressed (honors Maintenance Window!)
    # Notice: value MUST NOT be passed for conditiontype 16 in Zabbix 7.0 CAction!
    prev_act = prev_objs.get("actions") or {}
    act_l1 = ensure_action(
        "Cấp 1 – Chỉ cảnh báo",
        {"evaltype": 1, "conditions": [
            {"conditiontype": 4, "operator": 0, "value": "2"},   # Severity = Warning
            {"conditiontype": 16, "operator": 11},               # Problem is not suppressed
            {"conditiontype": 26, "operator": 0, "value": "1", "value2": "level"},
        ]},
        alert_ops(level_num=1),
        alert_ops(recovery=True, level_num=1),
        saved_id=prev_act.get("l1"),
        aliases=["V3 - Cấp độ 1 (Warning - Chỉ cảnh báo)"],
    )
    act_l2 = ensure_action(
        "Cấp 2 – Cảnh báo và phản ứng tự động",
        {"evaltype": 1, "conditions": [
            {"conditiontype": 4, "operator": 0, "value": "4"},   # Severity = High
            {"conditiontype": 16, "operator": 11},               # Problem is not suppressed (Maintenance!)
            {"conditiontype": 26, "operator": 0, "value": "2", "value2": "level"},
        ]},
        alert_ops(level_num=2) + [notify_op(1, 1, mt_l2, level_num=2)],
        alert_ops(recovery=True, level_num=2),
        saved_id=prev_act.get("l2"),
        aliases=["V3 - Cấp độ 2 (High - Cảnh báo & Phản ứng tự động)"],
    )
    act_l3 = ensure_action(
        "Cấp 3 – Cảnh báo khẩn cấp và chờ xử lý thủ công",
        {"evaltype": 1, "conditions": [
            {"conditiontype": 4, "operator": 0, "value": "5"},   # Severity = Disaster
            {"conditiontype": 16, "operator": 11},               # Problem is not suppressed
            {"conditiontype": 26, "operator": 0, "value": "3", "value2": "level"},
        ]},
        # L2 is independent of L3 (no Depends on), so Action L2 always handles temp-block without race condition!
        alert_ops(level_num=3),
        alert_ops(recovery=True, level_num=3),
        saved_id=prev_act.get("l3"),
        aliases=["V3 - Cấp độ 3 (Disaster - Cảnh báo khẩn & Chờ xử lý thủ công)"],
    )
    saved["actions"] = {"l1": act_l1, "l2": act_l2, "l3": act_l3}

    # 6. Global Scripts (Scope = 4 Manual event action -> appears in Monitoring -> Problems & History!)
    prev_scripts = prev_objs.get("scripts") or {}
    protected_script_ids = {str(v) for v in prev_scripts.values() if v}

    def ensure_script(name: str, spec: dict, *, saved_id: str | None = None) -> str:
        ex = zbx.call("script.get", {"filter": {"name": name}, "output": ["scriptid", "name"]})
        found = {str(r["scriptid"]): r for r in ex}
        if saved_id:
            by_id = zbx.call("script.get", {"scriptids": [str(saved_id)], "output": ["scriptid", "name"]})
            if by_id:
                sid = str(by_id[0]["scriptid"])
                others = [k for k in found if k != sid]
                if others:
                    raise RuntimeError(f"Collision: saved scriptid={sid} conflicts with named match {sorted(others)}")
                zbx.call("script.update", {"scriptid": sid, "name": name, **spec})
                return sid
        if len(found) > 1:
            raise RuntimeError(f"Ambiguous script matches for {name!r}: {sorted(found)}")
        if len(found) == 1:
            sid = next(iter(found))
            zbx.call("script.update", {"scriptid": sid, "name": name, **spec})
            return sid
        return str(zbx.call("script.create", {"name": name, **spec})["scriptids"][0])

    admin_ug = ugroups["Zabbix administrators"]
    linux_hg = hgroups.get("Linux servers", "0")
    win_hg = hgroups.get("Windows servers", "0")

    # Remove earlier renamed & Host-scope v3 scripts so ONLY the 4 clean Event-scope scripts exist
    old_v3_names = [
        "Xử lý Cấp độ 3 - Chặn & giới hạn DoS (WEB-SRV)",
        "Xử lý Cấp độ 3 - Hạn chế RDP / Cô lập WIN-CLIENT",
        "Xem lịch sử & kết quả xử lý sự cố",
        "Hoàn tác thao tác xử lý (nhập mã Action ID)",
        "Cấp 3: Chặn & giới hạn DoS",
        "Cấp 3: Xử lý RDP / Cô lập",
        "Xem lịch sử sự cố",
        "Hoàn tác thao tác",
        "Xem biện pháp đang hiệu lực",
        "Hoàn tác trên Host",
    ]
    for old_name in old_v3_names:
        ex_old = zbx.call("script.get", {"filter": {"name": old_name}, "output": ["scriptid", "name"]})
        if len(ex_old) > 1:
            print("Note skipping ambiguous old script delete:", old_name, [r["scriptid"] for r in ex_old])
            continue
        if len(ex_old) == 1:
            cand_sid = str(ex_old[0]["scriptid"])
            if cand_sid in protected_script_ids:
                print("Note skipping protected active script id:", cand_sid, old_name)
                continue
            try:
                zbx.call("script.delete", [cand_sid])
            except Exception as e:
                print("Note removing old script", old_name, e)

    action_id_regex = "^(AUTO|L[23](DOS|RDP|ISO|DEF)-[A-Za-z0-9_-]{2,24})$"

    # Event Scope ONLY (scope=4): appears in Monitoring -> Problems & History (1-to-1 event context!)
    s_ai = ensure_script("Phân tích sự cố bằng AI", {
        "type": 6, "scope": 4, "menu_path": "Phân tích AI",
        "url": "zabbix.php?action=securitylab.ai.view&mode=incident&event_id={EVENT.ID}",
        "new_window": 0,  # Open in SAME browser tab
        "host_access": 2, "usrgrpid": "0", "groupid": "0",
    }, saved_id=prev_scripts.get("ai"))
    s_l3 = ensure_script("Xử lý sự cố (Cấp độ 3)", {
        "type": 5, "scope": 4, "menu_path": "Phản ứng sự cố",
        "command": webhook_js("/api/l3-manual", token),
        "parameters": [{"name": "event_id", "value": "{EVENT.ID}"}, {"name": "actor", "value": "{USER.USERNAME}"}],
        "host_access": 3, "usrgrpid": admin_ug, "groupid": "0", "timeout": "30s",
        "confirmation": "Xác nhận xử lý Cấp độ 3 cho sự cố #{EVENT.ID} trên {HOST.NAME}? Hệ thống sẽ xác minh mức Disaster, áp dụng biện pháp phòng thủ tương ứng (chặn DoS, hạn chế RDP hoặc cô lập mạng) và vẫn giữ đường quản trị.",
    }, saved_id=prev_scripts.get("l3_manual"))
    s_hist = ensure_script("Xem lịch sử phản ứng", {
        "type": 5, "scope": 4, "menu_path": "Phản ứng sự cố",
        "command": webhook_js("/api/history", token),
        "parameters": [{"name": "event_id", "value": "{EVENT.ID}"}, {"name": "actor", "value": "{USER.USERNAME}"}],
        "host_access": 2, "usrgrpid": "0", "groupid": "0", "timeout": "15s",
    }, saved_id=prev_scripts.get("history"))
    s_undo = ensure_script("Hoàn tác biện pháp xử lý", {
        "type": 5, "scope": 4, "menu_path": "Phản ứng sự cố",
        "command": webhook_js("/api/undo", token, include_action_id=True),
        "parameters": [
            {"name": "event_id", "value": "{EVENT.ID}"},
            {"name": "actor", "value": "{USER.USERNAME}"},
            {"name": "action_id", "value": "{MANUALINPUT}"},
        ],
        "manualinput": 1,
        "manualinput_prompt": "Nhập mã thao tác cần gỡ (ví dụ: L3DOS-2031-A1B2) hoặc giữ AUTO nếu sự cố chỉ có duy nhất 1 biện pháp đang hiệu lực:",
        "manualinput_validator_type": 0,
        "manualinput_validator": action_id_regex,
        "manualinput_default_value": "AUTO",
        "host_access": 3, "usrgrpid": admin_ug, "groupid": "0", "timeout": "30s",
        "confirmation": "Xác nhận gỡ biện pháp phòng thủ của sự cố #{EVENT.ID} trên {HOST.NAME}? Nếu có từ 2 biện pháp đang cùng hiệu lực, chế độ AUTO sẽ từ chối và yêu cầu nhập đích danh mã thao tác.",
    }, saved_id=prev_scripts.get("undo"))

    saved["scripts"] = {
        "ai": s_ai, "l3_manual": s_l3, "history": s_hist, "undo": s_undo,
    }

    config.STATE_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(saved, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    STATE_FILE.chmod(0o600)

    # Seed Trapper items with initial 0 so L3 triggers immediately evaluate OK (never UNKNOWN).
    # Wait up to 15s for Zabbix Server config cache sync if items were just created.
    import time
    from response_v3 import targets as v3_targets
    print("\nSeeding Zabbix Trapper repeat counters with 0...")
    pending = list(config.REPEAT_TRAPPER_KEYS.values())
    for attempt in range(8):
        still = []
        for h_name, k_name in pending:
            try:
                res = v3_targets.zabbix_trapper_send(h_name, k_name, 0)
                if res.get("ok"):
                    print(f"  Seeded {h_name}:{k_name}=0 ({res.get('info')})")
                else:
                    still.append((h_name, k_name))
            except Exception as exc:
                still.append((h_name, k_name))
                if attempt == 7:
                    print(f"  Warning seeding {h_name}:{k_name}: {exc}")
        pending = still
        if not pending:
            break
        if attempt == 0:
            print("  Waiting for Zabbix Server config cache to load new Trapper items (~10s)...")
        time.sleep(2)
    if pending:
        print("  Note: Trapper items pending cache sync (will seed on first reload):", pending)

    print("\n=== ZABBIX V3 PROVISIONING COMPLETE ===")
    print(json.dumps(saved, indent=2, ensure_ascii=False))


def rollback_all(zbx: ZbxAdmin):
    if not STATE_FILE.exists():
        raise RuntimeError(f"State file not found: {STATE_FILE}")
    saved = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    for aid in (saved.get("actions") or {}).values():
        try:
            zbx.call("action.update", {"actionid": str(aid), "status": 1})
        except Exception as e:
            print("Note disabling v3 action", aid, e)
    for tid in (saved.get("triggers") or {}).values():
        try:
            zbx.call("trigger.update", {"triggerid": str(tid), "status": 1})
        except Exception as e:
            print("Note disabling v3 trigger", tid, e)
    for mid in (saved.get("mediatypes") or {}).values():
        try:
            zbx.call("mediatype.update", {"mediatypeid": str(mid), "status": 1})
        except Exception as e:
            print("Note disabling v3 mediatype", mid, e)
    sids = [str(x) for x in (saved.get("scripts") or {}).values()]
    if sids:
        try:
            zbx.call("script.delete", sids)
        except Exception as e:
            print("Note removing v3 scripts:", e)
if __name__ == "__main__":
    raise SystemExit("Reference only. See docs/CONFIGURATION.md")
