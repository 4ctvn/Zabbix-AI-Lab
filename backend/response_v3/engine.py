"""Core 3-level incident response & undo orchestrator with strict server-side gates.

Never trusts frontend severity/tag parameters. Always re-verifies Event ID, Host,
Trigger tags, Maintenance/Suppression, Severity, and live endpoint state directly.
Never calls DeepSeek AI.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import time

from response_v3 import config, ledger

EVENT_ID_RE = re.compile(r"^[1-9][0-9]{0,18}$")
ACTION_ID_RE = re.compile(r"^[A-Z0-9_-]{4,40}$")
ALLOWED_SCENARIOS = {"dos", "rdp", "defender"}

MEASURE_LABELS = {
    "dos_l2_temp_block": "Chặn tạm IP tấn công DoS (180s)",
    "dos_l3_hard_block_ratelimit": "Chặn cứng IP & giới hạn tốc độ DoS",
    "rdp_l2_temp_block": "Chặn tạm IP brute-force RDP (180s)",
    "rdp_l3_restrict_port3389": "Khóa cổng RDP 3389 từ vùng TEST",
    "defender_l2_reenable_rtp": "Tự động bật lại Real-time Protection",
    "defender_l3_isolate_host": "Cô lập mạng có kiểm soát WIN-CLIENT",
    "dos_l2_restart_apache": "Khởi động lại dịch vụ Apache",
}

EXEC_LABELS = {
    "success": "Thành công",
    "failed": "Thất bại",
    "rejected": "Bị từ chối",
}

VERIFY_LABELS = {
    "verified": "Đã xác minh",
    "failed": "Chưa xác minh",
    "not_applicable": "Không áp dụng",
}

UNDO_STATE_LABELS = {
    "active": "Đang hiệu lực",
    "undone": "Đã hoàn tác",
    "expired": "Đã hết hạn",
    "non_reversible": "Không áp dụng hoàn tác",
    "n/a": "Đã hoàn tất",
}


def measure_label(measure: str) -> str:
    if measure in MEASURE_LABELS:
        return MEASURE_LABELS[measure]
    if measure.startswith("undo_"):
        base = measure[5:]
        return f"Hoàn tác: {MEASURE_LABELS.get(base, base)}"
    return measure


def _vi_exec(status: str) -> str:
    return EXEC_LABELS.get(str(status), str(status))


def _vi_verify(status: str) -> str:
    return VERIFY_LABELS.get(str(status), str(status))


def _vi_undo_state(state: str) -> str:
    return UNDO_STATE_LABELS.get(str(state), str(state))


@contextmanager
def engine_lock(lock_path: Path | None = None):
    path = Path(lock_path) if lock_path else config.LOCK_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            try:
                yield True
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


class ResponseEngine:
    def __init__(self, *, zabbix_api=None, target_ops=None, db_path: Path | None = None, lock_path: Path | None = None):
        if zabbix_api is None or target_ops is None or db_path is None or lock_path is None:
            raise RuntimeError("Public edition requires simulated targets, API and isolated state")
        self.api = zabbix_api
        self.targets = target_ops
        self.db_path = db_path
        self.lock_path = lock_path

    # ---- Server-side Zabbix verification (never trust client-passed tags/severity) ----

    def fetch_event_context(self, event_id: str) -> dict:
        if not isinstance(event_id, str) or not EVENT_ID_RE.fullmatch(event_id):
            raise ValueError("Event ID không hợp lệ.")
        events = self.api("event.get", {
            "eventids": [event_id],
            "source": 0,
            "object": 0,
            "value": 1,
            "output": ["eventid", "objectid", "clock", "name", "severity", "r_eventid", "suppressed", "acknowledged"],
            "selectHosts": ["hostid", "host", "name", "maintenance_status"],
            "selectTags": "extend",
        })
        if len(events) != 1 or str(events[0].get("eventid")) != event_id:
            raise ValueError(f"Không tìm thấy sự kiện Problem #{event_id} trên Zabbix.")
        ev = events[0]
        hosts = ev.get("hosts") or []
        if len(hosts) != 1:
            raise ValueError(f"Sự kiện #{event_id} không gắn đúng một thiết bị duy nhất.")
        host = hosts[0]
        hostid = str(host["hostid"])
        host_name = str(host.get("name") or host.get("host") or config.HOST_BY_ID.get(hostid, hostid))
        tags = {str(t["tag"]): str(t.get("value", "")) for t in (ev.get("tags") or [])}
        scenario = tags.get("scenario", "")
        level_tag = tags.get("level", "")
        trigger_id = str(ev["objectid"])
        # Fetch active problem & trigger state
        probs = self.api("problem.get", {
            "eventids": [event_id],
            "source": 0,
            "object": 0,
            "output": ["eventid", "suppressed", "severity", "r_eventid"],
        })
        trigs = self.api("trigger.get", {
            "triggerids": [trigger_id],
            "output": ["triggerid", "description", "priority", "status", "state", "value"],
        })
        trig = trigs[0] if trigs else {}
        is_open = (str(ev.get("r_eventid", "0")) == "0") and bool(probs)
        suppressed = str(ev.get("suppressed", "0")) != "0" or (bool(probs) and str(probs[0].get("suppressed", "0")) != "0")
        in_maintenance = str(host.get("maintenance_status", "0")) != "0"

        # Find related open/recent events on same host & scenario within 30 minutes
        clock = int(ev["clock"])
        related = []
        if scenario in ALLOWED_SCENARIOS:
            try:
                rel_rows = self.api("event.get", {
                    "hostids": [hostid],
                    "source": 0,
                    "object": 0,
                    "value": 1,
                    "time_from": max(0, clock - 180),
                    "time_till": clock + 15,
                    "tags": [{"tag": "scenario", "value": scenario, "operator": 1}],
                    "output": ["eventid"],
                })
                related = [str(r["eventid"]) for r in rel_rows if str(r["eventid"]) != event_id]
            except Exception:
                related = []

        return {
            "event_id": event_id,
            "trigger_id": trigger_id,
            "hostid": hostid,
            "host_name": host_name,
            "name": str(ev.get("name", "")),
            "severity": int(ev.get("severity", 0)),
            "clock": clock,
            "is_open": is_open,
            "r_eventid": str(ev.get("r_eventid", "0")),
            "suppressed": suppressed,
            "in_maintenance": in_maintenance,
            "tags": tags,
            "scenario": scenario,
            "level_tag": level_tag,
            "trigger_enabled": str(trig.get("status", "1")) == "0",
            "trigger_value": str(trig.get("value", "0")),
            "related_events": related,
        }

    def _validate_gates(self, ctx: dict, *, required_level: int, expected_scenario: str | None = None) -> None:
        scenario = ctx["scenario"]
        if scenario not in ALLOWED_SCENARIOS:
            raise ValueError("TỪ CHỐI: Sự kiện này không thuộc 3 kịch bản phản ứng an ninh (thiếu tag scenario: dos/rdp/defender).")
        if expected_scenario and scenario != expected_scenario:
            raise ValueError(f"TỪ CHỐI: Sai kịch bản (sự kiện là '{scenario}', thao tác yêu cầu '{expected_scenario}').")
        if ctx["hostid"] != config.SCENARIO_HOSTS[scenario]:
            raise ValueError(f"TỪ CHỐI: Thiết bị {ctx['host_name']} không khớp phạm vi kịch bản '{scenario}'.")
        if not ctx["is_open"]:
            raise ValueError(f"TỪ CHỐI: Sự kiện #{ctx['event_id']} đã đóng/phục hồi (r_eventid={ctx['r_eventid']}).")
        if ctx["in_maintenance"] or ctx["suppressed"]:
            raise ValueError(f"TỪ CHỐI: Thiết bị {ctx['host_name']} đang trong cửa sổ bảo trì (Maintenance) hoặc sự kiện đang bị tạm ẩn.")
        if not ctx["trigger_enabled"]:
            raise ValueError(f"TỪ CHỐI: Trigger #{ctx['trigger_id']} đã bị vô hiệu hóa.")
        if required_level == 2:
            if ctx["severity"] < 4 and ctx["level_tag"] != "2":
                raise ValueError(f"TỪ CHỐI: Sự kiện mới ở mức độ {ctx['severity']} (không đạt Cấp 2 High).")
        elif required_level == 3:
            if ctx["severity"] < 5 and ctx["level_tag"] != "3":
                raise ValueError(
                    f"TỪ CHỐI: Sự kiện đang ở mức độ {ctx['severity']} (chưa leo thang lên Cấp 3 Disaster). "
                    "Chỉ cho phép thực thi thủ công khi sự cố đã đạt Cấp độ 3."
                )

    def _notify_telegram(self, text: str) -> dict | None:
        fn = getattr(self.targets, "telegram_send", None)
        if not fn:
            return None
        try:
            return fn(text)
        except Exception:
            return {"ok": False}

    def _send_repeat_trapper(self, scenario: str, value: int) -> dict | None:
        spec = config.REPEAT_TRAPPER_KEYS.get(scenario)
        if not spec:
            return None
        host, key = spec
        try:
            return self.targets.zabbix_trapper_send(host, key, int(value))
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _is_l3_already_open(self, scenario: str) -> bool:
        tid = config.L3_TRIGGER_IDS.get(scenario)
        if not tid:
            return False
        try:
            probs = self.api("problem.get", {"objectids": [tid], "output": ["eventid"]})
            return bool(probs)
        except Exception:
            return False

    def _manual_reset_ts(self, scenario: str) -> int:
        try:
            path = Path(self.db_path).parent / "repeat_reset.json" if self.db_path else config.REPEAT_RESET_FILE
            if not path.is_file():
                return 0
            data = json.loads(path.read_text(encoding="utf-8"))
            return max(int(data.get(scenario) or 0), int(data.get("all") or 0))
        except Exception:
            return 0

    def _next_repeat_count(self, scenario: str, host: str) -> int:
        """Count ALL verified counted L2 waves in REPEAT_WINDOW_SECONDS (or since manual lab reset).
        Never auto-resets after L3 escalation: a 3rd/4th repeat attack in 5m still escalates to L3!"""
        now_ts = int(time.time())
        cutoff = max(now_ts - config.REPEAT_WINDOW_SECONDS, self._manual_reset_ts(scenario))
        rows = ledger.list_for_host(host, limit=25, db_path=self.db_path, readonly=True)
        prior = 0
        for r in rows:
            if int(r.get("executed_ts") or 0) <= cutoff:
                break
            if r["scenario"] != scenario or r["operation"] != "apply" or r["level"] != 2:
                continue
            if r["exec_status"] != "success" or r["verify_status"] != "verified":
                continue
            details = r.get("exec_details") or {}
            if details.get("repeat_counted"):
                prior += 1
        return prior + 1

    def _emit_repeat_signal(self, scenario: str, host: str, *, count_repeat: bool) -> dict:
        """Push exact running count (1, 2, ...) to Zabbix Trapper; auto-disarm to 0 after triggering L3."""
        if not count_repeat or self._is_l3_already_open(scenario):
            return {"counted": False, "escalated": False, "reason": "l3_already_open_or_nocount"}
        cnt = self._next_repeat_count(scenario, host)
        res = self._send_repeat_trapper(scenario, cnt)
        escalated = cnt >= config.REPEAT_ESCALATE_THRESHOLD
        disarm_res = None
        if escalated:
            if config.REPEAT_DISARM_DELAY_SECONDS > 0:
                time.sleep(config.REPEAT_DISARM_DELAY_SECONDS)
            disarm_res = self._send_repeat_trapper(scenario, 0)
        return {
            "counted": True,
            "count": cnt,
            "escalated": escalated,
            "trapper": res,
            "disarm": disarm_res,
        }

    # ---- Level 2 Automatic Response ----

    def run_level2(self, event_id: str, *, actor: str = "zabbix-action-auto") -> dict:
        with engine_lock(self.lock_path) as locked:
            if not locked:
                return {"ok": False, "status": "busy", "message": "Đang có thao tác phản ứng khác thực thi, bỏ qua để tránh xung đột."}
            ledger.refresh_expired(db_path=self.db_path)
            try:
                ctx = self.fetch_event_context(event_id)
                self._validate_gates(ctx, required_level=2)
            except ValueError as exc:
                return {"ok": False, "status": "rejected", "message": str(exc)}

            scenario = ctx["scenario"]
            host = ctx["host_name"]
            is_l3_escalation = (ctx["severity"] >= 5 or ctx["level_tag"] == "3")

            if ledger.has_successful_apply(event_id, 2, db_path=self.db_path):
                return {"ok": True, "status": "noop", "message": f"Sự kiện #{event_id} đã có biện pháp Cấp 2 thực thi thành công trước đó (chống lặp)."}

            # When invoked via Level 3 Action (ensure-L2-first if L3 jumped ahead of L2 via Trigger Dependency):
            # 1) Always disarm the repeat Trapper latch (push 0) so manually closing the L3 Disaster later never re-fires!
            # 2) Run temporary protection with count_repeat=False (--no-count) ONLY if not already active on this host.
            if is_l3_escalation:
                self._send_repeat_trapper(scenario, 0)
                now_ts = int(time.time())
                recent_host = [
                    r for r in ledger.list_for_host(host, limit=15, db_path=self.db_path, readonly=True)
                    if r["scenario"] == scenario and r["operation"] == "apply" and r["level"] == 2
                ]
                if scenario == "defender":
                    # If L2 already failed within the last 90s (e.g. Tamper Protection ON), don't spam retries
                    if any(r["exec_status"] == "failed" and (now_ts - int(r["executed_ts"])) < 90 for r in recent_host):
                        return {"ok": True, "status": "noop", "message": "Cấp 2 đã thử khôi phục thất bại trong 90 giây gần nhất; giữ nguyên Cấp 3 chờ xử lý thủ công."}
                else:
                    # DoS / RDP: if an active L2 block is already in effect on this host, don't duplicate
                    if any(r["undo_state"] == "active" for r in recent_host):
                        return {"ok": True, "status": "noop", "message": f"Thiết bị {host} đã có biện pháp chặn tạm Cấp 2 đang hiệu lực; giữ nguyên Cấp 3 chờ xử lý thủ công."}

            count_repeat = not is_l3_escalation
            if scenario == "dos":
                return self._exec_dos_l2(ctx, actor, count_repeat=count_repeat)
            if scenario == "rdp":
                return self._exec_rdp_l2(ctx, actor, count_repeat=count_repeat)
            return self._exec_defender_l2(ctx, actor, count_repeat=count_repeat)

    def _exec_dos_l2(self, ctx: dict, actor: str, *, count_repeat: bool = True) -> dict:
        event_id, host = ctx["event_id"], ctx["host_name"]
        before = self.targets.web_inspect()
        attacker_ip, evidence = self.targets.web_pick_attacker_ip(before)
        if not attacker_ip or (evidence.get("requests_60s", 0) < 20 and evidence.get("tcp80_connections", 0) < 10):
            rec = ledger.record_action(
                event_id=event_id, related_events=ctx["related_events"], scenario="dos", level=2,
                operation="apply", target_host=host, measure="dos_l2_temp_block",
                subject=attacker_ip or "unverified", before_state=before, actor=actor,
                exec_status="rejected", exec_details={"reason": "Chưa xác minh được nguồn DoS trong vùng TEST đủ ngưỡng."},
                verify_status="not_applicable", verify_details={}, reversible=False, db_path=self.db_path,
            )
            return {"ok": False, "status": "rejected", "action": rec, "message": "Từ chối chặn Cấp 2: chưa xác minh được IP nguồn bất thường hợp lệ trong phạm vi lab."}

        if config.UNDO_AUTO_SUPPRESS_SECONDS > 0:
            suppressed, until_ts = ledger.is_auto_suppressed("dos", host, attacker_ip, db_path=self.db_path)
            if suppressed:
                return {"ok": False, "status": "rejected", "message": f"Tạm dừng tự động chặn {attacker_ip} vì quản trị viên vừa hoàn tác (đến {ledger.now_iso(until_ts)})."}

        aid = ledger.new_action_id("L2DOS")
        try:
            res = self.targets.web_apply_l2(aid, attacker_ip, config.L2_TEMP_BLOCK_SECONDS)
            apache_note = {}
            if not before.get("apache_active"):
                apache_note = self.targets.web_restart_apache_if_down()
                ledger.record_action(
                    event_id=event_id, related_events=ctx["related_events"], scenario="dos", level=2,
                    operation="apply", target_host=host, measure="dos_l2_restart_apache",
                    subject="apache2", before_state={"apache_active": False}, actor=actor,
                    exec_status="success" if apache_note.get("apache_active") else "failed",
                    exec_details=apache_note, verify_status="verified" if apache_note.get("apache_active") else "failed",
                    verify_details=apache_note, reversible=False, db_path=self.db_path,
                )
            after = self.targets.web_inspect()
            verified = bool(res.get("verified")) and res.get("table") in (after.get("zbx_tables") or [])
            rep = self._emit_repeat_signal("dos", host, count_repeat=count_repeat) if verified else {"counted": False, "escalated": False}
            rec = ledger.record_action(
                action_id=aid, event_id=event_id, related_events=ctx["related_events"], scenario="dos", level=2,
                operation="apply", target_host=host, measure="dos_l2_temp_block",
                subject=attacker_ip, before_state={"req_per_sec": before.get("req_per_sec"), "evidence": evidence, "apache_active": before.get("apache_active")},
                actor=actor, exec_status="success",
                exec_details={**res, "apache_check": apache_note, "repeat_trapper": rep, "repeat_counted": rep.get("counted", False), "repeat_escalated": rep.get("escalated", False)},
                verify_status="verified" if verified else "failed", verify_details={"zbx_tables": after.get("zbx_tables"), "apache_active": after.get("apache_active")},
                reversible=True, expires_at=int(time.time()) + config.L2_TEMP_BLOCK_SECONDS, db_path=self.db_path,
            )
            return {"ok": True, "status": "success", "action": rec,
                    "message": f"[Cấp 2 - DoS] Đã chặn tạm {attacker_ip} cổng 80 trên {host} trong {config.L2_TEMP_BLOCK_SECONDS}s (Mã: {aid})."}
        except Exception as exc:
            rec = ledger.record_action(
                action_id=aid, event_id=event_id, related_events=ctx["related_events"], scenario="dos", level=2,
                operation="apply", target_host=host, measure="dos_l2_temp_block",
                subject=attacker_ip, before_state=before, actor=actor,
                exec_status="failed", exec_details={"error": str(exc)},
                verify_status="failed", verify_details={}, reversible=False, db_path=self.db_path,
            )
            return {"ok": False, "status": "failed", "action": rec, "message": f"Lỗi thực thi Cấp 2 DoS: {exc}"}

    def _exec_rdp_l2(self, ctx: dict, actor: str, *, count_repeat: bool = True) -> dict:
        event_id, host = ctx["event_id"], ctx["host_name"]
        before = self.targets.win_inspect_rdp()
        by_ip = before.get("by_ip") or {}
        if not by_ip:
            rec = ledger.record_action(
                event_id=event_id, related_events=ctx["related_events"], scenario="rdp", level=2,
                operation="apply", target_host=host, measure="rdp_l2_temp_block",
                subject="unverified", before_state=before, actor=actor,
                exec_status="rejected", exec_details={"reason": "Không tìm thấy bản ghi Event 4625 từ nguồn TEST hợp lệ."},
                verify_status="not_applicable", verify_details={}, reversible=False, db_path=self.db_path,
            )
            return {"ok": False, "status": "rejected", "action": rec, "message": "Từ chối chặn Cấp 2: không xác minh được IP nguồn 4625 hợp lệ trên WIN-CLIENT."}

        attacker_ip, info = max(by_ip.items(), key=lambda kv: kv[1]["count"])
        if info["count"] < 5 or info.get("rdp_or_network_count", 0) < 3:
            rec = ledger.record_action(
                event_id=event_id, related_events=ctx["related_events"], scenario="rdp", level=2,
                operation="apply", target_host=host, measure="rdp_l2_temp_block",
                subject=attacker_ip, before_state=info, actor=actor,
                exec_status="rejected", exec_details={"reason": "Số lần 4625 (LogonType 10/3) từ nguồn chưa đạt ngưỡng chặn."},
                verify_status="not_applicable", verify_details={}, reversible=False, db_path=self.db_path,
            )
            return {"ok": False, "status": "rejected", "action": rec, "message": f"Từ chối chặn {attacker_ip}: số lần thất bại RDP/Network chưa đủ ngưỡng."}

        if config.UNDO_AUTO_SUPPRESS_SECONDS > 0:
            suppressed, until_ts = ledger.is_auto_suppressed("rdp", host, attacker_ip, db_path=self.db_path)
            if suppressed:
                return {"ok": False, "status": "rejected", "message": f"Tạm dừng tự động chặn {attacker_ip} do quản trị viên vừa hoàn tác (đến {ledger.now_iso(until_ts)})."}

        aid = ledger.new_action_id("L2RDP")
        try:
            res = self.targets.win_apply_rdp_l2(aid, attacker_ip, config.L2_TEMP_BLOCK_SECONDS)
            verified = bool(res.get("verified"))
            rep = self._emit_repeat_signal("rdp", host, count_repeat=count_repeat) if verified else {"counted": False, "escalated": False}
            rec = ledger.record_action(
                action_id=aid, event_id=event_id, related_events=ctx["related_events"], scenario="rdp", level=2,
                operation="apply", target_host=host, measure="rdp_l2_temp_block",
                subject=attacker_ip, before_state=info, actor=actor,
                exec_status="success",
                exec_details={**res, "repeat_trapper": rep, "repeat_counted": rep.get("counted", False), "repeat_escalated": rep.get("escalated", False)},
                verify_status="verified" if verified else "failed", verify_details={"rule": res.get("rule")},
                reversible=True, expires_at=int(time.time()) + config.L2_TEMP_BLOCK_SECONDS, db_path=self.db_path,
            )
            return {"ok": True, "status": "success", "action": rec,
                    "message": f"[Cấp 2 - RDP] Đã chặn tạm {attacker_ip} trên Windows Firewall trong {config.L2_TEMP_BLOCK_SECONDS}s (Mã: {aid})."}
        except Exception as exc:
            rec = ledger.record_action(
                action_id=aid, event_id=event_id, related_events=ctx["related_events"], scenario="rdp", level=2,
                operation="apply", target_host=host, measure="rdp_l2_temp_block",
                subject=attacker_ip, before_state=info, actor=actor,
                exec_status="failed", exec_details={"error": str(exc)},
                verify_status="failed", verify_details={}, reversible=False, db_path=self.db_path,
            )
            return {"ok": False, "status": "failed", "action": rec, "message": f"Lỗi thực thi Cấp 2 RDP: {exc}"}

    def _exec_defender_l2(self, ctx: dict, actor: str, *, count_repeat: bool = True) -> dict:
        event_id, host = ctx["event_id"], ctx["host_name"]
        before = self.targets.win_inspect_defender()
        if before.get("rtp_enabled"):
            return {"ok": True, "status": "noop", "message": "Real-time Protection trên WIN-CLIENT hiện đã bật."}
        aid = ledger.new_action_id("L2DEF")
        try:
            res = self.targets.win_apply_defender_l2()
            ok = bool(res.get("verified"))
            rep = self._emit_repeat_signal("defender", host, count_repeat=count_repeat) if ok else {"counted": False, "escalated": False}
            rec = ledger.record_action(
                action_id=aid, event_id=event_id, related_events=ctx["related_events"], scenario="defender", level=2,
                operation="apply", target_host=host, measure="defender_l2_reenable_rtp",
                subject="Windows Defender Real-time Protection", before_state=before, actor=actor,
                exec_status="success" if ok else "failed",
                exec_details={**res, "repeat_trapper": rep, "repeat_counted": rep.get("counted", False), "repeat_escalated": rep.get("escalated", False)},
                verify_status="verified" if ok else "failed", verify_details=res.get("after", {}),
                reversible=False, db_path=self.db_path,  # NEVER disable Defender on undo
            )
            return {"ok": ok, "status": "success" if ok else "failed", "action": rec,
                    "message": f"[Cấp 2 - Defender] {'Đã khôi phục và xác minh bật lại Real-time Protection' if ok else 'Khôi phục thất bại'} (Mã: {aid})."}
        except Exception as exc:
            rec = ledger.record_action(
                action_id=aid, event_id=event_id, related_events=ctx["related_events"], scenario="defender", level=2,
                operation="apply", target_host=host, measure="defender_l2_reenable_rtp",
                subject="Windows Defender Real-time Protection", before_state=before, actor=actor,
                exec_status="failed", exec_details={"error": str(exc)},
                verify_status="failed", verify_details={}, reversible=False, db_path=self.db_path,
            )
            return {"ok": False, "status": "failed", "action": rec, "message": f"Lỗi khôi phục Cấp 2 Defender (cần leo thang Cấp 3): {exc}"}

    # ---- Level 3 Manual Response (called from Zabbix Manual Event Action) ----

    def run_level3(self, event_id: str, *, actor: str, expected_scenario: str | None = None) -> dict:
        if not actor or actor == "anonymous":
            return {"ok": False, "status": "rejected", "message": "TỪ CHỐI: Thiếu danh tính người dùng quản trị."}
        with engine_lock(self.lock_path) as locked:
            if not locked:
                return {"ok": False, "status": "busy", "message": "Đang có thao tác khác thực thi trên máy chủ, vui lòng thử lại sau vài giây."}
            ledger.refresh_expired(db_path=self.db_path)
            try:
                ctx = self.fetch_event_context(event_id)
                self._validate_gates(ctx, required_level=3, expected_scenario=expected_scenario)
            except ValueError as exc:
                return {"ok": False, "status": "rejected", "message": str(exc)}

            scenario = ctx["scenario"]
            host = ctx["host_name"]
            if ledger.has_successful_apply(event_id, 3, db_path=self.db_path):
                return {"ok": False, "status": "rejected", "message": f"Sự kiện #{event_id} đã thực thi biện pháp Cấp độ 3 trước đó. Dùng chức năng Xem lịch sử hoặc Hoàn tác."}
            active_l3 = [
                a for a in ledger.list_for_host(host, 20, db_path=self.db_path, readonly=True)
                if a["operation"] == "apply" and a["level"] == 3 and a["scenario"] == scenario and a["undo_state"] == "active"
            ]
            if active_l3:
                return {"ok": False, "status": "rejected", "message": f"Thiết bị {host} ĐANG có biện pháp Cấp độ 3 hiệu lực ({active_l3[0]['action_id']}). Không áp dụng trùng; dùng Hoàn tác nếu muốn gỡ."}

            if scenario == "dos":
                before = self.targets.web_inspect()
                attacker_ip, evidence = self.targets.web_pick_attacker_ip(before)
                if not attacker_ip:
                    # Fall back to verified subject from an earlier L2 action on same host/event if traffic was already partially dropped
                    prev = [a for a in ledger.list_recent(10, scenario="dos", db_path=self.db_path) if config.is_blockable_lab_ip(a["subject"])]
                    attacker_ip = prev[0]["subject"] if prev else None
                if not attacker_ip:
                    return {"ok": False, "status": "rejected", "message": "TỪ CHỐI Cấp 3: Không xác định được địa chỉ IP nguồn hợp lệ trong phạm vi lab TEST để chặn."}
                aid = ledger.new_action_id("L3DOS")
                res = self.targets.web_apply_l3(aid, attacker_ip, config.L3_FAILSAFE_SECONDS)
                after = self.targets.web_inspect()
                verified = bool(res.get("verified")) and res.get("table") in (after.get("zbx_tables") or [])
                rec = ledger.record_action(
                    action_id=aid, event_id=event_id, related_events=ctx["related_events"], scenario="dos", level=3,
                    operation="apply", target_host=host, measure="dos_l3_hard_block_ratelimit",
                    subject=attacker_ip, before_state={"req_per_sec": before.get("req_per_sec"), "evidence": evidence},
                    actor=actor, exec_status="success", exec_details=res,
                    verify_status="verified" if verified else "failed", verify_details={"zbx_tables": after.get("zbx_tables")},
                    reversible=True, expires_at=int(time.time()) + config.L3_FAILSAFE_SECONDS, db_path=self.db_path,
                )
                self._notify_telegram(
                    f"🛡️ [ĐÃ XỬ LÝ THỦ CÔNG - CẤP 3] {host}\n\n"
                    f"Sự kiện: #{event_id} | Mã thao tác: {aid}\n"
                    f"Người thực hiện: {actor}\n"
                    f"Biện pháp: Chặn cứng {attacker_ip} & giới hạn tốc độ cổng 80 (tự hết hạn sau 30 phút)\n"
                    f"Xác minh: {'ĐẠT' if verified else 'CẦN KIỂM TRA'}"
                )
                return {"ok": True, "status": "success", "action": rec,
                        "message": f"THÀNH CÔNG [Cấp 3 - DoS]\n- Mã thao tác: {aid}\n- Biện pháp: Chặn cứng {attacker_ip} & giới hạn tốc độ cổng 80 vùng TEST ({res['table']})\n- Bảo vệ: Giữ nguyên đường quản trị 192.168.110.0/24\n- Xác minh: {'ĐẠT' if verified else 'CẦN KIỂM TRA'}\n- Hoàn tác: Dùng mã {aid} để gỡ (tự hết hạn an toàn sau 30 phút)."}

            if scenario == "rdp":
                before = self.targets.win_inspect_rdp()
                aid = ledger.new_action_id("L3RDP")
                res = self.targets.win_apply_rdp_l3(aid, config.L3_FAILSAFE_SECONDS)
                rec = ledger.record_action(
                    action_id=aid, event_id=event_id, related_events=ctx["related_events"], scenario="rdp", level=3,
                    operation="apply", target_host=host, measure="rdp_l3_restrict_port3389",
                    subject="TCP/3389 from 192.168.140.0/24", before_state={"total_4625_lab": before.get("total_4625_lab"), "rdp_listening": before.get("rdp_listening")},
                    actor=actor, exec_status="success", exec_details=res,
                    verify_status="verified" if res.get("verified") else "failed", verify_details={"rule": res.get("rule")},
                    reversible=True, expires_at=int(time.time()) + config.L3_FAILSAFE_SECONDS, db_path=self.db_path,
                )
                self._notify_telegram(
                    f"🛡️ [ĐÃ XỬ LÝ THỦ CÔNG - CẤP 3] {host}\n\n"
                    f"Sự kiện: #{event_id} | Mã thao tác: {aid}\n"
                    f"Người thực hiện: {actor}\n"
                    f"Biện pháp: Khóa cổng RDP 3389 từ vùng TEST 192.168.140.0/24 (tự hết hạn sau 30 phút)\n"
                    f"Xác minh: {'ĐẠT' if res.get('verified') else 'CẦN KIỂM TRA'}"
                )
                return {"ok": True, "status": "success", "action": rec,
                        "message": f"THÀNH CÔNG [Cấp 3 - RDP]\n- Mã thao tác: {aid}\n- Biện pháp: Khóa cổng RDP 3389 từ vùng TEST 192.168.140.0/24 trên Windows Firewall ({res['rule']})\n- Bảo vệ: Giữ nguyên SSH/Zabbix từ 192.168.110.0/24\n- Xác minh: {'ĐẠT' if res.get('verified') else 'CẦN KIỂM TRA'}\n- Hoàn tác: Dùng mã {aid} để gỡ (tự hết hạn an toàn sau 30 phút)."}

            # scenario == "defender": controlled network isolation
            before = self.targets.win_inspect_defender()
            aid = ledger.new_action_id("L3ISO")
            res = self.targets.win_apply_defender_l3_isolate(aid, config.L3_FAILSAFE_SECONDS)
            rec = ledger.record_action(
                action_id=aid, event_id=event_id, related_events=ctx["related_events"], scenario="defender", level=3,
                operation="apply", target_host=host, measure="defender_l3_isolate_host",
                subject=f"{host} ({config.WIN_CLIENT_IP})", before_state=before,
                actor=actor, exec_status="success", exec_details=res,
                verify_status="verified" if res.get("verified") else "failed", verify_details={"rules": res.get("rules")},
                reversible=True, expires_at=int(time.time()) + config.L3_FAILSAFE_SECONDS, db_path=self.db_path,
            )
            self._notify_telegram(
                f"🛡️ [ĐÃ XỬ LÝ THỦ CÔNG - CẤP 3] {host}\n\n"
                f"Sự kiện: #{event_id} | Mã thao tác: {aid}\n"
                f"Người thực hiện: {actor}\n"
                f"Biện pháp: Cô lập mạng có kiểm soát WIN-CLIENT (giữ đường Zabbix & SSH quản trị)\n"
                f"Xác minh: {'ĐẠT' if res.get('verified') else 'CẦN KIỂM TRA'}"
            )
            return {"ok": True, "status": "success", "action": rec,
                    "message": f"THÀNH CÔNG [Cấp 3 - Cô lập mạng WIN-CLIENT]\n- Mã thao tác: {aid}\n- Biện pháp: Cô lập lưu lượng DMZ/TEST/Internet bằng Windows Firewall ({res['rule_prefix']}*)\n- Bảo vệ: Giữ mở đường giám sát Zabbix (192.168.110.10:10050/10051) và SSH quản trị (22)\n- Xác minh: {'ĐẠT' if res.get('verified') else 'CẦN KIỂM TRA'}\n- Hoàn tác: Dùng mã {aid} để gỡ (tự hết hạn an toàn sau 30 phút)."}

    # ---- History & Undo (works for both Problems & History events!) ----

    def _format_history_lines(self, title: str, rows: list[dict]) -> dict:
        active_rows = [r for r in rows if r["operation"] == "apply" and r["undo_state"] == "active" and r["reversible"]]
        other_rows = [r for r in rows if r not in active_rows]
        undoable = [r["action_id"] for r in active_rows]
        lines = [title, ""]
        if active_rows:
            lines.append("=== BIỆN PHÁP ĐANG HIỆU LỰC (CÓ THỂ HOÀN TÁC) ===")
            for r in active_rows:
                lines.append(
                    f"★ [{r['action_id']}] Cấp {r['level']} | Sự kiện #{r['event_id']} | {measure_label(r['measure'])}\n"
                    f"   Đối tượng: {r['subject']} | Xác minh: {_vi_verify(r['verify_status'])} | Thực hiện lúc: {r['executed_at']}"
                )
            lines.append("")
        else:
            lines.append("Hiện không có biện pháp nào đang hiệu lực cần hoàn tác.")
            lines.append("")
        if other_rows:
            lines.append("=== LỊCH SỬ THAO TÁC TRƯỚC ĐÓ ===")
            for r in other_rows:
                op = "Hoàn tác" if r["operation"] == "undo" else f"Xử lý Cấp {r['level']}"
                extra = f" (gỡ {r['target_action_id']})" if r["target_action_id"] else ""
                lines.append(
                    f"- [{r['action_id']}] {op}{extra} | Sự kiện #{r['event_id']} | {measure_label(r['measure'])}\n"
                    f"   Kết quả: {_vi_exec(r['exec_status'])} | Trạng thái: {_vi_undo_state(r['undo_state'])} | Bởi: {r['actor']} lúc {r['executed_at']}"
                )
        return {"ok": True, "rows": rows, "undoable": undoable, "message": "\n".join(lines)}

    def _event_and_sibling_rows(self, event_id: str) -> list[dict]:
        rows = ledger.list_for_event(str(event_id), db_path=self.db_path, readonly=True)
        seen_ids = {r["action_id"] for r in rows}
        try:
            ctx = self.fetch_event_context(str(event_id))
            host_name = ctx.get("host_name") or ""
            scenario = ctx.get("scenario") or ""
            ev_clock = int(ctx.get("clock") or 0)
            is_l3 = (ctx.get("severity", 0) >= 5 or ctx.get("level_tag") == "3")
            if host_name and scenario and is_l3:
                # Only correlate the immediate preceding L2 attempt (within 3 min before this L3 escalation)
                for hr in ledger.list_for_host(host_name, limit=15, db_path=self.db_path, readonly=True):
                    if hr["action_id"] in seen_ids:
                        continue
                    dt = ev_clock - int(hr["executed_ts"])
                    if hr["scenario"] == scenario and hr["level"] == 2 and -15 <= dt <= 180:
                        rows.append(hr)
                        seen_ids.add(hr["action_id"])
                rows.sort(key=lambda r: int(r.get("seq") or 0))
        except Exception:
            pass
        return rows

    def history_text(self, event_id: str) -> dict:
        if not EVENT_ID_RE.fullmatch(str(event_id)):
            return {"ok": False, "message": "Event ID không hợp lệ."}
        ledger.refresh_expired(db_path=self.db_path)
        rows = self._event_and_sibling_rows(str(event_id))
        if not rows:
            return {"ok": True, "rows": [], "undoable": [], "message": f"Sự kiện #{event_id} chưa có thao tác phản ứng hoặc hoàn tác nào được ghi nhận."}
        return self._format_history_lines(f"LỊCH SỬ PHẢN ỨNG SỰ KIỆN #{event_id} ({len(rows)} bản ghi):", rows)

    def host_history_text(self, host_name: str) -> dict:
        host_name = (host_name or "").strip()
        if not host_name:
            return {"ok": False, "message": "Thiếu tên thiết bị (host_name)."}
        ledger.refresh_expired(db_path=self.db_path)
        rows = ledger.list_for_host(host_name, limit=20, db_path=self.db_path, readonly=True)
        if not rows:
            return {"ok": True, "rows": [], "undoable": [], "message": f"Thiết bị {host_name} hiện đang hoạt động bình thường, chưa có thao tác phản ứng nào trong kho lưu trữ."}
        return self._format_history_lines(f"BIỆN PHÁP & LỊCH SỬ PHẢN ỨNG TRÊN HOST {host_name} ({len(rows)} bản ghi gần nhất):", rows)

    def undo_action_for_host(self, host_name: str, action_id: str, *, actor: str) -> dict:
        host_name = (host_name or "").strip()
        action_id = (action_id or "").strip().upper()
        if not host_name:
            return {"ok": False, "status": "rejected", "message": "Thiếu tên thiết bị."}
        if not ACTION_ID_RE.fullmatch(action_id):
            return {"ok": False, "status": "rejected", "message": "Mã thao tác không đúng định dạng (ví dụ L3ISO-1745-A1B2)."}
        ledger.refresh_expired(db_path=self.db_path)
        orig = ledger.get_action(action_id, db_path=self.db_path)
        if orig is None:
            return {"ok": False, "status": "rejected", "message": f"Không tìm thấy thao tác mã '{action_id}' trên hệ thống."}
        if orig["target_host"] != host_name:
            return {"ok": False, "status": "rejected", "message": f"Thao tác '{action_id}' thuộc thiết bị {orig['target_host']}, không khớp thiết bị {host_name}."}
        return self.undo_action(orig["event_id"], action_id, actor=actor)

    def undo_action(self, event_id: str, action_id: str, *, actor: str) -> dict:
        action_id = (action_id or "").strip().upper()
        if not EVENT_ID_RE.fullmatch(str(event_id)):
            return {"ok": False, "status": "rejected", "message": "Event ID không hợp lệ."}
        if not actor or actor == "anonymous":
            return {"ok": False, "status": "rejected", "message": "Thiếu danh tính quản trị viên thực hiện hoàn tác."}

        with engine_lock(self.lock_path) as locked:
            if not locked:
                return {"ok": False, "status": "busy", "message": "Đang có thao tác khác thực thi, vui lòng thử lại."}
            ledger.refresh_expired(db_path=self.db_path)

            # Smart AUTO mode: inspect ALL active reversible measures associated with this event (including immediate preceding L2 sibling!)
            # If >=2 measures are simultaneously active (e.g. L2 temp block + L3 hard block), REFUSE ambiguous AUTO and require explicit Action ID!
            if action_id in ("", "AUTO"):
                ev_rows = [r for r in ledger.list_for_event(str(event_id), db_path=self.db_path, readonly=True) if r["event_id"] == str(event_id)]
                all_related_rows = self._event_and_sibling_rows(str(event_id))
                candidates = [
                    r for r in all_related_rows
                    if r["operation"] == "apply" and r["undo_state"] == "active" and r["reversible"]
                ]

                if len(candidates) == 0:
                    # Report status strictly from THIS event's own records (never leak status from older incidents!)
                    own_applies = [r for r in ev_rows if r["operation"] == "apply"]
                    own_ok = [r for r in own_applies if r["exec_status"] == "success"]
                    if not own_applies:
                        return {"ok": False, "status": "rejected", "message": f"Sự kiện #{event_id} chưa có biện pháp phòng thủ nào đang hiệu lực để hoàn tác."}
                    if not own_ok:
                        return {"ok": False, "status": "rejected", "message": f"Sự kiện #{event_id} chưa có biện pháp nào thực thi thành công để hoàn tác."}
                    if any(r["undo_state"] == "undone" for r in own_ok):
                        return {"ok": False, "status": "rejected", "message": f"Biện pháp của sự kiện #{event_id} đã được hoàn tác trước đó."}
                    if any(r["undo_state"] == "expired" for r in own_ok):
                        return {"ok": False, "status": "rejected", "message": f"Biện pháp của sự kiện #{event_id} đã tự động hết hạn, không cần hoàn tác."}
                    if all(not r["reversible"] for r in own_ok):
                        return {"ok": False, "status": "rejected", "message": f"KHÔNG ÁP DỤNG HOÀN TÁC: Sự kiện #{event_id} là thao tác khôi phục bảo vệ (không tắt lại Windows Defender hoặc đảo ngược khởi động dịch vụ)."}
                    return {"ok": False, "status": "rejected", "message": f"Sự kiện #{event_id} hiện không có biện pháp nào đang hiệu lực để hoàn tác."}
                if len(candidates) > 1:
                    listing = "\n".join(
                        f"- {c['action_id']} (Cấp {c['level']} · Sự kiện #{c['event_id']}): {measure_label(c['measure'])} [{c['subject']}]"
                        for c in candidates
                    )
                    return {
                        "ok": False, "status": "rejected",
                        "message": f"TỪ CHỐI HOÀN TÁC MƠ HỒ: Hiện có {len(candidates)} biện pháp đang cùng hiệu lực. Vui lòng chạy lại và nhập đích danh 1 mã thao tác cần gỡ:\n{listing}",
                    }
                action_id = candidates[0]["action_id"]

            if not ACTION_ID_RE.fullmatch(action_id):
                return {"ok": False, "status": "rejected", "message": "Mã thao tác không đúng định dạng. Giữ nguyên AUTO hoặc xem mã tại mục 'Xem lịch sử phản ứng'."}

            orig = ledger.get_action(action_id, db_path=self.db_path)
            if orig is None:
                return {"ok": False, "status": "rejected", "message": f"Không tìm thấy thao tác mã '{action_id}'."}
            related_ids = {orig["event_id"], *[str(x) for x in (orig.get("related_events") or [])]}
            if str(event_id) not in related_ids:
                sibling_ids = {r["action_id"] for r in self._event_and_sibling_rows(str(event_id))}
                if action_id not in sibling_ids:
                    return {"ok": False, "status": "rejected", "message": f"TỪ CHỐI: Thao tác '{action_id}' thuộc sự kiện #{orig['event_id']}, không khớp với sự kiện #{event_id}."}
            if orig["operation"] != "apply":
                return {"ok": False, "status": "rejected", "message": f"'{action_id}' là bản ghi hoàn tác, không thể hoàn tác tiếp."}
            if not orig["reversible"]:
                return {"ok": False, "status": "rejected", "message": f"KHÔNG THỂ HOÀN TÁC: Biện pháp '{measure_label(orig['measure'])}' không phải thao tác đảo ngược (không tắt lại Windows Defender hoặc đảo ngược khởi động lại dịch vụ)."}
            if orig["undo_state"] == "undone":
                return {"ok": False, "status": "rejected", "message": f"Thao tác '{action_id}' đã được hoàn tác trước đó."}
            if orig["undo_state"] == "expired" or (orig["expires_at"] and orig["expires_at"] <= int(time.time())):
                ledger.mark_undo_state(action_id, "expired", db_path=self.db_path)
                return {"ok": False, "status": "rejected", "message": f"Thao tác '{action_id}' đã tự động hết hạn, không cần hoàn tác."}
            if orig["undo_state"] != "active":
                return {"ok": False, "status": "rejected", "message": f"Thao tác '{action_id}' ở trạng thái '{orig['undo_state']}', không đủ điều kiện hoàn tác."}

            # Check if event is still open (warn about recurrence risk) and check shared rules
            warnings = []
            try:
                ev_ctx = self.fetch_event_context(str(event_id))
                if ev_ctx["is_open"]:
                    if config.UNDO_AUTO_SUPPRESS_SECONDS > 0:
                        warnings.append(f"Lưu ý: Sự kiện vẫn đang mở; hoàn tác tạm ngưng tự động chặn lại trong {config.UNDO_AUTO_SUPPRESS_SECONDS}s để quản trị viên kiểm soát.")
                    else:
                        warnings.append("Lưu ý: Sự kiện vẫn đang mở; hệ thống chỉ gỡ đúng quy tắc này (nếu có đợt tấn công mới phát sinh sự kiện mới, phản ứng tự động sẽ vẫn bảo vệ thiết bị).")
            except Exception:
                pass
            shared = [a["action_id"] for a in ledger.active_actions_for_subject(orig["scenario"], orig["target_host"], orig["subject"], db_path=self.db_path) if a["action_id"] != action_id]
            if shared:
                warnings.append(f"Lưu ý: Còn thao tác khác đang cùng áp dụng trên đối tượng {orig['subject']}: {', '.join(shared)}.")

            # Execute targeted undo strictly for this exact action_id's rule/table
            measure = orig["measure"]
            details = orig.get("exec_details") or {}
            try:
                if measure in ("dos_l2_temp_block", "dos_l3_hard_block_ratelimit"):
                    res = self.targets.web_undo(action_id)
                    verified = bool(res.get("removed"))
                elif measure in ("rdp_l2_temp_block", "rdp_l3_restrict_port3389"):
                    rule_name = details.get("rule") or (f"ZbxResp-L2-{action_id}" if orig["level"] == 2 else f"ZbxResp-L3-RDP-{action_id}")
                    res = self.targets.win_undo_rule(rule_name)
                    verified = bool(res.get("removed"))
                elif measure == "defender_l3_isolate_host":
                    prefix = details.get("rule_prefix") or f"ZbxResp-L3-Iso-{action_id}"
                    res = self.targets.win_undo_isolation(prefix)
                    verified = bool(res.get("removed"))
                else:
                    return {"ok": False, "status": "rejected", "message": f"Không hỗ trợ hoàn tác biện pháp '{measure}'."}

                if not res.get("existed", True) and res.get("existed_rules", 1) == 0:
                    warnings.append("Quy tắc trên thiết bị đích đã không còn tồn tại trước khi hoàn tác (có thể đã hết hạn hoặc quản trị viên gỡ thủ công).")

                ledger.mark_undo_state(action_id, "undone", db_path=self.db_path)
                undo_rec = ledger.record_action(
                    event_id=str(event_id), related_events=orig.get("related_events") or [],
                    scenario=orig["scenario"], level=orig["level"], operation="undo",
                    target_action_id=action_id, target_host=orig["target_host"],
                    measure=f"undo_{measure}", subject=orig["subject"],
                    before_state={"original_action_id": action_id, "original_exec": details},
                    actor=actor, exec_status="success" if verified else "failed",
                    exec_details={**res, "warnings": warnings},
                    verify_status="verified" if verified else "failed",
                    verify_details={"removed": verified},
                    reversible=False,
                    suppressed_auto_until=(int(time.time()) + config.UNDO_AUTO_SUPPRESS_SECONDS) if config.UNDO_AUTO_SUPPRESS_SECONDS > 0 else 0,
                    db_path=self.db_path,
                )
                if verified:
                    self._notify_telegram(
                        f"↩️ [ĐÃ HOÀN TÁC BIỆN PHÁP] {orig['target_host']}\n\n"
                        f"Sự kiện: #{event_id} | Gỡ mã: {action_id}\n"
                        f"Người thực hiện: {actor}\n"
                        f"Biện pháp đã gỡ: {measure_label(measure)} ({orig['subject']})\n"
                        f"Xác minh: ĐẠT (đã gỡ sạch)"
                    )
                msg_lines = [
                    f"HOÀN TÁC THÀNH CÔNG (Bản ghi mới: {undo_rec['action_id']})",
                    f"- Đã gỡ biện pháp: {measure_label(measure)} (mã gốc {action_id}) trên {orig['target_host']}",
                    f"- Đối tượng: {orig['subject']}",
                    f"- Xác minh trên máy đích: {'ĐẠT (đã gỡ sạch)' if verified else 'CHƯA XÁC MINH'}",
                    f"- Lịch sử gốc {action_id} vẫn được lưu giữ nguyên vẹn.",
                ]
                msg_lines.extend(warnings)
                return {"ok": verified, "status": "success" if verified else "failed", "action": undo_rec, "message": "\n".join(msg_lines)}
            except Exception as exc:
                undo_rec = ledger.record_action(
                    event_id=str(event_id), related_events=orig.get("related_events") or [],
                    scenario=orig["scenario"], level=orig["level"], operation="undo",
                    target_action_id=action_id, target_host=orig["target_host"],
                    measure=f"undo_{measure}", subject=orig["subject"],
                    before_state={"original_action_id": action_id},
                    actor=actor, exec_status="failed", exec_details={"error": str(exc)},
                    verify_status="failed", verify_details={}, reversible=False, db_path=self.db_path,
                )
                return {"ok": False, "status": "failed", "action": undo_rec, "message": f"LỖI HOÀN TÁC {action_id}: {exc}"}
