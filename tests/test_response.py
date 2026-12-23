"""Isolated unit tests for v3 3-level Incident Response, Undo, Whitelist, Gates & NativeAI v3."""
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from response_v3 import config, ledger
from response_v3.engine import ResponseEngine
import ai_analysis as aa


class FakeTargets:
    def __init__(self):
        self.calls = []
        self.trapper = []
        self.telegram_msgs = []
        self.tamper = False
        self.rtp = False
        self.apache_active = True
        self.web_tables = []

    def telegram_send(self, text, timeout=10):
        self.telegram_msgs.append(text)
        return {"ok": True}

    def zabbix_trapper_send(self, host, key, value, timeout=5):
        self.trapper.append((host, key, int(value)))
        return {"ok": True, "response": "success", "info": "processed: 1; failed: 0", "processed": 1}

    def web_inspect(self):
        return {
            "apache_active": self.apache_active, "req_per_sec": 120.0, "busy_workers": 40,
            "http_requests_60s": {"192.168.140.10": 500, "192.168.110.10": 30},
            "tcp80_connections": {"192.168.140.10": 35, "192.168.110.10": 2},
            "zbx_tables": list(self.web_tables),
        }

    def web_pick_attacker_ip(self, state):
        from response_v3.targets import web_pick_attacker_ip
        return web_pick_attacker_ip(state)

    def web_apply_l2(self, aid, ip, seconds=180):
        self.calls.append(("web_l2", aid, ip))
        tbl = f"zbx_resp_{aid.lower()}"
        self.web_tables.append(tbl)
        return {"table": tbl, "blocked_ip": ip, "expiry_seconds": seconds, "verified": True}

    def web_apply_l3(self, aid, ip, seconds=1800):
        self.calls.append(("web_l3", aid, ip))
        tbl = f"zbx_resp_{aid.lower()}"
        self.web_tables.append(tbl)
        return {"table": tbl, "blocked_ip": ip, "expiry_seconds": seconds, "rate_limit": True, "verified": True}

    def web_restart_apache_if_down(self):
        self.calls.append(("apache_restart",))
        self.apache_active = True
        return {"restarted": True, "apache_active": True}

    def web_undo(self, aid):
        self.calls.append(("web_undo", aid))
        tbl = f"zbx_resp_{aid.lower()}"
        existed = tbl in self.web_tables
        if existed:
            self.web_tables.remove(tbl)
        return {"table": tbl, "existed": existed, "removed": True}

    def win_inspect_rdp(self):
        return {
            "rdp_listening": True, "zbx_rules": [], "total_4625_lab": 10,
            "by_ip": {"192.168.140.10": {"count": 10, "rdp_or_network_count": 10, "logon_types": {"10": 10}, "users": {"Admin": 10}}},
        }

    def win_apply_rdp_l2(self, aid, ip, seconds=180):
        self.calls.append(("rdp_l2", aid, ip))
        return {"rule": f"ZbxResp-L2-{aid}", "blocked_ip": ip, "verified": True}

    def win_apply_rdp_l3(self, aid, seconds=1800):
        self.calls.append(("rdp_l3", aid))
        return {"rule": f"ZbxResp-L3-RDP-{aid}", "blocked_subnet": "192.168.140.0/24", "verified": True}

    def win_undo_rule(self, rule):
        self.calls.append(("win_undo_rule", rule))
        return {"rule": rule, "existed": True, "removed": True}

    def win_inspect_defender(self):
        return {"service": "Running", "antivirus_enabled": True, "rtp_enabled": self.rtp, "tamper_protected": self.tamper}

    def win_apply_defender_l2(self):
        self.calls.append(("def_l2",))
        if self.tamper:
            raise RuntimeError("Tamper Protection blocked")
        self.rtp = True
        return {"changed": True, "verified": True, "after": self.win_inspect_defender()}

    def win_apply_defender_l3_isolate(self, aid, seconds=1800):
        self.calls.append(("def_l3_iso", aid))
        return {"rule_prefix": f"ZbxResp-L3-Iso-{aid}", "rules": ["r1", "r2"], "verified": True}

    def win_undo_isolation(self, prefix):
        self.calls.append(("win_undo_iso", prefix))
        return {"rule_prefix": prefix, "existed_rules": 2, "removed": True}


def make_fake_api(events_map):
    def _api(method, params):
        if method == "event.get":
            if "eventids" in params:
                eid = params["eventids"][0]
                return [events_map[eid]] if eid in events_map else []
            return []
        if method == "problem.get":
            if "objectids" in params:
                oids = set(str(x) for x in params["objectids"])
                return [
                    {"eventid": eid, "suppressed": ev["suppressed"], "severity": ev["severity"], "r_eventid": "0"}
                    for eid, ev in events_map.items()
                    if str(ev.get("objectid")) in oids and ev["r_eventid"] == "0"
                ]
            eid = params["eventids"][0]
            ev = events_map.get(eid)
            if ev and ev["r_eventid"] == "0":
                return [{"eventid": eid, "suppressed": ev["suppressed"], "severity": ev["severity"], "r_eventid": "0"}]
            return []
        if method == "trigger.get":
            return [{"triggerid": params["triggerids"][0], "status": "0", "state": "0", "value": "1"}]
        return []
    return _api


class TestV3ResponseAndUndo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "actions.sqlite3"
        self.lock = Path(self.tmp.name) / "engine.lock"
        self.targets = FakeTargets()
        now = str(int(time.time()) - 10)
        self.events = {
            "1001": {"eventid": "1001", "objectid": "30001", "clock": now, "name": "DoS L1 Warning", "severity": "2", "r_eventid": "0", "suppressed": "0", "hosts": [{"hostid": "90002", "name": "WEB-SRV", "maintenance_status": "0"}], "tags": [{"tag": "scenario", "value": "dos"}, {"tag": "level", "value": "1"}]},
            "1002": {"eventid": "1002", "objectid": "30002", "clock": now, "name": "DoS L2 High", "severity": "4", "r_eventid": "0", "suppressed": "0", "hosts": [{"hostid": "90002", "name": "WEB-SRV", "maintenance_status": "0"}], "tags": [{"tag": "scenario", "value": "dos"}, {"tag": "level", "value": "2"}]},
            "1003": {"eventid": "1003", "objectid": "30003", "clock": now, "name": "DoS L3 Disaster", "severity": "5", "r_eventid": "0", "suppressed": "0", "hosts": [{"hostid": "90002", "name": "WEB-SRV", "maintenance_status": "0"}], "tags": [{"tag": "scenario", "value": "dos"}, {"tag": "level", "value": "3"}]},
            "1004": {"eventid": "1004", "objectid": "30004", "clock": now, "name": "CPU High non-security", "severity": "5", "r_eventid": "0", "suppressed": "0", "hosts": [{"hostid": "90002", "name": "WEB-SRV", "maintenance_status": "0"}], "tags": [{"tag": "component", "value": "cpu"}]},
            "2002": {"eventid": "2002", "objectid": "30005", "clock": now, "name": "RDP L2 High", "severity": "4", "r_eventid": "0", "suppressed": "0", "hosts": [{"hostid": "90003", "name": "WIN-CLIENT", "maintenance_status": "0"}], "tags": [{"tag": "scenario", "value": "rdp"}, {"tag": "level", "value": "2"}]},
            "2003": {"eventid": "2003", "objectid": "30006", "clock": now, "name": "RDP L3 Disaster", "severity": "5", "r_eventid": "0", "suppressed": "0", "hosts": [{"hostid": "90003", "name": "WIN-CLIENT", "maintenance_status": "0"}], "tags": [{"tag": "scenario", "value": "rdp"}, {"tag": "level", "value": "3"}]},
            "3002": {"eventid": "3002", "objectid": "30007", "clock": now, "name": "Defender L2 High", "severity": "4", "r_eventid": "0", "suppressed": "0", "hosts": [{"hostid": "90003", "name": "WIN-CLIENT", "maintenance_status": "0"}], "tags": [{"tag": "scenario", "value": "defender"}, {"tag": "level", "value": "2"}]},
            "3003": {"eventid": "3003", "objectid": "30008", "clock": now, "name": "Defender L3 Disaster", "severity": "5", "r_eventid": "0", "suppressed": "0", "hosts": [{"hostid": "90003", "name": "WIN-CLIENT", "maintenance_status": "0"}], "tags": [{"tag": "scenario", "value": "defender"}, {"tag": "level", "value": "3"}]},
            "3004": {"eventid": "3004", "objectid": "30007", "clock": now, "name": "Defender in Maintenance", "severity": "4", "r_eventid": "0", "suppressed": "1", "hosts": [{"hostid": "90003", "name": "WIN-CLIENT", "maintenance_status": "1"}], "tags": [{"tag": "scenario", "value": "defender"}, {"tag": "level", "value": "2"}]},
        }
        self.eng = ResponseEngine(zabbix_api=make_fake_api(self.events), target_ops=self.targets, db_path=self.db, lock_path=self.lock)

    def tearDown(self):
        self.tmp.cleanup()

    def test_whitelist_protects_infrastructure(self):
        for ip in ("127.0.0.1", "192.168.110.10", "192.168.110.55", "192.168.120.254", "192.168.130.254", "192.168.140.254", "8.8.8.8"):
            self.assertFalse(config.is_blockable_lab_ip(ip), f"{ip} must NOT be blockable")
        self.assertTrue(config.is_blockable_lab_ip("192.168.140.10"))

    def test_l3_rejects_warning_high_and_non_security(self):
        self.assertFalse(self.eng.run_level3("1001", actor="Admin")["ok"])
        self.assertFalse(self.eng.run_level3("1002", actor="Admin")["ok"])
        self.assertFalse(self.eng.run_level3("1004", actor="Admin")["ok"])
        self.assertEqual(self.targets.calls, [])

    def test_maintenance_blocks_auto_response(self):
        res = self.eng.run_level2("3004")
        self.assertFalse(res["ok"])
        self.assertIn("bảo trì", res["message"])
        self.assertEqual(self.targets.calls, [])

    def test_dos_l2_l3_and_undo_lifecycle(self):
        # L2 auto
        r2 = self.eng.run_level2("1002")
        self.assertTrue(r2["ok"])
        aid2 = r2["action"]["action_id"]
        # Duplicate L2 prevented
        r2_dup = self.eng.run_level2("1002")
        self.assertEqual(r2_dup["status"], "noop")
        # L3 manual + AUTO must refuse when BOTH sibling L2 and L3 are active simultaneously!
        r3 = self.eng.run_level3("1003", actor="Admin", expected_scenario="dos")
        self.assertTrue(r3["ok"])
        aid3 = r3["action"]["action_id"]
        self.assertTrue(any("[ĐÃ XỬ LÝ THỦ CÔNG - CẤP 3]" in m for m in self.targets.telegram_msgs))
        u_ambig = self.eng.undo_action("1003", "AUTO", actor="Admin")
        self.assertFalse(u_ambig["ok"])
        self.assertIn("TỪ CHỐI HOÀN TÁC MƠ HỒ", u_ambig["message"])
        # Explicit Action ID succeeds and sends Undo Telegram notification!
        u = self.eng.undo_action("1003", aid3, actor="Admin")
        self.assertTrue(u["ok"])
        self.assertTrue(any("[ĐÃ HOÀN TÁC BIỆN PHÁP]" in m for m in self.targets.telegram_msgs))
        u2 = self.eng.undo_action("1003", aid3, actor="Admin")
        self.assertFalse(u2["ok"])
        # Original history preserved + new undo record appended
        hist = ledger.list_for_event("1003", db_path=self.db)
        self.assertEqual(len(hist), 2)
        self.assertEqual(hist[0]["undo_state"], "undone")
        self.assertEqual(hist[1]["operation"], "undo")
        # Trapper counted L2 block (=1) and Undo does NOT blind brand-new waves (UNDO_AUTO_SUPPRESS_SECONDS=0)
        self.assertIn(("WEB-SRV", "v3.dos.l2.blocks", 1), self.targets.trapper)
        sup, _ = ledger.is_auto_suppressed("dos", "WEB-SRV", "192.168.140.10", db_path=self.db)
        self.assertFalse(sup)
        self.assertTrue(aid2)

    def test_three_stage_demo_flow_trapper_and_no_count(self):
        old_delay = config.REPEAT_DISARM_DELAY_SECONDS
        config.REPEAT_DISARM_DELAY_SECONDS = 0
        try:
            now = str(int(time.time()) - 2)
            # Stage 3 FIRST (direct L3 burst -> L3 trigger 91013 is ALREADY open when L2 runs!):
            # L2 blocks immediately WITHOUT incrementing repeat counter!
            self.events["1009"] = {**self.events["1003"], "eventid": "1009", "objectid": "91013", "clock": now}
            self.events["1008"] = {**self.events["1002"], "eventid": "1008", "clock": now}
            r_s3 = self.eng.run_level2("1008")
            self.assertTrue(r_s3["ok"])
            self.assertEqual(self.targets.trapper, [])  # Did NOT pollute repeat counter!
            # Close Stage 3 & Undo Stage 3 L2
            self.events["1009"]["r_eventid"] = "9999"
            self.assertTrue(self.eng.undo_action("1008", "AUTO", actor="Admin")["ok"])

            # Stage 1 (L2 wave 1): count = 1 (NOT 2, even right after Stage 3!)
            r2a = self.eng.run_level2("1002")
            self.assertTrue(r2a["ok"])
            self.assertEqual(self.targets.trapper[-1], ("WEB-SRV", "v3.dos.l2.blocks", 1))
            # Undo Stage 1 -> same event 1002 still deduped, NEW event 1005 is NOT suppressed!
            self.assertTrue(self.eng.undo_action("1002", "AUTO", actor="Admin")["ok"])
            self.assertEqual(self.eng.run_level2("1002")["status"], "noop")

            # Stage 2 (L2 wave 2): count = 2 -> escalates L3, then auto-disarms to 0!
            self.events["1005"] = {**self.events["1002"], "eventid": "1005", "clock": now}
            r2b = self.eng.run_level2("1005")
            self.assertTrue(r2b["ok"])
            self.assertEqual(self.targets.trapper[-2:], [("WEB-SRV", "v3.dos.l2.blocks", 2), ("WEB-SRV", "v3.dos.l2.blocks", 0)])
            self.assertTrue(self.eng.undo_action("1005", "AUTO", actor="Admin")["ok"])

            # Wave 3 within 5m WITHOUT manual reset: MUST still escalate (count = 3 >= 2, realistic security!)
            self.events["1006"] = {**self.events["1002"], "eventid": "1006", "clock": now}
            r2c = self.eng.run_level2("1006")
            self.assertTrue(r2c["ok"])
            self.assertEqual(self.targets.trapper[-2:], [("WEB-SRV", "v3.dos.l2.blocks", 3), ("WEB-SRV", "v3.dos.l2.blocks", 0)])
            self.assertTrue(self.eng.undo_action("1006", "AUTO", actor="Admin")["ok"])

            # After manual lab reset_counters("dos"): starts cleanly at 1 again while preserving all SQLite history!
            from response_v3.reset_counter import reset_counters
            reset_counters(["dos"], state_dir=self.db.parent, send_trapper=False)
            time.sleep(1.1)
            self.events["1007"] = {**self.events["1002"], "eventid": "1007", "clock": str(int(time.time()))}
            r2d = self.eng.run_level2("1007")
            self.assertTrue(r2d["ok"])
            self.assertEqual(self.targets.trapper[-1], ("WEB-SRV", "v3.dos.l2.blocks", 1))
        finally:
            config.REPEAT_DISARM_DELAY_SECONDS = old_delay

    def test_rdp_l2_l3_and_undo(self):
        r2 = self.eng.run_level2("2002")
        self.assertTrue(r2["ok"])
        r3 = self.eng.run_level3("2003", actor="Admin")
        self.assertTrue(r3["ok"])
        u = self.eng.undo_action("2003", r3["action"]["action_id"], actor="Admin")
        self.assertTrue(u["ok"])

    def test_defender_l2_not_reversible_and_l3_isolation_reversible(self):
        r2 = self.eng.run_level2("3002")
        self.assertTrue(r2["ok"])
        # NEVER allow disabling Defender on undo!
        u_def = self.eng.undo_action("3002", r2["action"]["action_id"], actor="Admin")
        self.assertFalse(u_def["ok"])
        self.assertIn("KHÔNG THỂ HOÀN TÁC", u_def["message"])
        # L3 isolation IS reversible
        r3 = self.eng.run_level3("3003", actor="Admin")
        self.assertTrue(r3["ok"])
        u_iso = self.eng.undo_action("3003", r3["action"]["action_id"], actor="Admin")
        self.assertTrue(u_iso["ok"])

    def test_defender_tamper_failure_recorded(self):
        self.targets.tamper = True
        r2 = self.eng.run_level2("3002")
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["status"], "failed")


if __name__ == "__main__":
    unittest.main()
