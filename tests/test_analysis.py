import json
from pathlib import Path
import sqlite3
import sys
import unittest

import v4_analytics as va
import v4_prompt as vp
import ai_analysis as aa
import analysis_service as svc
import v3_summary as v3s
from dashboard_ui import repository as repo


class TestV4AnalyticsUnit(unittest.TestCase):
    def test_series_stats_and_zero_vs_missing(self):
        self.assertEqual(va.compute_series_stats([]), {"samples": 0})
        zero_rows = [{"clock": str(1000 + i * 60), "value": "0"} for i in range(6)]
        st0 = va.compute_series_stats(zero_rows, units="%")
        self.assertEqual(st0["samples"], 6)
        self.assertEqual(st0["current"], 0.0)
        self.assertEqual(st0["direction"], "stable")

        rising = [{"clock": str(1000 + i * 60), "value": str(40 + i * 5)} for i in range(10)]
        st_up = va.compute_series_stats(rising, units="%")
        self.assertEqual(st_up["direction"], "up")
        self.assertGreater(st_up["p95"], st_up["avg"])
        self.assertEqual(st_up["anomaly"], "sustained_rise")

    def test_downsample_preserves_spike(self):
        rows = [{"clock": str(1000 + i * 10), "value": "5.0"} for i in range(200)]
        rows[77]["value"] = "99.5"
        pts = va.downsample_series(rows, max_points=32)
        self.assertLessEqual(len(pts), 34)
        self.assertIn(99.5, [p[1] for p in pts])

    def test_closure_mode_detection(self):
        ev = {"eventid": "7001", "clock": "1766073952", "acknowledges": []}
        l3_trig = [{"triggerid": "91016", "recovery_mode": "2", "manual_close": "1"}]
        c = va.detect_closure_mode(ev, l3_trig, recovery_time=1766073995)
        self.assertEqual(c["closure_mode"], "manual_close_only")
        self.assertTrue(c["closed_by_manual_action"])

        l2_trig = [{"triggerid": "91017", "recovery_mode": "0", "manual_close": "0"}]
        c2 = va.detect_closure_mode(ev, l2_trig, recovery_time=1766073995)
        self.assertEqual(c2["closure_mode"], "auto_recovery")
        self.assertFalse(c2["closed_by_manual_action"])

    def test_effectiveness_five_states(self):
        ev = {"eventid": "10", "clock": "1000"}
        c_auto = {"closed_by_manual_action": False}
        # 1. no_response_action
        r1 = va.evaluate_response_effectiveness("dos", ev, 1050, [], [], [], c_auto)
        self.assertEqual(r1["status"], "no_response_action")
        # 2. not_effective (failed apply)
        act_fail = [{"is_prior": False, "operation": "apply", "exec_status": "failed", "verify_status": "failed", "executed_ts": 1005}]
        r2 = va.evaluate_response_effectiveness("dos", ev, 1050, act_fail, [], [], c_auto)
        self.assertEqual(r2["status"], "not_effective")
        # 3. insufficient_data (no post samples)
        act_ok = [{"action_id": "A1", "is_prior": False, "operation": "apply", "exec_status": "success", "verify_status": "verified", "executed_ts": 1005, "executed_hms_vn": "00:00:05"}]
        r3 = va.evaluate_response_effectiveness("dos", ev, 1050, act_ok, [], [], c_auto)
        self.assertEqual(r3["status"], "insufficient_data")
        # 4. effective_with_evidence (clean drop, no undo/manual close, strictly post-apply & post-close sample)
        from datetime import datetime, timezone
        ev_m = [{"metric": {"itemid": "1", "name": "Apache RPS", "key": "v3.apache.reqpersec", "units": "req/s"}, "from_event": {"max": 95.0}}]
        rec_e = [{"itemid": "1", "statistics": {"samples": 4, "last": 1.2, "last_time": datetime.fromtimestamp(1080, tz=timezone.utc).isoformat()}}]
        r4 = va.evaluate_response_effectiveness("dos", ev, 1050, act_ok, ev_m, rec_e, c_auto)
        self.assertEqual(r4["status"], "effective_with_evidence")
        # 5. improved_inconclusive (undone before close)
        undo_ok = [{"action_id": "U1", "is_prior": False, "operation": "undo", "exec_status": "success", "verify_status": "verified", "executed_ts": 1020, "executed_hms_vn": "00:00:20"}]
        r5 = va.evaluate_response_effectiveness("dos", ev, 1050, act_ok + undo_ok, ev_m, rec_e, c_auto)
        self.assertEqual(r5["status"], "improved_inconclusive")
        self.assertTrue(any("U1" in c for c in r5["confounders"]))

    def test_stale_report_detection(self):
        rep = {
            "prompt_version": "2.1",
            "analyzed_at": "16/12/2026 13:42:46 +07",
            "analyzed_at_iso": "2026-12-16T13:42:46+07:00",
            "scope_filter": {"host": "all", "window": "1h"},
            "report_active_problems": 1,
        }
        live = {
            "collected_at": "19/12/2026 00:30:30",
            "collected_at_iso": "2026-12-19T00:30:30+07:00",
            "active_count": 0,
        }
        fr = va.evaluate_report_freshness("system", rep, live, scope_host="WEB-SRV", window="6h", current_version="4.0")
        self.assertTrue(fr["is_stale"])
        self.assertGreaterEqual(len(fr["reasons"]), 4)


class TestV4Validator(unittest.TestCase):
    def _sample_index(self):
        return {
            "E001": {"ref": "E001", "kind": "host", "host": "WEB-SRV"},
            "E002": {"ref": "E002", "kind": "metric", "host": "WEB-SRV"},
            "E003": {"ref": "E003", "kind": "event", "eventid": "7001"},
            "E004": {"ref": "E004", "kind": "defense_response"},
        }

    def test_system_v4_valid_and_semantic_guards(self):
        idx = self._sample_index()
        ctx = {"metadata": {"mode": "system"}, "report_style": vp.NARRATIVE_V4_STYLE}
        good = {
            "mode": "system",
            "overall_assessment": {
                "status": "watch",
                "headline": "Hệ thống hoạt động ổn định nhưng cần theo dõi tăng RAM.",
                "summary": "Các máy chủ phản hồi bình thường, không có sự cố mở.",
                "priority_hosts": [{"host": "WEB-SRV", "reason": "RAM tăng nhẹ trong giờ qua.", "refs": ["E001"]}],
            },
            "priority_findings": [{
                "category": "anomaly",
                "severity": "low",
                "title": "Biến động nhẹ bộ nhớ trên WEB-SRV",
                "detail": "RAM tăng đều nhưng vẫn thấp hơn ngưỡng cảnh báo.",
                "evidence_basis": "Trung bình 23,3%, P95 đạt 25,1%.",
                "refs": ["E002"],
            }],
            "forecast_assessment": {
                "headline": "Chưa có nguy cơ cạn kiệt trong ngắn hạn.",
                "detail": "Tốc độ tăng hiện tại chưa đẩy chỉ số sát ngưỡng.",
                "risk_level": "low",
                "highlights": [],
            },
            "recommendations": [{
                "priority": "low",
                "target": "WEB-SRV",
                "action": "Theo dõi thêm xu hướng bộ nhớ trong 6 giờ tới.",
                "reason": "Đảm bảo đà tăng không kéo dài.",
                "verification": "Xem biểu đồ RAM trong Monitoring → Latest data.",
                "refs": ["E002"],
            }],
            "data_limitations": [{"detail": "Ảnh chụp giới hạn trong cửa sổ 1 giờ.", "refs": []}],
        }
        vp.validate_v4_result(good, ctx, idx)
        s, f, r = vp.project_v4_to_legacy(good)
        self.assertTrue(s and len(f) >= 2 and len(r) == 1)

        # Reject healthy when active_problems exists
        idx_open = {**idx, "E005": {"ref": "E005", "kind": "active_problems"}}
        bad_healthy = json.loads(json.dumps(good))
        bad_healthy["overall_assessment"]["status"] = "healthy"
        with self.assertRaises(ValueError):
            vp.validate_v4_result(bad_healthy, ctx, idx_open)

        # Reject E001 leaked in prose
        bad_leak = json.loads(json.dumps(good))
        bad_leak["overall_assessment"]["summary"] = "Theo E001 mọi thứ ổn."
        with self.assertRaises(ValueError):
            vp.validate_v4_result(bad_leak, ctx, idx)

        # Reject XSS script tag
        bad_xss = json.loads(json.dumps(good))
        bad_xss["overall_assessment"]["headline"] = "<script>alert(1)</script> Ổn định"
        with self.assertRaises(ValueError):
            vp.validate_v4_result(bad_xss, ctx, idx)

    def test_incident_v4_valid_and_manual_close_guard(self):
        idx = self._sample_index()
        ctx = {
            "metadata": {"mode": "incident"},
            "report_style": vp.NARRATIVE_V4_STYLE,
            "v4_incident_analytics": {
                "scenario": "rdp",
                "closure_info": {"closure_mode": "manual_close_only"},
                "response_effectiveness_local": {"status": "improved_inconclusive"},
            },
        }
        good = {
            "mode": "incident",
            "incident_assessment": {
                "nature": "Leo thang cảnh báo đăng nhập thất bại nhiều lần trên WIN-CLIENT.",
                "summary": "Sự kiện mở ở mức Disaster và đã được quản trị viên đóng thủ công.",
                "confidence": "medium",
                "closure_interpretation": "Trigger Cấp 3 chỉ cho phép đóng thủ công, không tự động đóng; cần đối chiếu mẫu hậu kiểm.",
            },
            "root_cause_hypotheses": [{
                "hypothesis": "Kiểm thử hoặc dò mật khẩu từ IP thuộc vùng lab.",
                "likelihood": "high",
                "basis": "Event 4625 tăng liên tiếp sau các đợt chặn Cấp 2 liền trước.",
                "alternative_note": "Cũng có thể là lỗi cấu hình dịch vụ xác thực cục bộ vì Event 140 bằng 0.",
                "refs": ["E003"],
            }],
            "impact_assessment": {
                "scope": "WIN-CLIENT (dịch vụ xác thực/RDP).",
                "service_impact": "Không ghi nhận gián đoạn dịch vụ rộng, chưa có bằng chứng xâm nhập thành công.",
                "evidence_consistency": "Event 4625 tăng nhưng Event 140 bằng 0 nên cần kiểm tra log Security chi tiết.",
                "refs": ["E003"],
            },
            "response_effectiveness": {
                "verdict": "improved_inconclusive",
                "summary": "Chặn Cấp 2 thực thi và xác minh thành công nhưng quản trị viên đã hoàn tác trước khi đóng.",
                "before_after_comparison": "Số lỗi trở về 0 sau khi đóng nhưng thiếu bằng chứng loại trừ hoàn toàn yếu tố hoàn tác.",
                "undo_and_recurrence_note": "Các thao tác trước 23:05:52 thuộc đợt Cấp 2 liền trước; trong sự kiện có hoàn tác lúc 23:06:18.",
                "refs": ["E004"],
            },
            "residual_and_recurrence_risk": {
                "level": "medium",
                "detail": "Do biện pháp chặn đã được gỡ, nếu nguồn tấn công tiếp tục sẽ tái diễn.",
                "refs": ["E004"],
            },
            "action_plan": {
                "immediate": [],
                "verification": [{"target": "WIN-CLIENT", "action": "Kiểm tra Security Event Log 4625 và 4624.", "reason": "Xác định Logon Type và tài khoản đích.", "refs": ["E003"]}],
                "long_term": [{"target": "WIN-CLIENT", "action": "Giới hạn truy cập RDP theo dải IP quản trị.", "reason": "Giảm bề mặt tấn công.", "refs": []}],
            },
            "data_limitations": [{"detail": "Không có raw Windows Security Event Log.", "refs": []}],
        }
        vp.validate_v4_result(good, ctx, idx)

        # Reject false "tự động đóng" claim on manual_close_only trigger
        bad_auto = json.loads(json.dumps(good))
        bad_auto["incident_assessment"]["closure_interpretation"] = "Sự cố thuộc loại tự động đóng khi hết ngưỡng."
        with self.assertRaises(ValueError):
            vp.validate_v4_result(bad_auto, ctx, idx)

        # Reject claiming effective_with_evidence when local status is no_response_action
        ctx_no_resp = json.loads(json.dumps(ctx))
        ctx_no_resp["v4_incident_analytics"]["response_effectiveness_local"]["status"] = "no_response_action"
        bad_eff = json.loads(json.dumps(good))
        bad_eff["response_effectiveness"]["verdict"] = "effective_with_evidence"
        with self.assertRaises(ValueError):
            vp.validate_v4_result(bad_eff, ctx_no_resp, idx)

    def test_unify_trend_highlights_prevents_missing_and_colliding_refs(self):
        from ai_analysis import evidence_index
        sys_ctx = {
            "schema_version": "1.0",
            "metadata": {"mode": "system"},
            "evidence": [
                {"ref": "E001", "kind": "host", "host": "HOST-A", "hostid": "10001"},
            ],
        }
        t_ctx = {
            "schema_version": "1.0",
            "metadata": {"mode": "trend"},
            "evidence": [
                {"ref": "E001", "kind": "forecast", "host": "HOST-B",
                 "actual": {"itemid": "5001", "name": "CPU", "value": 12.0, "units": "%"},
                 "forecast": {"itemid": "5002", "name": "CPU fc", "value": 15.0, "units": "%"},
                 "forecast_horizon": "5m"},
                {"ref": "E002", "kind": "forecast", "host": "HOST-B",
                 "actual": {"itemid": "5003", "name": "RAM", "value": 40.0, "units": "%"},
                 "forecast": {"itemid": "5004", "name": "RAM fc", "value": 45.0, "units": "%"},
                 "forecast_horizon": "5m"},
            ],
        }
        hl = {
            "series_with_finite_timeleft": [
                {"series_ref": "E001", "duration_ref": "E999", "signal_ref": None, "host": "HOST-B", "metric": "CPU"}
            ],
            "series_with_out_of_domain_history": [
                {"ref": "E002", "host": "HOST-B", "metric": "RAM"}
            ],
            "series_with_unresolved_thresholds": [],
            "accuracy_overview": {
                "top_better_examples": [{"ref": "E001", "host": "HOST-B", "metric": "CPU"}],
                "top_worse_examples": [{"ref": "E002", "host": "HOST-B", "metric": "RAM"}],
            },
        }
        trend_ev, remapped = svc.unify_trend_highlights_with_system_context(sys_ctx, t_ctx, hl)
        unified = {**sys_ctx, "trend_evidence": trend_ev}
        idx = evidence_index(unified)
        # Disjoint refs allocated (E002, E003), unmapped E999 dropped to None
        s_ref = remapped["series_with_finite_timeleft"][0]["series_ref"]
        self.assertNotEqual(s_ref, "E001")
        self.assertIn(s_ref, idx)
        self.assertEqual(idx[s_ref]["host"], "HOST-B")
        self.assertIsNone(remapped["series_with_finite_timeleft"][0]["duration_ref"])
        ood_ref = remapped["series_with_out_of_domain_history"][0]["ref"]
        self.assertIn(ood_ref, idx)
        self.assertEqual(idx[ood_ref]["host"], "HOST-B")

        # Validate v4 accepts HOST-B highlight with unified HOST-B ref, and REJECTS HOST-A's E001
        sys_res = {
            "mode": "system",
            "overall_assessment": {"status": "watch", "headline": "Theo dõi tải CPU trên HOST-B.", "summary": "Tài nguyên ổn định nhưng cần theo dõi thêm.", "priority_hosts": []},
            "priority_findings": [{"category": "service", "severity": "info", "title": "Trạng thái máy chủ ổn định", "detail": "Máy chủ phản hồi bình thường.", "evidence_basis": "Không có sự cố mở.", "refs": ["E001"]}],
            "forecast_assessment": {
                "headline": "Dự báo tài nguyên HOST-B tăng nhẹ",
                "detail": "Các chỉ số nằm dưới ngưỡng cảnh báo.",
                "risk_level": "low",
                "highlights": [{"host": "HOST-B", "metric": "CPU", "interpretation": "Tăng nhẹ trong 5 phút tới.", "refs": [s_ref]}],
            },
            "recommendations": [{"priority": "low", "target": "HOST-B", "action": "Tiếp tục theo dõi.", "reason": "Tải ổn định.", "verification": "Xem biểu đồ CPU.", "refs": [s_ref]}],
            "data_limitations": [{"detail": "Ảnh chụp ngắn hạn.", "refs": []}],
        }
        vp.validate_v4_result(sys_res, unified, idx)
        bad_cross_host = json.loads(json.dumps(sys_res))
        bad_cross_host["forecast_assessment"]["highlights"][0]["refs"] = ["E001"]
        with self.assertRaises(ValueError):
            vp.validate_v4_result(bad_cross_host, unified, idx)

    def test_response_effectiveness_rejects_pre_apply_sample_and_handles_open_l3(self):
        from datetime import datetime, timezone
        iso = lambda ts: datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        ev = {"eventid": "9001", "clock": "1000", "name": "Test DoS"}
        acts = [{"action_id": "L2-1", "operation": "apply", "is_prior": False, "exec_status": "success", "verify_status": "verified", "executed_ts": 1010, "executed_hms_vn": "00:16:50"}]
        metrics = [{"metric": {"itemid": "701", "name": "Req/s", "key": "req.rate", "units": "req/s"}, "from_event": {"max": 100.0, "samples": 2}}]
        # Last recovery sample is at 1008 (BEFORE apply at 1010!) -> MUST be insufficient_data
        rec_before_apply = [{"itemid": "701", "statistics": {"samples": 1, "last": 5.0, "last_time": iso(1008)}}]
        eff = va.evaluate_response_effectiveness("dos", ev, 1050, acts, metrics, rec_before_apply, {"closure_mode": "auto_recovery", "closed_by_manual_action": False})
        self.assertEqual(eff["status"], "insufficient_data")

        # Open L3 manual_close_only with successful apply & improved post-apply sample -> improved_inconclusive (NOT not_effective)
        metrics_open_l3 = [{"metric": {"itemid": "701", "name": "Req/s", "key": "req.rate", "units": "req/s"},
                            "from_event": {"max": 100.0, "samples": 2},
                            "after_apply": {"samples": 2, "last": 3.0, "last_time": iso(1060)}}]
        eff_l3 = va.evaluate_response_effectiveness("dos", ev, None, acts, metrics_open_l3, [], {"closure_mode": "manual_close_only", "closed_by_manual_action": False})
        self.assertEqual(eff_l3["status"], "improved_inconclusive")

    def test_action_status_and_mismatched_event_freshness_and_zabbix_links(self):
        import native_ai_bridge as bridge
        from datetime import datetime, timezone
        iso = lambda ts: datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        # Reboot with missing pre-event sample -> Cần xác minh (Phương án 1)
        st = va.compute_incident_action_status(
            "general", {"eventid": "2297", "name": "Linux: Zabbix server has been restarted (uptime < 10m)"},
            2000, [], [{"is_contextual": False, "metric": {"itemid": "42240", "key": "system.uptime"}, "before_event": {"samples": 0}}],
            [{"itemid": "42240", "statistics": {"samples": 2, "last": 600, "last_time": iso(2100)}}],
            {"closure_mode": "auto_recovery", "closed_by_manual_action": False}, {"status": "no_response_action", "confounders": []},
        )
        self.assertEqual(st["code"], "verify_needed")
        self.assertEqual(st["label"], "Cần xác minh")

        # Event mismatch freshness check
        fr = va.evaluate_report_freshness("incident", {"event_id": "100", "prompt_version": "4.0"}, {"event_id": "101"})
        self.assertTrue(fr["is_stale"])
        self.assertEqual(fr["severity"], "danger")

        # Zabbix clickable links in evidence lookup
        lk = bridge._build_evidence_lookup([
            {"ref": "E001", "kind": "host", "host": "Zabbix server", "hostid": "90001", "total_items": 50},
            {"ref": "E002", "kind": "metric", "host": "Zabbix server", "itemid": "42269", "name": "CPU utilization", "value": 3.5, "units": "%", "quality": "valid"},
            {"ref": "E003", "kind": "event", "eventid": "2297", "objectid": "22388", "name": "Restarted", "severity": "2"},
            {"ref": "E004", "kind": "forecast", "host": "Zabbix server", "actual": {"itemid": "42269", "value": 3.5, "units": "%"}, "forecast": {"itemid": "46001", "value": 4.0, "units": "%"}, "forecast_horizon": "5m"},
        ])
        self.assertTrue(any("latest.view" in x["url"] for x in lk["E001"]["zabbix_links"]))
        self.assertTrue(any("history.php?action=showgraph&itemids[]=42269" in x["url"] for x in lk["E002"]["zabbix_links"]))
        self.assertTrue(any("tr_events.php?triggerid=22388&eventid=2297" in x["url"] for x in lk["E003"]["zabbix_links"]))
        self.assertEqual(len(lk["E004"]["zabbix_links"]), 2)
