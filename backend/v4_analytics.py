"""v4.0 Analytics, Time-Series Statistics, Chart Series, Timeline & Response Effectiveness.

Read-only analytical engine on top of Zabbix snapshots/history and response_v3 SQLite ledger.
Never modifies Zabbix configuration, never executes remediation, and never calls any LLM API.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone, timedelta
import ipaddress
import math
import re
from statistics import mean, median, pstdev
import time

TZ_VN = timezone(timedelta(hours=7))

WINDOW_SECONDS = {
    "1h": 3600,
    "6h": 21600,
    "24h": 86400,
}

MEASURE_VI = {
    "dos_l2_temp_block": "Chặn tạm IP nguồn lưu lượng HTTP bất thường (nftables trên WEB-SRV)",
    "dos_l2_restart_apache": "Khởi động lại dịch vụ Apache trên WEB-SRV (Cấp 2)",
    "dos_l3_long_block": "Chặn dài hạn IP nguồn HTTP (nftables Cấp 3)",
    "dos_l3_hard_block_ratelimit": "Chặn dài hạn và giới hạn tốc độ HTTP (nftables Cấp 3)",
    "rdp_l2_temp_block": "Chặn tạm IP nguồn đăng nhập RDP thất bại (Windows Firewall ActiveStore)",
    "rdp_l3_long_block": "Chặn dài hạn IP nguồn RDP (Windows Firewall Cấp 3)",
    "rdp_l3_restrict_port3389": "Hạn chế truy cập cổng RDP 3389 (Windows Firewall Cấp 3)",
    "defender_l2_restore_rtp": "Khôi phục tự động bảo vệ thời gian thực Microsoft Defender",
    "defender_l2_reenable_rtp": "Bật lại bảo vệ thời gian thực Microsoft Defender (Cấp 2)",
    "defender_l3_isolate": "Cô lập mạng máy trạm WIN-CLIENT (Cấp 3)",
    "defender_l3_isolate_host": "Cô lập mạng máy trạm WIN-CLIENT (Cấp 3)",
    "undo_dos_l2_temp_block": "Hoàn tác chặn tạm IP nguồn HTTP trên WEB-SRV",
    "undo_dos_l3_long_block": "Hoàn tác chặn dài hạn IP nguồn HTTP trên WEB-SRV",
    "undo_dos_l3_hard_block_ratelimit": "Hoàn tác chặn dài hạn và giới hạn tốc độ HTTP trên WEB-SRV",
    "undo_rdp_l2_temp_block": "Hoàn tác chặn tạm IP nguồn RDP trên WIN-CLIENT",
    "undo_rdp_l3_long_block": "Hoàn tác chặn dài hạn IP nguồn RDP trên WIN-CLIENT",
    "undo_rdp_l3_restrict_port3389": "Hoàn tác hạn chế truy cập cổng RDP 3389 trên WIN-CLIENT",
    "undo_defender_l3_isolate": "Hoàn tác cô lập mạng máy trạm WIN-CLIENT",
    "undo_defender_l3_isolate_host": "Hoàn tác cô lập mạng máy trạm WIN-CLIENT",
}


def format_subject_short(subject: str | None) -> str:
    """Prefix 'IP ' ONLY for valid IPv4/IPv6 addresses; otherwise use neutral 'Đối tượng:' label."""
    s = str(subject or "").strip()
    if not s:
        return ""
    try:
        ipaddress.ip_address(s)
        return f" · IP {s}"
    except ValueError:
        return f" · Đối tượng: {s}"

EXEC_STATUS_VI = {
    "success": "Thành công",
    "failed": "Thất bại",
    "denied": "Bị từ chối",
    "skipped": "Bỏ qua",
    "error": "Lỗi thực thi",
}

VERIFY_STATUS_VI = {
    "verified": "Đã xác minh",
    "failed": "Xác minh thất bại",
    "not_verified": "Chưa xác minh",
    "skipped": "Bỏ qua xác minh",
    "n/a": "Không áp dụng",
}

UNDO_STATE_VI = {
    "active": "Đang hiệu lực",
    "undone": "Đã hoàn tác",
    "expired": "Đã hết hạn",
    "not_reversible": "Không hoàn tác (giữ bảo vệ)",
    "n/a": "Không áp dụng",
}

ACTOR_VI = {
    "zabbix-action-auto": "Zabbix Action tự động (Cấp 2)",
    "Admin": "Quản trị viên (Thủ công)",
    "admin": "Quản trị viên (Thủ công)",
    "manual": "Quản trị viên (Thủ công)",
}

EFFECTIVENESS_LABELS = {
    "effective_with_evidence": "Đạt hiệu quả (có bằng chứng)",
    "improved_inconclusive": "Có cải thiện, chưa đủ kết luận",
    "not_effective": "Chưa đạt hiệu quả mong muốn",
    "insufficient_data": "Chưa đủ dữ liệu đánh giá",
    "no_response_action": "Không có biện pháp phản ứng liên quan",
}

CLOSURE_MODE_VI = {
    "manual_close_only": "Chỉ đóng thủ công (Trigger không có điều kiện tự phục hồi)",
    "auto_recovery_or_manual": "Tự phục hồi theo ngưỡng (cho phép đóng thủ công)",
    "auto_recovery": "Tự phục hồi theo điều kiện Trigger",
}

SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|token|password|passwd|secret|authorization|cookie)\s*[:=]\s*[^\s,;\"']{6,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{12,}\b"),
]


def sanitize_text_for_llm(text: str | None, max_len: int = 400) -> str:
    """Redact accidental secrets and cap untrusted Zabbix string lengths."""
    if not text:
        return ""
    s = str(text)
    for pat in SECRET_PATTERNS:
        s = pat.sub("[REDACTED]", s)
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > max_len:
        s = s[: max_len - 1].rstrip() + "…"
    return s


def fmt_dt_vn(value) -> str:
    """Format epoch int or ISO string to unified dd/mm/YYYY HH:MM:SS (UTC+7)."""
    if value is None or value == "":
        return "Chưa ghi nhận"
    try:
        if isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(int(value), tz=TZ_VN)
        else:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(TZ_VN)
        return dt.strftime("%d/%m/%Y %H:%M:%S")
    except Exception:
        return str(value)


def fmt_hms_vn(value) -> str:
    if value is None or value == "":
        return "--:--:--"
    try:
        if isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(int(value), tz=TZ_VN)
        else:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(TZ_VN)
        return dt.strftime("%H:%M:%S")
    except Exception:
        return str(value)


def translate_measure(code: str | None) -> str:
    if not code:
        return "Thao tác phản ứng"
    return MEASURE_VI.get(code, code)


def translate_exec_status(code: str | None) -> str:
    return EXEC_STATUS_VI.get(str(code or "").lower(), str(code or "Không rõ"))


def translate_verify_status(code: str | None) -> str:
    return VERIFY_STATUS_VI.get(str(code or "").lower(), str(code or "Không rõ"))


def translate_undo_state(code: str | None) -> str:
    return UNDO_STATE_VI.get(str(code or "").lower(), str(code or "Không áp dụng"))


def translate_actor(actor: str | None) -> str:
    if not actor:
        return "Hệ thống"
    return ACTOR_VI.get(str(actor), str(actor))


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def parse_ts_epoch(value) -> int | None:
    """Parse Unix epoch (int/numeric str) or timezone-aware ISO 8601 string into int seconds."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, float):
        return int(value) if math.isfinite(value) and value > 0 else None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        if re.fullmatch(r"[0-9]{1,12}", s):
            n = int(s)
            return n if n > 0 else None
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is not None and dt.utcoffset() is not None:
                return int(dt.timestamp())
        except Exception:
            return None
    return None


def _event_host_names(ev: dict) -> list[str]:
    out: list[str] = []
    for h in ev.get("hosts") or []:
        if isinstance(h, dict):
            name = (h.get("name") or h.get("host") or "").strip()
        elif isinstance(h, str):
            name = h.strip()
        else:
            name = ""
        if name and name not in out:
            out.append(name)
    return out


def _is_closed_occurrence(rec: dict, parent: dict | None = None) -> bool:
    if rec.get("recovery_event_recorded") is True:
        return True
    rid = rec.get("r_eventid")
    if rid is not None and str(rid).strip() not in ("", "0", "None", "False"):
        return True
    if parent is not None:
        if parent.get("recovery_event_recorded") is True:
            return True
        prid = parent.get("r_eventid")
        if prid is not None and str(prid).strip() not in ("", "0", "None", "False"):
            return True
    return False


def _fmt_iso_vn(ts: int) -> str:
    return datetime.fromtimestamp(int(ts), tz=TZ_VN).isoformat()


def filter_and_summarize_system_events(
    events: list[dict],
    *,
    collected_at,
    window: str = "1h",
    scope_host: str = "",
) -> dict:
    """Single source of truth for System event filtering, deduplication, and window statistics.

    Used consistently by UI summaries (v3_summary), AI prompt builder (v4_prompt), and validator.
    Never uses current wall-clock time when collected_at is provided; never double-counts
    active_problems vs recent_events; never mixes pre-window unmonitored problems into in-window counts.
    """
    scope = (scope_host or "").strip()
    if scope == "all":
        scope = ""
    win_key = (window or "1h").strip()
    win_sec = WINDOW_SECONDS.get(win_key, 3600)
    end_ts = parse_ts_epoch(collected_at)
    if end_ts is None:
        end_ts = int(time.time())
    start_ts = end_ts - win_sec
    future_limit = end_ts + 30

    active_problems: list[dict] = []
    pre_window_open: list[dict] = []
    unmapped_active: list[dict] = []
    unmonitored_problems: list[dict] = []
    unverified_problems: list[dict] = []
    recent_in_window: list[dict] = []
    unclassified_ts_records: list[dict] = []

    seen_in_window_eids: set[str] = set()
    by_host: dict[str, int] = {}
    by_sev: dict[str, int] = {}
    in_window_ts: list[int] = []
    durations: list[int] = []
    intervals: list[tuple[int, int]] = []
    host_durations: dict[str, list[int]] = {}
    host_intervals: dict[str, list[tuple[int, int]]] = {}
    host_without_dur: dict[str, int] = {}

    total_in_window = 0
    closed_in_window = 0
    unclosed_in_window = 0
    outside_window_occ = 0
    unclassified_ts_occ = 0

    def _overlap_stats(ivs: list[tuple[int, int]]) -> tuple[bool, int | None]:
        if not ivs:
            return False, None
        ordered = sorted(ivs, key=lambda x: (x[0], x[1]))
        has_ov = False
        merged: list[list[int]] = [[ordered[0][0], ordered[0][1]]]
        for s, e in ordered[1:]:
            if s < merged[-1][1]:
                has_ov = True
                if e > merged[-1][1]:
                    merged[-1][1] = e
            else:
                merged.append([s, e])
        return has_ov, sum(max(0, e - s) for s, e in merged)

    def _record_in_window_occ(eid_str: str | None, ts: int, hosts_list: list[str], sev_lbl: str, closed: bool, dur):
        nonlocal total_in_window, closed_in_window, unclosed_in_window
        if eid_str:
            if eid_str in seen_in_window_eids:
                return False
            seen_in_window_eids.add(eid_str)
        total_in_window += 1
        if closed:
            closed_in_window += 1
        else:
            unclosed_in_window += 1
        by_sev[sev_lbl] = by_sev.get(sev_lbl, 0) + 1
        has_dur = isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur >= 0
        dur_int = int(dur) if has_dur else None
        for hn in (hosts_list or ["Chưa xác định thiết bị"]):
            by_host[hn] = by_host.get(hn, 0) + 1
            if dur_int is not None:
                host_durations.setdefault(hn, []).append(dur_int)
                host_intervals.setdefault(hn, []).append((ts, ts + dur_int))
            else:
                host_without_dur[hn] = host_without_dur.get(hn, 0) + 1
        in_window_ts.append(ts)
        if dur_int is not None:
            durations.append(dur_int)
            intervals.append((ts, ts + dur_int))
        return True

    # Pass 1: Process problem categories first so active_problems take precedence on eventid dedup
    problem_rows = []
    history_rows = []
    for ev in events or []:
        if not isinstance(ev, dict):
            continue
        k = ev.get("kind")
        if k in ("active_problems", "unmonitored_problems", "unverified_problems"):
            problem_rows.append(ev)
        elif k in ("recent_events", "recent_event_group"):
            history_rows.append(ev)

    for ev in problem_rows:
        k = ev.get("kind")
        ev_hosts = _event_host_names(ev)
        if scope:
            if scope not in ev_hosts:
                if not ev_hosts and k == "active_problems":
                    unmapped_active.append(ev)
                continue
        sev_lbl = str(ev.get("severity_label") or ev.get("severity") or "unknown")
        ts = parse_ts_epoch(ev.get("clock"))
        if ts is None:
            ts = parse_ts_epoch(ev.get("event_time"))
        eid = str(ev.get("eventid") or "").strip() or None

        if k == "active_problems":
            active_problems.append(ev)
            if ts is None or ts > future_limit:
                unclassified_ts_occ += 1
                unclassified_ts_records.append(ev)
            elif ts < start_ts:
                pre_window_open.append(ev)
            else:
                _record_in_window_occ(eid, ts, ev_hosts, sev_lbl, False, ev.get("duration_seconds"))
        elif k == "unmonitored_problems":
            unmonitored_problems.append(ev)
            # Only count into in-window events if it actually occurred inside [start_ts, end_ts]
            if ts is not None and start_ts <= ts <= future_limit:
                _record_in_window_occ(eid, ts, ev_hosts, sev_lbl, _is_closed_occurrence(ev), ev.get("duration_seconds"))
        elif k == "unverified_problems":
            unverified_problems.append(ev)
            if ts is not None and start_ts <= ts <= future_limit:
                _record_in_window_occ(eid, ts, ev_hosts, sev_lbl, _is_closed_occurrence(ev), ev.get("duration_seconds"))

    # Pass 2: Process recent_events and recent_event_group with occurrence-level window filtering
    for ev in history_rows:
        k = ev.get("kind")
        ev_hosts = _event_host_names(ev)
        if scope and scope not in ev_hosts:
            continue
        sev_lbl = str(ev.get("severity_label") or ev.get("severity") or "unknown")

        if k == "recent_event_group":
            occs = ev.get("occurrences")
            if not isinstance(occs, list) or not occs:
                unclassified_ts_occ += int(ev.get("count") or 1)
                unclassified_ts_records.append(ev)
                continue
            kept_occs = []
            occ_ts_list = []
            for occ in occs:
                if not isinstance(occ, dict):
                    unclassified_ts_occ += 1
                    continue
                ots = parse_ts_epoch(occ.get("clock"))
                if ots is None:
                    ots = parse_ts_epoch(occ.get("event_time"))
                if ots is None or ots > future_limit:
                    unclassified_ts_occ += 1
                    continue
                if ots < start_ts:
                    outside_window_occ += 1
                    continue
                oeid = str(occ.get("eventid") or "").strip() or None
                closed = _is_closed_occurrence(occ, ev)
                dur = occ.get("duration_seconds") if "duration_seconds" in occ else ev.get("duration_seconds")
                if _record_in_window_occ(oeid, ots, ev_hosts, sev_lbl, closed, dur):
                    kept_occs.append(occ)
                    occ_ts_list.append(ots)
            if kept_occs:
                filtered_grp = dict(ev)
                filtered_grp["occurrences"] = kept_occs
                filtered_grp["count"] = len(kept_occs)
                filtered_grp["first_event_time"] = _fmt_iso_vn(min(occ_ts_list))
                filtered_grp["last_event_time"] = _fmt_iso_vn(max(occ_ts_list))
                recent_in_window.append(filtered_grp)
        else:
            ts = parse_ts_epoch(ev.get("clock"))
            if ts is None:
                ts = parse_ts_epoch(ev.get("event_time"))
            if ts is None or ts > future_limit:
                unclassified_ts_occ += 1
                unclassified_ts_records.append(ev)
                continue
            if ts < start_ts:
                outside_window_occ += 1
                continue
            eid = str(ev.get("eventid") or "").strip() or None
            closed = _is_closed_occurrence(ev)
            if _record_in_window_occ(eid, ts, ev_hosts, sev_lbl, closed, ev.get("duration_seconds")):
                recent_in_window.append(ev)

    duration_by_host: dict[str, dict] = {}
    for hn, h_total in by_host.items():
        hd = host_durations.get(hn, [])
        h_ov, h_union = _overlap_stats(host_intervals.get(hn, []))
        duration_by_host[hn] = {
            "total_in_window": h_total,
            "with_duration_count": len(hd),
            "without_duration_count": host_without_dur.get(hn, 0),
            "min_duration_seconds": min(hd) if hd else None,
            "max_duration_seconds": max(hd) if hd else None,
            "avg_duration_seconds": round(sum(hd) / len(hd), 1) if hd else None,
            "total_duration_seconds": sum(hd) if hd else 0,
            "has_overlapping_events": h_ov,
            "union_duration_seconds": h_union,
            "durations_seconds": sorted(hd),
            "count_under_60s": sum(1 for d in hd if d < 60),
            "count_60s_to_179s": sum(1 for d in hd if 60 <= d < 180),
            "count_ge_180s": sum(1 for d in hd if d >= 180),
            "count_ge_300s": sum(1 for d in hd if d >= 300),
        }

    g_ov, g_union = _overlap_stats(intervals)
    dur_summary = {
        "with_duration_count": len(durations),
        "without_duration_count": max(0, total_in_window - len(durations)),
        "total_duration_seconds": sum(durations) if durations else 0,
        "max_duration_seconds": max(durations) if durations else None,
        "min_duration_seconds": min(durations) if durations else None,
        "avg_duration_seconds": round(sum(durations) / len(durations), 1) if durations else None,
        "has_overlapping_events": g_ov,
        "union_duration_seconds": g_union,
        "durations_seconds": sorted(durations),
        "count_ge_180s": sum(1 for d in durations if d >= 180),
        "by_host": duration_by_host,
        "overlap_caution": "Không cộng thời lượng các sự kiện chồng lấn để suy ra tổng thời gian gián đoạn liên tục của dịch vụ.",
    }

    stats = {
        "window": win_key,
        "scope_host": scope or "all",
        "window_start": _fmt_iso_vn(start_ts),
        "window_end": _fmt_iso_vn(end_ts),
        "total_event_occurrences_in_window": total_in_window,
        "open_active_problems_count": len(active_problems),
        "pre_window_open_problems_count": len(pre_window_open),
        "unmonitored_problems_count": len(unmonitored_problems),
        "unverified_problems_count": len(unverified_problems),
        "unmapped_active_problems_count": len(unmapped_active),
        "closed_in_window_count": closed_in_window,
        "unclosed_or_unknown_closure_in_window_count": unclosed_in_window,
        "by_host": by_host,
        "by_severity": by_sev,
        "outside_window_excluded_occurrences": outside_window_occ,
        "unclassified_timestamp_occurrences": unclassified_ts_occ,
        "first_event_time": _fmt_iso_vn(min(in_window_ts)) if in_window_ts else None,
        "last_event_time": _fmt_iso_vn(max(in_window_ts)) if in_window_ts else None,
        "duration_summary": dur_summary,
        "duration_caution": "Mốc đầu và cuối chỉ là khung quan sát các sự kiện rời rạc, KHÔNG phải thời lượng liên tục của một sự cố đơn lẻ trừ khi có duration_seconds cụ thể.",
    }
    return {
        "start_ts": start_ts,
        "end_ts": end_ts,
        "active_problems": active_problems,
        "pre_window_open_problems": pre_window_open,
        "unmapped_active_problems": unmapped_active,
        "unmonitored_problems": unmonitored_problems,
        "unverified_problems": unverified_problems,
        "recent_in_window": recent_in_window,
        "unclassified_ts_records": unclassified_ts_records,
        "event_statistics": stats,
    }


def compute_series_stats(
    rows: list[dict],
    *,
    units: str = "",
    start_ts: int | None = None,
    end_ts: int | None = None,
    nominal_interval: float | None = None,
) -> dict:
    """Compute rich time-series statistics and data coverage/gap diagnostics from raw Zabbix history rows.

    Splits halves by actual time midpoint (not sample count) and never reports
    a bogus 100% relative increase from a 0 baseline (delta_pct = None when baseline is 0).
    """
    pts: list[tuple[int, float]] = []
    for r in rows or []:
        try:
            ts = int(r["clock"])
            val = float(r["value"])
            if math.isfinite(val):
                pts.append((ts, val))
        except (KeyError, ValueError, TypeError):
            continue
    pts.sort(key=lambda x: x[0])
    if not pts:
        if start_ts is not None and end_ts is not None and end_ts > start_ts:
            win_span = int(end_ts - start_ts)
            eff_int = float(nominal_interval) if (isinstance(nominal_interval, (int, float)) and 0 < nominal_interval <= 86400) else None
            gap_th = max(int(win_span * 0.10), int((eff_int or 60) * 6), 300)
            return {
                "samples": 0,
                "window_start_ts": int(start_ts),
                "window_end_ts": int(end_ts),
                "expected_interval_seconds": round(eff_int, 1) if eff_int else None,
                "expected_samples": max(1, round(win_span / eff_int)) if eff_int else None,
                "coverage_ratio": 0.0,
                "first_half_samples": 0,
                "second_half_samples": 0,
                "max_gap_seconds": win_span,
                "interior_max_gap_seconds": 0,
                "max_any_gap_seconds": win_span,
                "leading_gap_seconds": win_span,
                "trailing_gap_seconds": win_span,
                "freshness_seconds": win_span,
                "gap_threshold_seconds": gap_th,
                "significant_gap": True,
                "significant_gaps": [{
                    "kind": "full_missing",
                    "start_ts": int(start_ts),
                    "end_ts": int(end_ts),
                    "duration_seconds": win_span,
                    "start": _fmt_iso_vn(int(start_ts)),
                    "end": _fmt_iso_vn(int(end_ts)),
                }],
                "half_comparison_reliable": False,
                "delta_pct": None,
                "delta_note": f"không có mẫu đo trong toàn khung ({_fmt_dur_vi(win_span)})",
                "direction": "insufficient_data",
                "anomaly": None,
                "largest_gap_start": _fmt_iso_vn(int(start_ts)),
                "largest_gap_end": _fmt_iso_vn(int(end_ts)),
                "largest_gap_start_ts": int(start_ts),
                "largest_gap_end_ts": int(end_ts),
            }
        return {"samples": 0}
    vals = [v for _, v in pts]
    svals = sorted(vals)
    avg_v = mean(vals)
    med_v = median(vals)
    p95_v = _percentile(svals, 95)
    std_v = pstdev(vals) if len(vals) > 1 else 0.0

    gaps: list[tuple[int, int, int]] = []
    max_gap = 0
    max_gap_start = None
    max_gap_end = None
    for idx in range(1, len(pts)):
        g = pts[idx][0] - pts[idx - 1][0]
        if g > 0:
            gaps.append((g, pts[idx - 1][0], pts[idx][0]))
        if g > max_gap:
            max_gap = g
            max_gap_start = pts[idx - 1][0]
            max_gap_end = pts[idx][0]

    observed_interval = None
    if len(gaps) >= 4:
        med_g = median([g for g, _, _ in gaps])
        if 0 < med_g <= 7200:
            observed_interval = float(med_g)

    eff_interval = None
    if isinstance(nominal_interval, (int, float)) and 0 < nominal_interval <= 86400:
        eff_interval = float(nominal_interval)
    elif observed_interval is not None:
        eff_interval = observed_interval

    win_span = (end_ts - start_ts) if (start_ts is not None and end_ts is not None and end_ts > start_ts) else max(0, pts[-1][0] - pts[0][0])
    leading_gap = max(0, pts[0][0] - start_ts) if start_ts is not None else 0
    trailing_gap = max(0, end_ts - pts[-1][0]) if end_ts is not None else 0
    expected_samples = max(1, round(win_span / eff_interval)) if (eff_interval and win_span > 0) else None
    coverage_ratio = round(min(1.0, len(vals) / expected_samples), 3) if expected_samples else None

    # Cadence-aware significant gap threshold: >= 10% of window AND >= 6x sampling interval (min 300s)
    gap_threshold = max(
        int(win_span * 0.10) if win_span > 0 else 300,
        int((eff_interval or 60) * 6),
        300,
    )
    edge_threshold = gap_threshold if win_span > 0 else max(int((eff_interval or 60) * 6), 300)

    # Authoritative gap list computed strictly from raw samples (never distorted by downsampling)
    significant_gaps: list[dict] = []
    if start_ts is not None and win_span > 0 and leading_gap >= edge_threshold:
        significant_gaps.append({
            "kind": "leading",
            "start_ts": int(start_ts),
            "end_ts": int(pts[0][0]),
            "duration_seconds": int(leading_gap),
            "start": _fmt_iso_vn(int(start_ts)),
            "end": _fmt_iso_vn(int(pts[0][0])),
        })
    interior_sig_gaps: list[dict] = []
    for g, t0, t1 in gaps:
        if g >= gap_threshold:
            item_gap = {
                "kind": "interior",
                "start_ts": int(t0),
                "end_ts": int(t1),
                "duration_seconds": int(g),
                "start": _fmt_iso_vn(int(t0)),
                "end": _fmt_iso_vn(int(t1)),
            }
            significant_gaps.append(item_gap)
            interior_sig_gaps.append(item_gap)
    if end_ts is not None and win_span > 0 and trailing_gap >= edge_threshold:
        significant_gaps.append({
            "kind": "trailing",
            "start_ts": int(pts[-1][0]),
            "end_ts": int(end_ts),
            "duration_seconds": int(trailing_gap),
            "start": _fmt_iso_vn(int(pts[-1][0])),
            "end": _fmt_iso_vn(int(end_ts)),
        })

    significant_gap = bool(significant_gaps)
    interior_max_gap = max_gap
    max_any_gap = max(
        [interior_max_gap] + [g["duration_seconds"] for g in significant_gaps]
    )
    # When only leading/trailing gap is significant (no interior gap >= threshold), reflect that honest gap in max_gap_seconds
    if significant_gaps and not interior_sig_gaps:
        biggest_edge = max(significant_gaps, key=lambda g: g["duration_seconds"])
        reported_max_gap = biggest_edge["duration_seconds"]
        reported_gap_start = biggest_edge["start_ts"]
        reported_gap_end = biggest_edge["end_ts"]
    else:
        reported_max_gap = interior_max_gap
        reported_gap_start = max_gap_start
        reported_gap_end = max_gap_end

    # Split by actual window midpoint when window bounds are known, else sample span midpoint
    if start_ts is not None and end_ts is not None and end_ts > start_ts:
        mid_ts = start_ts + (end_ts - start_ts) / 2.0
    elif len(pts) > 1 and (pts[-1][0] - pts[0][0]) > 0:
        mid_ts = pts[0][0] + (pts[-1][0] - pts[0][0]) / 2.0
    else:
        mid_ts = None

    if mid_ts is not None and len(pts) > 1:
        first_vals = [v for t, v in pts if t <= mid_ts]
        second_vals = [v for t, v in pts if t > mid_ts]
    else:
        half = max(1, len(vals) // 2)
        first_vals = vals[:half]
        second_vals = vals[half:] if len(vals) > 1 else vals[:1]

    first_half_n = len(first_vals)
    second_half_n = len(second_vals)
    half_comparison_reliable = bool(
        not significant_gap
        and first_half_n >= 3
        and second_half_n >= 3
    )

    if not first_vals or not second_vals:
        half = max(1, len(vals) // 2)
        first_vals_calc = vals[:half]
        second_vals_calc = vals[half:] if len(vals) > 1 else vals[:1]
    else:
        first_vals_calc = first_vals
        second_vals_calc = second_vals

    first_half = mean(first_vals_calc)
    second_half = mean(second_vals_calc)
    delta_half = second_half - first_half

    delta_pct: float | None
    delta_note: str | None = None
    if len(vals) < 3:
        delta_pct = None
        if significant_gap:
            delta_note = f"chỉ có {len(vals)} mẫu đo và thiếu mẫu đáng kể (khoảng trống lớn nhất {_fmt_dur_vi(max_any_gap)})"
        else:
            delta_note = f"chỉ có {len(vals)} mẫu đo, chưa đủ xác định xu hướng"
    elif not half_comparison_reliable and significant_gap:
        delta_pct = None
        delta_note = f"thiếu mẫu đáng kể (khoảng trống lớn nhất {_fmt_dur_vi(max_any_gap)})"
    elif abs(first_half) <= 1e-6:
        # Mathematically undefined relative % from 0 baseline — never fabricate 100%
        delta_pct = None if abs(delta_half) > 1e-6 else 0.0
        if abs(delta_half) > 1e-6:
            delta_note = f"tăng từ 0 lên {round(second_half, 4)}" if delta_half > 0 else f"giảm từ 0 xuống {round(second_half, 4)}"
    elif units == "%" and abs(first_half) < 0.5:
        # Near-zero % baseline: report percentage-point change instead of inflated relative %
        delta_pct = None
        delta_note = f"thay đổi {round(delta_half, 2):+.2f} điểm %"
    else:
        delta_pct = round((delta_half / abs(first_half)) * 100.0, 2)

    delta_pp = round(delta_half, 2) if units == "%" else None

    if len(vals) < 3 or (not half_comparison_reliable and significant_gap):
        direction = "insufficient_data"
    elif units == "%":
        if delta_half >= 3.0 or (vals[-1] - vals[0] >= 5.0 and delta_half > 1.5):
            direction = "up"
        elif delta_half <= -3.0 or (vals[-1] - vals[0] <= -5.0 and delta_half < -1.5):
            direction = "down"
        else:
            direction = "stable"
    else:
        if delta_pct is not None:
            if delta_pct >= 20.0 and abs(delta_half) > 1e-4:
                direction = "up"
            elif delta_pct <= -20.0 and abs(delta_half) > 1e-4:
                direction = "down"
            else:
                direction = "stable"
        else:
            # Baseline was 0: use unit-aware meaningful absolute change
            min_abs = 500.0 if units == "bps" else (0.05 if units == "s" else 1.0)
            if delta_half >= min_abs:
                direction = "up"
            elif delta_half <= -min_abs:
                direction = "down"
            else:
                direction = "stable"

    z_latest = (vals[-1] - avg_v) / std_v if std_v > 1e-6 else 0.0
    anomaly_reason = None
    if len(vals) >= 6:
        if units == "%":
            if z_latest >= 2.5 and (vals[-1] - avg_v) >= 8.0 and vals[-1] >= 35.0:
                anomaly_reason = "spike_latest"
            elif half_comparison_reliable and delta_half >= 8.0 and vals[-1] >= 60.0:
                anomaly_reason = "sustained_rise"
            elif p95_v >= 80.0:
                anomaly_reason = "high_p95"
        elif units == "bps":
            if z_latest >= 2.8 and vals[-1] >= 1_000_000 and (vals[-1] - avg_v) >= 500_000:
                anomaly_reason = "spike_latest"
        elif units == "s":
            if z_latest >= 2.8 and vals[-1] >= 0.25 and (vals[-1] - avg_v) >= 0.1:
                anomaly_reason = "spike_latest"
        else:
            if z_latest >= 2.8 and vals[-1] >= 10.0 and (vals[-1] - avg_v) >= 5.0:
                anomaly_reason = "spike_latest"

    out = {
        "samples": len(vals),
        "window_start_ts": int(start_ts) if start_ts is not None else int(pts[0][0]),
        "window_end_ts": int(end_ts) if end_ts is not None else int(pts[-1][0]),
        "expected_interval_seconds": round(eff_interval, 1) if eff_interval else None,
        "expected_samples": expected_samples,
        "coverage_ratio": coverage_ratio,
        "first_half_samples": first_half_n,
        "second_half_samples": second_half_n,
        "max_gap_seconds": reported_max_gap,
        "interior_max_gap_seconds": interior_max_gap,
        "max_any_gap_seconds": max_any_gap,
        "leading_gap_seconds": leading_gap,
        "trailing_gap_seconds": trailing_gap,
        "freshness_seconds": trailing_gap if end_ts is not None else None,
        "gap_threshold_seconds": gap_threshold,
        "significant_gap": significant_gap,
        "significant_gaps": significant_gaps,
        "half_comparison_reliable": half_comparison_reliable,
        "current": round(vals[-1], 4),
        "min": round(svals[0], 4),
        "max": round(svals[-1], 4),
        "avg": round(avg_v, 4),
        "median": round(med_v, 4),
        "p95": round(p95_v, 4),
        "stddev": round(std_v, 4),
        "first": round(vals[0], 4),
        "last": round(vals[-1], 4),
        "first_half_avg": round(first_half, 4),
        "second_half_avg": round(second_half, 4),
        "delta_half": round(delta_half, 4),
        "delta_pct": delta_pct,
        "direction": direction,
        "anomaly": anomaly_reason,
        "first_ts": pts[0][0],
        "last_ts": pts[-1][0],
    }
    if reported_gap_start is not None and reported_gap_end is not None and reported_max_gap >= gap_threshold:
        out["largest_gap_start"] = _fmt_iso_vn(reported_gap_start)
        out["largest_gap_end"] = _fmt_iso_vn(reported_gap_end)
        out["largest_gap_start_ts"] = reported_gap_start
        out["largest_gap_end_ts"] = reported_gap_end
    if delta_pp is not None:
        out["delta_pp"] = delta_pp
    if delta_note is not None:
        out["delta_note"] = delta_note
    return out


def downsample_series(rows: list[dict], max_points: int = 48, *, gap_threshold: int | None = None) -> list[list]:
    """Downsample raw Zabbix history rows to compact [[ts, rounded_val], ...] preserving peaks and gap boundaries."""
    pts: list[tuple[int, float]] = []
    for r in rows or []:
        try:
            ts = int(r["clock"])
            val = float(r["value"])
            if math.isfinite(val):
                pts.append((ts, val))
        except (KeyError, ValueError, TypeError):
            continue
    pts.sort(key=lambda x: x[0])
    if len(pts) <= max_points:
        return [[ts, round(v, 4)] for ts, v in pts]

    # Collect mandatory boundary points around significant gaps so charts break cleanly
    mandatory: dict[int, float] = {pts[0][0]: pts[0][1], pts[-1][0]: pts[-1][1]}
    if gap_threshold and gap_threshold > 0:
        for idx in range(1, len(pts)):
            if pts[idx][0] - pts[idx - 1][0] >= gap_threshold:
                mandatory[pts[idx - 1][0]] = pts[idx - 1][1]
                mandatory[pts[idx][0]] = pts[idx][1]

    selected: dict[int, float] = dict(mandatory)
    inner = pts[1:-1]
    buckets = max(1, (max_points - len(mandatory)) // 2)
    step = len(inner) / buckets
    for b in range(buckets):
        lo = int(b * step)
        hi = max(lo + 1, int((b + 1) * step))
        chunk = inner[lo:hi]
        if not chunk:
            continue
        mn = min(chunk, key=lambda x: x[1])
        mx = max(chunk, key=lambda x: x[1])
        if mn[0] == mx[0]:
            # Flat bucket: pick first and last timestamps to avoid artificial horizontal spacing distortion
            selected[chunk[0][0]] = chunk[0][1]
            selected[chunk[-1][0]] = chunk[-1][1]
        else:
            selected[mn[0]] = mn[1]
            selected[mx[0]] = mx[1]
    return [[ts, round(val, 4)] for ts, val in sorted(selected.items(), key=lambda x: x[0])]


_ROLE_PRIORITY = {
    "cpu": 10,
    "ram": 20,
    "disk": 30,
    "http_time": 40,
    "apache_rps": 45,
    "apache_workers": 48,
    "tcp80": 50,
    "disk_read": 55,
    "disk_write": 56,
    "icmp_latency": 15,
    "icmp_loss": 16,
    "net_in": 65,
    "net_out": 66,
    "sec_counter": 70,
    "cpu_detail": 95,
}


def _select_system_key_items(snapshot: dict) -> dict[str, list[dict]]:
    """Select balanced, role-prioritized key numeric items per host (order-independent)."""
    by_host: dict[str, list[dict]] = defaultdict(list)
    host_names = {h["hostid"]: h["name"] for h in snapshot.get("hosts", [])}
    for it in snapshot.get("items", []):
        if it.get("status") != "0" or it.get("state") != "0":
            continue
        if it.get("value_type") not in ("0", "3"):
            continue
        k = it.get("key_", "")
        k_low = k.lower()
        hname = host_names.get(it["hostid"], "")
        role = None
        if k == "system.cpu.util":
            role = "cpu"
        elif k in ("system.cpu.util[,user]", "system.cpu.util[,system]", "system.cpu.util[,iowait]"):
            role = "cpu_detail"
        elif k in ("vm.memory.util", "vm.memory.utilization", "vm.memory.size[pused]"):
            role = "ram"
        elif k in (
            "vfs.fs.size[/,pused]",
            "vfs.fs.dependent.size[/,pused]",
            "vfs.fs.dependent.size[C:,pused]",
            "vfs.fs.size[C:,pused]",
        ):
            role = "disk"
        elif k.startswith("vfs.dev.read.rate["):
            role = "disk_read"
        elif k.startswith("vfs.dev.write.rate["):
            role = "disk_write"
        elif k.startswith("web.test.time["):
            role = "http_time"
        elif k == "v3.apache.reqpersec":
            role = "apache_rps"
        elif k == "v3.apache.busyworkers":
            role = "apache_workers"
        elif k == "net.tcp.socket.count[,80,,,established]":
            role = "tcp80"
        elif k == "icmppingsec":
            role = "icmp_latency"
        elif k == "icmppingloss":
            role = "icmp_loss"
        elif k.startswith("net.if.in[ifInOctets."):
            role = "net_in"
        elif k.startswith("net.if.out[ifOutOctets."):
            role = "net_out"
        elif k.startswith("net.if.in[") and not any(w in k_low for w in ("discards", "errors", "dropped")):
            role = "net_in"
        elif k.startswith("net.if.out[") and not any(w in k_low for w in ("discards", "errors", "dropped")):
            role = "net_out"
        elif k.startswith(("net.if.in.errors[", "net.if.out.errors[", "net.if.in.discards[", "net.if.out.discards[")) or (
            k.startswith(("net.if.in[", "net.if.out[")) and any(w in k_low for w in ("discards", "errors", "dropped"))
        ):
            role = "net_errors"
        elif "eventlog.count[" in k_low and any(code in k_low for code in ("4625", "140", "5001")):
            role = "sec_counter"
        if role:
            by_host[hname].append({**it, "_role": role})
    for hname in by_host:
        by_host[hname].sort(key=lambda x: (_ROLE_PRIORITY.get(x["_role"], 99), x.get("key_", "")))
    return by_host


def build_system_window_analytics(
    snapshot: dict,
    pairs: list[dict],
    *,
    window: str = "1h",
    scope_host: str = "",
) -> dict:
    """Pull real Zabbix history for selected window (1h/6h/24h) and build host stats, pfSense summary, sparklines & forecast curves."""
    from analysis_context import get_history

    win_sec = WINDOW_SECONDS.get(window, 3600)
    try:
        end_ts = int(datetime.fromisoformat(snapshot["collected_at"]).timestamp())
    except Exception:
        end_ts = int(time.time())
    start_ts = end_ts - win_sec

    host_names = {h["hostid"]: h["name"] for h in snapshot.get("hosts", [])}
    key_items_by_host = _select_system_key_items(snapshot)

    fetch_map: dict[str, dict] = {}
    for hname, items in key_items_by_host.items():
        if scope_host and hname != scope_host:
            continue
        for it in items:
            if it["_role"] in (
                "cpu", "ram", "disk", "disk_read", "disk_write",
                "http_time", "apache_rps", "apache_workers", "tcp80",
                "icmp_latency", "icmp_loss", "net_in", "net_out", "sec_counter", "cpu_detail",
            ):
                fetch_map[it["itemid"]] = it
    for p in pairs or []:
        src = p.get("source")
        if src and (not scope_host or host_names.get(src["hostid"]) == scope_host):
            fetch_map[src["itemid"]] = src

    history = {}
    if fetch_map:
        try:
            history = get_history(list(fetch_map.values()), start_ts, end_ts)
        except Exception:
            history = {}

    host_analytics: dict[str, dict] = {}
    anomalies: list[dict] = []
    for h in snapshot.get("hosts", []):
        hname = h["name"]
        if scope_host and hname != scope_host:
            continue
        items = key_items_by_host.get(hname, [])
        all_host_items = [i for i in snapshot.get("items", []) if i["hostid"] == h["hostid"]]

        metrics_stats = []
        primary_spark = []
        primary_spark_label = ""
        pfsense_net = None

        is_pfsense = any(i.get("_role") == "icmp_latency" for i in items) and not any(i.get("_role") == "cpu" for i in items)
        if is_pfsense:
            if_statuses = [i for i in all_host_items if i.get("key_", "").startswith("net.if.status[") and i.get("quality") == "valid"]
            if_up = sum(1 for i in if_statuses if i.get("numeric_value") == 1)
            if_total = len(if_statuses)
            err_items = [i for i in items if i.get("_role") == "net_errors" and i.get("numeric_value") is not None]
            total_err = sum(int(i["numeric_value"]) for i in err_items)
            in_items = [i for i in items if i.get("_role") == "net_in" and i.get("numeric_value") is not None]
            out_items = [i for i in items if i.get("_role") == "net_out" and i.get("numeric_value") is not None]
            total_in_bps = sum(float(i["numeric_value"]) for i in in_items)
            total_out_bps = sum(float(i["numeric_value"]) for i in out_items)
            lat_item = next((i for i in items if i.get("_role") == "icmp_latency"), None)
            loss_item = next((i for i in items if i.get("_role") == "icmp_loss"), None)
            lat_ms = round(float(lat_item["numeric_value"]) * 1000.0, 2) if lat_item and lat_item.get("numeric_value") is not None else None
            loss_pct = round(float(loss_item["numeric_value"]), 2) if loss_item and loss_item.get("numeric_value") is not None else None

            busiest = max(in_items, key=lambda x: float(x.get("numeric_value") or 0), default=None)
            if busiest:
                primary_spark = downsample_series(history.get(busiest["itemid"], []), max_points=32)
                primary_spark_label = busiest.get("name", "Lưu lượng vào")
            elif lat_item:
                primary_spark = [[t, round(v * 1000.0, 2)] for t, v in downsample_series(history.get(lat_item["itemid"], []), max_points=32)]
                primary_spark_label = "Độ trễ ICMP (ms)"

            pfsense_net = {
                "latency_ms": lat_ms,
                "loss_pct": loss_pct,
                "total_in_bps": round(total_in_bps, 2),
                "total_out_bps": round(total_out_bps, 2),
                "interfaces_up": if_up,
                "interfaces_total": if_total,
                "errors_discards": total_err,
            }

        for it in items:
            role = it["_role"]
            if role == "net_errors":
                continue
            rows = history.get(it["itemid"], [])
            st = compute_series_stats(rows, units=it.get("units", ""), start_ts=start_ts, end_ts=end_ts)
            if st.get("samples", 0) == 0:
                continue
            entry = {
                "itemid": it["itemid"],
                "role": role,
                "name": it["name"],
                "key": it["key_"],
                "units": it.get("units", ""),
                **st,
            }
            metrics_stats.append(entry)
            if st.get("anomaly"):
                anomalies.append({
                    "host": hname,
                    "metric": it["name"],
                    "key": it["key_"],
                    "units": it.get("units", ""),
                    "anomaly": st["anomaly"],
                    "current": st["current"],
                    "avg": st["avg"],
                    "p95": st["p95"],
                    "delta_pct": st["delta_pct"],
                    "direction": st["direction"],
                })
            if not is_pfsense and role == "ram" and not primary_spark:
                primary_spark = downsample_series(rows, max_points=32, gap_threshold=st.get("gap_threshold_seconds"))
                primary_spark_label = "RAM (%)"

        if not is_pfsense and not primary_spark:
            cpu_it = next((i for i in items if i["_role"] == "cpu"), None)
            if cpu_it:
                primary_spark = downsample_series(history.get(cpu_it["itemid"], []), max_points=32)
                primary_spark_label = "CPU (%)"

        host_analytics[hname] = {
            "host": hname,
            "window": window,
            "metrics_stats": metrics_stats,
            "sparkline": primary_spark,
            "sparkline_label": primary_spark_label,
            "pfsense": pfsense_net,
        }

    forecast_series: dict[str, dict] = {}
    for p in pairs or []:
        src = p.get("source")
        fc = p.get("forecast")
        if not src or not fc:
            continue
        hname = host_names.get(src["hostid"], "")
        if scope_host and hname != scope_host:
            continue
        rows = history.get(src["itemid"], [])
        st = compute_series_stats(rows, units=src.get("units", ""), start_ts=start_ts, end_ts=end_ts)
        pts = downsample_series(rows, max_points=44, gap_threshold=st.get("gap_threshold_seconds"))
        key_id = f"{hname}::{src['key_']}"
        forecast_series[key_id] = {
            "host": hname,
            "metric": src.get("name", ""),
            "key": src.get("key_", ""),
            "units": src.get("units", ""),
            "horizon": p.get("forecast_horizon", ""),
            "points": pts,
            "stats": st,
            "gap_threshold_seconds": st.get("gap_threshold_seconds"),
            "significant_gaps": st.get("significant_gaps", []),
            "window_start_ts": st.get("window_start_ts", start_ts),
            "window_end_ts": st.get("window_end_ts", end_ts),
        }

    # Aggregate data coverage / missing-sample gaps with EXACT intersection vs single-series max (P1.1)
    all_stats = [
        (hname, ms)
        for hname, hdata in host_analytics.items()
        for ms in (hdata.get("metrics_stats") or [])
    ]
    gap_series = [(hname, ms) for hname, ms in all_stats if ms.get("significant_gap")]
    max_gap_pair = max(all_stats, key=lambda x: int(x[1].get("max_gap_seconds") or 0), default=None)
    max_gap_all = int(max_gap_pair[1].get("max_gap_seconds") or 0) if max_gap_pair else 0
    unreliable_half_cnt = sum(1 for _, ms in all_stats if not ms.get("half_comparison_reliable", True))

    gap_intervals = [
        (int(ms["largest_gap_start_ts"]), int(ms["largest_gap_end_ts"]))
        for _, ms in gap_series
        if isinstance(ms.get("largest_gap_start_ts"), int) and isinstance(ms.get("largest_gap_end_ts"), int)
    ]
    common_intersection = None
    if gap_intervals:
        inter_start = max(s for s, _ in gap_intervals)
        inter_end = min(e for _, e in gap_intervals)
        if inter_end > inter_start:
            inter_sec = inter_end - inter_start
            common_intersection = {
                "start": fmt_dt_vn(inter_start),
                "end": fmt_dt_vn(inter_end),
                "duration_seconds": inter_sec,
                "duration_label": _fmt_dur_vi(inter_sec),
                "affected_series_count": len(gap_intervals),
            }

    max_single_gap = None
    if max_gap_pair and max_gap_all > 0:
        mh, mms = max_gap_pair
        max_single_gap = {
            "host": mh,
            "metric": mms.get("name", ""),
            "duration_seconds": max_gap_all,
            "duration_label": _fmt_dur_vi(max_gap_all),
            "start": fmt_dt_vn(mms.get("largest_gap_start")) if mms.get("largest_gap_start") else None,
            "end": fmt_dt_vn(mms.get("largest_gap_end")) if mms.get("largest_gap_end") else None,
        }

    common_gap_note = None
    if common_intersection:
        common_gap_note = (
            f"Khoảng giao chung của {common_intersection['affected_series_count']} chuỗi: "
            f"{common_intersection['start']} → {common_intersection['end']} ({common_intersection['duration_label']})"
        )
        if max_single_gap and max_single_gap["duration_seconds"] > common_intersection["duration_seconds"] + 60:
            common_gap_note += f"; khoảng trống lớn nhất trên 1 chuỗi: {max_single_gap['duration_label']}"
    elif max_single_gap and gap_series:
        common_gap_note = f"Không có một khoảng giao chung duy nhất; khoảng trống lớn nhất trên 1 chuỗi: {max_single_gap['duration_label']}"

    if all_stats and len(gap_series) >= max(1, int(len(all_stats) * 0.5)) and max_gap_all >= max(int(win_sec * 0.15), 1800):
        cov_status = "major_gap"
        cov_note = (
            f"{len(gap_series)}/{len(all_stats)} chuỗi thời gian có khoảng thiếu dữ liệu lớn ({common_gap_note or ''}). "
            "KHÔNG khẳng định dữ liệu lịch sử đầy đủ, KHÔNG suy diễn thiết bị mất kết nối trong toàn bộ khoảng trống và hạn chế kết luận xu hướng liên tục."
        )
    elif gap_series:
        cov_status = "partial_gaps"
        cov_note = f"{len(gap_series)}/{len(all_stats)} chuỗi thời gian có khoảng thiếu mẫu đáng kể ({common_gap_note or ''}); cần thận trọng khi so sánh xu hướng."
    else:
        cov_status = "complete"
        cov_note = "Các chuỗi thời gian trong khung phân tích không ghi nhận khoảng thiếu mẫu lớn bất thường."
    data_coverage_summary = {
        "total_series": len(all_stats),
        "series_with_significant_gap": len(gap_series),
        "series_with_unreliable_half_comparison": unreliable_half_cnt,
        "max_gap_seconds": max_gap_all,
        "common_gap_intersection": common_intersection,
        "max_single_series_gap": max_single_gap,
        "common_gap_window": common_gap_note,
        "coverage_status": cov_status,
        "note_vi": cov_note,
    }

    # Summarize real event durations (when recovery_clock was fetched in snapshot)
    ev_durations: dict[str, dict] = {}
    for ev in snapshot.get("recent_events") or []:
        try:
            clk = int(ev.get("clock") or 0)
        except Exception:
            continue
        if clk < start_ts:
            continue
        ev_hosts = [h.get("name") or h.get("host") for h in (ev.get("hosts") or []) if isinstance(h, dict)]
        for hn in ev_hosts or ["unknown"]:
            if scope_host and hn != scope_host:
                continue
            b = ev_durations.setdefault(hn, {"events_in_window": 0, "with_duration": 0, "total_duration_seconds": 0, "max_duration_seconds": 0})
            b["events_in_window"] += 1
            dur = ev.get("duration_seconds")
            if isinstance(dur, (int, float)) and dur >= 0:
                b["with_duration"] += 1
                b["total_duration_seconds"] += int(dur)
                if int(dur) > b["max_duration_seconds"]:
                    b["max_duration_seconds"] = int(dur)

    return {
        "window": window,
        "window_seconds": win_sec,
        "start_ts": start_ts,
        "end_ts": end_ts,
        "start_label": fmt_dt_vn(start_ts),
        "end_label": fmt_dt_vn(end_ts),
        "hosts": host_analytics,
        "forecast_series": forecast_series,
        "anomalies": anomalies[:12],
        "event_duration_summary": ev_durations,
        "data_coverage_summary": data_coverage_summary,
    }


def compact_system_analytics_for_llm(analytics: dict) -> dict:
    """Distill balanced, role-prioritized window analytics for DeepSeek (no raw point arrays)."""
    allowed_roles = (
        "cpu", "ram", "disk", "http_time", "apache_rps", "apache_workers", "tcp80",
        "disk_read", "disk_write", "icmp_latency", "icmp_loss", "net_in", "net_out",
        "sec_counter", "cpu_detail",
    )
    hosts_out = []
    ev_dur_map = analytics.get("event_duration_summary") or {}
    for hname, hdata in (analytics.get("hosts") or {}).items():
        raw_stats = [ms for ms in (hdata.get("metrics_stats") or []) if ms.get("role") in allowed_roles]
        raw_stats.sort(key=lambda m: (_ROLE_PRIORITY.get(m.get("role", ""), 99), m.get("key", "")))
        # Keep up to 12 balanced series, capping net_in<=3, net_out<=3 and cpu_detail<=1
        stats_compact = []
        net_in_cnt = 0
        net_out_cnt = 0
        cpu_det_cnt = 0
        for ms in raw_stats:
            role = ms.get("role")
            if role == "net_in":
                if net_in_cnt >= 3:
                    continue
                net_in_cnt += 1
            elif role == "net_out":
                if net_out_cnt >= 3:
                    continue
                net_out_cnt += 1
            elif role == "cpu_detail":
                if cpu_det_cnt >= 1:
                    continue
                cpu_det_cnt += 1
            row = {
                "metric": ms["name"],
                "key": ms["key"],
                "role": role,
                "units": ms["units"],
                "samples": ms["samples"],
                "half_samples": [ms.get("first_half_samples", 0), ms.get("second_half_samples", 0)],
                "max_gap_seconds": ms.get("max_gap_seconds", 0),
                "current": ms["current"],
                "min": ms["min"],
                "avg": ms["avg"],
                "p95": ms["p95"],
                "max": ms["max"],
                "direction": ms["direction"],
            }
            if ms.get("delta_half") is not None:
                row["delta_half"] = ms["delta_half"]
            if ms.get("delta_pct") is not None:
                row["delta_pct_vs_first_half"] = ms["delta_pct"]
            if ms.get("anomaly"):
                row["anomaly"] = ms["anomaly"]
            if ms.get("significant_gap"):
                row["significant_gap"] = True
                if ms.get("expected_samples") is not None:
                    row["expected_samples"] = ms["expected_samples"]
            if not ms.get("half_comparison_reliable", True):
                row["half_comparison_reliable"] = False
            if ms.get("leading_gap_seconds", 0) > 300:
                row["leading_gap_seconds"] = ms["leading_gap_seconds"]
            if ms.get("trailing_gap_seconds", 0) > 300:
                row["trailing_gap_seconds"] = ms["trailing_gap_seconds"]
            if ms.get("delta_pp") is not None:
                row["delta_pp"] = ms["delta_pp"]
            if ms.get("delta_note"):
                row["delta_note"] = ms["delta_note"]
            stats_compact.append(row)
            if len(stats_compact) >= 12:
                break
        entry = {
            "host": hname,
            "window_stats": stats_compact,
        }
        if hdata.get("pfsense"):
            entry["pfsense_network"] = hdata["pfsense"]
        if hname in ev_dur_map:
            entry["event_duration_summary"] = ev_dur_map[hname]
        hosts_out.append(entry)
    out = {
        "window": analytics.get("window", "1h"),
        "window_range": f"{analytics.get('start_label')} -> {analytics.get('end_label')} (UTC+7)",
        "hosts": hosts_out,
        "pre_threshold_anomalies": analytics.get("anomalies", [])[:8],
    }
    if analytics.get("data_coverage_summary"):
        out["data_coverage_summary"] = analytics["data_coverage_summary"]
    return out


def classify_incident_scenario(event: dict | None, triggers: list[dict] | None = None) -> str:
    """Identify neutral investigation category — NEVER assume plain HTTP unavailable is a DoS attack (P0.3)."""
    tags = {t.get("tag"): str(t.get("value", "")).lower() for t in ((event or {}).get("tags") or [])}
    if tags.get("scenario") in ("dos", "rdp", "defender"):
        return tags["scenario"]
    title = ((event or {}).get("name") or "").lower()
    trig_desc = " ".join(str(t.get("description") or "") for t in (triggers or []) if isinstance(t, dict)).lower()
    combined = f"{title} {trig_desc}"

    if any(k in combined for k in ("dos", "tấn công http", "flood", "vượt ngưỡng tấn công", "quá tải nghiêm trọng", "cấp 1 - dos", "cấp 2 - dos", "cấp 3 - dos")):
        return "dos"
    if any(k in combined for k in ("rdp", "vét cạn", "brute", "4625", "đăng nhập thất bại")):
        return "rdp"
    if any(k in combined for k in ("defender", "rtp", "bảo vệ thời gian thực", "5001")):
        return "defender"
    if any(k in combined for k in ("http", "apache", "web scenario", "web.test")):
        if any(k in combined for k in ("slow", "latency", "response time", "chậm", "độ trễ")):
            return "http_performance"
        return "http_availability"
    if any(k in combined for k in ("cpu", "memory", "ram", "disk", "swap", "i/o", "quá tải")):
        return "resource"
    if any(k in combined for k in ("icmp", "ping", "packet loss", "interface", "pfsense", "unreachable")):
        return "network"
    return "general"


def ledger_scenario_family(scenario: str) -> str:
    """Map investigation category to response_v3 ledger scenario family ONLY for read-only ledger correlation."""
    if scenario in ("dos", "http_availability", "http_performance"):
        return "dos"
    if scenario in ("rdp", "defender"):
        return scenario
    return "general"


def incident_metric_role(key: str) -> str | None:
    """Classify an exact Zabbix item key into a clean diagnostic role (NEVER matches CPU guest/idle sub-items!)."""
    k = (key or "").strip()
    k_low = k.lower()
    if k == "system.cpu.util":
        return "cpu"
    if k in ("vm.memory.util", "vm.memory.utilization", "vm.memory.size[pused]"):
        return "ram"
    if k in (
        "vfs.fs.dependent.size[/,pused]", "vfs.fs.size[/,pused]",
        "vfs.fs.dependent.size[C:,pused]", "vfs.fs.size[C:,pused]",
    ):
        return "disk"
    if k.startswith("web.test.fail["):
        return "http_fail"
    if k.startswith("web.test.rspcode["):
        return "http_code"
    if k.startswith("web.test.time["):
        return "http_time"
    if k == "v3.apache.reqpersec":
        return "apache_rps"
    if k == "v3.apache.busyworkers":
        return "apache_workers"
    if k == "net.tcp.socket.count[,80,,,established]":
        return "tcp80"
    if k == "v3.dos.l2.blocks":
        return "dos_blocks"
    if "eventlog.count[" in k_low and "4625" in k_low:
        return "sec_4625"
    if "eventlog.count[" in k_low and "140" in k_low:
        return "sec_140"
    if k == "v3.rdp.l2.blocks":
        return "rdp_blocks"
    if "antivirusproduct" in k_low:
        return "wmi_av"
    if "eventlog.count[" in k_low and "5001" in k_low:
        return "sec_5001"
    if k_low.startswith('service.info["windefend",state]') or k_low.startswith("service.info[windefend"):
        return "svc_windefend"
    if k == "v3.def.l2.restores":
        return "def_restores"
    if k == "icmppingsec":
        return "icmp_latency"
    if k == "icmppingloss":
        return "icmp_loss"
    if k == "agent.ping":
        return "agent_ping"
    if k.startswith("vfs.dev.read.rate["):
        return "disk_read"
    if k.startswith("vfs.dev.write.rate["):
        return "disk_write"
    if k.startswith("net.if.in[") and not any(w in k_low for w in ("discards", "errors", "dropped")):
        return "net_in"
    if k.startswith("net.if.out[") and not any(w in k_low for w in ("discards", "errors", "dropped")):
        return "net_out"
    return None


_INCIDENT_SCENARIO_ROLES = {
    "http_availability": ("http_fail", "http_code", "http_time", "apache_rps", "apache_workers", "tcp80", "cpu", "ram", "net_in", "net_out"),
    "http_performance": ("http_time", "http_code", "http_fail", "apache_rps", "apache_workers", "tcp80", "cpu", "ram", "net_in", "net_out"),
    "dos": ("apache_rps", "apache_workers", "tcp80", "http_time", "http_code", "http_fail", "cpu", "ram", "net_in", "net_out"),
    "rdp": ("sec_4625", "sec_140", "rdp_blocks", "cpu", "ram", "agent_ping", "net_in"),
    "defender": ("wmi_av", "sec_5001", "svc_windefend", "def_restores", "cpu", "ram", "agent_ping"),
    "resource": ("cpu", "ram", "disk", "disk_read", "disk_write", "net_in", "net_out", "agent_ping"),
    "network": ("icmp_latency", "icmp_loss", "net_in", "net_out", "agent_ping", "cpu"),
    "general": ("cpu", "ram", "disk", "icmp_latency", "agent_ping", "net_in", "net_out"),
}


def select_contextual_incident_items(snapshot: dict, host_ids: list[str], scenario: str, exclude_ids: set[str]) -> list[dict]:
    """Select balanced, role-prioritized contextual items (order-independent, never crowded by CPU sub-items)."""
    role_order = _INCIDENT_SCENARIO_ROLES.get(scenario, _INCIDENT_SCENARIO_ROLES["general"])
    prio_map = {r: idx for idx, r in enumerate(role_order)}
    candidates: list[tuple[int, str, str, dict]] = []
    for it in snapshot.get("items", []):
        if str(it.get("hostid")) not in host_ids:
            continue
        if str(it.get("itemid")) in exclude_ids:
            continue
        if it.get("status") != "0" or it.get("state") != "0" or it.get("value_type") not in ("0", "3"):
            continue
        role = incident_metric_role(it.get("key_", ""))
        if role and role in prio_map:
            candidates.append((prio_map[role], it.get("key_", ""), str(it.get("itemid", "")), it))

    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    picked: list[dict] = []
    role_counts: dict[str, int] = {}
    for _, _, _, it in candidates:
        role = incident_metric_role(it.get("key_", "")) or ""
        # Cap each role to 1 item so no single metric family crowds out RAM/HTTP/Apache/Network!
        if role_counts.get(role, 0) >= 1:
            continue
        role_counts[role] = role_counts.get(role, 0) + 1
        picked.append(it)
        if len(picked) >= 8:
            break
    return picked


def compute_incident_sample_breakdown(key: str, rows: list[dict]) -> dict:
    """Deterministically count normal vs abnormal samples for incident metrics with known semantics (P0.1)."""
    pts: list[tuple[int, float]] = []
    for r in rows or []:
        try:
            ts = int(r["clock"])
            val = float(r["value"])
            if math.isfinite(val):
                pts.append((ts, val))
        except (KeyError, ValueError, TypeError):
            continue
    pts.sort(key=lambda x: x[0])
    n = len(pts)
    if n == 0:
        return {"total_samples": 0}
    vals = [v for _, v in pts]
    k = (key or "").strip()
    k_low = k.lower()
    out: dict = {
        "total_samples": n,
        "zero_samples": sum(1 for v in vals if v == 0),
        "nonzero_samples": sum(1 for v in vals if v != 0),
    }
    if k.startswith("web.test.fail["):
        abn = sum(1 for v in vals if v > 0)
        norm = sum(1 for v in vals if v == 0)
        trans = sum(1 for a, b in zip(vals, vals[1:]) if (a > 0) != (b > 0))
        out.update({"semantics": "http_failed_step", "abnormal_samples": abn, "normal_samples": norm, "state_transitions": trans})
    elif k.startswith("web.test.rspcode["):
        ok_n = sum(1 for v in vals if 200 <= v < 400)
        err_n = n - ok_n
        out.update({"semantics": "http_status_code", "ok_2xx_3xx_samples": ok_n, "error_samples": err_n})
    elif k.startswith("service.info["):
        run_n = sum(1 for v in vals if v == 0)
        out.update({"semantics": "windows_service_state", "running_samples": run_n, "non_running_samples": n - run_n})
    elif "antivirusproduct" in k_low:
        on_n = sum(1 for v in vals if int(v) & 4096)
        out.update({"semantics": "defender_rtp_bitmask", "rtp_on_samples": on_n, "rtp_off_samples": n - on_n})
    elif "eventlog.count[" in k_low:
        out.update({"semantics": "eventlog_counter", "sum_in_window": round(sum(vals), 2)})
    return out


def collect_v3_actions_classified(
    eventid: str,
    event: dict | None = None,
    recovery_time: int | None = None,
    *,
    ledger_module=None,
) -> list[dict]:
    """Read-only v3 ledger lookup that NEVER drops in-incident undos and separates prior waves from current event."""
    if ledger_module is None:
        try:
            from response_v3 import ledger as ledger_module
        except Exception:
            return []

    eid_str = str(eventid)
    try:
        direct_rows = ledger_module.list_for_event(eid_str, readonly=True)
    except Exception:
        return []

    ev_clock = int((event or {}).get("clock") or 0)
    scenario = ledger_scenario_family(classify_incident_scenario(event))
    hosts = (event or {}).get("hosts") or []
    host_name = (hosts[0].get("name") or hosts[0].get("host") or "") if hosts else ""

    end_window = (recovery_time + 15) if recovery_time else (ev_clock + 1800 if ev_clock else int(time.time()))
    prior_start = ev_clock - 300 if ev_clock else 0

    by_id: dict[str, dict] = {}
    for r in direct_rows:
        r_copy = dict(r)
        ts = int(r_copy.get("executed_ts") or 0)
        if str(r_copy.get("event_id") or "") == eid_str:
            r_copy["_relation"] = "direct_event"
            by_id[r_copy["action_id"]] = r_copy
        elif recovery_time and ts > recovery_time + 15:
            # Never mix a later, separate event's action into an already-closed incident!
            continue
        elif ev_clock and prior_start <= ts < ev_clock - 15:
            r_copy["_relation"] = "prior_escalation_wave"
            by_id[r_copy["action_id"]] = r_copy
        else:
            r_copy["_relation"] = "concurrent_during_incident"
            by_id[r_copy["action_id"]] = r_copy

    host_rows: list[dict] = []
    if host_name and ev_clock:
        try:
            host_rows = ledger_module.list_for_host(host_name, limit=40, readonly=True)
        except Exception:
            host_rows = []

    for hr in host_rows:
        aid = hr["action_id"]
        if aid in by_id:
            continue
        ts = int(hr.get("executed_ts") or 0)
        same_scenario = (scenario != "general" and str(hr.get("scenario", "")).lower() == scenario)
        if not same_scenario:
            continue
        if ev_clock - 15 <= ts <= end_window:
            r_copy = dict(hr)
            r_copy["_relation"] = "concurrent_during_incident"
            by_id[aid] = r_copy
        elif prior_start <= ts < ev_clock - 15:
            r_copy = dict(hr)
            r_copy["_relation"] = "prior_escalation_wave"
            by_id[aid] = r_copy

    # Always pull any undo whose target_action_id is in the matched set (fixes dropped UNDO-2306-9F0D!)
    included_ids = set(by_id.keys())
    for hr in host_rows:
        aid = hr["action_id"]
        if aid in by_id:
            continue
        if hr.get("operation") == "undo" and hr.get("target_action_id") in included_ids:
            parent_rel = by_id[hr["target_action_id"]]["_relation"]
            ts = int(hr.get("executed_ts") or 0)
            rel = "concurrent_during_incident" if (ev_clock and ev_clock - 15 <= ts <= end_window) else parent_rel
            r_copy = dict(hr)
            r_copy["_relation"] = rel
            by_id[aid] = r_copy

    rows = sorted(by_id.values(), key=lambda r: int(r.get("seq") or 0))
    relation_labels = {
        "direct_event": "Trực tiếp cho sự kiện này",
        "concurrent_during_incident": "Diễn ra trong sự kiện (Cấp 2 đồng thời / hoàn tác liên quan)",
        "prior_escalation_wave": "Đợt Cấp 2 liền trước (bối cảnh leo thang)",
    }

    enriched = []
    for r in rows:
        rel = r.get("_relation", "direct_event")
        level_num = r.get("level")
        op = r.get("operation", "apply")
        type_vi = "Hoàn tác" if op == "undo" else f"Cấp {level_num}"
        enriched.append({
            **{k: v for k, v in r.items() if k != "_relation"},
            "relation": rel,
            "relation_label": relation_labels.get(rel, rel),
            "is_prior": rel == "prior_escalation_wave",
            "type_label": type_vi,
            "measure_label": translate_measure(r.get("measure")),
            "exec_status_label": translate_exec_status(r.get("exec_status")),
            "verify_status_label": translate_verify_status(r.get("verify_status")),
            "undo_state_label": translate_undo_state(r.get("undo_state")),
            "actor_label": translate_actor(r.get("actor")),
            "executed_at_vn": fmt_dt_vn(r.get("executed_at") or r.get("executed_ts")),
            "executed_hms_vn": fmt_hms_vn(r.get("executed_at") or r.get("executed_ts")),
        })
    return enriched


def detect_closure_mode(event: dict, triggers: list[dict], recovery_time: int | None) -> dict:
    """Explicitly reconcile Zabbix event closure metadata with trigger config (P0.5)."""
    trig = triggers[0] if triggers else {}
    rec_mode = str(trig.get("recovery_mode", "0"))
    manual_allowed = str(trig.get("manual_close", "0")) == "1"
    acks = event.get("acknowledges") or []
    ack_closed = any((int(a.get("action") or 0) & 1) for a in acks if str(a.get("action", "")).isdigit())
    has_userid = str(event.get("userid") or "0") not in ("", "0", "None")
    has_corr = str(event.get("correlationid") or "0") not in ("", "0", "None") or str(event.get("c_eventid") or "0") not in ("", "0", "None")

    if rec_mode == "2":
        mode = "manual_close_only"
        closed_how = "Đóng thủ công bởi quản trị viên" if recovery_time else "Đang mở (yêu cầu đóng thủ công)"
        basis = "manual_close_recorded" if recovery_time else "open_no_recovery_event"
    elif manual_allowed and (ack_closed or has_userid):
        mode = "auto_recovery_or_manual"
        closed_how = "Đóng thủ công bởi quản trị viên" if recovery_time else "Đang mở"
        basis = "manual_close_recorded" if recovery_time else "open_no_recovery_event"
    elif recovery_time and has_corr:
        mode = "auto_recovery_or_manual" if manual_allowed else "auto_recovery"
        closed_how = "Đóng theo quy tắc tương quan sự kiện"
        basis = "global_correlation_recorded"
    elif manual_allowed:
        mode = "auto_recovery_or_manual"
        closed_how = "Đã ghi nhận đóng (chưa có cờ đóng thủ công; phù hợp điều kiện Trigger)" if recovery_time else "Đang mở"
        basis = "not_identified_no_manual_flag" if recovery_time else "open_no_recovery_event"
    else:
        mode = "auto_recovery"
        closed_how = "Đã ghi nhận đóng (Trigger không cho đóng thủ công)" if recovery_time else "Đang mở"
        basis = "trigger_recovery_inferred_no_manual_close" if recovery_time else "open_no_recovery_event"

    return {
        "event_closed": bool(recovery_time is not None),
        "closure_mode": mode,
        "closure_mode_label": CLOSURE_MODE_VI[mode],
        "closure_evidence_basis": basis,
        "manual_close_allowed": manual_allowed,
        "closed_by_manual_action": bool(recovery_time and (rec_mode == "2" or ack_closed or has_userid)),
        "closed_how_label": closed_how,
        "service_recovery_note": "Đóng sự kiện trên Zabbix chỉ xác nhận bản ghi đóng/điều kiện Trigger, KHÔNG đồng nghĩa nguyên nhân gốc đã được xử lý nếu thiếu mẫu hậu kiểm và log gốc.",
    }


def _fmt_dur_vi(seconds: int | float | None) -> str:
    if seconds is None:
        return "—"
    s = max(0, int(round(float(seconds))))
    if s < 60:
        return f"{s} giây"
    if s < 3600:
        m, r = divmod(s, 60)
        return f"{m}p {r}s" if r else f"{m} phút"
    h, rem = divmod(s, 3600)
    m = rem // 60
    return f"{h}g {m}p" if m else f"{h} giờ"


def _iso_to_epoch(val) -> float | None:
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str) and val.strip():
        try:
            return datetime.fromisoformat(val.strip().replace("Z", "+00:00")).timestamp()
        except Exception:
            return None
    return None


def build_incident_timeline_and_kpis(
    event: dict,
    recovery_time: int | None,
    actions: list[dict],
    closure_info: dict,
) -> dict:
    """Build deterministic KPI timings, horizontal lifecycle bar, and 2-phase vertical timeline."""
    ev_id = str(event.get("eventid") or "")
    ev_clock = int(event.get("clock") or 0)
    duration = (recovery_time - ev_clock) if (recovery_time and ev_clock) else None

    in_incident_applies = [a for a in actions if not a.get("is_prior") and a.get("operation") == "apply"]
    in_incident_undos = [a for a in actions if not a.get("is_prior") and a.get("operation") == "undo"]

    first_apply = in_incident_applies[0] if in_incident_applies else None
    first_apply_ts = int(first_apply["executed_ts"]) if first_apply and first_apply.get("executed_ts") else None

    reaction_sec = (first_apply_ts - ev_clock) if (first_apply_ts and ev_clock) else None
    if reaction_sec is not None and reaction_sec < 0:
        reaction_sec = 0
    response_to_close_sec = (
        (recovery_time - first_apply_ts)
        if (recovery_time and first_apply_ts and recovery_time >= first_apply_ts)
        else None
    )

    items = []
    for a in actions:
        if not a.get("is_prior"):
            continue
        is_undo = a.get("operation") == "undo"
        items.append({
            "ts": int(a.get("executed_ts") or 0),
            "time_vn": a["executed_hms_vn"],
            "full_time_vn": a["executed_at_vn"],
            "phase": "before_incident",
            "kind": "undo" if is_undo else "prior_action",
            "title": a["measure_label"],
            "detail": (
                f"Thuộc sự kiện #{a.get('event_id')} (diễn ra trước sự kiện #{ev_id}). "
                f"Đối tượng: {a.get('subject') or a.get('target_host') or '—'} · "
                f"Thực thi: {a['exec_status_label']} · Xác minh: {a['verify_status_label']}."
            ),
            "action_id": a["action_id"],
            "event_id": str(a.get("event_id") or ""),
        })

    if ev_clock:
        items.append({
            "ts": ev_clock,
            "time_vn": fmt_hms_vn(ev_clock),
            "full_time_vn": fmt_dt_vn(ev_clock),
            "phase": "during_incident",
            "kind": "open",
            "title": f"Zabbix mở sự kiện #{ev_id}",
            "detail": sanitize_text_for_llm(event.get("name") or "Sự kiện Zabbix", 200),
            "event_id": ev_id,
        })

    for a in actions:
        if a.get("is_prior"):
            continue
        is_undo = a.get("operation") == "undo"
        rel_note = ""
        if str(a.get("event_id") or "") != ev_id:
            rel_note = f" (liên kết sự kiện đồng thời #{a.get('event_id')})"
        items.append({
            "ts": int(a.get("executed_ts") or 0),
            "time_vn": a["executed_hms_vn"],
            "full_time_vn": a["executed_at_vn"],
            "phase": "during_incident",
            "kind": "undo" if is_undo else "action",
            "title": a["measure_label"],
            "short_detail": (
                f"{'Tự động' if a.get('actor') == 'zabbix-action-auto' else 'Quản trị viên'}"
                + format_subject_short(a.get("subject"))
                + f" · {a['verify_status_label']}"
            ),
            "detail": (
                f"Mã {a['action_id']}{rel_note} · Tác nhân: {a['actor_label']} · "
                f"Đối tượng: {a.get('subject') or a.get('target_host') or '—'} · "
                f"Thực thi: {a['exec_status_label']} · Xác minh: {a['verify_status_label']}."
            ),
            "action_id": a["action_id"],
            "event_id": str(a.get("event_id") or ""),
        })

    if recovery_time:
        items.append({
            "ts": recovery_time,
            "time_vn": fmt_hms_vn(recovery_time),
            "full_time_vn": fmt_dt_vn(recovery_time),
            "phase": "during_incident",
            "kind": "close",
            "title": f"Đóng sự kiện #{ev_id} ({closure_info['closed_how_label']})",
            "detail": (
                f"Tổng thời lượng {_fmt_dur_vi(duration)}"
                + (f", sau thao tác phản ứng {_fmt_dur_vi(response_to_close_sec)}." if response_to_close_sec is not None else ".")
            ),
            "event_id": ev_id,
        })

    items.sort(key=lambda x: (x["ts"], 0 if x["kind"] == "open" else (2 if x["kind"] == "close" else 1)))

    bar_markers = []
    if ev_clock and recovery_time and recovery_time > ev_clock:
        span = float(recovery_time - ev_clock)
        for a in in_incident_applies + in_incident_undos:
            ats = int(a.get("executed_ts") or 0)
            if ev_clock <= ats <= recovery_time:
                pct = round(((ats - ev_clock) / span) * 100.0, 1)
                bar_markers.append({
                    "pct": max(4.0, min(96.0, pct)),
                    "kind": "undo" if a.get("operation") == "undo" else "action",
                    "label": "Hoàn tác" if a.get("operation") == "undo" else ("Chặn/Xử lý" if a.get("level") == 2 else "Xử lý Cấp 3"),
                    "time_vn": a["executed_hms_vn"],
                })

    return {
        "duration_seconds": duration,
        "reaction_seconds": reaction_sec,
        "response_to_close_seconds": response_to_close_sec,
        "first_apply_id": first_apply["action_id"] if first_apply else None,
        "first_apply_time_vn": first_apply["executed_hms_vn"] if first_apply else None,
        "in_incident_apply_count": len(in_incident_applies),
        "in_incident_undo_count": len(in_incident_undos),
        "prior_action_count": sum(1 for a in actions if a.get("is_prior")),
        "timeline": items,
        "bar_markers": bar_markers,
    }


def evaluate_response_effectiveness(
    scenario: str,
    event: dict,
    recovery_time: int | None,
    actions: list[dict],
    metrics_evidence: list[dict],
    recovery_evidence: list[dict],
    closure_info: dict,
) -> dict:
    """Deterministic, auditable 5-level evaluation of automated/manual response effectiveness."""
    in_applies = [a for a in actions if not a.get("is_prior") and a.get("operation") == "apply"]
    in_undos = [a for a in actions if not a.get("is_prior") and a.get("operation") == "undo"]

    if not in_applies:
        return {
            "status": "no_response_action",
            "label": EFFECTIVENESS_LABELS["no_response_action"],
            "short_label": "Chỉ cảnh báo (không can thiệp)",
            "basis": "Không ghi nhận thao tác phản ứng Cấp 2/3 nào được thực thi trong phạm vi sự kiện này.",
            "confounders": [],
        }

    failed = [a for a in in_applies if a.get("exec_status") != "success" or a.get("verify_status") == "failed"]
    if failed:
        return {
            "status": "not_effective",
            "label": EFFECTIVENESS_LABELS["not_effective"],
            "short_label": "Thực thi thất bại",
            "basis": f"Có {len(failed)}/{len(in_applies)} thao tác phản ứng thực thi hoặc xác minh không thành công.",
            "confounders": ["Cần kiểm tra nguyên nhân lỗi thực thi trên máy đích và nhật ký zbx-response-v3."],
        }

    apply_times = [int(a["executed_ts"]) for a in in_applies if a.get("executed_ts")]
    first_apply_ts = min(apply_times) if apply_times else None
    rec_by_id = {str(r.get("itemid")): r.get("statistics") or {} for r in (recovery_evidence or [])}

    confounders = []
    if in_undos:
        last_undo = in_undos[-1]
        undo_ts = int(last_undo.get("executed_ts") or 0)
        if recovery_time is None or undo_ts <= recovery_time:
            confounders.append(
                f"Quản trị viên đã hoàn tác biện pháp ({last_undo['action_id']}) lúc {last_undo['executed_hms_vn']}"
                + (f", trước khi sự kiện đóng lúc {fmt_hms_vn(recovery_time)}." if recovery_time else ".")
            )
    if closure_info.get("closed_by_manual_action"):
        confounders.append("Sự kiện được đóng thủ công; cần đối chiếu thêm mẫu đo hậu kiểm thay vì chỉ dựa vào trạng thái đã đóng.")

    improved_signals = []
    has_post_apply_samples = False
    has_post_close_samples = False

    for ev_m in metrics_evidence or []:
        m = ev_m.get("metric") or {}
        mid = str(m.get("itemid") or "")
        key = m.get("key", "")
        if key.endswith((".l2.blocks", ".l2.restores")):
            # Trapper repeat counters auto-reset to 0 after triggering L3 — never treat reset as metric recovery!
            continue
        from_st = ev_m.get("from_event") or {}
        after_apply_st = ev_m.get("after_apply") or {}
        rec_st = rec_by_id.get(mid) or {}

        if scenario == "rdp" and "RdpCoreTS" in key and (from_st.get("max") or 0) == 0:
            confounders.append(
                "Chỉ số RDP Event 140 luôn bằng 0 trong cửa sổ sự kiện (chỉ có Event 4625 tăng); "
                "chưa đủ căn cứ quy toàn bộ lỗi 4625 cho riêng RDP nếu thiếu log chi tiết."
            )

        # Pick the strictly post-intervention sample statistics
        post_st = None
        if recovery_time is not None and rec_st.get("samples", 0) > 0:
            last_ts = _iso_to_epoch(rec_st.get("last_time"))
            if first_apply_ts is None or (last_ts is not None and last_ts > first_apply_ts):
                post_st = rec_st
                has_post_apply_samples = True
                if last_ts is not None and last_ts >= recovery_time:
                    has_post_close_samples = True
        if post_st is None and after_apply_st.get("samples", 0) > 0:
            last_aa = _iso_to_epoch(after_apply_st.get("last_time"))
            if first_apply_ts is None or (last_aa is not None and last_aa > first_apply_ts):
                post_st = after_apply_st
                has_post_apply_samples = True
                if recovery_time is not None and last_aa is not None and last_aa >= recovery_time:
                    has_post_close_samples = True

        if post_st and from_st.get("max") is not None and post_st.get("last") is not None:
            if scenario == "defender" and "AntiVirusProduct" in key:
                try:
                    if int(post_st["last"]) & 4096:
                        improved_signals.append("Trạng thái WMI AntiVirusProduct xác nhận bảo vệ thời gian thực (RTP) đã bật lại.")
                except Exception:
                    pass
            elif float(from_st["max"]) > 0 and float(post_st["last"]) < float(from_st["max"]) * 0.5:
                improved_signals.append(
                    f"{m.get('name')}: giảm từ đỉnh {from_st['max']} xuống {post_st['last']} {m.get('units', '')}."
                )

    # Open incidents: distinguish L3 manual-close-only policy from failed recovery
    if recovery_time is None:
        if closure_info.get("closure_mode") == "manual_close_only":
            if improved_signals:
                return {
                    "status": "improved_inconclusive",
                    "label": EFFECTIVENESS_LABELS["improved_inconclusive"],
                    "short_label": "Đã thực thi · Chờ đóng thủ công",
                    "basis": (
                        "Biện pháp Cấp 3 đã thực thi thành công và chỉ số sau can thiệp có dấu hiệu cải thiện "
                        f"({improved_signals[0]}), nhưng sự kiện Cấp 3 vẫn mở theo chính sách chờ quản trị viên xác nhận đóng thủ công."
                    ),
                    "confounders": confounders + ["Sự kiện Cấp 3 yêu cầu quản trị viên xác minh và đóng thủ công."],
                }
            if not has_post_apply_samples:
                return {
                    "status": "insufficient_data",
                    "label": EFFECTIVENESS_LABELS["insufficient_data"],
                    "short_label": "Đã thực thi · Chờ mẫu hậu kiểm",
                    "basis": "Biện pháp Cấp 3 đã thực thi và xác minh thành công, nhưng chưa có mẫu đo sau thời điểm can thiệp; sự kiện vẫn mở theo quy trình đóng thủ công.",
                    "confounders": confounders + ["Chờ thêm mẫu hậu kiểm và xác nhận đóng thủ công của quản trị viên."],
                }
            return {
                "status": "not_effective",
                "label": EFFECTIVENESS_LABELS["not_effective"],
                "short_label": "Đã thực thi · Tải chưa giảm",
                "basis": "Biện pháp Cấp 3 đã thực thi thành công nhưng mẫu đo sau can thiệp chưa ghi nhận chỉ số giảm rõ rệt và sự kiện vẫn đang mở.",
                "confounders": confounders + ["Cần kiểm tra trực tiếp máy đích trước khi quyết định đóng thủ công."],
            }
        if not has_post_apply_samples:
            return {
                "status": "insufficient_data",
                "label": EFFECTIVENESS_LABELS["insufficient_data"],
                "short_label": "Đã thực thi · Chờ mẫu hậu kiểm",
                "basis": "Biện pháp phản ứng đã thực thi thành công nhưng sự kiện vẫn đang mở và chưa có mẫu đo sau thời điểm can thiệp.",
                "confounders": confounders,
            }
        return {
            "status": "not_effective",
            "label": EFFECTIVENESS_LABELS["not_effective"],
            "short_label": "Can thiệp chưa hiệu quả",
            "basis": "Biện pháp phản ứng đã thực thi thành công nhưng sự kiện vẫn đang ở trạng thái mở.",
            "confounders": confounders,
        }

    if not has_post_apply_samples:
        return {
            "status": "insufficient_data",
            "label": EFFECTIVENESS_LABELS["insufficient_data"],
            "short_label": "Chưa có mẫu sau can thiệp",
            "basis": "Biện pháp đã thực thi và xác minh thành công, nhưng không có mẫu đo nào ghi nhận sau thời điểm can thiệp để xác nhận hiệu quả thực tế.",
            "confounders": confounders,
        }

    if not has_post_close_samples:
        confounders.append("Chưa có mẫu đo ghi nhận sau thời điểm đóng sự kiện để xác nhận ổn định hậu kiểm.")

    if in_undos and int(in_undos[-1].get("executed_ts") or 0) <= recovery_time:
        short_verdict = "Đã chặn · Admin đã gỡ"
    elif closure_info.get("closed_by_manual_action"):
        short_verdict = "Đã chặn · Đóng thủ công"
    elif improved_signals and not confounders:
        short_verdict = "Đã chặn · Hiệu quả rõ"
    elif improved_signals:
        short_verdict = "Đã chặn · Cần đối chiếu"
    else:
        short_verdict = "Đã thực thi · Cần đối chiếu"

    if improved_signals and not confounders:
        return {
            "status": "effective_with_evidence",
            "label": EFFECTIVENESS_LABELS["effective_with_evidence"],
            "short_label": short_verdict,
            "basis": "Biện pháp thực thi và xác minh thành công; chỉ số giám sát sau can thiệp và sau đóng ghi nhận phục hồi rõ rệt: " + " ".join(improved_signals[:2]),
            "confounders": [],
        }

    return {
        "status": "improved_inconclusive",
        "label": EFFECTIVENESS_LABELS["improved_inconclusive"],
        "short_label": short_verdict,
        "basis": (
            "Thao tác phản ứng đã được xác minh thành công"
            + (f" và có tín hiệu cải thiện ({improved_signals[0]})" if improved_signals else "")
            + ", nhưng còn yếu tố cần đối chiếu trước khi kết luận phục hồi hoàn toàn nhờ biện pháp này."
        ),
        "confounders": confounders,
    }


def compute_incident_action_status(
    scenario: str,
    event: dict,
    recovery_time: int | None,
    actions: list[dict],
    metrics_evidence: list[dict],
    recovery_evidence: list[dict],
    closure_info: dict,
    effectiveness: dict,
) -> dict:
    """Deterministic operator action badge (Phương án 1): Cần xử lý ngay / Cần xác minh / Đã ổn định.

    Replaces subjective LLM self-rated confidence with auditable operational rules.
    """
    is_open = recovery_time is None
    eff_status = (effectiveness or {}).get("status", "no_response_action")
    confounders = list((effectiveness or {}).get("confounders") or [])

    if is_open:
        if closure_info.get("closure_mode") == "manual_close_only" and eff_status == "improved_inconclusive":
            return {
                "code": "verify_needed",
                "label": "Cần xác minh & đóng",
                "tone": "warn",
                "reason": "Biện pháp Cấp 3 đã thực thi và chỉ số cải thiện; quản trị viên cần xác minh máy đích và đóng thủ công.",
            }
        return {
            "code": "action_now",
            "label": "Cần xử lý ngay",
            "tone": "danger",
            "reason": "Sự cố hiện vẫn đang mở trên Zabbix, cần kiểm tra và xử lý trực tiếp.",
        }

    if eff_status == "not_effective":
        return {
            "code": "action_now",
            "label": "Cần xử lý ngay",
            "tone": "danger",
            "reason": "Biện pháp phản ứng thực thi lỗi hoặc chưa đạt hiệu quả mong muốn.",
        }

    # Check direct metric coverage (before_event + post_close)
    direct_metrics = [
        m for m in (metrics_evidence or [])
        if not m.get("is_contextual") and not (m.get("metric") or {}).get("key", "").endswith((".l2.blocks", ".l2.restores"))
    ]
    missing_before = bool(direct_metrics) and all((m.get("before_event") or {}).get("samples", 0) == 0 for m in direct_metrics)
    rec_by_id = {str(r.get("itemid")): r.get("statistics") or {} for r in (recovery_evidence or [])}
    has_post_close = False
    for m in direct_metrics or (metrics_evidence or []):
        mid = str((m.get("metric") or {}).get("itemid") or "")
        rst = rec_by_id.get(mid) or {}
        if rst.get("samples", 0) > 0:
            lts = _iso_to_epoch(rst.get("last_time"))
            if lts is not None and recovery_time is not None and lts >= recovery_time:
                has_post_close = True
                break

    verify_reasons = []
    if closure_info.get("closed_by_manual_action"):
        verify_reasons.append("sự cố được đóng thủ công")
    if eff_status in ("improved_inconclusive", "insufficient_data") or confounders:
        verify_reasons.append("còn yếu tố cần đối chiếu sau phản ứng/hoàn tác")
    if missing_before:
        verify_reasons.append("thiếu mẫu đo trước sự cố")
    if not has_post_close:
        verify_reasons.append("chưa có mẫu đo xác nhận sau thời điểm đóng")
    ev_name_low = str(event.get("name") or "").lower()
    if any(w in ev_name_low for w in ("restarted", "reboot", "khởi động lại", "unavailable", "unreachable")):
        verify_reasons.append("chưa có log hệ điều hành xác nhận nguyên nhân gốc")
    elif scenario in ("dos", "rdp", "defender") and eff_status != "effective_with_evidence":
        verify_reasons.append("sự cố bảo mật cần đối chiếu log nguồn")

    if verify_reasons:
        return {
            "code": "verify_needed",
            "label": "Cần xác minh",
            "tone": "warn",
            "reason": "Đã đóng nhưng cần kiểm tra thêm: " + "; ".join(verify_reasons[:2]) + ".",
        }

    return {
        "code": "stable",
        "label": "Đã ổn định",
        "tone": "ok",
        "reason": "Sự cố đã tự phục hồi, đủ mẫu đo trước–trong–sau đóng và không ghi nhận yếu tố bất thường tồn đọng.",
    }


def evaluate_report_freshness(
    mode: str,
    report: dict | None,
    live: dict | None,
    *,
    scope_host: str = "",
    window: str = "1h",
    current_version: str = "4.0",
) -> dict:
    """Explicitly determine whether the archived AI report matches the live data currently viewed."""
    if not report or not live:
        return {"is_stale": False, "reasons": [], "severity": "none"}

    reasons: list[str] = []
    rep_ver = str(report.get("prompt_version") or "")
    if rep_ver and rep_ver != current_version:
        reasons.append(f"Báo cáo được tạo bằng phiên bản cũ v{rep_ver} (phiên bản hiện hành: v{current_version}).")

    rep_at = report.get("analyzed_at_iso") or report.get("collected_at_iso")
    live_at = live.get("collected_at_iso")
    age_min = None
    if rep_at and live_at:
        try:
            t_rep = datetime.fromisoformat(str(rep_at).replace("Z", "+00:00"))
            t_live = datetime.fromisoformat(str(live_at).replace("Z", "+00:00"))
            age_min = max(0, int((t_live - t_rep).total_seconds() // 60))
            if mode == "system" and age_min >= 30:
                if age_min >= 120:
                    hours = round(age_min / 60.0, 1)
                    reasons.append(
                        f"Báo cáo AI tạo lúc {report.get('analyzed_at')} — lệch khoảng {hours} giờ so với ảnh chụp trực tiếp ({live.get('collected_at')})."
                    )
                else:
                    reasons.append(f"Báo cáo AI đã cũ {age_min} phút so với ảnh chụp trực tiếp ({live.get('collected_at')}).")
        except Exception:
            pass

    if mode == "system":
        rep_scope = report.get("scope_filter") or {}
        rep_host = rep_scope.get("host") or "all"
        cur_host = scope_host or "all"
        if rep_host != cur_host:
            reasons.append(
                f"Khác phạm vi thiết bị (báo cáo: {'Toàn hệ thống' if rep_host == 'all' else rep_host}; "
                f"đang xem: {'Toàn hệ thống' if cur_host == 'all' else cur_host})."
            )
        rep_win = rep_scope.get("window") or "1h"
        if rep_win != (window or "1h"):
            reasons.append(f"Khác khung thời gian (báo cáo: {rep_win}; đang xem: {window or '1h'}).")
        rep_open = report.get("report_active_problems")
        live_open = live.get("active_count")
        if rep_open is not None and live_open is not None and int(rep_open) != int(live_open):
            reasons.append(f"Số sự cố đang mở đã thay đổi (lúc phân tích: {rep_open}; hiện tại: {live_open}).")

    elif mode == "incident":
        rep_ev = str(report.get("event_id") or "").strip()
        live_ev = str(live.get("event_id") or "").strip()
        if rep_ev and live_ev and rep_ev != live_ev:
            reasons.append(f"Báo cáo AI thuộc sự cố #{rep_ev}, không khớp sự cố đang xem #{live_ev}.")
        if rep_at and live.get("v3_actions"):
            try:
                t_rep = datetime.fromisoformat(str(rep_at).replace("Z", "+00:00")).timestamp()
                newer = [a for a in live["v3_actions"] if int(a.get("executed_ts") or 0) > t_rep + 5]
                if newer:
                    reasons.append(f"Có {len(newer)} thao tác phản ứng/hoàn tác phát sinh sau thời điểm tạo báo cáo AI này.")
            except Exception:
                pass
        if live.get("closed_at") and report.get("incident_was_open_at_run"):
            reasons.append("Sự kiện đã đóng sau thời điểm báo cáo AI này được tạo.")

    return {
        "is_stale": bool(reasons),
        "reasons": reasons,
        "age_minutes": age_min,
        "severity": "danger" if (mode == "incident" and str(report.get("event_id") or "") and str(live.get("event_id") or "") and str(report.get("event_id")) != str(live.get("event_id"))) else ("warn" if reasons else "none"),
    }
