"""Deterministic Vietnamese prose summaries, real chart series & live scope views for NativeAI v4 (zero LLM calls)."""
from datetime import datetime, timezone, timedelta

from zabbix_data import collect_snapshot
from analysis_context import (
    forecast_mapping,
    incident_context,
    system_context,
    system_item_config,
    trend_context,
    _v3_response_rows_with_siblings,
)
from ai_context import prepare_context
from zabbix_semantics import system_fact_view, trend_fact_view
from v4_analytics import (
    build_system_window_analytics,
    filter_and_summarize_system_events,
    fmt_dt_vn,
    fmt_hms_vn,
)

TZ_VN = timezone(timedelta(hours=7))

SEV_VI = {
    "0": "Chưa phân loại", "1": "Thông tin", "2": "Cảnh báo (Warning)",
    "3": "Trung bình (Average)", "4": "Cao (High)", "5": "Nghiêm trọng (Disaster)",
}


def _fmt_dt(iso_str: str | None) -> str:
    return fmt_dt_vn(iso_str)


def _fmt_num(val, decimals: int = 2) -> str:
    if val is None:
        return "—"
    try:
        f = float(val)
        if f.is_integer():
            return f"{int(f):,}".replace(",", ".")
        return f"{f:,.{decimals}f}".replace(",", "X").replace(".", ",").replace("X", ".")
    except Exception:
        return str(val)


def _fmt_bps(bps: float | None) -> str:
    if bps is None:
        return "—"
    v = float(bps)
    if v >= 1_000_000:
        return f"{_fmt_num(v / 1_000_000, 2)} Mbps"
    if v >= 1_000:
        return f"{_fmt_num(v / 1_000, 1)} Kbps"
    return f"{_fmt_num(v, 0)} bps"


def build_live_system_bundle(scope_host: str = "", window: str = "1h", *, snapshot: dict | None = None) -> dict:
    """Collect live Zabbix snapshot + window time-series analytics + forecasts (ZERO LLM calls)."""
    snapshot = collect_snapshot() if snapshot is None else snapshot
    pairs, missing = forecast_mapping(snapshot)
    sys_raw = system_context(snapshot, pairs)
    cfg = system_item_config(snapshot)
    sys_prep = prepare_context(sys_raw, system_item_config=cfg)
    sys_facts = system_fact_view(sys_prep)

    trend_prep = prepare_context(trend_context(snapshot, pairs, missing))
    trend_facts = trend_fact_view(trend_prep)

    all_hosts = [h["host"] for h in sys_facts.get("hosts", [])]
    selected_host = scope_host if scope_host in all_hosts else ""

    win_analytics = build_system_window_analytics(
        snapshot, pairs, window=window, scope_host=selected_host
    )
    host_ana_map = win_analytics.get("hosts") or {}

    hosts_view = []
    for h in sys_facts.get("hosts", []):
        if selected_host and h["host"] != selected_host:
            continue
        ha = host_ana_map.get(h["host"], {})
        h_copy = dict(h)
        h_copy["sparkline"] = ha.get("sparkline", [])
        h_copy["sparkline_label"] = ha.get("sparkline_label", "")
        h_copy["window_stats"] = ha.get("metrics_stats", [])
        # Extract clean human-ready KPIs for Shadow DOM host cards
        ifaces = h.get("interfaces") or []
        online = bool(ifaces) and all(i.get("availability") == "available" for i in ifaces)
        proto = "/".join(dict.fromkeys(i.get("type", "") for i in ifaces if i.get("type") and i.get("type") != "unknown")) or "Giám sát"
        cpu_pct = ram_pct = disk_pct = http_ms = None
        disk_label = "Ổ đĩa"
        for m in h.get("metrics") or []:
            if m.get("quality") != "valid" or m.get("value") is None:
                continue
            mk = m.get("key") or ""
            try:
                mv = float(m["value"])
            except Exception:
                continue
            if mk == "system.cpu.util" and cpu_pct is None:
                cpu_pct = round(mv, 1)
            elif mk in ("vm.memory.util", "vm.memory.utilization", "vm.memory.size[pused]") and ram_pct is None:
                ram_pct = round(mv, 1)
            elif mk.startswith("vfs.fs.") and mk.endswith(",pused]") and disk_pct is None:
                disk_pct = round(mv, 1)
                disk_label = "Ổ C:" if "C:" in mk else "Ổ đĩa /"
            elif mk.startswith("web.test.time[") and mk.endswith(",resp]") and http_ms is None:
                http_ms = round(mv * 1000.0, 1)
        svc_counts = (h.get("services") or {}).get("counts") or {}
        h_copy["card"] = {
            "host": h["host"],
            "online": online,
            "proto": proto,
            "cpu_pct": cpu_pct,
            "ram_pct": ram_pct,
            "disk_pct": disk_pct,
            "disk_label": disk_label,
            "http_ms": http_ms,
            "svc_running": svc_counts.get("total_running_last_sample"),
            "svc_total": svc_counts.get("total_service_items"),
        }
        if ha.get("pfsense"):
            pf = dict(ha["pfsense"])
            pf["total_in_label"] = _fmt_bps(pf.get("total_in_bps"))
            pf["total_out_label"] = _fmt_bps(pf.get("total_out_bps"))
            h_copy["pfsense"] = pf
            h_copy["card"]["pfsense"] = pf
        hosts_view.append(h_copy)

    ev_bundle = filter_and_summarize_system_events(
        sys_facts.get("events", []),
        collected_at=snapshot.get("collected_at"),
        window=window,
        scope_host=selected_host,
    )
    active_events = ev_bundle["active_problems"]
    unmapped_active_events = ev_bundle["unmapped_active_problems"]
    unmonitored_events = ev_bundle["unmonitored_problems"]
    recent_events = ev_bundle["recent_in_window"]
    event_stats = ev_bundle["event_statistics"]

    from native_ai_bridge import trend_rows as build_trend_rows
    derived = {
        item["ref"]: item
        for h in trend_facts.get("hosts", [])
        for item in h.get("evidence", [])
        if item["kind"] == "forecast"
    }
    raw_pairs = [derived.get(e["ref"], e) for e in trend_prep["evidence"] if e["kind"] == "forecast"]
    all_trows = build_trend_rows(raw_pairs, trend_facts)

    fc_series = win_analytics.get("forecast_series") or {}
    win_start_ts = win_analytics.get("start_ts")
    win_end_ts = win_analytics.get("end_ts")
    trows = []
    for r in all_trows:
        if selected_host and r["host"] != selected_host:
            continue
        r_copy = dict(r)
        skey = f"{r['host']}::{r.get('metric_key', '')}"
        fs = fc_series.get(skey)
        if fs:
            st_fs = fs.get("stats") or {}
            r_copy["series_points"] = fs.get("points", [])
            r_copy["window_stats"] = st_fs
            r_copy["direction"] = st_fs.get("direction", "insufficient_data")
            r_copy["gap_threshold_seconds"] = fs.get("gap_threshold_seconds")
            r_copy["significant_gaps"] = fs.get("significant_gaps", st_fs.get("significant_gaps", []))
            r_copy["window_start_ts"] = fs.get("window_start_ts", st_fs.get("window_start_ts", win_start_ts))
            r_copy["window_end_ts"] = fs.get("window_end_ts", st_fs.get("window_end_ts", win_end_ts))
        else:
            r_copy["series_points"] = []
            r_copy["window_stats"] = {}
            r_copy["direction"] = "insufficient_data"
            r_copy["gap_threshold_seconds"] = None
            r_copy["significant_gaps"] = (
                [{
                    "kind": "full_missing",
                    "start_ts": int(win_start_ts),
                    "end_ts": int(win_end_ts),
                    "duration_seconds": int(win_end_ts - win_start_ts),
                }]
                if isinstance(win_start_ts, int) and isinstance(win_end_ts, int) and win_end_ts > win_start_ts
                else []
            )
            r_copy["window_start_ts"] = win_start_ts
            r_copy["window_end_ts"] = win_end_ts
        trows.append(r_copy)

    better, worse, equal_cnt, matched_total, out_domain, finite_warn = 0, 0, 0, 0, [], []
    for r in trows:
        bt = r.get("backtest") or {}
        m_mae = (bt.get("forecast_error") or {}).get("mae")
        p_mae = (bt.get("persistence_error") or {}).get("mae")
        matched_n = int(bt.get("matched") or 0)
        if matched_n > 0 and isinstance(m_mae, (int, float)) and isinstance(p_mae, (int, float)):
            matched_total += matched_n
            if m_mae < p_mae:
                better += 1
            elif m_mae > p_mae:
                worse += 1
            else:
                equal_cnt += 1
        if (bt.get("invalid_history_samples") or 0) > 0:
            out_domain.append(
                f"{r['host']} ({r['metric']}: {bt['invalid_history_samples']}/{bt.get('forecast_history_samples', 0)})"
            )
        for w in r.get("warnings") or []:
            if w.get("state") in ("early_warning_signal", "finite_threshold_estimate"):
                finite_warn.append((r["host"], r["metric"], w))

    collected_label = _fmt_dt(snapshot.get("collected_at"))
    scope_desc = f"thiết bị {selected_host}" if selected_host else f"toàn hệ thống ({len(hosts_view)} thiết bị)"
    anomalies = win_analytics.get("anomalies") or []
    offline_hosts = [h["host"] for h in hosts_view if not (h.get("card") or {}).get("online", True)]
    no_sample_hosts = [
        h["host"] for h in hosts_view
        if (h.get("card") or {}).get("online", True)
        and not (h.get("card") or {}).get("pfsense")
        and (h.get("card") or {}).get("cpu_pct") is None
        and (h.get("card") or {}).get("ram_pct") is None
        and (h.get("card") or {}).get("disk_pct") is None
    ]
    prose = []
    if active_events:
        top_ev = ", ".join(f"{e.get('title_at_event')} ({'/'.join(e.get('hosts') or [])})" for e in active_events[:2])
        prose.append(f"Phạm vi {scope_desc} hiện có {len(active_events)} sự cố đang mở cần ưu tiên xử lý: {top_ev}.")
    elif selected_host and unmapped_active_events:
        prose.append(
            f"Thiết bị {selected_host} chưa ghi nhận sự cố mở gắn trực tiếp, nhưng toàn hệ thống đang có "
            f"{len(unmapped_active_events)} sự cố mở chưa ánh xạ được thiết bị — cần kiểm tra Monitoring → Problems."
        )
    elif offline_hosts:
        prose.append(
            f"Phạm vi {scope_desc} có {len(offline_hosts)} thiết bị mất kết nối giám sát ({', '.join(offline_hosts[:3])}); "
            "chưa thể đánh giá hệ thống ổn định cho tới khi khôi phục thu thập dữ liệu."
        )
    elif no_sample_hosts or not hosts_view:
        missing_lbl = ", ".join(no_sample_hosts[:3]) if no_sample_hosts else scope_desc
        prose.append(
            f"Thiếu mẫu đo tài nguyên hợp lệ tại {missing_lbl} trong khung {window}; chưa đủ dữ liệu kết luận trạng thái ổn định."
        )
    elif anomalies:
        a0 = anomalies[0]
        prose.append(
            f"Phạm vi {scope_desc} không có sự cố đang mở, nhưng ghi nhận {len(anomalies)} tín hiệu tăng đáng chú ý trong {window} "
            f"(tiêu biểu: {a0['host']} — {a0['metric']} ở mức {_fmt_num(a0['current'], 1)} {a0['units']})."
        )
    else:
        cap_scope = f"Thiết bị {selected_host}" if selected_host else f"Toàn hệ thống ({len(hosts_view)} thiết bị)"
        prose.append(f"{cap_scope} đang phản hồi bình thường, không có sự cố mở và chưa ghi nhận tải tăng bất thường trong {window}.")

    ready_count = sum(1 for r in trows if r["state"] == "ready")
    if ready_count == 0:
        prose.append(f"Chưa có chuỗi dự báo sẵn sàng (0/{len(trows)}) để đánh giá xu hướng tài nguyên ngắn hạn.")
    elif finite_warn:
        h0, m0, w0 = finite_warn[0]
        if w0.get("state") == "early_warning_signal":
            prose.append(f"Cảnh báo sớm đang kích hoạt tại {h0} ({m0}), cần theo dõi sát.")
        else:
            mins = int(round((w0.get("seconds") or 0) / 60))
            prose.append(f"Nếu giữ nguyên tốc độ hiện tại, {h0} ({m0}) có thể chạm ngưỡng sau khoảng {mins // 60} giờ {mins % 60} phút.")
    else:
        prose.append(f"Dự báo ngắn hạn ({ready_count}/{len(trows)} chuỗi sẵn sàng) chưa ghi nhận thiết bị nào có nguy cơ cạn kiệt tài nguyên.")

    scoped_summary = dict(sys_facts.get("system_summary", {}))
    scoped_summary["window"] = window
    scoped_summary["recent_event_count"] = event_stats["total_event_occurrences_in_window"]
    scoped_summary["problem_counts"] = {
        "active_problems": len(active_events),
        "unmonitored_problems": len(unmonitored_events),
        "unverified_problems": len(ev_bundle["unverified_problems"]),
    }
    if selected_host:
        scoped_summary["host_count"] = len(hosts_view)

    return {
        "collected_at": collected_label,
        "collected_at_iso": snapshot.get("collected_at"),
        "scope_host": selected_host,
        "window": window,
        "window_range": f"{win_analytics.get('start_label')} → {win_analytics.get('end_label')}",
        "available_hosts": all_hosts,
        "prose_summary": " ".join(prose),
        "hosts": hosts_view,
        "active_events": active_events,
        "active_count": len(active_events),
        "unmapped_active_count": len(unmapped_active_events),
        "unmonitored_count": len(unmonitored_events),
        "recent_events": recent_events[:10],
        "recent_events_count": event_stats["total_event_occurrences_in_window"],
        "event_statistics": event_stats,
        "data_coverage": win_analytics.get("data_coverage_summary") or {},
        "anomalies": anomalies,
        "trend_rows": trows,
        "trend_stats": {
            "total_pairs": len(trows),
            "ready_pairs": ready_count,
            "better_than_hold": better,
            "worse_than_hold": worse,
            "equal_to_hold": equal_cnt,
            "matched_pairs_total": matched_total,
            "backtest_window": "1h",
            "out_of_domain_count": len(out_domain),
        },
        "summary": scoped_summary,
    }


def build_live_incident_bundle(event_id: str) -> dict:
    """Collect live/historical Zabbix data + classified v3 timeline & effectiveness for one Event ID (ZERO LLM calls)."""
    snapshot = collect_snapshot()
    raw = incident_context(snapshot, str(event_id), include_contextual=True)
    prep = prepare_context(raw)
    ev = next((r for r in prep["evidence"] if r["kind"] == "event"), {})
    hosts = [h.get("name") or h.get("host") for h in (ev.get("hosts") or [])]
    host_label = " / ".join(hosts) if hosts else "Chưa xác định thiết bị"
    sev_label = SEV_VI.get(str(ev.get("severity", "")), str(ev.get("severity", "")))
    opened = _fmt_dt(raw.get("event_time"))
    closed = _fmt_dt(raw.get("recovery_time")) if raw.get("recovery_time") else None
    opened_ts = int((raw.get("event") or {}).get("clock") or 0)
    closed_ts = None
    if raw.get("recovery_time"):
        try:
            closed_ts = int(datetime.fromisoformat(raw["recovery_time"]).timestamp())
        except Exception:
            closed_ts = None
    duration = raw.get("duration_seconds")

    v3_actions = _v3_response_rows_with_siblings(str(event_id), event=raw.get("event"), recovery_time=closed_ts)
    alerts = raw.get("alerts") or []
    closure_info = raw.get("closure_info") or {}
    timeline_kpis = raw.get("timeline_kpis") or {}
    effectiveness = raw.get("response_effectiveness_local") or {}
    chart_series = raw.get("chart_series") or []
    scenario = raw.get("scenario") or "general"

    # Map recovery_evidence by itemid for before/during/after table
    rec_map = {}
    for re_item in raw.get("recovery_evidence") or []:
        rec_map[str(re_item.get("itemid") or "")] = re_item.get("statistics") or {}

    metrics_rows = []
    raw_ev_list = raw.get("evidence") or []
    idx_ctx = {str((r.get("metric") or {}).get("itemid") or ""): bool(r.get("is_contextual")) for r in raw_ev_list}
    for item in prep["evidence"]:
        if item["kind"] == "evidence" and isinstance(item.get("metric"), dict):
            m = item["metric"]
            mid = str(m.get("itemid") or "")
            b = item.get("before_event") or {}
            a = item.get("from_event") or {}
            rec_st = rec_map.get(mid) or {}
            metrics_rows.append({
                "ref": item["ref"],
                "itemid": mid,
                "name": m.get("name") or m.get("key") or "Chỉ số",
                "key": m.get("key") or "",
                "units": m.get("units") or "",
                "is_contextual": idx_ctx.get(mid, False),
                "before_last": b.get("last"),
                "before_time": _fmt_dt(b.get("last_time")),
                "from_first": a.get("first"),
                "from_time": _fmt_dt(a.get("first_time")),
                "from_max": a.get("max"),
                "from_samples": a.get("samples", 0),
                "after_last": rec_st.get("last"),
                "after_samples": rec_st.get("samples", 0),
                "delta": item.get("boundary_delta"),
                "gap": item.get("boundary_gap_seconds"),
            })

    related_events = []
    try:
        from zabbix_data import api
        hostids = [str(h["hostid"]) for h in (ev.get("hosts") or []) if h.get("hostid")]
        clock = int(ev.get("clock", 0))
        if hostids and clock:
            rel = api("event.get", {
                "hostids": hostids, "source": 0, "object": 0, "value": 1,
                "time_from": max(0, clock - 1800), "time_till": clock + 1800,
                "output": ["eventid", "clock", "name", "severity", "r_eventid"],
                "sortfield": "clock", "sortorder": "DESC", "limit": 8,
            })
            for r in rel:
                if str(r["eventid"]) != str(event_id):
                    related_events.append({
                        "event_id": str(r["eventid"]),
                        "name": r["name"],
                        "severity": SEV_VI.get(str(r["severity"]), str(r["severity"])),
                        "at": _fmt_dt(datetime.fromtimestamp(int(r["clock"]), tz=TZ_VN).isoformat()),
                        "closed": str(r.get("r_eventid", "0")) != "0",
                    })
    except Exception:
        pass

    prose = [
        f"Sự kiện #{event_id} trên {host_label} — \"{ev.get('name', 'Sự kiện Zabbix')}\" ({sev_label}), phát sinh lúc {opened} (UTC+7)."
    ]
    if closed:
        dur_txt = f" sau {int(duration)} giây" if isinstance(duration, (int, float)) else ""
        how_txt = f" ({closure_info.get('closed_how_label')})" if closure_info.get("closed_how_label") else ""
        prose.append(f"Sự kiện đã đóng lúc {closed}{dur_txt}{how_txt}.")
    else:
        prose.append("Sự kiện hiện vẫn đang mở.")

    in_applies = [a for a in v3_actions if not a.get("is_prior") and a.get("operation") == "apply"]
    in_undos = [a for a in v3_actions if not a.get("is_prior") and a.get("operation") == "undo"]
    prior_cnt = sum(1 for a in v3_actions if a.get("is_prior"))
    if in_applies or in_undos:
        rx = timeline_kpis.get("reaction_seconds")
        rx_txt = f" sau {rx} giây" if rx is not None else ""
        prose.append(
            f"Trong sự kiện ghi nhận {len(in_applies)} thao tác phản ứng{rx_txt} và {len(in_undos)} thao tác hoàn tác"
            + (f" (cùng {prior_cnt} thao tác thuộc đợt Cấp 2 liền trước)" if prior_cnt else "")
            + f". Đánh giá sơ bộ: {effectiveness.get('label', 'Chưa xác định')}."
        )
    else:
        prose.append("Chưa có biện pháp phản ứng Cấp 2/3 nào được thực thi trực tiếp cho sự kiện này.")

    missing_notes = []
    if not alerts:
        missing_notes.append("Chưa đọc được bản ghi alert.get từ quyền API chỉ đọc (xem thêm Reports → Action log).")
    if not raw.get("recovery_evidence") and closed:
        missing_notes.append("Chưa có mẫu đo hậu kiểm sau thời điểm đóng sự kiện.")
    missing_notes.append("Chưa bao gồm nhật ký chi tiết (raw log) trên máy đích.")

    # Vertical markers for Tab 2 chart
    chart_markers = []
    if opened_ts:
        chart_markers.append({"ts": opened_ts, "kind": "open", "label": f"Mở #{event_id}", "time_vn": fmt_hms_vn(opened_ts)})
    for a in v3_actions:
        if not a.get("is_prior") and a.get("executed_ts"):
            is_u = a.get("operation") == "undo"
            chart_markers.append({
                "ts": int(a["executed_ts"]),
                "kind": "undo" if is_u else "action",
                "label": "Hoàn tác" if is_u else f"Phản ứng Cấp {a.get('level')}",
                "time_vn": a.get("executed_hms_vn", ""),
            })
    if closed_ts:
        chart_markers.append({"ts": closed_ts, "kind": "close", "label": "Đóng sự cố", "time_vn": fmt_hms_vn(closed_ts)})

    return {
        "event_id": str(event_id),
        "name": ev.get("name") or "Sự kiện Zabbix",
        "host": host_label,
        "scenario": scenario,
        "severity": sev_label,
        "severity_num": int(ev.get("severity", 0)) if str(ev.get("severity", "")).isdigit() else 0,
        "opened_at": opened,
        "opened_hms": fmt_hms_vn(opened_ts),
        "opened_ts": opened_ts,
        "closed_at": closed,
        "closed_hms": fmt_hms_vn(closed_ts) if closed_ts else None,
        "closed_ts": closed_ts,
        "duration_seconds": duration,
        "is_open": closed is None,
        "closure_info": closure_info,
        "timeline_kpis": timeline_kpis,
        "response_effectiveness": effectiveness,
        "action_status": raw.get("action_status") or {"code": "verify_needed", "label": "Cần xác minh", "tone": "warn", "reason": "Cần đối chiếu thêm dữ liệu trực tiếp."},
        "tags": raw["event"].get("tags") or [],
        "collected_at": _fmt_dt(snapshot.get("collected_at")),
        "collected_at_iso": snapshot.get("collected_at"),
        "prose_summary": " ".join(prose),
        "metrics": metrics_rows,
        "chart_series": chart_series,
        "chart_markers": chart_markers,
        "alerts": alerts,
        "v3_actions": v3_actions,
        "related_events": related_events,
        "missing_notes": missing_notes,
    }
