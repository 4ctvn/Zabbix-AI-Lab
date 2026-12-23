import json
import math
import re
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from statistics import mean

from zabbix_data import MEDIA_LABELS, api, collect_snapshot, HOST_IDS

BASE = Path(__file__).resolve().parent


def timestamp(clock):
    return datetime.fromtimestamp(
        int(clock)
    ).astimezone().isoformat()


def metric(item):
    return {
        "itemid": item["itemid"],
        "name": item["name"],
        "key": item["key_"],
        "units": item["units"],
        "value": item["numeric_value"],
        "quality": item["quality"],
        "sample_age_seconds": item["sample_age_seconds"]
    }


def get_history(items, start, end):
    groups = defaultdict(list)
    result = defaultdict(list)

    for i in items:
        groups[i["value_type"]].append(i["itemid"])

    for kind, ids in groups.items():
        rows = api("history.get", {
            "itemids": list(set(ids)),
            "history": int(kind),
            "time_from": start,
            "time_till": end,
            "output": ["itemid", "clock", "ns", "value"],
            "sortfield": ["clock", "ns"],
            "sortorder": "ASC"
        })

        for row in rows:
            result[row["itemid"]].append(row)

    return result


def statistics(rows):
    samples = []

    for row in rows:
        try:
            value = float(row["value"])
            if math.isfinite(value):
                samples.append((int(row["clock"]), value))
        except (ValueError, TypeError):
            continue

    samples.sort()

    if not samples:
        return {"samples": 0}

    values = [v for _, v in samples]

    return {
        "samples": len(values),
        "min": min(values),
        "max": max(values),
        "avg": round(mean(values), 6),
        "first": values[0],
        "last": values[-1],
        "change": round(values[-1] - values[0], 6),
        "first_time": timestamp(samples[0][0]),
        "last_time": timestamp(samples[-1][0]),
        "max_gap_seconds": max(
            (b[0] - a[0] for a, b in zip(samples, samples[1:])),
            default=0
        )
    }


def forecast_mapping(snapshot):
    items = snapshot["items"]
    forecasts = [
        i for i in items
        if i["key_"].startswith("lab.forecast.")
    ]

    if not forecasts:
        return [], []

    definitions = api("item.get", {
        "itemids": [i["itemid"] for i in forecasts],
        "output": ["itemid", "params"]
    })

    formulas = {
        i["itemid"]: i["params"]
        for i in definitions
    }

    lookup = {
        (i["hostid"], i["key_"]): i
        for i in items
    }

    pairs = []
    missing = []

    for f in forecasts:
        formula = formulas.get(f["itemid"], "")

        m = re.search(
            r'forecast\(\s*//(.+?),\s*(\d+[smhdw]),\s*(\d+[smhdw])\s*[,)]',
            formula
        )

        source = lookup.get(
            (f["hostid"], m.group(1).strip())
        ) if m else None

        if source is None:
            missing.append(f["itemid"])
            continue

        pairs.append({
            "forecast": f,
            "source": source,
            "history_window": m.group(2),
            "forecast_horizon": m.group(3)
        })

    return pairs, missing


def system_item_config(snapshot):
    """One local read-only query for sampling rules and value maps.

    Returns configuration in memory only. Pass it to prepare_context via
    system_item_config=; never persist or send raw preprocessing parameters.
    Include dependent masters even when they are not selected for the LLM.
    """
    return api("item.get", {
        "hostids": [host["hostid"] for host in snapshot["hosts"]],
        "webitems": True,
        "output": ["itemid", "type", "delay", "master_itemid"],
        "selectPreprocessing": ["type", "params", "error_handler"],
        "selectValueMap": "extend"
    })


def system_context(snapshot, pairs):
    source_ids = {
        p["source"]["itemid"] for p in pairs
    }

    hosts = []

    for host in snapshot["hosts"]:
        rows = [
            i for i in snapshot["items"]
            if i["hostid"] == host["hostid"]
        ]

        selected = [
            metric(i) for i in rows
            if i["itemid"] in source_ids
            or i["key_"].startswith((
                "icmpping", "agent.ping",
                "system.uptime", "service.info[",
                "net.if.status", "web.test.fail",
                "web.test.rspcode", "lab.risk."
            ))
        ]

        hosts.append({
            "host": host["name"],
            "hostid": host["hostid"],
            "status": host["status"],
            "interfaces": host["interfaces"],
            "total_items": len(rows),
            "data_quality": dict(Counter(
                i["quality"] for i in rows
            )),
            "metrics": selected
        })

    return {
        "mode": "system",
        "collected_at": snapshot["collected_at"],
        "hosts": hosts,
        "active_problems": snapshot["active_problems"],
        "unmonitored_problems": snapshot["unmonitored_problems"],
        "unverified_problems": snapshot["unverified_problems"],
        "recent_events": snapshot["recent_events"],
        "event_window_hours": snapshot["event_window_hours"],
        "event_limit_reached": snapshot["event_limit_reached"]
    }


def _trend_context_from_history(snapshot, pairs, missing, history, start, end):
    names = {
        h["hostid"]: h["name"]
        for h in snapshot["hosts"]
    }

    results = []

    for p in pairs:
        source = p["source"]
        forecast = p["forecast"]

        results.append({
            "host": names[source["hostid"]],
            "actual": metric(source),
            "forecast": metric(forecast),
            "forecast_horizon": p["forecast_horizon"],
            "model_history_window": p["history_window"],
            "last_hour": statistics(
                history.get(source["itemid"], [])
            )
        })

    warnings = [
        {
            "host": names[i["hostid"]],
            **metric(i)
        }
        for i in snapshot["items"]
        if i["key_"].startswith((
            "lab.timeleft.", "lab.risk."
        ))
    ]

    return {
        "mode": "trend",
        "collected_at": snapshot["collected_at"],
        "history_start": timestamp(start),
        "history_end": timestamp(end),
        "forecasts": results,
        "unmapped_forecasts": missing,
        "early_warning": warnings
    }



def _collect_trend_review(snapshot, pairs, missing):
    """Read all numeric trend history in two value-type groups. No LLM calls."""
    from ai_context import prepare_context
    from ai_analysis import supports_prediction
    from zabbix_semantics import configured_interval
    end = int(datetime.fromisoformat(snapshot["collected_at"]).timestamp())
    start = end - 3600
    actual = {p["source"]["itemid"]: p["source"] for p in pairs}
    derived = {p["forecast"]["itemid"]: p["forecast"] for p in pairs}
    derived.update({i["itemid"]: i for i in snapshot["items"]
                    if i["key_"].startswith(("lab.timeleft.", "lab.risk."))})
    selected = {**actual, **derived}
    definitions = api("item.get", {"itemids": sorted(selected), "webitems": True,
        "output": ["itemid", "key_", "value_type", "units", "params"]})
    if {str(d["itemid"]) for d in definitions} != {str(i) for i in selected}:
        raise ValueError("Incomplete Trend item definitions")
    if any(str(d["value_type"]) not in ("0", "3") for d in definitions):
        raise ValueError("Non-numeric Trend item")
    config = {str(r["itemid"]): r for r in system_item_config(snapshot)}
    history = get_history(definitions, start, end)
    raw = _trend_context_from_history(snapshot, pairs, missing, history, start, end)
    baseline = prepare_context(raw)
    sampling = {}
    for row in baseline["evidence"]:
        if row["kind"] == "forecast":
            sampling[row["ref"]] = {
                "actual_interval_seconds": configured_interval(row["actual"]["itemid"], config),
                "forecast_interval_seconds": configured_interval(row["forecast"]["itemid"], config),
                "baseline_prediction_eligible": supports_prediction(row)}
        else:
            sampling[row["ref"]] = {"nominal_interval_seconds": configured_interval(row["itemid"], config)}
    safe_definitions = []
    for row in definitions:
        d = {k: row[k] for k in ("itemid", "key_", "value_type", "units")}
        if row["itemid"] in derived:
            d["formula"] = row.get("params")
        safe_definitions.append(d)
    review = {"baseline": {"context": baseline, "sampling_diagnostics": sampling,
                 "unmapped_forecast_itemids": missing}, "item_definitions": safe_definitions,
              "numeric_history": dict(history)}
    return raw, review


def collect_trend_review(snapshot, pairs, missing):
    """Explicit raw export for local forecast evaluation; do not send to LLM."""
    return _collect_trend_review(snapshot, pairs, missing)[1]


def trend_context(snapshot, pairs, missing, *, with_diagnostics=True):
    """Default live Trend v1.1. Legacy source-only context remains opt-in."""
    if not with_diagnostics:
        end = int(time.time())
        start = end - 3600
        sources = {p["source"]["itemid"]: p["source"] for p in pairs}
        history = get_history(list(sources.values()), start, end)
        return _trend_context_from_history(snapshot, pairs, missing, history, start, end)
    from zabbix_semantics import prepare_trend_analysis
    raw, review = _collect_trend_review(snapshot, pairs, missing)
    prepared = prepare_trend_analysis(review)
    raw["trend_analysis_version"] = prepared["metadata"]["trend_analysis_version"]
    raw["trend_diagnostics"] = prepared["trend_diagnostics"]
    raw["trend_policy"] = prepared["trend_policy"]
    return raw


def recent_incidents():
    """Bounded operator event picker, read only and independent of analysis."""
    end = int(time.time())
    return api("event.get", {
        "hostids": HOST_IDS,
        "source": 0,
        "object": 0,
        "value": 1,
        "time_from": end - 86400,
        "time_till": end,
        "output": ["eventid", "clock", "name", "severity"],
        "selectHosts": ["hostid", "name"],
        "sortfield": ["clock", "eventid"],
        "sortorder": "DESC",
        "limit": 25,
    })




def _incident_alerts(eventid):
    """Read-only Zabbix alert metadata for one event; gracefully empty if restricted."""
    try:
        rows = api("alert.get", {
            "eventids": [str(eventid)],
            "output": ["alertid", "actionid", "mediatypeid", "clock", "status", "retries", "alerttype", "error"],
            "sortfield": "clock",
            "sortorder": "ASC",
            "limit": 20,
        })
    except Exception:
        return []
    result = []
    for r in rows or []:
        st = str(r.get("status", ""))
        mt = str(r.get("mediatypeid", ""))
        result.append({
            "alertid": str(r.get("alertid", "")),
            "actionid": str(r.get("actionid", "")),
            "mediatypeid": mt,
            "mediatype_label": MEDIA_LABELS.get(mt, f"MediaType #{mt}"),
            "time": timestamp(r["clock"]) if r.get("clock") else None,
            "status": st,
            "status_label": {"0": "Chưa gửi", "1": "Đã gửi thành công", "2": "Gửi thất bại"}.get(st, st),
            "retries": int(r["retries"]) if str(r.get("retries", "")).isdigit() else 0,
            "error": str(r.get("error", ""))[:200] if r.get("error") else "",
        })
    return result


def _v3_response_rows_with_siblings(eventid, event=None, recovery_time=None):
    """Read-only v3 response rows with classified relation (direct, concurrent/in-incident undo, prior wave)."""
    try:
        from v4_analytics import collect_v3_actions_classified
        return collect_v3_actions_classified(str(eventid), event=event, recovery_time=recovery_time)
    except Exception:
        return []


def _v3_response_summary(eventid, event=None, recovery_time=None):
    """Read-only summary of v3 3-level incident response & undo ledger for this event."""
    rows = _v3_response_rows_with_siblings(eventid, event=event, recovery_time=recovery_time)
    if not rows:
        return None
    return {
        "eventid": str(eventid),
        "action_count": len(rows),
        "in_incident_action_count": sum(1 for r in rows if not r.get("is_prior")),
        "prior_wave_action_count": sum(1 for r in rows if r.get("is_prior")),
        "actions": [
            {
                "action_id": r["action_id"],
                "event_id": r["event_id"],
                "relation": r.get("relation", "direct_event"),
                "relation_label": r.get("relation_label", ""),
                "is_prior": bool(r.get("is_prior")),
                "level": r["level"],
                "operation": r["operation"],
                "target_action_id": r["target_action_id"],
                "scenario": r["scenario"],
                "target_host": r["target_host"],
                "measure": r["measure"],
                "measure_label": r.get("measure_label", r["measure"]),
                "subject": r["subject"],
                "executed_at": r["executed_at"],
                "executed_at_vn": r.get("executed_at_vn", r["executed_at"]),
                "actor": r["actor"],
                "actor_label": r.get("actor_label", r["actor"]),
                "exec_status": r["exec_status"],
                "exec_status_label": r.get("exec_status_label", r["exec_status"]),
                "verify_status": r["verify_status"],
                "verify_status_label": r.get("verify_status_label", r["verify_status"]),
                "reversible": bool(r["reversible"]),
                "undo_state": r["undo_state"],
                "undo_state_label": r.get("undo_state_label", r["undo_state"]),
            }
            for r in rows
        ],
    }


def incident_context(snapshot, eventid, *, include_contextual=True):
    events = api("event.get", {
        "eventids": [str(eventid)],
        "hostids": HOST_IDS,
        "source": 0,
        "object": 0,
        "value": 1,
        "output": [
            "eventid", "objectid", "clock",
            "name", "severity", "r_eventid", "userid",
            "correlationid", "c_eventid", "acknowledged", "suppressed", "value"
        ],
        "selectHosts": ["hostid", "name"],
        "selectTags": "extend",
        "selectAcknowledges": [
            "clock", "action", "old_severity", "new_severity",
            "suppress_until"
        ]
    })

    if not events:
        raise ValueError("Problem event not found")

    event = events[0]
    clock = int(event["clock"])

    recovery = []

    if event["r_eventid"] != "0":
        recovery = api("event.get", {
            "eventids": [event["r_eventid"]],
            "source": 0,
            "object": 0,
            "value": 0,
            "output": ["eventid", "clock"]
        })

    triggers = api("trigger.get", {
        "triggerids": [event["objectid"]],
        "output": [
            "triggerid", "description", "priority", "status",
            "manual_close", "recovery_mode"
        ],
        "selectItems": ["itemid"]
    })

    ids = {
        str(i["itemid"])
        for t in triggers
        for i in t["items"]
    }

    related = [
        i for i in snapshot["items"]
        if str(i["itemid"]) in ids
    ]

    numeric_direct = [
        i for i in related
        if i["value_type"] in ("0", "3")
    ]

    from v4_analytics import (
        _INCIDENT_SCENARIO_ROLES,
        build_incident_timeline_and_kpis,
        classify_incident_scenario,
        compute_incident_action_status,
        compute_incident_sample_breakdown,
        detect_closure_mode,
        downsample_series,
        evaluate_response_effectiveness,
        incident_metric_role,
        select_contextual_incident_items,
    )

    scenario = classify_incident_scenario(event, triggers)
    host_ids = [str(h["hostid"]) for h in (event.get("hosts") or []) if h.get("hostid")]
    contextual_items = (
        select_contextual_incident_items(snapshot, host_ids, scenario, ids)
        if include_contextual and host_ids else []
    )
    direct_id_set = {str(i["itemid"]) for i in numeric_direct}
    numeric = numeric_direct + contextual_items

    recovery_time = (
        int(recovery[0]["clock"]) if recovery else None
    )
    closure_info = detect_closure_mode(event, triggers, recovery_time)

    now_ts = int(time.time())
    hist_till = min(max(clock + 600, (recovery_time or now_ts) + 300), clock + 7200, now_ts)
    history = get_history(
        numeric,
        clock - 7200,
        hist_till
    ) if numeric else {}

    v3_actions = _v3_response_rows_with_siblings(eventid, event=event, recovery_time=recovery_time)
    timeline_kpis = build_incident_timeline_and_kpis(event, recovery_time, v3_actions, closure_info)

    evidence = []
    chart_series = []
    chart_start = clock - 900
    chart_end = min(max(clock + 600, (recovery_time or now_ts) + 300), now_ts)

    in_applies = [a for a in v3_actions if not a.get("is_prior") and a.get("operation") == "apply" and a.get("executed_ts")]
    first_apply_ts = min((int(a["executed_ts"]) for a in in_applies), default=None)

    for i in numeric:
        rows = history.get(i["itemid"], [])
        is_ctx = str(i["itemid"]) not in direct_id_set
        from_rows = [
            r for r in rows
            if int(r["clock"]) >= clock and (recovery_time is None or int(r["clock"]) <= recovery_time)
        ]
        ev_row = {
            "metric": metric(i),
            "is_contextual": is_ctx,
            "before_event": statistics([
                r for r in rows if int(r["clock"]) < clock
            ]),
            "from_event": statistics(from_rows),
        }
        if first_apply_ts is not None:
            ev_row["after_apply"] = statistics([
                r for r in rows if int(r["clock"]) > first_apply_ts
            ])
        k = i.get("key_", "")
        if k.startswith("service.info["):
            ev_row["value_map_note"] = "0 = Đang chạy (Running), 1 = Tạm dừng (Paused), 6 = Đã dừng (Stopped), 7 = Không xác định, 255 = Không tồn tại dịch vụ"
        elif k.startswith("web.test.fail["):
            ev_row["value_map_note"] = "0 = Không có bước lỗi (HTTP bình thường), >0 = Số thứ tự bước bị lỗi"
        elif k.endswith(".l2.blocks") or k.endswith(".l2.restores"):
            ev_row["value_map_note"] = "Bộ đếm Zabbix Trapper: 1 = mỗi lần phản ứng tự động Cấp 2 thành công; 0 = khởi tạo hoặc đã giải chốt sau khi leo thang Cấp 3"
        elif "AntiVirusProduct" in k:
            ev_row["value_map_note"] = "WMI productState: bit 4096 = 1 nghĩa là bảo vệ thời gian thực (RTP) đang BẬT; bit 4096 = 0 nghĩa là RTP đang TẮT"
        evidence.append(ev_row)

        window_rows = [r for r in rows if chart_start <= int(r["clock"]) <= chart_end]
        pts = downsample_series(window_rows, max_points=60)
        if pts and not k.endswith((".l2.blocks", ".l2.restores")):
            chart_series.append({
                "itemid": str(i["itemid"]),
                "name": i["name"],
                "key": k,
                "units": i.get("units", ""),
                "is_contextual": is_ctx,
                "points": pts,
            })

    recovery_evidence = []
    recovered_history = {}

    if recovery_time is not None and numeric:
        recovered_history = get_history(
            numeric,
            recovery_time - 300,
            min(recovery_time + 300, int(time.time()))
        )

        recovery_evidence = [
            {
                "itemid": i["itemid"],
                "statistics": statistics(
                    recovered_history.get(i["itemid"], [])
                )
            }
            for i in numeric
        ]

    # Build deterministic sample-level breakdown & explicit present/absent metric inventory (P0.1, P0.2)
    incident_metrics_summary = []
    present_roles: set[str] = set()
    for i, ev_row in zip(numeric, evidence):
        k = i.get("key_", "")
        role = incident_metric_role(k) or ("direct_trigger" if not ev_row.get("is_contextual") else "contextual")
        if role:
            present_roles.add(role)
        rows = history.get(i["itemid"], [])
        from_rows = [
            r for r in rows
            if int(r["clock"]) >= clock and (recovery_time is None or int(r["clock"]) <= recovery_time)
        ]
        post_close_only_rows = (
            [r for r in recovered_history.get(i["itemid"], []) if int(r["clock"]) > recovery_time]
            if recovery_time is not None else []
        )
        b_cnt = int((ev_row.get("before_event") or {}).get("samples") or 0)
        d_cnt = int((ev_row.get("from_event") or {}).get("samples") or 0)
        p_cnt = len(post_close_only_rows)
        if d_cnt > 0:
            data_state = "has_during_samples"
        elif p_cnt > 0:
            data_state = "post_close_only_no_during_samples"
        elif b_cnt > 0:
            data_state = "before_only_no_during_samples"
        else:
            data_state = "no_samples_in_incident_window"
        incident_metrics_summary.append({
            "itemid": str(i["itemid"]),
            "name": i.get("name", ""),
            "key": k,
            "units": i.get("units", ""),
            "role": role,
            "is_contextual": bool(ev_row.get("is_contextual")),
            "before_samples": b_cnt,
            "during_samples": d_cnt,
            "post_close_only_samples": p_cnt,
            "data_state": data_state,
            "during_breakdown": compute_incident_sample_breakdown(k, from_rows),
            "post_close_breakdown": compute_incident_sample_breakdown(k, post_close_only_rows) if post_close_only_rows else {"total_samples": 0},
        })

    expected_roles = list(_INCIDENT_SCENARIO_ROLES.get(scenario, _INCIDENT_SCENARIO_ROLES["general"]))
    absent_metric_roles = [r for r in expected_roles if r not in present_roles]

    effectiveness = evaluate_response_effectiveness(
        scenario, event, recovery_time, v3_actions, evidence, recovery_evidence, closure_info
    )
    action_status = compute_incident_action_status(
        scenario, event, recovery_time, v3_actions, evidence, recovery_evidence, closure_info, effectiveness
    )

    return {
        "mode": "incident",
        "event": event,
        "event_time": timestamp(clock),
        "recovery_time": (
            timestamp(recovery_time)
            if recovery_time is not None else None
        ),
        "duration_seconds": (
            recovery_time - clock
            if recovery_time is not None else None
        ),
        "triggers": triggers,
        "evidence": evidence,
        "recovery_evidence": recovery_evidence,
        "non_numeric_items": [
            metric(i) for i in related
            if i["value_type"] not in ("0", "3")
        ],
        "alerts": _incident_alerts(eventid),
        "defense_response": _v3_response_summary(eventid, event=event, recovery_time=recovery_time),
        "scenario": scenario,
        "closure_info": closure_info,
        "timeline_kpis": timeline_kpis,
        "response_effectiveness_local": effectiveness,
        "action_status": action_status,
        "incident_metrics_summary": incident_metrics_summary,
        "absent_metric_roles": absent_metric_roles,
        "chart_series": chart_series[:6],
    }


def save(name, data):
    path = BASE / name
    path.write_text(
        json.dumps(
            data, indent=2,
            ensure_ascii=False,
            allow_nan=False
        ),
        encoding="utf-8"
    )
    path.chmod(0o600)
    return path


if __name__ == "__main__":
    snapshot = collect_snapshot()
    pairs, missing = forecast_mapping(snapshot)

    system = system_context(snapshot, pairs)
    trend = trend_context(snapshot, pairs, missing)
    incident = incident_context(snapshot, "304")

    print("=== AI CONTEXT CHECK ===")

    print("\nSYSTEM ANALYSIS")
    print("Hosts:", len(system["hosts"]))
    print("Active problems:", len(system["active_problems"]))

    for h in system["hosts"]:
        print(h["host"], "metrics:", len(h["metrics"]))

    print("\nTREND ANALYSIS")
    print("Mapped forecasts:", len(pairs))
    print("Unmapped forecasts:", len(missing))
    print("Forecasts with history:", sum(
        f["last_hour"]["samples"] > 0
        for f in trend["forecasts"]
    ))
    print("Early warning items:", len(trend["early_warning"]))

    print("\nINCIDENT ANALYSIS")
    print("Event ID:", incident["event"]["eventid"])
    print("Problem:", incident["event"]["name"])
    print("Recovery time:", incident["recovery_time"])
    print("Evidence items:", len(incident["evidence"]))

    for name, data in (
        ("context-system.json", system),
        ("context-trend.json", trend),
        ("context-incident.json", incident)
    ):
        print("Saved:", save(name, data))

    print("\n=== CHECK COMPLETED ===")
