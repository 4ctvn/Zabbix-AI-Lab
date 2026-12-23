"""Deterministic Zabbix 7.0 incident semantics. Pure functions; no I/O.
References: Zabbix 7.0 event/object, event/get, trigger/object and
release/7.0 ui/include/defines.inc.php (ZBX_PROBLEM_UPDATE_*).
"""
import math
import re
from datetime import datetime

NORMALIZATION_VERSION = "1.1"
SEVERITY = {
    0: "Not classified", 1: "Information", 2: "Warning",
    3: "Average", 4: "High", 5: "Disaster",
}
UPDATE_FLAGS = {
    1: "close_requested", 2: "acknowledged", 4: "message_added",
    8: "severity_changed", 16: "unacknowledged", 32: "suppress_requested",
    64: "unsuppress_requested", 128: "rank_to_cause_requested",
    256: "rank_to_symptom_requested",
}
KNOWN_MASK = sum(UPDATE_FLAGS)


def nonnegative_int(value):
    """Accept API decimal strings/ints; reject booleans, floats, negatives."""
    if type(value) is int and 0 <= value <= 2**64 - 1:
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):
        number = int(value)
        return number if number <= 2**64 - 1 else None
    return None


def label(value, mapping):
    return mapping.get(nonnegative_int(value), "unknown")


def id_present(value):
    value = nonnegative_int(value)
    return None if value is None else value != 0


def decode_action(value):
    code = nonnegative_int(value)
    if code is None:
        return {"action_decode_status": "unknown_or_invalid"}
    unknown = code & ~KNOWN_MASK
    result = {"action_labels": [name for bit, name in UPDATE_FLAGS.items()
                                if code & bit]}
    if unknown:
        result["unknown_action_bits"] = unknown
    return result


def enrich_event(prepared, raw):
    """Keep allowed original fields; only emit derived identity-free facts."""
    result = dict(prepared)
    for field, mapping in (
        ("severity", SEVERITY), ("value", {0: "OK", 1: "problem"}),
        ("acknowledged", {0: "not_acknowledged", 1: "acknowledged"}),
        ("suppressed", {0: "not_suppressed", 1: "suppressed"}),
    ):
        if field in result:
            result[field + "_label"] = label(result[field], mapping)

    raw_updates = raw.get("acknowledges")
    observed_close = False
    complete = isinstance(raw_updates, list)
    if complete:
        updates = []
        for row in raw_updates:
            if not isinstance(row, dict):
                complete = False
                continue
            update = {k: row[k] for k in ("clock", "action") if k in row}
            decoded = decode_action(row.get("action"))
            update.update(decoded)
            code = nonnegative_int(row.get("action"))
            if code is None or code & ~KNOWN_MASK:
                complete = False
            if code is not None:
                observed_close |= bool(code & 1)
                if code & 8:
                    for field in ("old_severity", "new_severity"):
                        if field in row:
                            update[field] = row[field]
                            update[field + "_label"] = label(row[field], SEVERITY)
                if code & 32 and "suppress_until" in row:
                    update["suppress_until"] = row["suppress_until"]
            updates.append(update)
        result["acknowledges"] = updates
    result["close_request_in_records"] = (True if observed_close else
                                           False if complete else None)

    # An acknowledge close bit is a request, not proof of the actual method.
    # userid/correlationid/c_eventid are read locally, never forwarded as IDs.
    recovery = id_present(raw.get("r_eventid"))
    by_user = id_present(raw.get("userid"))
    corr_id = id_present(raw.get("correlationid"))
    corr_event = id_present(raw.get("c_eventid"))
    by_corr = (True if corr_id is True or corr_event is True else
               False if corr_id is False and corr_event is False else None)
    result["recovery_event_recorded"] = recovery
    result["closing_user_recorded"] = by_user
    result["global_correlation_recorded"] = by_corr
    if recovery is True:
        if by_user is True and by_corr is True:
            method = "conflicting_metadata"
        elif by_user is True:
            method = "manual_close_recorded"
        elif by_corr is True:
            method = "global_correlation_recorded"
        else:
            method = "not_identified"
    elif recovery is False:
        method = ("conflicting_metadata" if by_user is True or by_corr is True
                  else "no_recovery_event_recorded")
    else:
        method = "not_identified"
    result["closure_method"] = method
    return result


def enrich_trigger(prepared):
    result = dict(prepared)
    for field, mapping in (
        ("priority", SEVERITY), ("status", {0: "enabled", 1: "disabled"}),
        ("manual_close", {0: "not_allowed", 1: "allowed"}),
    ):
        if field in result:
            result[field + "_label"] = label(result[field], mapping)
    return result


def parse_time(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is not None and parsed.utcoffset() is not None:
            return parsed
    except (AttributeError, TypeError, ValueError, OverflowError):
        pass
    return None


def sample_count(stats):
    return nonnegative_int(stats.get("samples")) if isinstance(stats, dict) else None


def finite_number(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def enrich_history(prepared, kind, event_time, recovery_time):
    result = dict(prepared)
    if kind == "evidence":
        before, after = result.get("before_event"), result.get("from_event")
        if (sample_count(before) or 0) > 0 and (sample_count(after) or 0) > 0:
            t1, t2 = parse_time(before.get("last_time")), parse_time(after.get("first_time"))
            te = parse_time(event_time)
            a, b = before.get("last"), after.get("first")
            if (t1 is not None and t2 is not None and te is not None and t1 < te <= t2
                    and finite_number(a) and finite_number(b)):
                delta = b - a
                if finite_number(delta):
                    result["boundary_delta"] = delta
                    result["boundary_gap_seconds"] = (t2 - t1).total_seconds()
    elif kind == "recovery_evidence":
        stats = result.get("statistics")
        count = sample_count(stats)
        last = parse_time(stats.get("last_time")) if isinstance(stats, dict) else None
        closed = parse_time(recovery_time)
        result["post_close_sample_present"] = (
            False if count == 0 else
            last > closed if count is not None and count > 0 and last and closed else None
        )
    return result


# System-only interpretation. Keep original context separately for audit.
SYSTEM_NORMALIZATION_VERSION = "1.1"
HOST_STATUS = {0: "monitored", 1: "not_monitored"}
INTERFACE_TYPE = {1: "Agent", 2: "SNMP", 3: "IPMI", 4: "JMX"}
INTERFACE_AVAILABILITY = {0: "unknown", 1: "available", 2: "unavailable"}
SERVICE_STATE = {0: "running", 1: "paused", 2: "start_pending", 3: "pause_pending",
                 4: "continue_pending", 5: "stop_pending", 6: "stopped", 7: "unknown", 255: "not_found"}
IF_OPER_STATUS = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "not_present", 7: "lower_layer_down"}
CRITICAL_SERVICES = frozenset(s.casefold() for s in (
    "WinDefend", "MDCoreSvc", "mpssvc", "BFE", "wscsvc", "EventLog", "Zabbix Agent 2", "Zabbix Agent", "W32Time"))
PROBLEM_KINDS = ("active_problems", "unmonitored_problems", "unverified_problems")
EVENT_KINDS = (*PROBLEM_KINDS, "recent_events")
FAST_ANALYSIS_WINDOW = 600
SERVICE_GROUP_WINDOW = 120


def fixed_seconds(value):
    """Resolve simple literal delays only; macros/custom schedules are unknown."""
    match = re.fullmatch(r"([0-9]{1,9})([smhdw]?)", str(value))
    if not match:
        return None
    seconds = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[match[2]]
    return seconds if 0 < seconds <= 31536000 else None


def configured_interval(itemid, config, seen=()):
    """Nominal storage interval, not proof of successful collection.

    Follow dependent masters, include literal heartbeat, reject unresolved
    schedules and unbounded discard. Configuration is observed at collection.
    """
    itemid = str(itemid)
    if itemid in seen or len(seen) >= 16:
        return None
    row = config.get(itemid)
    if not isinstance(row, dict):
        return None
    kind = nonnegative_int(row.get("type"))
    if kind == 18:
        base = configured_interval(row.get("master_itemid"), config, (*seen, itemid))
    elif kind in (0, 3, 5, 7, 10, 11, 12, 13, 14, 15, 16, 19, 20, 21):
        base = fixed_seconds(row.get("delay"))
    else:
        return None
    steps = row.get("preprocessing")
    if base is None or not isinstance(steps, list):
        return None
    for step in steps:
        if not isinstance(step, dict):
            return None
        code = nonnegative_int(step.get("type"))
        if code is None or code == 19 or str(step.get("error_handler", "0")) == "1":
            return None
        if code == 20:
            heartbeat = fixed_seconds(step.get("params"))
            if heartbeat is None:
                return None
            base += heartbeat
    return base


def service_name(key):
    # Only explicit state keys; do not interpret startup/path/user as state.
    match = re.fullmatch(r'service\.info\["([^"\\]+)",state\]', key)
    return match[1] if match else None


def configured_if_label(value, row):
    # Accept exact numeric equality mapping only, and known state labels only.
    # Never forward arbitrary value-map text or preprocessing parameters.
    mapping = row.get("valuemap") if isinstance(row, dict) else None
    if not isinstance(mapping, dict):
        return None
    matches = []
    for entry in mapping.get("mappings", []) or []:
        if not isinstance(entry, dict) or str(entry.get("type", "0")) != "0":
            continue
        if nonnegative_int(entry.get("value")) == value:
            text = str(entry.get("newvalue", "")).strip().casefold().replace(" ", "_")
            if text in {"up", "down", "testing", "unknown", "dormant", "notpresent", "not_present", "lowerlayerdown", "lower_layer_down", "connected", "disconnected"}:
                matches.append(text)
    return matches[0] if len(matches) == 1 else None


def enrich_system_metric(row, config):
    result = dict(row)
    key = row.get("key", "")
    quality = row.get("quality")
    value = row.get("value")
    age = row.get("sample_age_seconds")
    if quality != "valid" or not finite_number(value):
        result["sample_recency"] = "not_usable"
        return result
    if not finite_number(age) or age < 0:
        result["sample_recency"] = "age_unknown"
    else:
        interval = configured_interval(row.get("itemid"), config)
        if interval is not None:
            # Tolerance is an analysis policy, not a Zabbix outage threshold.
            window = 2 * interval + 30
            result["sample_recency"] = (
                "older_than_configured_window" if age > window else
                "older_sample_within_configured_window" if age > FAST_ANALYSIS_WINDOW else
                "within_configured_window")
            if age > FAST_ANALYSIS_WINDOW or age > window:
                result["nominal_storage_interval_seconds"] = interval
        else:
            result["sample_recency"] = ("within_analysis_window" if age <= FAST_ANALYSIS_WINDOW else "older_sample_schedule_unknown")
    code = nonnegative_int(value)
    if service_name(key) is not None:
        result["value_label"] = label(value, SERVICE_STATE)
    elif key.startswith("net.if.status["):
        mapped = configured_if_label(code, config.get(str(row.get("itemid")), {})) if code is not None else None
        if mapped is not None:
            result["value_label"] = mapped
            result["value_label_source"] = "configured_value_map"
        elif re.fullmatch(r"net\.if\.status\[ifOperStatus\.[0-9]+\]", key):
            result["value_label"] = label(value, IF_OPER_STATUS)
            result["value_label_source"] = "IF-MIB"
        else:
            result["value_label"] = "mapping_not_verified"
    elif key in ("agent.ping", "icmpping"):
        result["value_label"] = label(value, {0: "failed", 1: "responding"})
    elif key.startswith("lab.risk."):
        result["value_label"] = label(value, {0: "no_early_warning_signal", 1: "early_warning_signal"})
    elif key.startswith("web.test.fail["):
        result["value_label"] = "no_failed_step" if code == 0 else "failed_step_index" if code is not None else "unknown"
    return result


def optimize_system_context(context, item_config=None):
    """Pure, non-mutating projection of a full normalized System snapshot.

    Keep original reference IDs for ungrouped records. Every removed row is
    represented by a summary/source reference. Caller archives original JSON.
    """
    from collections import Counter, defaultdict
    from copy import deepcopy
    if context.get("schema_version") != "1.0" or context.get("metadata", {}).get("mode") != "system":
        raise ValueError("Expected full System context schema 1.0")
    if context["metadata"].get("system_normalization_version"):
        raise ValueError("System context is already optimized")
    original = context["evidence"]
    if not original or any(not isinstance(r, dict) or not re.fullmatch(r"E[0-9]{3,}", r.get("ref", "")) for r in original):
        raise ValueError("Invalid evidence refs")
    refs = {r["ref"] for r in original}
    if len(refs) != len(original):
        raise ValueError("Duplicate evidence refs")
    config = {}
    if item_config is not None:
        if not isinstance(item_config, list) or any(not isinstance(r, dict) or "itemid" not in r for r in item_config):
            raise ValueError("Invalid item metadata")
        config = {str(r["itemid"]): r for r in item_config}
        if len(config) != len(item_config):
            raise ValueError("Duplicate item metadata")
    records = deepcopy(original)
    serial = max(int(r[1:]) for r in refs)
    def new_ref():
        nonlocal serial
        serial += 1
        return f"E{serial:03d}"
    counts = Counter(r["kind"] for r in records)
    categorized = defaultdict(list)
    history = defaultdict(list)
    for r in records:
        eid = nonnegative_int(r.get("eventid"))
        if eid and r["kind"] in PROBLEM_KINDS:
            categorized[eid].append(r)
        elif eid and r["kind"] == "recent_events":
            history[eid].append(r)
    removed = set()
    conflicts = set()
    # Retain services explicitly named by a problem or historical event.
    # This conservative match also works if the problem record lacks a host.
    event_services = set()
    for row in records:
        if row["kind"] in EVENT_KINDS:
            match = re.match(r'^Windows: "([^"\\]+)"', row.get("name", ""))
            if match:
                event_services.add(match[1].casefold())
    snapshot_time = parse_time(context["metadata"].get("collected_at"))
    # Merge only the same event, never events with the same name/trigger alone.
    for eid, rows in categorized.items():
        others = history.get(eid, [])
        if len(rows) > 1 or len(others) > 1:
            conflicts.add(eid)
        if len(rows) != 1 or len(others) != 1:
            continue
        current, recent = rows[0], others[0]
        shared = set(current) & set(recent) - {"ref", "kind"}
        if not all(current[k] == recent[k] for k in shared):
            conflicts.add(eid)
            continue
        for key in sorted(set(recent) - set(current) - {"ref", "kind"}):
            current[key] = recent[key]
        current["also_in_recent_events"] = True
        current["source_refs"] = [current["ref"], recent["ref"]]
        removed.add(recent["ref"])
    groups = defaultdict(list)
    historical_groups = defaultdict(list)
    output = []
    for row in records:
        if row["ref"] in removed:
            continue
        kind = row["kind"]
        if kind == "host":
            row["status_label"] = label(row.get("status"), HOST_STATUS)
            for interface in row.get("interfaces", []):
                interface["type_label"] = label(interface.get("type"), INTERFACE_TYPE)
                interface["available_label"] = label(interface.get("available"), INTERFACE_AVAILABILITY)
        elif kind == "metric":
            row = enrich_system_metric(row, config)
            service = service_name(row.get("key", ""))
            age = row.get("sample_age_seconds")
            if (service is not None and service.casefold() not in CRITICAL_SERVICES
                    and service.casefold() not in event_services
                    and row.get("quality") == "valid" and row.get("value_label") == "running"
                    and row.get("sample_recency") in ("within_configured_window", "within_analysis_window")
                    and finite_number(age) and 0 <= age <= SERVICE_GROUP_WINDOW):
                groups[row["host"]].append(row)
                continue
        elif kind in EVENT_KINDS:
            row["severity_label"] = label(row.get("severity"), SEVERITY)
            clock = nonnegative_int(row.get("clock"))
            if snapshot_time is not None and clock is not None and clock > 0:
                try:
                    row["event_time"] = datetime.fromtimestamp(clock, snapshot_time.tzinfo).isoformat()
                    del row["clock"]
                except (ValueError, OverflowError, OSError):
                    pass
            if "r_eventid" in row:
                row["recovery_event_recorded"] = id_present(row["r_eventid"])
            rec_clock = nonnegative_int(row.get("recovery_clock"))
            if snapshot_time is not None and rec_clock is not None and rec_clock > 0:
                try:
                    row["recovery_time"] = datetime.fromtimestamp(rec_clock, snapshot_time.tzinfo).isoformat()
                    del row["recovery_clock"]
                except (ValueError, OverflowError, OSError):
                    pass
            if nonnegative_int(row.get("eventid")) in conflicts:
                row["duplicate_conflict"] = True
            # Group only repeated, closed historical records with identical
            # metadata and no current problem classification. High/Disaster,
            # malformed and conflicting records remain individually visible.
            eid = nonnegative_int(row.get("eventid"))
            severity = nonnegative_int(row.get("severity"))
            if (kind == "recent_events" and eid and len(history[eid]) == 1
                    and eid not in categorized and eid not in conflicts
                    and row.get("recovery_event_recorded") is True
                    and severity is not None and severity <= 3
                    and isinstance(row.get("event_time"), str)
                    and isinstance(row.get("hosts"), list) and len(row["hosts"]) == 1):
                import json
                identity = {k: v for k, v in row.items() if k not in
                            {"ref", "eventid", "event_time", "r_eventid", "recovery_clock", "recovery_time", "duration_seconds"}}
                signature = json.dumps(identity, ensure_ascii=False, sort_keys=True, allow_nan=False)
                historical_groups[signature].append(row)
                continue
        output.append(row)
    for host, members in sorted(groups.items()):
        output.append({"ref": new_ref(), "kind": "service_summary", "host": host,
                       "state": "running_at_last_sample", "count": len(members),
                       "min_sample_age_seconds": min(r["sample_age_seconds"] for r in members),
                       "max_sample_age_seconds": max(r["sample_age_seconds"] for r in members),
                       "source_refs": [r["ref"] for r in members]})
    history_groups_count = 0
    for members in historical_groups.values():
        if len(members) == 1:
            output.extend(members)
            continue
        first = members[0]
        group = {k: v for k, v in first.items() if k not in
                 {"ref", "kind", "eventid", "event_time", "r_eventid", "recovery_clock", "recovery_time", "duration_seconds"}}
        group.update(ref=new_ref(), kind="recent_event_group", count=len(members),
                     occurrences=[{k: r[k] for k in ("eventid", "event_time", "r_eventid", "recovery_time", "duration_seconds") if k in r} for r in members],
                     source_refs=[r["ref"] for r in members])
        output.append(group)
        history_groups_count += 1
    output.append({"ref": new_ref(), "kind": "system_summary",
                   "source_record_count": len(original), "host_count": counts["host"],
                   "selected_metric_count": counts["metric"],
                   "problem_counts": {k: counts[k] for k in PROBLEM_KINDS},
                   "recent_event_count": counts["recent_events"],
                   "merged_history_duplicates": len(removed),
                   "closed_history_groups": history_groups_count,
                   "duplicate_conflict_count": len(conflicts),
                   "item_config_record_count": len(config),
                   "selected_metric_config_count": sum(r["kind"] == "metric" and str(r.get("itemid")) in config for r in original),
                   "fast_analysis_window_seconds": FAST_ANALYSIS_WINDOW,
                   "service_group_window_seconds": SERVICE_GROUP_WINDOW})
    # Each original ref must remain individually visible or in exactly one summary.
    represented = Counter(ref for row in output for ref in row.get("source_refs", [row["ref"]]) if ref in refs)
    if set(represented) != refs or any(count != 1 for count in represented.values()):
        raise RuntimeError("Evidence coverage check failed")
    output.sort(key=lambda r: int(r["ref"][1:]))
    metadata = dict(context["metadata"])
    metadata["system_normalization_version"] = SYSTEM_NORMALIZATION_VERSION
    return {"schema_version": "1.0", "metadata": metadata, "evidence": output}

# System analysis v1.2: keep normalized v1.1 evidence intact; derive a compact,
# deterministic fact view. The complete snapshot/source_refs stay local.
SYSTEM_ANALYSIS_VERSION = "1.2"


def prepare_system_analysis(context):
    """Mark a validated v1.1 System context for the v1.2 analysis contract."""
    from copy import deepcopy
    if context.get("metadata", {}).get("system_analysis_version") is not None:
        raise ValueError("System analysis already versioned")
    prepared = deepcopy(context)
    system_fact_view(prepared)
    prepared["metadata"]["system_analysis_version"] = SYSTEM_ANALYSIS_VERSION
    return prepared


def _system_quality_view(row):
    source = row.get("data_quality", {})
    if not isinstance(source, dict) or any(type(v) is not int or v < 0 for v in source.values()):
        raise ValueError("Invalid host quality counts")
    if "total_items" in row and sum(source.values()) != row["total_items"]:
        raise ValueError("Host quality counts do not match total_items")
    groups = {
        "numeric_valid": ("valid",),
        "non_numeric": ("non_numeric",),
        "measurement_issues": ("unsupported", "no_data", "invalid"),
        "disabled": ("disabled",),
        "forecast_issues": ("invalid_forecast", "prediction_error"),
        "forecast_scope": ("beyond_window_or_no_crossing",),
    }
    view = {name: {k: source[k] for k in keys if k in source}
            for name, keys in groups.items()}
    known = {k for keys in groups.values() for k in keys}
    unknown = {k: v for k, v in source.items() if k not in known}
    if unknown:
        view["other_unclassified"] = unknown
    return {k: v for k, v in view.items() if v}


def system_fact_view(context):
    """Return compact, ref-preserving local facts; no API, no prose inference.

    Host/service groups are disjoint; event titles are explicitly historical
    labels. No identity, preprocessing parameters or raw logs are forwarded.
    Callers retain full v1.1 evidence and original source snapshots separately.
    """
    from collections import Counter
    from copy import deepcopy
    metadata = context.get("metadata", {})
    if (context.get("schema_version") != "1.0" or metadata.get("mode") != "system"
            or metadata.get("system_normalization_version") != "1.1"):
        raise ValueError("Expected normalized System v1.1 context")
    rows = context.get("evidence", [])
    if not isinstance(rows, list) or not rows or any(not isinstance(r, dict) or
            not re.fullmatch(r"E[0-9]{3,}", r.get("ref", "")) for r in rows):
        raise ValueError("Invalid System evidence")
    ids = {r["ref"] for r in rows}
    if len(ids) != len(rows):
        raise ValueError("Duplicate System evidence ref")
    summaries = [r for r in rows if r.get("kind") == "system_summary"]
    if len(summaries) != 1:
        raise ValueError("Expected one System summary")
    summary = summaries[0]
    hosts = {}
    events = []
    represented = Counter()
    projected = []
    def keep(row, fields):
        return {k: deepcopy(row[k]) for k in fields.split() if k in row}
    def add_ref(row):
        projected.append(row["ref"])
    def source_refs(row):
        refs = row.get("source_refs", [row["ref"]])
        if (not isinstance(refs, list) or not refs or any(not isinstance(x, str) or
                not re.fullmatch(r"E[0-9]{3,}", x) for x in refs)):
            raise ValueError("Invalid source refs")
        represented.update(refs)
        return refs
    for row in rows:
        if row.get("kind") == "host":
            host = row.get("host")
            if not isinstance(host, str) or not host or host in hosts:
                raise ValueError("Missing or duplicate Host")
            hosts[host] = {"ref": row["ref"], "host": host,
                           "monitoring_config": row.get("status_label", "unknown"),
                           "interfaces": [{"type": i.get("type_label", "unknown"),
                                           "availability": i.get("available_label", "unknown")}
                                          for i in row.get("interfaces", [])],
                           "total_items": row.get("total_items"),
                           "quality_counts": _system_quality_view(row), "metrics": [],
                           "services": {"grouped_running": [], "individual": []}}
            source_refs(row); add_ref(row)
    for row in rows:
        kind = row.get("kind")
        if kind in ("host", "system_summary"):
            continue
        refs = source_refs(row)
        add_ref(row)
        if kind in ("metric", "service_summary"):
            host = hosts.get(row.get("host"))
            if host is None:
                raise ValueError("Metric or service group without Host")
            if kind == "service_summary":
                count = row.get("count")
                if (type(count) is not int or count <= 0 or count != len(refs)
                        or row.get("state") != "running_at_last_sample" or set(refs) & ids):
                    raise ValueError("Invalid or overlapping grouped service evidence")
                group = keep(row, "ref count min_sample_age_seconds max_sample_age_seconds")
                host["services"]["grouped_running"].append(group)
                continue
            metric = keep(row, "ref name key value units quality sample_age_seconds sample_recency value_label value_label_source nominal_storage_interval_seconds")
            # The only supported individual service state keys are explicit.
            service = service_name(row.get("key", ""))
            if service is not None:
                metric.pop("name", None); metric.pop("key", None); metric.pop("units", None)
                metric["service"] = service
                # The original numeric state is authoritative for explicit service state keys.
                state = row.get("value")
                if row.get("quality") != "valid" or not finite_number(state):
                    metric["sample_state"] = "not_usable"
                elif state != int(state):
                    metric["sample_state"] = "unknown"
                else:
                    metric["sample_state"] = label(int(state), SERVICE_STATE)
                metric.pop("value_label", None)
                host["services"]["individual"].append(metric)
            else:
                host["metrics"].append(metric)
        elif kind in (*EVENT_KINDS, "recent_event_group"):
            event = keep(row, "ref kind eventid objectid severity severity_label suppressed acknowledged value event_time clock r_eventid recovery_event_recorded recovery_clock recovery_time duration_seconds also_in_recent_events duplicate_conflict count occurrences")
            # Do not rename this to current service status. It is the event's title.
            event["title_at_event"] = row.get("name")
            event["hosts"] = [h.get("name", h.get("host")) for h in row.get("hosts", []) if isinstance(h, dict)]
            event["record_scope"] = {
                "active_problems": "monitored_problem_record",
                "unmonitored_problems": "open_record_no_longer_monitored",
                "unverified_problems": "problem_monitoring_unverified",
                "recent_events": "history_only",
                "recent_event_group": "history_only",
            }[kind]
            if kind == "recent_event_group" and (row.get("count") != len(refs) or row.get("count") != len(row.get("occurrences", []))):
                raise ValueError("Invalid event group count")
            events.append(event)
        else:
            raise ValueError("Unexpected System evidence kind: " + str(kind))
    total_metrics = 0
    for host in hosts.values():
        s = host["services"]
        grouped = sum(r["count"] for r in s["grouped_running"])
        running = sum(r["sample_state"] == "running" for r in s["individual"])
        individual = len(s["individual"])
        total_metrics += len(host["metrics"]) + grouped + individual
        if grouped or individual:
            s["counts"] = {"grouped_running_last_sample": grouped,
                           "individual_running_last_sample": running,
                           "individual_other_or_unusable": individual - running,
                           "total_running_last_sample": grouped + running,
                           "total_service_items": grouped + individual}
        else:
            del host["services"]
    if (len(hosts) != summary.get("host_count") or total_metrics != summary.get("selected_metric_count")
            or len(represented) != summary.get("source_record_count") or any(n != 1 for n in represented.values())):
        raise ValueError("System fact coverage/count mismatch")
    add_ref(summary)
    if len(projected) != len(ids) or set(projected) != ids:
        raise ValueError("System fact view lost evidence refs")
    # Check counts against all represented event records (incl. merged history).
    problem_counts = {k: sum(r.get("kind") == k for r in events) for k in PROBLEM_KINDS}
    history_count = sum((r.get("count", 1) if r["kind"] in ("recent_events", "recent_event_group") else
                         int(r.get("also_in_recent_events") is True)) for r in events)
    if problem_counts != summary.get("problem_counts") or history_count != summary.get("recent_event_count"):
        raise ValueError("System event counts do not match summary")
    return {"collected_at": metadata.get("collected_at"),
            "event_window_hours": metadata.get("event_window_hours"),
            "event_limit_reached": metadata.get("event_limit_reached"),
            "system_summary": keep(summary, "ref host_count source_record_count selected_metric_count problem_counts recent_event_count duplicate_conflict_count item_config_record_count selected_metric_config_count fast_analysis_window_seconds"),
            "hosts": list(hosts.values()), "events": events}


# Trend v1.1: deterministic snapshot and retrospective forecast checks.
# Zabbix 7.0 forecast(value) estimates the value at evaluation time + horizon.
# Stored calculated-item time is the available proxy for evaluation time.
# The coverage and matching rules below are local evaluation policy, not
# guarantees supplied by Zabbix. Historical formula/config stability is unverified.
TREND_ANALYSIS_VERSION = "1.1"
_NS = 1_000_000_000
_TREND_POLICY = {
    "minimum_model_samples": 5,
    "minimum_sample_count_ratio": 0.8,
    "max_gap_interval_multiplier": 1.5,
    "gap_jitter_seconds": 2,
    "target_tolerance_interval_multiplier": 0.5,
    "target_jitter_seconds": 1,
    "persistence_max_age_extra_seconds": 2,
    "max_snapshot_metric_age_seconds": 600,
    "formula_scope": "observed_at_export_not_historically_verified",
    "time_origin": "stored_calculated_item_timestamp_proxy",
    "evaluation_scope": "retrospective_observed_targets_only",
}


def _trend_epoch(value):
    time = parse_time(value)
    if time is None:
        raise ValueError("Missing or invalid Trend timestamp")
    return int(time.timestamp())


def _trend_stamp(ns, tz):
    return datetime.fromtimestamp(ns / _NS, tz).isoformat(timespec="milliseconds")


def _trend_history(rows, itemid, start, end):
    """Validate exported numeric history, keeping exact clock/ns for joins."""
    result = []
    seen = set()
    for row in rows:
        if str(row.get("itemid")) != itemid:
            raise ValueError("History item identity mismatch")
        clock = nonnegative_int(row.get("clock"))
        ns = nonnegative_int(row.get("ns"))
        if clock is None or ns is None or ns >= _NS or not start <= clock <= end:
            raise ValueError("History timestamp out of export bounds")
        t = clock * _NS + ns
        if t in seen:
            raise ValueError("Duplicate history timestamp")
        seen.add(t)
        try:
            val = float(row["value"])
        except (KeyError, ValueError, TypeError, OverflowError) as e:
            raise ValueError("Invalid numeric history") from e
        if not math.isfinite(val):
            raise ValueError("Nonfinite numeric history")
        result.append((t, val))
    return sorted(result)


def _trend_value_valid(value, units):
    return finite_number(value) and 0 <= value < 1.7976931348623157e308 and (units != "%" or value <= 100)


def _trend_bind(metric, rows, collected):
    """Match the sample actually seen by the collector, not newest in export."""
    age = nonnegative_int(metric.get("sample_age_seconds"))
    if age is None:
        return None
    matches = [r for r in rows if r[0] // _NS == collected - age]
    if len(matches) != 1:
        return None
    sample = matches[0]
    if metric.get("quality") == "valid" and (
        not finite_number(metric.get("value")) or
        not math.isclose(sample[1], metric["value"], rel_tol=1e-12, abs_tol=1e-12)
    ):
        return None
    return sample


def _trend_cadence(rows, configured):
    from statistics import median
    if finite_number(configured) and 0 < configured <= 3600:
        return float(configured), "configured_nominal"
    gaps = [(b[0] - a[0]) / _NS for a, b in zip(rows, rows[1:])]
    # Observed cadence is a diagnostic fallback, not a discovered config.
    if len(gaps) >= 4 and 0 < median(gaps) <= 3600:
        return float(median(gaps)), "observed_median"
    return None, "unknown"


def _trend_model_window(rows, origin, window, interval, units, start):
    lower = origin - window * _NS
    inside = [(t, v) for t, v in rows if lower < t <= origin]
    usable = [(t, v) for t, v in inside if _trend_value_valid(v, units)]
    expected = max(1, round(window / interval)) if interval else None
    times = [lower, *(t for t, _ in usable), origin]
    gap = max((b - a) / _NS for a, b in zip(times, times[1:]))
    if lower < start * _NS:
        status = "lookback_outside_export"
    elif interval is None:
        status = "cadence_unknown"
    elif len(inside) != len(usable):
        status = "invalid_source_samples"
    elif (len(usable) < _TREND_POLICY["minimum_model_samples"] or
          len(usable) < math.ceil(expected * _TREND_POLICY["minimum_sample_count_ratio"])):
        status = "insufficient_samples"
    elif gap > interval * _TREND_POLICY["max_gap_interval_multiplier"] + _TREND_POLICY["gap_jitter_seconds"]:
        status = "gap_or_boundary_missing"
    else:
        status = "adequate_by_local_policy"
    vals = [v for _, v in usable]
    return {"status": status, "samples": len(usable), "expected_samples": expected,
            "max_gap_including_edges_seconds": round(gap, 3),
            "min": min(vals) if vals else None, "max": max(vals) if vals else None,
            "avg": math.fsum(v / len(vals) for v in vals) if vals else None}


def _trend_metrics(errors):
    if not errors:
        return {"mae": None, "rmse": None}
    scale = max(abs(e) for e in errors)
    if scale == 0:
        return {"mae": 0.0, "rmse": 0.0}
    return {"mae": scale * (math.fsum(abs(e) / scale for e in errors) / len(errors)),
            "rmse": scale * math.sqrt(math.fsum((e / scale) ** 2 for e in errors) / len(errors))}


def _trend_backtest(actual, forecasts, horizon, window, interval, units, start, end):
    """Stored forecasts vs observed targets, with matched persistence control.

    Nearest observed target within half an interval + 1s (earlier on ties).
    Never match a target beyond export end; do not substitute interpolation.
    Persistence is the last valid actual at or before the forecast timestamp.
    Both methods are scored on exactly the same eligible target pairs.
    """
    from bisect import bisect_left, bisect_right
    from collections import Counter
    counts = Counter()
    errors, persistence_errors, offsets = [], [], []
    times = [t for t, _ in actual]
    limit = (end + 1) * _NS - 1
    invalid_all = sum(not _trend_value_valid(v, units) for _, v in forecasts)
    for t, f in forecasts:
        target = t + horizon * _NS
        if target > limit:
            counts["target_not_in_export"] += 1
            continue
        if not _trend_value_valid(f, units):
            counts["invalid_forecast"] += 1
            continue
        model = _trend_model_window(actual, t, window, interval, units, start)
        if model["status"] != "adequate_by_local_policy":
            counts[model["status"]] += 1
            continue
        i = bisect_left(times, target)
        candidates = [actual[j] for j in (i - 1, i) if 0 <= j < len(actual) and actual[j][0] > t]
        if not candidates:
            counts["no_target_sample"] += 1
            continue
        at, y = min(candidates, key=lambda r: (abs(r[0] - target), r[0]))
        delta = (at - target) / _NS
        tolerance = interval * _TREND_POLICY["target_tolerance_interval_multiplier"] + _TREND_POLICY["target_jitter_seconds"]
        if abs(delta) > tolerance or not _trend_value_valid(y, units):
            counts["no_usable_target_within_tolerance"] += 1
            continue
        j = bisect_right(times, t) - 1
        if (j < 0 or (t - actual[j][0]) / _NS > interval + _TREND_POLICY["persistence_max_age_extra_seconds"]
                or not _trend_value_valid(actual[j][1], units)):
            counts["no_usable_persistence_sample"] += 1
            continue
        errors.append(f - y)
        persistence_errors.append(actual[j][1] - y)
        offsets.append(abs(delta))
        counts["matched"] += 1
    if sum(counts.values()) != len(forecasts):
        raise ValueError("Backtest sample accounting mismatch")
    return {"forecast_history_samples": len(forecasts), "invalid_history_samples": invalid_all,
            "negative_history_samples": sum(v < 0 for _, v in forecasts),
            "minus_one_history_samples": sum(v == -1 for _, v in forecasts),
            "matched": len(errors), "outcomes": dict(sorted(counts.items())),
            "forecast_error": _trend_metrics(errors), "persistence_error": _trend_metrics(persistence_errors),
            "max_abs_target_offset_seconds": round(max(offsets), 3) if offsets else None}


def _trend_fresh(metric, bound):
    return (bound is not None and metric.get("quality") == "valid" and
            finite_number(metric.get("sample_age_seconds")) and
            0 <= metric["sample_age_seconds"] <= _TREND_POLICY["max_snapshot_metric_age_seconds"])


def _trend_check_warning_formula(kind, row, source, formula, threshold=None):
    """Recognize only configured lab formulas. Do not resolve host macros here."""
    a = source["actual"]["key"]
    w, h = source["model_history_window"], source["forecast_horizon"]
    if kind == "timeleft":
        prefix = f"min(timeleft(//{a},{w},"
        suffix = ',"linear"),86401)'
        if not formula.startswith(prefix) or not formula.endswith(suffix):
            return None
        candidate = formula[len(prefix):-len(suffix)]
        # Literal or simple Zabbix user macro, including quoted context.
        if re.fullmatch(r'(?:[0-9]+(?:\.[0-9]+)?|\{\$[A-Z0-9_.]+(?::"[^"\r\n]+")?\})', candidate):
            return candidate
        return None
    # The risk formula must use the same source, threshold, window and horizon.
    if threshold is None:
        return None
    prefix = f"last(//{a})<{threshold} and count(//{a},{w})>=5 and nodata(//{a},"
    suffix = (f')=0 and between(timeleft(//{a},{w},{threshold},"linear"),0,{fixed_seconds(h)})=1'
              f' and forecast(//{a},{w},{h},"linear","value")>{threshold}')
    if not formula.startswith(prefix) or not formula.endswith(suffix):
        return None
    delay = formula[len(prefix):-len(suffix)]
    return threshold if fixed_seconds(delay) is not None else None


def prepare_trend_analysis(review):
    """Return versioned context with all original evidence and derived checks.

    Pure function. Raw history and item configuration remain in the review and
    never enter the LLM prompt. Only selected diagnostic aggregates are retained.
    """
    from copy import deepcopy
    from collections import Counter
    baseline = review["baseline"]
    context = deepcopy(baseline["context"])
    meta = context["metadata"]
    if meta.get("mode") != "trend" or meta.get("trend_analysis_version") is not None:
        raise ValueError("Expected unversioned Trend baseline")
    collected = _trend_epoch(meta["collected_at"])
    start, end = _trend_epoch(meta["history_start"]), _trend_epoch(meta["history_end"])
    if not start < end or end - start > 86400 or abs(end - collected) > 30:
        raise ValueError("Unexpected Trend history window")
    tz = parse_time(meta["collected_at"]).tzinfo
    evidence = context["evidence"]
    refs = [r["ref"] for r in evidence]
    if len(refs) != len(set(refs)) or not evidence or any(r["kind"] not in ("forecast", "early_warning") for r in evidence):
        raise ValueError("Unexpected or duplicate Trend evidence")
    sampling = baseline["sampling_diagnostics"]
    if set(sampling) != set(refs):
        raise ValueError("Incomplete sampling diagnostics")
    if meta.get("unmapped_forecast_count") != len(baseline.get("unmapped_forecast_itemids", [])):
        raise ValueError("Unmapped forecast count mismatch")
    metrics = [m for r in evidence for m in ((r["actual"], r["forecast"]) if r["kind"] == "forecast" else (r,))]
    itemids = {str(m["itemid"]) for m in metrics}
    defs = {str(d["itemid"]): d for d in review["item_definitions"]}
    if len(defs) != len(review["item_definitions"]) or set(defs) != itemids or not set(review["numeric_history"]) <= itemids:
        raise ValueError("Trend item definition mismatch")
    for m in metrics:
        d = defs[str(m["itemid"])]
        if str(d["value_type"]) not in ("0", "3") or m["key"] != d["key_"] or m["units"] != d["units"]:
            raise ValueError("Trend metric definition mismatch")
    history = {i: _trend_history(review["numeric_history"].get(i, []), i, start, end) for i in itemids}
    diagnostics = {}
    sources = {}
    thresholds = {}
    for r in evidence:
        if r["kind"] != "forecast":
            continue
        a, f = r["actual"], r["forecast"]
        aid, fid = str(a["itemid"]), str(f["itemid"])
        window, horizon = fixed_seconds(r["model_history_window"]), fixed_seconds(r["forecast_horizon"])
        if window is None or horizon is None or window > 86400 or horizon > 86400:
            raise ValueError("Unexpected forecast window or horizon")
        expected_formula = f'forecast(//{a["key"]},{r["model_history_window"]},{r["forecast_horizon"]},"linear","value")'
        if defs[fid].get("formula") != expected_formula or a["units"] != f["units"]:
            raise ValueError("Forecast formula/source mismatch; review changed configuration")
        actual_rows, forecast_rows = history[aid], history[fid]
        actual_bound, forecast_bound = _trend_bind(a, actual_rows, collected), _trend_bind(f, forecast_rows, collected)
        interval, interval_source = _trend_cadence(actual_rows, sampling[r["ref"]].get("actual_interval_seconds"))
        model = (_trend_model_window(actual_rows, forecast_bound[0], window, interval, a["units"], start)
                 if forecast_bound else {"status": "forecast_sample_not_verified"})
        eligible = (_trend_fresh(a, actual_bound) and _trend_fresh(f, forecast_bound) and
                    _trend_value_valid(a["value"], a["units"]) and _trend_value_valid(f["value"], f["units"]) and
                    model["status"] == "adequate_by_local_policy")
        origin_actual = next(((t, v) for t, v in reversed(actual_rows) if t <= forecast_bound[0]), None) if forecast_bound else None
        if (origin_actual is None or interval is None or
                (forecast_bound[0] - origin_actual[0]) / _NS > interval + 2 or
                not _trend_value_valid(origin_actual[1], a["units"])):
            origin_actual = None
        diag = {"actual_sample_verified": actual_bound is not None,
                "forecast_sample_verified": forecast_bound is not None,
                "forecast_raw_at_snapshot": forecast_bound[1] if forecast_bound else None,
                "newer_forecast_records_in_export": sum(t > forecast_bound[0] for t, _ in forecast_rows) if forecast_bound else None,
                "actual_interval_seconds": interval, "interval_source": interval_source,
                "forecast_interval_seconds": sampling[r["ref"]].get("forecast_interval_seconds"),
                "history_window_seconds": window, "horizon_seconds": horizon,
                "actual_sample_at": _trend_stamp(actual_bound[0], tz) if actual_bound else None,
                "forecast_sample_at": _trend_stamp(forecast_bound[0], tz) if forecast_bound else None,
                "forecast_target_at": _trend_stamp(forecast_bound[0] + horizon * _NS, tz) if forecast_bound else None,
                "model_window": model, "prediction_eligible": bool(eligible),
                "forecast_minus_snapshot_actual": f["value"] - a["value"] if eligible else None,
                "actual_at_forecast_origin": origin_actual[1] if origin_actual else None,
                "actual_at_forecast_origin_time": _trend_stamp(origin_actual[0], tz) if origin_actual else None,
                "forecast_minus_origin_actual": f["value"] - origin_actual[1] if eligible and origin_actual else None,
                "backtest": _trend_backtest(actual_rows, forecast_rows, horizon, window, interval, a["units"], start, end)}
        diagnostics[r["ref"]] = diag
        key = f["key"]
        for suffix in ("cpu", "memory", "disk.space"):
            if key == f"lab.forecast.{suffix}.{r['forecast_horizon']}":
                k = (r["host"], suffix)
                if k in sources:
                    raise ValueError("Duplicate early-warning source")
                sources[k] = r
    for r in evidence:
        if r["kind"] != "early_warning" or not r["key"].startswith("lab.timeleft."):
            continue
        k = (r["host"], r["key"].removeprefix("lab.timeleft."))
        source = sources.get(k)
        if source is not None:
            thresholds[k] = _trend_check_warning_formula("timeleft", r, source, defs[str(r["itemid"])].get("formula", ""))
    for r in evidence:
        if r["kind"] != "early_warning":
            continue
        key = r["key"]
        kind = "risk" if key.startswith("lab.risk.") else "timeleft" if key.startswith("lab.timeleft.") else None
        if kind is None:
            raise ValueError("Unknown early warning kind")
        k = (r["host"], key.removeprefix(f"lab.{kind}."))
        source = sources.get(k)
        threshold = thresholds.get(k)
        rows = history[str(r["itemid"])]
        bound = _trend_bind(r, rows, collected)
        valid_formula = source is not None and threshold is not None and _trend_check_warning_formula(
            kind, r, source, defs[str(r["itemid"])].get("formula", ""), threshold) is not None
        source_diag = diagnostics[source["ref"]] if source else {}
        model = (_trend_model_window(history[str(source["actual"]["itemid"])], bound[0], source_diag["history_window_seconds"],
                                      source_diag["actual_interval_seconds"], source["actual"]["units"], start)
                 if source and bound else {"status": "source_or_sample_not_verified"})
        val = bound[1] if bound else None
        fresh = bound is not None and 0 <= r["sample_age_seconds"] <= 600
        if not valid_formula:
            state = "formula_not_verified"
        elif not fresh:
            state = "sample_not_verified_or_stale"
        elif model["status"] != "adequate_by_local_policy":
            state = "model_window_not_adequate"
        elif kind == "risk" and r["quality"] == "valid" and val in (0, 1):
            state = "early_warning_signal" if val == 1 else "no_early_warning_signal_in_sample"
        elif kind == "timeleft" and r["quality"] == "beyond_window_or_no_crossing" and val == 86401:
            state = "capped_outside_24h_or_no_crossing"
        elif kind == "timeleft" and r["quality"] == "valid" and 0 <= val < 86401:
            state = "finite_threshold_estimate" if val <= 86400 else "finite_estimate_outside_24h"
        else:
            state = "unusable_warning_value"
        diagnostics[r["ref"]] = {"warning_kind": kind, "source_forecast_ref": source["ref"] if source else None,
            "formula_verified": bool(valid_formula), "sample_verified": bound is not None,
            "sample_at": _trend_stamp(bound[0], tz) if bound else None,
            "raw_at_snapshot": val, "state": state, "model_window": model,
            "threshold_percent": float(threshold) if threshold and not threshold.startswith("{") else None,
            "threshold_source": "literal_in_formula" if threshold and not threshold.startswith("{") else "macro_not_resolved" if threshold else "unknown",
            "warning_horizon_seconds": source_diag.get("horizon_seconds"),
            "history_samples": len(rows), "risk_positive_samples": sum(v == 1 for _, v in rows) if kind == "risk" else None,
            "timeleft_cap_samples": sum(v == 86401 for _, v in rows) if kind == "timeleft" else None}
    meta["trend_analysis_version"] = TREND_ANALYSIS_VERSION
    context["trend_diagnostics"] = diagnostics
    context["trend_policy"] = dict(_TREND_POLICY)
    trend_fact_view(context)
    return context


def trend_fact_view(context):
    """Full deterministic facts for storage/UI; original refs are unchanged."""
    from collections import Counter
    if (context.get("metadata", {}).get("mode") != "trend" or
        context["metadata"].get("trend_analysis_version") != TREND_ANALYSIS_VERSION or
        context.get("trend_policy") != _TREND_POLICY):
        raise ValueError("Unsupported Trend analysis version or policy")
    rows = context["evidence"]
    diagnostics = context.get("trend_diagnostics", {})
    if not isinstance(rows, list) or len({r["ref"] for r in rows}) != len(rows) or set(diagnostics) != {r["ref"] for r in rows}:
        raise ValueError("Trend evidence/diagnostics mismatch")
    forecasts, warnings, hosts = [], [], {}
    for r in rows:
        d = diagnostics[r["ref"]]
        if r["kind"] == "forecast":
            b = d["backtest"]
            if (sum(b["outcomes"].values()) != b["forecast_history_samples"] or
                b["matched"] != b["outcomes"].get("matched", 0) or
                not 0 <= b["invalid_history_samples"] <= b["forecast_history_samples"]):
                raise ValueError("Invalid backtest accounting")
            if d["prediction_eligible"] and not (
                d["actual_sample_verified"] and d["forecast_sample_verified"] and
                d["model_window"]["status"] == "adequate_by_local_policy" and
                r["actual"]["quality"] == r["forecast"]["quality"] == "valid" and
                _trend_value_valid(r["actual"]["value"], r["actual"]["units"]) and
                _trend_value_valid(r["forecast"]["value"], r["forecast"]["units"]) and
                all(0 <= m["sample_age_seconds"] <= 600 for m in (r["actual"], r["forecast"]))):
                raise ValueError("Unusable forecast marked eligible")
            forecasts.append(d)
        elif r["kind"] == "early_warning":
            warnings.append(d)
        else:
            raise ValueError("Unexpected Trend evidence kind")
        hosts.setdefault(r["host"], []).append({**r, "checks": d})
    summary = {"host_count": len(hosts), "forecast_pairs": len(forecasts),
        "prediction_eligible_pairs": sum(d["prediction_eligible"] for d in forecasts),
        "adequate_model_windows": sum(d["model_window"]["status"] == "adequate_by_local_policy" for d in forecasts),
        "forecast_history_samples": sum(d["backtest"]["forecast_history_samples"] for d in forecasts),
        "invalid_history_forecasts": sum(d["backtest"]["invalid_history_samples"] for d in forecasts),
        "negative_history_forecasts": sum(d["backtest"]["negative_history_samples"] for d in forecasts),
        "pairs_with_invalid_history": sum(d["backtest"]["invalid_history_samples"] > 0 for d in forecasts),
        "matched_backtest_samples": sum(d["backtest"]["matched"] for d in forecasts),
        "pairs_with_backtest": sum(d["backtest"]["matched"] > 0 for d in forecasts),
        "risk_positive_history_samples": sum(d["risk_positive_samples"] or 0 for d in warnings),
        "warning_states": dict(Counter(d["state"] for d in warnings))}
    return {"metadata": context["metadata"], "policy": context["trend_policy"], "summary": summary,
            "hosts": [{"host": h, "evidence": rows} for h, rows in hosts.items()]}


def trend_prompt_view(context):
    """Compact, evidence-preserving projection; full precision stays local."""
    facts = trend_fact_view(context)
    def rounded(value):
        return float(format(value, ".8g")) if value is not None else None
    hosts = []
    for host in facts["hosts"]:
        forecasts, warnings = [], []
        for r in host["evidence"]:
            d = r["checks"]
            if r["kind"] == "forecast":
                b = d["backtest"]
                model = d["model_window"]
                actual_ok = (d["actual_sample_verified"] and r["actual"]["quality"] == "valid" and
                             _trend_value_valid(r["actual"]["value"], r["actual"]["units"]) and
                             0 <= r["actual"]["sample_age_seconds"] <= 600)
                row = {"ref": r["ref"], "metric": r["actual"]["name"], "units": r["actual"]["units"],
                    "actual": rounded(r["actual"]["value"]) if actual_ok else None,
                    "forecast": rounded(r["forecast"]["value"]) if d["prediction_eligible"] else None,
                    "age_s": [r["actual"]["sample_age_seconds"], r["forecast"]["sample_age_seconds"]],
                    "horizon_s": d["horizon_seconds"], "lookback_s": d["history_window_seconds"],
                    "cadence_s": round(d["actual_interval_seconds"], 3) if d["actual_interval_seconds"] else None,
                    "window_status": model["status"],
                    "window_samples": model.get("samples"), "window_expected": model.get("expected_samples"),
                    "window_max_gap_s": model.get("max_gap_including_edges_seconds"),
                    "window_min": rounded(model.get("min")), "window_max": rounded(model.get("max")),
                    "window_avg": rounded(model.get("avg")),
                    "backtest_n": b["matched"], "invalid_history": b["invalid_history_samples"],
                    "history_forecasts": b["forecast_history_samples"],
                    "mae": rounded(b["forecast_error"]["mae"]), "persistence_mae": rounded(b["persistence_error"]["mae"])}
                if d["interval_source"] != "configured_nominal":
                    row["cadence_source"] = d["interval_source"]
                if not actual_ok:
                    row["actual_quality"] = r["actual"]["quality"]
                    row["actual_sample_verified"] = d["actual_sample_verified"]
                if not d["prediction_eligible"]:
                    row["forecast_quality"] = r["forecast"]["quality"]
                    row["forecast_sample_verified"] = d["forecast_sample_verified"]
                else:
                    row["target_at"] = d["forecast_target_at"]
                    row["delta_vs_origin_actual"] = rounded(d["forecast_minus_origin_actual"])
                forecasts.append(row)
            else:
                warnings.append({"ref": r["ref"], "key": r["key"], "source_forecast_ref": d["source_forecast_ref"],
                    "state": d["state"], "age_s": r["sample_age_seconds"],
                    "value": rounded(r["value"]) if d["state"] in ("early_warning_signal", "no_early_warning_signal_in_sample", "finite_threshold_estimate", "finite_estimate_outside_24h") else None,
                    "threshold_percent": d["threshold_percent"], "threshold_source": d["threshold_source"],
                    "warning_horizon_s": d["warning_horizon_seconds"]})
        hosts.append({"host": host["host"], "forecasts": forecasts, "warnings": warnings})
    return {"metadata": facts["metadata"], "summary": facts["summary"], "hosts": hosts,
            "backtest_scope": "matched_valid_forecasts_full_model_window_same_targets_as_persistence; units_per_metric; one_export; stored_timestamp_proxy"}
