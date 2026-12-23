"""Shared preparation and result archival for Incident, System and Trend.

Step 19.2: intentionally no LLM dispatch entrypoint. Paid calls must be
implemented behind the service's admission/budget controls in step 19.3.
"""
import argparse
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile

from ai_analysis import (build_prompts, evidence_index, validate_result,
                         CURRENT_OPERATOR_STYLE, SYSTEM_REFERENCE_PROMPT_VERSION, CURRENT_OPERATOR_PROMPT_VERSIONS,
                         NARRATIVE_V2_STYLE, NARRATIVE_V2_VERSION, NARRATIVE_V21_STYLE, NARRATIVE_V22_STYLE,
                         NARRATIVE_V3_STYLE, NARRATIVE_V4_STYLE, NARRATIVE_V4_VERSION,
                         NARRATIVE_V41_STYLE, NARRATIVE_V41_VERSION,
                         NARRATIVE_V42_STYLE, NARRATIVE_V42_VERSION,
                         NARRATIVE_V43_STYLE, NARRATIVE_V43_VERSION,
                         NARRATIVE_V44_STYLE, NARRATIVE_V44_VERSION,
                         NARRATIVE_V45_STYLE, NARRATIVE_V45_VERSION, V4_STYLES, V4_VERSIONS, V2_VERSIONS,
                         report_prompt_version)
from ai_context import prepare_context
from analysis_context import (forecast_mapping, incident_context, system_context,
                              system_item_config, trend_context)
from analysis_store import (DB_RELATIVE, SCHEMA_VERSION, TERMINAL_FIELDS,
                            canonical, group_audit, read_audit, reconcile,
                            strict_json, summary, timestamp, usage_columns)
from zabbix_data import HOST_IDS, collect_snapshot
from zabbix_semantics import system_fact_view, trend_fact_view

SERVICE_VERSION = '1.0'
VERSIONS = {'incident': ('incident_normalization_version', '1.1'),
            'system': ('system_analysis_version', '1.2'),
            'trend': ('trend_analysis_version', '1.1')}
PROVIDER = 'deepseek'


def event_id(value):
    if not isinstance(value, str) or not re.fullmatch(r'[1-9][0-9]{0,19}', value) or int(value) >= 2**64:
        raise ValueError('Event ID must be a positive decimal Zabbix ID')
    return value


def settings_for(mode, prompt_version=None, context=None):
    if mode not in VERSIONS:
        raise ValueError('Unknown analysis mode')
    if prompt_version in V4_VERSIONS:
        # Dynamic output token budget based on scope/complexity; model stays deepseek-flash
        if mode == 'system':
            scope_host = ((context or {}).get('scope_filter') or {}).get('host', 'all')
            out_limit = 4096 if (scope_host and scope_host != 'all') else 6144
        else:
            v4_inc = (context or {}).get('v4_incident_analytics') or {}
            has_resp = bool((v4_inc.get('timeline_kpis') or {}).get('in_incident_apply_count'))
            is_sec = v4_inc.get('scenario') in ('dos', 'rdp', 'defender')
            out_limit = 6144 if (is_sec or has_resp) else 4096
        return {'model': 'deepseek-flash', 'effort': 'none',
                'max_tokens': out_limit, 'timeout': 150}
    if prompt_version in V2_VERSIONS:
        return {'model': 'deepseek-flash', 'effort': 'none',
                'max_tokens': 4096, 'timeout': 120}
    return {'model': 'deepseek-flash', 'effort': 'none',
            'max_tokens': 2048 if mode == 'incident' else 4096, 'timeout': 90}


def json_copy(value):
    # Preserve key order used by the existing prompt builder; reject NaN/Infinity.
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def sha(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


@dataclass(frozen=True)
class AnalysisPlan:
    mode: str
    prompt_version: str
    analysis_scope: str
    event_id: str | None
    source_name: str | None
    context_json: str
    facts_json: str | None
    system_prompt: str
    user_prompt: str
    settings_json: str
    request_sha256: str

    @property
    def context(self):
        return strict_json(self.context_json)

    @property
    def local_facts(self):
        return None if self.facts_json is None else strict_json(self.facts_json)

    @property
    def settings(self):
        return strict_json(self.settings_json)

    @property
    def prompt_bytes(self):
        return len(self.system_prompt.encode('utf-8')) + len(self.user_prompt.encode('utf-8'))


def prepare_plan(context, *, archived=False, source_name=None, now=None):
    """Strict current-version context -> immutable request plan, without LLM I/O."""
    if type(archived) is not bool:
        raise ValueError('Invalid archive flag')
    context_json = json_copy(context)
    context = strict_json(context_json)
    index = evidence_index(context)
    metadata = context['metadata']
    mode = metadata['mode']
    field, version = VERSIONS[mode]
    if metadata.get(field) != version:
        raise ValueError('Unexpected analysis context version: ' + mode)
    eid = None
    facts = None
    if mode == 'incident':
        if archived:
            raise ValueError('Incident uses historical_incident scope, not archived_snapshot')
        eid = event_id(str(next(r for r in index.values() if r['kind'] == 'event')['eventid']))
    elif mode == 'system':
        facts = system_fact_view(context)
        if facts['system_summary']['host_count'] != len(HOST_IDS):
            raise ValueError('Unexpected System host count')
    else:
        facts = trend_fact_view(context)
        if facts['summary']['host_count'] != len(HOST_IDS):
            raise ValueError('Unexpected Trend host count')
        if metadata.get('unmapped_forecast_count') != 0:
            raise ValueError('Unmapped forecast items')
    system, user = build_prompts(context, archived=archived, now=now)
    payload = strict_json(user)
    scope = ('historical_incident' if mode == 'incident' else
             'archived_snapshot' if archived else 'recent_snapshot')
    prompt_version = metadata.get('system_prompt_revision', version) if mode == 'system' else version
    prompt_version = report_prompt_version(context, prompt_version)
    if payload.get('prompt_version') != prompt_version or payload.get('analysis_scope') != scope:
        raise ValueError('Prompt version/scope mismatch')
    settings = settings_for(mode, prompt_version, context=context)
    fingerprint = sha(canonical({'provider': PROVIDER, 'settings': settings,
                                 'system_prompt': system, 'user_prompt': user}))
    return AnalysisPlan(mode, prompt_version, scope, eid, source_name, context_json,
                        None if facts is None else json_copy(facts), system, user,
                        json_copy(settings), fingerprint)


def unify_trend_highlights_with_system_context(sys_context, trend_context_prepared, highlights):
    """Unify Trend forecast/warning evidence into System context with disjoint E### refs.

    Prevents any collision between Trend-local E001..EN refs and System E001..EM refs,
    and guarantees every ref inside trend_forecast_overview resolves to the exact
    (host, actual_itemid, forecast_itemid) entry in evidence_index(context).
    """
    from copy import deepcopy

    if not isinstance(highlights, dict):
        return [], {}

    used_nums = []
    host_ids_by_name = {}
    for row in sys_context.get("evidence") or []:
        ref = row.get("ref", "")
        if isinstance(ref, str) and re.fullmatch(r"E[0-9]{3,}", ref):
            used_nums.append(int(ref[1:]))
        for sr in row.get("source_refs") or []:
            if isinstance(sr, str) and re.fullmatch(r"E[0-9]{3,}", sr):
                used_nums.append(int(sr[1:]))
        if row.get("kind") == "host" and row.get("host") and row.get("hostid"):
            host_ids_by_name[row["host"]] = str(row["hostid"])

    next_num = (max(used_nums) if used_nums else 0) + 1
    trend_by_ref = {
        row["ref"]: row
        for row in (trend_context_prepared.get("evidence") or [])
        if isinstance(row, dict) and isinstance(row.get("ref"), str)
    }

    ref_map = {}
    trend_evidence = []

    def alloc_ref(old_ref, expected_host=None):
        if not isinstance(old_ref, str) or old_ref not in trend_by_ref:
            return None
        src = trend_by_ref[old_ref]
        if expected_host and src.get("host") and src.get("host") != expected_host:
            return None
        if old_ref in ref_map:
            return ref_map[old_ref]
        nonlocal next_num
        new_ref = f"E{next_num:03d}"
        next_num += 1
        cloned = deepcopy(src)
        cloned["ref"] = new_ref
        cloned["source_trend_ref"] = old_ref
        if cloned.get("host") in host_ids_by_name and "hostid" not in cloned:
            cloned["hostid"] = host_ids_by_name[cloned["host"]]
        trend_evidence.append(cloned)
        ref_map[old_ref] = new_ref
        return new_ref

    remapped = deepcopy(highlights)
    remapped["note"] = (
        "Các mã ref dưới đây đã được hợp nhất trực tiếp vào danh mục bằng chứng Hệ thống; "
        "chỉ trích đúng mã ref tương ứng với đúng thiết bị và chỉ số."
    )

    for item in remapped.get("series_with_finite_timeleft") or []:
        if not isinstance(item, dict):
            continue
        h = item.get("host")
        for key in ("series_ref", "duration_ref", "signal_ref"):
            if key in item:
                item[key] = alloc_ref(item.get(key), expected_host=h)

    for list_key in ("series_with_out_of_domain_history", "series_with_unresolved_thresholds"):
        for item in remapped.get(list_key) or []:
            if not isinstance(item, dict):
                continue
            h = item.get("host")
            for key in ("ref", "signal_ref"):
                if key in item:
                    item[key] = alloc_ref(item.get(key), expected_host=h)

    acc = remapped.get("accuracy_overview")
    if isinstance(acc, dict):
        for ex_key in ("top_better_examples", "top_worse_examples"):
            for item in acc.get(ex_key) or []:
                if isinstance(item, dict) and "ref" in item:
                    item["ref"] = alloc_ref(item.get("ref"), expected_host=item.get("host"))

    return trend_evidence, remapped


def prepare_live(mode, *, incident_event_id=None, snapshot=None, narrative=False, scope_host='', window='1h'):
    """Read Zabbix via existing collectors. Never invoke the Gateway."""
    if mode not in VERSIONS:
        raise ValueError('Unknown analysis mode')
    if mode == 'incident':
        incident_event_id = event_id(incident_event_id)
    elif incident_event_id is not None:
        raise ValueError('Event ID is only valid for Incident')
    snapshot = collect_snapshot() if snapshot is None else snapshot
    if mode == 'incident':
        raw_inc = incident_context(snapshot, incident_event_id, include_contextual=True)
        context = prepare_context(raw_inc)
        if narrative:
            from v4_prompt import INCIDENT_PLAN_STYLE
            tk = dict(raw_inc.get('timeline_kpis') or {})
            tk.pop('bar_markers', None)
            context = {
                **context,
                "report_style": NARRATIVE_V45_STYLE,
                "incident_plan_style": INCIDENT_PLAN_STYLE,
                "v4_incident_analytics": {
                    "scenario": raw_inc.get("scenario", "general"),
                    "closure_info": raw_inc.get("closure_info") or {},
                    "timeline_kpis": tk,
                    "response_effectiveness_local": raw_inc.get("response_effectiveness_local") or {},
                    "incident_metrics_summary": raw_inc.get("incident_metrics_summary") or [],
                    "absent_metric_roles": raw_inc.get("absent_metric_roles") or [],
                },
            }
        plan = prepare_plan(context)
        if plan.event_id != incident_event_id:
            raise ValueError('Incident event mismatch')
        return plan
    pairs, missing = forecast_mapping(snapshot)
    if not pairs or missing:
        raise ValueError('Missing or incomplete forecast mapping')
    if mode == 'system':
        raw = system_context(snapshot, pairs)
        config = system_item_config(snapshot)
        context = prepare_context(raw, system_item_config=config)
        # New live requests use the citation revision. Old contexts are never
        # mutated during replay, so historical fingerprints stay reproducible.
        context = {**context, 'metadata': {**context['metadata'],
                   'system_prompt_revision': SYSTEM_REFERENCE_PROMPT_VERSION}}
        s = system_fact_view(context)['system_summary']
        if s['selected_metric_count'] != s['selected_metric_config_count'] or s['duplicate_conflict_count']:
            raise ValueError('Incomplete or conflicting System evidence')
    else:
        context = prepare_context(trend_context(snapshot, pairs, missing))
    if narrative:
        if mode == 'system':
            # Attach compact Python-computed trend/forecast highlights & window time-series analytics into v4.0 context
            from v4_prompt import SYSTEM_GROUNDING
            from ai_analysis import typed_trend, enrich_v2_trend_payload
            from zabbix_semantics import trend_prompt_view
            from v4_analytics import build_system_window_analytics, compact_system_analytics_for_llm
            t_ctx = prepare_context(trend_context(snapshot, pairs, missing))
            t_payload = {"facts": trend_prompt_view(t_ctx)}
            typed_trend(t_payload, t_ctx)
            enrich_v2_trend_payload(t_payload)
            hl = t_payload.get("precomputed_highlights", {})
            all_t_series = (t_payload.get("facts") or {}).get("series", [])
            scoped_series = [s for s in all_t_series if s.get("host") == scope_host] if scope_host else all_t_series
            b_all, w_all, eq_cnt, matched_total = [], [], 0, 0
            for s in scoped_series:
                acc = s.get("accuracy") or {}
                cmp_v = acc.get("forecast_error_vs_hold")
                m_cnt = int((s.get("history") or {}).get("matched") or 0)
                if m_cnt > 0 and cmp_v in ("lower", "higher", "equal"):
                    matched_total += m_cnt
                if cmp_v == "lower":
                    b_all.append({"ref": s["ref"], "host": s["host"], "metric": s["metric"],
                                  "matched": m_cnt, "forecast_mae": acc["forecast_mae"],
                                  "hold_mae": acc["hold_mae"], "unit": acc["unit"]})
                elif cmp_v == "higher":
                    w_all.append({"ref": s["ref"], "host": s["host"], "metric": s["metric"],
                                  "matched": m_cnt, "forecast_mae": acc["forecast_mae"],
                                  "hold_mae": acc["hold_mae"], "unit": acc["unit"]})
                elif cmp_v == "equal":
                    eq_cnt += 1
            hl = {
                "note": hl.get("note", ""),
                "scope_host": scope_host or "all",
                "series_with_finite_timeleft": [x for x in hl.get("series_with_finite_timeleft", []) if not scope_host or x.get("host") == scope_host],
                "series_with_out_of_domain_history": [x for x in hl.get("series_with_out_of_domain_history", []) if not scope_host or x.get("host") == scope_host],
                "series_with_unresolved_thresholds": [x for x in hl.get("series_with_unresolved_thresholds", []) if not scope_host or x.get("host") == scope_host],
                "accuracy_overview": {
                    "backtest_window": "1h",
                    "matched_pairs_total": matched_total,
                    "forecast_better_count": len(b_all),
                    "forecast_worse_count": len(w_all),
                    "forecast_equal_count": eq_cnt,
                    "top_better_examples": b_all[:5],
                    "top_worse_examples": w_all[:5],
                },
            }
            trend_ev, unified_hl = unify_trend_highlights_with_system_context(context, t_ctx, hl)
            win_ana = build_system_window_analytics(snapshot, pairs, window=window or "1h", scope_host=scope_host)
            context = {
                **context,
                "report_style": NARRATIVE_V45_STYLE,
                "system_grounding": SYSTEM_GROUNDING,
                "scope_filter": {"host": scope_host or "all", "window": window or "1h"},
                "trend_evidence": trend_ev,
                "trend_forecast_overview": unified_hl,
                "v4_system_analytics": compact_system_analytics_for_llm(win_ana),
            }
        else:
            context = {**context, "report_style": NARRATIVE_V22_STYLE}
    return prepare_plan(context)


def prepare_saved(path, *, now=None):
    """Explicit saved input: System/Trend must be labeled archived, never live."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('Saved context is not a regular file')
    context = strict_json(path.read_text(encoding='utf-8'))
    mode = context.get('metadata', {}).get('mode')
    return prepare_plan(context, archived=mode != 'incident', source_name=path.name, now=now)


def verify_plan(plan, *, now=None):
    """Rebuild request, including freshness, before a future admitted dispatch."""
    rebuilt = prepare_plan(plan.context, archived=plan.analysis_scope == 'archived_snapshot',
                           source_name=plan.source_name, now=now)
    if rebuilt != plan:
        raise ValueError('Analysis plan mismatch')
    return plan


def record_from_response(plan, response, *, analyzed_at=None):
    """Build the existing archive record format for a trusted Gateway response.

    Does not turn a failed validation into success. Freshness is checked before
    dispatch, not when an already completed response is archived.
    """
    response = strict_json(json_copy(response))
    if (not isinstance(response, dict) or response.get('provider') != PROVIDER or
        not isinstance(response.get('request_id'), str) or not response['request_id'] or
        response.get('model') != plan.settings['model'] or
        response.get('reasoning_effort') != plan.settings['effort'] or
        response.get('http_status') != 200 or response.get('finish_reason') != 'stop' or
        'result' not in response or set(response) - (set(TERMINAL_FIELDS) | {'provider', 'result'})):
        raise ValueError('Unexpected Gateway success response')
    usage_columns(response)
    context = plan.context
    provider_result = response['result']
    ref_ops = []
    if plan.mode == 'system' and context.get('report_style') == NARRATIVE_V45_STYLE:
        from v4_prompt import restore_reference_prefixes
        candidate, ref_ops = restore_reference_prefixes(
            provider_result, context, strict_json(plan.user_prompt).get('reference_catalog'), evidence_index(context))
        if ref_ops:
            # Only store a canonical result when it passes every existing check.
            # Keep any failed response exactly as received for partial review.
            try:
                validate_result(candidate, context)
            except ValueError:
                ref_ops = []
            else:
                response['result'] = candidate
    norm_ops = []
    val_issues = []
    try:
        style = context.get('report_style')
        if style in (NARRATIVE_V41_STYLE, NARRATIVE_V42_STYLE, NARRATIVE_V43_STYLE, NARRATIVE_V44_STYLE, NARRATIVE_V45_STYLE):
            from v4_prompt import diagnose_v4_result, normalize_v4_presentation
            idx = evidence_index(context)
            is_v45 = style == NARRATIVE_V45_STYLE
            is_v44 = style in (NARRATIVE_V44_STYLE, NARRATIVE_V45_STYLE)
            is_v43 = style in (NARRATIVE_V43_STYLE, NARRATIVE_V44_STYLE, NARRATIVE_V45_STYLE)
            is_v42 = style in (NARRATIVE_V42_STYLE, NARRATIVE_V43_STYLE, NARRATIVE_V44_STYLE, NARRATIVE_V45_STYLE)
            cleaned, norm_ops = normalize_v4_presentation(response['result'], idx, allow_relocation=is_v43)
            val_issues = diagnose_v4_result(
                cleaned, context, idx,
                strict_v41=True, strict_v42=is_v42, strict_v43=is_v43, strict_v44=is_v44, strict_v45=is_v45,
            )
        validate_result(response['result'], context)
        validation, error = 'PASSED', None
    except ValueError as exc:
        validation, error = 'FAILED', str(exc)
    when = analyzed_at or datetime.now().astimezone().isoformat()
    timestamp(when)
    record = {'analyzed_at': when, 'service_version': SERVICE_VERSION,
              'request_sha256': plan.request_sha256, 'prompt_version': plan.prompt_version,
              'analysis_scope': plan.analysis_scope, 'settings': plan.settings,
              'context': context, 'response': response, 'validation': validation,
              'validation_error': error}
    if ref_ops:
        record['original_provider_result'] = provider_result
    if norm_ops or ref_ops:
        record['normalization_applied'] = ref_ops + norm_ops
    if val_issues:
        record['validation_issues'] = val_issues[:10]
    if plan.source_name is not None:
        record['source_file'] = plan.source_name
    if plan.facts_json is not None:
        record['local_facts'] = plan.local_facts
    return record


def open_archive(lab, *, readonly=False):
    """Require the private, existing step-19.1 database; never create one here."""
    path = Path(lab).resolve() / DB_RELATIVE
    if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
        raise ValueError('Existing SQLite archive required')
    if path.stat().st_mode & 0o077 or path.parent.stat().st_mode & 0o077:
        raise ValueError('SQLite archive permissions are not private')
    con = sqlite3.connect(path.as_uri() + ('?mode=ro' if readonly else '?mode=rw'), uri=True)
    if con.execute('PRAGMA user_version').fetchone()[0] != SCHEMA_VERSION:
        con.close()
        raise ValueError('Unexpected SQLite schema version')
    return con


def sync_audit(lab):
    """Import started/error attempts too, including unknown usage, without LLM I/O."""
    lab = Path(lab).resolve()
    with closing(open_archive(lab)) as con:
        reconcile(con, read_audit(lab / 'api-usage.jsonl'), [])
        return summary(con)


def _write_result(path, data):
    """Durably create a complete private JSON file; never overwrite existing data."""
    fd, temp = tempfile.mkstemp(prefix='.analysis-result-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temp, path)
        except FileExistsError:
            if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
                raise ValueError('Existing result conflicts with this record') from None
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.unlink(temp)


def archive_record(lab, record):
    """Preserve result file then reconcile into existing SQLite. No paid call.

    If reconciliation fails after a durable file write, retain that file for
    recovery; do not regenerate the response. Admission locks/dedup belong to
    step 19.3, before any API call, not to this archival helper.
    """
    lab = Path(lab).resolve()
    record = strict_json(json_copy(record))
    mode = record['context']['metadata']['mode']
    if mode not in VERSIONS:
        raise ValueError('Unknown analysis mode')
    response = record['response']
    # Reconstruct the plan at its original collection time for identity checks.
    # A completed response may legitimately be archived after the freshness limit.
    metadata = record['context']['metadata']
    reference_time = timestamp(metadata['collected_at']) if mode != 'incident' else None
    plan = prepare_plan(record['context'], archived=record['analysis_scope'] == 'archived_snapshot',
                        source_name=record.get('source_file'), now=reference_time)
    # Replay from the original provider JSON so an altered correction cannot be archived.
    original = dict(response, result=record.get('original_provider_result', response['result']))
    if record != record_from_response(plan, original, analyzed_at=record['analyzed_at']):
        raise ValueError('Archive record differs from verified response and plan')
    rid = response['request_id']
    provider = response['provider']
    # Reject unmatched or conflicting Gateway records before touching result files.
    rows = read_audit(lab / 'api-usage.jsonl')
    matches = [group['terminal'] for group in group_audit(rows).values()
               if group.get('terminal', {}).get('provider') == provider
               and group.get('terminal', {}).get('request_id') == rid]
    if (len(matches) != 1 or matches[0]['status'] != 'success' or
        any(matches[0].get(k) != response.get(k) for k in TERMINAL_FIELDS)):
        raise ValueError('Response does not match one successful Gateway audit')
    # Same provider request always gets the same service filename. This is
    # result-file idempotence, NOT pre-dispatch request deduplication.
    name = 'analysis-' + mode + '-service-' + sha(canonical([provider, rid])) + '.json'
    path = lab / name
    data = (json.dumps(record, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode('utf-8')
    with closing(open_archive(lab)) as con:
        existing = con.execute('SELECT r.source_name,r.source_sha256 FROM analysis_runs r '
                               'JOIN api_attempts a ON a.attempt_id=r.attempt_id '
                               'WHERE a.provider=? AND a.request_id=?', (provider, rid)).fetchone()
        if existing and existing != (name, hashlib.sha256(data).hexdigest()):
            raise ValueError('Request already archived under a different record')
        _write_result(path, data)
        reconcile(con, rows, [path])
    return path


def describe(plan):
    """Safe summary, never print prompts, raw payloads, tokens or credentials."""
    context = plan.context
    metadata = context['metadata']
    return {'mode': plan.mode, 'prompt_version': plan.prompt_version,
            'analysis_scope': plan.analysis_scope, 'event_id': plan.event_id,
            'collected_at': metadata.get('collected_at'), 'event_time': metadata.get('event_time'),
            'evidence': len(context['evidence']), 'prompt_bytes': plan.prompt_bytes,
            'settings': plan.settings, 'request_sha256': plan.request_sha256}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check-all', action='store_true', help='Read one Zabbix snapshot; prepare all modes')
    group.add_argument('--check-saved', nargs='+', type=Path, help='Check saved contexts, no Zabbix queries')
    parser.add_argument('--event-id')
    parser.add_argument('--lab', type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    lab = args.lab.resolve()
    with closing(open_archive(lab, readonly=True)) as con:
        before = summary(con)
        if args.check_saved is not None:
            if args.event_id is not None:
                parser.error('--event-id requires --check-all')
            for path in args.check_saved:
                print(json.dumps(describe(prepare_saved(path)), ensure_ascii=False, indent=2), flush=True)
        else:
            if args.event_id is None:
                parser.error('--check-all requires --event-id')
            eid = event_id(args.event_id)
            print('Collecting one shared Zabbix snapshot...', flush=True)
            snapshot = collect_snapshot()
            for mode in ('incident', 'system', 'trend'):
                print(json.dumps(describe(prepare_live(mode,
                    incident_event_id=eid if mode == 'incident' else None,
                    snapshot=snapshot)), ensure_ascii=False, indent=2), flush=True)
        after = summary(con)
        if before != after:
            raise RuntimeError('Archive changed during check; investigate concurrent activity')
        print('Archive summary unchanged: VERIFIED')
        print('Stored attempts:', sum(after['attempts_by_status'].values()))
        print('Stored results:', sum(after['runs_by_mode'].values()))
        print('Stored known tokens:', after['gateway_known_total_tokens'])
    print('=== ANALYSIS SERVICE CHECK PASSED - NO LLM API CALLS ===')


if __name__ == '__main__':
    main()
