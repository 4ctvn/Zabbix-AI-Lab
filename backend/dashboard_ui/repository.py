"""Read-only views over the existing analysis archive (no collector/LLM calls)."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
from datetime import datetime, timezone, timedelta
import json
from analysis_store import strict_json, SCHEMA_VERSION, DB_RELATIVE

MODES = {'incident': 'Sự cố', 'system': 'Hệ thống', 'trend': 'Xu hướng'}
VALIDATIONS = {'PASSED': 'Đạt kiểm tra', 'FAILED': 'Không đạt'}
SCOPES = {'recent_snapshot': 'Snapshot tại thời điểm phân tích',
          'archived_snapshot': 'Snapshot lưu trữ',
          'historical_incident': 'Sự kiện lịch sử'}
TYPES = {'observation': 'Quan sát', 'hypothesis': 'Giả thuyết',
         'limitation': 'Giới hạn', 'prediction': 'Diễn giải dự báo'}
PAGE_SIZE = 25
RUN_COLS = '''r.run_id,r.mode,r.event_id,r.collected_at,r.analyzed_at,r.prompt_version,
 r.analysis_scope,r.validation,r.recheck,r.source_name,a.model,a.total_tokens,a.usage_state'''
RUN_JOIN = 'analysis_runs r JOIN api_attempts a ON r.attempt_id=a.attempt_id'
ORDER = 'julianday(r.analyzed_at) DESC,r.run_id DESC'

@contextmanager
def archive(lab):
    # Do not import service (collector) or dispatch policy in the request path.
    path = Path(lab).resolve() / DB_RELATIVE
    if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
        raise ValueError('Missing private archive')
    if path.stat().st_mode & 0o077 or path.parent.stat().st_mode & 0o077:
        raise ValueError('Archive permissions not private')
    with closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True, timeout=5)) as con:
        con.execute('PRAGMA query_only=ON')
        if con.execute('PRAGMA user_version').fetchone()[0] != SCHEMA_VERSION:
            raise ValueError('Unexpected archive schema')
        con.row_factory = sqlite3.Row
        con.execute('BEGIN')
        yield con


def fmt_time(value):
    if not value: return 'Chưa ghi nhận'
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None: return value
    return dt.astimezone(timezone(timedelta(hours=7))).strftime('%d/%m/%Y %H:%M:%S') + ' +07'


def fmt_num(value):
    if value is None: return 'Chưa xác định'
    if isinstance(value, bool): return 'Có' if value else 'Không'
    if isinstance(value, int): return f'{value:,}'.replace(',', '.')
    if isinstance(value, float): return f'{value:.6g}'
    return str(value)


def fmt_usd(value):
    if value is None: return 'Chưa xác định'
    return f'{value / 1_000_000_000:.9f} USD'


def pretty(value):
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)


def read_policy(lab):
    # Only read the installed policy; no execution/initialization/synchronization.
    from analysis_policy import load_policy
    return load_policy(Path(lab))


def budget(con, lab):
    # Reuse the exact existing arithmetic. Estimates cover only imported audit records.
    from analysis_policy import estimate
    p = read_policy(lab)
    return {**estimate(con, p), 'paid_calls_enabled':p['paid_calls_enabled'],
            'pricing_checked_on':p['pricing_checked_on'],
            'legacy_tokens':p['legacy_input_tokens']+p['legacy_output_tokens']}


def overview(con):
    counts = dict(con.execute('SELECT validation,count(*) FROM analysis_runs GROUP BY validation'))
    counts_by_status = dict(con.execute('SELECT status,count(*) FROM api_attempts GROUP BY status'))
    known, unknown = con.execute('SELECT sum(total_tokens),count(*)-count(total_tokens) FROM api_attempts').fetchone()
    latest = {}
    for mode in MODES:
        row = con.execute(f'''SELECT {RUN_COLS} FROM {RUN_JOIN} WHERE r.mode=?
         AND r.validation='PASSED' AND r.recheck='PASSED' ORDER BY {ORDER} LIMIT 1''',(mode,)).fetchone()
        latest[mode] = dict(row) if row else None
    return {'counts':counts,'attempts':sum(counts_by_status.values()),'statuses':counts_by_status,
            'known_tokens':known,'unknown_attempts':unknown,'latest':latest}


def history(con, mode='', validation='', page=1):
    if mode not in ('', *MODES) or validation not in ('', *VALIDATIONS) or type(page) is not int or not 1 <= page <= 1_000_000:
        raise ValueError('Invalid history filter')
    clauses=[]; params=[]
    if mode: clauses.append('r.mode=?'); params.append(mode)
    if validation: clauses.append('r.validation=?'); params.append(validation)
    where = (' WHERE '+' AND '.join(clauses)) if clauses else ''
    total = con.execute('SELECT count(*) FROM '+RUN_JOIN+where,params).fetchone()[0]
    rows = con.execute(f'SELECT {RUN_COLS} FROM {RUN_JOIN} {where} ORDER BY {ORDER} LIMIT ? OFFSET ?',
                       (*params,PAGE_SIZE,(page-1)*PAGE_SIZE)).fetchall()
    return {'rows':[dict(r) for r in rows],'total':total,'page':page,'pages':max(1,(total+PAGE_SIZE-1)//PAGE_SIZE),
            'mode':mode,'validation':validation}


def find_latest_matching_run(con, mode, *, scope_host='', window='1h', event_id=''):
    """Find newest PASSED/PASSED run matching exact scope (host+window for System, event_id for Incident)."""
    if mode == 'incident' and event_id:
        row = con.execute(
            f"""SELECT {RUN_COLS} FROM {RUN_JOIN}
                WHERE r.mode='incident' AND r.event_id=? AND r.validation='PASSED' AND r.recheck='PASSED'
                ORDER BY {ORDER} LIMIT 1""",
            (str(event_id),),
        ).fetchone()
        return dict(row) if row else None
    if mode == 'system':
        want_host = (scope_host or 'all').strip() or 'all'
        want_win = (window or '1h').strip() or '1h'
        rows = con.execute(
            f"""SELECT r.run_id, r.record_json FROM {RUN_JOIN}
                WHERE r.mode='system' AND r.validation='PASSED' AND r.recheck='PASSED'
                ORDER BY {ORDER}"""
        ).fetchall()
        for row in rows:
            try:
                rec = strict_json(row['record_json'])
                sf = (rec.get('context') or {}).get('scope_filter') or {}
                rep_host = (sf.get('host') or 'all').strip() or 'all'
                rep_win = (sf.get('window') or '1h').strip() or '1h'
                if rep_host == want_host and rep_win == want_win:
                    return {'run_id': row['run_id']}
            except Exception:
                continue
        return None
    return None


def run_detail(con, run_id):
    row = con.execute(f'''SELECT {RUN_COLS},r.record_json,a.cache_hit_tokens,a.cache_miss_tokens,
                      a.prompt_tokens,a.completion_tokens FROM {RUN_JOIN} WHERE r.run_id=?''',(run_id,)).fetchone()
    if row is None: return None
    result = dict(row); record = strict_json(result.pop('record_json'))
    context=record['context']; metadata=context['metadata']
    evidence=list(context['evidence']) + list(context.get('trend_evidence') or [])
    if metadata['mode']!=result['mode'] or record['validation']!=result['validation']:
        raise ValueError('Archive metadata mismatch')
    index = {item['ref']:item for item in evidence}
    if len(index)!=len(evidence): raise ValueError('Duplicate evidence')
    usable = result['validation']=='PASSED' and result['recheck']=='PASSED'
    response=record['response']; ai=response.get('result',{}) if usable else {}
    structured = None
    norm_applied = record.get('normalization_applied') or []
    display_mode = 'full' if usable else 'blocked'
    display_review = None
    val_issues = record.get('validation_issues') or []
    if usable and isinstance(ai, dict) and ('overall_assessment' in ai or 'incident_assessment' in ai):
        from v4_prompt import NARRATIVE_V41_STYLE, NARRATIVE_V42_STYLE, NARRATIVE_V43_STYLE, NARRATIVE_V44_STYLE, NARRATIVE_V45_STYLE, normalize_v4_presentation, project_v4_to_legacy
        style = context.get('report_style')
        if style in (NARRATIVE_V41_STYLE, NARRATIVE_V42_STYLE, NARRATIVE_V43_STYLE, NARRATIVE_V44_STYLE, NARRATIVE_V45_STYLE):
            ai_display, norm_ops = normalize_v4_presentation(ai, index, allow_relocation=(style in (NARRATIVE_V43_STYLE, NARRATIVE_V44_STYLE, NARRATIVE_V45_STYLE)))
            if not norm_applied and norm_ops:
                norm_applied = norm_ops
        else:
            ai_display = ai
        structured = ai_display
        summary_text, findings, recommendations = project_v4_to_legacy(ai_display)
    elif (not usable) and context.get('report_style') == 'narrative-4.5':
        from copy import deepcopy
        from v4_prompt import (
            build_v45_display_review,
            diagnose_v4_result,
            normalize_v4_presentation,
            project_v4_to_legacy,
        )
        raw_ai = response.get('result')
        issues_for_review = []
        if isinstance(raw_ai, dict):
            try:
                cleaned_ai, _ = normalize_v4_presentation(deepcopy(raw_ai), index, allow_relocation=True)
                full_diag = diagnose_v4_result(
                    cleaned_ai, context, index,
                    strict_v41=True, strict_v42=True, strict_v43=True, strict_v44=True, strict_v45=True,
                )
            except Exception:
                full_diag = None
            if full_diag is None:
                # Fail closed if full diagnostics cannot be computed safely
                issues_for_review = []
            else:
                seen_diag = set()
                for iss in list(full_diag) + list(val_issues):
                    if not isinstance(iss, dict):
                        continue
                    key = (iss.get('category'), iss.get('field'), iss.get('message'))
                    if key not in seen_diag:
                        seen_diag.add(key)
                        issues_for_review.append(iss)
                if issues_for_review:
                    val_issues = issues_for_review
        triage = build_v45_display_review(
            result['mode'], raw_ai, context, index, issues_for_review, usable=False,
        )
        display_mode = triage['display_mode']
        display_review = {k: v for k, v in triage.items() if k != 'filtered_structured'}
        if display_mode == 'partial' and isinstance(triage.get('filtered_structured'), dict):
            structured = triage['filtered_structured']
            summary_text, findings, recommendations = project_v4_to_legacy(structured)
        else:
            structured = None
            summary_text, findings, recommendations = None, [], []
    else:
        findings=ai.get('findings',[]); recommendations=ai.get('recommendations',[])
        summary_text = ai.get('summary') if isinstance(ai.get('summary'), str) else None
    if usable and (ai.get('mode')!=result['mode'] or any(ref not in index for item in findings+recommendations for ref in item['refs'])):
        raise ValueError('Archived result references invalid')
    facts=record.get('local_facts')
    result.update(metadata=metadata, evidence=evidence, usable=usable,
                  display_mode=display_mode, display_review=display_review,
                  summary_text=summary_text, structured=structured,
                  findings=findings, recommendations=recommendations, facts=facts,
                  normalization_applied=norm_applied,
                  validation_issues=val_issues,
                  scope_filter=context.get('scope_filter'),
                  analyzed_at_iso=result.get('analyzed_at'),
                  collected_at_iso=result.get('collected_at'),
                  report_active_problems=sum(1 for item in evidence if item.get('kind')=='active_problems'),
                  incident_was_open_at_run=(result['mode']=='incident' and not metadata.get('recovery_time')),
                  validation_error=record.get('validation_error'),
                  response_time=response.get('response_time_seconds'),
                  provider=response.get('provider'), finish_reason=response.get('finish_reason'),
                  request_sha256=record.get('request_sha256'))
    if result['mode']=='system':
        result['host_rows']=[item for item in evidence if item['kind']=='host']
        result['summary']=next((item for item in evidence if item['kind']=='system_summary'),None)
    elif result['mode']=='incident':
        result['incident']=next((item for item in evidence if item['kind']=='event'),None)
    elif result['mode']=='trend':
        result['summary']=facts.get('summary') if isinstance(facts,dict) else None
        derived = {item['ref']:item for h in facts.get('hosts',[]) for item in h.get('evidence',[]) if item['kind']=='forecast'} if isinstance(facts,dict) else {}
        result['pairs']=[derived.get(item['ref'],item) for item in evidence if item['kind']=='forecast']
        result['trend_checks']={ref:item['checks'] for ref,item in derived.items() if 'checks' in item}
    return result


def evidence_label(item):
    return (item.get('name') or item.get('description') or item.get('title_at_event') or
            (item.get('forecast') or {}).get('name') or (item.get('metric') or {}).get('name') or
            item.get('host') or item['kind'])


def attempts(con):
    # Last 100 attempts for inspection; totals are calculated over the full archive.
    return [dict(r) for r in con.execute('''SELECT a.started_at,a.finished_at,a.status,a.model,a.total_tokens,
        a.prompt_tokens,a.completion_tokens,a.cache_hit_tokens,a.cache_miss_tokens,a.usage_state,
        r.run_id,r.validation FROM api_attempts a LEFT JOIN analysis_runs r ON a.attempt_id=r.attempt_id
        ORDER BY julianday(a.started_at) DESC,a.attempt_id DESC LIMIT 100''')]
