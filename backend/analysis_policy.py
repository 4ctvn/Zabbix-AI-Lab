"""Step 19.3: admission, cost accounting and guarded dispatch for the AI lab.
Only the service entrypoint participates in the lock and budget; direct adapter
calls are outside this policy. No paid CLI. All recovery is fail-closed.
"""
import argparse
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import re
from decimal import Decimal
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4

import analysis_service as service
from analysis_store import canonical, group_audit, read_audit, reconcile, strict_json, summary, timestamp
import llm_gateway as gateway
from providers import ProviderError

POLICY_FILE = 'analysis-policy.json'
LOCK_FILE = 'analysis-dispatch.lock'
NANO = 1_000_000_000
DEFAULT = {
    'version': 1, 'paid_calls_enabled': False,
    'pricing_checked_on': '2026-12-15',
    'pricing_source': 'https://api-docs.deepseek.com/quick_start/pricing/',
    'model': 'deepseek-flash',
    'peak_hit_nusd_per_token': 6, 'peak_miss_nusd_per_token': 300,
    'peak_output_nusd_per_token': 1200,
    'model_context_upper_tokens': 1048576,
    'legacy_input_tokens': 95, 'legacy_output_tokens': 37,
    'soft_limit_nusd': 1500000000, 'hard_limit_nusd': 1800000000,
    'max_prompt_bytes': 65536, 'cooldown_seconds': 300,
}
SCHEMA = '''CREATE TABLE IF NOT EXISTS analysis_requests (
 request_sha256 TEXT PRIMARY KEY, attempt_id TEXT NOT NULL UNIQUE,
 mode TEXT NOT NULL CHECK(mode IN ('incident','system','trend')),
 event_id TEXT, scope TEXT NOT NULL, prompt_version TEXT NOT NULL,
 reserved_at TEXT NOT NULL, finished_at TEXT,
 state TEXT NOT NULL CHECK(state IN ('reserved','completed','failed_validation','api_error','pre_dispatch_rejected','needs_review')),
 reserved_nusd INTEGER NOT NULL CHECK(reserved_nusd>=0),
 policy_json TEXT NOT NULL, source_name TEXT, error_code TEXT
)'''
COLUMNS = ('request_sha256','attempt_id','mode','event_id','scope','prompt_version','reserved_at',
           'finished_at','state','reserved_nusd','policy_json','source_name','error_code')


def _now():
    return datetime.now().astimezone()


def _private_file(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError('Expected private regular file: ' + path.name)


def validate_policy(p):
    if not isinstance(p, dict) or set(p) != set(DEFAULT):
        raise ValueError('Unexpected policy schema')
    if type(p['version']) is not int or p['version'] != 1 or type(p['paid_calls_enabled']) is not bool:
        raise ValueError('Unexpected policy version or switch')
    if p['model'] != DEFAULT['model'] or p['pricing_source'] != DEFAULT['pricing_source']:
        raise ValueError('Unexpected model or pricing source')
    datetime.strptime(p['pricing_checked_on'], '%Y-%m-%d')
    for k,v in DEFAULT.items():
        if type(v) is int and (type(p[k]) is not int or p[k] <= 0 or p[k] >= 2**53):
            raise ValueError('Invalid policy integer: ' + k)
    if (p['peak_hit_nusd_per_token'] > p['peak_miss_nusd_per_token'] or
        p['soft_limit_nusd'] > p['hard_limit_nusd'] or
        p['hard_limit_nusd'] > 2*NANO or
        p['model_context_upper_tokens'] < 1048576 or
        p['max_prompt_bytes'] > 65536 or p['cooldown_seconds'] < 300 or
        p['legacy_input_tokens'] != 95 or p['legacy_output_tokens'] != 37):
        raise ValueError('Unsafe or unsupported policy bounds')
    return p


def load_policy(lab):
    path = Path(lab)/'data'/POLICY_FILE
    _private_file(path)
    return validate_policy(strict_json(path.read_text(encoding='utf-8')))


@contextmanager
def dispatch_lock(lab):
    # Linux flock covers threads/processes that open independent descriptors.
    # The file is intentionally not deleted while other processes may hold it.
    path = Path(lab)/'data'/LOCK_FILE
    fd = os.open(path, os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_mode & 0o077:
            raise ValueError('Invalid dispatch lock file')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            try:
                yield True
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def require_schema(con):
    if tuple(r[1] for r in con.execute('PRAGMA table_info(analysis_requests)')) != COLUMNS:
        raise ValueError('Admission ledger schema missing or incompatible')


def initialize(lab):
    lab = Path(lab).resolve()
    with closing(service.open_archive(lab)) as con, dispatch_lock(lab) as locked:
        if not locked:
            raise RuntimeError('Analysis is busy')
        path = lab/'data'/POLICY_FILE
        if path.exists() or path.is_symlink():
            load_policy(lab)
        else:
            service._write_result(path, (json.dumps(DEFAULT,indent=2)+'\n').encode())
        with con:
            con.execute(SCHEMA)
            require_schema(con)
        return load_policy(lab)


def sync_checked(con, lab):
    require_schema(con)
    path = Path(lab)/'api-usage.jsonl'
    _private_file(path)
    rows = read_audit(path)
    groups = group_audit(rows)
    # Detect log truncation/deletion, not just conflicting existing rows.
    stored = set(r[0] for r in con.execute('SELECT attempt_id FROM api_attempts'))
    if not stored <= set(groups):
        raise ValueError('Audit history missing previously imported attempts')
    reconcile(con, rows, [])
    return groups


def timeout_holds(con):
    """Bound only terminal transport failures tied to an intact reservation.
    Never edit the original review state, audit rows or provider token counts.
    """
    holds = {}
    for aid, amount, frozen, terminal, model in con.execute("""
        SELECT q.attempt_id,q.reserved_nusd,q.policy_json,a.terminal_json,a.model
        FROM analysis_requests q JOIN api_attempts a USING(attempt_id)
        WHERE q.state IN ('needs_review','api_error') AND q.finished_at IS NOT NULL
          AND q.error_code='connection_or_timeout' AND q.source_name IS NULL
          AND a.provider='deepseek' AND a.status='error' AND a.finished_at IS NOT NULL
          AND a.request_id IS NULL AND a.usage_state='unknown' AND a.total_tokens IS NULL
          AND NOT EXISTS (SELECT 1 FROM analysis_runs r WHERE r.attempt_id=q.attempt_id)
    """):
        end = strict_json(terminal or '{}')
        if (end.get('attempt_id') != aid or end.get('provider') != 'deepseek'
                or end.get('status') != 'error' or end.get('error_code') != 'connection_or_timeout'
                or end.get('usage_state') != 'unknown' or end.get('usage') is not None
                or end.get('request_id') is not None or end.get('http_status') not in (None, 200)):
            continue
        old = validate_policy(strict_json(frozen))
        if model != old['model'] or end.get('model') != model or not old['paid_calls_enabled']:
            continue
        base = old['model_context_upper_tokens'] * old['peak_miss_nusd_per_token']
        if amount in {base + n * old['peak_output_nusd_per_token'] for n in (2048,4096,6144)}:
            holds[aid] = amount
    return holds


def estimate(con, p):
    h, m, o = (p[k] for k in ('peak_hit_nusd_per_token','peak_miss_nusd_per_token','peak_output_nusd_per_token'))
    preaudit = p['legacy_input_tokens']*m+p['legacy_output_tokens']*o
    known = 0; unknown = 0; unpriced = 0; incomplete_cache = 0
    for model, inp, out, total, hit, miss in con.execute('SELECT model,prompt_tokens,completion_tokens,total_tokens,cache_hit_tokens,cache_miss_tokens FROM api_attempts'):
        if total is None:
            unknown += 1; continue
        if model != p['model']:
            unpriced += 1; continue
        if hit is None or miss is None:
            incomplete_cache += 1; hit,miss=0,inp
        known += hit*h+miss*m+out*o
    holds = timeout_holds(con)
    held = sum(holds.values())
    return {'gateway_peak_estimate_nusd':known, 'legacy_peak_estimate_nusd':preaudit,
            'timeout_holds':len(holds), 'timeout_reserved_nusd':held,
            'budget_exposure_nusd':known+preaudit+held,
            'known_peak_estimate_nusd':known+preaudit, 'unknown_usage_attempts':unknown,
            'unpriced_attempts':unpriced, 'cache_split_missing':incomplete_cache,
            'soft_limit_nusd':p['soft_limit_nusd'], 'hard_limit_nusd':p['hard_limit_nusd'],
            'soft_warning':known+preaudit+held>=p['soft_limit_nusd'],
            'usage_complete':unknown==0,
            'estimate_complete':unknown==len(holds) and unpriced==0}


def reserve_amount(plan,p):
    # No tokenizer dependency; conservative context-window bound, NOT a byte->token conversion.
    return p['model_context_upper_tokens']*p['peak_miss_nusd_per_token']+plan.settings['max_tokens']*p['peak_output_nusd_per_token']


def _request_slot(con, plan):
    # A fresh confirmation after a timeout may have identical incident evidence.
    # Keep the first key intact and bind each later reservation to its predecessor.
    key = plan.request_sha256
    holds = timeout_holds(con)
    while True:
        row = con.execute('SELECT state,source_name,attempt_id FROM analysis_requests WHERE request_sha256=?',(key,)).fetchone()
        if not row or row[2] not in holds:
            return key, row
        key = plan.request_sha256 + ':after:' + row[2]
        holds.pop(row[2])


def duplicate(con, plan):
    _, row = _request_slot(con, plan)
    if row:
        if row[0]=='completed':
            match=con.execute('SELECT validation,recheck FROM analysis_runs WHERE source_name=? AND attempt_id=?',(row[1],row[2])).fetchone()
            if match!=('PASSED','PASSED'):
                raise ValueError('Completed ledger result missing or invalid')
            return {'state':'reused','source_name':row[1],'match':'request_sha256'}
        return {'state':'duplicate_blocked','previous_state':row[0]}
    # Existing pre-service artifacts lack a request fingerprint. Compare recorded
    # context, settings, scope and version, without inventing a historical hash.
    for name,v,scope,validation,recheck,raw in con.execute('SELECT source_name,prompt_version,analysis_scope,validation,recheck,record_json FROM analysis_runs WHERE mode=? AND event_id IS ?',(plan.mode,plan.event_id)):
        if v!=plan.prompt_version or (scope or ('historical_incident' if plan.mode=='incident' else None))!=plan.analysis_scope:
            continue
        record=strict_json(raw)
        if record.get('settings')==plan.settings and canonical(record['context'])==canonical(plan.context):
            if validation==recheck=='PASSED':
                return {'state':'reused','source_name':name,'match':'legacy_context_settings_scope'}
            return {'state':'duplicate_blocked','previous_state':'legacy_failed_validation'}
    return None


def _cooldown(con,plan,p,now):
    if plan.mode!='incident' and plan.analysis_scope!='recent_snapshot':
        return False
    rows=con.execute('SELECT reserved_at FROM analysis_requests WHERE mode=? AND event_id IS ? AND scope=?',(plan.mode,plan.event_id,plan.analysis_scope))
    if any(now-timestamp(r[0])<timedelta(seconds=p['cooldown_seconds']) for r in rows):
        return True
    rows=con.execute('SELECT analyzed_at,analysis_scope FROM analysis_runs WHERE mode=? AND event_id IS ?',(plan.mode,plan.event_id))
    return any((scope or ('historical_incident' if plan.mode=='incident' else None))==plan.analysis_scope and
               now-timestamp(t)<timedelta(seconds=p['cooldown_seconds']) for t,scope in rows)


def blockers(con):
    held = timeout_holds(con)
    pending = con.execute("SELECT attempt_id FROM analysis_requests WHERE state IN ('reserved','needs_review')")
    return {'unresolved_reservations':sum(aid not in held for aid, in pending),
            'unarchived_successes':summary(con)['successful_attempts_without_saved_result']}


def assess(con,plan,p,*,allow_paid=False,now=None):
    now=now or _now()
    service.verify_plan(plan,now=now)
    previous=duplicate(con,plan)
    if previous:
        return previous
    if not (allow_paid and p['paid_calls_enabled']):
        return {'state':'paid_disabled'}
    # Rates must be reviewed periodically and explicitly enabled. A one-day
    # tolerance accounts for the price-check date vs local timezone.
    price_date=datetime.strptime(p['pricing_checked_on'],'%Y-%m-%d').date()
    if not -1 <= (now.date()-price_date).days <= 30:
        return {'state':'pricing_review_required'}
    b=blockers(con); cost=estimate(con,p)
    if any(b.values()) or not cost['estimate_complete']:
        return {'state':'reconciliation_required',**b,**cost}
    if plan.settings['model']!=p['model'] or plan.prompt_bytes>p['max_prompt_bytes']:
        return {'state':'policy_limit'}
    if _cooldown(con,plan,p,now):
        return {'state':'cooldown'}
    amount=reserve_amount(plan,p)
    if cost['budget_exposure_nusd']+amount>p['hard_limit_nusd']:
        return {'state':'budget_blocked',**cost,'reservation_nusd':amount}
    return {'state':'admitted',**cost,'reservation_nusd':amount,
            'projected_soft_warning':cost['budget_exposure_nusd']+amount>=p['soft_limit_nusd']}


def _finish(con,slot,aid,state,source=None,error=None):
    with con:
        cur=con.execute('UPDATE analysis_requests SET state=?,finished_at=?,source_name=?,error_code=? WHERE request_sha256=? AND attempt_id=? AND state=?',
                        (state,_now().isoformat(),source,error,slot,aid,'reserved'))
        if cur.rowcount!=1:
            raise RuntimeError('Reservation no longer matches')


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _available_usd_nusd():
    # A read-only balance check inside the service, only after manual confirmation.
    provider = gateway.deepseek
    req = Request('https://api.deepseek.com/user/balance',
                  headers={'Authorization':'Bearer ' + provider.KEY_FILE.read_text().strip()})
    with build_opener(_NoRedirect()).open(req, timeout=8) as reply:
        if reply.status != 200:
            raise ValueError('Balance unavailable')
        data = strict_json(reply.read(16385).decode('utf-8'))
    if data['is_available'] is False:
        return 0
    if data['is_available'] is not True:
        raise ValueError('Unknown account status')
    amount, = [item['total_balance'] for item in data['balance_infos'] if item['currency']=='USD']
    if not isinstance(amount,str) or not re.fullmatch(r'[0-9]{1,15}(?:\.[0-9]{1,12})?',amount):
        raise ValueError('Invalid USD balance')
    return int(Decimal(amount)*NANO)


def execute(plan,lab,*,allow_paid=False):
    """One dispatch per confirmation, with no auto retries. No CLI.
    A crash or ambiguous failure leaves a durable blocker for manual review.
    """
    lab=Path(lab).resolve()
    with closing(service.open_archive(lab)) as con, dispatch_lock(lab) as locked:
        if not locked:
            return {'state':'busy'}
        p=load_policy(lab)
        sync_checked(con,lab)
        admission=assess(con,plan,p,allow_paid=allow_paid)
        if admission['state']!='admitted':
            return admission
        if Path(gateway.USAGE_LOG).resolve()!=(lab/'api-usage.jsonl').resolve():
            raise ValueError('Gateway audit path differs from archive')
        # Never submit a billable request on stale/unknown balance. A failed
        # balance GET doesn't consume a reservation or start a cooldown.
        try:
            available = _available_usd_nusd()
        except Exception:
            return {'state':'api_error','error_code':'balance_unavailable'}
        if available < NANO + admission['reservation_nusd']:
            return {'state':'budget_blocked'}
        slot, previous = _request_slot(con, plan)
        if previous:
            return {'state':'duplicate_blocked'}
        # Persist reservation before entering network path. No open transaction
        # across the call; flock remains held until reconciliation completes.
        aid=str(uuid4())
        with con:
            con.execute('BEGIN IMMEDIATE')
            con.execute('INSERT INTO analysis_requests(request_sha256,attempt_id,mode,event_id,scope,prompt_version,reserved_at,state,reserved_nusd,policy_json) VALUES(?,?,?,?,?,?,?,?,?,?)',
                        (slot,aid,plan.mode,plan.event_id,plan.analysis_scope,plan.prompt_version,_now().isoformat(),'reserved',admission['reservation_nusd'],canonical(p)))
        # Recheck freshness immediately before dispatch, including after reservation.
        try:
            service.verify_plan(plan)
        except ValueError:
            _finish(con,slot,aid,'pre_dispatch_rejected',error='pre_dispatch_invalid')
            return {'state':'pre_dispatch_invalid'}
        try:
            response=gateway.analyze_json(plan.system_prompt,plan.user_prompt,attempt_id=aid,**plan.settings)
        except ProviderError as exc:
            groups=sync_checked(con,lab)
            terminal=groups.get(aid,{}).get('terminal')
            state='api_error' if terminal and terminal['status']=='error' and terminal.get('error_code')==exc.code and terminal.get('usage_state')=='reported' else 'needs_review'
            if (exc.code=='connection_or_timeout' and terminal and terminal.get('status')=='error'
                    and terminal.get('error_code')==exc.code and terminal.get('usage_state')=='unknown'):
                state='api_error'
            _finish(con,slot,aid,state,error=exc.code)
            return {'state':state,'attempt_id':aid,'error_code':exc.code}
        except Exception:
            # Preserve reservation if even synchronization or finalization fails.
            sync_checked(con,lab)
            _finish(con,slot,aid,'needs_review',error='unexpected_gateway_failure')
            return {'state':'needs_review','attempt_id':aid}
        try:
            record=service.record_from_response(plan,response)
            recovery=lab/'data'/('recovery-'+aid+'.json')
            service._write_result(recovery,(json.dumps(record,ensure_ascii=False,indent=2,allow_nan=False)+'\n').encode('utf-8'))
            groups=sync_checked(con,lab)
            terminal=groups.get(aid,{}).get('terminal')
            if not terminal or terminal['status']!='success' or terminal.get('request_id')!=response['request_id']:
                raise ValueError('Response not bound to reserved attempt')
            target=service.archive_record(lab,record)
            state='completed' if record['validation']=='PASSED' else 'failed_validation'
            _finish(con,slot,aid,state,source=target.name)
        except Exception:
            _finish(con,slot,aid,'needs_review',error='archive_or_response_failure')
            return {'state':'needs_review','attempt_id':aid}
        recovery.unlink(missing_ok=True)
        return {'state':state,'attempt_id':aid,'source_name':target.name}


def recover_known(lab):
    """Reconcile only durably proven outcomes; never generate or retry.

    Terminal transport errors stay covered by their reservation. Other unknown
    usage, missing terminal audit or missing successful response remain blocked.
    """
    lab=Path(lab).resolve()
    recovered=[]; blocked=[]
    with closing(service.open_archive(lab)) as con, dispatch_lock(lab) as locked:
        if not locked:
            return {'state':'busy'}
        groups=sync_checked(con,lab)
        holds=timeout_holds(con)
        rows=con.execute("SELECT request_sha256,attempt_id,state FROM analysis_requests WHERE state IN ('reserved','needs_review')").fetchall()
        for fingerprint,aid,old in rows:
            if aid in holds:
                continue
            terminal=groups.get(aid,{}).get('terminal')
            if not terminal or terminal.get('usage_state')!='reported':
                blocked.append({'attempt_id':aid,'reason':'missing_or_unknown_terminal_usage'}); continue
            state=None; target=None; error=None
            if terminal['status']=='error':
                state='api_error'; error=terminal.get('error_code')
            elif terminal['status']=='success':
                recovery=lab/'data'/('recovery-'+aid+'.json')
                stored=con.execute('SELECT source_name,source_sha256,record_json FROM analysis_runs WHERE attempt_id=?',(aid,)).fetchone()
                if stored:
                    path=lab/stored[0]
                    _private_file(path)
                    import hashlib
                    if hashlib.sha256(path.read_bytes()).hexdigest()!=stored[1]:
                        raise ValueError('Existing recovery result checksum mismatch')
                    record=strict_json(stored[2]); target=path
                elif recovery.is_file() and not recovery.is_symlink():
                    _private_file(recovery); record=strict_json(recovery.read_text(encoding='utf-8'))
                else:
                    blocked.append({'attempt_id':aid,'reason':'successful_response_not_available'}); continue
                if (record.get('request_sha256')!=fingerprint.partition(':after:')[0] or
                    record['response'].get('request_id')!=terminal.get('request_id')):
                    raise ValueError('Recovery response identity mismatch')
                target=service.archive_record(lab,record)
                state='completed' if record['validation']=='PASSED' else 'failed_validation'
            else:
                blocked.append({'attempt_id':aid,'reason':'unresolved_terminal_status'}); continue
            with con:
                cur=con.execute('UPDATE analysis_requests SET state=?,finished_at=?,source_name=?,error_code=? WHERE request_sha256=? AND attempt_id=? AND state=?',
                            (state,_now().isoformat(),None if target is None else target.name,error,fingerprint,aid,old))
                if cur.rowcount!=1:
                    raise RuntimeError('Recovery reservation changed')
            if target is not None:
                recovery.unlink(missing_ok=True)
            recovered.append({'attempt_id':aid,'state':state})
    return {'state':'reviewed','recovered':recovered,'blocked':blocked,
            'timeout_holds':len(holds),'timeout_reserved_nusd':sum(holds.values())}


def check(lab):
    lab=Path(lab).resolve(); p=load_policy(lab)
    with closing(service.open_archive(lab,readonly=True)) as con:
        require_schema(con)
        # Check log vs archive without modifying real data.
        with closing(sqlite3.connect(':memory:')) as copy:
            con.backup(copy)
            sync_checked(copy,lab)
            if summary(copy)!=summary(con):
                raise ValueError('Archive not synchronized with audit')
        if con.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or con.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('Archive integrity failure')
        return {'paid_calls_enabled':p['paid_calls_enabled'],**estimate(con,p),**blockers(con),
                'ledger_requests':con.execute('SELECT count(*) FROM analysis_requests').fetchone()[0],
                'stored_attempts':sum(summary(con)['attempts_by_status'].values()),
                'stored_results':sum(summary(con)['runs_by_mode'].values()),
                'stored_known_tokens':summary(con)['gateway_known_total_tokens'],
                'incident_reservation_nusd':p['model_context_upper_tokens']*p['peak_miss_nusd_per_token']+2048*p['peak_output_nusd_per_token'],
                'system_trend_reservation_nusd':p['model_context_upper_tokens']*p['peak_miss_nusd_per_token']+4096*p['peak_output_nusd_per_token']}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab',type=Path,required=True)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--init',action='store_true')
    group.add_argument('--check',action='store_true')
    group.add_argument('--recover-known',action='store_true')
    args=parser.parse_args(); os.umask(0o077)
    if args.init: initialize(args.lab)
    if args.recover_known: print(json.dumps(recover_known(args.lab),indent=2))
    print(json.dumps(check(args.lab),indent=2))
    print('=== ANALYSIS POLICY READY - NO LLM API CALLS ===')


if __name__=='__main__':
    main()
