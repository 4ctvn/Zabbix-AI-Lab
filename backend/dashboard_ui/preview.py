"""Prepare and inspect a request without dispatch, persistent writes or paid calls."""
from contextlib import closing
from datetime import timedelta, timezone


def validate_selection(mode, event_id):
    from analysis_service import event_id as validate_event_id
    if mode not in ('incident', 'system', 'trend') or not isinstance(event_id, str):
        raise ValueError('Invalid mode')
    if mode == 'incident':
        return validate_event_id(event_id)
    if event_id:
        raise ValueError('Event ID is only for Incident')
    return None


def cooldown_details(con, plan, p, now=None):
    """Read-only calculation of exact remaining cooldown seconds & retry time matching policy._cooldown."""
    import analysis_policy as policy
    from analysis_store import timestamp
    now = now or policy._now()
    if plan.mode != 'incident' and plan.analysis_scope != 'recent_snapshot':
        return {'active': False, 'retry_after_seconds': 0, 'retry_at_vn': None, 'cooldown_scope': None}
    cd_sec = int(p['cooldown_seconds'])
    latest_ts = None
    for (r_at,) in con.execute(
        'SELECT reserved_at FROM analysis_requests WHERE mode=? AND event_id IS ? AND scope=?',
        (plan.mode, plan.event_id, plan.analysis_scope),
    ):
        ts = timestamp(r_at)
        if latest_ts is None or ts > latest_ts:
            latest_ts = ts
    for a_at, scope in con.execute(
        'SELECT analyzed_at, analysis_scope FROM analysis_runs WHERE mode=? AND event_id IS ?',
        (plan.mode, plan.event_id),
    ):
        eff_scope = scope or ('historical_incident' if plan.mode == 'incident' else None)
        if eff_scope != plan.analysis_scope:
            continue
        ts = timestamp(a_at)
        if latest_ts is None or ts > latest_ts:
            latest_ts = ts
    cd_scope = 'system_shared' if (plan.mode == 'system' and plan.analysis_scope == 'recent_snapshot') else 'incident'
    if latest_ts is None:
        return {'active': False, 'retry_after_seconds': 0, 'retry_at_vn': None, 'cooldown_scope': cd_scope}
    retry_at = latest_ts + timedelta(seconds=cd_sec)
    rem = int((retry_at - now).total_seconds())
    if rem <= 0:
        return {'active': False, 'retry_after_seconds': 0, 'retry_at_vn': None, 'cooldown_scope': cd_scope}
    vn_tz = timezone(timedelta(hours=7))
    return {
        'active': True,
        'retry_after_seconds': rem,
        'retry_at_vn': retry_at.astimezone(vn_tz).strftime('%H:%M:%S %d/%m/%Y'),
        'cooldown_scope': cd_scope,
    }


def inspect_plan(lab, plan, *, now=None):
    import analysis_service as service
    import analysis_policy as policy
    # check() reconciles on an in-memory database; the persistent archive is read-only.
    status = policy.check(lab)
    config = policy.load_policy(lab)
    with closing(service.open_archive(lab, readonly=True)) as con:
        con.execute('PRAGMA query_only=ON')
        con.execute('BEGIN')
        actual = policy.assess(con, plan, config, allow_paid=False, now=now)
        simulated = None
        run_id = None
        if actual['state'] == 'reused':
            row = con.execute("SELECT run_id FROM analysis_runs WHERE source_name=? AND validation='PASSED' AND recheck='PASSED'", (actual['source_name'],)).fetchone()
            if row is None:
                raise ValueError('Reusable result missing')
            run_id = row[0]
        elif actual['state'] == 'paid_disabled':
            # Pure admission simulation, never modify the file or call execute().
            hypothetical = policy.validate_policy({**config, 'paid_calls_enabled': True})
            simulated = policy.assess(con, plan, hypothetical, allow_paid=True, now=now)
        cd = cooldown_details(con, plan, config, now=now)
        sf = (plan.context.get('scope_filter') or {}) if plan.mode == 'system' else {}
        return {'plan': service.describe(plan), 'actual': actual['state'],
                'previous_state': actual.get('previous_state') or (simulated.get('previous_state') if simulated else None),
                'run_id': run_id,
                'simulation': None if simulated is None else simulated['state'],
                'projected_soft_warning': bool(simulated and simulated.get('projected_soft_warning')),
                'known_cost': status['known_peak_estimate_nusd'],
                'hard_limit': status['hard_limit_nusd'],
                'estimate_complete': status['estimate_complete'],
                'reservation': policy.reserve_amount(plan, config),
                'policy_enabled': config['paid_calls_enabled'],
                'prompt_bytes': plan.prompt_bytes,
                'max_prompt_bytes': config['max_prompt_bytes'],
                'cooldown_seconds': config['cooldown_seconds'],
                'cooldown_scope': cd['cooldown_scope'],
                'retry_after_seconds': cd['retry_after_seconds'],
                'retry_at_vn': cd['retry_at_vn'],
                'scope_host': '' if (sf.get('host') or 'all') == 'all' else str(sf.get('host') or ''),
                'window': str(sf.get('window') or '1h') if plan.mode == 'system' else None}


def prepare(lab, mode, event_id):
    import analysis_service as service
    eid = validate_selection(mode, event_id)
    plan = service.prepare_live(mode, incident_event_id=eid)
    return inspect_plan(lab, plan)


def prepare_with_plan(lab, mode, event_id):
    import analysis_service as service
    eid = validate_selection(mode, event_id)
    plan = service.prepare_live(mode, incident_event_id=eid, narrative=True)
    return inspect_plan(lab, plan), plan
