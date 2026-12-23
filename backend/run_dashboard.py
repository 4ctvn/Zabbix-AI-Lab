"""Manual loopback-only dashboard. New paid calls require explicit local approval."""
import argparse
import json
import os
from pathlib import Path
import tempfile


def set_paid(lab, enabled, *, require_disabled=False):
    import analysis_policy as policy
    with policy.dispatch_lock(lab) as locked:
        if not locked:
            raise RuntimeError('Analysis is busy; do not change policy while a request is running')
        current = policy.load_policy(lab)
        if require_disabled and current['paid_calls_enabled']:
            raise RuntimeError('Paid calls are already enabled; use --disable-paid first')
        if current['paid_calls_enabled'] == enabled:
            return
        current['paid_calls_enabled'] = enabled
        policy.validate_policy(current)
        path = lab / 'data' / policy.POLICY_FILE
        fd, tmp = tempfile.mkstemp(prefix='.dashboard-paid-', dir=path.parent)
        try:
            with os.fdopen(fd,'w',encoding='utf-8') as f:
                json.dump(current,f,ensure_ascii=False,indent=2)
                f.write('\n'); f.flush(); os.fsync(f.fileno())
            os.replace(tmp,path)
            parent = os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try: os.fsync(parent)
            finally: os.close(parent)
        finally:
            Path(tmp).unlink(missing_ok=True)
        assert policy.load_policy(lab)['paid_calls_enabled'] == enabled


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lab',type=Path,default=Path(__file__).resolve().parent)
    p.add_argument('--port',type=int,default=8765)
    group=p.add_mutually_exclusive_group()
    group.add_argument('--preview',action='store_true',help='Preparation only; never dispatch AI')
    group.add_argument('--dispatch',action='store_true',help='Operator interface with policy-guarded confirmation')
    group.add_argument('--disable-paid',action='store_true',help='Reset the local paid-call switch without serving')
    p.add_argument('--paid-session',action='store_true',help='Explicitly enable paid calls for this operator session; reset on normal shutdown')
    args=p.parse_args(); lab=args.lab.resolve()
    if not 1024<=args.port<=65535: p.error('Invalid port')
    if args.paid_session and not args.dispatch: p.error('--paid-session requires --dispatch')
    if args.disable_paid:
        set_paid(lab,False); print('PAID CALLS DISABLED - NO LLM API CALLS'); return
    from dashboard_ui import create_app
    from waitress import serve
    if args.dispatch:
        import analysis_policy as policy
        if policy.load_policy(lab)['paid_calls_enabled']:
            p.error('Paid switch is already enabled. Run --disable-paid before starting a new session.')
    app=create_app(lab,preview_enabled=args.preview,dispatch_enabled=args.dispatch)
    if args.paid_session:
        # Check consistency before changing only the explicit local approval switch.
        status=policy.check(lab)
        if status['unresolved_reservations'] or status['unarchived_successes'] or not status['estimate_complete']:
            p.error('Reconcile archive/audit before enabling paid calls')
        set_paid(lab,True,require_disabled=True)
    try:
        mode='operator; paid calls require confirmation and policy approval' if args.paid_session else 'operator; paid calls disabled' if args.dispatch else 'preview only; no AI dispatch' if args.preview else 'read-only'
        print(f'AI Dashboard: http://127.0.0.1:{args.port}/ ({mode})',flush=True)
        serve(app,host='127.0.0.1',port=args.port,threads=4,channel_timeout=180 if args.dispatch else 30,
              max_request_body_size=16384,clear_untrusted_proxy_headers=True)
    finally:
        if args.paid_session:
            try:
                set_paid(lab,False)
                print('PAID CALLS DISABLED',flush=True)
            except Exception:
                print('STOP: verify policy switch using run_dashboard.py --disable-paid after the active request finishes',flush=True)
                raise

if __name__=='__main__': main()
