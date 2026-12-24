"""Check a new installation using read-only access to the local Zabbix API."""
import argparse
import sys
from pathlib import Path
lab = Path.home() / 'zabbix-ai-lab'
sys.path.insert(0, str(lab))
import analysis_service as svc
import analysis_policy as policy
import native_ai_bridge as bridge
from dashboard_ui import preview

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--all-hosts', action='store_true', help='Include each host in addition to the system totals')
parser.add_argument('--demo', dest='all_hosts', action='store_true', help=argparse.SUPPRESS)
parser.add_argument('--event', action='append', default=[], type=svc.event_id)
args = parser.parse_args()

if bridge.LAB != lab.resolve():
    raise SystemExit('Unexpected backend location')
warnings = set()
step = 'archive and policy'
try:
    state = policy.check(lab)
    if state['unresolved_reservations'] or state['unarchived_successes']:
        raise ValueError('Reconciliation required')
    step = 'Zabbix snapshot'
    snapshot = svc.collect_snapshot()
    hosts = ('', 'WEB-SRV', 'WIN-CLIENT', 'Zabbix server', 'pfSense Firewall') if args.all_hosts else ('',)
    cases = [('system', h, w, None) for h in hosts for w in ('1h', '6h', '24h')]
    cases.extend(('incident', '', '1h', eid) for eid in args.event)
    print('Paid mode', state['paid_calls_enabled'], 'timeout holds', state['timeout_holds'])
    for mode, host, window, eid in cases:
        step = f"{mode} {eid or host or 'all'} {window if not eid else ''}".strip()
        plan = svc.prepare_live(mode, snapshot=snapshot, narrative=True, scope_host=host,
                                window=window, incident_event_id=eid)
        info = preview.inspect_plan(lab, plan)
        if plan.event_id != eid or (not eid and (info['scope_host'], info['window']) != (host, window)):
            raise ValueError('Unexpected analysis scope')
        status = info['simulation'] or info['actual']
        if status not in ("admitted", "reused"):
            warnings.add(status)
        print(eid or host or 'all', window if not eid else '', plan.prompt_bytes, 'bytes',
              status, 'cooldown', info['retry_after_seconds'], 's')
        if plan.prompt_bytes > info['max_prompt_bytes']:
            raise ValueError('Oversized prompt')
except Exception as e:
    raise SystemExit(f"Check failed at {step} ({type(e).__name__}). See docs/CONFIGURATION.md") from None
if warnings:
    print("Paid analysis may be unavailable:", ", ".join(sorted(warnings)))
if not state["paid_calls_enabled"]:
    print("Read-only mode. Admission results are simulations only.")
print('Read-only check OK. No AI call.')
