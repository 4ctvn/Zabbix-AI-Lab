"""Native Zabbix frontend bridge; AF_UNIX only, explicit opt-in paid session."""
import argparse
import json
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import socketserver
import stat
import struct
import threading
import time
import sys

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
from ai_analysis import CURRENT_LIVE_VERSIONS, fresh_valid_metric
from analysis_evidence import published_review, report_proof, visible
from analysis_context import recent_incidents, timestamp
from zabbix_semantics import label, SEVERITY
import analysis_service as service
import analysis_policy as policy
from dashboard_ui import repository as repo, preview
from dashboard_ui.dispatch import PendingPlans
from run_dashboard import set_paid

SOCKET = Path('/run/zabbix-ai-native/bridge.sock')
MODES = {'system', 'incident', 'trend'}
MAX_REQUEST = 8192
MAX_RESPONSE = 4_000_000


def trend_rows(pairs, facts):
    """Display checked pairs with exact stored values and an explicit status."""
    warnings = {}
    for host in (facts or {}).get('hosts', []):
        for item in host['evidence']:
            check = item.get('checks', {})
            if check.get('state') in ('early_warning_signal', 'finite_threshold_estimate'):
                warnings.setdefault(check['source_forecast_ref'], []).append({
                    'ref': item['ref'],
                    'state': check['state'], 'seconds': item.get('value'),
                    'threshold': check['threshold_percent'],
                })
    rows = []
    for pair in pairs:
        actual, forecast = pair['actual'], pair['forecast']
        check = pair.get('checks', {})
        units = actual.get('units', '')
        same_unit = units == forecast.get('units', '')
        actual_ok = (check.get('actual_sample_verified') and fresh_valid_metric(actual)
                     and actual['value'] >= 0 and (units != '%' or actual['value'] <= 100))
        ready = bool(check.get('prediction_eligible') and actual_ok and same_unit)
        model_status = check.get('model_window', {}).get('status')
        if not check:
            status = 'legacy'
        elif not same_unit:
            status = 'units'
        elif ready:
            status = 'ready'
        elif forecast.get('quality') == 'invalid_forecast' or actual.get('quality') == 'invalid':
            status = 'range'
        elif any(isinstance(row.get('sample_age_seconds'), (int, float))
                 and row['sample_age_seconds'] > 600 for row in (actual, forecast)):
            status = 'stale'
        elif not actual_ok or not check.get('forecast_sample_verified'):
            status = 'missing'
        elif model_status != 'adequate_by_local_policy':
            status = 'window'
        else:
            status = 'missing'
        rows.append({
            'ref': pair['ref'], 'host': pair['host'], 'metric': actual.get('name') or forecast.get('name'),
            'metric_key': actual.get('key') or actual.get('name') or pair['ref'],
            'units': units, 'actual': actual['value'] if actual_ok else None,
            'forecast': forecast['value'] if ready else None, 'state': status,
            'horizon': pair.get('forecast_horizon'),
            'actual_at': repo.fmt_time(check.get('actual_sample_at')),
            'target_at': repo.fmt_time(check.get('forecast_target_at')) if ready else None,
            'warnings': warnings.get(pair['ref'], []), 'backtest': check.get('backtest', {}),
        })
    return rows


def event_choices():
    return [{
        'event_id': service.event_id(row['eventid']),
        'name': row['name'],
        'hosts': [host['name'] for host in row.get('hosts', [])],
        'at': repo.fmt_time(timestamp(row['clock'])),
        'severity': label(row.get('severity'), SEVERITY),
    } for row in recent_incidents()]


def _is_pos_id(v):
    return isinstance(v, (int, str)) and bool(re.fullmatch(r'[1-9][0-9]*', str(v)))


def _build_evidence_lookup(evidence):
    """Build compact E001 -> human-readable popover map with verified clickable Zabbix 7.0 URLs."""
    host_id_by_name = {}
    primary_event_url = ''
    for item in evidence or []:
        if item.get('kind') == 'host' and item.get('host') and _is_pos_id(item.get('hostid')):
            host_id_by_name[item['host']] = str(item['hostid'])
        for h in item.get('hosts') or []:
            if isinstance(h, dict) and _is_pos_id(h.get('hostid')):
                if h.get('name'):
                    host_id_by_name.setdefault(h['name'], str(h['hostid']))
                if h.get('host'):
                    host_id_by_name.setdefault(h['host'], str(h['hostid']))
        if item.get('kind') == 'event' and _is_pos_id(item.get('eventid')) and _is_pos_id(item.get('objectid')):
            primary_event_url = f"tr_events.php?triggerid={item['objectid']}&eventid={item['eventid']}"

    out = {}
    for item in evidence or []:
        ref = item.get('ref')
        if not ref:
            continue
        kind = item.get('kind', '')
        host = item.get('host') or ''
        host_id = str(item['hostid']) if _is_pos_id(item.get('hostid')) else ''
        if not host and isinstance(item.get('hosts'), list) and item['hosts']:
            h0 = item['hosts'][0]
            if isinstance(h0, dict):
                host = h0.get('name') or h0.get('host') or ''
                if not host_id and _is_pos_id(h0.get('hostid')):
                    host_id = str(h0['hostid'])
            else:
                host = str(h0)
        if not host_id and host in host_id_by_name:
            host_id = host_id_by_name[host]

        label_txt = repo.evidence_label(item)
        detail = ''
        links = []

        if kind == 'metric':
            val = item.get('value')
            unit = item.get('units') or ''
            detail = f"Giá trị: {repo.fmt_num(val)} {unit}".strip() + f" · Chất lượng: {item.get('quality', '')}"
            if _is_pos_id(item.get('itemid')):
                iid = str(item['itemid'])
                is_num = item.get('quality') == 'valid' or isinstance(val, (int, float))
                if is_num:
                    links.append({'label': f'Biểu đồ Zabbix (Item #{iid})', 'url': f'history.php?action=showgraph&itemids[]={iid}'})
                links.append({'label': 'Bảng mẫu gốc', 'url': f'history.php?action=showvalues&itemids[]={iid}'})
        elif kind == 'evidence' and isinstance(item.get('metric'), dict):
            m = item['metric']
            b = item.get('before_event') or {}
            a = item.get('from_event') or {}
            unit = m.get('units') or ''
            detail = f"Trước sự kiện: {repo.fmt_num(b.get('last'))} {unit} · Trong sự kiện (max): {repo.fmt_num(a.get('max'))} {unit} ({a.get('samples', 0)} mẫu)"
            if _is_pos_id(m.get('itemid')):
                iid = str(m['itemid'])
                links.append({'label': f'Biểu đồ chỉ số #{iid}', 'url': f'history.php?action=showgraph&itemids[]={iid}'})
                links.append({'label': 'Bảng mẫu gốc', 'url': f'history.php?action=showvalues&itemids[]={iid}'})
        elif kind == 'recovery_evidence':
            st = item.get('statistics') or {}
            detail = f"Mẫu hậu kiểm: {st.get('samples', 0)} mẫu · Cuối: {repo.fmt_num(st.get('last'))}"
            if _is_pos_id(item.get('itemid')):
                iid = str(item['itemid'])
                links.append({'label': f'Biểu đồ hậu kiểm #{iid}', 'url': f'history.php?action=showgraph&itemids[]={iid}'})
                links.append({'label': 'Bảng mẫu gốc', 'url': f'history.php?action=showvalues&itemids[]={iid}'})
        elif kind == 'forecast':
            act = item.get('actual') or {}
            fc = item.get('forecast') or {}
            unit = act.get('units') or fc.get('units') or ''
            detail = (
                f"Thực tế: {repo.fmt_num(act.get('value'))} {unit} · "
                f"Dự báo ({item.get('forecast_horizon') or '—'}): {repo.fmt_num(fc.get('value'))} {unit}"
            ).strip()
            if _is_pos_id(act.get('itemid')):
                links.append({'label': f"Biểu đồ thực tế (#{act['itemid']})", 'url': f"history.php?action=showgraph&itemids[]={act['itemid']}"})
            if _is_pos_id(fc.get('itemid')):
                links.append({'label': f"Biểu đồ dự báo (#{fc['itemid']})", 'url': f"history.php?action=showgraph&itemids[]={fc['itemid']}"})
        elif kind == 'early_warning':
            detail = f"Giá trị cảnh báo sớm: {repo.fmt_num(item.get('value'))} {item.get('units') or ''}".strip()
            if _is_pos_id(item.get('itemid')):
                iid = str(item['itemid'])
                links.append({'label': f'Lịch sử cảnh báo sớm (#{iid})', 'url': f'history.php?action=showvalues&itemids[]={iid}'})
        elif kind == 'defense_response':
            acts = item.get('actions') or []
            detail = f"Nhật ký phản ứng 3 cấp độ: {len(acts)} thao tác liên quan"
            if primary_event_url:
                links.append({'label': 'Chi tiết sự kiện trên Zabbix', 'url': primary_event_url})
        elif kind == 'event':
            detail = f"Event #{item.get('eventid')} · Mức độ: {item.get('severity_label') or item.get('severity')}"
            if _is_pos_id(item.get('eventid')) and _is_pos_id(item.get('objectid')):
                links.append({'label': f"Chi tiết sự kiện #{item['eventid']}", 'url': f"tr_events.php?triggerid={item['objectid']}&eventid={item['eventid']}"})
        elif kind == 'host':
            detail = f"Tổng mục đo: {item.get('total_items', 0)} · Trạng thái: {item.get('status_label') or item.get('status', '')}"
            if host_id:
                links.append({'label': 'Latest data trên Zabbix', 'url': f'zabbix.php?action=latest.view&filter_set=1&hostids[]={host_id}'})
                links.append({'label': 'Lịch sử Problems', 'url': f'zabbix.php?action=problem.view&filter_set=1&hostids[]={host_id}&show=2'})
        elif kind == 'service_summary':
            detail = f"Nhóm {item.get('count', 0)} dịch vụ đang chạy ổn định tại lần lấy mẫu gần nhất"
            if host_id:
                links.append({'label': 'Xem dịch vụ trên Latest data', 'url': f'zabbix.php?action=latest.view&filter_set=1&hostids[]={host_id}'})
        elif kind == 'recent_event_group':
            occs = item.get('occurrences') or []
            detail = f"Nhóm {item.get('count', len(occs))} lần xảy ra cùng sự kiện: {item.get('name', '')}"
            first_occ = occs[0] if occs and isinstance(occs[0], dict) else {}
            if _is_pos_id(first_occ.get('eventid')) and _is_pos_id(item.get('objectid') or first_occ.get('objectid')):
                tid = item.get('objectid') or first_occ.get('objectid')
                links.append({'label': f"Xem sự kiện mẫu #{first_occ['eventid']}", 'url': f"tr_events.php?triggerid={tid}&eventid={first_occ['eventid']}"})
        elif kind in ('active_problems', 'recent_events', 'unmonitored_problems', 'unverified_problems'):
            detail = f"Event #{item.get('eventid', '')} · {item.get('name', '')}"
            if _is_pos_id(item.get('eventid')) and _is_pos_id(item.get('objectid')):
                links.append({'label': f"Chi tiết sự kiện #{item['eventid']}", 'url': f"tr_events.php?triggerid={item['objectid']}&eventid={item['eventid']}"})
        elif kind == 'trigger':
            detail = f"Trigger #{item.get('triggerid', '')} · {item.get('description', '')}"
            if _is_pos_id(item.get('triggerid')):
                links.append({'label': f"Lịch sử Trigger #{item['triggerid']}", 'url': f"zabbix.php?action=problem.view&filter_set=1&triggerids[]={item['triggerid']}&show=2"})
        elif kind == 'system_summary':
            label_txt = 'Tổng hợp dữ liệu giám sát'
            detail = f"Tổng hợp {item.get('host_count', 0)} thiết bị · {item.get('selected_metric_count', 0)} chỉ số được chọn"
            links.append({'label': 'Mở Monitoring → Latest data', 'url': 'zabbix.php?action=latest.view'})

        if not links and host_id:
            links.append({'label': f'Latest data ({host})', 'url': f'zabbix.php?action=latest.view&filter_set=1&hostids[]={host_id}'})

        out[ref] = {
            'ref': ref,
            'kind': kind,
            'host': host,
            'label': str(label_txt)[:140],
            'detail': detail[:240],
            'zabbix_links': links[:3],
        }
    return out


def read_report(con, rid):
    r = repo.run_detail(con, rid)
    if r is None:
        return None
    keys = ('run_id', 'mode', 'event_id', 'prompt_version', 'analysis_scope',
            'validation', 'recheck', 'usable', 'display_mode', 'display_review',
            'summary_text', 'structured', 'findings', 'recommendations',
            'normalization_applied', 'validation_issues',
            'summary', 'incident', 'metadata', 'host_rows', 'scope_filter',
            'analyzed_at_iso', 'collected_at_iso', 'report_active_problems', 'incident_was_open_at_run',
            'prompt_tokens', 'completion_tokens', 'model',
            'response_time', 'total_tokens', 'validation_error', 'evidence', 'request_sha256')
    result = {k: r[k] for k in keys if k in r}
    result['review_checks'] = published_review(LAB, result.pop('request_sha256', None))
    result['analyzed_at'] = repo.fmt_time(r['analyzed_at'])
    result['collected_at'] = repo.fmt_time(r['collected_at'])
    result['evidence_lookup'] = _build_evidence_lookup(r.get('evidence'))
    rep_sf = r.get('scope_filter') or {}
    rep_scope_host = (rep_sf.get('host') or '').strip()
    if rep_scope_host == 'all':
        rep_scope_host = ''
    if r['mode'] == 'system' and isinstance(r['facts'], dict):
        hosts_all = r['facts'].get('hosts', [])
        events_all = r['facts'].get('events', [])
        if rep_scope_host:
            scoped_hosts = [h for h in hosts_all if h.get('host') == rep_scope_host]
            scoped_events = [e for e in events_all if rep_scope_host in (e.get('hosts') or [])]
            result['system_hosts'] = scoped_hosts
            result['system_events'] = scoped_events
            if 'host_rows' in result:
                result['host_rows'] = [h for h in result['host_rows'] if h.get('host') == rep_scope_host]
            # Collect refs cited by the report
            cited_refs = set()
            for grp in (r.get('findings') or [], r.get('recommendations') or []):
                for item in grp:
                    for cr in (item.get('refs') or []):
                        if isinstance(cr, str):
                            cited_refs.add(cr)
            # Recompute scoped metrics count for system_summary display (fixes E155 showing 4 hosts / 114 metrics under WEB-SRV!)
            scoped_metrics_cnt = 0
            for h in scoped_hosts:
                scoped_metrics_cnt += len(h.get('metrics') or [])
                svc = h.get('services') or {}
                scoped_metrics_cnt += (svc.get('counts') or {}).get('total_service_items', 0)
            # Filter BOTH evidence_lookup AND result['evidence'] sent to browser strictly to scope_host (full audit stays in SQLite & proof!)
            filtered_lookup = {}
            for k, v in result['evidence_lookup'].items():
                if v.get('kind') == 'system_summary':
                    v_copy = dict(v)
                    v_copy['host'] = rep_scope_host
                    v_copy['detail'] = f"Tổng hợp phạm vi {rep_scope_host} (1 thiết bị) · {scoped_metrics_cnt} chỉ số được chọn"
                    filtered_lookup[k] = v_copy
                elif (not v.get('host')) or v.get('host') == rep_scope_host or k in cited_refs:
                    filtered_lookup[k] = v
            result['evidence_lookup'] = filtered_lookup

            if isinstance(result.get('evidence'), list):
                scoped_ev_rows = []
                for ev_item in result['evidence']:
                    ref = ev_item.get('ref')
                    kind = ev_item.get('kind')
                    if kind == 'system_summary':
                        ss_copy = dict(ev_item)
                        ss_copy['host_count'] = len(scoped_hosts)
                        ss_copy['selected_metric_count'] = scoped_metrics_cnt
                        ss_copy['scope_host'] = rep_scope_host
                        scoped_ev_rows.append(ss_copy)
                        continue
                    ihost = ev_item.get('host') or ''
                    ihosts = [
                        (x.get('name') or x.get('host') or '') if isinstance(x, dict) else str(x)
                        for x in (ev_item.get('hosts') or [])
                    ]
                    if (ihost == rep_scope_host) or (rep_scope_host in ihosts) or (ref in cited_refs):
                        scoped_ev_rows.append(ev_item)
                result['evidence'] = scoped_ev_rows
            if isinstance(result.get('summary'), dict):
                ss_top = dict(result['summary'])
                ss_top['host_count'] = len(scoped_hosts)
                ss_top['selected_metric_count'] = scoped_metrics_cnt
                ss_top['scope_host'] = rep_scope_host
                result['summary'] = ss_top
        else:
            result['system_hosts'] = hosts_all
            result['system_events'] = events_all
    elif r['mode'] == 'trend':
        result['trend_rows'] = trend_rows(r['pairs'], r['facts'])
    elif r['mode'] == 'incident':
        result['timeline'] = {
            'opened': repo.fmt_time(r['metadata'].get('event_time')),
            'closed': repo.fmt_time(r['metadata']['recovery_time']) if r['metadata'].get('recovery_time') else None,
        }
    # Raw artifacts are fetched only through the separate proof request.
    return visible(result)


def view(mode='system', rid=None, *, allow_paid=False, load_events=False, show_proof=False, event_id='', scope_host='', window='1h'):
    if mode == 'trend':
        mode = 'system'
    effective_host = (scope_host or '').strip()
    if effective_host == 'all':
        effective_host = ''
    effective_window = (window or '1h').strip() or '1h'
    with repo.archive(LAB) as con:
        rows = repo.history(con, mode=mode)['rows']
        ov_latest = repo.overview(con)['latest']
        report = read_report(con, rid) if rid is not None else None
        missing_report = rid is not None and (report is None or report['mode'] != mode)
        if rid is not None and not missing_report and report:
            if mode == 'system':
                # Restore saved report's own scope_filter so UI dropdown/window/cards/charts sync cleanly!
                rep_sf = report.get('scope_filter') or {}
                if rep_sf:
                    rh = (rep_sf.get('host') or 'all').strip()
                    effective_host = '' if rh == 'all' else rh
                    rw = (rep_sf.get('window') or '').strip()
                    if rw in ('1h', '6h', '24h'):
                        effective_window = rw
            elif mode == 'incident' and not event_id and report.get('event_id'):
                event_id = str(report['event_id'])

        matched_latest = repo.find_latest_matching_run(
            con, mode, scope_host=effective_host, window=effective_window, event_id=event_id
        )
        # Strict same-scope matching: never link a different host/window/event as "latest valid for this scope"
        latest_valid_run_id = matched_latest['run_id'] if matched_latest else None
        if rid is None or missing_report:
            if mode == 'incident' and event_id:
                report = read_report(con, matched_latest['run_id']) if matched_latest else None
            elif mode == 'system':
                # Strictly match (effective_host, effective_window) — never show WEB-SRV report under Toàn hệ thống or WIN-CLIENT!
                report = read_report(con, matched_latest['run_id']) if matched_latest else None
            else:
                latest = ov_latest['incident'] or next(iter(rows), None)
                report = read_report(con, latest['run_id']) if latest else None
                if not event_id and report and report.get('event_id'):
                    event_id = str(report['event_id'])
        cost = repo.budget(con, LAB)
        details = report_proof(con, LAB, rid, mode) if show_proof and not missing_report else None
        for row in rows:
            row['analyzed_at'] = repo.fmt_time(row['analyzed_at'])
            row['headline'] = ''
            row['scope_label'] = ''
            row['scope_host'] = ''
            row['scope_window'] = '1h'
            row['display_mode'] = 'full' if (row.get('validation') == 'PASSED' and row.get('recheck') == 'PASSED') else 'blocked'
            if row['display_mode'] == 'full' or row.get('prompt_version') == '4.5':
                try:
                    d = repo.run_detail(con, row['run_id'])
                    if d:
                        dm = d.get('display_mode') or row['display_mode']
                        row['display_mode'] = dm
                        if dm in ('full', 'partial'):
                            # Headline ALWAYS comes from the safe filtered structured dict (never raw unfiltered AI)
                            st = d.get('structured') or {}
                            hl = (st.get('overall_assessment') or {}).get('headline') or (st.get('incident_assessment') or {}).get('nature') or d.get('summary_text') or ''
                            row['headline'] = str(hl).split('\n')[0][:115]
                        sf = d.get('scope_filter') or {}
                        if mode == 'system' and sf:
                            rh = (sf.get('host') or 'all').strip() or 'all'
                            rw = (sf.get('window') or '1h').strip() or '1h'
                            sh = 'Toàn hệ thống' if rh == 'all' else rh
                            row['scope_label'] = f"{sh} ({rw})"
                            row['scope_host'] = '' if rh == 'all' else rh
                            row['scope_window'] = rw
                except Exception:
                    pass

    live_bundle = None
    if not show_proof:
        try:
            import v3_summary
            if mode == 'system':
                live_bundle = v3_summary.build_live_system_bundle(scope_host=effective_host, window=effective_window)
            elif mode == 'incident' and event_id:
                live_bundle = v3_summary.build_live_incident_bundle(str(event_id))
        except Exception as exc:
            print('Live summary unavailable:', type(exc).__name__, exc, flush=True)

    freshness = {'is_stale': False, 'reasons': [], 'severity': 'none'}
    if not show_proof and report and report.get('usable') and live_bundle:
        try:
            from v4_analytics import evaluate_report_freshness
            freshness = evaluate_report_freshness(
                mode, report, live_bundle,
                scope_host=effective_host, window=effective_window,
                current_version=CURRENT_LIVE_VERSIONS.get(mode, '4.5'),
            )
        except Exception:
            pass

    report_matches_scope = False
    if report and report.get('usable'):
        if mode == 'system':
            rsf = report.get('scope_filter') or {}
            rh = (rsf.get('host') or 'all').strip() or 'all'
            rw = (rsf.get('window') or '1h').strip() or '1h'
            want_h = effective_host or 'all'
            report_matches_scope = (rh == want_h and rw == effective_window)
        elif mode == 'incident':
            report_matches_scope = bool(event_id and str(report.get('event_id') or '') == str(event_id))

    latest_valid_row = ov_latest.get(mode)
    latest_valid_analyzed_at = repo.fmt_time(latest_valid_row.get('analyzed_at')) if latest_valid_row else None
    viewing_old_run = bool(rid is not None and report and latest_valid_run_id and int(report['run_id']) != int(latest_valid_run_id))
    page = {
        'mode': mode, 'report': report, 'live': live_bundle,
        'report_freshness': freshness,
        'selected_event_id': str(event_id or ''),
        'effective_host': effective_host,
        'effective_window': effective_window,
        'report_matches_scope': report_matches_scope,
        'latest_valid_run_id': latest_valid_run_id,
        'latest_valid_analyzed_at': latest_valid_analyzed_at,
        'scope_matched_report': bool(matched_latest),
        'viewing_old_run': viewing_old_run,
        'history': rows, 'missing_report': missing_report,
        'budget': {'enabled': allow_paid and cost['paid_calls_enabled'],
                   'known': cost['known_peak_estimate_nusd'], 'hard': cost['hard_limit_nusd'],
                   'complete': cost['estimate_complete']},
    }
    if show_proof:
        page['proof'] = details
    if load_events or (mode == 'incident' and not show_proof):
        try:
            page['events'] = event_choices()
        except Exception as exc:
            print('Native event list unavailable:', type(exc).__name__, flush=True)
            page['events_unavailable'] = True
    return page


class Bridge:
    def __init__(self, allow_paid=False):
        self.allow_paid = allow_paid
        self.pending = PendingPlans()
        self.lock = threading.Lock()
        self.last_prepare = 0

    def handle(self, r):
        if not isinstance(r, dict): raise ValueError('Invalid request')
        op = r.get('op')
        mode = r.get('mode', 'system')
        if mode not in MODES: raise ValueError('Invalid mode')
        if op == 'view':
            if set(r) - {'op', 'mode', 'run_id', 'events', 'proof', 'event_id', 'host', 'window'}:
                raise ValueError('Invalid view')
            rid = r.get('run_id')
            if rid is not None and (type(rid) is not int or not 1 <= rid <= 2**63-1):
                raise ValueError('Invalid run')
            events = r.get('events', False)
            if type(events) is not bool or (events and mode != 'incident'):
                raise ValueError('Invalid event list request')
            proof = r.get('proof', False)
            if type(proof) is not bool or (proof and (rid is None or events)):
                raise ValueError('Invalid evidence request')
            options = {
                'allow_paid': self.allow_paid, 'load_events': events,
                'event_id': str(r.get('event_id') or ''),
                'scope_host': str(r.get('host') or ''),
                'window': str(r.get('window') or '1h'),
            }
            if proof:
                options['show_proof'] = True
            return view(mode, rid, **options)
        if op not in ('prepare','execute'): raise ValueError('Invalid operation')
        owner = r.get('session')
        if not isinstance(owner, str) or not re.fullmatch(r'[0-9a-f]{64}', owner): raise ValueError('Invalid session')
        if not self.lock.acquire(blocking=False): return {'state':'busy'}
        try:
            if op == 'prepare':
                if set(r) - {'op','mode','session','event_id','host','window'}: raise ValueError('Invalid prepare')
                eid = preview.validate_selection(mode, str(r.get('event_id') or ''))
                self.pending.discard(owner)
                if time.monotonic() - self.last_prepare < 5: return {'state':'cooldown_prepare'}
                try:
                    plan = service.prepare_live(mode, incident_event_id=eid, narrative=True, scope_host=str(r.get('host') or ''), window=str(r.get('window') or '1h'))
                    if plan.prompt_version != CURRENT_LIVE_VERSIONS[mode]: raise ValueError('Unexpected narrative version')
                    info = preview.inspect_plan(LAB, plan)
                    if info['actual'] == 'reused': return {'state':'reused','run_id': info['run_id'],'mode':mode}
                    if (info['actual'] == 'paid_disabled' and info['policy_enabled'] and self.allow_paid
                            and info['simulation'] == 'admitted'):
                        info['confirmation'] = self.pending.put(owner, plan)
                    info['session_paid'] = self.allow_paid
                    return {'state':'prepared','mode':mode,'info':info}
                finally:
                    self.last_prepare = time.monotonic()
            if set(r) - {'op','mode','session','confirmation','approve','host','window','event_id'} or not {'op','mode','session','confirmation','approve'}.issubset(set(r)) or r['approve'] is not True:
                raise ValueError('Explicit approval required')
            if not self.allow_paid: return {'state':'paid_disabled'}
            plan = self.pending.take(owner,r['confirmation'])
            if plan is None or plan.mode != mode: return {'state':'expired'}
            # Verify optional scope fields match the prepared plan so switching host/window/event never dispatches the wrong scope
            if mode == 'system':
                plan_sf = (plan.context.get('scope_filter') or {})
                plan_host = '' if (plan_sf.get('host') or 'all') == 'all' else str(plan_sf.get('host') or '')
                plan_win = str(plan_sf.get('window') or '1h')
                if 'host' in r:
                    req_host = '' if str(r.get('host') or '').strip() in ('', 'all') else str(r.get('host')).strip()
                    if req_host != plan_host:
                        return {'state': 'scope_mismatch', 'mode': mode}
                if 'window' in r and str(r.get('window') or '1h').strip() != plan_win:
                    return {'state': 'scope_mismatch', 'mode': mode}
            elif mode == 'incident' and 'event_id' in r:
                req_eid = str(r.get('event_id') or '').strip()
                if req_eid and req_eid != str(plan.event_id or ''):
                    return {'state': 'scope_mismatch', 'mode': mode}
            result = policy.execute(plan, LAB, allow_paid=True)
            state = result['state']
            if state in ('completed','reused','failed_validation'):
                with repo.archive(LAB) as con:
                    row = con.execute('SELECT run_id FROM analysis_runs WHERE source_name=?',(result['source_name'],)).fetchone()
                if row is None: return {'state':'needs_review'}
                return {'state':state,'mode':mode,'run_id':row[0]}
            extra_info = {}
            if state == 'duplicate_blocked' and result.get('previous_state'):
                extra_info['previous_state'] = result['previous_state']
            elif state == 'cooldown':
                try:
                    cfg = policy.load_policy(LAB)
                    with repo.archive(LAB) as con:
                        extra_info.update(preview.cooldown_details(con, plan, cfg))
                except Exception:
                    pass
            elif state == 'policy_limit':
                try:
                    cfg = policy.load_policy(LAB)
                    extra_info['prompt_bytes'] = plan.prompt_bytes
                    extra_info['max_prompt_bytes'] = cfg['max_prompt_bytes']
                except Exception:
                    pass
            return {'state':state,'mode':mode,**({'info': extra_info} if extra_info else {})}
        finally:
            self.lock.release()


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        # The only accepted peer is the actual local web service uid.
        try:
            pid, uid, gid = struct.unpack('3i',self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
            if uid != self.server.web_uid: return
            self.request.settimeout(5)
            raw = self.rfile.readline(MAX_REQUEST + 1)
            if len(raw) > MAX_REQUEST or not raw.endswith(b'\n'): return
            r = json.loads(raw)
            reply = self.server.bridge.handle(r)
            payload = json.dumps(reply,ensure_ascii=False,allow_nan=False).encode('utf-8') + b'\n'
            if len(payload) > MAX_RESPONSE: raise ValueError('Response too large')
        except Exception as exc:
            print('Native bridge request failed:',type(exc).__name__,flush=True)
            payload = b'{"state":"error"}\n'
        try:
            self.request.settimeout(15)
            self.wfile.write(payload)
        except OSError:
            print('Client disconnected; inspect archive before retrying.',flush=True)


class Server(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
    daemon_threads = False
    block_on_close = True
    request_queue_size = 8


def check_readonly():
    if policy.load_policy(LAB)['paid_calls_enabled']:
        raise RuntimeError('Disable paid calls before starting NativeAI')
    with repo.archive(LAB) as con:
        repo.overview(con)
        repo.budget(con, LAB)


def check():
    check_readonly()
    with repo.archive(LAB) as con:
        validated = repo.overview(con)['latest']
    for mode in MODES:
        page = view(mode)
        r = page['report']
        if mode == 'trend' and r and not r['usable']:
            if r['findings'] or r['recommendations']:
                raise ValueError('Rejected trend exposed narrative')
            print('Trend default:', '#'+str(r['run_id']), 'REJECTED')
            previous = validated[mode]
            r = view(mode, previous['run_id'])['report'] if previous else None
        if r is None or not r['usable']: raise ValueError('Expected validated archive report: '+mode)
        print('Archive:', mode, '#'+str(r['run_id']), 'STRUCTURE VERIFIED')
    status = policy.check(LAB)
    if not status['estimate_complete'] or status['unresolved_reservations'] or status['unarchived_successes']:
        raise RuntimeError('Archive/audit needs reconciliation')
    print('Archive and policy ready - NO LLM API CALLS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    parser.add_argument('--paid-session',action='store_true')
    args = parser.parse_args()
    if args.check:
        check()
    elif args.paid_session:
        pass
    else:
        check_readonly()
    if args.check:
        return
    parent = SOCKET.parent
    web = pwd.getpwnam('www-data')
    st = parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_gid!=web.pw_gid or st.st_mode & 0o027:
        raise RuntimeError('Unexpected runtime directory permissions')
    if SOCKET.exists():
        raise RuntimeError('Socket already exists; do not start a second bridge')
    previous_umask = os.umask(0o077)
    srv = None
    enabled = False
    try:
        srv = Server(str(SOCKET), Handler)
        srv.bridge = Bridge(args.paid_session)
        srv.web_uid = web.pw_uid
        os.chmod(SOCKET,0o660)
        if SOCKET.stat().st_gid != web.pw_gid: raise RuntimeError('Socket group mismatch')
        if args.paid_session:
            if not policy.load_policy(LAB)['paid_calls_enabled']:
                set_paid(LAB,True,require_disabled=True)
            enabled=True
        print('Native AI bridge ready; paid session:',args.paid_session,flush=True)
        def stop(sig, frame):
            # Wait for an active request to finish before disabling policy.
            threading.Thread(target=srv.shutdown,daemon=True).start()
        signal.signal(signal.SIGTERM,stop)
        signal.signal(signal.SIGINT,stop)
        srv.serve_forever()
    finally:
        if srv is not None:
            srv.server_close()
            SOCKET.unlink(missing_ok=True)
        if enabled: set_paid(LAB,False)
        os.umask(previous_umask)
        print('Native bridge stopped; paid switch reset if enabled.',flush=True)

if __name__ == '__main__': main()
