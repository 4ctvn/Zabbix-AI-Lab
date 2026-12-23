"""Explicit, read-only provenance for one report. Large artifacts stay private."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from ai_analysis import build_prompts, parse_time
from analysis_store import canonical, strict_json

EVIDENCE_LIMIT = 160_000
PRIVATE_FIELDS = {
    'authorization', 'api_key', 'password', 'passwd', 'token', 'access_token',
    'refresh_token', 'client_secret', 'private_key', 'secret', 'cookie', 'set_cookie',
}
SECRET_TEXT = re.compile(
    r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)'
    r'|(?i:\bBearer\s+)[A-Za-z0-9_.~+/-]+'
    r'|\bsk-[A-Za-z0-9_-]{16,}'
    r'|(?i:(?:api[-_ ]?key|access[-_ ]?token|password|client[-_ ]?secret)\s*[:=]\s*)'
    r'(?:["\x27][^"\x27]*["\x27]|[^\s,;]+)'
)


def visible(value):
    if isinstance(value, dict):
        return {key: ('[Đã che]' if key.lower().replace('-', '_') in PRIVATE_FIELDS else visible(item))
                for key, item in value.items()}
    if isinstance(value, list):
        return [visible(item) for item in value]
    if isinstance(value, str):
        # Adapter content and user prompts can contain serialized JSON within JSON.
        if value.lstrip().startswith(('{', '[')):
            try:
                decoded = strict_json(value)
            except (ValueError, RecursionError):
                pass
            else:
                cleaned = visible(decoded)
                if cleaned != decoded:
                    return json.dumps(cleaned, ensure_ascii=False)
        return SECRET_TEXT.sub('[Đã che]', value)
    return value


def fingerprint(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def private_document(lab, request_sha, filename):
    if not fingerprint(request_sha):
        return None
    root = Path(lab) / 'data' / 'report-evidence'
    directory = root / request_sha
    path = directory / filename
    try:
        for parent in (root, directory):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                return None
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size > EVIDENCE_LIMIT):
            return None
        return strict_json(path.read_bytes())
    except (OSError, ValueError, UnicodeError):
        return None


def published_review(lab, request_sha):
    note = private_document(lab, request_sha, 'review.json')
    if not isinstance(note, dict) or note.get('request_sha256') != request_sha:
        return []
    checks = note.get('checks')
    if not isinstance(checks, list):
        return []
    return [visible(item) for item in checks if isinstance(item, str) and len(item) <= 500][:4]


def messages_for_record(record):
    """Only label prompts reconstructed from a verifiable stored fingerprint."""
    request_sha = record.get('request_sha256')
    if not fingerprint(request_sha) or not isinstance(record.get('settings'), dict):
        return None
    context = record['context']
    try:
        system, user = build_prompts(
            context,
            archived=record.get('analysis_scope') == 'archived_snapshot',
            now=parse_time(context['metadata'].get('collected_at'))
                if context['metadata'].get('mode') != 'incident' else None,
        )
        digest = hashlib.sha256(canonical({
            'provider': record['response'].get('provider'), 'settings': record['settings'],
            'system_prompt': system, 'user_prompt': user,
        }).encode()).hexdigest()
    except (KeyError, TypeError, ValueError):
        return None
    if digest != request_sha:
        return None
    return [{'role': 'system', 'content': system}, {'role': 'user', 'content': user}]


def _captured_request(lab, request_sha, messages, settings):
    body = private_document(lab, request_sha, 'request.json')
    if not isinstance(body, dict) or messages is None:
        return None
    effort = settings.get('effort')
    expected = {'messages': messages, 'model': settings.get('model'), 'max_tokens': settings.get('max_tokens'),
                'stream': False, 'response_format': {'type': 'json_object'},
                'thinking': {'type':'disabled' if effort == 'none' else 'enabled'}}
    if effort != 'none':
        expected['reasoning_effort'] = effort
    return body if body == expected else None


def _captured_response(lab, request_sha, response):
    body = private_document(lab, request_sha, 'response.json')
    if (not isinstance(body, dict) or not response.get('request_id')
            or body.get('id') != response['request_id'] or body.get('model') != response.get('model')):
        return None
    try:
        decoded = strict_json(body['choices'][0]['message']['content'])
    except (KeyError, IndexError, TypeError, ValueError):
        return None
    return body if decoded == response.get('result') else None


def _display_json(value):
    if value is None:
        return None
    rendered = json.dumps(visible(value), ensure_ascii=False, allow_nan=False, indent=2)
    return rendered if len(rendered.encode()) <= EVIDENCE_LIMIT else None


def source_index(rows):
    """A short, navigable index of identifiers actually saved in the source rows."""
    entries = []
    for row in rows:
        ref = row["ref"]
        if not isinstance(ref, str) or not re.fullmatch(r"E[0-9]{3,}", ref):
            continue
        actual, metric = row.get("actual") or {}, row.get("metric") or {}
        hosts = row.get("hosts") or []
        grouped = row.get("kind") == "recent_event_group"
        occurrences = row.get("occurrences", []) if grouped else [row]
        event_ids = [event.get(key) for event in occurrences if isinstance(event, dict)
                     for key in ("eventid", "r_eventid")]
        identifiers = {}
        for label, values in (
            ("host_ids", [row.get("hostid"), *(host.get("hostid") for host in hosts if isinstance(host, dict))]),
            ("item_ids", [row.get("itemid"), actual.get("itemid"), metric.get("itemid"),
                          (row.get("forecast") or {}).get("itemid")]),
            ("event_ids", event_ids),
            ("trigger_ids", [row.get("triggerid"), row.get("objectid") if grouped or "eventid" in row else None]),
        ):
            identifiers[label] = list(dict.fromkeys(str(value) for value in values
                                                    if value is not None and re.fullmatch("[1-9][0-9]*", str(value))))
        if row.get("kind") == "forecast":
            for role in ("actual", "forecast"):
                item_id = str((row.get(role) or {}).get("itemid"))
                if item_id in identifiers["item_ids"]:
                    identifiers[role + "_item_id"] = item_id
        title = row.get("name") or row.get("description") or actual.get("name") or metric.get("name") or row.get("host")
        host_name = row.get("host") or (hosts[0].get("name") or hosts[0].get("host") if hosts and isinstance(hosts[0], dict) else "")
        entries.append({"ref": ref, "kind": row.get("kind") or "", "host": visible(host_name) if isinstance(host_name, str) else "",
                        "label": visible(title) if isinstance(title, str) else row.get("kind"),
                        **identifiers})
    return entries


def ordered_source(lab, name, sha, record):
    """Restore original prompt key order only from the same archived result."""
    if not isinstance(name, str) or not re.fullmatch(
            r'analysis-(incident|trend|system)-service-[a-f0-9]{64}\.json', name):
        return record
    path = Path(lab) / name
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4_000_000:
            return record
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() == sha:
            original = strict_json(raw)
            if original == record:
                return original
    except (OSError, ValueError, RecursionError):
        pass
    return record


def report_proof(con, lab, run_id, mode):
    row = con.execute(
        """SELECT r.record_json,r.source_name,r.source_sha256,a.started_json,a.terminal_json,q.policy_json
           FROM analysis_runs AS r
           JOIN api_attempts AS a ON r.attempt_id=a.attempt_id
           LEFT JOIN analysis_requests AS q ON r.attempt_id=q.attempt_id
           WHERE r.run_id=? AND r.mode=?""", (run_id, mode)
    ).fetchone()
    if row is None:
        return None
    record = strict_json(row['record_json'])
    request_sha = record.get('request_sha256')
    response = record['response']
    messages = messages_for_record(ordered_source(lab, row['source_name'], row['source_sha256'], record))
    sent = _captured_request(lab, request_sha, messages, record.get('settings') or {})
    received = _captured_response(lab, request_sha, response)
    estimate_nusd = None
    usage = response.get('usage') or {}
    if row['policy_json']:
        rates = strict_json(row['policy_json'])
        inp, out = usage.get('prompt_tokens'), usage.get('completion_tokens')
        hit, miss = usage.get('prompt_cache_hit_tokens'), usage.get('prompt_cache_miss_tokens')
        if type(inp) is int and type(out) is int and response.get('model') == rates.get('model'):
            if type(hit) is not int or type(miss) is not int or hit + miss != inp:
                hit, miss = 0, inp
            estimate_nusd = (hit * rates['peak_hit_nusd_per_token'] +
                             miss * rates['peak_miss_nusd_per_token'] +
                             out * rates['peak_output_nusd_per_token'])
    return {
        'request_sha256': request_sha if fingerprint(request_sha) else None,
        'model': visible(response.get('model')),
        'usage': visible(usage),
        'estimate_nusd': estimate_nusd,
        'sources': source_index(list(record['context']['evidence']) + list(record['context'].get('trend_evidence') or [])),
        'source': 'captured' if sent is not None else ('verified_replay' if messages is not None else 'unavailable'),
        'response_source': 'http_body' if received is not None else 'parsed_archive',
        'sections': {
            'context': _display_json(record['context']),
            'facts': _display_json(record.get('local_facts')),
            'request': _display_json(sent if sent is not None else messages),
            'response': _display_json(received if received is not None else response),
            'audit': _display_json({key: strict_json(row[key]) for key in ('started_json', 'terminal_json') if row[key]}),
        },
    }
