"""Local SQLite archive and Gateway audit reconciliation. No external API calls."""
import argparse
from contextlib import closing
from datetime import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from uuid import UUID

SCHEMA_VERSION = 1
DB_RELATIVE = Path('data/analysis.sqlite3')
STATUSES = {'started', 'success', 'error', 'unknown_error'}
TERMINAL_FIELDS = ('model', 'request_id', 'reasoning_effort', 'http_status',
                   'finish_reason', 'response_time_seconds', 'usage', 'usage_state')
SCHEMA = """
CREATE TABLE api_attempts (
    attempt_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL CHECK(status IN ('started','success','error','unknown_error')),
    request_id TEXT,
    model TEXT,
    prompt_tokens INTEGER CHECK(prompt_tokens >= 0),
    completion_tokens INTEGER CHECK(completion_tokens >= 0),
    total_tokens INTEGER CHECK(total_tokens >= 0),
    cache_hit_tokens INTEGER CHECK(cache_hit_tokens >= 0),
    cache_miss_tokens INTEGER CHECK(cache_miss_tokens >= 0),
    usage_state TEXT NOT NULL,
    started_json TEXT NOT NULL,
    terminal_json TEXT,
    UNIQUE(provider, request_id)
);
CREATE TABLE analysis_runs (
    run_id INTEGER PRIMARY KEY,
    attempt_id TEXT NOT NULL UNIQUE REFERENCES api_attempts(attempt_id),
    source_name TEXT NOT NULL UNIQUE,
    source_sha256 TEXT NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('incident','system','trend')),
    event_id TEXT,
    collected_at TEXT,
    analyzed_at TEXT NOT NULL,
    prompt_version TEXT,
    analysis_scope TEXT,
    validation TEXT NOT NULL,
    recheck TEXT NOT NULL,
    record_json TEXT NOT NULL,
    CHECK(validation IN ('PASSED','FAILED')),
    CHECK(recheck IN ('PASSED','FAILED'))
);
CREATE INDEX runs_mode_time ON analysis_runs(mode, analyzed_at);
CREATE INDEX runs_event ON analysis_runs(event_id, analyzed_at);
"""


def canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def strict_json(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('Duplicate JSON field')
            result[key] = value
        return result
    data = json.loads(text, object_pairs_hook=pairs)
    canonical(data)
    return data


def timestamp(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError('Timestamp lacks timezone')
    return parsed


def count(usage, key):
    value = usage.get(key)
    if value is not None and (type(value) is not int or not 0 <= value < 2**63):
        raise ValueError('Invalid token count: ' + key)
    return value


def usage_columns(row):
    usage = row.get('usage')
    state = row.get('usage_state')
    if state not in ('reported', 'incomplete', 'unknown'):
        raise ValueError('Unexpected usage state')
    if usage is None:
        if state == 'reported':
            raise ValueError('Reported usage missing')
        return (None, None, None, None, None, state)
    if not isinstance(usage, dict):
        raise ValueError('Malformed usage')
    p, c, t, h, m = (count(usage, k) for k in (
        'prompt_tokens', 'completion_tokens', 'total_tokens',
        'prompt_cache_hit_tokens', 'prompt_cache_miss_tokens'))
    if p is not None and c is not None:
        if t is not None and t != p + c:
            raise ValueError('Token total inconsistent')
    elif state == 'reported':
        raise ValueError('Reported usage incomplete')
    if p is not None and h is not None and m is not None and h + m != p:
        raise ValueError('Cache token total inconsistent')
    # Do not treat a partial or missing report as zero. Reasoning is part of output.
    return p, c, (p + c if state == 'reported' else None), h, m, state


def read_audit(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Audit log is not a regular file')
    with path.open(encoding='utf-8') as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_SH)
        try:
            return [strict_json(line) for line in f if line.strip()]
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def group_audit(rows):
    grouped = {}
    for row in rows:
        status = row['status']
        aid = row['attempt_id']
        if str(UUID(aid)) != aid or status not in STATUSES:
            raise ValueError('Malformed audit identity/status')
        if row.get('provider') != 'deepseek':
            raise ValueError('Unexpected audit provider')
        timestamp(row['timestamp'])
        usage_columns(row)
        group = grouped.setdefault(aid, {})
        slot = 'started' if status == 'started' else 'terminal'
        if slot in group and canonical(group[slot]) != canonical(row):
            raise ValueError('Conflicting audit records: ' + aid)
        group[slot] = row
    for aid, group in grouped.items():
        if 'started' not in group:
            raise ValueError('Missing started record: ' + aid)
        if 'terminal' in group:
            start, end = group['started'], group['terminal']
            if start['provider'] != end['provider'] or timestamp(end['timestamp']) < timestamp(start['timestamp']):
                raise ValueError('Inconsistent attempt chronology: ' + aid)
    return grouped


def initialize(con):
    con.execute('PRAGMA foreign_keys=ON')
    con.execute('PRAGMA busy_timeout=5000')
    version = con.execute('PRAGMA user_version').fetchone()[0]
    if version == 0:
        if con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchone():
            raise ValueError('Refuse unrecognized database')
        # Explicit transaction: schema and version written together.
        con.executescript('BEGIN IMMEDIATE;\n' + SCHEMA + '\nPRAGMA user_version=1;\nCOMMIT;')
    elif version != SCHEMA_VERSION:
        raise ValueError('Unsupported database version')


def import_attempts(con, rows):
    for aid, group in group_audit(rows).items():
        start = group['started']; end = group.get('terminal')
        sj = canonical(start); ej = canonical(end) if end is not None else None
        old = con.execute('SELECT started_json, terminal_json FROM api_attempts WHERE attempt_id=?', (aid,)).fetchone()
        if old is not None:
            if old[0] != sj or (old[1] is not None and old[1] != ej):
                raise ValueError('Stored audit conflicts with file: ' + aid)
            if old[1] == ej:
                continue
        else:
            con.execute('INSERT INTO api_attempts(attempt_id,provider,started_at,status,usage_state,started_json) VALUES(?,?,?,?,?,?)',
                        (aid, start['provider'], start['timestamp'], 'started', 'unknown', sj))
        if end is not None:
            con.execute('''UPDATE api_attempts SET finished_at=?,status=?,request_id=?,model=?,
                prompt_tokens=?,completion_tokens=?,total_tokens=?,cache_hit_tokens=?,cache_miss_tokens=?,usage_state=?,terminal_json=? WHERE attempt_id=?''',
                (end['timestamp'], end['status'], end.get('request_id'), end.get('model'),
                 *usage_columns(end), ej, aid))


def import_result(con, path):
    # No prompt generation, collection, or Gateway import here.
    from ai_analysis import evidence_index, validate_result
    from zabbix_semantics import system_fact_view, trend_fact_view

    if not path.is_file() or path.is_symlink():
        raise ValueError('Result is not a regular file: ' + path.name)
    raw = path.read_bytes(); digest = hashlib.sha256(raw).hexdigest()
    record = strict_json(raw.decode('utf-8'))
    context, response = record['context'], record['response']
    index = evidence_index(context); metadata = context['metadata']
    mode = metadata['mode']; timestamp(record['analyzed_at'])
    if not path.name.startswith('analysis-' + mode + '-'):
        raise ValueError('Filename/mode mismatch: ' + path.name)
    event_id = None
    collected = metadata.get('collected_at')
    if mode == 'incident':
        event_id = str(next(r for r in index.values() if r['kind'] == 'event')['eventid'])
        timestamp(metadata['event_time'])
    else:
        timestamp(collected)
    if collected is not None:
        timestamp(collected)
    if record.get('validation') not in ('PASSED', 'FAILED'):
        raise ValueError('Unknown recorded validation: ' + path.name)
    try:
        validate_result(response['result'], context)
        recheck = 'PASSED'
    except ValueError:
        recheck = 'FAILED'
    if record['validation'] != recheck:
        raise ValueError('Validation changed: ' + path.name)
    if 'local_facts' in record:
        if mode == 'system':
            facts = system_fact_view(context)
        elif mode == 'trend':
            facts = trend_fact_view(context)
        else:
            raise ValueError('Unexpected local facts mode')
        if facts != record['local_facts']:
            raise ValueError('Local facts mismatch: ' + path.name)
    elif metadata.get('system_analysis_version') == '1.2' or metadata.get('trend_analysis_version') == '1.1':
        raise ValueError('Missing local facts: ' + path.name)
    if not isinstance(response.get('request_id'), str) or not response['request_id']:
        raise ValueError('Missing request ID: ' + path.name)
    match = con.execute('SELECT attempt_id,status,terminal_json FROM api_attempts WHERE provider=? AND request_id=?',
                        (response.get('provider'), response['request_id'])).fetchone()
    if match is None or match[1] != 'success':
        raise ValueError('No matching successful Gateway attempt: ' + path.name)
    terminal = strict_json(match[2])
    if any(terminal.get(k) != response.get(k) for k in TERMINAL_FIELDS):
        raise ValueError('Gateway/result metadata mismatch: ' + path.name)
    stored = con.execute('SELECT source_name,source_sha256,attempt_id FROM analysis_runs WHERE source_name=? OR attempt_id=?',
                         (path.name, match[0])).fetchall()
    if stored:
        if stored != [(path.name, digest, match[0])]:
            raise ValueError('Duplicate/conflicting result: ' + path.name)
        return
    con.execute('''INSERT INTO analysis_runs(attempt_id,source_name,source_sha256,mode,event_id,collected_at,
        analyzed_at,prompt_version,analysis_scope,validation,recheck,record_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)''',
        (match[0], path.name, digest, mode, event_id, collected, record['analyzed_at'],
         record.get('prompt_version'), record.get('analysis_scope'), record['validation'], recheck, canonical(record)))


def reconcile(con, rows, paths):
    initialize(con)
    with con:
        con.execute('BEGIN IMMEDIATE')
        import_attempts(con, rows)
        for path in paths:
            import_result(con, path)
        if con.execute('PRAGMA foreign_key_check').fetchone() is not None:
            raise ValueError('Foreign key integrity failure')
        if con.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise ValueError('SQLite integrity failure')


def summary(con):
    return {
        'attempts_by_status': dict(con.execute('SELECT status,count(*) FROM api_attempts GROUP BY status')),
        'attempts_with_known_tokens': con.execute('SELECT count(*) FROM api_attempts WHERE total_tokens IS NOT NULL').fetchone()[0],
        'attempts_with_unknown_tokens': con.execute('SELECT count(*) FROM api_attempts WHERE total_tokens IS NULL').fetchone()[0],
        'gateway_known_total_tokens': con.execute('SELECT sum(total_tokens) FROM api_attempts').fetchone()[0],
        'gateway_known_input_tokens': con.execute('SELECT sum(prompt_tokens) FROM api_attempts WHERE total_tokens IS NOT NULL').fetchone()[0],
        'gateway_known_output_tokens': con.execute('SELECT sum(completion_tokens) FROM api_attempts WHERE total_tokens IS NOT NULL').fetchone()[0],
        'attempts_with_known_cache_split': con.execute('SELECT count(*) FROM api_attempts WHERE cache_hit_tokens IS NOT NULL AND cache_miss_tokens IS NOT NULL').fetchone()[0],
        'known_cache_hit_tokens': con.execute('SELECT sum(cache_hit_tokens) FROM api_attempts WHERE cache_hit_tokens IS NOT NULL AND cache_miss_tokens IS NOT NULL').fetchone()[0],
        'known_cache_miss_tokens': con.execute('SELECT sum(cache_miss_tokens) FROM api_attempts WHERE cache_hit_tokens IS NOT NULL AND cache_miss_tokens IS NOT NULL').fetchone()[0],
        'runs_by_mode': dict(con.execute('SELECT mode,count(*) FROM analysis_runs GROUP BY mode')),
        'runs_by_validation': dict(con.execute('SELECT validation,count(*) FROM analysis_runs GROUP BY validation')),
        'successful_attempts_without_saved_result': con.execute("SELECT count(*) FROM api_attempts a WHERE status='success' AND NOT EXISTS(SELECT 1 FROM analysis_runs r WHERE r.attempt_id=a.attempt_id)").fetchone()[0],
        'runs': [dict(zip(('source','mode','event_id','prompt_version','scope','validation','recheck'), r)) for r in con.execute('SELECT source_name,mode,event_id,prompt_version,analysis_scope,validation,recheck FROM analysis_runs ORDER BY analyzed_at')],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', required=True, type=Path)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--check', action='store_true', help='In-memory import only')
    action.add_argument('--apply', action='store_true', help='Persist archive')
    args = parser.parse_args()
    os.umask(0o077)
    lab = args.lab.resolve()
    rows = read_audit(lab / 'api-usage.jsonl')
    paths = sorted(p for mode in ('incident','system','trend') for p in lab.glob('analysis-' + mode + '-*.json'))
    if not rows or not paths:
        raise SystemExit('Missing audit or result files')
    target = lab / DB_RELATIVE
    if args.apply:
        if target.parent.is_symlink() or target.is_symlink():
            raise SystemExit('Refusing symlink storage path')
        target.parent.mkdir(mode=0o700, exist_ok=True)
        if target.exists() and not target.is_file():
            raise SystemExit('Unexpected database path')
        if target.parent.stat().st_mode & 0o077:
            raise SystemExit('Storage directory must be private (0700)')
        if target.exists() and target.stat().st_mode & 0o077:
            raise SystemExit('Database permissions must be private (0600)')
    with closing(sqlite3.connect(str(target) if args.apply else ':memory:')) as con:
        reconcile(con, rows, paths)
        first = summary(con)
        reconcile(con, rows, paths)
        if summary(con) != first:
            raise RuntimeError('Reimport changed archive')
        print(json.dumps(first, ensure_ascii=False, indent=2))
        print('Integrity check: OK')
        print('Idempotent reimport: VERIFIED')
    if args.apply:
        print('Database:', target)
        print('=== SQLITE ARCHIVE READY - NO LLM API CALLS ===')
    else:
        print('=== SQLITE DRY RUN PASSED - NO LLM API CALLS ===')


if __name__ == '__main__':
    main()
