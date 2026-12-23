"""Initialize a *new* private archive. Never migrate, reset, or populate an existing lab."""
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def init(lab):
    if lab.is_symlink() or not lab.is_dir() or lab.stat().st_mode & 0o077:
        raise RuntimeError('Expected a private backend directory (0700)')
    db = lab / 'data' / 'analysis.sqlite3'
    log = lab / 'api-usage.jsonl'
    if any(p.exists() or p.is_symlink() for p in (db.parent, log)):
        raise FileExistsError('Refusing to replace existing data or audit log')
    sys.path.insert(0, str(lab))
    import analysis_store as store
    import analysis_policy as policy
    import native_ai_bridge as bridge
    if bridge.LAB != lab.resolve():
        raise RuntimeError('Wrong backend on import path')
    os.umask(0o077)
    db.parent.mkdir(mode=0o700)
    log.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(db)) as con:
        store.initialize(con)
    policy.initialize(lab)
    if policy.load_policy(lab)['paid_calls_enabled']:
        raise RuntimeError('Expected paid mode off')
    bridge.check_readonly()
    with bridge.repo.archive(lab) as con:
        if con.execute('pragma integrity_check').fetchone()[0] != 'ok' or bridge.repo.history(con)['total']:
            raise RuntimeError('Archive check failed')
    print('Empty archive ready. Paid mode OFF.')


def configure(lab, rows, path=ROOT/'config/examples/site.json'):
    import json
    from site_config import parse, resolve
    mapping = resolve(parse(path), rows)
    with (lab/'site.local.json').open('x', encoding='utf-8') as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(mapping, stream, ensure_ascii=False)
    print('Four host IDs resolved for NativeAI.')


if __name__ == '__main__':
    lab = Path.home() / 'zabbix-ai-lab'
    if sys.argv[1:] != ['--new'] or os.getuid() == 0 or lab.is_symlink():
        raise SystemExit('Use install.sh as zbxlab on a fresh server')
    if (lab/'data').exists() or (lab/'api-usage.jsonl').exists():
        raise SystemExit('Existing installation')
    sys.path.insert(0, str(lab))
    import zabbix_data
    try:
        hosts = zabbix_data.api('host.get', {'output': ['hostid', 'host', 'name', 'status']})
    except Exception:
        raise SystemExit('Check local Zabbix API and read-only account permissions') from None
    configure(lab, hosts, Path.home()/".config/zabbix-ai/site.json")
    import importlib
    importlib.reload(zabbix_data)
    init(lab)
