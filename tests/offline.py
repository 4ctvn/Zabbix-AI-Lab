"""Run only against temporary storage, with network and child processes blocked."""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

root = Path(__file__).resolve().parents[1]

def guard(event, args):
    if event.startswith(('socket.connect', 'socket.sendto', 'subprocess.', 'os.system', 'os.exec', 'os.fork')):
        raise PermissionError('External I/O disabled')

with tempfile.TemporaryDirectory() as d:
    os.environ['HOME'] = d
    os.environ['ZBX_V3_STATE'] = str(Path(d)/'mock-state')
    lab = Path(d)/'backend'
    shutil.copytree(root/'backend', lab)
    lab.chmod(0o700)
    sys.path[:0] = [str(root/'deploy'), str(lab)]
    sys.addaudithook(guard)
    import bootstrap
    import zabbix_data, importlib
    rows = [dict(name=h, host=h, hostid=str(20001+i), status='0') for i,h in
            enumerate(('Zabbix server','WEB-SRV','WIN-CLIENT','pfSense Firewall'))]
    for bad in [rows[:-1],rows+rows[:1]]:
        try:
            bootstrap.configure(lab, bad)
        except ValueError:
            continue
        raise RuntimeError('Expected host check failure')
    bootstrap.configure(lab, rows)
    importlib.reload(zabbix_data)
    bootstrap.init(lab)
    try:
        bootstrap.init(lab)
    except FileExistsError:
        pass
    else:
        raise RuntimeError('Would overwrite data')
    import zabbix_data, v4_prompt, native_ai_bridge as bridge
    if zabbix_data.HOST_IDS != [r['hostid'] for r in rows]:
        raise RuntimeError('Wrong host mapping')
    if (v4_prompt.SYSTEM_GROUNDING != 'typed-events-13'
            or v4_prompt.INCIDENT_PLAN_STYLE != 'action-checks-1'):
        raise RuntimeError('Unexpected build')
    suite = unittest.defaultTestLoader.discover(str(root/'tests'), pattern='test_*.py')
    if not suite.countTestCases() or not unittest.TextTestRunner().run(suite).wasSuccessful():
        raise SystemExit(1)
    print('Offline checks passed, no real data required.')
