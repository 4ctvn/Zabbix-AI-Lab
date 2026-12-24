"""Exercise the Python install steps in a disposable HOME using a fake local API."""
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import time
from unittest.mock import patch

root = Path(__file__).resolve().parents[1]
roles = ("Zabbix server", "WEB-SRV", "WIN-CLIENT", "pfSense Firewall")
nodes = {name: f"node-{idx}" for idx, name in enumerate(roles)}
clock = int(time.time())


def reply(req, timeout):
    if req.full_url != "http://127.0.0.1/zabbix/api_jsonrpc.php":
        raise AssertionError("Unexpected URL")
    data = json.loads(req.data)
    method, q = data["method"], data["params"]
    rows = []
    if method == "host.get":
        rows = [dict(hostid=str(800+i), host=node, name="Local "+node, status="0",
                     interfaces=[dict(type="1", available="1")]) for i, node in enumerate(nodes.values())]
    elif method == "item.get":
        for i in range(4):
            src = dict(hostid=str(800+i), itemid=str(500+i), key_="system.cpu.util", name="CPU",
                       units="%", value_type="0", lastvalue="20", lastclock=str(clock),
                       tags=[], state="0", status="0", type="0", delay="1m",
                       master_itemid="0", preprocessing=[], valuemap={})
            rows += [src, dict(src, itemid=str(600+i), type="15", name="Forecast",
                               key_="lab.forecast.cpu.5m", params='forecast(//system.cpu.util,1h,5m,"linear","value")')]
        if q.get("itemids"):
            rows = [r for r in rows if r["itemid"] in q["itemids"]]
    elif method == "event.get" and (q.get("eventids") == ["7001"] or (single_event and q.get("limit") == 25)):
        rows = [dict(eventid="7001", objectid="4001", clock=str(clock-90), name="CPU warning",
                     severity="2", r_eventid="0", userid="0", suppressed="0", acknowledged="0",
                     tags=[], acknowledges=[], value="1", hosts=[dict(hostid="801", name="Local node-1")])]
    elif method == "trigger.get" and q.get("triggerids") == ["4001"]:
        rows = [dict(triggerid="4001", description="CPU warning", priority="2", status="0",
                     manual_close="0", recovery_mode="0", items=[{"itemid":"501"}])]
    elif method not in {"alert.get", "history.get", "trend.get", "problem.get", "event.get", "trigger.get"}:
        raise AssertionError("Unexpected method")
    return io.BytesIO(json.dumps({"result": rows}).encode())


def guard(event, args):
    if event.startswith(("socket.connect", "socket.sendto", "subprocess.", "os.system", "os.exec")):
        raise PermissionError("Offline only")


single_event = False
with tempfile.TemporaryDirectory() as tmp:
    os.environ["HOME"] = tmp
    os.environ["ZBX_V3_STATE"] = tmp + "/sample-state"
    lab = Path(tmp)/"zabbix-ai-lab"
    private = Path(tmp)/".config/zabbix-ai"
    private.mkdir(mode=0o700, parents=True)
    os.umask(0o077)
    (private/"site.json").write_text(json.dumps({"hosts":nodes,"media_types":{"audit":"300"}}))
    (private/"zabbix-api.token").write_text("offline-placeholder")
    sys.addaudithook(guard)
    with patch("urllib.request.urlopen", side_effect=reply):
        for script, args in (("preflight", []), ("bootstrap", ["--new"]),
                             ("check", ["--all-hosts", "--event", "7001"])):
            if script == "bootstrap":
                shutil.copytree(root/"backend", lab)
                lab.chmod(0o700)
                for name in ("zabbix_data","site_config","analysis_context"):
                    sys.modules.pop(name, None)
                sys.path.remove(str(root/"backend"))
            file = root/"deploy"/(script+".py")
            sys.argv = [str(file), *args]
            runpy.run_path(str(file), run_name="__main__")
        # Exercise the actual handler on a private socket pair, with no network listener.
        import socket
        import threading
        from types import SimpleNamespace
        import native_ai_bridge as bridge
        server = SimpleNamespace(web_uid=os.getuid(), bridge=bridge.Bridge())

        def request(**message):
            client, peer = socket.socketpair()
            with client, peer:
                client.settimeout(10)
                worker = threading.Thread(target=bridge.Handler, args=(peer, None, server), daemon=True)
                worker.start()
                client.sendall(json.dumps(message).encode() + b"\n")
                with client.makefile("rb") as stream:
                    line = stream.readline(bridge.MAX_RESPONSE + 1)
                worker.join(10)
                if worker.is_alive() or not line or len(line) > bridge.MAX_RESPONSE:
                    raise RuntimeError("Invalid bridge reply")
                result = json.loads(line)
                if result.get("state") == "error":
                    raise RuntimeError("Bridge failed")
                return result

        for role in ("", *roles):
            view = request(op="view", host=role, window="6h")
            if (view["report"] is not None or view["history"] or view["budget"]["enabled"]
                    or view["effective_host"] != role or view["effective_window"] != "6h"
                    or not view["live"] or len(view["live"]["hosts"]) != (1 if role else 4)):
                raise RuntimeError("Wrong scope or unusable empty archive")
        empty = request(op="view", mode="incident")
        if empty["events"] or empty["live"] or empty["report"] or empty.get("events_unavailable"):
            raise RuntimeError("Incorrect empty incident view")
        single_event = True
        picker = request(op="view", mode="incident")
        if picker["selected_event_id"] or [r["event_id"] for r in picker["events"]] != ["7001"]:
            raise RuntimeError("Incorrect initial incident picker")
        incident = request(op="view", mode="incident", event_id="7001")
        if (incident["selected_event_id"] != "7001" or incident["live"]["host"] != "WEB-SRV"
                or incident["live"]["event_id"] != "7001"):
            raise RuntimeError("Wrong incident host or event")
        info = request(op="prepare", session="a"*64, host="WIN-CLIENT", window="6h")["info"]
        if info.get("confirmation") or info["actual"] != "paid_disabled" or info["scope_host"] != "WIN-CLIENT":
            raise RuntimeError("Unexpected confirmation or scope")
        print("Bridge OK. Empty history, four roles, incident view and unpaid preview.")
    import zabbix_data
    if zabbix_data.MEDIA_LABELS != {"300":"Nhật ký cảnh báo nội bộ"}:
        raise RuntimeError("Unexpected media mapping")
    print("Installation rehearsal passed. No real credentials, network or service changes.")
