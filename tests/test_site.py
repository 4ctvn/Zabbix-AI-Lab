"""Simulated site changes. No host credentials or system services."""
import json
import tempfile
import unittest
from pathlib import Path

import bootstrap
import site_config
import preflight


class SiteTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.site = self.base / "settings.json"
        self.roles = site_config.ROLES
        self.rows = [dict(hostid=str(i+1), host=f"node-{i}", name=f"Device {i}", status="0")
                     for i in range(4)]
        self.cfg = {"hosts": dict(zip(self.roles, [r["host"] for r in self.rows])),
                    "media_types": {"telegram": "315"}}

    def test_site(self):
        self.site.write_text(json.dumps(self.cfg))
        bootstrap.configure(self.base, self.rows, self.site)
        path = self.base / "site.local.json"
        result = site_config.parse(path, installed=True)
        self.assertEqual(result["hosts"][self.roles[1]], "2")
        self.assertEqual(result["media_types"], {"telegram": "315"})
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            bootstrap.configure(self.base, self.rows, self.site)

    def test_windows_bom(self):
        self.site.write_text(json.dumps(self.cfg), encoding="utf-8-sig")
        self.assertEqual(site_config.parse(self.site), self.cfg)

    def test_preflight_bounds(self):
        from unittest.mock import patch
        src = dict(itemid="1", hostid="99", key_="cpu", units="%", status="0", value_type="0")
        for interval, lead, allowed in [("1d","24h",True), ("2d","5m",False),
                                        ("1h","25h",False), ("0s","5m",False), ("1h","0m",False)]:
            item = dict(src, itemid="2", key_="lab.forecast.cpu.5m",
                        params=f'forecast(//cpu,{interval},{lead},"linear","value")')
            with self.subTest(interval=interval, lead=lead), patch("analysis_context.api",return_value=[item]):
                if allowed:
                    self.assertEqual(preflight.check_forecasts([src,item]), 1)
                else:
                    with self.assertRaisesRegex(ValueError, "24 hours"):
                        preflight.check_forecasts([src,item])
        with self.assertRaisesRegex(ValueError, "Non-numeric"):
            preflight.check_forecasts([dict(src, key_="lab.risk.cpu", value_type="4")])

    def test_roles(self):
        self.cfg["hosts"][self.roles[0]] = "Device 0"
        m = site_config.resolve(self.cfg, self.rows)["hosts"]
        ids = {v: k for k, v in m.items()}
        rows = site_config.map_roles("host.get", self.rows, ids)
        self.assertEqual([r["name"] for r in rows], list(self.roles))
        self.assertEqual(rows[0]["host"], "node-0")
        ev = [{"name": "event", "hosts": [{"hostid": "2", "name": "Device 1"}]}]
        self.assertEqual(site_config.map_roles("event.get", ev, ids)[0]["hosts"][0]["name"], "WEB-SRV")
        self.assertEqual(ev[0]["name"], "event")

    def test_disabled_or_repeated_id(self):
        for update in [{"status": "1"}, {"hostid": "1"}, {"hostid": "-1"}]:
            with self.assertRaises(ValueError):
                site_config.resolve(self.cfg, self.rows[:-1]+[dict(self.rows[-1], **update)])

    def test_wrong_mapping(self):
        for update in [{"api_key": "dummy"}, {"hosts": {}}, {"media_types": {"other": "2"}},
                       {"media_types": {"telegram": "2", "audit": "2"}},
                       {"media_types": {"telegram": "0"}}]:
            self.site.write_text(json.dumps(dict(self.cfg, **update)))
            with self.assertRaises(ValueError):
                site_config.parse(self.site)
        self.site.write_text('{"hosts": {}, "hosts": {}}')
        with self.assertRaises(ValueError):
            site_config.parse(self.site)

    def test_clean_tree(self):
        (self.base / "SHA256SUMS").write_text("")
        (self.base / "backend").mkdir()
        (self.base / "backend/extra.py").write_text("")
        with self.assertRaises(ValueError):
            preflight.verify(self.base)

    def test_reference_only(self):
        from response_v3 import targets
        for name in ("_web_ssh", "_win_ps", "telegram_send", "zabbix_trapper_send"):
            with self.assertRaisesRegex(RuntimeError, "disabled"):
                getattr(targets, name)()

    def test_no_live_engine(self):
        from response_v3.engine import ResponseEngine
        from response_v3.reset_counter import reset_counters
        with self.assertRaises(RuntimeError):
            ResponseEngine()
        with self.assertRaises(RuntimeError):
            reset_counters(["dos"])

    def test_time_windows_without_history(self):
        import json
        import io
        import time
        from unittest.mock import patch
        import zabbix_data as zd
        import analysis_service as service
        import analysis_policy
        from dashboard_ui import preview

        def reply(req, timeout):
            method = json.loads(req.data)["method"]
            request = json.loads(req.data)["params"]
            rows = []
            if method == "host.get":
                rows = [dict(hostid=i, name="Local " + i, host="srv-" + i, status="0",
                             interfaces=[dict(type="1", available="1")]) for i in zd.HOST_IDS]
            if method == "item.get":
                rows = [dict(hostid=i, itemid=str(500+k), key_="system.cpu.util", name="CPU",
                             units="%", value_type="0", lastvalue="20", lastclock=str(int(time.time())),
                             tags=[], state="0", status="0") for k,i in enumerate(zd.HOST_IDS)]
                rows += [dict(r, itemid=str(600+k), name="Forecast", key_="lab.forecast.cpu.5m",
                              params='forecast(//system.cpu.util,1h,5m,"linear","value")') for k,r in enumerate(rows)]
                if request.get("itemids"):
                    rows = [r for r in rows if r["itemid"] in request["itemids"]]
                for r in rows:
                    r.update(type="15" if r["itemid"].startswith("6") else "0", delay="1m",
                             master_itemid="0", preprocessing=[], valuemap={})
            return io.BytesIO(json.dumps({"result": rows}).encode())

        with patch.object(zd, "urlopen", side_effect=reply), patch.object(zd, "TOKEN_FILE") as dummy:
            dummy.read_text.return_value = "simulation"
            snap = service.collect_snapshot()
            self.assertEqual([h["name"] for h in snap["hosts"]],list(self.roles))
            self.assertEqual(preflight.check_forecasts(snap["items"]), 4)
            wrong = [dict(r) for r in snap["items"]]
            wrong[-1]["params"] = "forecast(//system.cpu.util,1h,5m)"
            with self.assertRaisesRegex(ValueError, "formula"):
                preflight.check_forecasts(wrong)
            self.assertFalse(analysis_policy.check(zd.BASE)["paid_calls_enabled"])
            incomplete = dict(snap, items=[i for i in snap["items"] if not i["key_"].startswith("lab.forecast.")])
            with self.assertRaisesRegex(ValueError, "forecast mapping"):
                service.prepare_live("system", snapshot=incomplete, narrative=True)
            for host in ("", *self.roles):
                for window in ("1h","6h","24h"):
                    with self.subTest(host=host, window=window):
                        plan = service.prepare_live("system", snapshot=snap, narrative=True,
                                                    scope_host=host, window=window)
                        info = preview.inspect_plan(zd.BASE, plan)
                        self.assertEqual((info["scope_host"],info["window"]), (host,window))
                        self.assertLessEqual(plan.prompt_bytes, 65536)
                        self.assertEqual(info["actual"],"paid_disabled")
