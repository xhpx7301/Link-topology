import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import server  # noqa: E402


class LinkTopologyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self._orig = {
            "DATA_DIR": server.DATA_DIR,
            "DB_PATH": server.DB_PATH,
            "CONFIG_PATH": server.CONFIG_PATH,
            "TOPOLOGY_PATH": server.TOPOLOGY_PATH,
            "dispatch_alert": server.dispatch_alert,
        }
        server.DATA_DIR = self.tmp
        server.DB_PATH = self.tmp / "monitor.db"
        server.CONFIG_PATH = self.tmp / "config.json"
        server.TOPOLOGY_PATH = self.tmp / "topology.json"
        server.init_db()
        with server.HB_LOCK:
            server.NODE_HEARTBEATS.clear()
        with server.LOGIN_LOCK:
            server.LOGIN_FAILURES.clear()

    def tearDown(self) -> None:
        server.dispatch_alert = self._orig["dispatch_alert"]
        server.DATA_DIR = self._orig["DATA_DIR"]
        server.DB_PATH = self._orig["DB_PATH"]
        server.CONFIG_PATH = self._orig["CONFIG_PATH"]
        server.TOPOLOGY_PATH = self._orig["TOPOLOGY_PATH"]
        self._td.cleanup()

    def test_alert_policy_defaults_and_latency_modes(self) -> None:
        self.assertEqual(server.get_probe_interval({}), 30)
        p = server.get_alert_policy({})
        self.assertEqual(p["fail_streak"], 4)
        self.assertEqual(p["recover_streak"], 3)
        self.assertEqual(p["node_offline_seconds"], 300)
        self.assertEqual(p["latency_mode"], "median_5m")
        self.assertEqual(p["latency_min_samples"], 3)
        self.assertEqual(p["consec_fail_error"], 2)
        self.assertEqual(p["warn_fail_pct"], 12.0)
        self.assertEqual(p["err_fail_pct"], 30.0)
        self.assertEqual(p["warn_icmp_pct"], 15.0)
        self.assertEqual(p["err_icmp_pct"], 30.0)

        meta = {"warnMs": 50, "errMs": 100}
        # Single extreme spike is ignored by 5m median
        lvl, eval_rtt, _ = server._eval_latency(meta, 270.0, [30.0, 31.0, 32.0, 30.0, 500.0], p)
        self.assertEqual((lvl, eval_rtt), ("ok", 31.0))

        # Fewer than min_samples does not alert on startup spike
        lvl, eval_rtt, _ = server._eval_latency(meta, 500.0, [30.0, 500.0], p)
        self.assertEqual((lvl, eval_rtt), ("ok", None))

        # Sustained high latency triggers warning / error
        lvl, eval_rtt, _ = server._eval_latency(meta, 65.0, [30.0, 60.0, 65.0, 70.0], p)
        self.assertEqual((lvl, eval_rtt), ("warning", 62.5))
        lvl, eval_rtt, _ = server._eval_latency(meta, 120.0, [30.0, 110.0, 120.0, 130.0], p)
        self.assertEqual((lvl, eval_rtt), ("error", 115.0))

        # p75_5m & ratio_5m & avg_90s
        p75 = server.get_alert_policy({"alert": {"latency_mode": "p75_5m"}})
        self.assertEqual(server._eval_latency(meta, 60.0, [30.0, 31.0, 32.0, 80.0], p75)[:2], ("warning", 80.0))

        prat = server.get_alert_policy({"alert": {"latency_mode": "ratio_5m", "latency_ratio_pct": 60}})
        self.assertEqual(server._eval_latency(meta, 60.0, [30.0, 31.0, 60.0, 65.0, 70.0], prat)[0], "warning")
        self.assertEqual(server._eval_latency(meta, 40.0, [30.0, 31.0, 32.0, 65.0, 70.0], prat)[0], "ok")

        p90 = server.get_alert_policy({"alert": {"latency_mode": "avg_90s", "latency_min_samples": 1}})
        self.assertEqual(server._eval_latency(meta, 80.0, [80.0], p90)[:2], ("warning", 80.0))

    def test_classify_link_thresholds(self) -> None:
        meta = {"warnMs": 50, "errMs": 100}
        p = server.get_alert_policy({})
        # 1 isolated failure out of 10 (10%) stays ok under default warn_fail_pct=12 & consec_fail_error=2
        st, _, _ = server.classify_link(meta, None, [30.0] * 9, 1, 10.0, 10, 0.0, 30, False, True, p)
        self.assertEqual(st, "ok")
        # 2 failures out of 10 (20%) with consec_fail=1 -> warning
        st, _, _ = server.classify_link(meta, None, [30.0] * 8, 1, 20.0, 10, 0.0, 30, False, True, p)
        self.assertEqual(st, "warning")
        # 2 consecutive failures -> error
        st, _, _ = server.classify_link(meta, None, [30.0] * 8, 2, 20.0, 10, 0.0, 30, False, True, p)
        self.assertEqual(st, "error")

    def test_sample_ts_dedup_node_mute_and_offline_alert(self) -> None:
        now = int(time.time())
        cfg = {
            "alert": {
                "enabled": True,
                "fail_streak": 3,
                "recover_streak": 2,
                "cooldown_seconds": 1800,
                "root_cause_min_links": 2,
                "node_offline_seconds": 300,
                "latency_mode": "median_5m",
                "latency_min_samples": 3,
                "consec_fail_error": 2,
            }
        }
        topo = {
            "chains": [{"id": "c1", "name": "C1"}],
            "nodes": {
                "a": {"id": "a", "name": "NodeA", "alertEnabled": True, "chains": ["all", "c1"]},
                "b": {"id": "b", "name": "NodeB", "alertEnabled": True, "chains": ["all", "c1"]},
                "c": {"id": "c", "name": "NodeC", "alertEnabled": True, "chains": ["all", "c1"]},
                "m": {"id": "m", "name": "MutedNode", "alertEnabled": False, "chains": ["all", "c1"]},
            },
            "links": [
                {"id": "a-b", "src": "a", "dst": "b", "chain": "c1", "method": "TCPing", "port": "443", "warnMs": 50, "errMs": 100, "staleSec": 180, "alertEnabled": True},
                {"id": "a-c", "src": "a", "dst": "c", "chain": "c1", "method": "TCPing", "port": "443", "warnMs": 50, "errMs": 100, "staleSec": 180, "alertEnabled": True},
                {"id": "m-c", "src": "m", "dst": "c", "chain": "c1", "method": "TCPing", "port": "443", "warnMs": 50, "errMs": 100, "staleSec": 180, "alertEnabled": True},
            ],
            "layout": {},
            "previousLayout": {},
        }
        with server.CFG_LOCK:
            server.CONFIG_CACHE = cfg
        with server.TOPO_LOCK:
            server.TOPOLOGY_STATE = topo
        server.invalidate_payload_cache()

        dispatched = []
        server.dispatch_alert = lambda title, fields, **kw: dispatched.append((title, fields, kw)) or {}

        # High latency on a-b and muted m-c; normal on a-c
        server.insert_samples([
            (now - 90, "a-b", 1, 120.0, 3, 0),
            (now - 60, "a-b", 1, 125.0, 3, 0),
            (now - 30, "a-b", 1, 130.0, 3, 0),
            (now - 90, "m-c", 1, 200.0, 3, 0),
            (now - 60, "m-c", 1, 200.0, 3, 0),
            (now - 30, "m-c", 1, 200.0, 3, 0),
            (now - 30, "a-c", 1, 20.0, 3, 0),
        ])
        server._evaluate_alerts()
        # 5 more pushes only on a-c must NOT advance a-b's bad_streak
        for i in range(1, 6):
            server.insert_samples([(now - 25 + i, "a-c", 1, 20.0, 3, 0)])
            server._evaluate_alerts()

        conn = server.db_connect()
        try:
            row = conn.execute("SELECT status, bad_streak, last_sample_ts FROM alert_state WHERE key = 'link:a-b'").fetchone()
            muted_row = conn.execute("SELECT * FROM alert_state WHERE key = 'link:m-c'").fetchone()
        finally:
            conn.close()
        self.assertEqual(row, ("ok", 1, now - 30))
        self.assertIsNone(muted_row)
        self.assertEqual(len(dispatched), 0)

        # 2 more samples on a-b reach fail_streak=3 -> fires link alert
        server.insert_samples([(now - 10, "a-b", 1, 135.0, 3, 0)])
        server._evaluate_alerts()
        server.insert_samples([(now - 5, "a-b", 1, 140.0, 3, 0)])
        server._evaluate_alerts()
        self.assertEqual(len(dispatched), 1)
        self.assertIn("链路异常告警", dispatched[0][0])

        # Node offline alert: simulate runner 'a' last pushed 400s ago
        with server.LATEST_LOCK:
            for k in ("a-b", "a-c"):
                server.LATEST_SAMPLE_CACHE[k] = {"ts": now - 400, "ok": 1, "rtt_ms": 20.0}
        with server.HB_LOCK:
            server.NODE_HEARTBEATS["a"] = {"lastConfigTs": now - 400, "lastPushTs": now - 400, "agent": "test"}
        with server.DB_LOCK:
            conn = server.db_connect()
            conn.execute("UPDATE alert_state SET last_sample_ts = ? WHERE key = 'probe:a'", (now - 400,))
            conn.commit()
            conn.close()
        server._evaluate_alerts()
        self.assertTrue(any("探针节点失联告警" in d[0] for d in dispatched), dispatched)

        # Runner 'a' resumes pushing -> offline alert recovers
        resumed = int(time.time()) + 1
        server.insert_samples([(resumed, "a-b", 1, 20.0, 3, 0), (resumed, "a-c", 1, 20.0, 3, 0)])
        with server.HB_LOCK:
            server.NODE_HEARTBEATS["a"] = {"lastConfigTs": resumed, "lastPushTs": resumed, "agent": "test"}
        server._evaluate_alerts()
        server.insert_samples([(resumed + 1, "a-b", 1, 20.0, 3, 0)])
        with server.HB_LOCK:
            server.NODE_HEARTBEATS["a"] = {"lastConfigTs": resumed + 1, "lastPushTs": resumed + 1, "agent": "test"}
        server._evaluate_alerts()
        self.assertTrue(any("探针节点已恢复上报" in d[0] for d in dispatched), dispatched)

    def test_link_policy_controls_status_notifications_and_convergence(self) -> None:
        now = int(time.time())
        server.save_config({"alert": {"fail_streak": 1, "recover_streak": 1, "node_offline_seconds": 0}})
        with server.TOPO_LOCK:
            server._save_topology_unlocked(server._normalize_topology({
                "nodes": {key: {"name": key} for key in ("a", "b", "c", "dst")},
                "links": [
                    {"id": "observed", "src": "a", "dst": "dst", "alertMode": "observe"},
                    {"id": "standard", "src": "b", "dst": "dst"},
                    {"id": "tolerant", "src": "c", "dst": "dst", "alertMode": "consecutive", "alertConsecutiveFailures": 3},
                ],
            }))
        server.insert_samples([
            (now - 90, "observed", 0, None, 3, 3), (now - 60, "observed", 0, None, 3, 3),
            (now - 30, "observed", 0, None, 3, 3), (now, "observed", 0, None, 3, 3),
            (now - 30, "standard", 0, None, 3, 3), (now, "standard", 0, None, 3, 3),
            (now - 120, "tolerant", 1, 900.0, 3, 3), (now - 90, "tolerant", 1, 850.0, 3, 3),
            (now - 60, "tolerant", 1, 800.0, 3, 3), (now - 30, "tolerant", 0, None, 3, 3),
            (now, "tolerant", 0, None, 3, 3),
        ])
        payload = server.compute_topology_payload("30m", use_cache=False)
        links = {link["id"]: link for link in payload["links"]}
        self.assertEqual(links["observed"]["status"], "observing")
        self.assertEqual(links["observed"]["recentFail"], 100)
        self.assertEqual(links["tolerant"]["status"], "ok")
        self.assertEqual(links["tolerant"]["recentIcmpLoss"], 100)
        self.assertEqual([(a["type"], a["target"]) for a in payload["alerts"]], [("link", "standard")])
        server.dispatch_alert = lambda *_args, **_kwargs: None
        server._evaluate_alerts()
        self.assertEqual([event["key"] for event in server.list_alert_events()], ["link:standard"])
        server.insert_samples([(now + 1, "tolerant", 0, None, 3, 3)])
        payload = server.compute_topology_payload("30m", use_cache=False)
        self.assertEqual([(a["type"], a["target"]) for a in payload["alerts"]], [("root_cause", "dst")])
        server._evaluate_alerts()
        self.assertEqual([event["key"] for event in server.list_alert_events()], ["dst:dst", "link:standard"])

        with server.TOPO_LOCK:
            topology = server.TOPOLOGY_STATE
            topology["links"][2].update(alertMode="observe", alertPolicyRev="a" * 16, alertPolicySince=now + 1)
            server._save_topology_unlocked(topology)
        server.insert_samples([(now + 2, "standard", 0, None, 3, 3)])
        server._evaluate_alerts()
        self.assertEqual([event["key"] for event in server.list_alert_events()], ["dst:dst", "link:standard"])
        with server.TOPO_LOCK:
            topology = server.TOPOLOGY_STATE
            topology["links"][1].update(alertMode="consecutive", alertConsecutiveFailures=8,
                                        alertPolicyRev="b" * 16, alertPolicySince=now + 2)
            server._save_topology_unlocked(topology)
        server.insert_samples([(now + 3, "standard", 1, 15.0, 3, 0)])
        server._evaluate_alerts()
        self.assertEqual([event["key"] for event in server.list_alert_events()], ["dst:dst", "link:standard"])

    def test_http_api_login_ratelimit_notifications_links_and_cleanup(self) -> None:
        cfg = {
            "session_secret": "test-secret-1234",
            "push_token": "test-probe-token",
            "ix_control_hashes": {"n1": hashlib.sha256(b"test-ix-control").hexdigest()},
            "web_username": "admin",
            "web_password_salt": "salt",
            "web_password_hash": server.hash_password("secret123", "salt"),
            "alert": {"enabled": True},
        }
        server.save_config(cfg)
        with server.TOPO_LOCK:
            server.TOPOLOGY_STATE = {
                "chains": [{"id": "c1", "name": "C1"}],
                "nodes": {
                    "n1": {"id": "n1", "name": "N1", "alertEnabled": True, "chains": ["all", "c1"]},
                    "n2": {"id": "n2", "name": "N2", "alertEnabled": True, "chains": ["all", "c1"]},
                    "n3": {"id": "n3", "name": "N3", "alertEnabled": True, "chains": ["all", "c1"]},
                },
                "links": [],
                "layout": {},
                "previousLayout": {},
            }
        server.invalidate_payload_cache()

        httpd = server.ThreadedHTTPServer(("127.0.0.1", 0), server.Handler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            cookie = "lm_session=" + server.make_session_cookie(cfg)

            def req_json(method, path, data=None, headers=None):
                hdrs = {"Cookie": cookie}
                if headers:
                    hdrs.update(headers)
                raw = None
                if data is not None:
                    raw = json.dumps(data).encode("utf-8")
                    hdrs["Content-Type"] = "application/json"
                req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=raw, method=method, headers=hdrs)
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))

            # Notifications save & validation
            st, body = req_json("POST", "/api/admin/notifications", {
                "probe_interval_seconds": 45,
                "fail_streak": 4,
                "node_offline_seconds": 360,
                "latency_mode": "ratio_5m",
                "latency_min_samples": 4,
                "latency_ratio_pct": 70,
                "consec_fail_error": 3,
                "fail_min_samples": 5,
                "warn_fail_pct": 12,
                "err_fail_pct": 30,
                "warn_icmp_pct": 15,
                "err_icmp_pct": 30,
                "icmp_min_sent": 12,
            })
            self.assertEqual((st, body["ok"]), (200, True))
            _, topo_resp = req_json("GET", "/api/topology?range=30m")
            self.assertEqual(topo_resp["probeIntervalSeconds"], 45)
            al = topo_resp["alertSettings"]
            self.assertEqual(al["fail_streak"], 4)
            self.assertEqual(al["node_offline_seconds"], 360)
            self.assertEqual(al["latency_mode"], "ratio_5m")
            self.assertEqual(al["warn_fail_pct"], 12.0)

            with self.assertRaises(urllib.error.HTTPError) as ctx:
                req_json("POST", "/api/admin/notifications", {"warn_fail_pct": 35, "err_fail_pct": 10})
            self.assertEqual(ctx.exception.code, 400)

            for invalid_interval in (0, 20, 135, 30.5, True, "30"):
                with self.subTest(interval=invalid_interval):
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        req_json("POST", "/api/admin/notifications", {"probe_interval_seconds": invalid_interval})
                    self.assertEqual(ctx.exception.code, 400)

            # Link add defaults (50 / 100), rename preserving probeKey, and cleanup on delete
            st, add_res = req_json("POST", "/api/topology/link/add", {
                "id": "n1-n2", "src": "n1", "dst": "n2", "chain": "c1", "probeHost": "1.1.1.1",
            })
            self.assertEqual((st, add_res["id"]), (200, "n1-n2"))
            added = next(l for l in server.TOPOLOGY_STATE["links"] if l["id"] == "n1-n2")
            self.assertEqual((added["warnMs"], added["errMs"]), (50, 100))

            link_policy_path = "/api/topology/link/alert-policy"
            for update, status in (
                ({"ids": ["n1-n2", "missing"], "mode": "observe"}, 409),
                ({"ids": ["n1-n2"], "mode": "consecutive", "consecutiveFailures": True}, 400),
            ):
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    req_json("POST", link_policy_path, update)
                self.assertEqual(ctx.exception.code, status)
            self.assertNotIn("alertMode", added)
            update = {"ids": ["n1-n2"], "mode": "consecutive", "consecutiveFailures": 5}
            self.assertEqual(req_json("POST", link_policy_path, update)[1]["changed"], 1)
            self.assertEqual(req_json("POST", link_policy_path, update)[1]["changed"], 0)
            saved, = server.load_topology()["links"]
            self.assertEqual((saved["alertMode"], saved["alertConsecutiveFailures"]), ("consecutive", 5))
            self.assertEqual(req_json("POST", link_policy_path, {"ids": ["n1-n2"], "mode": "observe"})[1]["changed"], 1)
            self.assertEqual(req_json("POST", link_policy_path, {"ids": ["n1-n2"], "mode": "standard"})[1]["changed"], 1)

            probe_headers = {"Authorization": "Bearer test-probe-token"}
            _, probe_config = req_json("GET", "/api/probe/config?node=n1", headers=probe_headers)
            self.assertEqual(probe_config["interval_seconds"], 45)
            self.assertEqual(probe_config["targets"][0]["link_id"], "n1-n2")
            tsv_url = f"http://127.0.0.1:{port}/api/probe/config?node=n1&format=tsv"
            with urllib.request.urlopen(urllib.request.Request(tsv_url, headers=probe_headers), timeout=5) as resp:
                legacy_tsv = resp.read().decode("utf-8")
            with urllib.request.urlopen(urllib.request.Request(tsv_url + "&schedule=1", headers=probe_headers), timeout=5) as resp:
                self.assertEqual(resp.read().decode("utf-8"), "#interval_seconds\t45\n" + legacy_tsv)
            self.assertTrue(legacy_tsv.startswith("n1-n2\t"))

            for dst in ("n2", "n3"):
                st, _ = req_json("POST", "/api/topology/link/add", {
                    "id": f"echo-{dst}", "src": "n1", "dst": dst, "chain": "c1",
                    "probeHost": "127.0.0.1", "probePort": 18707, "probeMode": "echo",
                })
                self.assertEqual(st, 200)
            report = {"node": "n1", "primary_link": "echo-n2", "backup_link": "echo-n3", "mode": "auto",
                      "active": "primary", "decision": "hold", "primary_health": "up", "backup_health": "up"}
            ix_headers = {**probe_headers, "X-Link-IX-Control": "test-ix-control"}
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                req_json("POST", "/api/probe/ix-failover", report)
            self.assertEqual(ctx.exception.code, 401)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                req_json("POST", "/api/probe/ix-failover", report, probe_headers)
            self.assertEqual(ctx.exception.code, 403)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                req_json("POST", "/api/probe/ix-failover", {**report, "backup_link": "n1-n2"}, ix_headers)
            self.assertEqual(ctx.exception.code, 400)
            for change in ({}, {"active": "backup", "primary_health": "down"},
                           {"active": "backup", "primary_health": "down", "backup_health": "down", "decision": "both-down"}):
                st, body = req_json("POST", "/api/probe/ix-failover", {**report, **change}, ix_headers)
                self.assertEqual((st, body["ok"]), (200, True))
            _, topology = req_json("GET", "/api/topology?range=30m")
            current, = topology["ixFailover"]
            self.assertEqual((current["active"], current["backup_name"], current["stale"]), ("backup", "N3", False))
            self.assertNotIn("ixFailover", server.compute_topology_payload("30m", is_admin=False))
            self.assertEqual([event["title"] for event in server.list_alert_events(2)],
                             ["IX 主备线路均异常", "IX 已切到备线"])

            switch = {"node": "n1", "target": "primary"}
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                req_json("POST", "/api/admin/ix-switch", switch, {"Cookie": ""})
            self.assertEqual(ctx.exception.code, 401)
            healthy_backup = {**report, "active": "backup"}
            req_json("POST", "/api/probe/ix-failover", healthy_backup, ix_headers)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                req_json("POST", "/api/admin/ix-switch", switch)
            self.assertEqual(ctx.exception.code, 409)
            ready = {**healthy_backup, "return_ready": True}
            req_json("POST", "/api/probe/ix-failover", ready, ix_headers)
            self.assertEqual(req_json("POST", "/api/admin/ix-switch", switch)[0], 202)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                req_json("POST", "/api/admin/ix-switch", switch)
            self.assertEqual(ctx.exception.code, 409)
            _, body = req_json("POST", "/api/probe/ix-failover", ready, ix_headers)
            command = body["command"]
            self.assertEqual(command["target"], "primary")
            result = {"id": command["id"], "state": "applied"}
            _, body = req_json("POST", "/api/probe/ix-failover", {**ready, "command_result": result}, ix_headers)
            self.assertEqual(body["command"]["id"], command["id"])
            _, body = req_json("POST", "/api/probe/ix-failover", {**report, "command_result": result}, ix_headers)
            self.assertIsNone(body["command"])
            _, topology = req_json("GET", "/api/topology?range=30m")
            self.assertEqual(topology["ixFailover"][0]["command"], {"target": "primary", "state": "applied"})

            self.assertEqual(req_json("POST", "/api/topology/node/add", {"id": "flag-test", "name": "Flag", "flag": "fr"})[0], 200)
            self.assertEqual(server.get_topology_snapshot()["nodes"]["flag-test"]["flag"], "FR")
            self.assertEqual(req_json("POST", "/api/topology/node/update", {"id": "flag-test", "name": "Flag", "flag": "AU"})[0], 200)
            self.assertEqual(server.load_topology()["nodes"]["flag-test"]["flag"], "AU")

            st, upd_res = req_json("POST", "/api/topology/link/update", {"id": "n1-n2", "new_id": "n1-n2-v2"})
            self.assertEqual((st, upd_res["id"]), (200, "n1-n2-v2"))
            renamed = next(l for l in server.TOPOLOGY_STATE["links"] if l["id"] == "n1-n2-v2")
            self.assertEqual(renamed.get("probeKey"), "n1-n2")

            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                req_json("POST", "/api/topology/link/add", {"id": "n1-n2", "src": "n1", "dst": "n2", "chain": "c1", "probeHost": "1.1.1.1"})
            self.assertEqual(ctx2.exception.code, 409)

            # Insert alert_state for link:n1-n2 and delete link -> alert_state must be cleaned
            with server.DB_LOCK:
                conn = server.db_connect()
                conn.execute("INSERT INTO alert_state(key, status) VALUES ('link:n1-n2', 'alerting')")
                conn.commit()
                conn.close()
            st, _ = req_json("POST", "/api/topology/link/delete", {"id": "n1-n2-v2"})
            self.assertEqual(st, 200)
            with server.DB_LOCK:
                conn = server.db_connect()
                row = conn.execute("SELECT * FROM alert_state WHERE key = 'link:n1-n2'").fetchone()
                conn.close()
            self.assertIsNone(row)

            # Dual-stack display survives updates, activity on either family, and reload.
            server.record_probe_ip("flag-test", "192.0.*.*")
            server.record_probe_ip("flag-test", "2001:0db8:*:*")
            ip_update = {"id": "flag-test", "name": "Dual stack", "displayIps": {
                "ipv4": "198.51.100.17", "ipv6": "[2001:db9::17]",
            }}
            self.assertEqual(req_json("POST", "/api/topology/node/update", ip_update)[0], 200)
            server.record_probe_ip("flag-test", "203.0.*.*")
            node = server.load_topology()["nodes"]["flag-test"]
            self.assertEqual(node["ips"], {"ipv4": "203.0.*.*", "ipv6": "2001:0db8:*:*"})
            self.assertEqual(node["displayIps"], {"ipv4": "198.51.*.*", "ipv6": "2001:0db9:*:*"})
            with self.assertRaises(urllib.error.HTTPError) as bad_display:
                req_json("POST", "/api/topology/node/update", {**ip_update, "displayIps": {"ipv6": "192.0.2.17"}})
            self.assertEqual(bad_display.exception.code, 400)
            public_node = server.compute_topology_payload("30m", is_admin=False)["nodes"]["flag-test"]
            self.assertEqual(public_node["ip"], "")
            self.assertNotIn("ips", public_node)
            self.assertNotIn("displayIps", public_node)
            self.assertEqual(req_json("POST", "/api/topology/node/update", {**ip_update, "displayIps": {}})[0], 200)
            self.assertEqual(server.load_topology()["nodes"]["flag-test"]["ip"], "203.0.*.*")

            monitor = {"id": "dns-monitor", "name": "DNS monitor", "kind": "target", "targetHost": "monitor.example.net",
                       "targetIpv6": True, "displayIps": {"ipv6": "2001:db8::17"}, "bindNodes": ["n2"]}
            self.assertEqual(req_json("POST", "/api/topology/node/add", monitor)[0], 200)
            saved_topology = server.load_topology()
            bound_link = next(link for link in saved_topology["links"] if link["src"] == "dns-monitor")
            self.assertEqual(saved_topology["nodes"]["dns-monitor"]["displayIps"], {"ipv6": "2001:0db8:*:*"})
            monitor_update = {"id": "dns-monitor", "name": "DNS monitor", "displayIps": {"ipv6": "2001:db9:*:*"}}
            self.assertEqual(req_json("POST", "/api/topology/node/update", monitor_update)[0], 200)
            saved_topology = server.load_topology()
            saved_monitor = saved_topology["nodes"]["dns-monitor"]
            self.assertEqual(saved_monitor["displayIps"], {"ipv6": "2001:db9:*:*"})
            self.assertEqual(saved_monitor["targetHost"], "monitor.example.net")
            self.assertEqual(next(link for link in saved_topology["links"] if link["id"] == bound_link["id"]), bound_link)

            # Endpoint edits keep the probe key and deliver the chosen address family to the new runner.
            link_add = {"id": "dual-link", "src": "n1", "dst": "n2", "chain": "c1",
                        "probeHost": "[2001:db8::8]", "probeIpv6": False}
            self.assertEqual(req_json("POST", "/api/topology/link/add", link_add)[0], 200)
            _, config = req_json("GET", "/api/probe/config?node=n1", headers=probe_headers)
            literal = next(target for target in config["targets"] if target["link_id"] == "dual-link")
            self.assertEqual((literal["host"], literal["ipv6"]), ("2001:db8::8", True))
            for host, ipv6, expected in (("dual.example.net", True, True), ("dual.example.net", False, False),
                                         ("192.0.2.8", True, False)):
                update = {"id": "dual-link", "src": "n2", "dst": "n3", "probeNode": "",
                          "probeHost": host, "probeIpv6": ipv6, "probeMode": "icmp", "probePort": 443}
                self.assertEqual(req_json("POST", "/api/topology/link/update", update)[0], 200)
                _, config = req_json("GET", "/api/probe/config?node=n2", headers=probe_headers)
                moved = next(target for target in config["targets"] if target["link_id"] == "dual-link")
                self.assertEqual((moved["link_id"], moved["host"], moved["ipv6"], moved["port"]),
                                 ("dual-link", host, expected, 0))
            _, old_config = req_json("GET", "/api/probe/config?node=n1", headers=probe_headers)
            self.assertNotIn("dual-link", {target["link_id"] for target in old_config["targets"]})
            saved = next(link for link in server.load_topology()["links"] if link["id"] == "dual-link")
            self.assertEqual((saved["src"], saved["dst"], saved["port"]), ("n2", "n3", "ICMP"))
            for change in ({"dst": "n2"}, {"probeHost": "dual.example.net:443"}, {"probeMode": "tcp", "probePort": 0}):
                with self.assertRaises(urllib.error.HTTPError) as bad_link:
                    req_json("POST", "/api/topology/link/update", {"id": "dual-link", **change})
                self.assertEqual(bad_link.exception.code, 400)

            # Arrangement preferences are scoped to a view and independent of active and previous coordinates.
            preference_path = "/api/topology/layout/preferences"
            positions = {"n1": {"x": 86, "y": 44}, "flag-test": {"x": 86, "y": 140}}
            self.assertEqual(req_json("POST", "/api/topology/layout/save", {"chain": "all", "positions": positions})[0], 200)
            all_pref = {"chain": "all", "style": "crossings", "priority": ["flag-test", "n1", "flag-test"]}
            chain_pref = {"chain": "c1", "style": "order", "priority": ["n2"]}
            self.assertEqual(req_json("POST", preference_path, all_pref)[1]["preference"],
                             {"style": "crossings", "priority": ["flag-test", "n1"]})
            self.assertEqual(req_json("POST", preference_path, chain_pref)[0], 200)
            saved_topology = server.load_topology()
            self.assertEqual(saved_topology["layout"]["all"], positions)
            self.assertEqual(saved_topology["layoutPreferences"]["c1"], {"style": "order", "priority": ["n2"]})
            for invalid in ({"style": "bad"}, {"chain": "missing"}, {"priority": ["missing"]}, {"priority": "n1"}):
                with self.assertRaises(urllib.error.HTTPError) as bad_preference:
                    req_json("POST", preference_path, {**all_pref, **invalid})
                self.assertEqual(bad_preference.exception.code, 400)
            with self.assertRaises(urllib.error.HTTPError) as no_session:
                req_json("POST", preference_path, chain_pref, {"Cookie": ""})
            self.assertEqual(no_session.exception.code, 401)
            self.assertEqual(req_json("POST", "/api/topology/layout/reset", {"chain": "all"})[0], 200)
            self.assertEqual(req_json("POST", "/api/topology/layout/restore", {"chain": "all"})[1]["positions"], positions)
            self.assertEqual(req_json("POST", "/api/topology/node/update",
                                      {"id": "flag-test", "new_id": "priority-test", "name": "Dual stack", "flag": "AU"})[0], 200)
            _, topology = req_json("GET", "/api/topology?range=30m")
            self.assertEqual(topology["layoutPreferences"]["all"]["priority"], ["priority-test", "n1"])
            self.assertNotIn("layoutPreferences", server.compute_topology_payload("30m", is_admin=False))
            self.assertEqual(req_json("POST", "/api/topology/node/delete", {"id": "priority-test"})[0], 200)
            self.assertEqual(server.load_topology()["layoutPreferences"]["all"]["priority"], ["n1"])

            # Favicon endpoints should return 200 SVG
            for fav_path in ("/favicon.ico", "/favicon.svg"):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{fav_path}", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn("image/svg+xml", resp.headers.get("Content-Type", ""))

            # Login rate limiting (8 failures -> 429)
            for _ in range(8):
                with self.assertRaises(urllib.error.HTTPError) as ctx_pw:
                    req_json("POST", "/api/login", {"username": "admin", "password": "wrong"}, headers={"Cookie": ""})
                self.assertEqual(ctx_pw.exception.code, 401)
            with self.assertRaises(urllib.error.HTTPError) as ctx_rl:
                req_json("POST", "/api/login", {"username": "admin", "password": "wrong"}, headers={"Cookie": ""})
            self.assertEqual(ctx_rl.exception.code, 429)
        finally:
            httpd.shutdown()
            httpd.server_close()

    @unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "requires a POSIX shell")
    def test_probe_runner_applies_cloud_interval_and_cron_rounding(self) -> None:
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        fake_date = bin_dir / "date"
        fake_date.write_text('#!/bin/sh\nprintf "%s\\n" "$TEST_CLOCK"\n', encoding="ascii")
        fake_date.chmod(0o755)
        runner = ROOT / "probe" / "link-probe-run.sh"

        def run_tick(cache: Path, tick: int, now: int, cloud_interval: int) -> None:
            subprocess.run(["sh", str(runner), str(tick), "sh", "-c",
                            'printf "%s\\n" "$TEST_CLOCK" >> "$TEST_ROUNDS"; '
                            'printf "%s\\n" "$TEST_INTERVAL" > "$LINK_PROBE_INTERVAL_FILE"'], check=True, env={
                **os.environ,
                "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                "LINK_PROBE_CACHE_DIR": str(cache),
                "TEST_CLOCK": str(now),
                "TEST_INTERVAL": str(cloud_interval),
                "TEST_ROUNDS": str(cache / "rounds"),
            })

        for tick, times, expected in (
            (15, (600, 615, 630, 645, 660, 675), ["600", "645"]),
            (60, (600, 660, 720, 780), ["600", "720", "780"]),
        ):
            cache = self.tmp / f"tick-{tick}"
            for now in times:
                run_tick(cache, tick, now, 75 if tick == 60 and now == 600 else 45)
            self.assertEqual((cache / "rounds").read_text(encoding="ascii").splitlines(), expected)

    def test_monitoring_point_role_keeps_legacy_targets(self) -> None:
        topology = server._normalize_topology({
            "nodes": {
                "legacy": {"role": "测速点", "targetHost": "192.0.2.8"},
                "prev": {"role": "监测点", "targetHost": "192.0.2.9"},
                "current": {"role": "客户端"},
                "explicit-server": {"kind": "server", "role": "测速点"},
                "custom": {"kind": "target", "role": "省网探测"},
            },
            "links": [],
        })
        nodes = topology["nodes"]
        self.assertEqual((nodes["legacy"]["kind"], nodes["legacy"]["role"], nodes["legacy"]["targetHost"]),
                         ("target", "客户端", "192.0.2.8"))
        self.assertEqual((nodes["prev"]["kind"], nodes["prev"]["role"], nodes["prev"]["targetHost"]),
                         ("target", "客户端", "192.0.2.9"))
        self.assertEqual(nodes["current"]["kind"], "target")
        self.assertEqual(nodes["current"]["role"], "客户端")
        self.assertEqual(nodes["explicit-server"]["kind"], "server")
        self.assertEqual(nodes["custom"]["role"], "省网探测")

    def test_index_html_structure(self) -> None:
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        scripts = re.findall(r"<script[^>]*>([\s\S]*?)</script>", html)
        self.assertTrue(scripts)
        for token in (
            "alertPolicyForm", "alertThresholdForm", "node_offline_seconds", "probe_interval_seconds", "latency-guide",
            "rel=\"icon\"", "ltLogoHdr", "ltLogoLogin",
            "rttColor", "portTone", "ipTone", "nodeRoleColor",
            "sheetIn", "@media (max-width: 640px)", "@media (max-width: 560px)",
            "mobileSidebar", "mobileMenuBtn", "themeBackdrop",
            "保存并退出", "window.innerWidth <= 640 ? 0.65 : 0.5",
            "sideDetailDrawer", "detailDialog", "loginFormTemplate",
            "editLinkId", "copyLinkBtn", "data-copy-link",
            "showSideDrawer(`node:${nodeId}`)", "showSideDrawer(`link:${l.id}`)",
            "showDrawer('edit-node')", "showDrawer('add-node')",
            "showDrawer('edit-link')", "showDrawer('add-link')",
            "routeRailPanel", "computeEndToEndRoutes", "renderRouteRail", "routeRailToggleBtn",
            "adaptiveWarnMs", "block_private_probe_targets",
            "topoLayerEdges", "syncKeyedLayer", "EMBEDDED_SNAPSHOT",
            "exportSnapshotHtml", "decodeSnapshotHash", "copySnapshotShareUrl", "buildSanitizedSnapshot",
            "port-handle", "topoLayerWirePreview", "inferNodeProbeHosts", "hoverFocusToggleBtn", "detectedIps", "updateAlertGuide",
            "inferDefaultLinkChain", "nodeChainNames", "linkGroupHint",
            "drawerChartSvg", "chartCrosshair", "chartTip",
        ):
            self.assertIn(token, html)

    def test_region_flag_graphics_match_supported_codes(self) -> None:
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        symbols = re.findall(r'<symbol id="flag-([A-Z]{2})" viewBox="0 0 24 16"', html)
        self.assertEqual(len(symbols), len(server.VALID_FLAGS))
        self.assertEqual(set(symbols), server.VALID_FLAGS)

    def test_adaptive_baseline_p20_iqr_and_alerts(self) -> None:
        now = int(time.time())
        base_samples = [19.0, 20.0, 20.0, 21.0, 21.0, 22.0, 20.5, 19.5, 20.0, 21.0]
        bl = server._compute_adaptive_baseline(base_samples)
        self.assertIsNotNone(bl)
        self.assertAlmostEqual(bl["base"], 19.5, places=1)
        self.assertGreater(bl["warnMs"], bl["base"])
        self.assertGreater(bl["errMs"], bl["warnMs"])
        self.assertLessEqual(bl["errMs"], 1000.0)

        p = server.get_alert_policy({"alert": {"latency_min_samples": 3}})
        meta_adaptive = {"warnMs": 200, "errMs": 400, "alertMode": "adaptive"}
        self.assertEqual(server.classify_link(meta_adaptive, 22.0, [21.0, 22.0, 23.0], 0, 0.0, 10, 0.0, 30, False, True, p, baseline=bl)[0], "ok")
        self.assertEqual(server.classify_link(meta_adaptive, 36.0, [34.0, 36.0, 38.0], 0, 0.0, 10, 0.0, 30, False, True, p, baseline=bl)[0], "warning")
        self.assertEqual(server.classify_link(meta_adaptive, 50.0, [48.0, 50.0, 52.0], 0, 0.0, 10, 0.0, 30, False, True, p, baseline=bl)[0], "error")
        self.assertEqual(server.classify_link(meta_adaptive, 1050.0, [21.0, 22.0, 1050.0], 0, 0.0, 10, 0.0, 30, False, True, p, baseline=bl)[0], "error")
        # Fallback to configured thresholds when baseline is None
        self.assertEqual(server.classify_link(meta_adaptive, 50.0, [48.0, 50.0, 52.0], 0, 0.0, 10, 0.0, 30, False, True, p, baseline=None)[0], "ok")

        server.save_config({"alert": {"enabled": True, "fail_streak": 1, "recover_streak": 1, "node_offline_seconds": 0}})
        with server.TOPO_LOCK:
            server._save_topology_unlocked(server._normalize_topology({
                "nodes": {"n1": {"name": "N1"}, "n2": {"name": "N2"}},
                "links": [{"id": "adap", "src": "n1", "dst": "n2", "warnMs": 200, "errMs": 400, "alertMode": "adaptive"}],
            }))
        rows = [(now - 3600 + i * 30, "adap", 1, 20.0 + (i % 3), 3, 0) for i in range(10)]
        rows += [(now - 90, "adap", 1, 55.0, 3, 0), (now - 60, "adap", 1, 56.0, 3, 0), (now - 30, "adap", 1, 57.0, 3, 0)]
        server.insert_samples(rows)
        payload = server.compute_topology_payload("30m", is_admin=True, use_cache=False)
        lk = payload["links"][0]
        self.assertEqual(lk["baselineMode"], "6h")
        self.assertEqual(lk["status"], "error")
        self.assertLess(lk["adaptiveErrMs"], 60.0)
        dispatched = []
        server.dispatch_alert = lambda title, fields, **kw: dispatched.append((title, fields)) or {}
        server._evaluate_alerts()
        self.assertEqual(len(dispatched), 1)
        self.assertTrue(any("自适应基线" in val for _, _, val, _ in dispatched[0][1]))

    def test_ssrf_guardrails_etag_304_and_install_sandbox(self) -> None:
        for bad_ip in ("127.0.0.1", "10.0.0.1", "172.16.1.1", "192.168.1.1", "169.254.169.254",
                       "100.64.1.1", "::1", "::ffff:127.0.0.1", "64:ff9b::1.2.3.4", "2002:7f00:0001::1"):
            self.assertTrue(server.is_forbidden_ip(ipaddress.ip_address(bad_ip)), bad_ip)
        for good_ip in ("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"):
            self.assertFalse(server.is_forbidden_ip(ipaddress.ip_address(good_ip)), good_ip)

        cfg = {
            "listen_host": "127.0.0.1",
            "listen_port": 0,
            "push_token": "tok-ssrf-1234",
            "session_secret": "sec-ssrf-5678",
            "web_username": "admin",
            "web_password_salt": "salt",
            "web_password_hash": server.hash_password("pass1234", "salt"),
            "public_readonly": False,
            "block_private_probe_targets": True,
        }
        server.save_config(cfg)
        with server.TOPO_LOCK:
            server._save_topology_unlocked(server._normalize_topology({
                "chains": [{"id": "c1", "name": "C1"}],
                "nodes": {"n1": {"name": "N1"}, "n2": {"name": "N2"}},
                "links": [],
            }))
        httpd = server.ThreadedHTTPServer(("127.0.0.1", 0), server.Handler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/login",
                data=json.dumps({"username": "admin", "password": "pass1234"}).encode(),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                cookie = resp.headers.get("Set-Cookie", "").split(";")[0]
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
                self.assertEqual(resp.headers.get("X-Frame-Options"), "SAMEORIGIN")
                self.assertIn("default-src 'self'", resp.headers.get("Content-Security-Policy", ""))

            for bad_host in ("127.0.0.1", "10.2.0.1", "100.64.0.1", "[::ffff:127.0.0.1]", "localhost"):
                bad_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/topology/link/add",
                    data=json.dumps({"id": "bad-lk", "src": "n1", "dst": "n2", "chain": "c1", "probeHost": bad_host}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json", "Cookie": cookie},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req, timeout=5)
                self.assertEqual(ctx.exception.code, 400)

            good_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/topology/link/add",
                data=json.dumps({"id": "pub-lk", "src": "n1", "dst": "n2", "chain": "c1",
                                 "probeHost": "1.1.1.1", "alertMode": "adaptive"}).encode(),
                method="POST",
                headers={"Content-Type": "application/json", "Cookie": cookie},
            )
            with urllib.request.urlopen(good_req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)

            # ETag / 304 on /api/probe/config (JSON & TSV) and probe client cache reuse
            spec = importlib.util.spec_from_file_location("link_probe_mod", ROOT / "probe" / "link-probe.py")
            probe_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(probe_mod)
            orig_cache_path = probe_mod.CACHE_PATH
            probe_mod.CACHE_PATH = self.tmp / "probe-cache.json"
            try:
                probe_cfg = {"node_id": "n1", "server_url": f"http://127.0.0.1:{port}", "push_token": "tok-ssrf-1234"}
                push_url, targets = probe_mod.fetch_cloud_targets(probe_cfg)
                self.assertEqual(push_url, f"https://127.0.0.1:{port}/api/push")
                self.assertEqual(len(targets), 1)
                cached_obj = json.loads(probe_mod.CACHE_PATH.read_text(encoding="utf-8"))
                self.assertTrue(cached_obj.get("etag"))

                with self.assertRaises(urllib.error.HTTPError) as ctx_304:
                    urllib.request.urlopen(urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/probe/config?node=n1",
                        headers={"Authorization": "Bearer tok-ssrf-1234", "If-None-Match": cached_obj["etag"]},
                    ), timeout=5)
                self.assertEqual(ctx_304.exception.code, 304)

                # Probe fetch_cloud_targets transparently handles 304
                _, targets_304 = probe_mod.fetch_cloud_targets(probe_cfg)
                self.assertEqual(targets_304, targets)
            finally:
                probe_mod.CACHE_PATH = orig_cache_path

            script = server.build_install_script("probe", "n1", 18707, f"http://127.0.0.1:{port}", "9999999999", "sig", cfg)
            for expected in ("BLOCK_PRIVATE=\"1\"", "link-probe", "chmod 640", "ping_group_range", "NoNewPrivileges=yes", "ProtectSystem=strict"):
                self.assertIn(expected, script)
            self.assertEqual(server.Handler.timeout, 15)
            self.assertEqual(server.ThreadedHTTPServer.request_queue_size, 64)
            self.assertIsInstance(server._CONN_SEM, threading.BoundedSemaphore)
            self.assertGreaterEqual(server._CONN_SEM._value, 46)

            server.record_heartbeat("n2", "config", "link-probe/1", "1.1.1.1")
            adm_payload = server.compute_topology_payload("30m", is_admin=True, use_cache=False)
            self.assertEqual(adm_payload["heartbeats"]["n2"]["detectedIps"], {"ipv4": "1.1.1.1"})
            ro_payload = server.compute_topology_payload("30m", is_admin=False, use_cache=False)
            self.assertNotIn("heartbeats", ro_payload)
            self.assertNotIn("1.1.1.1", json.dumps(ro_payload))
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_reverse_probe_chain_inference_from_bound_vps(self) -> None:
        topo = {
            "chains": [
                {"id": "tunnel", "name": "隧道"},
                {"id": "direct", "name": "直连"},
                {"id": "us", "name": "美西"},
            ],
            "nodes": {
                "vps-a": {"id": "vps-a", "name": "A", "chains": ["all", "direct"]},
                "vps-b": {"id": "vps-b", "name": "B", "chains": ["all", "tunnel", "direct"]},
                "target-1": {"id": "target-1", "name": "T1", "kind": "target", "chains": ["all"]},
                "target-2": {"id": "target-2", "name": "T2", "kind": "target", "chains": ["all", "us"]},
            },
            "links": [],
        }
        self.assertEqual(server._infer_reverse_probe_chain(topo, topo["nodes"]["target-1"], ["vps-a"]), "direct")
        self.assertEqual(server._infer_reverse_probe_chain(topo, topo["nodes"]["target-1"], ["vps-a", "vps-b"]), "direct")
        self.assertEqual(server._infer_reverse_probe_chain(topo, topo["nodes"]["target-2"], ["vps-a"]), "us")
        self.assertEqual(server._infer_reverse_probe_chain(topo, topo["nodes"]["target-1"], []), "tunnel")

    def test_telegram_mute_one_day_and_recovery_clears_mute(self) -> None:
        base_now = int(time.time())
        server.save_config({
            "domain": "https://link.example.com",
            "alert": {
                "enabled": True,
                "telegram": True,
                "telegram_bot_token": "12345:test-token",
                "telegram_chat_ids": ["10001"],
                "fail_streak": 1,
                "recover_streak": 1,
                "cooldown_seconds": 60,
                "root_cause_min_links": 2,
                "node_offline_seconds": 0,
            },
        })
        long_link_id = "very-long-source-node-name-to-very-long-destination-node-name-exceeding-64-bytes"
        with server.TOPO_LOCK:
            server._save_topology_unlocked(server._normalize_topology({
                "nodes": {
                    "src-a": {"name": "阿里CDT A"},
                    "src-b": {"name": "阿里CDT B"},
                    "tw-nat": {"name": "台湾 NAT"},
                },
                "links": [
                    {"id": "a-tw", "src": "src-a", "dst": "tw-nat", "alertMode": "consecutive", "alertConsecutiveFailures": 1},
                    {"id": long_link_id, "src": "src-b", "dst": "tw-nat", "alertMode": "consecutive", "alertConsecutiveFailures": 1},
                ],
            }))

        # Verify long alert key stays within Telegram's 64-byte callback_data limit
        long_token = server._register_tg_callback_key(f"link:{long_link_id}", now=base_now)
        self.assertLessEqual(len(f"m1d:{long_token}".encode("utf-8")), 64)
        self.assertEqual(server._resolve_tg_callback_key(long_token), f"link:{long_link_id}")

        tg_calls: list[tuple[str, dict]] = []
        orig_tg_api = server._telegram_api
        server._telegram_api = lambda method, payload, acfg, timeout=12: tg_calls.append((method, payload)) or {"ok": True}
        try:
            # 1) Root-cause convergence outage fires with inline mute button
            server.insert_samples([
                (base_now - 30, "a-tw", 0, None, 3, 3),
                (base_now - 30, long_link_id, 0, None, 3, 3),
            ])
            server._evaluate_alerts()
            send_msgs = [p for m, p in tg_calls if m == "sendMessage"]
            self.assertEqual(len(send_msgs), 1)
            self.assertIn("节点故障收敛告警", send_msgs[0]["text"])
            btn = send_msgs[0]["reply_markup"]["inline_keyboard"][0][0]
            self.assertEqual(btn["text"], "🔕 静音 1 天")
            cb_data = btn["callback_data"]
            self.assertTrue(cb_data.startswith("m1d:"))

            # 2) Unauthorized chat cannot mute
            unauth = server._handle_telegram_callback({
                "id": "cb-unauth",
                "data": cb_data,
                "message": {"chat": {"id": 99999}, "message_id": 10},
            }, now=base_now)
            self.assertEqual(unauth["reason"], "unauthorized")

            # 3) Authorized user presses "静音 1 天"
            muted = server._handle_telegram_callback({
                "id": "cb-mute-1",
                "data": cb_data,
                "message": {"chat": {"id": 10001}, "message_id": 10},
            }, now=base_now)
            self.assertEqual(muted["action"], "muted")
            edit_calls = [p for m, p in tg_calls if m == "editMessageReplyMarkup"]
            self.assertTrue(edit_calls[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"].startswith("unm:"))

            # 4) Even after cooldown (backdate last_alert_ts), repeat alert is suppressed while muted
            with server.DB_LOCK:
                conn = server.db_connect()
                conn.execute("UPDATE alert_state SET last_alert_ts = ? WHERE key = 'dst:tw-nat'", (base_now - 3600,))
                conn.commit()
                conn.close()
            server.insert_samples([
                (base_now - 20, "a-tw", 0, None, 3, 3),
                (base_now - 20, long_link_id, 0, None, 3, 3),
            ])
            server._evaluate_alerts()
            self.assertEqual(len([p for m, p in tg_calls if m == "sendMessage"]), 1)

            # 5) Unmuting allows periodic alert again; re-muting suppresses again
            unmute_cb = edit_calls[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
            unmuted = server._handle_telegram_callback({
                "id": "cb-unmute",
                "data": unmute_cb,
                "message": {"chat": {"id": 10001}, "message_id": 10},
            }, now=base_now)
            self.assertEqual(unmuted["action"], "unmuted")
            server.insert_samples([
                (base_now - 10, "a-tw", 0, None, 3, 3),
                (base_now - 10, long_link_id, 0, None, 3, 3),
            ])
            server._evaluate_alerts()
            self.assertEqual(len([p for m, p in tg_calls if m == "sendMessage"]), 2)

            server._handle_telegram_callback({
                "id": "cb-mute-2",
                "data": cb_data,
                "message": {"chat": {"id": 10001}, "message_id": 11},
            }, now=base_now)

            # 5b) After 1 day expires (mute_until <= now) while still down, periodic alerts resume
            with server.DB_LOCK:
                conn = server.db_connect()
                conn.execute("UPDATE alert_state SET last_alert_ts = ?, mute_until = ? WHERE key = 'dst:tw-nat'", (base_now - 86500, base_now - 1))
                conn.commit()
                conn.close()
            server.insert_samples([
                (base_now - 8, "a-tw", 0, None, 3, 3),
                (base_now - 8, long_link_id, 0, None, 3, 3),
            ])
            server._evaluate_alerts()
            self.assertEqual(len([p for m, p in tg_calls if m == "sendMessage"]), 3)

            # Re-mute before testing recovery
            server._handle_telegram_callback({
                "id": "cb-mute-3",
                "data": cb_data,
                "message": {"chat": {"id": 10001}, "message_id": 12},
            }, now=base_now)

            # 6) Recovery while muted STILL sends recovery notice and clears mute_until
            server.insert_samples([
                (base_now - 5, "a-tw", 1, 20.0, 3, 0),
                (base_now - 5, long_link_id, 1, 20.0, 3, 0),
            ])
            server._evaluate_alerts()
            send_msgs = [p for m, p in tg_calls if m == "sendMessage"]
            self.assertEqual(len(send_msgs), 4)
            self.assertIn("节点已恢复连通", send_msgs[-1]["text"])
            self.assertNotIn("reply_markup", send_msgs[-1])

            with server.DB_LOCK:
                conn = server.db_connect()
                row = conn.execute("SELECT status, mute_until FROM alert_state WHERE key = 'dst:tw-nat'").fetchone()
                conn.close()
            self.assertEqual(row, ("ok", 0))

            # 7) Clicking old mute button after recovery removes inline keyboard and does not mute
            stale = server._handle_telegram_callback({
                "id": "cb-stale",
                "data": cb_data,
                "message": {"chat": {"id": 10001}, "message_id": 10},
            }, now=base_now)
            self.assertEqual(stale["action"], "already_recovered")
            self.assertEqual(
                [p for m, p in tg_calls if m == "editMessageReplyMarkup"][-1]["reply_markup"],
                {"inline_keyboard": []},
            )

            # 8) A subsequent outage after recovery alerts immediately without being muted
            server.insert_samples([
                (base_now - 1, "a-tw", 0, None, 3, 3),
                (base_now - 1, long_link_id, 0, None, 3, 3),
            ])
            server._evaluate_alerts()
            send_msgs = [p for m, p in tg_calls if m == "sendMessage"]
            self.assertEqual(len(send_msgs), 5)
            self.assertIn("节点故障收敛告警", send_msgs[-1]["text"])
        finally:
            server._telegram_api = orig_tg_api


if __name__ == "__main__":
    unittest.main()
