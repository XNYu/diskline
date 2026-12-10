import contextlib
import http.client
import io
import json
import os
import plistlib
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import alerts
import cleanup
import install
import ledger
import menubar
import space
import storage
from dashboard import Server

MiB = 2**20
GiB = 2**30
DAY = 86400


class MenubarTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.tmp = tmp
        # Home under /Users, as on a Mac, so the bar splits it from /Users.
        self.home = tmp / "Users/me"
        self.home.mkdir(parents=True)
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "HOME", self.home))
            self.stack.enter_context(patch.object(module, "STATE", tmp / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(tmp)))
        self.stack.enter_context(patch.object(alerts, "send", return_value=True))
        # Never notify a real app or start a launchd job from a test.
        self.apply = self.stack.enter_context(patch.object(menubar, "apply"))
        self.stack.enter_context(patch.object(ledger, "cached", return_value=None))
        storage.initialize()
        self.now = int(time.time())
        self.base = space.home_key()

    # ---- fixtures -----------------------------------------------------------
    def samples(self, free, total=500 * GiB, hours=30):
        rows = [
            (ts, total, total - free, free, 300, 0)
            for ts in range(self.now - hours * 3600, self.now + 1, 300)
        ]
        with storage.db() as conn:
            conn.executemany("INSERT OR REPLACE INTO sample VALUES(?,?,?,?,?,?)", rows)

    def node(self, path, size, kind="d", points=(), attributed=None, seen=None):
        """A recorded item: du `size`, and Size `attributed` (None as for rows
        recorded before attributed sizes), first recorded at `seen`."""
        with storage.db() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO node(path,parent,kind,bytes,files,dirs,unreadable,mtime,
                   first_seen,updated,pbytes,attributed_bytes) VALUES(?,?,?,?,0,0,0,0,?,?,?,?)""",
                (
                    path,
                    space.parent(path),
                    kind,
                    size,
                    self.now - 20 * DAY if seen is None else seen,
                    self.now,
                    size,
                    attributed,
                ),
            )
            conn.executemany(
                "INSERT OR REPLACE INTO point(path,ts,bytes) VALUES(?,?,?)",
                [(path, ts, b) for ts, b in points],
            )

    def scanned(self):
        """A recorded tree: / with the home folder, Applications and System,
        and a folder in home that grew 3 GiB in the last 24 hours."""
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO scan(started,finished,kind,status,reason) VALUES(?,?,'full','ok','daily')",
                (self.now - 10 * DAY, self.now - 10 * DAY),
            )
        users = space.parent(self.base)
        self.node("/", 300 * GiB)
        self.node(users, 200 * GiB)  # 190 GiB home, 10 GiB other users
        self.node(self.base, 190 * GiB)
        self.node("/Applications", 60 * GiB)
        self.node("/System", 30 * GiB)
        self.node(
            f"{self.base}/Library/Developer/Xcode/DerivedData",
            12 * GiB,
            points=[(self.now - 2 * DAY, 9 * GiB), (self.now - 60, 12 * GiB)],
        )

    def swap_grew(self, free=80 * GiB, total=500 * GiB, by=GiB):
        """30 hours of samples in which the container's other volumes (swap,
        say) took `by` of free space 12 hours ago: the 24-hour change list
        then holds a synthetic Other volumes row."""
        used = total - free - by
        rows = []
        for ts in range(self.now - 30 * 3600, self.now + 1, 300):
            other = by if ts >= self.now - 12 * 3600 else 0
            rows.append((ts, total, used, total - used - other, 300, 0))
        with storage.db() as conn:
            conn.executemany("INSERT OR REPLACE INTO sample VALUES(?,?,?,?,?,?)", rows)

    def unseen_grew(self):
        """The recorded tree of `scanned`, a scan a minute ago, and the Data
        volume using 8 GiB more than 12 hours ago while the scanned folders
        grew 3 GiB: the change list then holds a synthetic unseen row."""
        self.scanned()
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO scan(started,finished,kind,status,reason) VALUES(?,?,'incremental','ok','events')",
                (self.now - 120, self.now - 60),
            )
        self.node(
            "/",
            300 * GiB,
            points=[(self.now - 2 * DAY, 297 * GiB), (self.now - 60, 300 * GiB)],
        )
        total, used = 500 * GiB, 420 * GiB
        rows = []
        for ts in range(self.now - 30 * 3600, self.now + 1, 300):
            now_used = used if ts >= self.now - 12 * 3600 else used - 8 * GiB
            rows.append((ts, total, now_used, total - now_used, 300, 0))
        with storage.db() as conn:
            conn.executemany("INSERT OR REPLACE INTO sample VALUES(?,?,?,?,?,?)", rows)

    def serve(self):
        server = self.stack.enter_context(Server(0))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        return server

    def call(self, server, path, payload=None, headers=None):
        host, port = server.server_address
        client = http.client.HTTPConnection(host, port, timeout=10)
        try:
            if payload is None:
                client.request("GET", path, headers=headers or {})
            else:
                client.request(
                    "POST",
                    path,
                    json.dumps(payload),
                    {"Content-Type": "application/json", "Origin": server.url}
                    | (headers or {}),
                )
            response = client.getresponse()
            body = response.read()
            kind = response.getheader("Content-Type", "")
            return response.status, json.loads(body) if "json" in kind else body, kind
        finally:
            client.close()

    # ---- status -------------------------------------------------------------
    def test_status_shows_free_space_capacity_forecast_and_growth(self):
        self.samples(80 * GiB)
        self.scanned()
        data = menubar.status()
        self.assertEqual(data["sample"]["free"], 80 * GiB)
        self.assertFalse(data["stale"])
        self.assertIsNone(data["alert"])
        self.assertIsNone(data["target"])  # only while space is short
        self.assertTrue(data["shown"])
        parts = {p["label"]: p["bytes"] for p in data["capacity"]}
        self.assertEqual(
            parts,
            {
                "Home": 190 * GiB,
                "Applications": 60 * GiB,
                "System": 30 * GiB,
                # 10 GiB of / sits in no recorded child; 120 GiB of used space in none.
                "Users": 10 * GiB,
                "Other": 10 * GiB,
                "Hidden": 120 * GiB,
                "Free": 80 * GiB,
            },
        )
        # Every byte of the volume is in the bar once.
        self.assertEqual(sum(p["bytes"] for p in data["capacity"]), 500 * GiB)
        self.assertEqual(data["forecast"]["headline"], "Not filling")
        self.assertGreater(len(data["series"]), 24)
        self.assertLessEqual(len(data["series"]), 7 * 24 + 1)
        self.assertTrue(data["baseline"])
        [grown] = data["grew"]
        self.assertEqual(
            (grown["name"], grown["label"], grown["delta"]),
            ("DerivedData", "Xcode DerivedData", 3 * GiB),
        )
        self.assertEqual(
            grown["open"], f"{self.base}/Library/Developer/Xcode/DerivedData"
        )

    def test_brief_status_is_what_the_label_needs(self):
        self.samples(80 * GiB)
        data = menubar.status(brief=True)
        self.assertEqual(set(data), {"shown", "sample", "stale", "alert", "scanning"})

    def test_low_space_alerts_and_offers_the_largest_cleanup_target(self):
        self.samples(15 * GiB)
        targets = [
            {
                "scope": "uv_cache",
                "name": "uv cache",
                "present": True,
                "recorded_bytes": 3 * GiB,
                "paths": [{"path": "~/.cache/uv", "bytes": 3 * GiB}],
            },
            {
                "scope": "xcode_derived_data",
                "name": "Old Xcode DerivedData",
                "present": True,
                "recorded_bytes": 9 * GiB,
                "paths": [
                    {"path": "~/Library/Developer/Xcode/DerivedData", "bytes": 9 * GiB}
                ],
            },
            {
                "scope": "npm_logs",
                "name": "npm logs",
                "present": False,
                "recorded_bytes": 0,
                "paths": [],
            },
        ]
        with patch.object(cleanup, "targets", return_value=targets):
            data = menubar.status()
        self.assertEqual(data["alert"]["kind"], "low_space")
        self.assertEqual(
            data["target"],
            {
                "scope": "xcode_derived_data",
                "name": "Old Xcode DerivedData",
                "bytes": 9 * GiB,
                "path": "~/Library/Developer/Xcode/DerivedData",
                "folders": None,
            },
        )
        # Thresholds at 0 turn the check off, and with it the badge.
        alerts.save_settings({"free_gib": 0, "free_percent": 0})
        self.assertIsNone(menubar.status(brief=True)["alert"])

    def test_forecast_alert_shows_in_the_label(self):
        # 220 GiB a week ago, 80 GiB now: the 10 GiB reserve in 3.5 days.
        start = self.now - 7 * DAY
        with storage.db() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO sample VALUES(?,?,?,?,?,?)",
                [
                    (
                        ts,
                        500 * GiB,
                        0,
                        int(220 * GiB - 20 * GiB * (ts - start) / DAY),
                        300,
                        0,
                    )
                    for ts in range(start, self.now + 1, 300)
                ],
            )
        alerts.save_settings({"free_gib": 0, "free_percent": 0, "forecast_days": 5})
        data = menubar.status(brief=True)
        self.assertEqual(data["alert"]["kind"], "forecast")
        self.assertIn("reserve", data["alert"]["message"])
        alerts.save_settings({"forecast_days": 3})
        self.assertIsNone(menubar.status(brief=True)["alert"])

    def test_change_rows_name_bundles_and_replaced_items(self):
        changes = {
            "baseline": 1,
            "summary": {"volume_delta": 5 * GiB},
            "sources": [
                {
                    "path": "/Applications/Foo.app/Contents",
                    "parent": "/Applications/Foo.app",
                    "kind": "d",
                    "delta": 2 * GiB,
                    "bytes": 2 * GiB,
                    "label": None,
                },
                {
                    "path": f"{self.base}/.cache/uv/archive-v0/*",
                    "parent": f"{self.base}/.cache/uv/archive-v0",
                    "kind": "d",
                    "change": "churn",
                    "pattern": "*",
                    "delta": GiB,
                    "bytes": 3 * GiB,
                    "label": "uv cache",
                },
                # A rename with no net change is not growth.
                {
                    "path": f"{self.base}/Moved",
                    "parent": self.base,
                    "kind": "d",
                    "change": "moved",
                    "delta": MiB,
                    "bytes": 4 * GiB,
                    "label": None,
                },
                {
                    "path": f"{self.base}/big.iso",
                    "parent": self.base,
                    "kind": "f",
                    "delta": 900 * MiB,
                    "bytes": 900 * MiB,
                    "label": None,
                },
                {
                    "path": f"{self.base}/gone",
                    "parent": self.base,
                    "kind": "gone",
                    "delta": -5 * GiB,
                    "bytes": 0,
                    "label": None,
                },
            ],
        }
        with patch.object(space, "changes", return_value=changes):
            rows = menubar.grew(changes)
        self.assertEqual(
            [(r["name"], r["label"] or r["where"], r["open"]) for r in rows],
            [
                ("Foo", "Applications", "/Applications/Foo.app/Contents"),
                ("archive-v0/*", "uv cache", f"{self.base}/.cache/uv/archive-v0"),
                ("big.iso", "~", self.base),
            ],
        )
        home = {"path": self.base, "parent": space.parent(self.base), "kind": "d"}
        self.assertEqual(menubar.name_of(home), "Home")

    def test_change_rows_leave_out_synthetic_rows_and_children_and_keep_certainty(
        self,
    ):
        dev = f"{self.base}/Library/Developer"
        changes = {
            "baseline": 1,
            "summary": {"volume_delta": 9 * GiB},
            "sources": [
                # Rows for no folder: path null.
                {
                    "path": None,
                    "parent": None,
                    "kind": "volumes",
                    "synthetic": True,
                    "name": "Other volumes",
                    "delta": 6 * GiB,
                    "bytes": 12 * GiB,
                    "label": None,
                    "certainty": "measured",
                },
                {
                    "path": None,
                    "parent": None,
                    "kind": "unseen",
                    "synthetic": True,
                    "name": "Not seen in any scanned folder",
                    "delta": 5 * GiB,
                    "bytes": None,
                    "label": None,
                    "certainty": "unknown",
                },
                {
                    "path": dev,
                    "parent": space.parent(dev),
                    "kind": "d",
                    "delta": 4 * GiB,
                    "bytes": 20 * GiB,
                    "label": None,
                    "certainty": "estimate",
                    "basis": "3 items inside can't be read",
                },
                # Listed next to its folder, which speaks for it.
                {
                    "path": f"{dev}/Xcode/DerivedData",
                    "parent": f"{dev}/Xcode",
                    "kind": "d",
                    "delta": 2 * GiB,
                    "bytes": 12 * GiB,
                    "label": "Xcode DerivedData",
                    "certainty": "measured",
                },
                {
                    "path": f"{self.base}/.cache/uv/archive-v0/*",
                    "parent": f"{self.base}/.cache/uv/archive-v0",
                    "kind": "d",
                    "change": "churn",
                    "pattern": "*",
                    "delta": GiB,
                    "bytes": 3 * GiB,
                    "label": "uv cache",
                    "certainty": "likely",
                    "basis": "Names differ only in a random part",
                },
                {
                    "path": f"{self.base}/big.iso",
                    "parent": self.base,
                    "kind": "f",
                    "delta": 900 * MiB,
                    "bytes": 900 * MiB,
                    "label": None,
                    "certainty": "measured",
                },
            ],
        }
        rows = menubar.grew(changes)
        self.assertEqual(
            [(r["name"], r["certainty"], r["basis"]) for r in rows],
            [
                ("Developer", "estimate", "3 items inside can't be read"),
                ("archive-v0/*", "likely", "Names differ only in a random part"),
                ("big.iso", "measured", None),
            ],
        )

    @unittest.skipIf(storage.LINUX, "no other volumes on Linux")
    def test_other_volumes_growth_is_not_listed_as_a_folder(self):
        # Swap growing by 1 GiB a day: the change list's Other volumes row.
        self.scanned()
        self.swap_grew()
        kinds = [s["kind"] for s in space.changes("24h", 40)["sources"]]
        self.assertIn("volumes", kinds)
        self.assert_only_folders_grew()

    @unittest.skipIf(storage.LINUX, "the menu bar app is macOS-only; inotify timing differs")
    def test_unseen_growth_is_not_listed_as_a_folder(self):
        self.unseen_grew()
        unseen = [
            s for s in space.changes("24h", 40)["sources"] if s["kind"] == "unseen"
        ]
        self.assertEqual([s["delta"] for s in unseen], [5 * GiB])
        self.assert_only_folders_grew()

    def assert_only_folders_grew(self):
        """status() and /api/menubar list the folder that grew, without the
        synthetic rows next to it, and keep its certainty."""
        data = menubar.status()
        self.assertEqual(
            [(g["name"], g["delta"], g["certainty"]) for g in data["grew"]],
            [("DerivedData", 3 * GiB, "measured")],
        )
        server = self.serve()
        code, body, _ = self.call(server, "/api/menubar")
        self.assertEqual(code, 200, body)
        self.assertEqual(
            [(g["name"], g["open"]) for g in body["grew"]],
            [("DerivedData", f"{self.base}/Library/Developer/Xcode/DerivedData")],
        )

    def test_capacity_counts_clones_once_as_the_overview_does(self):
        # Clones counted in full (du) make the folders larger than the space
        # they use: by du, / holds 400 GiB of 420 GiB used and Hidden is 20 GiB.
        self.samples(80 * GiB)
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO scan(started,finished,kind,status,reason) VALUES(?,?,'full','ok','daily')",
                (self.now - 10 * DAY, self.now - 10 * DAY),
            )
        self.node("/", 400 * GiB, attributed=300 * GiB)
        self.node(space.parent(self.base), 250 * GiB, attributed=200 * GiB)
        self.node(self.base, 230 * GiB, attributed=190 * GiB)
        self.node("/Applications", 100 * GiB, attributed=60 * GiB)
        # Recorded before attributed sizes: du until a full scan.
        self.node("/System", 30 * GiB)
        parts = {p["label"]: p["bytes"] for p in menubar.status()["capacity"]}
        self.assertEqual(
            parts,
            {
                "Home": 190 * GiB,
                "Applications": 60 * GiB,
                "System": 30 * GiB,
                "Users": 10 * GiB,
                "Other": 10 * GiB,
                "Hidden": 120 * GiB,
                "Free": 80 * GiB,
            },
        )
        self.assertEqual(sum(parts.values()), 500 * GiB)
        # The Overview's hidden space.
        with patch.object(ledger, "probes", return_value={}):
            self.assertEqual(ledger.get()["residual"], parts["Hidden"])

    def test_cleanup_target_counts_clones_once(self):
        self.samples(15 * GiB)
        uv = f"{self.base}/.cache/uv"
        derived = f"{self.base}/Library/Developer/Xcode/DerivedData"
        self.node(uv, 12 * GiB, attributed=3 * GiB)  # mostly clones
        self.node(derived, 6 * GiB)  # recorded before attributed sizes
        modules = [f"{self.base}/Projects/{p}/node_modules" for p in ("a", "b")]
        self.node(modules[0], 5 * GiB, attributed=4 * GiB)
        self.node(modules[1], 3 * GiB, attributed=3 * GiB)
        targets = [
            {
                "scope": "uv_cache",
                "name": "uv cache",
                "present": True,
                "recorded_bytes": 12 * GiB,
                "paths": [{"path": "~/.cache/uv", "bytes": 12 * GiB}],
            },
            {
                "scope": "xcode_derived_data",
                "name": "Old Xcode DerivedData",
                "present": True,
                "recorded_bytes": 6 * GiB,
                "paths": [
                    {"path": "~/Library/Developer/Xcode/DerivedData", "bytes": 6 * GiB}
                ],
            },
            # node_modules lists only its largest folders.
            {
                "scope": "node_modules",
                "name": "node_modules",
                "present": True,
                "folders": 2,
                "recorded_bytes": 8 * GiB,
                "paths": [{"path": "~/Projects/a/node_modules", "bytes": 5 * GiB}],
            },
        ]
        with patch.object(cleanup, "targets", return_value=targets):
            self.assertEqual(
                menubar.status()["target"],
                {
                    "scope": "node_modules",
                    "name": "node_modules",
                    "bytes": 7 * GiB,
                    "path": "~/Projects/a/node_modules",
                    "folders": 2,
                },
            )
        with patch.object(cleanup, "targets", return_value=targets[:2]):
            found = menubar.status()["target"]
        # By du the uv cache (12 GiB) would win; it holds 3 GiB.
        self.assertEqual(
            (found["scope"], found["bytes"]), ("xcode_derived_data", 6 * GiB)
        )

    # ---- setting --------------------------------------------------------------
    def test_setting_defaults_on_and_tells_the_app(self):
        self.assertTrue(menubar.shown())
        self.assertFalse(menubar.set_shown(False))
        self.assertFalse(menubar.shown())
        self.apply.assert_called_once_with(False)
        self.assertTrue(menubar.set_shown(True))
        self.assertTrue(menubar.shown())
        with self.assertRaises(ValueError):
            menubar.set_shown("off")
        self.assertTrue(menubar.shown())

    def test_apply_starts_the_launchd_job_only_when_switched_on_and_installed(self):
        with (
            patch("sys.platform", "darwin"),
            patch.object(menubar.subprocess, "run") as run,
            patch.object(menubar.ctypes, "CDLL") as library,
        ):
            run.return_value.returncode = 0
            REAL_APPLY(True)  # not installed: notify only
            run.assert_not_called()
            library.return_value.notify_post.assert_called_with(menubar.NOTIFY)
            plist = menubar.agent_path()
            plist.parent.mkdir(parents=True)
            plist.write_bytes(plistlib.dumps({"Label": menubar.LABEL}))
            REAL_APPLY(False)
            run.assert_not_called()
            REAL_APPLY(True)
            self.assertEqual(run.call_args.args[0][:2], ["/bin/launchctl", "kickstart"])
            self.assertTrue(run.call_args.args[0][2].endswith("/" + menubar.LABEL))
            run.reset_mock()
            run.return_value.returncode = 3  # not loaded: bootstrap it
            REAL_APPLY(True)
            self.assertEqual(run.call_args.args[0][:2], ["/bin/launchctl", "bootstrap"])

    # ---- dashboard routes -----------------------------------------------------
    def test_routes_host_and_origin_checks(self):
        self.samples(80 * GiB)
        self.scanned()
        server = self.serve()
        code, page, kind = self.call(server, "/menubar")
        self.assertEqual((code, kind), (200, "text/html; charset=utf-8"))
        self.assertIn(b'src="/menubar.js"', page)
        for path, mime in (
            ("/menubar.js", "text/javascript"),
            ("/menubar.css", "text/css"),
        ):
            self.assertEqual(
                self.call(server, path)[::2], (200, mime + "; charset=utf-8")
            )
        code, data, _ = self.call(server, "/api/menubar")
        self.assertEqual(code, 200)
        self.assertEqual(data["grew"][0]["name"], "DerivedData")
        self.assertEqual(
            data["app"], {"installed": False, "seen": None, "running": False}
        )
        self.assertEqual(self.call(server, "/api/menubar?view=all")[0], 400)
        # A page that rebinds its own name to 127.0.0.1 cannot read or write.
        for path in (
            "/menubar",
            "/api/menubar",
            "/api/menubar?view=label",
            "/menubar.js",
        ):
            code, _, _ = self.call(
                server, path, headers={"Host": "attacker.example:80"}
            )
            self.assertEqual(code, 421, path)
        code, _, _ = self.call(
            server,
            "/api/menubar/settings",
            {"shown": False},
            {"Host": "attacker.example:80"},
        )
        self.assertEqual(code, 421)
        # Writes need the dashboard's Origin.
        for origin in ("https://attacker.example", "null", "http://127.0.0.1:1"):
            code, _, _ = self.call(
                server, "/api/menubar/settings", {"shown": False}, {"Origin": origin}
            )
            self.assertEqual(code, 403, origin)
        host, port = server.server_address
        client = http.client.HTTPConnection(host, port, timeout=5)
        client.request(
            "POST",
            "/api/menubar/settings",
            '{"shown": false}',
            {"Content-Type": "application/json"},
        )
        self.assertEqual(client.getresponse().status, 403)  # no Origin at all
        client.close()
        self.assertTrue(menubar.shown())
        self.apply.assert_not_called()
        code, data, _ = self.call(server, "/api/menubar/settings", {"shown": "no"})
        self.assertEqual(code, 400)
        code, data, _ = self.call(server, "/api/menubar/settings", {"shown": False})
        self.assertEqual((code, data), (200, {"shown": False}))
        self.assertFalse(menubar.shown())
        self.apply.assert_called_once_with(False)
        code, data, _ = self.call(
            server,
            "/api/menubar/settings",
            {"shown": True},
            {"Origin": f"http://localhost:{port}", "Host": f"localhost:{port}"},
        )
        self.assertEqual((code, data["shown"]), (200, True))

    def test_the_app_checks_in_and_out_but_the_dashboard_does_not(self):
        self.samples(80 * GiB)
        server = self.serve()
        label = "/api/menubar?view=label"
        self.assertFalse(self.call(server, label)[1]["app"]["running"])
        self.assertFalse(
            self.call(server, "/api/menubar", headers={"X-Diskline-Client": "menubar"})[
                1
            ]["app"]["running"]
        )
        data = self.call(server, label, headers={"X-Diskline-Client": "menubar"})[1]
        self.assertTrue(data["app"]["running"])
        self.assertTrue(self.call(server, label)[1]["app"]["running"])
        data = self.call(server, label, headers={"X-Diskline-Client": "menubar-quit"})[
            1
        ]
        self.assertEqual((data["app"]["running"], data["app"]["seen"]), (False, None))

    # ---- install --------------------------------------------------------------
    def test_app_is_skipped_without_the_command_line_tools(self):
        # /usr/bin/swiftc without them only opens macOS's install dialog.
        app, stamp = self.tmp / "Apps/Diskline.app", self.tmp / "stamp"
        # A project folder of its own, so nothing is built in this checkout.
        shutil.copyfile(install.PROJECT / "pyproject.toml", self.tmp / "pyproject.toml")
        said = io.StringIO()
        with (
            patch.object(install, "PROJECT", self.tmp),
            patch.object(install, "developer_tools", return_value=False) as tools,
            patch.object(install.subprocess, "run") as run,
            contextlib.redirect_stderr(said),
        ):
            self.assertIsNone(install.build_app(app, stamp, "http://127.0.0.1:1"))
        tools.assert_called_once_with()
        run.assert_not_called()
        self.assertIn("Command Line Tools", said.getvalue())
        self.assertFalse(app.exists() or stamp.exists())

        # An app built while they were installed stays: it needs no compiler.
        def fake(command, **_):
            if command[0] == "/usr/bin/swiftc":
                Path(command[command.index("-o") + 1]).write_bytes(b"app")
            return subprocess.CompletedProcess(command, 0, b"", b"")

        with (
            patch.object(install, "PROJECT", self.tmp),
            patch.object(install, "developer_tools", return_value=True),
            patch.object(install.subprocess, "run", side_effect=fake) as run,
        ):
            self.assertTrue(install.build_app(app, stamp, "http://127.0.0.1:1"))
        self.assertEqual(run.call_args_list[0].args[0][0], "/usr/bin/swiftc")
        self.assertTrue((app / install.APP_EXECUTABLE).is_file())
        with (
            patch.object(install, "PROJECT", self.tmp),
            patch.object(install, "developer_tools", return_value=False),
            patch.object(install.subprocess, "run") as run,
        ):
            self.assertFalse(install.build_app(app, stamp, "http://127.0.0.1:1"))
            # A change that needs a rebuild is skipped, and the old app stays.
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertIsNone(install.build_app(app, stamp, "http://127.0.0.1:2"))
        run.assert_not_called()
        self.assertEqual((app / install.APP_EXECUTABLE).read_bytes(), b"app")

    def test_quit_pattern_matches_only_the_app(self):
        app = Path("/Users/me/My Apps (1)/Diskline.app")
        pattern = re.compile(install.app_pattern(app))
        exe = str(app / install.APP_EXECUTABLE)
        self.assertTrue(pattern.search(exe))
        self.assertTrue(pattern.search(exe + " --agent"))
        for other in (
            "/Users/me/Developer/diskline/native/Diskline --scan /",
            exe + "x",
            "/usr/bin/vim " + exe,
            exe.replace("Diskline.app", "DisklineXapp"),
        ):
            self.assertFalse(pattern.search(other), other)

    def test_stop_removes_the_app_and_its_traces_only(self):
        app = menubar.app_path()  # inside the temporary home
        (app / "Contents/MacOS").mkdir(parents=True)
        (app / install.APP_EXECUTABLE).write_text("")
        library = self.home / "Library"
        traces = [
            library / "WebKit" / menubar.BUNDLE_ID,
            library / "Caches" / menubar.BUNDLE_ID,
            library / "HTTPStorages" / menubar.BUNDLE_ID,
        ]
        kept = [library / "Caches/other.app", self.home / "Applications/Other.app"]
        for folder in traces + kept:
            folder.mkdir(parents=True)
        (library / "Preferences").mkdir()
        (library / "Preferences" / f"{menubar.BUNDLE_ID}.plist").write_text("")
        stamp = self.tmp / "stamp"
        stamp.write_text("x")
        with (
            patch.object(install.Path, "home", return_value=self.home),
            patch.object(install, "APP_STAMP", stamp),
            patch.object(install.subprocess, "run") as run,
        ):
            run.return_value.returncode = 1  # pgrep: nothing left running
            install.remove_app()
        commands = [c.args[0] for c in run.call_args_list]
        self.assertEqual(commands[0][:3], ["/usr/bin/pkill", "-TERM", "-f"])
        self.assertEqual(commands[0][3], install.app_pattern(app))
        self.assertIn(["/usr/bin/defaults", "delete", menubar.BUNDLE_ID], commands)
        self.assertTrue(
            any(c[0].endswith("/lsregister") and c[1:] == ["-u", app] for c in commands)
        )
        self.assertFalse(app.exists() or stamp.exists())
        self.assertFalse(any(t.exists() for t in traces))
        self.assertFalse(
            (library / "Preferences" / f"{menubar.BUNDLE_ID}.plist").exists()
        )
        self.assertTrue(all(k.exists() for k in kept))


REAL_APPLY = menubar.apply


@unittest.skipUnless(
    shutil.which("swiftc") and os.uname().sysname == "Darwin", "needs swiftc"
)
class MenubarAppBuildTests(unittest.TestCase):
    """Builds Diskline.app into a temporary folder; never ~/Applications.
    Its test server reads a temporary database, never the live one."""

    setUp = MenubarTests.setUp
    samples = MenubarTests.samples
    node = MenubarTests.node
    scanned = MenubarTests.scanned
    swap_grew = MenubarTests.swap_grew

    def test_app_builds_once_signs_and_passes_its_self_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            app, stamp = tmp / "Diskline.app", tmp / "stamp"
            # The 24-hour list holds a synthetic Other volumes row (swap grew),
            # a folder that grew 3 GiB and a new one, an estimate: it may have
            # held up to 16 MiB before it was first recorded.
            self.scanned()
            self.swap_grew(free=64 * GiB)
            self.node(f"{self.base}/Builds", 100 * MiB, seen=self.now - 3600)
            sources = space.changes("24h", 40)["sources"]
            self.assertIn("volumes", [s["kind"] for s in sources])
            self.assertEqual(
                [g["certainty"] for g in menubar.status()["grew"]],
                ["measured", "estimate"],
            )
            with Server(0) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    self.assertTrue(install.build_app(app, stamp, server.url))
                    self.assertFalse(install.build_app(app, stamp, server.url))
                    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
                    self.assertEqual(
                        (
                            info["CFBundleIdentifier"],
                            info["LSUIElement"],
                            info["DisklineURL"],
                        ),
                        (menubar.BUNDLE_ID, True, server.url),
                    )
                    subprocess.run(
                        ["/usr/bin/codesign", "--verify", "--strict", app],
                        check=True,
                        capture_output=True,
                    )
                    # Signed with the hardened runtime, which the web view
                    # works under (its content runs in WebKit's own processes).
                    self.assertTrue(install.hardened(app))
                    exe = str(app / install.APP_EXECUTABLE)
                    plain = subprocess.run(
                        [exe, "--self-check"],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    self.assertEqual(plain.returncode, 0, plain.stdout + plain.stderr)
                    # The popover page in a real web view, against this test server.
                    web = subprocess.run(
                        [exe, "--self-check", "--url", server.url],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=90,
                    )
                    result = json.loads(web.stdout)
                    self.assertEqual(
                        (web.returncode, result["failures"]), (0, []), web.stderr
                    )
                    self.assertEqual(result["page"]["errors"], [])
                    # The two folders, not the synthetic row.
                    self.assertEqual(result["page"]["rows"], 2)
                    self.assertNotEqual(
                        result["scan"][0], 403
                    )  # the Origin check passed
                    # Another dashboard address rebuilds.
                    self.assertTrue(install.build_app(app, stamp, "http://127.0.0.1:1"))
                finally:
                    server.shutdown()
                    thread.join()
                    # The web check registered the bundle with Launch Services.
                    subprocess.run(
                        [install.LSREGISTER, "-u", app],
                        check=False,
                        capture_output=True,
                    )


if __name__ == "__main__":
    unittest.main()
