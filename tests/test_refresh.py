import contextlib
import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
import dashboard
import space
import storage


class RefreshFolderTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.volume = tmp / "volume"
        self.home = self.volume / "home"
        self.home.mkdir(parents=True)
        self.now = int(time.time())
        for module, key, value in (
            (storage, "STATE", tmp / "state"),
            (storage, "HOME", self.home),
            (space, "DATA", str(self.volume)),
            (space, "MIN_BYTES", 1),
            (space, "DROP_BYTES", 1),
            (space, "POINT_STEP", 1),
        ):
            self.stack.enter_context(patch.object(module, key, value))
        self.stack.enter_context(patch("time.time", side_effect=lambda: self.now))
        storage.initialize()

    def file(self, rel, size=16 * 1024):
        path = self.volume / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(size))
        return path

    def node(self, path):
        with storage.db() as conn:
            row = conn.execute("SELECT * FROM node WHERE path=?", (path,)).fetchone()
        return dict(row) if row else None

    def scanned(self):
        self.file("home/work/a")
        self.file("home/other/b")
        tracker = space.Space()
        tracker.run(True)
        return tracker

    def test_refresh_rereads_only_that_folder(self):
        tracker = self.scanned()
        before, other = self.node("/home/work"), self.node("/home/other")
        self.file("home/work/new", 256 * 1024)  # no event: only a refresh finds it
        self.file("home/other/new", 256 * 1024)
        self.now += 5
        self.assertEqual(tracker.refresh("/home/work"), "/home/work")
        self.assertEqual(tracker.due(self.now), "incremental")
        self.assertEqual(tracker.run(False)["reason"], "incremental")
        after = self.node("/home/work")
        self.assertGreater(after["bytes"], before["bytes"])
        self.assertGreater(after["updated"], before["updated"])
        self.assertEqual(self.node("/home/other")["bytes"], other["bytes"])
        self.assertIsNone(tracker.due(self.now))

    def test_refresh_refuses_the_volume_files_and_unknown_paths(self):
        tracker = self.scanned()
        for path, words in (
            ("/", "full scan"),
            ("/home/work/a", "Only folders"),
            ("/home/missing", "Not scanned"),
            ("home/work", "must start"),
        ):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, words):
                tracker.refresh(path)
        self.assertEqual(tracker.dirty, {})

    def test_agent_refresh_reaches_the_monitor_loop(self):
        tracker = self.scanned()
        self.file("home/work/new", 256 * 1024)
        self.now += 5
        left = agent.refresh_folder("~/work")
        self.assertEqual((left["requested"], left["path"], left["at"]), (True, "/home/work", self.now))
        tracker.take_requests()
        self.assertEqual(tracker.dirty, {"/home/work": True})
        self.assertTrue(tracker.urgent)
        with storage.db() as conn:
            self.assertIsNone(conn.execute("SELECT 1 FROM refresh_request").fetchone())
        tracker.run(False)
        self.assertGreaterEqual(agent.folder_history("/home/work")["node"]["updated"], left["at"])
        # A request left while the service was stopped is dropped.
        space.leave_refresh("/home/other")
        self.now += space.REQUEST_TTL + 1
        tracker.take_requests()
        self.assertEqual(tracker.dirty, {})
        with self.assertRaisesRegex(ValueError, "request_scan|full scan"):
            agent.refresh_folder("/")

    def test_dashboard_refresh(self):
        tracker = self.scanned()
        server = dashboard.Server(0, tracker=tracker)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        host, port = server.server_address

        def post(payload):
            client = http.client.HTTPConnection(host, port, timeout=5)
            try:
                client.request(
                    "POST",
                    "/api/refresh",
                    json.dumps(payload),
                    {"Content-Type": "application/json", "Origin": server.url},
                )
                response = client.getresponse()
                return response.status, json.load(response)
            finally:
                client.close()

        status, body = post({"path": "/home/work"})
        self.assertEqual((status, body["path"], body["at"]), (200, "/home/work", self.now))
        self.assertEqual(tracker.dirty, {"/home/work": True})
        status, body = post({"path": "/home/work/a"})
        self.assertEqual(status, 400)
        self.assertIn("Only folders", body["error"])


if __name__ == "__main__":
    unittest.main()
