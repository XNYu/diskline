import contextlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import cleanup
import monitor
import space
import storage

MiB = 2**20

MAC_ONLY = unittest.skipUnless(sys.platform == "darwin", "macOS only")


class DisklineTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = tmp / "home"
        self.home.mkdir()
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "HOME", self.home))
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "STATE", tmp / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(tmp)))
        storage.initialize()
        self.root = self.home / ".npm/_logs"
        self.root.mkdir(parents=True)

    def file(self, name, size=20, days=50):
        path = self.root / name
        path.write_bytes(b"x" * size)
        ts = time.time() - days * 86400
        os.utime(path, (ts, ts))
        return path

    def test_disabled_rule_and_bounded_preview(self):
        old = self.file("old.log")
        self.file("recent.log", days=0)
        self.file("unrelated.json")
        huge = self.file("big.log", size=2**21)
        self.file("linked.log")
        os.link(self.root / "linked.log", self.root / "alt.log")
        outside = self.home / "original.log"
        outside.write_text("keep")
        (self.root / "symlink.log").symlink_to(outside)
        r = cleanup.save_rule("Test", "npm_logs", 30, 1, 0)
        preview = cleanup.preview(r["id"])
        self.assertTrue(preview["limited"])
        self.assertEqual([f["path"] for f in preview["files"]], ["old.log"])
        cleanup.run_due()
        self.assertTrue(old.exists())
        self.assertTrue(huge.exists())
        self.assertEqual(cleanup.history(), [])

    def test_scheduler_conditions_and_audit(self):
        old = self.file("old.log")
        r = cleanup.save_rule("Test", "npm_logs", 10, 10, 2)
        r = cleanup.set_enabled(r["id"], r["version"], True)
        with patch("monitor.volume", return_value=(9, 1, 3 * 1024**3)):
            cleanup.run_due()
        self.assertTrue(old.exists())
        self.assertEqual(cleanup.history(), [])
        with patch("monitor.volume", return_value=(9, 1, 1024**3)):
            cleanup.run_due()
        self.assertFalse(old.exists())
        self.assertEqual(cleanup.history()[0]["status"], "removed")
        next_file = self.file("next.log")
        cleanup.run_due()
        self.assertTrue(next_file.exists())
        saved = cleanup.save_rule(
            "Edited", "npm_logs", 30, 10, 2, r["id"], r["version"]
        )
        self.assertFalse(saved["enabled"])
        with self.assertRaises(ValueError):
            cleanup.set_enabled(r["id"], r["version"], True)

    def test_changed_file_and_swapped_parent(self):
        (self.root / "nested").mkdir()
        file = self.file("nested/a.log")
        rule = cleanup.get_rule("npm-logs")
        now = int(time.time())
        entry = cleanup.candidates(rule, now)["files"][0]
        file.write_text("new content")
        cleanup.apply_candidate(rule, entry, now)
        self.assertTrue(file.exists())
        self.assertEqual(cleanup.history()[0]["status"], "skipped")
        self.file("nested/a.log")
        entry = cleanup.candidates(rule, now)["files"][0]
        (self.root / "nested").rename(self.root / "moved")
        (self.root / "nested").symlink_to(self.root / "moved", target_is_directory=True)
        cleanup.apply_candidate(rule, entry, now)
        self.assertTrue((self.root / "moved/a.log").exists())
        self.assertEqual(cleanup.history()[0]["status"], "skipped")

    def test_concurrent_replacement_is_restored(self):
        old = self.file("old.log")
        rule = cleanup.get_rule("npm-logs")
        now = int(time.time())
        candidate = cleanup.candidates(rule, now)["files"][0]
        original = cleanup.rename_exclusive

        def race(source_fd, source, target_fd, target):
            if source == "old.log":
                old.rename(self.root / "away")
                old.write_text("fresh content")
            original(source_fd, source, target_fd, target)

        with patch.object(cleanup, "rename_exclusive", side_effect=race):
            cleanup.apply_candidate(rule, candidate, now)
        self.assertEqual(old.read_text(), "fresh content")
        self.assertEqual(cleanup.history()[0]["status"], "skipped")

    def test_interrupted_cleanup_restores_or_preserves_on_collision(self):
        for original_exists in (False, True):
            full = self.root / ("busy.log" if original_exists else "interrupted.log")
            with storage.db() as conn:
                ticket = conn.execute(
                    "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(1,'npm-logs',?,200,'pending','')",
                    ("~/" + str(full.relative_to(self.home)),),
                ).lastrowid
            with cleanup.holding_directory():
                held = storage.STATE / "pending-files" / str(ticket)
                held.write_text("keep me")
            if original_exists:
                full.write_text("fresh")
            cleanup.recover_pending()
            self.assertEqual(
                full.read_text(), "fresh" if original_exists else "keep me"
            )
            self.assertEqual(
                cleanup.history()[0]["status"], "held" if original_exists else "skipped"
            )
            if original_exists:
                self.assertEqual(held.read_text(), "keep me")

    def test_scope_restrictions_and_symlink_root(self):
        with self.assertRaises(ValueError):
            cleanup.save_rule("bad", "/Users", 1, 1, 0)
        with self.assertRaises(ValueError):
            cleanup.save_rule("bad", "npm_logs", 0, 1, 0)
        self.root.rename(self.home / "elsewhere")
        self.root.symlink_to(self.home / "elsewhere", target_is_directory=True)
        report = cleanup.preview("npm-logs")
        self.assertEqual(report["files"], [])
        self.assertEqual(report["unreadable"], 1)

    def test_interval_with_pid_reuse_and_gap(self):
        c = monitor.Collector()
        with (
            patch("monitor.volume", return_value=(1000, 600, 300)),
            patch(
                "monitor.processes",
                side_effect=[
                    {(5, 1): ("editor", 98, 10), (6, 1): ("gone", 1000, 10)},
                    {(5, 1): ("editor", 123, 10), (6, 2): ("new", 2, 1100)},
                ],
            ),
            patch("time.time", side_effect=lambda: self.now),
        ):
            self.now = 1000
            c.sample()
            self.assertEqual(storage.writers("interval"), [])
            self.now = 1300
            c = monitor.Collector()  # Restart within the same boot.
            c.sample()
            self.assertEqual([p["delta"] for p in storage.writers("interval")], [25, 2])
            self.assertEqual(len(storage.trend(1)), 2)

    def blob(self, rel, mib):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(mib * MiB))
        return path

    def test_full_scan_tree_hardlinks_and_protected_folders(self):
        big = self.blob("Library/Caches/app/a.bin", 20)
        os.link(big, self.home / "Library/Caches/app/again.bin")
        self.blob("Library/Caches/tiny/t.bin", 2)
        self.blob("Documents/private.bin", 30)
        result = space.scan(True, {})
        self.assertEqual(result["kind"], "full")
        home = space.folder("~")
        self.assertEqual(space.home_key(), "/home")
        kinds = {k["path"]: k["kind"] for k in home["children"]}
        # Linux has no consent-protected folders.
        self.assertEqual(kinds["/home/Documents"], "d" if storage.LINUX else "s")
        caches = space.folder("~/Library/Caches")
        self.assertEqual(
            [k["path"] for k in caches["children"]], ["/home/Library/Caches/app"]
        )
        self.assertLess(
            caches["children"][0]["bytes"], 21 * MiB
        )  # hard link counted once
        self.assertGreaterEqual(caches["other_bytes"], 2 * MiB)
        self.assertEqual(
            [p["state"] for p in space.protected_state() if p["key"] == "documents"],
            [] if storage.LINUX else ["locked"],
        )
        with self.assertRaises(ValueError):
            space.normalize("~/../etc")
        with self.assertRaises(ValueError):
            space.folder("~/missing")

    def test_incremental_growth_deletion_and_attribution(self):
        self.blob("Library/Caches/app/a.bin", 20)
        self.blob("Developer/proj/node_modules/x.bin", 30)
        space.scan(True, {})
        tracker = space.Space()
        self.blob("Library/Caches/app/b.bin", 25)
        tracker.note(str(self.home / "Library/Caches/app/sub") + "/", 0, 7)
        tracker.note(str(storage.STATE) + "/", 0, 8)
        self.assertEqual(tracker.dirty, {"/home/Library/Caches/app": False})
        self.assertIsNone(tracker.due(time.time()))  # waits for the ten-minute cadence
        self.assertEqual(
            tracker.due(time.time() + space.INCREMENTAL_EVERY), "incremental"
        )
        time.sleep(1.1)
        self.assertEqual(tracker.run(False)["kind"], "incremental")
        library = space.folder("~/Library")
        self.assertEqual(library["node"]["delta"] // MiB, 25)
        self.assertEqual(library["children"][0]["delta"] // MiB, 25)
        sources = space.changes("24h")["sources"]
        self.assertEqual(sources[0]["path"], "/home/Library/Caches/app/b.bin")
        self.assertTrue(sources[0]["new"])
        import shutil

        shutil.rmtree(self.home / "Developer/proj/node_modules")
        tracker.note(str(self.home / "Developer/proj") + "/", 0, 9)
        time.sleep(1.1)
        tracker.run(False)
        changes = space.changes("24h")
        gone = [s for s in changes["sources"] if s["kind"] == "gone"]
        self.assertEqual(gone[0]["path"], "/home/Developer/proj/node_modules/x.bin")
        self.assertEqual(changes["summary"]["scanned_delta"] // MiB, -5)
        # The volume root also holds the state database next to home.
        extra = space.folder("/")["node"]["bytes"] - space.folder("~")["node"]["bytes"]
        self.assertTrue(0 <= extra < MiB)
        history = space.history("~/Library/Caches")["points"]
        self.assertEqual(len(history), 2)
        tracker.note("", 0x10, 10)  # history done carries no path
        tracker.note(str(self.home) + "/", 0x2, 11)  # dropped events
        self.assertNotEqual(tracker.due(time.time()), "full")  # rate-limited
        self.assertEqual(tracker.due(time.time() + space.GAP_FULL_AFTER), "full")

    @MAC_ONLY  # consent-protected folders
    def test_opting_into_a_protected_folder_is_not_growth(self):
        self.blob("Library/Caches/app/a.bin", 20)
        self.blob("Documents/private.bin", 40)
        self.blob("Desktop/note.bin", 1)
        space.scan(True, {})
        before = space.folder("~")["node"]["bytes"]
        space.set_protected(["documents"], True)
        tracker = space.Space()
        self.assertEqual(tracker.due(time.time()), "incremental")
        time.sleep(1.1)
        self.assertEqual(tracker.run(False)["reason"], "access_change")
        self.assertEqual(space.folder("~")["node"]["bytes"] - before, 40 * MiB)
        changes = space.changes("24h")
        self.assertEqual(changes["sources"], [])
        self.assertEqual(changes["summary"]["scanned_delta"], 0)
        self.assertEqual(
            [p["state"] for p in space.protected_state() if p["key"] == "documents"],
            ["readable"],
        )
        with self.assertRaises(ValueError):
            space.set_protected(["/etc"], True)
        # A tiny opted-in folder stays recorded and reads as readable, not pending.
        space.set_protected(["desktop"], True)
        self.assertEqual(tracker.due(time.time()), "incremental")
        tracker.request([space.protected_paths()["movies"]])  # missing: re-walk home
        time.sleep(1.1)
        tracker.run(False)
        states = {p["key"]: p["state"] for p in space.protected_state()}
        self.assertEqual(states["desktop"], "readable")
        self.assertEqual(states["movies"], "absent")
        self.assertEqual(space.changes("24h")["summary"]["scanned_delta"], 0)

    def test_web_activation_requires_owner_origin_and_fresh_preview(self):
        from dashboard import Server

        with Server(0) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.assertEqual(server.server_address[0], "127.0.0.1")

            def call(path, payload=None, source=None, host=None):
                args = ["curl", "-sS", "--noproxy", "*", "-w", "\n%{http_code}"]
                if payload is not None:
                    args += ["-H", "Content-Type: application/json"]
                    args += ["-H", "Origin: " + (source or server.url)]
                    args += ["-d", json.dumps(payload)]
                if host:
                    args += ["-H", "Host: " + host]
                raw = subprocess.check_output([*args, server.url + path])
                data, status = raw.rsplit(b"\n", 1)
                return json.loads(data), int(status)

            def post(path, payload, source=None):
                return call("/api/rule/" + path, payload, source)

            try:
                port = server.server_address[1]
                # A page that rebinds its own name to 127.0.0.1 cannot read or write.
                self.assertEqual(
                    call("/api/status", host=f"evil.example:{port}")[1], 421
                )
                self.assertEqual(
                    call(
                        "/api/rule/preview",
                        {"rule_id": "npm-logs"},
                        host="evil.example",
                    )[1],
                    421,
                )
                self.assertEqual(call("/api/status", host=f"localhost:{port}")[1], 200)
                _result, code = post(
                    "preview", {"rule_id": "npm-logs"}, "https://elsewhere.example"
                )
                self.assertEqual(code, 403)
                report, code = post("preview", {"rule_id": "npm-logs"})
                self.assertEqual(code, 200)
                enable = {
                    "rule_id": "npm-logs",
                    "version": report["rule"]["version"],
                    "review_token": report["review_token"],
                }
                self.assertEqual(post("enable", enable)[1], 200)
                self.assertEqual(post("enable", enable)[1], 400)
                self.assertEqual(
                    post("pause", {"rule_id": "npm-logs", "version": 2})[1], 200
                )
                self.assertEqual(cleanup.get_rule("npm-logs")["enabled"], 0)
                _result, code = call(
                    "/api/protected",
                    {"keys": ["documents"], "allow": True},
                    "https://elsewhere.example",
                )
                self.assertEqual(code, 403)
                self.assertNotIn("documents", space.allowed())
                # Only the dashboard's own page can let agents remove things.
                self.assertEqual(call("/api/agent")[0], {"removal": False})
                _result, code = call(
                    "/api/agent/settings",
                    {"removal": True},
                    "https://elsewhere.example",
                )
                self.assertEqual(code, 403)
                self.assertFalse(storage.agent_removal())
                self.assertEqual(
                    call("/api/agent/settings", {"removal": True})[0], {"removal": True}
                )
                self.assertTrue(storage.agent_removal())
                space.scan(True, {})
                status, _code = call("/api/status")
                self.assertEqual(status["scan"]["last"]["reason"], "manual")
                self.assertEqual(status["scan"]["last_full"]["reason"], "manual")
            finally:
                server.shutdown()
                thread.join()

    @MAC_ONLY  # Full Disk Access
    def test_content_revealed_below_unrecorded_unreadable_folder(self):
        self.blob("Library/Caches/app/a.bin", 20)
        hidden = self.home / "Library/Metadata/Store"
        self.blob("Library/Metadata/Store/index.bin", 30)
        hidden.chmod(0)
        self.addCleanup(hidden.chmod, 0o755)
        space.scan(True, {})
        self.assertNotIn(
            "/home/Library/Metadata",
            [k["path"] for k in space.folder("~/Library")["children"]],
        )
        hidden.chmod(0o755)
        tracker = space.Space()
        storage.status("fda", "off")
        with patch.object(space, "full_disk_access", return_value=True):
            tracker.check_access(time.time())
        time.sleep(1.1)
        self.assertEqual(tracker.run(True)["reason"], "access_change")
        changes = space.changes("24h")
        self.assertEqual(changes["summary"]["scanned_delta"], 0)
        self.assertEqual(changes["sources"], [])
        self.blob("Library/Caches/app/b.bin", 18)  # real growth still counts
        time.sleep(1.1)
        space.scan(True, {})
        self.assertEqual(space.changes("24h")["summary"]["scanned_delta"] // MiB, 18)

    @MAC_ONLY  # the macOS trash command and Library rules
    def test_move_to_trash_guards_and_identity(self):
        import trash

        bin_dir = self.home.parent / "bin"
        bin_dir.mkdir()
        bin_ = self.home.parent / "trash-bin"
        bin_.mkdir()
        fake = bin_dir / "trash"
        fake.write_text(f'#!/bin/sh\nshift\nexec /bin/mv "$1" "{bin_}/"\n')
        fake.chmod(0o755)
        self.stack.enter_context(patch.object(trash, "TRASH", str(fake)))
        big = self.blob("Downloads/big.dmg", 20)
        other = self.blob("Downloads/other.zip", 18)
        self.blob("Library/Caches/app/a.bin", 20)
        space.scan(True, {})
        for path in ("~", "~/Downloads", "~/Library/Caches", "~/.ssh", "/etc/hosts"):
            self.assertFalse(trash.allowed(space.normalize(path)), path)
        self.assertTrue(trash.allowed(space.normalize("~/Library/Caches/app")))
        plan = trash.preview(
            ["~/Downloads/big.dmg", "~/Downloads/other.zip", "~/Downloads"]
        )
        self.assertEqual([i["ok"] for i in plan["items"]], [True, True, False])
        self.assertEqual(plan["bytes"] // MiB, 38)
        other.unlink()
        other.write_bytes(b"replaced")  # swapped after the preview
        tracker = space.Space()
        result = trash.execute(plan["token"], tracker)
        self.assertEqual(
            [r["status"] for r in result["results"]], ["trashed", "skipped"]
        )
        self.assertFalse(big.exists())
        self.assertTrue((bin_ / "big.dmg").exists())
        self.assertTrue(other.exists())
        self.assertIn("/home/Downloads", tracker.dirty)
        with self.assertRaises(ValueError):
            trash.execute(plan["token"])  # single use
        self.assertEqual(cleanup.history()[0]["status"], "skipped")

    @MAC_ONLY  # Full Disk Access
    def test_scanner_own_permission_mode(self):
        self.blob("Library/Caches/app/a.bin", 20)
        payload = space.control(["/home"], [], [], [])
        inherited = space.run_probe(payload, 60, lambda files: None)
        own = space.run_probe(payload, 60, lambda files: None, own=True)
        strip = lambda rows: sorted(r[:6] for r in rows)
        self.assertEqual(strip(own), strip(inherited))
        # Probe a stand-in folder: checking the real TCC folder from a test
        # would add this checkout's scanner to macOS's Full Disk Access list.
        with patch.object(space, "FDA_SYSTEM_PATHS", (str(self.home / "absent"),)):
            self.assertIn(space.full_disk_access(), (True, False, None))
        tracker = space.Space()
        storage.status("fda", "off")
        with patch.object(space, "full_disk_access", return_value=True):
            tracker.check_access(time.time())
        self.assertTrue(tracker.fda)
        self.assertEqual(tracker.due(time.time()), "full")
        with storage.db() as conn:
            self.assertEqual(
                conn.execute("SELECT value FROM health WHERE key='fda'").fetchone()[0],
                "on",
            )
        # Without access, settings open once per scanner build.
        opened = []
        tracker = space.Space()
        with (
            patch.object(space, "full_disk_access", return_value=False),
            patch.object(
                space, "open_fda_settings", side_effect=lambda: opened.append(1)
            ),
            patch.object(space, "probe_build", return_value="build-1"),
        ):
            tracker.check_access(time.time())
            tracker.fda_checked = 0
            tracker.check_access(time.time())
            self.assertEqual(len(opened), 1)
            with patch.object(space, "probe_build", return_value="build-2"):
                tracker.fda_checked = 0
                tracker.check_access(time.time())
        self.assertEqual(len(opened), 2)

    @MAC_ONLY  # FSEvents and proc_pid_rusage
    def test_native_fsevents_and_writer_probe(self):
        import selectors

        snapshot = monitor.processes()
        self.assertIn(os.getpid(), [pid for pid, start in snapshot])
        self.assertTrue(snapshot)
        with subprocess.Popen(
            [monitor.PROBE, "watch", str(self.root)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as child:
            try:
                with selectors.DefaultSelector() as wait:
                    wait.register(child.stdout, selectors.EVENT_READ)
                    deadline = time.monotonic() + 12
                    seen = b""
                    while (
                        time.monotonic() < deadline
                        and os.fsencode(self.root) not in seen
                    ):
                        self.file("probe.log")
                        if wait.select(timeout=0.4):
                            seen += os.read(child.stdout.fileno(), 65536)
                    self.assertIn(os.fsencode(self.root), seen)
            finally:
                child.stdin.close()
                child.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
