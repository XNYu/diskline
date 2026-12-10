import contextlib
import errno
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import space
import storage

MAC_ONLY = unittest.skipUnless(sys.platform == "darwin", "macOS only")


class ScanAccuracyTests(unittest.TestCase):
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

    def file(self, rel):
        path = self.volume / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(16 * 1024))
        return path

    def probe(self, roots):
        rows = space.run_probe(space.control(roots, [], [], []), 10, lambda _: None)
        return {row[1]: row for row in rows}

    @MAC_ONLY  # Full Disk Access
    def test_visibility_is_explicit_even_when_unreadable_count_moves_the_other_way(
        self,
    ):
        self.file("home/existing")
        hidden = self.home / "untracked/denied"
        hidden.mkdir(parents=True)
        hidden.chmod(0)
        self.addCleanup(lambda: hidden.chmod(0o700) if hidden.exists() else None)
        space.scan(True, {})
        self.assertEqual(space.scan_state()["root"]["unreadable"], 1)

        self.now += 1
        hidden.chmod(0o700)
        hidden.rmdir()
        new = self.file("home/real-growth")
        space.scan(True, {})
        self.assertEqual(space.scan_state()["root"]["unreadable"], 0)
        self.assertTrue(space.folder("~/real-growth")["node"]["new"])
        growth = new.stat().st_blocks * 512
        self.assertEqual(space.changes()["summary"]["scanned_delta"], growth)

        self.now += 1
        self.file("home/revealed/tree/file")
        self.file("home/also-visible")
        storage.status("fda", "off")
        tracker = space.Space()
        with patch.object(space, "full_disk_access", return_value=True):
            tracker.check_access(self.now)
        self.assertEqual(tracker.run(True)["reason"], "access_change")
        self.assertEqual(space.scan_state()["root"]["unreadable"], 0)
        for path in (
            "~/revealed",
            "~/revealed/tree",
            "~/revealed/tree/file",
            "~/also-visible",
        ):
            row = space.folder(path)["node"]
            self.assertEqual(
                (row["first_seen"], row["new"], row["delta"]), (0, False, 0)
            )
        self.assertEqual(space.changes()["summary"]["scanned_delta"], growth)

        self.now += 1
        self.file("home/real-growth-again")
        tracker.request_full()
        self.assertEqual(tracker.run(True)["reason"], "manual")
        self.assertTrue(space.folder("~/real-growth-again")["node"]["new"])

    @MAC_ONLY  # consent-protected folders
    def test_visibility_requests_survive_failure_restart_and_edits_during_scan(self):
        self.file("home/existing")
        self.file("home/Documents/private")
        self.file("home/Desktop/private")
        space.scan(True, {})
        space.set_protected(["documents"], True)
        tracker = space.Space()
        with (
            patch.object(space, "run_probe", side_effect=RuntimeError("incomplete")),
            self.assertRaises(RuntimeError),
        ):
            tracker.run(False)
        failed = space.scan_state()["last"]
        self.assertEqual(
            (failed["reason"], failed["status"]), ("access_change", "incomplete")
        )

        with storage.db() as conn:
            conn.execute("""CREATE TRIGGER reject_point BEFORE INSERT ON point
                            BEGIN SELECT RAISE(ABORT, 'write interrupted'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            tracker.run(False)
        self.assertEqual(space.scan_state()["last"]["reason"], "access_change")
        self.assertEqual(space.folder("~/Documents")["node"]["kind"], "s")
        with storage.db() as conn:
            conn.execute("DROP TRIGGER reject_point")

        tracker = space.Space()
        self.assertEqual(tracker.due(self.now), "incremental")
        original = space.run_probe

        def edit_during_scan(*args):
            rows = original(*args)
            space.set_protected(["desktop"], True)
            return rows

        with patch.object(space, "run_probe", side_effect=edit_during_scan):
            self.assertEqual(tracker.run(False)["reason"], "access_change")
        self.assertEqual(tracker.due(self.now), "incremental")
        self.assertEqual(space.folder("~/Desktop")["node"]["kind"], "s")
        self.assertEqual(tracker.run(False)["reason"], "access_change")
        self.assertEqual(space.folder("~/Desktop/private")["node"]["first_seen"], 0)
        self.assertEqual(space.changes()["summary"]["scanned_delta"], 0)
        space.set_protected(["desktop"], True)
        self.assertIsNone(tracker.due(self.now))

        space.set_protected(["documents"], False)
        self.assertEqual(tracker.due(self.now), "full")
        self.assertEqual(tracker.run(True)["reason"], "access_change")
        self.assertEqual(space.folder("~/Documents")["node"]["kind"], "s")
        self.assertEqual(space.changes()["summary"]["scanned_delta"], 0)

    def test_hardlinks_keep_their_shares_in_any_scan_order_or_scope(self):
        original = self.file("left/a")
        (self.volume / "right").mkdir()
        os.link(original, self.volume / "right/b")
        os.link(original, self.volume.parent / "outside")
        share = original.stat().st_blocks * 512 // 3
        for roots in (
            ["/"],
            ["/left", "/right"],
            ["/right", "/left"],
            ["/left"],
            ["/right"],
        ):
            with self.subTest(roots=roots):
                rows = self.probe(roots)
                for root, name in (("/left", "a"), ("/right", "b")):
                    if "/" in roots or root in roots:
                        self.assertEqual(rows[root][2:4], (share, 1))
                        self.assertEqual(rows[f"{root}/{name}"][2:4], (share, 1))
        space.scan(True, {})
        self.now += 1
        space.scan(False, {"/right": False})
        self.assertEqual(space.scan_state()["root"]["bytes"], 2 * share)
        self.assertEqual(space.changes()["summary"]["scanned_delta"], 0)

    def open_errors_probe(self):
        """The scanner built with probe_open_errors.c: opening a folder named
        "changing" fails with TEST_OPEN_ERRNO (the first TEST_OPEN_FAILS times)."""
        mock_probe = self.volume.parent / "probe-errors"
        source = Path(__file__).with_name("probe_open_errors.c")
        if sys.platform == "darwin":
            command = ["/usr/bin/clang", "-Wall", "-Wextra", "-Werror", "-O2", source]
            command += ["-framework", "CoreServices", "-o", mock_probe]
        else:  # probe_open_errors.c wraps native/probe_linux.c there
            command = ["gcc", "-Wall", "-Wextra", "-Werror", "-O2", source]
            command += ["-o", mock_probe]
        subprocess.run(command, check=True)
        return mock_probe

    def test_directory_open_errors_preserve_the_previous_snapshot_on_failure(self):
        mock_probe = self.open_errors_probe()
        self.file("home/changing/data")
        space.scan(True, {})
        before = space.scan_state()["root"]
        last_update = space.folder("~/changing/data")["node"]["updated"]
        with patch.object(space, "probe_path", return_value=mock_probe):
            for error in (errno.ENOENT, errno.ENOTDIR, errno.EACCES, errno.EPERM):
                with (
                    self.subTest(error=error),
                    patch.dict(os.environ, {"TEST_OPEN_ERRNO": str(error)}),
                ):
                    denied = error in (errno.EACCES, errno.EPERM)
                    nested = self.probe(["/home"])
                    self.assertEqual(nested["/home"][5], int(denied))
                    if denied:
                        self.assertEqual(nested["/home/changing"][0], "x")
                    else:
                        self.assertNotIn("/home/changing", nested)
                    direct = self.probe(["/home/changing"])
                    self.assertEqual(
                        direct["/home/changing"][0], "x" if denied else "-"
                    )
            for roots in ({"/home": True}, {"/home/changing": True}):
                with (
                    self.subTest(roots=roots),
                    patch.dict(os.environ, {"TEST_OPEN_ERRNO": str(errno.EMFILE)}),
                ):
                    self.now += 1
                    with self.assertRaises(RuntimeError) as failed:
                        space.scan(False, roots)
                    state = space.scan_state()
                    self.assertEqual(state["root"], before)
                    self.assertNotEqual(state["last"]["status"], "ok")
                    if sys.platform == "darwin":  # probe_linux.c does not say where
                        self.assertEqual(failed.exception.path, "/home/changing")
                        self.assertIn("at /home/changing", state["last"]["status"])
                    self.assertEqual(
                        space.folder("~/changing/data")["node"]["updated"], last_update
                    )

            for error in (errno.ENOENT, errno.ENOTDIR):
                with (
                    self.subTest(error=error),
                    patch.dict(os.environ, {"TEST_OPEN_ERRNO": str(error)}),
                ):
                    self.now += 1
                    space.scan(False, {"/home": True})
                    self.assertEqual(space.scan_state()["root"]["unreadable"], 0)
                    self.assertEqual(
                        space.history("~/changing/data")["points"][-1], [self.now, 0]
                    )
                self.now += 1
                space.scan(
                    True, {}
                )  # Restore this fixture for the next simulated disappearance.

    @MAC_ONLY  # the retry and the reported path live in native/probe.c
    def test_interrupted_folder_is_retried_then_kept_as_last_seen(self):
        mock_probe = self.open_errors_probe()
        self.file("home/changing/data")
        self.file("home/other/data")
        space.scan(True, {})
        kept = space.folder("~/changing")["node"]["bytes"]
        interrupted = {"TEST_OPEN_ERRNO": str(errno.EINTR)}
        tracker = space.Space()
        with patch.object(space, "probe_path", return_value=mock_probe):
            # Interruptions that pass within the retries do not show.
            for fails, ends in (("4", None), ("5", errno.EINTR)):
                with (
                    self.subTest(fails=fails),
                    patch.dict(os.environ, {**interrupted, "TEST_OPEN_FAILS": fails}),
                ):
                    if ends is None:
                        self.assertEqual(self.probe(["/home"])["/home/changing"][0], "d")
                        continue
                    with self.assertRaises(space.ProbeFailed) as failed:
                        self.probe(["/home"])
                    self.assertEqual(
                        (failed.exception.code, failed.exception.path),
                        (ends, "/home/changing"),
                    )

            # One that persists: the folder keeps its last size, the rest is read.
            self.file("home/changing/more")
            self.file("home/other/more")
            tracker.request(["/home"])
            self.now += 1
            with (
                patch.dict(os.environ, interrupted),
                self.assertLogs(level="WARNING") as logs,
            ):
                summary = tracker.run(False)
            self.assertEqual(summary["held"], ["/home/changing"])
            self.assertIn("/home/changing", logs.output[0])
            self.assertEqual(space.scan_state()["last"]["status"], "ok")
            self.assertEqual(space.folder("~/changing")["node"]["bytes"], kept)
            self.assertEqual(space.folder("~/changing/data")["node"]["updated"], self.now - 1)
            self.assertTrue(space.folder("~/other/more")["node"]["new"])
            self.assertEqual(tracker.dirty, {"/home/changing": True})

            # Held as a scan root: nothing else to read, it waits for the next scan.
            self.now += 1
            with patch.dict(os.environ, interrupted), self.assertLogs(level="WARNING"):
                summary = tracker.run(False)
            self.assertEqual((summary["roots"], summary["held"]), (0, ["/home/changing"]))
            self.assertEqual(tracker.dirty, {"/home/changing": True})

        # Once it reads again, the folder catches up.
        self.now += 1
        tracker.run(False)
        self.assertEqual(tracker.dirty, {})
        self.assertTrue(space.folder("~/changing/more")["node"]["new"])
        self.assertGreater(space.folder("~/changing")["node"]["bytes"], kept)

    def test_dirty_directory_removed_since_event_uses_nearest_recorded_parent(self):
        self.file("home/project/out/old")
        self.file("home/project/clean/keep")
        space.scan(True, {})
        tracker = space.Space()
        tracker.note(str(self.home / "project/out"), 1, 9)
        shutil.rmtree(self.home / "project/out")
        self.now += 1
        space.scan(False, {"/home/project": True})
        with storage.db() as conn:
            nodes = {r["path"]: r for r in conn.execute("SELECT * FROM node")}
        roots, pruned, _ = space.plan(False, tracker.dirty, nodes)
        self.assertEqual(roots, ["/home/project"])
        self.assertIn("/home/project/clean", {p for p, _ in pruned})
        self.file("home/project/out/rebuilt")
        self.now += 1
        self.assertEqual(tracker.run(False)["roots"], 1)
        self.assertTrue(space.folder("~/project/out/rebuilt")["node"]["new"])

    @MAC_ONLY  # consent-protected folders
    def test_dirty_path_promoted_to_a_locked_folder_respects_its_scope(self):
        self.file("home/existing")
        self.file("home/Documents/private")
        space.scan(True, {})
        self.now += 1
        space.scan(False, {"/home/Documents/no-longer-recorded": True})
        row = space.folder("~/Documents")["node"]
        self.assertEqual((row["kind"], row["bytes"]), ("s", 0))
        with self.assertRaises(ValueError):
            space.folder("~/Documents/private")

    def test_change_totals_count_topmost_listed_paths_per_direction(self):
        mib = 2**20
        sizes = {
            "/": (65, 65),
            "/a": (20, 60),
            "/a/mid": (20, 40),
            "/a/mid/leaf": (20, 40),
            "/a/b": (0, 20),
            "/ab": (45, 5),
            "/ab/one": (25, 5),
            "/ab/two": (20, 0),
        }
        at = self.now - 60
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO scan(finished,kind,status) VALUES(?,'full','ok')", (at,)
            )
            for path, (old, new) in sizes.items():
                conn.execute("INSERT INTO point(path,ts,bytes) VALUES(?,?,?)", (path, at, old * mib))
                conn.execute(
                    "INSERT INTO node(path,parent,bytes,kind,first_seen) VALUES(?,?,?,'d',?)",
                    (path, space.parent(path), new * mib, at),
                )
        result = space.changes()
        self.assertEqual(
            {s["path"] for s in result["sources"]}, set(sizes) - {"/", "/a/mid"}
        )
        self.assertEqual(result["summary"]["grew"], 40 * mib)
        self.assertEqual(result["summary"]["shrank"], -40 * mib)

    def test_compact_keeps_the_last_point_before_cutoff_for_each_path(self):
        self.now = self.now // 3600 * 3600 + 1800
        cutoff = self.now - 90 * 86400
        with storage.db() as conn:
            for path, offsets in (("/flat", [-9]), ("/changed", [-2, -50, 9, 5])):
                for offset in offsets:
                    conn.execute(
                        "INSERT INTO point(path,ts,bytes) VALUES(?,?,?)",
                        (path, cutoff + offset, 100 + offset),
                    )
            space.compact(conn, self.now)
            space.compact(conn, self.now)
            self.assertEqual(space.base_bytes(conn, "/flat", cutoff), 91)
            self.assertEqual(space.base_bytes(conn, "/changed", cutoff), 98)
            self.assertEqual(
                [
                    r[0]
                    for r in conn.execute(
                        "SELECT bytes FROM point WHERE path='/changed' ORDER BY ts"
                    )
                ],
                [98, 109],
            )
        self.assertEqual(space.history("/flat", 90)["points"], [[cutoff, 91]])

    def test_scan_reasons_and_legacy_migration(self):
        from agent import disk_status

        with storage.db() as conn:
            conn.execute("DROP TABLE scan")
            conn.execute("""CREATE TABLE scan(id INTEGER PRIMARY KEY, started INTEGER, finished INTEGER,
                            kind TEXT, roots INTEGER, entries INTEGER, files INTEGER, seconds INTEGER, status TEXT)""")
            conn.execute(
                "INSERT INTO scan(finished,kind,status) VALUES(?,'full','ok')",
                (self.now - 86500,),
            )
        storage.initialize()
        storage.initialize()
        self.assertEqual(disk_status()["scan"]["last"]["reason"], "unknown")
        self.file("home/file")
        tracker = space.Space()
        self.assertEqual(tracker.due(self.now), "full")
        self.assertEqual(tracker.run(True)["reason"], "daily")
        tracker.note(str(self.home), 2, 42)
        self.now += space.GAP_FULL_AFTER
        self.assertEqual(tracker.due(self.now), "full")
        self.assertEqual(tracker.run(True)["reason"], "event_gap")
        tracker.request_full()
        self.assertEqual(tracker.run(True)["reason"], "manual")
        tracker.request(["/home"])
        self.assertEqual(tracker.run(False)["reason"], "incremental")
        status = disk_status()["scan"]
        self.assertEqual(status["last"]["reason"], "incremental")
        self.assertEqual(status["last_full"]["reason"], "manual")

        if sys.platform != "darwin":
            return  # Full Disk Access is macOS-only
        # An inconclusive check after restart keeps the last confirmed scope.
        storage.status("fda", "on")
        tracker = space.Space()
        with patch.object(space, "full_disk_access", return_value=None):
            tracker.check_access(self.now)
        self.assertTrue(tracker.fda)
        self.assertIsNone(tracker.due(self.now))
        self.now += space.FDA_EVERY
        with (
            patch.object(space, "full_disk_access", return_value=False),
            patch.object(tracker, "prompt_once"),
        ):
            tracker.check_access(self.now)
        self.assertEqual(tracker.due(self.now), "full")
        self.assertEqual(tracker.run(True)["reason"], "access_change")
        self.assertEqual(disk_status()["scan"]["last"]["reason"], "access_change")

    def test_apply_preserves_concurrent_first_seen_corrections_and_inserts(self):
        self.file("home/known")
        space.scan(True, {})
        self.now += 60
        self.file("home/new")
        self.file("home/undated")
        original = space.run_probe
        earlier = self.now - 1234

        def correct_after_snapshot(*args):
            rows = original(*args)
            with storage.db() as conn:
                conn.execute("UPDATE node SET first_seen=0 WHERE path='/home/known'")
                conn.execute(
                    "INSERT INTO node(path,first_seen) VALUES('/home/new',?)",
                    (earlier,),
                )
                conn.execute("INSERT INTO node(path) VALUES('/home/undated')")
            return rows

        with patch.object(space, "run_probe", side_effect=correct_after_snapshot):
            space.scan(True, {})
        self.assertEqual(space.folder("~/known")["node"]["first_seen"], 0)
        self.assertEqual(space.folder("~/new")["node"]["first_seen"], earlier)
        self.assertEqual(space.folder("~/undated")["node"]["first_seen"], self.now)

    def test_probe_accepts_a_final_control_record_without_nul(self):
        self.file("home/tracked")
        payload = space.control(["/home"], ["/home/tracked"], [], [])
        with (
            patch.object(space, "MIN_BYTES", 2**20),
            patch.dict(os.environ, {"MallocPreScribble": "1"}),
        ):
            framed = space.run_probe(payload, 10, lambda _: None)
            final_at_eof = space.run_probe(payload[:-1], 10, lambda _: None)
        self.assertEqual(final_at_eof, framed)
        self.assertIn("/home/tracked", [row[1] for row in final_at_eof])
