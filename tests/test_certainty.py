"""Certainty and basis of change entries, the unseen rows and hidden space.

Scans run on temporary folders only; the history rules use synthetic rows in
a temporary database.
"""

import asyncio
import contextlib
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
import alerts
import certainty
import cleanup
import ledger
import space
import storage

KiB = 1024
MiB = 2**20
GiB = 2**30
DAY = 86400
# A whole hour plus ten minutes, so the start of a 24-hour or 7-day window
# sits ten minutes into its hour.
NOW = 1_800_000_600
# FSEvents watches the whole volume; inotify only the recorded folders, so on
# Linux a change may date from the full scan before (see the Linux test).
FSEVENTS = unittest.skipIf(storage.LINUX, "FSEvents timing; inotify differs")
MAC_ONLY = unittest.skipIf(storage.LINUX, "macOS only")


def by_path(result):
    return {s["path"]: s for s in result["sources"] if not s.get("synthetic")}


class ScanCertaintyTests(unittest.TestCase):
    """Real scans of temporary folders, as in test_know."""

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
            (space, "CHANGE_FLOOR", 1),
        ):
            self.stack.enter_context(patch.object(module, key, value))
        self.stack.enter_context(patch("time.time", side_effect=lambda: self.now))
        storage.initialize()

    def file(self, rel, kib=16):
        path = self.volume / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("ab") as f:
            f.write(os.urandom(kib * KiB))
        return path

    def key(self, rel):
        return space.from_disk(str(self.volume / rel))

    def rescan(self):
        self.now += 60
        space.scan(True, {})
        return space.changes("24h", 100)

    def test_complete_walks_are_measured_and_unreadable_ones_estimates(self):
        for folder in ("home/open", "home/closed"):
            self.file(f"{folder}/x")
            self.file(f"{folder}/y")
        locked = self.home / "closed/locked"
        locked.mkdir()
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o700)
        space.scan(True, {})
        for folder in ("home/open", "home/closed"):
            self.file(f"{folder}/x", kib=64)
            self.file(f"{folder}/y", kib=64)
        entries = by_path(self.rescan())

        both = entries[self.key("home/open")]
        self.assertEqual(both["certainty"], "measured")
        self.assertEqual(both["basis"], "Scanned completely at both ends")
        self.assertEqual(entries[self.key("home/open/x")]["certainty"], "measured")
        partial = entries[self.key("home/closed")]
        self.assertEqual(partial["certainty"], "estimate")
        self.assertIn("1 item inside can't be read", partial["basis"])
        # The home folder holds the unreadable folder too.
        self.assertEqual(entries[self.key("home")]["certainty"], "estimate")
        self.assertTrue(all(s["basis"] for s in entries.values()))

    @MAC_ONLY  # consent-protected folders
    def test_protected_folders_not_allowed_then_newly_readable(self):
        self.file("home/Desktop/notes")
        for folder in ("home/a", "home/c"):
            self.file(f"{folder}/x")
        space.scan(True, {})
        for folder in ("home/a", "home/c"):
            self.file(f"{folder}/x", kib=64)
        entries = by_path(self.rescan())
        home = entries[self.key("home")]
        self.assertEqual(home["certainty"], "estimate")
        self.assertIn("protected folders not allowed yet", home["basis"])
        self.assertEqual(entries[self.key("home/a/x")]["certainty"], "measured")

        # Allowing Desktop reveals it; it counts from then, and the home
        # folder's history treats it as unchanged before.
        space.set_protected(["desktop"], True)
        self.now += 60
        space.scan(True, {})
        self.file("home/Desktop/notes", kib=64)
        self.file("home/Desktop/more", kib=64)
        self.file("home/a/x", kib=128)
        entries = by_path(self.rescan())
        desktop = entries[self.key("home/Desktop")]
        self.assertEqual(desktop["certainty"], "estimate")
        self.assertTrue(desktop["basis"].startswith("Readable only since"))
        self.assertEqual(desktop["delta"], 128 * KiB)
        home = entries[self.key("home")]
        self.assertEqual(home["certainty"], "estimate")
        self.assertIn("Items inside became readable", home["basis"])

    def test_folded_entries_and_folders_that_leave_out_a_move_are_likely(self):
        clone = "home/X/com.google.Chrome.code_sign_clone"
        old = self.volume / clone / "code_sign_clone.6EVaet"
        for i in range(3):
            self.file(f"{clone}/code_sign_clone.6EVaet/App/part{i}")
        for i in range(3):
            self.file(f"home/a/proj/f{i}")
        self.file("home/a/keep1")
        self.file("home/a/keep2")
        self.file("home/b/stay")
        space.scan(True, {})
        shutil.rmtree(old)
        for i in range(4):
            self.file(f"{clone}/code_sign_clone.ZhpLH4/App/part{i}")
        os.rename(self.home / "a/proj", self.home / "b/proj")
        self.file("home/a/keep1", kib=64)
        self.file("home/a/keep2", kib=64)
        result = self.rescan()
        entries = by_path(result)

        replaced = entries[self.key(clone) + "/code_sign_clone.*"]
        self.assertEqual(
            (replaced["change"], replaced["certainty"]), ("churn", "likely")
        )
        self.assertEqual(
            replaced["basis"],
            "1 old and 1 new items paired by their name pattern; sizes scanned",
        )
        moved = entries[self.key("home/b/proj")]
        self.assertEqual((moved["change"], moved["certainty"]), ("moved", "likely"))
        self.assertIn("Paired as one move", moved["basis"])
        # ~/a grew by keep1 and keep2; its change leaves out the inferred move.
        left = entries[self.key("home/a")]
        self.assertEqual(left["delta"], 128 * KiB)
        self.assertEqual(left["certainty"], "likely")
        self.assertIn("Leaves out a move", left["basis"])
        # Internal fields do not leak.
        for entry in result["sources"]:
            self.assertFalse({"members", "members_count", "via_move"} & set(entry))

    def test_mcp_folder_changes_carry_certainty_and_say_so(self):
        self.file("home/a/x")
        space.scan(True, {})
        self.file("home/a/x", kib=64)
        self.now += 60
        space.scan(True, {})
        listed = agent.folder_changes("24h", 20)["sources"]
        self.assertTrue(listed)
        for entry in listed:
            self.assertIn(entry["certainty"], certainty.LEVELS)
            self.assertTrue(entry["basis"])
        tools = {t.name: t for t in asyncio.run(agent.mcp.list_tools())}
        for name in ("folder_changes", "hidden_space", "weekly_digest"):
            self.assertIn("certainty", tools[name].description)
        self.assertIn("do not state an estimate", tools["folder_changes"].description)

    @MAC_ONLY  # snapshots, purgeable space and APFS volumes
    def test_hidden_space_parts_say_what_was_seen(self):
        self.file("home/Library/Preferences/settings")
        locked = self.home / "Library/Mail"
        locked.mkdir(parents=True)
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o700)
        self.file("home/data", kib=64)
        space.scan(True, {})
        scanned = space.scan_state()["root"]["bytes"]
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO sample VALUES(?,?,?,?,?,?)",
                (self.now, 500 * GiB, scanned + 80 * GiB, 70 * GiB, 300, 1),
            )

        def probe(snapshots, opened):
            volumes = [
                {"name": "Data", "roles": ["Data"], "used": 0, "data": True},
                {"name": "VM", "roles": ["VM"], "used": 2 * GiB, "data": False},
            ]
            return {
                "updated": self.now,
                "device": "disk3s5",
                "container": {"volumes": volumes, "others": 2 * GiB},
                "snapshots": snapshots,
                "swap": {"total": GiB, "used": 512 * MiB, "free": 0},
                "purgeable": {"bytes": 3 * GiB, "important": 0, "free": 0},
                "open_deleted": opened,
                "errors": {},
            }

        logical = [{"path": "/x", "bytes": MiB, "allocated": False, "process": "p"}]
        allocated = [{"path": "/y", "bytes": MiB, "allocated": True, "process": "p"}]
        snap = [{"name": "com.apple.TimeMachine.2026-11-30-101010.local"}]
        cases = (
            (snap, logical, "unknown", "estimate"),
            ([], allocated, "measured", "measured"),
            (None, None, "unknown", "unknown"),
        )
        for snapshots, opened, snap_level, open_level in cases:
            with patch.object(ledger, "collect", return_value=probe(snapshots, opened)):
                data = ledger.get(refresh=True)
            parts = {p["key"]: p for p in data["parts"]}
            self.assertEqual(parts["unreadable"]["certainty"], "unknown")
            self.assertIn("denied", parts["unreadable"]["basis"])
            self.assertEqual(parts["protected"]["certainty"], "measured")
            self.assertEqual(parts["snapshots"]["certainty"], snap_level)
            self.assertEqual(parts["open_deleted"]["certainty"], open_level)
            self.assertEqual(parts["unexplained"]["certainty"], "unknown")
            self.assertEqual(data["certainty"], "measured")
            self.assertEqual(data["purgeable"]["certainty"], "measured")
            self.assertIn("macOS reported", data["purgeable"]["basis"])
            self.assertEqual(data["swap"]["certainty"], "measured")
            self.assertIn("vm.swapusage", data["swap"]["basis"])
            for volume in data["container"]["volumes"]:
                self.assertEqual(volume["certainty"], "measured")
        if parts["snapshots"]["count"] is None:
            self.assertIn("did not list", parts["snapshots"]["basis"])
        # The MCP tool returns the same parts.
        with patch.object(ledger, "collect", return_value=probe(snap, allocated)):
            parts = agent.hidden_space(refresh=True)["parts"]
        self.assertTrue(all(p["certainty"] in certainty.LEVELS for p in parts))
        self.assertTrue(all(p["basis"] for p in parts))
        # A capped part (more than the residual) is an estimate.
        capped = {"key": "open_deleted", "bytes": 5, "capped": True}
        self.assertEqual(certainty.hidden_part(capped)[0], "estimate")


class HistoryCertaintyTests(unittest.TestCase):
    """History rules on synthetic rows: thresholds, start sizes, unseen rows."""

    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        home = tmp / "home"
        home.mkdir()
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "HOME", home))
            self.stack.enter_context(patch.object(module, "STATE", tmp / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(tmp)))
        self.send = self.stack.enter_context(
            patch.object(alerts, "send", return_value=True)
        )
        self.stack.enter_context(patch("time.time", return_value=NOW))
        storage.initialize()
        self.scan(NOW - 10 * DAY, "full", "daily")  # coverage

    # ---- fixtures -----------------------------------------------------------
    def node(self, path, size, points=(), unreadable=0, first_seen=NOW - 20 * DAY):
        with storage.db() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO node(path,parent,kind,bytes,files,dirs,unreadable,mtime,
                   first_seen,updated,pbytes) VALUES(?,?,'d',?,0,0,?,0,?,?,?)""",
                (path, space.parent(path), size, unreadable, first_seen, NOW, size),
            )
        self.points(path, points)
        return path

    def points(self, path, points):
        with storage.db() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO point(path,ts,bytes) VALUES(?,?,?)",
                [(path, ts, b) for ts, b in points],
            )

    def scan(
        self,
        finished,
        kind="incremental",
        reason="incremental",
        started=None,
        attributed=None,
    ):
        with storage.db() as conn:
            conn.execute(
                """INSERT INTO scan(started,finished,kind,status,reason,attributed)
                   VALUES(?,?,?,'ok',?,?)""",
                (
                    finished - 5 if started is None else started,
                    finished,
                    kind,
                    reason,
                    attributed,
                ),
            )

    def samples(self, start, end, used, free=lambda ts: 100 * GiB, skip=()):
        rows = []
        for ts in range(int(start), int(end) + 1, 300):
            if any(a < ts < b for a, b in skip):
                continue
            rows.append((ts, 500 * GiB, used(ts), free(ts), 300, 0))
        with storage.db() as conn:
            conn.executemany("INSERT OR REPLACE INTO sample VALUES(?,?,?,?,?,?)", rows)

    def entry(self, path, window="24h"):
        return by_path(space.changes(window, 100))[path]

    # ---- start and end sizes ------------------------------------------------
    def test_items_crossing_the_recording_threshold(self):
        # New items count from zero; up to 16 MiB of them may be older.
        self.node(
            "/home/small", 100 * MiB, [(NOW - 3600, 100 * MiB)], first_seen=NOW - 3600
        )
        self.node("/home/large", GiB, [(NOW - 3600, GiB)], first_seen=NOW - 3600)
        # Gone: deleted, or shrunk below the threshold and no longer recorded.
        self.points("/home/deleted", [(NOW - 3 * DAY, GiB), (NOW - 3600, 0)])
        self.points("/home/shrunk", [(NOW - 3 * DAY, 20 * MiB), (NOW - 3600, 3 * MiB)])
        entries = by_path(space.changes("24h", 100))
        small, large = entries["/home/small"], entries["/home/large"]
        self.assertEqual((small["new"], small["certainty"]), (True, "estimate"))
        self.assertEqual(
            small["basis"], "Under 16 MiB or absent at the start; counted from zero"
        )
        self.assertEqual(large["certainty"], "measured")
        self.assertTrue(large["basis"].startswith("New: under 16 MiB"))
        deleted, shrunk = entries["/home/deleted"], entries["/home/shrunk"]
        self.assertEqual(deleted["certainty"], "measured")
        self.assertEqual(deleted["basis"], "Recorded at the start; deleted since")
        self.assertEqual(shrunk["certainty"], "estimate")
        self.assertIn("Shrank to 3 MiB", shrunk["basis"])

    def test_start_size_from_thinned_hourly_history(self):
        at = NOW - 7 * DAY
        self.scan(NOW - 3600, "full", "daily")  # compaction thinned the week
        # The kept point of the window's first hour lies after its start: the
        # size at the start may have been anywhere up to it.
        self.node(
            "/home/hourly",
            3 * GiB,
            [(at - 7200, GiB), (at + 600, 2 * GiB), (NOW - DAY // 2, 3 * GiB)],
        )
        # Its first change after the start is in the next hour: exact.
        self.node(
            "/home/exact",
            3 * GiB,
            [(at - 7200, GiB), (at + 3600, 2 * GiB), (NOW - DAY, 3 * GiB)],
        )
        # Within the hour, but too small to matter.
        self.node(
            "/home/close",
            3 * GiB,
            [(at - 7200, GiB), (at + 600, GiB + 10 * MiB), (NOW - DAY, 3 * GiB)],
        )
        entries = by_path(space.changes("7d", 100))
        hourly = entries["/home/hourly"]
        self.assertEqual(hourly["certainty"], "estimate")
        self.assertEqual(
            hourly["basis"], "Start size from hourly history; up to 1 GiB uncertain"
        )
        self.assertEqual(entries["/home/exact"]["certainty"], "measured")
        self.assertEqual(entries["/home/close"]["certainty"], "measured")
        # The 24-hour window never reaches thinned history.
        day = self.entry("/home/hourly")
        self.assertEqual((day["delta"], day["certainty"]), (GiB, "measured"))

    def found_after(
        self, gap, resumed_for=120, kind="incremental", reason="incremental"
    ):
        """A change first recorded by a scan shortly after the window start;
        gap: whether watching paused across the start."""
        at = NOW - DAY
        skip = [(at - 7200, at + 7200)] if gap else []
        self.samples(NOW - 3 * DAY, NOW, lambda ts: 200 * GiB, skip=skip)
        self.scan(at - 7300)
        found = at + 7200 + resumed_for
        self.scan(found, kind, reason)
        self.node("/home/big", 2 * GiB, [(NOW - 3 * DAY, GiB), (found, 2 * GiB)])
        return self.entry("/home/big")

    @FSEVENTS
    def test_a_change_found_after_a_pause_in_watching(self):
        entry = self.found_after(gap=True)
        self.assertEqual(entry["certainty"], "estimate")
        self.assertIn("after a pause in watching", entry["basis"])
        self.assertIn("up to 1 GiB of it may predate the period", entry["basis"])

    @FSEVENTS
    def test_a_change_found_while_watching_is_measured(self):
        # No pause: FSEvents marked it, the scan followed within minutes.
        self.assertEqual(self.found_after(gap=False)["certainty"], "measured")

    @FSEVENTS
    def test_a_change_found_long_after_watching_resumed_is_measured(self):
        entry = self.found_after(gap=True, resumed_for=3600)
        self.assertEqual(entry["certainty"], "measured")

    @FSEVENTS
    def test_a_change_found_by_the_full_scan_after_dropped_events(self):
        entry = self.found_after(gap=False, kind="full", reason="event_gap")
        self.assertEqual(entry["certainty"], "estimate")
        self.assertIn("after macOS dropped file events", entry["basis"])

    @unittest.skipUnless(storage.LINUX, "inotify watches only recorded folders")
    def test_on_linux_a_change_may_date_from_the_full_scan_before(self):
        at = NOW - DAY
        self.samples(NOW - 3 * DAY, NOW, lambda ts: 200 * GiB)
        found = at + 7200
        self.scan(found)
        self.node("/home/big", 2 * GiB, [(NOW - 3 * DAY, GiB), (found, 2 * GiB)])
        entry = self.entry("/home/big")
        self.assertEqual(entry["certainty"], "estimate")
        self.assertIn("inotify does not watch every folder", entry["basis"])
        self.assertIn("up to 1 GiB of it may predate the period", entry["basis"])
        # A full scan inside the period bounds when it happened.
        self.scan(at + 3600, "full", "daily", started=at + 600)
        self.assertEqual(self.entry("/home/big")["certainty"], "measured")

    # ---- what no scanned folder explains ------------------------------------
    def unseen(
        self, used_growth, scanned_growth, last_scan=NOW - 600, attributed=None, **kw
    ):
        """Root grew scanned_growth two hours ago; used grew used_growth."""
        self.scan(last_scan, attributed=attributed)
        self.node(
            "/",
            100 * GiB + scanned_growth,
            [(NOW - 3 * DAY, 100 * GiB), (NOW - 7200, 100 * GiB + scanned_growth)],
        )
        self.samples(
            NOW - 3 * DAY,
            NOW,
            lambda ts: 200 * GiB + (used_growth if ts >= NOW - 7200 else 0),
            **kw,
        )
        result = space.changes("24h", 100)
        rows = [s for s in result["sources"] if s.get("kind") == "unseen"]
        return result, rows

    def test_growth_no_scanned_folder_explains_is_one_unknown_row(self):
        result, [row] = self.unseen(5 * GiB, GiB)
        self.assertEqual(row["delta"], 4 * GiB)
        self.assertEqual(
            (row["certainty"], row["name"], row["synthetic"], row["path"]),
            ("unknown", "Not seen in any scanned folder", True, None),
        )
        if storage.LINUX:  # no clones or snapshots
            self.assertIn("Home file system used +5 GiB, scanned folders +1 GiB", row["basis"])
            self.assertIn("unreadable folders, deleted files still open", row["basis"])
            self.assertNotIn("snapshot", row["basis"])
        else:
            self.assertIn("Data volume used +5 GiB, scanned folders +1 GiB", row["basis"])
            self.assertIn("local snapshots", row["basis"])
        self.assertEqual(result["summary"]["unseen"], 4 * GiB)
        # Synthetic rows do not count as scanned growth.
        self.assertEqual(result["summary"]["grew"], 0)
        # The MCP tool lists it too.
        listed = agent.folder_changes("24h", 20)["sources"]
        self.assertIn("unseen", [s["kind"] for s in listed])

    def test_freed_outside_scanned_folders(self):
        _, [row] = self.unseen(0, GiB)
        self.assertEqual(row["delta"], -GiB)
        self.assertEqual(row["name"], "Freed outside scanned folders")
        # Scans that did not record sizes compare by du, which counts clones in full.
        if storage.LINUX:  # du is Size there
            self.assertIn("Freed where Diskline can't see", row["basis"])
            self.assertNotIn("clone", row["basis"])
        else:
            self.assertIn("by du, which counts every clone in full", row["basis"])
            self.assertIn("New clones take no space", row["basis"])
        self.assertEqual(row["scanned_basis"], "bytes")
        self.assertNotIn("hard links", row["basis"])
        # It stands for no folder: every label field is there, and null.
        for key in ("label", "category", "note", "label_source", "label_path"):
            self.assertIn(key, row)
            self.assertIsNone(row[key], key)

    def test_unseen_space_compares_sizes_when_both_scans_recorded_them(self):
        # du grew 4 GiB, 3 GiB of it new clones; the disk used 1 GiB more.
        self.scan(NOW - DAY - 60, attributed=100 * GiB)
        result, rows = self.unseen(GiB, 4 * GiB, attributed=101 * GiB)
        self.assertEqual(rows, [])
        self.assertEqual(result["summary"]["unseen"], 0)
        self.assertEqual(result["summary"]["unseen_basis"], "attributed")
        # Deleting 3 GiB of clones moves du only; Size growth the disk did not
        # see still shows.
        result, [row] = self.unseen(0, -3 * GiB, attributed=100 * GiB + 512 * MiB)
        self.assertEqual(row["delta"], -512 * MiB)
        self.assertIn(
            "scanned folders +512 MiB."
            if storage.LINUX
            else "scanned folders +512 MiB by Size (each block once)",
            row["basis"],
        )
        self.assertEqual(row["scanned_basis"], "attributed")

    def test_unseen_space_falls_back_to_du_without_a_size_at_either_end(self):
        self.scan(NOW - DAY - 60)  # recorded before sizes: no attributed
        result, [row] = self.unseen(0, -3 * GiB, attributed=100 * GiB)
        self.assertEqual(row["delta"], 3 * GiB)
        self.assertEqual(row["name"], "Not seen in any scanned folder")
        if storage.LINUX:
            self.assertNotIn("clone", row["basis"])
        else:
            self.assertIn("Deleted clones free nothing", row["basis"])
        self.assertEqual(result["summary"]["unseen_basis"], "bytes")

    def test_small_differences_are_not_listed(self):
        result, rows = self.unseen(GiB + 300 * MiB, GiB)
        self.assertEqual(rows, [])
        self.assertEqual(result["summary"]["unseen"], 300 * MiB)

    def test_changes_since_the_last_scan_are_not_unseen(self):
        # Used grew after the last scan: the scan has not seen it yet, so the
        # comparison stops at the scan's moment.
        self.scan(NOW - 3600)
        self.node("/", 101 * GiB, [(NOW - 3 * DAY, 100 * GiB), (NOW - 7200, 101 * GiB)])
        self.samples(
            NOW - 3 * DAY,
            NOW,
            lambda ts: (
                200 * GiB
                + (GiB if ts >= NOW - 7200 else 0)
                + (3 * GiB if ts >= NOW - 1800 else 0)
            ),
        )
        result = space.changes("24h", 100)
        self.assertEqual(result["summary"]["unseen"], 0)
        self.assertNotIn("unseen", [s["kind"] for s in result["sources"]])
        self.assertEqual(result["summary"]["volume_delta"], 4 * GiB)

    def test_a_sleep_gap_at_the_window_start_is_not_unseen_growth(self):
        at = NOW - DAY
        # Asleep across the start: both histories hold their last values
        # before the gap; what changed during sleep shows on both sides after.
        self.scan(NOW - 600)
        self.node(
            "/",
            102 * GiB,
            [(NOW - 3 * DAY, 100 * GiB), (at + 3 * 3600 + 300, 102 * GiB)],
        )
        self.samples(
            NOW - 3 * DAY,
            NOW,
            lambda ts: 200 * GiB + (2 * GiB if ts > at else 0),
            skip=[(at - 3 * 3600, at + 3 * 3600)],
        )
        result = space.changes("24h", 100)
        self.assertEqual(result["summary"]["unseen"], 0)
        self.assertNotIn("unseen", [s["kind"] for s in result["sources"]])

    def test_no_sample_near_the_last_scan_means_no_comparison(self):
        result, rows = self.unseen(5 * GiB, GiB, skip=[(NOW - 2400, NOW + 1)])
        self.assertEqual(rows, [])
        self.assertIsNone(result["summary"]["unseen"])

    @unittest.skipUnless(storage.LINUX, "total less used and free")
    def test_on_linux_the_root_reserve_is_no_other_volume(self):
        self.node("/", 100 * GiB, [(NOW - 3 * DAY, 100 * GiB)])
        self.scan(NOW - 600)
        self.samples(
            NOW - 3 * DAY,
            NOW,
            lambda ts: 200 * GiB,
            free=lambda ts: 100 * GiB - (3 * GiB if ts >= NOW - 3600 else 0),
        )
        result = space.changes("24h", 100)
        self.assertEqual([s for s in result["sources"] if s.get("synthetic")], [])
        self.assertIsNone(result["summary"]["other_volumes"])

    @MAC_ONLY
    def test_other_volumes_change_is_measured_by_macos(self):
        self.node("/", 100 * GiB, [(NOW - 3 * DAY, 100 * GiB)])
        self.scan(NOW - 600)
        # Free space fell 3 GiB while Data used stayed: the other volumes grew.
        self.samples(
            NOW - 3 * DAY,
            NOW,
            lambda ts: 200 * GiB,
            free=lambda ts: 100 * GiB - (3 * GiB if ts >= NOW - 3600 else 0),
        )
        result = space.changes("24h", 100)
        [row] = [s for s in result["sources"] if s.get("synthetic")]
        self.assertEqual(
            (row["kind"], row["certainty"], row["delta"]),
            ("volumes", "measured", 3 * GiB),
        )
        self.assertIn("macOS reported", row["basis"])
        self.assertIn("can't see which files", row["basis"])
        self.assertEqual(row["bytes"], 203 * GiB)
        self.assertEqual(row["spark"][-1][1], 203 * GiB)
        self.assertEqual(result["summary"]["other_volumes"], 3 * GiB)

    # ---- alerts and digest --------------------------------------------------
    def test_growth_alert_hedges_an_estimate_and_skips_unseen_rows(self):
        self.node(
            "/home/lib",
            13 * GiB,
            [(NOW - 2 * DAY, GiB), (NOW - 60, 13 * GiB)],
            unreadable=5,
        )
        self.node("/", 13 * GiB, [(NOW - 2 * DAY, GiB), (NOW - 60, 13 * GiB)])
        self.scan(NOW - 60)
        # 15 GiB more on the volume than the scans saw: not one folder.
        self.samples(
            NOW - 3 * DAY,
            NOW,
            lambda ts: 200 * GiB + (27 * GiB if ts >= NOW - 600 else 0),
        )
        sent = alerts.check(
            NOW,
            alerts.settings() | {"forecast_days": 0, "free_gib": 0, "free_percent": 0},
        )
        self.assertEqual(
            [a["message"] for a in sent],
            [
                "~/lib grew about 12 GiB in 24 hours (estimate: 5 items inside can't be read)."
            ],
        )

    def test_digest_hedges_entries_and_lists_unseen_rows(self):
        def source(rel, delta, level, **extra):
            return {
                "path": f"/home/{rel}",
                "kind": "d",
                "delta": delta,
                "bytes": abs(delta),
                "label": None,
                "certainty": level,
                "basis": f"{level} basis",
            } | extra

        listed = {
            "baseline": NOW - 7 * DAY,
            "sources": [
                source("a", 3 * GiB, "measured"),
                source("b", 2 * GiB, "estimate"),
                source("c.Ab3d9F", GiB, "likely", change="churn", pattern="c.*"),
                source("d", -GiB, "measured"),
                {
                    "path": None,
                    "kind": "unseen",
                    "synthetic": True,
                    "name": "Not seen in any scanned folder",
                    "delta": 4 * GiB,
                    "bytes": None,
                    "certainty": "unknown",
                    "basis": "unknown basis",
                },
                {
                    "path": None,
                    "kind": "volumes",
                    "synthetic": True,
                    "name": "Other volumes",
                    "delta": 2 * GiB,
                    "bytes": 30 * GiB,
                    "certainty": "measured",
                    "basis": "macOS basis",
                },
            ],
        }
        with patch.object(space, "changes", return_value=listed):
            digest = alerts.build_digest(NOW)
        self.assertIn(
            "Grew most: ~/a +3 GiB, ~/b about +2 GiB, ~/c.* +1 GiB (likely).",
            digest["lines"],
        )
        why = (
            "unreadable folders, deleted files still open and the like"
            if storage.LINUX
            else "clones, which du counts in full, local snapshots, unreadable folders and the like"
        )
        self.assertIn(
            f"Not seen in any scanned folder: +4 GiB, cause unknown ({why}).",
            digest["lines"],
        )
        # Compared by Size, clones no longer read as unseen space.
        self.assertEqual(
            alerts.unseen_line(listed["sources"][4] | {"scanned_basis": "attributed"}),
            f"Not seen in any scanned folder: +4 GiB, cause unknown ({why})."
            if storage.LINUX
            else "Not seen in any scanned folder: +4 GiB, cause unknown (local snapshots, unreadable folders, edited clones and the like).",
        )
        self.assertIn(
            "Other volumes +2 GiB, reported by macOS; Diskline can't see which files.",
            digest["lines"],
        )
        self.assertEqual(
            [(g["path"], g["certainty"]) for g in digest["grew"]],
            [
                ("/home/a", "measured"),
                ("/home/b", "estimate"),
                ("/home/c.Ab3d9F", "likely"),
            ],
        )
        self.assertEqual(
            [(u["kind"], u["certainty"]) for u in digest["unseen"]],
            [("unseen", "unknown"), ("volumes", "measured")],
        )

    def test_came_back_matches_are_likely(self):
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,'')",
                (NOW - 3 * DAY, "manual", "~/Downloads/big", 2 * GiB, "trashed"),
            )
        self.node(
            "/home/Downloads/big", int(1.5 * GiB), [(NOW - 3 * DAY + 600, 100 * MiB)]
        )
        [back] = alerts.came_back(NOW)
        self.assertEqual(back["certainty"], "likely")
        self.assertEqual(
            back["basis"], "Matched to the cleanup by folder; regrowth scanned"
        )
        self.assertNotIn("command", back)


class LevelTests(unittest.TestCase):
    def test_the_weakest_reason_wins(self):
        reasons = [
            ("measured", "a"),
            ("likely", "b"),
            ("estimate", "c"),
            ("estimate", "d"),
            ("likely", "e"),
        ]
        self.assertEqual(certainty.pick(reasons), ("estimate", "c"))
        self.assertEqual(certainty.pick([("measured", "x")]), ("measured", "x"))

    def test_a_tenth_of_the_change_is_material(self):
        self.assertTrue(certainty.material(16 * MiB, 100 * MiB))
        self.assertFalse(certainty.material(16 * MiB, 200 * MiB))
        self.assertFalse(certainty.material(MiB // 2, 0))


if __name__ == "__main__":
    unittest.main()
