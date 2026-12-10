"""Attributed, du and exclusive sizes on real scans of temporary APFS folders.

On Linux the clone tests are skipped (no clones there); hard links, the
migration and the hidden-space residual run against the Linux scanner."""

import contextlib
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import certainty
import explain
import ledger
import space
import storage

KiB = 1024


class SizeTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.volume = tmp / "volume"
        self.home = self.volume / "home"
        self.home.mkdir(parents=True)
        self.state = tmp / "state"
        self.now = int(time.time())
        for module, key, value in (
            (storage, "STATE", self.state),
            (storage, "HOME", self.home),
            (space, "DATA", str(self.volume)),
            (space, "MIN_BYTES", 1),
            (space, "DROP_BYTES", 1),
            (space, "POINT_STEP", 1),
        ):
            self.stack.enter_context(patch.object(module, key, value))
        self.stack.enter_context(patch("time.time", side_effect=lambda: self.now))
        storage.initialize()

    # ---- helpers --------------------------------------------------------------
    def file(self, rel, kib=64):
        path = self.volume / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(kib * KiB))
        return path

    def clone(self, source, rel):
        if sys.platform != "darwin":  # GNU cp -c preserves SELinux context instead
            self.skipTest("Linux has no APFS clones")
        target = self.volume / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        done = subprocess.run(
            ["/bin/cp", "-c", source, target], capture_output=True, check=False
        )
        if done.returncode:
            self.skipTest("The temporary volume cannot clone files (not APFS)")
        return target

    def edit(self, path, offset=8 * KiB, length=4 * KiB):
        with open(path, "r+b") as handle:
            handle.seek(offset)
            handle.write(os.urandom(length))

    def allocated(self, path):
        return os.lstat(path).st_blocks * 512

    def private(self, path):
        """Private bytes from the before-delete size check, an independent walk."""
        measured = explain.size(space.from_disk(str(path)), [], explain.Budget(10))
        self.assertEqual(measured["basis"], "private")
        return measured["frees"]

    def row(self, rel):
        path = "/" if rel == "/" else "/" + rel
        with storage.db() as conn:
            found = conn.execute(
                "SELECT bytes,attributed_bytes,exclusive_bytes FROM node WHERE path=?",
                (path,),
            ).fetchone()
        return tuple(found) if found else None

    def full(self):
        self.now += 60
        return space.scan(True, {})

    def incremental(self, *folders):
        self.now += 60
        return space.scan(False, {"/" + f: False for f in folders})

    # ---- full scans -----------------------------------------------------------
    def test_full_clone_inside_one_folder_counts_once(self):
        orig = self.file("one/orig.bin")
        self.clone(orig, "one/copy.bin")
        self.full()
        a = self.allocated(orig)
        self.assertEqual(self.row("one"), (2 * a, a, a))
        # The original owns the data; the copy shares all of it and frees nothing.
        self.assertEqual(self.row("one/orig.bin"), (a, a, 0))
        self.assertEqual(self.row("one/copy.bin"), (a, 0, 0))
        root = self.row("/")
        self.assertEqual(root[0] - root[1], a)  # du counts the copy, attributed not

    def test_clone_across_two_folders(self):
        orig = self.file("left/orig.bin")
        self.clone(orig, "right/copy.bin")
        self.full()
        a = self.allocated(orig)
        self.assertEqual(self.row("left"), (a, a, 0))
        self.assertEqual(self.row("right"), (a, 0, 0))
        # Deleting both folders frees the data once: exclusive at their parent.
        self.assertEqual(self.row("/"), (2 * a, a, a))

    def test_clone_then_partial_modification(self):
        orig = self.file("edit/orig.bin", kib=256)
        copy = self.clone(orig, "edit/copy.bin")
        self.edit(copy)
        self.full()
        a = self.allocated(orig)
        p_orig, p_copy = self.private(orig), self.private(copy)
        self.assertGreater(p_copy, 0)
        self.assertLess(p_copy, a)
        # Each keeps its private bytes and half of what it shares.
        expect_orig = p_orig + (a - p_orig) // 2
        expect_copy = p_copy + (self.allocated(copy) - p_copy) // 2
        self.assertEqual(self.row("edit/orig.bin")[1:], (expect_orig, p_orig))
        self.assertEqual(self.row("edit/copy.bin")[1:], (expect_copy, p_copy))
        du, attributed, exclusive = self.row("edit")
        self.assertEqual(du, a + self.allocated(copy))
        self.assertEqual(attributed, expect_orig + expect_copy)
        # One copy and its original: half of the shared blocks each is exact.
        self.assertEqual(attributed, a + p_copy)
        # The shared part of partly shared files never counts as exclusive.
        self.assertEqual(exclusive, p_orig + p_copy)

    def test_family_with_one_edited_member_keeps_the_rest_exact(self):
        orig = self.file("fam/orig.bin", kib=256)
        self.clone(orig, "fam/full.bin")
        edited = self.clone(orig, "fam/edited.bin")
        self.edit(edited)
        self.full()
        a = self.allocated(orig)
        self.assertEqual(self.row("fam/orig.bin")[1:], (a, 0))
        self.assertEqual(self.row("fam/full.bin")[1:], (0, 0))
        p = self.private(edited)
        self.assertEqual(self.row("fam/edited.bin")[1:], (p + (a - p) // 2, p))
        # The family's data counts once and is freed with the folder.
        self.assertEqual(self.row("fam")[2], a + p)
        # The edited copy got a clone ID of its own: nothing says it shares
        # with this family, so it keeps half its shared part as if it shared
        # with one other file. Size is too high by that half.
        self.assertEqual(self.allocated(edited), a)
        self.assertEqual(self.row("fam")[1], a + p + (a - p) // 2)

    def test_an_edited_original_leaves_its_shared_part_to_its_full_copies(self):
        orig = self.file("A/orig.bin", 256)
        self.clone(orig, "B/c1.bin")
        self.clone(orig, "C/c2.bin")
        self.edit(orig)
        self.full()
        a, p = self.allocated(orig), self.private(orig)
        self.assertGreater(p, 0)
        # Its file ID is the copies' clone ID: the copies' owner holds the
        # shared data, and it keeps only what it alone holds. Exact.
        self.assertEqual(self.row("A/orig.bin")[1:], (p, p))
        self.assertEqual(self.row("B"), (a, a, 0))
        self.assertEqual(self.row("/")[1], a + p)
        # Walking its folder again without the copies' keeps that.
        root = self.row("/")
        added = self.allocated(self.file("A/new.bin", 4))
        self.incremental("A")
        self.assertEqual(self.row("A/orig.bin")[1:], (p, p))
        self.assertEqual(self.row("/"), self.grown(root, added))
        self.assertEqual(self.drift(), 0)

    def test_hard_links_count_once_and_free_only_with_every_link(self):
        f = self.file("links/a/f.bin")
        (self.volume / "links/b").mkdir()
        os.link(f, self.volume / "links/b/g.bin")
        a = self.allocated(f)
        self.full()
        self.assertEqual(self.row("links/a"), (a // 2, a // 2, 0))
        self.assertEqual(self.row("links/b"), (a // 2, a // 2, 0))
        self.assertEqual(self.row("links"), (a, a, a))
        # A link outside the scanned volume keeps the file alive.
        outside = self.file("solo/h.bin")
        os.link(outside, self.volume.parent / "outside-link")
        self.full()
        self.assertEqual(self.row("solo"), (a // 2, a // 2, 0))

    def test_hard_links_in_reused_subfolders_keep_their_frees(self):
        # As for a clone family: a write directly in R walks R again and
        # reuses R/a and R/b, which each hold one link: R still frees the file.
        f = self.file("R/a/f.bin", 256)
        self.file("R/a/other")
        (self.volume / "R/b").mkdir()
        os.link(f, self.volume / "R/b/g.bin")
        self.file("R/b/other")
        self.full()
        a = self.allocated(f)
        other = self.allocated(self.volume / "R/a/other")
        before, root = self.row("R"), self.row("/")
        self.assertEqual(before, (a + 2 * other,) * 3)
        self.assertEqual(self.row("R/a"), (a // 2 + other, a // 2 + other, other))
        added = self.allocated(self.file("R/new", 4))
        summary = self.incremental("R")
        self.assertEqual(summary["kind"], "incremental")
        self.assertEqual(summary["carried"], 1)
        self.assertEqual(self.row("R"), self.grown(before, added))
        self.assertEqual(self.row("/"), self.grown(root, added))
        # Walking both folders sees the file whole again: counted once.
        self.incremental("R/a", "R/b")
        self.assertEqual(self.row("R"), self.grown(before, added))
        with storage.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM share").fetchone()[0], 1)

    def test_family_without_its_original_belongs_to_its_oldest_copy(self):
        orig = self.file("src/orig.bin")
        self.file("src/keep.bin")
        self.clone(orig, "x/c1.bin")
        self.clone(orig, "y/c2.bin")
        orig.unlink()
        self.full()
        a = self.allocated(self.volume / "x/c1.bin")
        self.assertEqual(self.row("x"), (a, a, 0))
        self.assertEqual(self.row("x/c1.bin"), (a, a, 0))
        self.assertEqual(self.row("y"), (a, 0, 0))
        root = self.row("/")
        self.assertEqual(root[0] - root[1], a)
        self.assertEqual(root[2], root[1])
        listing = space.folder("/")
        self.assertEqual(
            [k["path"] for k in listing["children"]][:2], ["/src", "/x"]
        )  # ranked by attributed, y last
        self.assertEqual(listing["children"][-1]["path"], "/y")

    # ---- incremental scans ----------------------------------------------------
    def test_deleting_one_clone_in_a_rewalked_folder_is_exact(self):
        orig = self.file("one/orig.bin")
        copy = self.clone(orig, "one/copy.bin")
        self.file("other/data.bin")
        self.full()
        a = self.allocated(orig)
        before = self.row("/")
        copy.unlink()
        self.assertEqual(self.incremental("one")["kind"], "incremental")
        self.assertEqual(self.row("one"), (a, a, a))
        self.assertEqual(self.row("/"), (before[0] - a, before[1], before[2]))
        self.assertIsNone(self.row("one/copy.bin"))

    def test_incremental_clone_into_another_folder_and_full_refresh(self):
        orig = self.file("left/orig.bin")
        self.file("right/own.bin")
        self.full()
        a = self.allocated(orig)
        root = self.row("/")
        self.assertEqual(self.row("left"), (a, a, a))
        self.clone(orig, "right/copy.bin")
        self.incremental("right")
        # The copy is not the original: it adds du only. Attributed stays exact.
        self.assertEqual(self.row("right"), (2 * a, a, a))
        self.assertEqual(self.row("/"), (root[0] + a, root[1], root[2]))
        # left was not walked: its exclusive still says it frees everything.
        self.assertEqual(self.row("left"), (a, a, a))
        with storage.db() as conn:
            drift = conn.execute(
                "SELECT value FROM health WHERE key='clone_drift'"
            ).fetchone()[0]
        self.assertEqual(int(drift), a)
        # Enough drift brings a full scan forward, which measures it again.
        tracker = space.Space()
        with (
            patch.object(space, "CLONE_DRIFT", a),
            patch.object(space, "CLONE_FULL_AFTER", 0),
        ):
            self.assertEqual(tracker.due(self.now), "full")
            self.assertEqual(tracker.full_requested, "clones")
            self.now += 60
            self.assertEqual(tracker.run(True)["reason"], "clones")
        self.assertEqual(self.row("left"), (a, a, 0))
        # The data is freed with both folders, so the root's exclusive holds.
        self.assertEqual(self.row("/")[1:], root[1:])
        with storage.db() as conn:
            drift = conn.execute(
                "SELECT value FROM health WHERE key='clone_drift'"
            ).fetchone()[0]
        self.assertEqual(drift, "0")

    def drift(self):
        with storage.db() as conn:
            row = conn.execute(
                "SELECT value FROM health WHERE key='clone_drift'"
            ).fetchone()
        return int(row[0])

    def grown(self, row, by):
        return tuple(v + by for v in row)

    def test_a_family_in_reused_subfolders_keeps_its_frees(self):
        # A write directly in R walks R again and reuses R/a and R/b, which
        # each hold one copy: R still frees the family's data.
        orig = self.file("R/a/orig", 256)
        self.file("R/a/other")
        self.clone(orig, "R/b/copy")
        self.file("R/b/other")
        self.full()
        a = self.allocated(orig)
        before, root = self.row("R"), self.row("/")
        self.assertEqual(before[2], a + 2 * 64 * KiB)
        added = self.allocated(self.file("R/new", 4))
        summary = self.incremental("R")
        self.assertEqual(summary["kind"], "incremental")
        self.assertEqual(summary["carried"], 1)
        self.assertEqual(self.row("R"), self.grown(before, added))
        self.assertEqual(self.row("/"), self.grown(root, added))
        self.assertEqual(self.row("R/a"), (a + 64 * KiB, a + 64 * KiB, 64 * KiB))
        # Reuse is not a change in sharing.
        self.assertEqual(self.drift(), 0)

    def test_a_family_without_its_original_keeps_its_owner_charge(self):
        orig = self.file("src/orig.bin", 256)
        self.file("src/keep.bin")
        self.clone(orig, "x/c1.bin")
        self.clone(orig, "y/c2.bin")
        orig.unlink()
        self.full()
        a = self.allocated(self.volume / "x/c1.bin")
        x, root = self.row("x"), self.row("/")
        self.assertEqual(x, (a, a, 0))
        # An unrelated write walks x again; y, with the other copy, is not walked.
        added = self.allocated(self.file("x/new.bin", 4))
        self.incremental("x")
        self.assertEqual(self.row("x"), (a + added, a + added, added))
        self.assertEqual(self.row("x/c1.bin"), (a, a, 0))
        self.assertEqual(self.row("/"), self.grown(root, added))
        self.assertEqual(self.drift(), 0)

    def test_carried_groups_follow_what_each_scan_walks(self):
        # Copies deep below R: R walked, R/c walked, R/c/d and R/e reused.
        orig = self.file("R/c/d/orig", 256)
        self.clone(orig, "R/e/copy")
        self.file("R/c/own")
        f = self.file("L/a/f.bin", 128)
        os.makedirs(self.volume / "L/b")
        os.link(f, self.volume / "L/b/g.bin")
        self.full()
        r, links, root = self.row("R"), self.row("L"), self.row("/")
        with storage.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM share").fetchone()[0], 2)
        added = self.allocated(self.file("R/c/new", 4))
        self.now += 60
        space.scan(False, {"/R": False, "/R/c": False, "/L": False})
        self.assertEqual(self.row("R"), self.grown(r, added))
        # The hard-linked file is freed with L, whose two folders were reused.
        self.assertEqual(self.row("L"), links)
        # Walking R with every copy finds the family whole: counted once.
        self.now += 60
        space.scan(False, {"/R": False, "/R/c/d": False, "/R/e": False})
        self.assertEqual(self.row("R"), self.grown(r, added))
        # Copies in two walked roots: whole too, and R above them unchanged.
        self.now += 60
        space.scan(False, {"/R/c/d": False, "/R/e": False})
        self.assertEqual(self.row("R"), self.grown(r, added))
        self.assertEqual(self.row("/"), self.grown(root, added))
        self.assertEqual(self.drift(), 0)
        with storage.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM share").fetchone()[0], 2)

    def test_a_changed_family_across_the_walk_still_counts_as_drift(self):
        orig = self.file("R/a/orig", 256)
        copy = self.clone(orig, "R/b/copy")
        self.full()
        a = self.allocated(orig)
        copy.unlink()
        self.incremental("R/b")
        # R/a was not walked and still says its copy is shared.
        self.assertEqual(self.row("R/a")[2], 0)
        self.assertEqual(self.drift(), a)

    def test_deleting_the_original_outside_the_walk_is_refreshed_by_a_full_scan(
        self,
    ):
        orig = self.file("src/orig.bin")
        self.file("src/keep.bin")
        self.clone(orig, "x/c1.bin")
        self.clone(orig, "y/c2.bin")
        self.full()
        a = self.allocated(orig)
        root = self.row("/")
        orig.unlink()
        self.incremental("src")
        # The copies were not walked and still count nothing: the shared data
        # drops out of attributed until a full scan.
        self.assertEqual(self.row("/")[1], root[1] - a)
        self.full()
        self.assertEqual(self.row("x")[1], a)
        self.assertEqual(self.row("/")[1], root[1])

    # ---- what no scanned folder explains -------------------------------------
    def unseen_after(self, change):
        """Synthetic rows after change() between two scans, with the disk's
        used space unchanged: deleting or copying a clone frees and adds nothing."""
        self.stack.enter_context(patch.object(certainty, "UNSEEN_FLOOR", 1))

        def sample():
            with storage.db() as conn:
                conn.execute(
                    "INSERT INTO sample VALUES(?,?,?,?,?,?)",
                    (self.now, 10**12, 10**11, 9 * 10**11, 300, 1),
                )

        self.full()
        sample()
        change()
        self.now += 400
        self.incremental("v")
        sample()
        self.now += 60
        result = space.changes("24h", 100)
        return result, [s for s in result["sources"] if s.get("synthetic")]

    def test_deleted_clones_are_not_unseen_space(self):
        orig = self.file("v/orig.bin", 1024)
        copies = [self.clone(orig, f"v/copy{i}.bin") for i in range(3)]
        result, rows = self.unseen_after(lambda: [c.unlink() for c in copies])
        # By Size: deleting clones of data kept elsewhere frees nothing.
        self.assertEqual(result["summary"]["scanned_delta"], 0)
        self.assertEqual(rows, [])
        self.assertEqual(result["summary"]["unseen"], 0)
        self.assertEqual(result["summary"]["unseen_basis"], "attributed")

    def test_new_clones_are_not_space_freed_elsewhere(self):
        orig = self.file("v/orig.bin", 1024)
        result, rows = self.unseen_after(
            lambda: [self.clone(orig, f"v/copy{i}.bin") for i in range(3)]
        )
        self.assertEqual(result["summary"]["scanned_delta"], 0)
        self.assertEqual(rows, [])
        self.assertEqual(result["summary"]["unseen"], 0)

    def test_unseen_space_by_du_names_clones(self):
        orig = self.file("v/orig.bin", 1024)
        copies = [self.clone(orig, f"v/copy{i}.bin") for i in range(3)]

        def change():
            for c in copies:
                c.unlink()
            # Scans and history recorded before Size was kept with them.
            with storage.db() as conn:
                conn.execute("UPDATE scan SET attributed=NULL")
                conn.execute("UPDATE point SET attributed=NULL")

        result, [row] = self.unseen_after(change)
        self.assertEqual(row["delta"], 3 * self.allocated(orig))
        self.assertEqual(row["name"], "Not seen in any scanned folder")
        self.assertIn("by du, which counts every clone in full", row["basis"])
        self.assertIn("Deleted clones free nothing", row["basis"])

    # ---- change history by Size ----------------------------------------------
    def cloned_into_temp(self, legacy=False):
        """Three clones of an app copied into a temp folder, as Chrome's
        code_sign_clone does, between a full scan and an incremental one."""
        app = self.file("app/Chrome.bin", 1024)
        self.file("tmp/clones/keep.bin")
        self.full()
        self.now += 2 * 86400  # the 24-hour window starts after this scan
        if legacy:  # history recorded before it kept attributed sizes
            with storage.db() as conn:
                conn.execute("UPDATE point SET attributed=NULL")
        for i in range(3):
            self.clone(app, f"tmp/clones/c{i}/Chrome.bin")
        self.now += 60
        space.scan(False, {"/tmp": True})  # FSEvents marks new subfolders recursive
        self.now += 60
        return self.allocated(app)

    def test_new_clones_are_not_growth(self):
        a = self.cloned_into_temp()
        listing = space.folder("/tmp/clones")
        node = listing["node"]
        self.assertGreaterEqual(node["bytes"] - node["base"], 0)
        self.assertEqual(node["delta"], 0)  # du grew by three copies, Size did not
        self.assertFalse(node["delta_bound"])
        kids = {k["path"]: k for k in listing["children"]}
        new = kids["/tmp/clones/c0"]
        self.assertTrue(new["new"])
        self.assertEqual(new["bytes"], a)
        self.assertEqual(new["delta"], 0)  # its Size, not its du
        changed = {s["path"] for s in space.changes("24h", 100)["sources"]}
        self.assertFalse(changed & {"/tmp/clones", "/tmp/clones/c0", "/tmp"})
        self.assertEqual(space.history("/tmp/clones")["deltas"]["24h"]["delta"], 0)

    def test_a_du_only_start_bounds_the_change_by_what_its_children_changed(self):
        self.cloned_into_temp(legacy=True)
        node = space.folder("/tmp/clones")["node"]
        # du grew by three copies. Size now is only keep.bin, which du saw
        # unchanged, and the new folders hold clones that add no Size: so no
        # change, still marked as an estimate, not all of the Size now.
        self.assertGreater(node["attributed_bytes"], 0)
        self.assertEqual(node["delta"], 0)
        self.assertEqual(node["base"], node["attributed_bytes"])
        self.assertTrue(node["delta_bound"])
        day = space.history("/tmp/clones")["deltas"]["24h"]
        self.assertEqual(day, {"delta": 0, "bound": True})
        # The Space folder, its history and the change list agree.
        with patch.object(space, "CHANGE_FLOOR", 1):
            listed = {s["path"] for s in space.changes("24h", 100)["sources"]}
        self.assertNotIn("/tmp/clones", listed)
        with storage.db() as conn:
            facts = certainty.Facts()
            entry = dict(node, kind="d", change=None, delta_bound=True)
            reasons = certainty.entry_reasons(
                conn, certainty.Scans(conn), facts, entry, node["first_seen"], 1
            )
        self.assertIn("estimate", [level for level, _ in reasons])

    def test_a_du_only_start_is_tightened_by_what_the_children_changed(self):
        # /var started with du only; db and vm were measured at both ends and
        # did not grow, folders is bounded too, and a log was deleted.
        G = 2**30
        info = {
            "/var": {"bytes": 10 * G, "delta_bound": True},
            "/var/folders": {"bytes": 4 * G, "delta_bound": True},
            "/var/folders/a": {"bytes": 3 * G, "delta_bound": False},
            "/var/db": {"bytes": 4 * G, "delta_bound": False},
            "/var/vm": {"bytes": 2 * G, "delta_bound": False},
            "/var/old.log": {"bytes": 0, "kind": "gone"},
        }
        deltas = {"/var": 10 * G, "/var/folders": 4 * G, "/var/folders/a": G, "/var/db": G // 8, "/var/vm": 0, "/var/old.log": -G // 4}
        sizes = {"/var": 10 * G, "/var/folders": 4 * G, "/var/folders/a": 3 * G, "/var/db": 4 * G, "/var/vm": 2 * G, "/var/unknown": G // 2}
        children = {"/var": ["/var/folders", "/var/db", "/var/vm", "/var/unknown", "/var/old.log"], "/var/folders": ["/var/folders/a"]}
        sizes["/var"] = 10 * G + G // 2  # the unknown child is in it too
        space.tighten(deltas, info, sizes, children)
        # folders: a's G plus the G it holds directly.
        self.assertEqual(deltas["/var/folders"], 2 * G)
        # var: folders, db, the deleted log, at most the unknown child's Size; it holds nothing directly.
        self.assertEqual(deltas["/var"], 2 * G + G // 8 - G // 4 + G // 2)
        self.assertEqual(info["/var"]["base"], info["/var"]["bytes"] - deltas["/var"])
        # A child sized only by du leaves its parent's bound as it was.
        sizes["/var/vm"] = None
        deltas["/var"] = 10 * G
        space.tighten(deltas, info, sizes, children)
        self.assertEqual(deltas["/var"], 10 * G)

    def test_history_points_keep_attributed_sizes(self):
        self.cloned_into_temp()
        with storage.db() as conn:
            du, attributed = conn.execute(
                "SELECT bytes,attributed FROM point WHERE path='/tmp/clones' ORDER BY ts DESC LIMIT 1"
            ).fetchone()
        self.assertEqual((du, attributed), self.row("tmp/clones")[:2])
        self.assertLess(attributed, du)

    def test_old_history_migrates_with_unknown_attributed_sizes(self):
        self.file("data/a.bin")
        self.full()
        with storage.db() as conn:
            conn.execute("ALTER TABLE point DROP COLUMN attributed")
        storage.initialize()
        with storage.db() as conn:
            names = {r[1] for r in conn.execute("PRAGMA table_info(point)")}
            old = conn.execute("SELECT COUNT(*) FROM point WHERE attributed IS NULL").fetchone()[0]
        self.assertIn("attributed", names)
        self.assertGreater(old, 0)

    # ---- storage --------------------------------------------------------------
    def test_old_database_migrates_with_unknown_sizes_until_a_full_scan(self):
        self.file("data/a.bin")
        self.full()
        # A database made before attributed and exclusive sizes existed.
        with storage.db() as conn:
            for column in storage.SIZE_COLUMNS:
                conn.execute(f"ALTER TABLE node DROP COLUMN {column}")
        storage.initialize()
        with storage.db() as conn:
            names = {r[1] for r in conn.execute("PRAGMA table_info(node)")}
        self.assertTrue(set(storage.SIZE_COLUMNS) <= names)
        listing = space.folder("/")
        self.assertIsNone(listing["node"]["attributed_bytes"])
        self.assertIsNone(listing["other_attributed_bytes"])
        self.assertIsNone(listing["other_exclusive_bytes"])
        self.assertGreater(listing["node"]["bytes"], 0)
        # An incremental scan reusing unknown subtrees leaves them unknown.
        self.file("data/b.bin")
        self.file("more/c.bin")
        self.incremental("more")
        self.assertIsNotNone(self.row("more")[1])
        self.assertIsNone(self.row("/")[1])
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO sample VALUES(?,?,?,?,?,?)",
                (self.now, 10**12, 10**11, 9 * 10**11, 300, 1),
            )
        with patch.object(ledger, "probes", return_value={"errors": {}}):
            hidden = ledger.get()
        self.assertEqual(hidden["scanned_basis"], "bytes")
        self.assertEqual(hidden["scanned"], self.row("/")[0])
        # The service asks for a full scan, which measures every row.
        tracker = space.Space()
        self.assertEqual(tracker.full_requested, "sizes")
        self.assertEqual(tracker.due(self.now), "full")
        self.now += 60
        self.assertEqual(tracker.run(True)["kind"], "full")
        with storage.db() as conn:
            unknown = conn.execute(
                "SELECT COUNT(*) FROM node WHERE attributed_bytes IS NULL OR exclusive_bytes IS NULL"
            ).fetchone()[0]
        self.assertEqual(unknown, 0)
        self.assertIsNone(space.Space().full_requested)

    def without_sizes(self):
        """The scanner on a volume that reports no clone details (HFS+, an
        older macOS): sizes unknown, no shared groups."""
        real = space.run_probe

        def probe(*args, **kwargs):
            return [
                (k, p, b, f, d, u, m, None, None)
                for k, p, b, f, d, u, m, _, _ in real(*args, **kwargs)
                if k not in "cgm"
            ]

        return patch.object(space, "run_probe", probe)

    def test_a_volume_without_clone_details_is_not_rescanned_over_and_over(self):
        self.file("data/a.bin")
        tracker = space.Space()
        with self.without_sizes():
            self.assertEqual(tracker.due(self.now), "full")
            self.now += 60
            self.assertEqual(tracker.run(True)["reason"], "daily")
            self.assertIsNone(self.row("/")[1])
            # Sizes stay unknown; the next full scan waits for its day.
            self.now += 15
            self.assertIsNone(tracker.full_requested)
            self.assertIsNone(tracker.due(self.now))
            self.assertIsNone(space.Space().due(self.now))

    def test_an_upgrade_asks_for_one_full_scan_whatever_it_measures(self):
        self.file("data/a.bin")
        self.full()
        with storage.db() as conn:
            for column in storage.SIZE_COLUMNS:
                conn.execute(f"ALTER TABLE node DROP COLUMN {column}")
        storage.initialize()
        tracker = space.Space()
        self.assertEqual(tracker.full_requested, "sizes")
        with self.without_sizes():
            self.assertEqual(tracker.due(self.now), "full")
            self.now += 60
            self.assertEqual(tracker.run(True)["reason"], "sizes")
            self.now += 15
            self.assertIsNone(tracker.due(self.now))
        self.assertIsNone(space.Space().full_requested)
        # A database made before shared groups were kept gets one too.
        with storage.db() as conn:
            conn.execute("DROP TABLE share")
        storage.initialize()
        self.assertEqual(space.Space().full_requested, "sizes")
        self.full()
        self.assertIsNone(space.Space().full_requested)
        # A new database needs no extra scan: its first one is due anyway.
        storage.initialize()
        self.assertIsNone(space.Space().full_requested)

    def test_hidden_space_subtracts_attributed_not_du(self):
        orig = self.file("vm/disk.img", kib=512)
        self.clone(orig, "vm/disk copy.img")
        self.full()
        du, attributed, _ = self.row("/")
        used = attributed + 5 * 2**30
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO sample VALUES(?,?,?,?,?,?)",
                (self.now, 500 * 2**30, used, 100 * 2**30, 300, 1),
            )
        with patch.object(ledger, "probes", return_value={"errors": {}}):
            hidden = ledger.get()
        self.assertEqual(hidden["scanned"], attributed)
        self.assertEqual(hidden["scanned_du"], du)
        self.assertEqual(hidden["scanned_basis"], "attributed")
        # With the clone counted in full the residual would read 5 GiB less
        # the copy; counted once it is the real 5 GiB.
        self.assertEqual(hidden["residual"], 5 * 2**30)

    # ---- MCP ------------------------------------------------------------------
    def test_mcp_tools_report_all_three_sizes(self):
        import agent

        orig = self.file("home/proj/big.bin", kib=512)
        self.clone(orig, "home/proj/big copy.bin")
        self.file("home/proj/small.bin")
        self.full()
        a = self.allocated(orig)
        data = agent.folder_sizes("~/proj")
        self.assertEqual(
            (
                data["node"]["bytes"],
                data["node"]["attributed_bytes"],
                data["node"]["exclusive_bytes"],
            ),
            self.row("home/proj"),
        )
        kids = {k["path"].rsplit("/", 1)[1]: k for k in data["children"]}
        self.assertEqual(kids["big.bin"]["attributed_bytes"], a)
        self.assertEqual(kids["big copy.bin"]["attributed_bytes"], 0)
        self.assertEqual(kids["big copy.bin"]["exclusive_bytes"], 0)
        self.assertEqual(data["children"][0]["path"], "/home/proj/big.bin")
        for key in ("other_bytes", "other_attributed_bytes", "other_exclusive_bytes"):
            self.assertIn(key, data)
        files = {f["path"].rsplit("/", 1)[1]: f for f in agent.largest_files("~/proj")}
        self.assertEqual(
            (files["big copy.bin"]["bytes"], files["big copy.bin"]["attributed_bytes"]),
            (a, 0),
        )
        self.assertIn("exclusive_bytes", files["big.bin"])
        for tool in (agent.folder_sizes, agent.largest_files):
            self.assertIn("attributed_bytes", tool.__doc__)
            self.assertIn("exclusive_bytes", tool.__doc__)


if __name__ == "__main__":
    unittest.main()
