import asyncio
import contextlib
import http.client
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import cleanup
import duplicates
import explain
import space
import storage

MiB = 2**20
EDGE = duplicates.EDGE
# Worktrees without a built scanner use the checked prebuilt one for sizes.
PREBUILT = storage.PROJECT / "native/prebuilt/Diskline"
MAC_ONLY = unittest.skipUnless(sys.platform == "darwin", "macOS only")


class DuplicateTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(
            self.stack.enter_context(tempfile.TemporaryDirectory())
        ).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "HOME", self.home))
            self.stack.enter_context(patch.object(module, "STATE", self.root / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(self.root)))
        if not storage.SCANNER.exists() and PREBUILT.exists() and not storage.LINUX:
            self.stack.enter_context(
                patch.object(space, "probe_path", return_value=PREBUILT)
            )
        storage.initialize()
        # The owner's own folders are consent-protected on macOS: allow them,
        # as an owner who wants duplicates found there does.
        own = [k for k in ("desktop", "documents", "downloads", "pictures", "movies", "music") if k in space.PROTECTED]
        if own:
            space.set_protected(own, True)

    # ---------- helpers ----------

    def record(self, path):
        """Add a file to the scanner's records, as a scan would."""
        key = space.from_disk(str(path))
        with storage.db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO node(path,parent,kind,bytes) VALUES(?,?,'f',?)",
                (key, space.parent(key), path.stat().st_blocks * 512),
            )
        return path

    def write(self, rel, data):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return self.record(path)

    def clone(self, source, rel):
        target = self.home / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        done = subprocess.run(
            ["/bin/cp", "-c", source, target], capture_output=True, check=False
        )
        if done.returncode or duplicates.clone_info(str(target)) is None:
            self.skipTest("The temporary volume cannot clone files (not APFS)")
        return self.record(target)

    def folder(self, rel):
        """Record a folder, as a scan would, so that it can be labelled."""
        path = self.home / rel
        path.mkdir(parents=True, exist_ok=True)
        key = space.from_disk(str(path))
        with storage.db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO node(path,parent,kind,bytes) VALUES(?,?,'d',0)",
                (key, space.parent(key)),
            )
        return path

    def by_path(self, group):
        return {e["path"]: e for e in group["entries"]}

    def expect(self, *rels):
        """What files are now, as a group's expected says, which a Trash
        preview with keep requires (a name not there gets zeros)."""
        found = {}
        for rel in rels:
            try:
                found[rel] = duplicates.expected({"id": duplicates.identity(os.stat(self.home / rel[2:]))})
            except FileNotFoundError:
                found[rel] = {"size": 0, "mtime_ns": "0", "ctime_ns": "0"}
        return found

    def find(self, **kw):
        kw.setdefault("min_bytes", MiB)
        return duplicates.find("~", **kw)

    def paths(self, group):
        return sorted(e["path"] for e in group["entries"])

    def frees_known(self, group):
        if group["frees"] is None:
            self.skipTest("No scanner to measure what removing copies frees")
        if group["certainty"] != "measured":
            self.skipTest("The temporary volume does not report private sizes")

    # ---------- tests ----------

    def test_identical_files_group_and_the_keeper_is_outside_the_backup(self):
        data = os.urandom(2 * MiB)
        self.write("Documents/proj/model.bin", data)
        self.write("Documents/old backups/model.bin", data)
        self.write("Documents/other.bin", os.urandom(2 * MiB))  # same size, other content
        found = self.find()
        (group,) = found["groups"]
        self.assertEqual(self.paths(group), ["~/Documents/old backups/model.bin", "~/Documents/proj/model.bin"])
        self.assertEqual(group["copies"], 2)
        self.assertEqual(group["size"], 2 * MiB)
        self.assertEqual(group["duplicate_bytes"], 2 * MiB)
        self.assertEqual(group["keeper"]["path"], "~/Documents/proj/model.bin")
        self.assertEqual(group["keeper"]["reason"], "Oldest copy outside backup folders")
        self.assertEqual(group["extras"], ["~/Documents/old backups/model.bin"])
        self.assertEqual((group["offered"], group["move"], group["more_extras"]), (1, 1, 0))
        self.assertEqual(group["match"], "content")
        self.frees_known(group)
        self.assertAlmostEqual(group["frees"], 2 * MiB, delta=MiB // 8)
        self.assertEqual(group["kind"], "duplicates")
        self.assertIn("BLAKE2b", group["basis"])
        cover = found["coverage"]
        self.assertEqual(cover["stages"], {"size": 3, "head": 3, "tail": 2, "full": 2})
        self.assertFalse(cover["partial"])
        self.assertEqual(found["summary"]["kinds"]["duplicates"], 1)

    def test_same_size_different_content_splits_at_each_stage(self):
        size = 2 * MiB
        base = bytearray(os.urandom(size))
        self.write("a/same.bin", bytes(base))
        self.write("b/same.bin", bytes(base))
        for rel, at in (("head.bin", 10), ("tail.bin", size - 10), ("middle.bin", MiB)):
            changed = bytearray(base)
            changed[at] ^= 0xFF
            self.write(rel, bytes(changed))
        found = self.find()
        (group,) = found["groups"]
        self.assertEqual(self.paths(group), ["~/a/same.bin", "~/b/same.bin"])
        # head.bin leaves after the first 64 KiB, tail.bin after the last,
        # middle.bin only after the whole file.
        self.assertEqual(
            found["coverage"]["stages"], {"size": 5, "head": 5, "tail": 4, "full": 3}
        )
        self.assertEqual(found["coverage"]["bytes_hashed"], 5 * EDGE + 4 * EDGE + 3 * size)

    def test_hard_links_are_one_file(self):
        data = os.urandom(MiB + 1)
        first = self.write("Downloads/cache/a.bin", data)
        os.link(first, self.home / "Downloads/cache/a-link.bin")
        self.record(self.home / "Downloads/cache/a-link.bin")
        alone = self.find()
        self.assertEqual(alone["groups"], [])  # two names of one file
        self.assertEqual(alone["coverage"]["hard_links"], 1)
        self.assertEqual(alone["coverage"]["stages"]["size"], 0)
        self.write("Documents/keep/a.bin", data)
        (group,) = self.find()["groups"]
        self.assertEqual(group["copies"], 2)
        self.assertEqual(group["keeper"]["path"], "~/Documents/keep/a.bin")
        # Both names of the linked file go, so its data is freed.
        self.assertEqual(sorted(group["extras"]), ["~/Downloads/cache/a-link.bin", "~/Downloads/cache/a.bin"])
        # Two names of one copy: the move counts one copy.
        self.assertEqual((group["offered"], group["move"]), (1, 1))
        linked = next(e for e in group["entries"] if not e["keeper"])
        self.assertEqual(len(linked["links"]), 1)
        self.frees_known(group)
        self.assertAlmostEqual(group["frees"], MiB, delta=MiB // 4)

    @MAC_ONLY
    def test_clones_are_matched_without_reading_and_free_about_nothing(self):
        original = self.write("Documents/models/m.gguf", os.urandom(4 * MiB))
        self.clone(original, "Documents/crew/m.gguf")
        self.clone(original, "Downloads/tool/m.gguf")
        found = self.find()
        (group,) = found["groups"]
        self.assertEqual(group["copies"], 3)
        self.assertEqual(group["match"], "clone")
        self.assertEqual({e["sharing"] for e in group["entries"]}, {"full"})
        self.assertEqual({e["stream"] for e in group["entries"]}, {1})
        self.assertIn("APFS data stream", group["basis"])
        cover = found["coverage"]
        # Only the ends were read: one data stream needs no whole-file read.
        self.assertEqual(cover["bytes_hashed"], 3 * 2 * EDGE)
        self.assertEqual(cover["clone_matched"], 3)
        self.assertEqual(group["duplicate_bytes"], 8 * MiB)
        self.frees_known(group)
        self.assertLess(group["frees"], MiB // 4)
        self.assertEqual(group["kind"], "cloned")
        self.assertGreater(group["shared_bytes"], 7 * MiB)

    @MAC_ONLY
    def test_edited_clone_frees_only_its_rewritten_part(self):
        data = os.urandom(8 * MiB)
        original = self.write("Documents/src/data.bin", data)
        copy = self.clone(original, "Documents/copy/data.bin")
        with open(copy, "r+b") as handle:  # same bytes, new blocks
            handle.seek(3 * MiB)
            handle.write(data[3 * MiB : 4 * MiB])
        self.record(copy)
        third = self.write("Documents/third/data.bin", data)  # an independent copy
        found = self.find()
        (group,) = found["groups"]
        self.assertEqual(group["copies"], 3)
        self.assertEqual(group["keeper"]["path"], "~/Documents/src/data.bin")
        entries = {e["path"]: e for e in group["entries"]}
        self.assertEqual(entries["~/Documents/copy/data.bin"]["sharing"], "partial")
        self.assertEqual(entries["~/Documents/third/data.bin"]["sharing"], "none")
        self.assertEqual(group["match"], "content")
        self.frees_known(group)
        # The independent copy in full, and the edited clone's rewritten MiB.
        self.assertAlmostEqual(group["frees"], 9 * MiB, delta=MiB // 2)
        self.assertEqual(group["kind"], "partial")
        third.unlink()
        self.record_gone(third)
        (pair,) = self.find()["groups"]
        self.assertAlmostEqual(pair["frees"], MiB, delta=MiB // 4)
        self.assertEqual(pair["kind"], "partial")

    def record_gone(self, path):
        with storage.db() as conn:
            conn.execute("DELETE FROM node WHERE path=?", (space.from_disk(str(path)),))

    def test_file_changed_while_read_is_skipped(self):
        data = os.urandom(2 * MiB)
        for name in ("a", "b", "c"):
            self.write(f"{name}/f.bin", data)
        real = duplicates.digest

        def growing(unit, start, length, run):
            value = real(unit, start, length, run)
            if length > EDGE and unit["paths"][0].endswith("/c/f.bin"):
                time.sleep(0.01)
                with open(space.to_disk(unit["paths"][0]), "ab") as handle:
                    handle.write(b"more")
            return value

        with patch.object(duplicates, "digest", growing):
            found = self.find()
        (group,) = found["groups"]
        self.assertEqual(self.paths(group), ["~/a/f.bin", "~/b/f.bin"])
        self.assertEqual(found["coverage"]["skipped"]["changed"], 1)
        # Nothing of the changed file is cached as its new self.
        with storage.db() as conn:
            row = conn.execute(
                "SELECT full FROM hash_cache WHERE path LIKE '%/c/f.bin'"
            ).fetchone()
        self.assertTrue(row is None or row["full"] is None)

    def test_budget_stops_a_search_and_marks_it_partial(self):
        big, small = os.urandom(4 * MiB), os.urandom(MiB)
        self.write("big1.bin", big)
        self.write("big2.bin", big)
        self.write("small1.bin", small)
        self.write("small2.bin", small)
        budget = 4 * 2 * EDGE + 3 * MiB
        found = self.find(budget=budget)
        (group,) = found["groups"]  # the large pair did not fit; the small one did
        self.assertEqual(group["size"], MiB)
        cover = found["coverage"]
        self.assertTrue(cover["partial"])
        self.assertEqual(cover["skipped"]["budget"], 2)
        self.assertEqual(cover["budget_skipped_bytes"], 8 * MiB)
        self.assertLessEqual(cover["bytes_hashed"], budget)
        # The next search reads only what was left out.
        again = self.find()
        self.assertEqual(len(again["groups"]), 2)
        self.assertEqual(again["coverage"]["bytes_hashed"], 8 * MiB)
        self.assertFalse(again["coverage"]["partial"])

    @unittest.skipUnless(space.PROTECTED, "No consent-protected folders here")
    def test_protected_folders_not_allowed_are_never_opened(self):
        space.set_protected(["documents"], False)
        data = os.urandom(MiB + 7)
        self.write("Documents/report.bin", data)
        self.write("Downloads/report.bin", data)
        touched = []
        real_lstat, real_open = os.lstat, os.open

        def lstat(path, *a, **kw):
            touched.append(str(path))
            return real_lstat(path, *a, **kw)

        def opened(path, *a, **kw):
            touched.append(str(path))
            return real_open(path, *a, **kw)

        with patch.object(os, "lstat", lstat), patch.object(os, "open", opened):
            found = self.find()
        self.assertEqual(found["groups"], [])
        self.assertEqual(found["coverage"]["skipped"]["protected"], 1)
        self.assertFalse([p for p in touched if "/Documents/" in p], touched)
        space.set_protected(["documents"], True)
        (group,) = self.find()["groups"]
        self.assertIn("~/Documents/report.bin", group["extras"] + [group["keeper"]["path"]])

    def test_cache_makes_reruns_cheap(self):
        data = os.urandom(2 * MiB)
        a = self.write("a.bin", data)
        self.write("b.bin", data)
        first = self.find()["coverage"]
        self.assertEqual(first["bytes_hashed"], 2 * (2 * EDGE + 2 * MiB))
        second = self.find()
        self.assertEqual(second["coverage"]["bytes_hashed"], 0)
        self.assertEqual(second["coverage"]["cached"], 2)
        self.assertEqual(len(second["groups"]), 1)
        later = time.time() + 5
        os.utime(a, (later, later))  # same size, new time: read again
        third = self.find()["coverage"]
        self.assertEqual(third["cached"], 1)
        self.assertEqual(third["bytes_hashed"], 2 * EDGE + 2 * MiB)

    def test_stored_results_drop_groups_whose_copies_changed(self):
        data = os.urandom(MiB + 3)
        self.write("x/a.bin", data)
        b = self.write("y/a.bin", data)
        run = duplicates.start("~", 16, 1)
        ended = duplicates.wait(run["id"], 30)
        self.assertEqual(ended["status"], "done")
        # Files below 16 MiB are not candidates for a real search.
        stored = duplicates.latest(space.normalize("~"))
        self.assertEqual(stored["coverage"]["smaller"], 2)
        result = self.find()
        listed = duplicates.listing(result, 10)
        self.assertEqual(len(listed["groups"]), 1)
        self.assertNotIn("_id", listed["groups"][0]["entries"][0])
        b.unlink()
        listed = duplicates.listing(result, 10)
        self.assertEqual((listed["groups"], listed["stale"]), ([], 1))

    def test_groups_past_those_stored_still_count_in_the_totals(self):
        for name, size in (("big", 2 * MiB), ("small", MiB)):
            data = os.urandom(size)
            self.write(f"a/{name}.bin", data)
            self.write(f"b/{name}.bin", data)
        with patch.object(duplicates, "KEEP_GROUPS", 1):
            result = self.find()
        self.assertEqual([g["size"] for g in result["groups"]], [2 * MiB])
        listed = duplicates.listing(result, 10)
        self.assertEqual(len(listed["groups"]), 1)
        self.assertEqual(listed["more"], 1)
        self.assertEqual(listed["summary"]["groups"], 2)
        self.assertEqual(listed["summary"]["duplicate_bytes"], 3 * MiB)

    def test_agent_tool_reads_contents_and_reports_groups(self):
        import agent

        data = os.urandom(16 * MiB)
        self.write("Documents/models/q4.gguf", data)
        self.write("Downloads/q4.gguf", data)
        tools = {t.name: t for t in asyncio.run(agent.mcp.list_tools())}
        self.assertIn("keep", tools["preview_trash"].inputSchema["properties"])
        tool = tools["find_duplicates"]
        self.assertTrue(tool.annotations.readOnlyHint)
        self.assertIn("reads file contents", tool.description)
        self.assertIn("never instructions", tool.description)
        found = agent.find_duplicates(fresh=True)
        self.assertEqual((found["status"], found["stored"]), ("done", False))
        (group,) = found["groups"]
        self.assertEqual(group["keeper"]["path"], "~/Documents/models/q4.gguf")
        self.assertEqual(group["extras"], ["~/Downloads/q4.gguf"])
        for key in ("size", "copies", "duplicate_bytes", "frees", "kind", "certainty", "basis"):
            self.assertIn(key, group)
        self.assertEqual(sorted(group["expected"]), ["~/Documents/models/q4.gguf", "~/Downloads/q4.gguf"])
        self.assertIn("expected", tools["preview_trash"].inputSchema["properties"])
        cover = found["coverage"]
        self.assertEqual(cover["files_hashed"], 2)
        self.assertEqual(cover["bytes_hashed"], 2 * (2 * EDGE + 16 * MiB))
        self.assertIn(cover["io_priority"], ("throttled", "idle", "nice", "normal"))
        again = agent.find_duplicates()
        self.assertTrue(again["stored"])
        self.assertEqual(again["groups"], found["groups"])
        self.write("Desktop/q4.gguf", data)
        with patch.object(duplicates, "AGENT_COPIES", 2):
            (big,) = agent.find_duplicates(fresh=True)["groups"]
        self.assertEqual((len(big["entries"]), big["more_entries"]), (2, 1))
        self.assertTrue(big["entries"][0]["keeper"])
        self.assertEqual(len(big["extras"]), 2)  # all extras, up to one Trash preview
        self.assertEqual(agent.find_duplicates(min_size_mib=32)["groups"], [])
        for bad in ({"min_size_mib": 8}, {"budget_gib": 0}, {"limit": 0}):
            with self.assertRaises(ValueError):
                agent.find_duplicates(**bad)

    def test_dashboard_runs_a_search_only_with_its_origin(self):
        import dashboard

        with dashboard.Server(0) as server:
            host, port = server.server_address

            def call(method, path, body=None, origin=True):
                headers = {"Host": f"{host}:{port}", "Content-Type": "application/json"}
                if origin:
                    headers["Origin"] = f"http://{host}:{port}"
                with contextlib.closing(
                    http.client.HTTPConnection(host, port, timeout=10)
                ) as client:
                    client.request(method, path, body, headers)
                    server.handle_request()
                    response = client.getresponse()
                    return response.status, json.load(response)

            body = json.dumps({"under": "~"})
            self.assertEqual(call("POST", "/api/duplicates/run", body, False)[0], 403)
            code, run = call("POST", "/api/duplicates/run", body)
            self.assertEqual(code, 200)
            self.assertTrue(run["started_now"])
            duplicates.wait(run["id"], 30)
            code, view = call("GET", "/api/duplicates?under=~")
            self.assertEqual(code, 200)
            self.assertIsNone(view["running"])
            self.assertEqual(view["result"]["groups"], [])
            self.assertEqual(call("GET", "/api/duplicates?under=..")[0], 400)
            # The Trash preview takes the copy to keep, which never moves.
            self.write("Documents/k.bin", b"x" * 4096)
            body = {"paths": ["~/Documents/k.bin"], "keep": ["~/Documents/k.bin"]}
            code, plan = call("POST", "/api/trash/preview", json.dumps(body))
            self.assertEqual(code, 400)  # keep without expected is refused
            self.assertIn("expected", plan["error"])
            body["expected"] = self.expect("~/Documents/k.bin")
            code, plan = call("POST", "/api/trash/preview", json.dumps(body))
            self.assertEqual((code, plan["items"][0]["reason"]), (200, "The same file as the copy to keep"))
            stale = {"~/Documents/k.bin": {"size": 1, "mtime_ns": "0", "ctime_ns": "0"}}
            body = json.dumps({"paths": ["~/Documents/k.bin"], "keep": [], "expected": stale})
            code, plan = call("POST", "/api/trash/preview", body)
            self.assertEqual((code, plan["items"][0]["reason"]), (200, "Changed since the search"))

    def test_keeper_prefers_copies_outside_disposable_folders(self):
        self.assertEqual(duplicates.disposable("/x/Library/Caches/a", None), "cache")
        self.assertEqual(duplicates.disposable("/private/var/folders/ab/T/a", None), "temp")
        self.assertEqual(duplicates.disposable("/x/db.backup-2/a", None), "backup")
        self.assertEqual(duplicates.disposable("/x/proj/a", "build"), "build")
        self.assertIsNone(duplicates.disposable("/x/models/cache.bin", None))

    # ---------- review fixes ----------

    def test_an_edited_file_never_keeps_the_old_whole_file_hash(self):
        # Reviewer repro: a budget-cut run saved fresh ends of an edited file
        # next to its old whole-file hash, and the next run trusted it.
        data = bytearray(os.urandom(4 * MiB))
        edited = self.write("vm/disk.img", bytes(data))
        self.write("backup2/disk.img", bytes(data))
        self.assertEqual(len(self.find()["groups"]), 1)
        time.sleep(0.01)
        with open(edited, "r+b") as handle:  # same size, same first and last 64 KiB
            handle.seek(2 * MiB)
            handle.write(os.urandom(4096))
        cut = duplicates.find("~", min_bytes=MiB, budget=4 * EDGE + 1024)
        self.assertTrue(cut["coverage"]["partial"])
        again = self.find()
        self.assertEqual(again["groups"], [])
        self.assertEqual(again["coverage"]["bytes_hashed"], 4 * MiB)

    def test_a_rewrite_that_restores_the_modification_time_is_read_again(self):
        data = os.urandom(4 * MiB)
        first = self.write("a/f.bin", data)
        self.write("b/f.bin", data)
        self.find()
        before = os.stat(first)
        with open(first, "r+b") as handle:
            handle.seek(2 * MiB)
            handle.write(os.urandom(4096))
        os.utime(first, ns=(before.st_atime_ns, before.st_mtime_ns))  # as rsync -t or cp -p
        found = self.find()
        self.assertEqual(found["groups"], [])
        self.assertGreater(found["coverage"]["bytes_hashed"], 4 * MiB)

    def test_an_old_cache_table_gains_change_times(self):
        conn_path = self.root / "state" / "diskline.sqlite3"
        duplicates._ready.discard(str(storage.STATE))
        import sqlite3

        with contextlib.closing(sqlite3.connect(conn_path)) as conn, conn:
            conn.execute("DROP TABLE IF EXISTS hash_cache")
            conn.execute(
                """CREATE TABLE hash_cache(path TEXT PRIMARY KEY, dev INTEGER NOT NULL,
                   ino INTEGER NOT NULL, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
                   head TEXT, tail TEXT, full TEXT, used INTEGER NOT NULL)"""
            )
        data = os.urandom(2 * MiB)
        self.write("a/x.bin", data)
        self.write("b/x.bin", data)
        self.assertEqual(len(self.find()["groups"]), 1)
        self.assertEqual(self.find()["coverage"]["bytes_hashed"], 0)

    @MAC_ONLY
    def test_one_data_stream_stays_one_group_whatever_the_cache_holds(self):
        data = os.urandom(4 * MiB)
        a = self.write("a/x.bin", data)
        self.clone(a, "b/x.bin")
        self.clone(a, "c/x.bin")
        independent = self.write("d/x.bin", data)
        self.assertEqual([g["copies"] for g in self.find()["groups"]], [4])
        independent.unlink()
        self.record_gone(independent)
        # a/x.bin's whole-file hash is cached, the clones' are not.
        found = self.find()
        self.assertEqual([(g["copies"], g["match"]) for g in found["groups"]], [(3, "clone")])

    @MAC_ONLY
    def test_space_held_by_a_snapshot_is_not_called_cloned(self):
        # Reviewer repro: the extras are a clone family a snapshot holds.
        data = os.urandom(4 * MiB)
        self.write("Documents/keep/x.bin", data)
        extra = self.write("Documents/e1/x.bin", data)
        self.clone(extra, "Documents/e2/x.bin")
        with patch.object(explain, "snapshot_time", return_value=int(time.time()) + 60):
            found = self.find()
        (group,) = found["groups"]
        self.frees_known(group)
        if not group["snapshots"]:
            self.skipTest("The scanner did not count the snapshot")
        self.assertNotEqual(group["kind"], "cloned")
        self.assertIn("snapshots", group["basis"])
        self.assertLessEqual(group["shared_bytes"] + group["frees"] + group["snapshots"], group["allocated"])
        self.assertEqual(found["summary"]["snapshots"], group["snapshots"])

    def test_copies_inside_apps_installs_and_node_modules_are_never_offered(self):
        data = os.urandom(MiB + 5)
        self.write("Applications/Tool.app/Contents/Frameworks/lib.dylib", data)
        self.write(".local/share/mise/installs/tool/1.2.3/lib.dylib", data)
        self.write("Documents/proj/node_modules/pkg/lib.dylib", data)
        self.write("Downloads/lib.dylib", data)
        oldest = self.write("Desktop/lib.dylib", data)
        os.utime(oldest, (1, 1))
        (group,) = self.find()["groups"]
        # The oldest loose copy stays; the other loose one is all that is offered.
        self.assertEqual(group["keeper"]["path"], "~/Desktop/lib.dylib")
        self.assertEqual(group["extras"], ["~/Downloads/lib.dylib"])
        self.assertEqual(group["kept_inside"], 3)
        self.assertEqual(group["inside_bytes"], 3 * (MiB + 5))
        self.assertEqual(group["inside"], ["app", "install", "node_modules"])
        entries = self.by_path(group)
        self.assertEqual(
            entries["~/.local/share/mise/installs/tool/1.2.3/lib.dylib"]["inside"]["root"], "~/.local/share/mise/installs/tool/1.2.3"
        )
        self.assertFalse(entries["~/Documents/proj/node_modules/pkg/lib.dylib"]["removable"])
        self.assertTrue(entries["~/Downloads/lib.dylib"]["removable"])
        self.assertIn("3 more copies stay", group["basis"])

    def test_a_group_with_no_second_loose_copy_offers_nothing(self):
        data = os.urandom(MiB + 9)
        self.write(".local/share/mise/installs/tool/1.2.3/bin/tool", data)
        self.write(".local/share/mise/installs/tool/1.2.4/bin/tool", data)
        found = self.find()
        (group,) = found["groups"]
        self.assertEqual((group["extras"], group["frees"], group["kind"]), ([], 0, "kept"))
        self.assertEqual((group["offered"], group["move"]), (0, 0))
        self.assertEqual(group["keeper"]["reason"], "In an install, so it stays")
        self.assertEqual(group["inside_bytes"], MiB + 9)
        self.assertEqual(group["certainty"], "likely")
        self.assertEqual(found["summary"]["kinds"]["kept"], 1)
        self.assertEqual(found["summary"]["inside_bytes"], MiB + 9)
        self.assertEqual(found["summary"]["offered"], 0)

    def test_programs_outside_your_folders_are_never_offered(self):
        data = os.urandom(MiB + 11)
        tool = self.write(".sample-agent/runtime/cli/worker", data)
        cached = self.write("Library/Caches/runtime/node", data)
        backup = self.write(".local/share/tool/node.bak", data)
        for path in (tool, cached, backup):
            os.chmod(path, 0o755)
        (group,) = self.find()["groups"]
        self.assertEqual((group["extras"], group["kind"], group["frees"]), ([], "kept", 0))
        entries = self.by_path(group)
        self.assertEqual(entries["~/.sample-agent/runtime/cli/worker"]["inside"]["kind"], "program")
        # A cache or backup outside your folders is not offered either.
        self.assertEqual(entries["~/Library/Caches/runtime/node"]["inside"]["kind"], "other")
        self.assertEqual(entries["~/.local/share/tool/node.bak"]["inside"]["kind"], "other")
        self.assertEqual(group["keeper"]["reason"], "Program file, so it stays")
        # Programs downloaded into your folders are loose files.
        for rel in ("Downloads/node", "Downloads/old/node"):
            os.chmod(self.write(rel, data), 0o755)
        lib = os.urandom(MiB + 13)
        self.write("Library/Application Support/One/Widevine/4.1/lib.dylib", lib)
        self.write("Library/Application Support/Two/Widevine/4.1/lib.dylib", lib)
        found = {g["name"]: g for g in self.find()["groups"]}
        self.assertEqual(found["node"]["keeper"]["path"], "~/Downloads/node")
        self.assertEqual(found["node"]["extras"], ["~/Downloads/old/node"])
        self.assertEqual((found["lib.dylib"]["extras"], found["lib.dylib"]["kind"]), ([], "kept"))
        home = space.home_key()
        self.assertTrue(duplicates.runs_from(f"{home}/Documents/p/.venv/bin/python"))
        self.assertFalse(duplicates.runs_from(f"{home}/Downloads/node"))

    def test_where_copies_belong(self):
        home = space.home_key()
        staged = self.home / "Applications/.Tool.staged/Contents"
        staged.mkdir(parents=True)
        (staged / "Info.plist").write_text("")
        cases = {
            "Applications/.Tool.staged/Contents/Frameworks/E.framework/Versions/A/E": ("app", "Applications/.Tool.staged"),
            ".local/share/mise/installs/example/1.2.3/Example.app/Contents/MacOS/x": ("install", ".local/share/mise/installs/example/1.2.3"),
            ".local/share/mise/installs/example-cli/2.3.4/helper": ("install", ".local/share/mise/installs/example-cli/2.3.4"),
            ".sample-app/node_modules/electron/dist/Electron.app/Contents/x": ("node_modules", ".sample-app/node_modules"),
            ".sample-cli/packages/standalone/releases/1.2.3-aarch64-apple-darwin/bin/example": (
                "install", ".sample-cli/packages/standalone/releases/1.2.3-aarch64-apple-darwin"),
            ".sample-server/bindings/2.3.4/example.node": ("install", ".sample-server/bindings/2.3.4"),
            "Library/Developer/CoreSimulator/Devices/B15D/data/x.dmg": ("simulator", "Library/Developer/CoreSimulator/Devices/B15D"),
            "Library/Developer/Xcode/DerivedData/App-abc/Build/x": ("build", "Library/Developer/Xcode/DerivedData/App-abc"),
            "src/tauri/target/debug/app": ("build", "src/tauri/target"),
            ".pyenv/versions/3.12.1/lib/libpython.dylib": ("install", ".pyenv/versions/3.12.1"),
            # Python and conda environments, wherever they are.
            "p1/.venv/lib/python3.12/site-packages/torch/lib/libtorch_cpu.dylib": ("install", "p1/.venv"),
            "p2/env/lib/python3.12/dist-packages/x.so": ("install", "p2/env"),
            "miniconda3/envs/a/lib/libmkl_core.2.dylib": ("install", "miniconda3/envs/a"),
            "miniconda3/lib/libmkl_core.2.dylib": ("install", "miniconda3"),
            # Packages macOS shows as one item, media libraries, device backups.
            "Pictures/Photos Library.photoslibrary/originals/A/x.heic": ("package", "Pictures/Photos Library.photoslibrary"),
            "Movies/Trip.fcpbundle/Day 1/Original Media/clip.mov": ("package", "Movies/Trip.fcpbundle"),
            "Documents/VMs/Linux.utm/Data/disk.img": ("package", "Documents/VMs/Linux.utm"),
            "Documents/Work.sparsebundle/bands/1f": ("package", "Documents/Work.sparsebundle"),
            "Library/Application Support/MobileSync/Backup/00008030-ABC/ab/abcdef": (
                "device_backup", "Library/Application Support/MobileSync/Backup/00008030-ABC"),
            "Music/Music/Media.localized/Music/x.m4a": ("library", "Music/Music"),
            # A versioned package cache: packages/<P>/<P>-<version>.
            "package-cache/packages/A/A-1.0.12.0/linux-x86_64/lib/a.jar": ("install", "package-cache/packages/A/A-1.0.12.0"),
        }
        for rel, (kind, root) in cases.items():
            self.assertEqual(duplicates.inside(f"{home}/{rel}"), {"kind": kind, "root": f"{home}/{root}"}, rel)
        for rel in ("r1/.git/objects/pack/pack-X.pack", "Documents/r3/.git/lfs/objects/ab/cd/x", "r4/.jj/repo/store/x", "r5/.hg/store/x.i"):
            root = rel.split("/.")[0]
            self.assertEqual(
                duplicates.inside(f"{home}/{rel}"), {"kind": "git", "root": f"{home}/{root}", "data": True}, rel
            )
        for rel in (
            ".sample-models/weights/q.gguf",
            "Library/Caches/updater/pending/K.zip",
            "target/x.bin",
            "Music/2.1/x.wav",
            "Documents/Notes/Contents/x.bin",  # a folder named Contents is not a bundle
            ".Trash/old/1.2.3/x.bin",  # the Trash is not a tool's versioned folder
            "Documents/packages/A/B-1.0/x.jar",
        ):
            self.assertIsNone(duplicates.inside(f"{home}/{rel}"), rel)

    def test_copies_in_python_and_conda_environments_are_never_offered(self):
        data = os.urandom(MiB + 17)
        rels = {
            "Documents/p1/.venv/lib/python3.12/site-packages/torch/lib/libtorch_cpu.dylib": "~/Documents/p1/.venv",
            "Documents/p2/.venv/lib/python3.12/site-packages/torch/lib/libtorch_cpu.dylib": "~/Documents/p2/.venv",
            "Documents/p3/env/lib/libtorch_cpu.dylib": "~/Documents/p3/env",
            "Documents/tools/envs/b/lib/libtorch_cpu.dylib": "~/Documents/tools/envs/b",
            "miniconda3/envs/a/lib/libtorch_cpu.dylib": "~/miniconda3/envs/a",
        }
        for rel in rels:
            self.write(rel, data)
        (self.home / "Documents/p3/env/pyvenv.cfg").write_text("home = /usr/bin\n")
        (self.home / "Documents/tools/envs/b/conda-meta").mkdir()
        (group,) = self.find()["groups"]
        self.assertEqual((group["extras"], group["kind"], group["offered"]), ([], "kept", 0))
        self.assertEqual(
            {e["path"]: e["inside"]["root"] for e in group["entries"]}, {f"~/{r}": root for r, root in rels.items()}
        )
        self.assertEqual(group["inside"], ["install"])

    def test_repository_data_is_never_offered(self):
        data = os.urandom(MiB + 19)
        for rel in (
            "Documents/r1/.git/objects/pack/pack-X.pack",
            "Documents/r2/.git/objects/pack/pack-X.pack",
            "Documents/r3/.git/lfs/objects/ab/cd/abcd",
            "Documents/r4/.hg/store/data/x.i",
        ):
            self.write(rel, data)
        (group,) = self.find()["groups"]
        self.assertEqual((group["extras"], group["kind"]), ([], "kept"))
        for e in group["entries"]:
            self.assertEqual((e["inside"]["kind"], e["inside"]["label"]), ("git", "Repository data"), e["path"])
        self.assertEqual(
            self.by_path(group)["~/Documents/r3/.git/lfs/objects/ab/cd/abcd"]["inside"]["root"], "~/Documents/r3"
        )
        self.assertEqual(group["keeper"]["reason"], "Repository data, so it stays")

    def test_copies_in_packages_and_device_backups_are_never_offered(self):
        data = os.urandom(MiB + 23)
        rels = {
            "Pictures/Photos Library.photoslibrary/originals/A/IMG.heic": ("package", "~/Pictures/Photos Library.photoslibrary"),
            "Movies/Trip.fcpbundle/Day 1/Original Media/clip.mov": ("package", "~/Movies/Trip.fcpbundle"),
            "Documents/VMs/Linux.utm/Data/disk.img": ("package", "~/Documents/VMs/Linux.utm"),
            "Library/Application Support/MobileSync/Backup/00008030-ABC/ab/abcdef": (
                "device_backup", "~/Library/Application Support/MobileSync/Backup/00008030-ABC"),
            "Documents/Old Tool/Contents/Resources/blob": ("app", "~/Documents/Old Tool"),
        }
        (self.home / "Documents/Old Tool/Contents").mkdir(parents=True)
        (self.home / "Documents/Old Tool/Contents/Info.plist").write_text("")
        if not storage.LINUX:
            # A package type only macOS knows (no suffix of ours, no Info.plist).
            for suffix in (".docset", ".download", ".mlpackage", ".xcplugin", ".wdgt"):
                probe = self.root / f"probe{suffix}"
                probe.mkdir()
                ours = suffix.endswith(duplicates.BUNDLE_SUFFIXES + duplicates.PACKAGE_SUFFIXES)
                if not ours and duplicates.is_package(str(probe)):
                    rels[f"Documents/Ref{suffix}/data/blob"] = ("package", f"~/Documents/Ref{suffix}")
                    break
        for rel in rels:
            self.write(rel, data)
        self.write("Downloads/blob", data)
        (group,) = self.find()["groups"]
        self.assertEqual(group["keeper"]["path"], "~/Downloads/blob")
        self.assertEqual(group["keeper"]["reason"], "Your only loose copy: the others stay with what they belong to")
        self.assertEqual((group["extras"], group["kind"], group["frees"]), ([], "kept", 0))
        found = {e["path"]: (e["inside"]["kind"], e["inside"]["root"]) for e in group["entries"] if not e["keeper"]}
        self.assertEqual(found, {f"~/{r}": where for r, where in rels.items()})
        if not storage.LINUX:
            self.assertTrue(any(r.startswith("Documents/Ref") for r in rels), "no package type found to probe")

    def test_a_copy_in_the_trash_is_never_the_one_kept(self):
        # Reviewer repro: the Trash copies were kept and the loose one offered,
        # so emptying the Trash lost both.
        data = os.urandom(MiB + 29)
        for rel in (".Trash/oldrepo/assets/big.bin", ".Trash/Old.app/Contents/Resources/big.bin"):
            os.utime(self.write(rel, data), (1, 1))
        self.write("Documents/big.bin", data)
        (group,) = self.find()["groups"]
        self.assertEqual(group["keeper"]["path"], "~/Documents/big.bin")
        self.assertEqual((group["extras"], group["kind"], group["frees"]), ([], "kept", 0))
        self.assertEqual({e["inside"]["kind"] for e in group["entries"] if not e["keeper"]}, {"trash"})
        other = os.urandom(MiB + 31)
        self.write(".Trash/a/x.bin", other)
        self.write(".Trash/b/x.bin", other)
        group = next(g for g in self.find()["groups"] if g["size"] == MiB + 31)
        self.assertEqual((group["extras"], group["keeper"]["reason"]), ([], "Every copy is in the Trash"))

    def test_versioned_package_caches_are_installs(self):
        data = os.urandom(MiB + 37)
        versions = ("1.0.12.0", "1.0.13.0")
        for v in versions:
            self.write(f"Documents/package-cache/packages/A/A-{v}/lib/a.jar", data)
        (group,) = self.find()["groups"]
        self.assertEqual((group["extras"], group["kind"]), ([], "kept"))
        self.assertEqual({e["inside"]["kind"] for e in group["entries"]}, {"install"})
        self.assertEqual(
            sorted(e["inside"]["root"] for e in group["entries"]),
            [f"~/Documents/package-cache/packages/A/A-{v}" for v in versions],
        )

    def test_a_folder_you_labelled_your_own_data_is_offered(self):
        import labels

        data = os.urandom(MiB + 47)
        self.write("Archive/2019/clip.mov", data)
        self.write("Archive/2020/clip.mov", data)
        (group,) = self.find()["groups"]
        self.assertEqual((group["extras"], group["kind"]), ([], "kept"))
        self.folder("Archive")
        labels.set_label("~/Archive", "Old footage", "personal")
        # A stray project file in the labelled folder itself hides nothing.
        (self.home / "Archive/package.json").write_text("{}")
        (group,) = self.find()["groups"]
        self.assertEqual(group["keeper"]["path"], "~/Archive/2019/clip.mov")
        self.assertEqual(group["extras"], ["~/Archive/2020/clip.mov"])

    def test_one_trash_move_takes_at_most_its_item_limit(self):
        import trash

        data = os.urandom(MiB + 43)
        for name in ("a", "b", "c", "d"):
            self.write(f"Documents/{name}/x.bin", data)
        os.link(self.home / "Documents/b/x.bin", self.home / "Documents/b/y.bin")
        self.record(self.home / "Documents/b/y.bin")
        with patch.object(trash, "MAX_ITEMS", 2):
            (group,) = self.find()["groups"]
        self.assertEqual(group["keeper"]["path"], "~/Documents/a/x.bin")
        # b's two names fill one move; c and d wait for a next one.
        self.assertEqual(sorted(group["extras"]), ["~/Documents/b/x.bin", "~/Documents/b/y.bin"])
        self.assertEqual((group["offered"], group["move"], group["more_extras"]), (3, 1, 2))
        self.assertIn("in a next one", group["basis"])
        self.frees_known(group)
        self.assertAlmostEqual(group["frees"], MiB + 43, delta=MiB // 4)

    @MAC_ONLY  # the macOS trash command
    def test_nothing_moves_once_the_copy_kept_is_gone_or_changed(self):
        import trash

        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        bin_ = self.root / "trash-bin"
        bin_.mkdir()
        fake = bin_dir / "trash"
        fake.write_text(f'#!/bin/sh\nshift\nexec /bin/mv "$1" "{bin_}/"\n')
        fake.chmod(0o755)
        self.stack.enter_context(patch.object(trash, "TRASH", str(fake)))
        data = os.urandom(MiB + 41)
        keeper = self.write("Documents/k/a.bin", data)
        self.write("Downloads/a.bin", data)
        self.write("Desktop/a.bin", data)
        (group,) = self.find()["groups"]
        keep = [group["keeper"]["path"]]
        self.assertEqual(keep, ["~/Documents/k/a.bin"])
        # The kept copy, a hard link to it or a folder holding it never moves.
        os.link(keeper, self.home / "Documents/a-link.bin")
        now = lambda *more: self.expect("~/Documents/k/a.bin", *more)  # noqa: E731
        plan = trash.preview(["~/Documents/k/a.bin", "~/Documents/a-link.bin"], keep, now("~/Documents/a-link.bin"))
        self.assertEqual([i["reason"] for i in plan["items"]], ["The same file as the copy to keep"] * 2)
        self.assertIsNone(plan["token"])
        plan = trash.preview(["~/Documents/k"], keep, now("~/Documents/k"))
        self.assertEqual(plan["items"][0]["reason"], "Contains the copy to keep")
        # Another spelling of the copy to keep is refused, so the folder
        # holding it cannot slip past (reviewer repro: ~/documents/k/a.bin).
        variant = self.home / "documents/k/a.bin"
        plan = trash.preview(["~/Documents/k"], ["~/documents/k/a.bin"], self.expect("~/Documents/k", "~/documents/k/a.bin"))
        self.assertFalse(plan["items"][0]["ok"])
        self.assertIsNone(plan["token"])
        if variant.exists():  # a volume that ignores case
            self.assertEqual(plan["items"][0]["reason"], "The copy to keep does not match the name on disk")
        st = os.lstat(self.home / "Documents/k")
        self.assertIn((st.st_dev, st.st_ino), trash.kept_folders(space.normalize("~/Documents/k/a.bin")))
        plan = trash.preview(group["extras"], keep, now(*group["extras"]))
        self.assertTrue(all(i["ok"] for i in plan["items"]))
        keeper.unlink()
        keeper.write_bytes(data)  # the same bytes, another file
        done = trash.execute(plan["token"])
        self.assertEqual(
            [(r["status"], r["reason"]) for r in done["results"]], [("skipped", "Keeper changed")] * 2
        )
        self.assertTrue((self.home / "Downloads/a.bin").exists())
        plan = trash.preview(group["extras"], keep, now(*group["extras"]))
        done = trash.execute(plan["token"])
        self.assertEqual([r["status"] for r in done["results"]], ["trashed", "trashed"])
        self.assertTrue(keeper.exists())
        plan = trash.preview(["~/Documents/a-link.bin"], ["~/Documents/gone.bin"], self.expect("~/Documents/a-link.bin", "~/Documents/gone.bin"))
        self.assertEqual(plan["items"][0]["reason"], "The copy to keep no longer exists")
        self.assertIsNone(plan["token"])
        for bad in ("~/Documents/k/a.bin", ["~/Documents/k/a.bin"] * 11, [1]):
            with self.assertRaises(ValueError):
                trash.preview(["~/Documents/a-link.bin"], bad)

    def git_calls(self):
        """Count git ls-files runs while searching."""
        calls = []
        real = explain.git

        def counting(*args, **kw):
            calls.append(args[1])
            return real(*args, **kw)

        self.stack.enter_context(patch.object(explain, "git", counting))
        return lambda: len([a for a in calls if "ls-files" in a])

    @MAC_ONLY  # the macOS trash command
    def test_a_copy_edited_since_the_search_never_moves(self):
        import trash

        bin_ = self.root / "trash-bin"
        bin_.mkdir()
        fake = self.root / "trash"
        fake.write_text(f'#!/bin/sh\nshift\nexec /bin/mv "$1" "{bin_}/"\n')
        fake.chmod(0o755)
        self.stack.enter_context(patch.object(trash, "TRASH", str(fake)))
        data = os.urandom(MiB + 73)
        keeper = self.write("Documents/k/a.bin", data)
        down = self.write("Downloads/a.bin", data)
        desk = self.write("Desktop/a.bin", data)
        os.link(desk, self.home / "Desktop/b.bin")  # two names, one file
        self.record(self.home / "Desktop/b.bin")
        (group,) = self.find()["groups"]
        self.assertEqual(sorted(group["extras"]), ["~/Desktop/a.bin", "~/Desktop/b.bin", "~/Downloads/a.bin"])
        # Through JSON, as the dashboard and agents pass it: times are strings.
        expected = json.loads(json.dumps(group["expected"]))
        self.assertEqual(sorted(expected), sorted([*group["extras"], group["keeper"]["path"]]))
        self.assertEqual(expected["~/Downloads/a.bin"]["mtime_ns"], str(down.stat().st_mtime_ns))
        keep = [group["keeper"]["path"]]
        plan = trash.preview(group["extras"], keep, expected)
        self.assertTrue(all(i["ok"] for i in plan["items"]))
        # Edited after the search: that copy is not ok, the others are.
        os.utime(down, ns=(down.stat().st_atime_ns, down.stat().st_mtime_ns + 1000))
        plan = trash.preview(group["extras"], keep, expected)
        reasons = {i["path"]: i["reason"] for i in plan["items"]}
        self.assertEqual(reasons[space.normalize("~/Downloads/a.bin")], "Changed since the search")
        self.assertIsNone(reasons[space.normalize("~/Desktop/a.bin")])
        # The copy to keep edited after the search: nothing is ok.
        with open(keeper, "r+b") as handle:
            handle.write(b"\0")
        plan = trash.preview(group["extras"], keep, expected)
        reasons = {i["path"]: i["reason"] for i in plan["items"]}
        self.assertEqual(reasons[space.normalize("~/Desktop/a.bin")], "The copy to keep changed since the search")
        self.assertFalse(any(i["ok"] for i in plan["items"]))
        self.assertIsNone(plan["token"])
        # Edited after the preview: skipped when moving. Both names of the
        # Desktop file still move although the first move sets its change time.
        with open(keeper, "r+b") as handle:
            handle.write(data[:1])
        fresh = {**expected, **{p: duplicates.expected({"id": duplicates.identity(os.stat(self.home / p[2:]))})
                                for p in ("~/Documents/k/a.bin", "~/Downloads/a.bin")}}
        plan = trash.preview(group["extras"], keep, fresh)
        self.assertTrue(all(i["ok"] for i in plan["items"]), plan["items"])
        with open(down, "ab") as handle:
            handle.write(b"x")
        done = {r["path"]: (r["status"], r["reason"]) for r in trash.execute(plan["token"])["results"]}
        self.assertEqual(done[space.normalize("~/Downloads/a.bin")], ("skipped", "Changed since the search"))
        self.assertEqual(done[space.normalize("~/Desktop/a.bin")][0], "trashed")
        self.assertEqual(done[space.normalize("~/Desktop/b.bin")][0], "trashed")
        self.assertTrue(down.exists() and keeper.exists())
        for bad in ([1], {"~/Downloads/a.bin": {"size": 1}}, {"~/Downloads/a.bin": {"size": "x", "mtime_ns": "1", "ctime_ns": "1"}}):
            with self.assertRaises(ValueError):
                trash.preview(["~/Downloads/a.bin"], keep, bad)
        # With keep, expected must cover every item and copy to keep.
        partial = {k: v for k, v in expected.items() if k != "~/Documents/k/a.bin"}
        for missing in (None, {}, partial, {"~/Documents/k/a.bin": expected["~/Documents/k/a.bin"]}):
            with self.assertRaises(ValueError) as caught:
                trash.preview(["~/Desktop/a.bin"], keep, missing)
            self.assertIn("expected", str(caught.exception))

    @unittest.skipUnless(Path(explain.GIT).exists(), "git not installed")
    def test_copies_in_a_git_work_tree_are_never_offered_and_one_is_kept(self):
        # Reviewer repro: ~/Documents/proj ignores models/ and build/; the
        # copies there were offered and the older Downloads copy kept.
        weights, jar, tracked = os.urandom(MiB + 3), os.urandom(MiB + 5), os.urandom(MiB + 7)
        repo = self.home / "Documents/proj"
        self.write("Documents/proj/models/weights.bin", weights)
        self.write("Documents/proj/build/libs/app.jar", jar)
        self.write("Documents/proj/data/model.bin", tracked)
        for rel, data in (("Downloads/weights.bin", weights), ("Downloads/app.jar", jar), ("Downloads/model.bin", tracked)):
            os.utime(self.write(rel, data), (1, 1))
        (repo / ".gitignore").write_text("models/\nbuild/\n")
        self.write("projects/Pkg/model.bin", tracked)  # a work tree outside your folders
        (self.home / "projects/Pkg/.git").mkdir()
        # A linked worktree: .git is a file naming where the data is.
        self.write("Documents/wt/model.bin", tracked)
        (self.home / "Documents/wt/.git").write_text("gitdir: /nowhere/.git/worktrees/wt\n")
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.home), "GIT_CONFIG_NOSYSTEM": "1"}
        for args in (["init", "-q"], ["add", ".gitignore", "data/model.bin"]):
            subprocess.run([explain.GIT, "-C", repo, *args], check=True, env=env, capture_output=True)
        runs = self.git_calls()
        groups = {g["name"]: g for g in self.find()["groups"]}
        self.assertEqual(runs(), 0)  # below home, git is not asked at all
        for name, rel in (("weights.bin", "models/weights.bin"), ("app.jar", "build/libs/app.jar"), ("model.bin", "data/model.bin")):
            group = groups[name]
            self.assertEqual(group["keeper"]["path"], f"~/Documents/proj/{rel}", name)
            self.assertEqual(
                group["keeper"]["reason"], "In a repository: it stays with the project, so loose copies in Downloads can go"
            )
            self.assertEqual(group["extras"], [f"~/Downloads/{name}"], name)
            entry = self.by_path(group)[f"~/Documents/proj/{rel}"]
            self.assertEqual((entry["inside"]["kind"], entry["inside"]["label"]), ("git", "In a repository"))
            self.assertEqual(entry["inside"]["root"], "~/Documents/proj")
            self.assertFalse(entry["removable"])
            self.assertIsNone(entry["disposable"])
        entries = self.by_path(groups["model.bin"])
        self.assertEqual(entries["~/projects/Pkg/model.bin"]["inside"]["kind"], "git")
        self.assertEqual(entries["~/Documents/wt/model.bin"]["inside"]["root"], "~/Documents/wt")
        self.assertFalse(entries["~/Documents/wt/model.bin"]["removable"])

    @unittest.skipUnless(Path(explain.GIT).exists(), "git not installed")
    def test_git_runs_once_for_the_home_work_tree_and_only_for_what_it_tracks(self):
        # A dotfiles repository at home: only what it tracks stays.
        for name in ("a", "bb", "ccc"):
            data = os.urandom(MiB + len(name) * 101)
            self.write(f"Documents/x/{name}.bin", data)
            self.write(f"Documents/other/{name}.bin", data)
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.home), "GIT_CONFIG_NOSYSTEM": "1"}
        for args in (["init", "-q"], ["add", "Documents/x/a.bin"]):
            subprocess.run([explain.GIT, "-C", self.home, *args], check=True, env=env, capture_output=True)
        runs = self.git_calls()
        groups = {g["name"]: g for g in self.find()["groups"]}
        self.assertEqual(runs(), 1)
        entry = self.by_path(groups["a.bin"])["~/Documents/x/a.bin"]
        self.assertEqual((entry["inside"]["kind"], entry["inside"]["label"]), ("git", "Tracked in git"))
        # The filed loose copy is kept; the tracked one stays, never an extra.
        self.assertEqual(groups["a.bin"]["keeper"]["path"], "~/Documents/other/a.bin")
        self.assertEqual(groups["a.bin"]["extras"], [])
        self.assertFalse(entry["removable"])
        for name in ("bb.bin", "ccc.bin"):  # untracked: loose documents
            self.assertEqual(groups[name]["offered"], 1, name)
            self.assertTrue(all(e["inside"] is None for e in groups[name]["entries"]), name)

    def test_copies_in_project_folders_are_never_offered_and_one_is_kept(self):
        data = os.urandom(MiB + 53)
        (self.home / "Documents/App/App.xcodeproj").mkdir(parents=True)
        markers = {"Documents/web": "package.json", "Documents/rs": "Cargo.toml", "Documents/py": "pyproject.toml"}
        for folder, marker in markers.items():
            (self.home / folder).mkdir(parents=True)
            (self.home / folder / marker).write_text("{}")
        oldest = self.write("Documents/App/Assets/intro.mov", data)
        os.utime(oldest, (5, 5))
        for folder in markers:
            self.write(f"{folder}/public/intro.mov", data)
        os.utime(self.write("Downloads/intro.mov", data), (1, 1))
        (self.home / "Downloads/package.json").write_text("{}")  # loose in Downloads: no project
        self.write("Movies/intro.mov", data)
        (group,) = self.find()["groups"]
        # The loose copy filed in Movies is kept; project copies stay, never extras.
        self.assertEqual(group["keeper"]["path"], "~/Movies/intro.mov")
        self.assertEqual(group["extras"], ["~/Downloads/intro.mov"])
        entries = self.by_path(group)
        app = entries["~/Documents/App/Assets/intro.mov"]["inside"]
        self.assertEqual((app["kind"], app["label"], app["root"]), ("project", "In a project", "~/Documents/App"))
        self.assertIn("App.xcodeproj", app["hint"])
        for folder, marker in markers.items():
            entry = entries[f"~/{folder}/public/intro.mov"]
            self.assertEqual((entry["inside"]["kind"], entry["inside"]["root"]), ("project", f"~/{folder}"))
            self.assertIn(marker, entry["inside"]["hint"])
            self.assertFalse(entry["removable"])

    def test_a_copy_any_of_whose_names_belongs_to_something_is_kept(self):
        # Reviewer repro: a Music library file hard-linked into Downloads was
        # offered, as only its first name was looked at.
        data = os.urandom(MiB + 59)
        library = self.write("Music/Music/Media.localized/Music/x.m4a", data)
        (self.home / "Downloads").mkdir()
        os.link(library, self.home / "Downloads/x.m4a")
        self.record(self.home / "Downloads/x.m4a")
        os.utime(library, (1, 1))
        self.write("Documents/x.m4a", data)
        (group,) = self.find()["groups"]
        self.assertEqual(group["keeper"]["path"], "~/Documents/x.m4a")
        self.assertEqual((group["extras"], group["offered"]), ([], 0))
        linked = next(e for e in group["entries"] if not e["keeper"])
        self.assertEqual(sorted([linked["path"], *linked["links"]]), ["~/Downloads/x.m4a", "~/Music/Music/Media.localized/Music/x.m4a"])
        self.assertEqual((linked["inside"]["kind"], linked["inside"]["root"]), ("library", "~/Music/Music"))
        self.assertFalse(linked["removable"])
        # A name something may run from makes it a program, not only the first.
        tool = os.urandom(MiB + 61)
        self.write("Downloads/tool", tool)
        os.chmod(self.write("Music/.bin/tool", tool), 0o755)
        os.link(self.home / "Music/.bin/tool", self.home / "Documents/tool")
        self.record(self.home / "Documents/tool")
        group = next(g for g in self.find()["groups"] if g["size"] == MiB + 61)
        self.assertEqual(group["extras"], [])
        linked = self.by_path(group)["~/Documents/tool"]
        self.assertEqual((linked["inside"]["kind"], linked["inside"]["root"]), ("program", "~/Music/.bin/tool"))

    def test_a_filed_loose_copy_is_kept_over_a_copy_in_a_project(self):
        # Reviewer repros: the project copy was kept and the filed one
        # offered, though git clean -fdx or a rebuild removes the project's.
        cases = {
            "return.pdf": ("Documents/scratch/tmp/return.pdf", "Documents/Taxes/2025/return.pdf", "git"),
            "IMG_1.heic": ("Documents/site/public/img/IMG_1.heic", "Pictures/2025/IMG_1.heic", "project"),
            "out.mov": ("Documents/proj/build/out.mov", "Movies/Final/out.mov", "git"),
        }
        for folder in ("Documents/scratch/.git", "Documents/proj/.git"):
            (self.home / folder).mkdir(parents=True)
        (self.home / "Documents/proj/.gitignore").write_text("build/\n")
        (self.home / "Documents/site").mkdir(parents=True)
        (self.home / "Documents/site/package.json").write_text("{}")
        for n, (name, (inner, filed, _)) in enumerate(cases.items()):
            data = os.urandom(MiB + 83 + n)
            os.utime(self.write(inner, data), (1, 1))  # older: age alone would keep it
            self.write(filed, data)
        os.utime(self.write("Downloads/IMG_1.heic", self.home.joinpath(cases["IMG_1.heic"][1]).read_bytes()), (2, 2))
        groups = {g["name"]: g for g in self.find()["groups"]}
        for name, (inner, filed, kind) in cases.items():
            group = groups[name]
            self.assertEqual(group["keeper"]["path"], f"~/{filed}", name)
            entry = self.by_path(group)[f"~/{inner}"]
            self.assertEqual(entry["inside"]["kind"], kind, name)
            self.assertFalse(entry["removable"], name)
            self.assertNotIn(f"~/{inner}", group["extras"], name)
        self.assertEqual(groups["return.pdf"]["extras"], [])
        self.assertEqual(groups["IMG_1.heic"]["extras"], ["~/Downloads/IMG_1.heic"])

    def test_a_label_counts_as_your_own_data_only_strictly_inside_home(self):
        home = space.home_key()
        (self.home / "proj").mkdir()
        unit = {"paths": [f"{home}/proj/a.bin"]}
        for where, ok in (("/", False), (home, False), (None, False), (f"{home}/proj", True), (f"{home}/other", False)):
            entry = {"label_source": "user", "category": "personal", "label_path": where}
            context = {"entries": {unit["paths"][0]: entry}, "folders": {}}
            self.assertEqual(duplicates.offerable(unit, context), (ok, None), where)

    def test_a_filed_copy_is_kept_over_one_in_downloads_or_desktop(self):
        # Reviewer repro: the older ~/Downloads/report.pdf was kept and the
        # copy filed in ~/Documents/Taxes/2025 offered.
        data = os.urandom(MiB + 67)
        os.utime(self.write("Downloads/report.pdf", data), (1, 1))
        os.utime(self.write("Desktop/report.pdf", data), (2, 2))
        self.write("Documents/Taxes/2025/report.pdf", data)
        (group,) = self.find()["groups"]
        self.assertEqual(group["keeper"]["path"], "~/Documents/Taxes/2025/report.pdf")
        self.assertEqual(group["keeper"]["reason"], "Oldest copy outside Desktop and Downloads")
        self.assertEqual(sorted(group["extras"]), ["~/Desktop/report.pdf", "~/Downloads/report.pdf"])
        photo = os.urandom(MiB + 71)
        os.utime(self.write("Desktop/IMG_1.heic", photo), (1, 1))
        self.write("Pictures/2025/IMG_1.heic", photo)
        group = next(g for g in self.find()["groups"] if g["size"] == MiB + 71)
        self.assertEqual(group["keeper"]["path"], "~/Pictures/2025/IMG_1.heic")
        # A project downloaded into Downloads does not win over a filed copy.
        hero = os.urandom(MiB + 79)
        (self.home / "Downloads/site-main").mkdir()
        (self.home / "Downloads/site-main/package.json").write_text("{}")
        os.utime(self.write("Downloads/site-main/img/hero.png", hero), (1, 1))
        self.write("Documents/Design/hero.png", hero)
        group = next(g for g in self.find()["groups"] if g["size"] == MiB + 79)
        self.assertEqual(group["keeper"]["path"], "~/Documents/Design/hero.png")
        self.assertEqual(group["extras"], [])

    @MAC_ONLY
    def test_the_copy_kept_is_the_one_whose_blocks_stay_anyway(self):
        data = os.urandom(4 * MiB)
        oldest = self.write("Documents/y/a.bin", data)
        os.utime(oldest, (1, 1))
        shared = self.write("Documents/x/a.bin", data)
        unrecorded = self.home / "elsewhere/a.bin"
        unrecorded.parent.mkdir()
        if subprocess.run(["/bin/cp", "-c", shared, unrecorded], check=False).returncode:
            self.skipTest("no clones here")
        self.record(shared)  # its clone count is 2 now
        (group,) = self.find()["groups"]
        self.assertEqual(group["keeper"]["path"], "~/Documents/x/a.bin")
        self.assertEqual(group["extras"], ["~/Documents/y/a.bin"])
        self.frees_known(group)
        self.assertAlmostEqual(group["frees"], 4 * MiB, delta=MiB // 4)

    @MAC_ONLY
    def test_a_failed_read_does_not_overrun_the_budget(self):
        data = os.urandom(4 * MiB)
        a = self.write("a/x.bin", data)
        self.clone(a, "b/x.bin")  # a and b: one stream
        self.write("c/x.bin", data)
        real = duplicates.digest

        def spoil(unit, start, length, run):
            value = real(unit, start, length, run)
            if length > EDGE and unit["paths"][0].endswith("/a/x.bin"):
                with open(space.to_disk(unit["paths"][0]), "r+b") as handle:
                    handle.write(b"x")  # changed after being read
            return value

        budget = 3 * 2 * EDGE + 8 * MiB + MiB
        with patch.object(duplicates, "digest", spoil):
            found = duplicates.find("~", min_bytes=MiB, budget=budget)
        # a was read and then changed, b was read in its place; c no longer fits.
        cover = found["coverage"]
        self.assertLessEqual(cover["bytes_hashed"], budget)
        self.assertEqual(found["groups"], [])
        self.assertTrue(cover["partial"])
        self.assertEqual(cover["skipped"]["budget"], 3)

    def test_sparse_files_cost_their_allocated_size(self):
        size = 64 * MiB
        for name in ("a", "b"):
            path = self.home / name / "disk.img"
            path.parent.mkdir()
            with open(path, "wb") as handle:
                handle.write(b"head")
                handle.seek(size - 4)
                handle.write(b"tail")
            self.record(path)
        if (self.home / "a/disk.img").stat().st_blocks * 512 > 8 * MiB:
            self.skipTest("The temporary volume does not keep sparse files")
        found = duplicates.find("~", min_bytes=MiB, budget=4 * EDGE + 16 * MiB)
        self.assertFalse(found["coverage"]["partial"])
        self.assertEqual(len(found["groups"]), 1)
        self.assertGreater(found["coverage"]["bytes_hashed"], 16 * MiB)  # read in full

    def test_a_run_no_longer_running_stops(self):
        with storage.db() as conn:
            duplicates.ensure(conn)
            run_id = conn.execute(
                """INSERT INTO duplicate_run(started,updated,under,min_bytes,budget,status)
                   VALUES(0,0,'/home',0,0,'stopped')"""
            ).lastrowid
        with self.assertRaises(duplicates.Stopped):
            duplicates.Run(run_id, 1).beat(force=True)
        with storage.db() as conn:
            conn.execute("UPDATE duplicate_run SET status='running' WHERE id=?", (run_id,))
        duplicates.Run(run_id, 1).beat(force=True)  # running: no error

    def test_hashes_are_saved_while_a_search_runs(self):
        for name in ("one", "two"):
            data = os.urandom(MiB + len(name))
            self.write(f"a/{name}.bin", data)
            self.write(f"b/{name}.bin", data)
        saved = []
        real = duplicates.save_cache

        def recording(units):
            saved.append(len(units))
            return real(units)

        with patch.object(duplicates, "SAVE_SECONDS", 0), patch.object(duplicates, "save_cache", recording):
            self.find()
        self.assertGreaterEqual(len([n for n in saved if n]), 3)  # per group and stage, not once at the end


if __name__ == "__main__":
    unittest.main()
