import asyncio
import contextlib
import http.client
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import churn
import ledger
import owners
import space
import storage

KiB = 1024

MAC_ONLY = unittest.skipUnless(sys.platform == "darwin", "macOS only")


class KnowTests(unittest.TestCase):
    """Real scans of temporary folders, as in test_scan_accuracy."""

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
        path.write_bytes(os.urandom(kib * KiB))
        return path

    def tree(self, rel, files=3):
        for i in range(files):
            self.file(f"{rel}/App.bundle/Contents/part{i}")
        return self.volume / rel

    def size(self, rel):
        total = 0
        for root, _, names in os.walk(self.volume / rel):
            total += sum(os.lstat(Path(root) / n).st_blocks * 512 for n in names)
        return total

    def rescan(self):
        self.now += 60
        space.scan(True, {})
        return space.changes("24h", 100)

    def assertConsistent(self, result):
        summary = result["summary"]
        self.assertEqual(summary["grew"] + summary["shrank"], summary["scanned_delta"])

    # ---- change folding -------------------------------------------------------
    def test_replaced_temp_copy_is_one_churn_entry(self):
        self.file("home/stable/keep")
        clone = "home/X/com.google.Chrome.code_sign_clone"
        old = self.tree(f"{clone}/code_sign_clone.6EVaet")
        space.scan(True, {})
        before = self.size("home/X")
        shutil.rmtree(old)
        new = self.tree(f"{clone}/code_sign_clone.ZhpLH4", files=4)
        self.now += 60
        space.scan(True, {})

        with patch.object(churn, "fold"):
            plain = space.changes("24h", 100)["sources"]
        self.assertTrue(
            any("6EVaet" in s["path"] and s["kind"] == "gone" for s in plain)
        )
        self.assertTrue(any("ZhpLH4" in s["path"] and s["new"] for s in plain))

        result = space.changes("24h", 100)
        net = self.size("home/X") - before
        [entry] = result["sources"]
        folder = space.from_disk(str(self.volume / clone))
        self.assertEqual(entry["change"], "churn")
        self.assertEqual(entry["path"], folder + "/code_sign_clone.*")
        self.assertEqual(
            (entry["parent"], entry["pattern"]), (folder, "code_sign_clone.*")
        )
        self.assertEqual(entry["moved_from"], [space.from_disk(str(old))])
        self.assertEqual(entry["moved_to"], [space.from_disk(str(new))])
        self.assertEqual(entry["moved_bytes"], 3 * 16 * KiB)
        self.assertEqual((entry["delta"], entry["kind"]), (net, "d"))
        self.assertEqual(entry["bytes"] - entry["base"], entry["delta"])
        self.assertEqual(result["summary"]["scanned_delta"], net)
        self.assertEqual(result["summary"]["moved"], 3 * 16 * KiB)
        self.assertConsistent(result)

    def test_growing_cache_that_replaces_items_shows_its_net_growth(self):
        cache = "home/.cache/uv/archive-v0"
        self.file(f"{cache}/keep")
        for name in ("wD14vsKrww1dK2XB", "s3-8EHoiIWDMTj0W"):
            self.file(f"{cache}/{name}/pkg/lib.so", kib=32)
        space.scan(True, {})
        for name in ("wD14vsKrww1dK2XB", "s3-8EHoiIWDMTj0W"):
            shutil.rmtree(self.home / ".cache/uv/archive-v0" / name)
        for name in ("yz4l61PD-Y7E1728", "U1kfFTXgI3BS4dws", "4RVwCn3Z-XP3HRz_"):
            self.file(f"{cache}/{name}/pkg/lib.so", kib=96)
        result = self.rescan()
        [entry] = result["sources"]
        self.assertEqual(
            (entry["path"], entry["parent"], entry["change"], entry["label"]),
            (
                "/home/.cache/uv/archive-v0/*",
                "/home/.cache/uv/archive-v0",
                "churn",
                "uv cache",
            ),
        )
        self.assertEqual(len(entry["moved_to"]), 3)
        self.assertEqual(entry["moved_bytes"], 64 * KiB)
        self.assertEqual(entry["delta"], 3 * 96 * KiB - 64 * KiB)
        self.assertEqual(result["summary"]["grew"], entry["delta"])
        self.assertConsistent(result)

    def test_moved_folder_is_one_entry_and_its_folders_do_not_change(self):
        self.file("home/a/big/one")
        self.file("home/a/big/two")
        self.file("home/a/small")
        self.file("home/b/keep")
        space.scan(True, {})
        size = self.size("home/a/big")
        os.rename(self.home / "a/big", self.home / "b/big")
        result = self.rescan()
        [entry] = result["sources"]
        self.assertEqual(
            (entry["path"], entry["change"], entry["moved_from"]),
            ("/home/b/big", "moved", ["/home/a/big"]),
        )
        self.assertEqual((entry["delta"], entry["moved_bytes"]), (0, size))
        self.assertEqual(result["summary"]["scanned_delta"], 0)
        self.assertEqual(
            (result["summary"]["grew"], result["summary"]["shrank"]), (0, 0)
        )

        # Renamed back into its first folder next to a real change: the
        # rename folds by its recorded contents, the change still shows.
        self.file("home/a/grown", kib=64)
        os.rename(self.home / "b/big", self.home / "a/back")
        result = self.rescan()
        by_path = {s["path"]: s for s in result["sources"]}
        self.assertEqual(by_path["/home/a/back"]["change"], "moved")
        self.assertEqual(by_path["/home/a/grown"]["delta"], 64 * KiB)
        self.assertNotIn("/home/b", by_path)
        self.assertConsistent(result)

    def test_moves_need_the_same_name_or_recorded_contents(self):
        for folder in ("data", "logs", "other", "dest"):
            self.file(f"home/{folder}/keep")
        self.file("home/data/report.bin", kib=1024)
        self.file("home/logs/SecurePrintService_1.log", kib=256)
        self.file("home/data/thing/inner", kib=128)
        self.file("home/other/disk.img", kib=512)
        space.scan(True, {})
        # A file renamed in place has no recorded contents to prove it.
        (self.home / "data/report.bin").rename(self.home / "data/summary.bin")
        # Rotated logs of one size are different files.
        (self.home / "logs/SecurePrintService_1.log").unlink()
        self.file("home/logs/SecurePrintService_2.log", kib=256)
        # Same name elsewhere, but a file where a folder with contents was.
        shutil.rmtree(self.home / "data/thing")
        self.file("home/dest/thing", kib=128)
        # A file moved to another folder under its name is a move.
        (self.home / "other/disk.img").rename(self.home / "dest/disk.img")
        result = self.rescan()
        by_path = {s["path"]: s for s in result["sources"]}
        self.assertEqual(by_path["/home/dest/disk.img"]["change"], "moved")
        self.assertEqual(
            by_path["/home/dest/disk.img"]["moved_from"], ["/home/other/disk.img"]
        )
        for path in ("/home/data/report.bin", "/home/logs/SecurePrintService_1.log"):
            self.assertEqual(by_path[path]["kind"], "gone", path)
        self.assertEqual(by_path["/home/data/thing/inner"]["kind"], "gone")
        for path in (
            "/home/data/summary.bin",
            "/home/logs/SecurePrintService_2.log",
            "/home/dest/thing",
        ):
            self.assertTrue(by_path[path]["new"], path)
            self.assertIsNone(by_path[path]["change"], path)
        self.assertConsistent(result)

    def test_unrelated_or_word_like_changes_stay_separate(self):
        for folder in ("x", "y", "logs", "caches", "work"):
            self.file(f"home/{folder}/keep")
        self.file("home/x/alpha.bin", kib=64)
        self.file("home/logs/report-2023")
        self.file("home/caches/cache.ab12CD")
        self.file("home/work/ProjectA/notes", kib=64)
        space.scan(True, {})
        (self.home / "x/alpha.bin").unlink()
        (self.home / "logs/report-2023").unlink()
        (self.home / "caches/cache.ab12CD").unlink()
        shutil.rmtree(self.home / "work/ProjectA")
        # 25% larger in an unrelated folder: not a move.
        self.file("home/y/beta.bin", kib=80)
        # Same folder, but the names are words.
        self.file("home/logs/report-2024", kib=160)
        # Random-looking names that share most characters are not random.
        self.file("home/caches/cache.ab12CE", kib=16)
        # Same size, a sibling name, other contents: another project.
        self.file("home/work/ProjectB/draft", kib=64)
        result = self.rescan()
        changes = {s["path"]: s for s in result["sources"]}
        for path in (
            "/home/x/alpha.bin",
            "/home/logs/report-2023",
            "/home/caches/cache.ab12CD",
            "/home/work/ProjectA/notes",
        ):
            self.assertEqual(changes[path]["kind"], "gone", path)
        for path in (
            "/home/y/beta.bin",
            "/home/logs/report-2024",
            "/home/caches/cache.ab12CE",
            "/home/work/ProjectB/draft",
        ):
            self.assertTrue(changes[path]["new"], path)
        self.assertTrue(all(s["change"] is None for s in changes.values()))
        self.assertConsistent(result)

    def test_version_folders_replaced_by_an_update_fold_into_one(self):
        self.tree("home/Chrome.app/Versions/141.0.7390.123", files=2)
        space.scan(True, {})
        shutil.rmtree(self.home / "Chrome.app/Versions/141.0.7390.123")
        self.tree("home/Chrome.app/Versions/142.0.7444.176", files=8)
        result = self.rescan()
        [entry] = result["sources"]
        self.assertEqual(
            (entry["path"], entry["change"], entry["pattern"]),
            ("/home/Chrome.app/Versions/*", "churn", "*"),
        )
        self.assertEqual(entry["delta"], 6 * 16 * KiB)
        self.assertConsistent(result)

    def test_folding_scales_to_thousands_of_entries(self):
        def entry(path, kind, size, base, new):
            return {
                "path": path,
                "parent": churn.parent(path),
                "kind": kind,
                "bytes": size,
                "base": base,
                "new": new,
                "change": None,
            }

        info = {"/": entry("/", "d", 0, 0, False)}
        for folder in ("/logs", "/cache", "/a", "/b"):
            info[folder] = entry(folder, "d", 0, 0, False)
        for i in range(4000):
            size = (1000 + i % 7) * KiB
            info[f"/logs/old-{i}.log"] = entry(
                f"/logs/old-{i}.log", "gone", 0, size, False
            )
            info[f"/logs/new-{i}.log"] = entry(
                f"/logs/new-{i}.log", "f", size, None, True
            )
            info[f"/a/f{i}.bin"] = entry(f"/a/f{i}.bin", "gone", 0, size, False)
            info[f"/b/f{i}.bin"] = entry(f"/b/f{i}.bin", "f", size, None, True)
            name = os.urandom(8).hex()
            info[f"/cache/{name}x"] = entry(f"/cache/{name}x", "gone", 0, size, False)
            name = os.urandom(8).hex()
            info[f"/cache/{name}y"] = entry(f"/cache/{name}y", "d", size, None, True)
        deltas = {p: (e["bytes"] - (e["base"] or 0)) for p, e in info.items()}
        started = time.monotonic()
        churn.fold(deltas, info)
        self.assertLess(time.monotonic() - started, 3)
        folded = {p: e for p, e in info.items() if e.get("change")}
        self.assertEqual(folded["/cache/*"]["change"], "churn")
        self.assertEqual(len([p for p in folded if p.startswith("/b/")]), 4000)
        self.assertFalse([p for p in folded if p.startswith("/logs/")])

    def test_name_shapes(self):
        random_names = (
            "code_sign_clone.6EVaet",
            "code_sign_clone.ZhpLH4",
            "tmpk3j_x9ab",
            "2b9f8c3e-1d2a-4f5b-9c8d-7e6f5a4b3c2d",
            "a1b2c3d4e5f6",
            "MyApp-bxwcngmdcfjxgifkfjbrmjgmetro",
            "142.0.7444.176",
        )
        for name in random_names:
            self.assertIsNotNone(churn.shape(name), name)
        for name in (
            "Google Chrome.app",
            "ProjectA",
            "DerivedData",
            "iBooks",
            "node_modules",
            "report-2023",
            "Chrome142",
            "README",
            "archive-v0",
        ):
            self.assertIsNone(churn.shape(name), name)

    # ---- purpose labels -------------------------------------------------------
    def test_labels_pick_the_most_specific_pattern(self):
        cases = {
            "/home/.npm/_cacache/index": ("npm cache", "cache"),
            "/home/.npm/_logs/debug.log": ("npm logs", "cache"),
            "/home/.cache/uv/archive-v0": ("uv cache", "cache"),
            "/home/.claude/projects": ("Claude Code", "ai"),
            "/home/.michi/backups/2026": ("Michi backups", "backup"),
            "/home/.michi/logs": ("Michi", "ai"),
            "/home/Library/Caches/Google/Chrome/Default": ("Chrome cache", "cache"),
            "/home/Library/Caches/Other": ("App caches", "cache"),
            "/home/Pictures/Photos Library.photoslibrary/originals": (
                "Photos library",
                "personal",
            ),
            "/home/Library/Developer/Xcode/iOS DeviceSupport/18.1": (
                "Xcode device support",
                "cache",
            ),
            "/private/var/folders/np/abc/X/com.google.Chrome.code_sign_clone/x": (
                "Chrome update copy",
                "temp",
            ),
            "/private/var/folders/np/abc/C/other": ("macOS temp and caches", "temp"),
            "/nix/store/pkg": ("Nix store", "tools"),
        }
        # APFS ignores case; Linux file names do not.
        if sys.platform == "darwin":
            cases["/home/.NPM"] = ("npm cache", "cache")
        for path, (text, category) in cases.items():
            self.assertEqual(
                owners.label(path), {"label": text, "category": category}, path
            )
        for path in ("/", "/home", "/home/Documents/x", "/home/.npmrc", "relative"):
            self.assertIsNone(owners.label(path), path)

    def test_labels_reach_folders_changes_and_largest_files(self):
        self.file("home/.cache/uv/archive-v0/wheel", kib=32)
        self.file("home/notes/plain")
        space.scan(True, {})
        self.file("home/.cache/uv/archive-v0/second", kib=64)
        changes = self.rescan()["sources"]
        self.assertEqual(
            [(s["path"], s["label"], s["category"]) for s in changes],
            [("/home/.cache/uv/archive-v0/second", "uv cache", "cache")],
        )
        children = {k["path"]: k for k in space.folder("~")["children"]}
        self.assertEqual(children["/home/.cache"]["label"], None)
        self.assertEqual(children["/home/notes"]["label"], None)
        uv = space.folder("~/.cache/uv")
        self.assertEqual(uv["node"]["label"], "uv cache")
        self.assertEqual(uv["children"][0]["category"], "cache")
        files = {f["path"]: f for f in space.largest_files(10)}
        self.assertEqual(
            files["/home/.cache/uv/archive-v0/second"]["label"], "uv cache"
        )
        self.assertIsNone(files["/home/notes/plain"]["label"])

    # ---- hidden space -------------------------------------------------------------
    def fake_probe(self):
        return {
            "updated": self.now,
            "device": "disk3s5",
            "container": ledger.parse_container(
                plistlib.dumps(APFS),
                "disk3s5",
                {"disk3s7": "/nix"},
            ),
            "snapshots": ledger.parse_snapshots(None, TMUTIL),
            "swap": ledger.parse_swap(SWAP),
            "purgeable": {"bytes": 3 * 2**30, "important": 0, "free": 0},
            "open_deleted": ledger.parse_lsof(LSOF, 0x1000013, {78: 4096}),
            "errors": {},
        }

    @MAC_ONLY  # APFS, snapshot and lsof probes
    def test_hidden_space_explains_the_residual_and_caches_probes(self):
        self.file("home/Library/Preferences/settings")
        denied = self.home / "Library/Mail"
        denied.mkdir(parents=True)
        denied.chmod(0)
        self.addCleanup(denied.chmod, 0o700)
        self.file("home/data", kib=64)
        space.scan(True, {})
        scanned = space.scan_state()["root"]["bytes"]
        used = scanned + 80 * 2**30
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO sample VALUES(?,?,?,?,?,?)",
                (self.now, 500 * 2**30, used, 70 * 2**30, 300, 1),
            )
        calls = []

        def collect():
            calls.append(self.now)
            return self.fake_probe()

        with patch.object(ledger, "collect", side_effect=collect):
            data = ledger.get()
            self.now += ledger.TTL - 1
            self.assertEqual(ledger.get()["updated"], data["updated"])
            self.assertEqual(len(calls), 1)
            # Stale: the old results come back at once, a thread measures again.
            self.now += 1
            self.assertEqual(ledger.get()["updated"], data["updated"])
            ledger.wait_refresh(10)
            self.assertEqual(len(calls), 2)
            self.assertEqual(ledger.get()["updated"], self.now)
            ledger.get(refresh=True)
            self.assertEqual(len(calls), 3)

        self.assertEqual((data["used"], data["scanned"]), (used, scanned))
        self.assertEqual(data["residual"], 80 * 2**30)
        parts = {p["key"]: p for p in data["parts"]}
        self.assertEqual(
            list(parts),
            ["unreadable", "protected", "snapshots", "open_deleted", "unexplained"],
        )
        self.assertEqual(parts["unreadable"]["count"], 1)
        self.assertEqual(
            parts["unreadable"]["examples"],
            [{"path": "/home/Library/Mail", "label": "Mail", "label_source": "builtin"}],
        )
        self.assertIsNone(parts["snapshots"]["bytes"])
        self.assertEqual(parts["snapshots"]["count"], 2)
        self.assertTrue(parts["snapshots"]["snapshots"][0]["time_machine"])
        # Allocated size where libproc knew it (4096 for the 512-byte file),
        # lsof's logical size, marked, where it did not.
        self.assertEqual(parts["open_deleted"]["bytes"], 3 * 2**20 + 4096)
        self.assertEqual(parts["open_deleted"]["logical_bytes"], 3 * 2**20)
        self.assertEqual(parts["open_deleted"]["count"], 2)
        self.assertFalse(parts["open_deleted"]["capped"])
        self.assertEqual(
            parts["unexplained"]["bytes"], 80 * 2**30 - parts["open_deleted"]["bytes"]
        )
        box = data["container"]
        self.assertEqual(box["others"], 9 * 2**30 + 2 * 2**30 + 24576)
        vols = {v["name"]: v for v in box["volumes"]}
        self.assertTrue(vols["Data"]["data"])
        self.assertEqual(vols["Nix Store"]["label"], "Nix store")
        self.assertEqual(vols["VM"]["swap"]["used"], 512 * 2**20)
        self.assertEqual(data["purgeable"]["bytes"], 3 * 2**30)

    @MAC_ONLY  # APFS, snapshot and lsof probes
    def test_failing_probes_are_named_and_the_rest_still_report(self):
        real = ledger.run

        def run(args, ok=(0,)):
            if args[0] == ledger.DISKUTIL:
                raise subprocess.CalledProcessError(1, args[0])
            if args[0] == ledger.LSOF:
                return LSOF
            if args[0] == ledger.SYSCTL:
                return SWAP
            if args[0] == ledger.TMUTIL:
                return TMUTIL
            return real(args, ok)

        with (
            patch.object(ledger, "run", side_effect=run),
            self.assertLogs("ledger", "ERROR"),
        ):
            probe = ledger.collect()
        self.assertIn("container", probe["errors"])
        self.assertIsNone(probe["container"])
        self.assertEqual(len(probe["snapshots"]), 2)  # tmutil still listed them
        self.assertEqual(probe["swap"]["total"], 2 * 2**30)
        self.assertTrue(probe["device"].startswith("disk"))

    @MAC_ONLY  # libproc
    def test_open_deleted_files_count_allocated_bytes_and_stay_within_residual(self):
        with (
            tempfile.TemporaryFile(dir=self.volume) as sparse,
            tempfile.TemporaryFile(dir=self.volume) as written,
        ):
            sparse.truncate(100 * 2**20)  # sparse: nothing allocated
            written.write(os.urandom(64 * KiB))
            written.flush()
            found = ledger.open_allocated(os.stat(self.volume).st_dev)
            self.assertLess(found[os.fstat(sparse.fileno()).st_ino], 2**20)
            self.assertEqual(found[os.fstat(written.fileno()).st_ino], 64 * KiB)
        part = ledger.open_part(
            [{"path": "/x", "bytes": 5 * 2**30, "allocated": False}], 2**30
        )
        self.assertEqual((part["bytes"], part["capped"]), (2**30, True))

    @MAC_ONLY  # APFS, snapshot and lsof probes
    def test_odd_probe_output_is_recorded_and_the_overview_still_loads(self):
        import dashboard

        def run(args, ok=(0,)):
            if args[0] == ledger.DF:
                return b""  # IndexError in the parser
            return b"<plist><dict><key>broken"  # ExpatError

        with (
            patch.object(ledger, "run", side_effect=run),
            self.assertLogs("ledger", "ERROR"),
        ):
            probe = ledger.collect()
        self.assertIn("IndexError", probe["errors"]["device"])
        self.assertIn("swap", probe["errors"])

        def plist(args, ok=(0,)):
            if args[0] == ledger.DF:
                return b"Filesystem 512-blocks\n/dev/disk3s5 100 50 50 50% /\n"
            return run(args, ok)

        with (
            patch.object(ledger, "run", side_effect=plist),
            self.assertLogs("ledger", "ERROR"),
        ):
            probe = ledger.collect()
        self.assertEqual(probe["device"], "disk3s5")
        self.assertIn("ExpatError", probe["errors"]["container"])
        with (
            patch.object(ledger, "get", side_effect=IndexError("odd")),
            self.assertLogs("dashboard", "ERROR"),
        ):
            self.assertIsNone(self.overview_hidden(dashboard))

    def test_overview_keeps_real_growth_past_folded_entries(self):
        import dashboard

        folded = [
            {
                "path": f"/c{i}/*",
                "parent": f"/c{i}",
                "kind": "d",
                "bytes": 1,
                "base": 1,
                "new": False,
                "change": "churn",
                "delta": 0,
                "moved_bytes": 2**30,
            }
            for i in range(9)
        ]
        grown = {
            "path": "/big",
            "parent": "/",
            "kind": "d",
            "bytes": 2**30,
            "base": 0,
            "new": True,
            "change": None,
            "delta": 2**30,
        }
        cache = dict(folded[0], path="/uv/*", delta=2 * 2**30)
        calls = []

        def changes(window, limit):
            calls.append(limit)
            return {"sources": [*folded, cache, grown], "summary": {}, "baseline": 1}

        with (
            patch.object(space, "changes", side_effect=changes),
            dashboard.Server(0) as server,
        ):
            host, port = server.server_address
            with contextlib.closing(
                http.client.HTTPConnection(host, port, timeout=5)
            ) as client:
                client.request("GET", "/api/overview")
                server.handle_request()
                listed = json.load(client.getresponse())["changes"]["sources"]
        self.assertGreater(calls[0], 8)
        self.assertEqual([s["path"] for s in listed], ["/uv/*", "/big"])

    def test_overview_route_and_mcp_tool_carry_the_ledger(self):
        import agent
        import dashboard

        with patch.object(ledger, "collect", side_effect=self.fake_probe):
            with dashboard.Server(0) as server:
                host, port = server.server_address
                with contextlib.closing(
                    http.client.HTTPConnection(host, port, timeout=5)
                ) as client:
                    client.request("GET", "/api/overview")
                    server.handle_request()
                    response = client.getresponse()
                    self.assertEqual(response.status, 200)
                    hidden = json.load(response)["hidden"]
            self.assertEqual(hidden["device"], "disk3s5")
            self.assertEqual(agent.hidden_space()["parts"], hidden["parts"])
            with (
                patch.object(ledger, "get", side_effect=OSError("down")),
                self.assertLogs("dashboard", "ERROR"),
            ):
                self.assertIsNone(self.overview_hidden(dashboard))
        tools = {t.name: t for t in asyncio.run(agent.mcp.list_tools())}
        self.assertTrue(tools["hidden_space"].annotations.readOnlyHint)
        self.assertIn("label", tools["folder_changes"].description)

    def overview_hidden(self, dashboard):
        with dashboard.Server(0) as server:
            host, port = server.server_address
            with contextlib.closing(
                http.client.HTTPConnection(host, port, timeout=5)
            ) as client:
                client.request("GET", "/api/overview")
                server.handle_request()
                return json.load(client.getresponse())["hidden"]


@unittest.skipUnless(sys.platform == "darwin", "macOS probes")
class LiveProbeTests(unittest.TestCase):
    def test_read_only_probes_of_this_mac(self):
        probe = ledger.collect()
        self.assertTrue(probe["device"].startswith("disk"), probe["errors"])
        data = [v for v in probe["container"]["volumes"] if v["data"]]
        self.assertEqual(len(data), 1)
        self.assertGreater(data[0]["used"], 0)
        self.assertGreaterEqual(probe["purgeable"]["bytes"], 0)
        self.assertIsInstance(probe["snapshots"], list)
        self.assertIn("total", probe["swap"])
        self.assertNotIn("open_deleted", probe["errors"])

    def test_open_deleted_file_reports_allocated_not_logical_size(self):
        with tempfile.TemporaryFile() as sparse:
            sparse.truncate(123 * 2**20 + 7)
            probe = ledger.collect()
        self.assertEqual(probe["errors"], {})
        [entry] = [f for f in probe["open_deleted"] if f["logical"] == 123 * 2**20 + 7]
        self.assertTrue(entry["allocated"])
        self.assertLess(entry["bytes"], 2**20)


APFS = {
    "Containers": [
        {
            "ContainerReference": "disk1",
            "CapacityCeiling": 524288000,
            "CapacityFree": 503894016,
            "Volumes": [
                {
                    "DeviceIdentifier": "disk1s1",
                    "Name": "iSCPreboot",
                    "CapacityInUse": 6094848,
                    "Roles": ["Preboot"],
                }
            ],
        },
        {
            "ContainerReference": "disk3",
            "CapacityCeiling": 500 * 2**30,
            "CapacityFree": 70 * 2**30,
            "Volumes": [
                {
                    "DeviceIdentifier": "disk3s1",
                    "Name": "Macintosh HD",
                    "CapacityInUse": 9 * 2**30,
                    "Roles": ["System"],
                },
                {
                    "DeviceIdentifier": "disk3s5",
                    "Name": "Data",
                    "CapacityInUse": 400 * 2**30,
                    "Roles": ["Data"],
                },
                {
                    "DeviceIdentifier": "disk3s6",
                    "Name": "VM",
                    "CapacityInUse": 24576,
                    "Roles": ["VM"],
                },
                {
                    "DeviceIdentifier": "disk3s7",
                    "Name": "Nix Store",
                    "CapacityInUse": 2 * 2**30,
                    "Roles": [],
                },
            ],
        },
    ]
}
TMUTIL = (
    b"Snapshots for disk /:\n"
    b"com.apple.TimeMachine.2026-11-29-221502.local\n"
    b"com.apple.TimeMachine.2026-11-30-101500.local\n"
)
SWAP = b"vm.swapusage: total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)\n"
# lsof +L1 -F pctsDin0: one file held by two processes, one on another device.
LSOF = (
    b"p440\0cloginwindow\0\n"
    b"ftxt\0tREG\0D0x1000013\0s3145728\0i77\0n/System/Volumes/Data/private/var/db/x\0\n"
    b"p824\0cdistnoted\0\n"
    b"ftxt\0tREG\0D0x1000013\0s3145728\0i77\0n/System/Volumes/Data/private/var/db/x\0\n"
    b"f12\0tREG\0D0x1000013\0s512\0i78\0n/Users/me/Library/Logs/gone.log\0\n"
    b"f13\0tREG\0D0x1000014\0s9999\0i79\0n/Volumes/other/file\0\n"
)


if __name__ == "__main__":
    unittest.main()
