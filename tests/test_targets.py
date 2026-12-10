import contextlib
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import unittest
from pathlib import Path
from unittest.mock import patch

import cleanup
import folders
import space
import storage

# Test repositories ignore the owner's git config (signing, hooks, templates).
GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": os.environ.get("HOME", "/tmp"),
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
}
DAY = 86400
MiB = 2**20
DD = "Library/Developer/Xcode/DerivedData"
# Fresh files carry ctime "now", which a test cannot set back, so rules run 100
# days ahead: what the test creates is untouched for that long, and an item
# whose mtime is set just before that clock counts as recently touched.
AHEAD = 100 * DAY
REAL_OPEN_FILES = folders.open_files

MAC_ONLY = unittest.skipUnless(sys.platform == "darwin", "macOS only")


@contextlib.contextmanager
def held_elsewhere(path):
    """Hold `path` open in a process that is not one of Diskline's own, as an
    editor would: Diskline leaves its own process and children out."""
    out = subprocess.run(
        [
            "/bin/sh",
            "-c",
            'exec 3<"$1"; /bin/sleep 60 </dev/null >/dev/null 2>&1 & echo $!',
            "sh",
            str(path),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    pid = int(out.stdout.strip())
    try:
        yield pid
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


class TargetTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = tmp / "home"
        self.home.mkdir()
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "HOME", self.home))
            self.stack.enter_context(patch.object(module, "STATE", tmp / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(tmp)))
        self.stack.enter_context(patch.object(cleanup, "SYSTEM_BIN", ()))
        self.stack.enter_context(patch("monitor.volume", return_value=(100, 50, 50)))
        self.now = int(time.time()) + AHEAD
        self.stack.enter_context(patch.object(folders, "clock", return_value=self.now))
        # lsof sees the whole Mac; most tests only need "nothing open here".
        self.lsof = set
        self.stack.enter_context(
            patch.object(folders, "open_files", side_effect=lambda: self.lsof())
        )
        storage.initialize()
        if sys.platform != "darwin":
            # Xcode's DerivedData stands in for any folders rule; Linux does
            # not offer the scope itself.
            spec = {"xcode_derived_data": cleanup.CATALOG["xcode_derived_data"]}
            self.stack.enter_context(patch.dict(cleanup.SCOPES, spec))
            with storage.db() as conn:
                conn.execute(
                    "INSERT INTO rule(id,name,scope,days,cap_mib,below_gib) VALUES(?,?,?,?,?,?)",
                    (
                        "xcode-derived-data",
                        "Old Xcode DerivedData",
                        "xcode_derived_data",
                        30,
                        10240,
                        0,
                    ),
                )

    def make(self, rel, data=b"x" * 4096):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def recent(self, path):
        ts = self.now - DAY
        os.utime(path, (ts, ts), follow_symlinks=False)

    def tool(self, rel, body):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)
        return path

    def node(self, rel, size=64 * MiB):
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO node(path,parent,kind,bytes) VALUES(?,?,'d',?)",
                (space.home_key() + "/" + rel, None, size),
            )

    def enable(self, rule_id, **changes):
        rule = cleanup.get_rule(rule_id)
        if changes:
            values = {k: rule[k] for k in ("days", "cap_mib", "below_gib")} | changes
            rule = cleanup.save_rule(
                rule["name"],
                rule["scope"],
                values["days"],
                values["cap_mib"],
                values["below_gib"],
                rule["id"],
                rule["version"],
            )
        return cleanup.set_enabled(rule_id, rule["version"], True)

    def test_folders_rule_removes_only_untouched_folders(self):
        old = self.make(f"{DD}/Old-abc/Build/Intermediates/a.o").parents[2]
        self.recent(self.make(f"{DD}/Busy-def/Index/store/b.idx"))
        self.make(f"{DD}/Mixed-ghi/Logs/old.log")
        self.recent(self.make(f"{DD}/Mixed-ghi/Logs/deep/x/new.log"))
        outside = self.make("keep/precious.txt")
        # A link inside a removed folder goes, not what it points to; a linked
        # folder at the top is not a candidate at all.
        (old / "link").symlink_to(self.home / "keep", target_is_directory=True)
        (self.home / DD / "Linked").symlink_to(self.home / "keep")
        report = cleanup.preview("xcode-derived-data")
        self.assertEqual(report["kind"], "folders")
        self.assertEqual([f["path"] for f in report["folders"]], [f"~/{DD}/Old-abc"])
        listed = report["folders"][0]
        self.assertGreater(listed["bytes"], 0)
        self.assertRegex(listed["reason"], r"^Untouched for (99|100) days$")
        self.assertLessEqual(listed["touched"], time.time())
        self.assertEqual(report["recent"], 2)
        self.enable("xcode-derived-data")
        cleanup.run_due(self.now)
        self.assertFalse(old.exists())
        for kept in ("Busy-def", "Mixed-ghi", "Linked"):
            self.assertTrue(os.path.lexists(self.home / DD / kept), kept)
        self.assertTrue(outside.exists())
        self.assertEqual(os.listdir(storage.STATE / "pending-files"), [])
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["status"], entry["path"], entry["bytes"]),
            ("removed", f"~/{DD}/Old-abc", listed["bytes"]),
        )
        # Runs at most daily, and a quiet day leaves one checked row.
        cleanup.run_due(self.now + 3600)
        self.assertEqual(len(cleanup.history()), 1)
        cleanup.run_due(self.now + DAY)
        self.assertEqual(
            (cleanup.history()[0]["status"], cleanup.history()[0]["reason"]),
            ("checked", "No folders untouched for 30 days"),
        )

    def test_symlinked_root_is_refused(self):
        elsewhere = self.make("elsewhere/DerivedData/Old/a").parent
        (self.home / DD).parent.mkdir(parents=True)
        (self.home / DD).symlink_to(elsewhere.parent, target_is_directory=True)
        report = cleanup.preview("xcode-derived-data")
        self.assertEqual((report["folders"], report["unreadable"]), ([], 1))
        self.enable("xcode-derived-data")
        cleanup.run_due(self.now)
        self.assertTrue(elsewhere.exists())
        self.assertEqual(cleanup.history()[0]["reason"], "Folder unreadable")

    def test_identity_is_checked_between_plan_and_removal(self):
        self.make(f"{DD}/Proj-1/a")
        rule = cleanup.get_rule("xcode-derived-data")
        entry = folders.plan(rule, self.now, set())["folders"][0]
        planned = self.home / DD / "Proj-1"
        # Swapped for another folder with the same name.
        planned.rename(self.home / DD / "moved")
        self.make(f"{DD}/Proj-1/b")
        self.assertEqual(folders.apply(rule, entry, self.now), "skipped")
        self.assertTrue(
            (planned / "b").exists() and (self.home / DD / "moved/a").exists()
        )
        self.assertEqual(cleanup.history()[0]["reason"], "Folder changed")
        # Swapped for a link to the planned folder itself.
        shutil.rmtree(planned)
        planned.symlink_to(self.home / DD / "moved", target_is_directory=True)
        self.assertEqual(folders.apply(rule, entry, self.now), "skipped")
        self.assertTrue((self.home / DD / "moved/a").exists())
        # A parent swapped for a link fails to open without following it.
        planned.unlink()
        (self.home / DD / "moved").rename(planned)
        xcode = self.home / DD
        xcode.rename(self.home / "real-dd")
        xcode.symlink_to(self.home / "real-dd", target_is_directory=True)
        self.assertEqual(folders.apply(rule, entry, self.now), "skipped")
        self.assertTrue((self.home / "real-dd/Proj-1/a").exists())
        self.assertEqual({h["status"] for h in cleanup.history()}, {"skipped"})

    def test_change_after_the_claim_puts_the_folder_back(self):
        self.make(f"{DD}/Proj/a")
        rule = cleanup.get_rule("xcode-derived-data")
        entry = folders.plan(rule, self.now, set())["folders"][0]
        original = cleanup.rename_exclusive

        def write_during_claim(source_fd, source, target_fd, target):
            original(source_fd, source, target_fd, target)
            if source == "Proj":
                late = storage.STATE / "pending-files" / target / "late.txt"
                late.write_text("written while claimed")
                self.recent(late)

        with patch.object(cleanup, "rename_exclusive", side_effect=write_during_claim):
            self.assertEqual(folders.apply(rule, entry, self.now), "skipped")
        self.assertEqual(
            (self.home / DD / "Proj/late.txt").read_text(), "written while claimed"
        )
        self.assertTrue((self.home / DD / "Proj/a").exists())
        self.assertEqual(cleanup.history()[0]["reason"], "Folder changed")

    def test_open_files_keep_a_folder_and_lsof_failure_removes_nothing(self):
        self.lsof = REAL_OPEN_FILES
        held = self.make(f"{DD}/Open-1/log.txt")
        self.make(f"{DD}/Closed-2/a")
        with held_elsewhere(held):
            report = cleanup.preview("xcode-derived-data")
        self.assertTrue(report["open_files_checked"])
        self.assertEqual([f["path"] for f in report["folders"]], [f"~/{DD}/Closed-2"])
        self.assertEqual(
            report["skipped"],
            [{"path": f"~/{DD}/Open-1", "reason": "Files open inside"}],
        )
        self.lsof = lambda: None
        self.assertFalse(cleanup.preview("xcode-derived-data")["open_files_checked"])
        self.enable("xcode-derived-data")
        cleanup.run_due(self.now)
        self.assertTrue(held.exists() and (self.home / DD / "Closed-2").exists())
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["status"], entry["reason"]), ("skipped", "Cannot check open files")
        )

    def test_open_files_match_non_ascii_names_in_any_locale(self):
        self.lsof = REAL_OPEN_FILES
        # Created in decomposed form (e + combining accent), as some tools do.
        name = unicodedata.normalize("NFD", "Projékt-项目")
        held = self.make(f"{DD}/{name}/log.txt")
        self.make(f"{DD}/Closed/a")
        # The LaunchAgent runs in the C locale, where lsof escapes these bytes.
        with (
            patch.dict(os.environ, {"LC_ALL": "C", "LANG": "C"}),
            held_elsewhere(held),
        ):
            report = cleanup.preview("xcode-derived-data")
        self.assertEqual([f["path"] for f in report["folders"]], [f"~/{DD}/Closed"])
        self.assertEqual(report["skipped"][0]["reason"], "Files open inside")
        # Escaped output, as lsof prints it in the C locale, still matches.
        escaped = "".join(
            c if c.isascii() else "".join(f"\\x{b:02x}" for b in c.encode())
            for c in f"n{self.home}/{DD}/{name}/log.txt"
        )
        listed = folders.held_folders(f"p1\nfr\n{escaped}\n".encode())
        # Diskline's own process and its children do not keep a folder.
        me, child = os.getpid(), os.getpid() + 100000
        own = folders.held_folders(
            f"p{me}\nR1\nn{self.home}/{DD}/Mine/x\n"
            f"p{child}\nR{me}\nn{self.home}/{DD}/Child/x\n".encode()
        )
        self.assertNotIn(folders.full_path(tuple(DD.split("/")) + ("Mine",)), own)
        self.assertNotIn(folders.full_path(tuple(DD.split("/")) + ("Child",)), own)
        self.assertIn(folders.full_path(tuple(DD.split("/")) + (name,)), listed)
        composed = unicodedata.normalize("NFC", name)
        self.assertIn(folders.full_path(tuple(DD.split("/")) + (composed,)), listed)

    def test_a_failed_record_after_the_claim_puts_the_folder_back(self):
        self.make(f"{DD}/Proj/a")
        rule = cleanup.get_rule("xcode-derived-data")
        entry = folders.plan(rule, self.now, set())["folders"][0]
        real_db = cleanup.db
        calls = []

        @contextlib.contextmanager
        def failing_second_write():
            calls.append(1)
            if len(calls) == 2:  # the "deleting" mark after the claim
                raise sqlite3.OperationalError("database is locked")
            with real_db() as conn:
                yield conn

        with patch.object(cleanup, "db", failing_second_write):
            self.assertEqual(folders.apply(rule, entry, self.now), "skipped")
        self.assertTrue((self.home / DD / "Proj/a").exists())
        self.assertEqual(os.listdir(storage.STATE / "pending-files"), [])
        self.assertEqual(cleanup.history()[0]["reason"], "Could not record the removal")

    def test_folders_on_another_volume_are_not_candidates(self):
        self.make(f"{DD}/Proj/a")
        rule = cleanup.get_rule("xcode-derived-data")
        real_fstat = os.fstat

        def holding_elsewhere(fd):
            st = real_fstat(fd)
            if fd == holding_fd[0]:
                return os.stat_result((*st[:2], st.st_dev + 1, *st[3:]))
            return st

        real_holding = cleanup.holding_directory
        holding_fd = [None]

        @contextlib.contextmanager
        def holding():
            with real_holding() as fd:
                holding_fd[0] = fd
                yield fd

        with (
            patch.object(cleanup, "holding_directory", holding),
            patch("os.fstat", side_effect=holding_elsewhere),
        ):
            result = folders.plan(rule, self.now, set())
        self.assertEqual(result["folders"], [])
        self.assertEqual(result["skipped"][0]["reason"], "Folder is on another volume")

    def test_caps_bound_each_run(self):
        for i in range(4):
            self.make(f"{DD}/P{i}/blob", data=b"x" * (400 * 1024))
        rule = cleanup.get_rule("xcode-derived-data")
        with patch.object(folders, "MAX_FOLDERS", 3):
            capped = folders.plan(rule, self.now, set())
        self.assertEqual((len(capped["folders"]), capped["limited"]), (3, True))
        rule = cleanup.save_rule(
            rule["name"], rule["scope"], 30, 1, 0, rule["id"], rule["version"]
        )
        sized = folders.plan(rule, self.now, set())
        self.assertEqual((len(sized["folders"]), sized["limited"]), (2, True))
        self.assertLessEqual(sized["bytes"], MiB)
        # Folders rules take a larger cap than files rules, up to 64 GiB.
        cleanup.save_rule("Big", "xcode_derived_data", 30, 65536, 0)
        for scope, cap in (
            ("xcode_derived_data", 65537),
            ("npm_logs", 4096),
            ("custom", 4096),
        ):
            with self.assertRaises(ValueError, msg=scope):
                cleanup.save_rule(
                    "x", scope, 30, cap, 0, root="~/.cache/x", patterns=["*"]
                )
        scopes = {s["id"]: s for s in cleanup.scope_list()}
        self.assertEqual(
            (scopes["stale_node_modules"]["cap_max"], scopes["npm_logs"]["cap_max"]),
            (65536, 2048),
        )

    def git(self, repo, *args):
        return subprocess.run(
            ["/usr/bin/git", "-C", repo, *args],
            env=GIT_ENV,
            capture_output=True,
            check=True,
        ).stdout

    def repo(self, rel, *tracked):
        """A real repository at rel committing package.json and tracked paths."""
        path = self.home / rel
        self.make(f"{rel}/package.json", b"{}")
        self.git(path, "init", "-q", "-b", "main")
        self.git(path, "add", "package.json", *tracked)
        self.git(path, "commit", "-q", "-m", "one")
        return path

    def test_stale_node_modules_in_a_git_monorepo(self):
        self.repo("code/mono")
        self.make("code/mono/web/package.json", b"{}")
        source = self.make("code/mono/web/src/app.js")
        modules = self.make("code/mono/web/node_modules/lib/index.js").parents[1]
        nested = self.make("code/mono/vendor/dep/.git/HEAD")
        busy = self.make("code/mono/api/main.go")
        self.recent(busy)
        # Never candidates: hidden folders, Library, consent-protected folders
        # not allowed, and folders without a package.json next to them.
        others = []
        for rel in (
            ".vscode/extensions/x",
            "Library/Application Support/App",
            # Documents is consent-protected only on macOS.
            *(("Documents/proj",) if sys.platform == "darwin" else ()),
        ):
            self.make(f"{rel}/package.json", b"{}")
            others.append(self.make(f"{rel}/node_modules/a.js"))
            self.node(f"{rel}/node_modules")
        others.append(self.make("code/loose/node_modules/a.js"))
        self.node("code/loose/node_modules")
        self.node("code/mono/web/node_modules")
        self.node("code/mono/web/node_modules/lib/node_modules")
        report = cleanup.preview("stale-node-modules")
        self.assertEqual(report["folders"], [])
        self.assertEqual(report["recent"], 1)
        self.enable("stale-node-modules")
        cleanup.run_due(self.now)
        self.assertTrue(modules.exists())
        self.assertEqual(cleanup.history()[0]["status"], "checked")
        # Once the whole repository is idle, only node_modules goes.
        old = time.time() - DAY
        os.utime(busy, (old, old))
        report = cleanup.preview("stale-node-modules")
        self.assertEqual(
            [(f["path"], f["bytes"]) for f in report["folders"]],
            [("~/code/mono/web/node_modules", 64 * MiB)],
        )
        cleanup.run_due(self.now + DAY)
        self.assertFalse(modules.exists())
        for kept in (source, busy, nested, self.home / "code/mono/.git/HEAD", *others):
            self.assertTrue(kept.exists(), kept)
        self.assertEqual(
            (cleanup.history()[0]["status"], cleanup.history()[0]["path"]),
            ("removed", "~/code/mono/web/node_modules"),
        )

    def reasons(self):
        report = cleanup.preview("stale-node-modules")
        listed = {f["path"]: "remove" for f in report["folders"]}
        return listed | {s["path"]: s["reason"] for s in report["skipped"]}

    def test_node_modules_tracked_by_git_or_with_unknown_git_state_stays(self):
        # ~/.git (a dotfiles repository) does not track the projects below it.
        self.repo(".")
        # A broken .git: git must not fall back to the enclosing ~/.git.
        self.make("broken/package.json", b"{}")
        (self.home / "broken/.git").mkdir()
        self.make("committed/node_modules/dep/index.js")
        self.repo("committed", "node_modules/dep/index.js")
        self.repo("ignored")
        for name in ("broken", "committed", "ignored"):
            self.make(f"{name}/node_modules/dep/index.js")
            self.node(f"{name}/node_modules")
        self.assertEqual(
            self.reasons(),
            {
                "~/broken/node_modules": "Cannot check git",
                "~/committed/node_modules": "Tracked by git",
                "~/ignored/node_modules": "remove",
            },
        )

    def test_git_runs_no_command_from_a_planted_repository_config(self):
        marker = self.home.parent / "ran"
        hook = self.home.parent / "hook.sh"
        hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
        hook.chmod(0o755)
        project = self.repo("app")
        self.git(project, "config", "core.fsmonitor", str(hook))
        self.make("app/node_modules/dep/index.js")
        self.node("app/node_modules")
        # Plain git reading the index runs the planted command.
        subprocess.run(
            ["/usr/bin/git", "-C", project, "ls-files"],
            env=GIT_ENV,
            capture_output=True,
            check=False,
        )
        self.assertTrue(marker.exists())
        marker.unlink()
        self.assertEqual(self.reasons(), {"~/app/node_modules": "remove"})
        self.assertFalse(marker.exists())

    def test_repositories_and_recent_edits_inside_node_modules_stay(self):
        for name in ("clone", "edited", "scoped", "idle"):
            self.make(f"{name}/package.json", b"{}")
            self.make(f"{name}/node_modules/dep/index.js")
            self.node(f"{name}/node_modules")
        # A dependency cloned in place, with commits and stashes of its own.
        self.make("clone/node_modules/dep/.git/HEAD", b"ref: refs/heads/main\n")
        self.make("scoped/node_modules/@org/pkg/.git", b"gitdir: /elsewhere\n")
        self.recent(self.make("edited/node_modules/@org/pkg/dist/deep/x.js"))
        self.assertEqual(
            self.reasons(),
            {
                "~/clone/node_modules": "Holds a git repository",
                "~/scoped/node_modules": "Holds a git repository",
                "~/idle/node_modules": "remove",
            },
        )
        self.assertEqual(cleanup.preview("stale-node-modules")["recent"], 1)

    def test_contents_owned_by_another_user_stop_the_survey(self):
        self.make("work/a/b.txt")
        with cleanup.open_directory(("work",)) as fd:
            mine = folders.survey(fd, self.now, folders.Budget(), owned=True)
            with patch("os.getuid", return_value=os.getuid() + 1):
                other = folders.survey(fd, self.now, folders.Budget(), owned=True)
        self.assertEqual((mine.state, other.state), ("old", "owner"))
        self.assertEqual(folders.REASONS[other.state], "Holds files another user owns")

    def test_gradle_versions_in_use_and_newest_browser_builds_stay(self):
        dists = ".gradle/wrapper/dists"
        self.make(f"{dists}/gradle-7.6-bin/abc/gradle-7.6/lib/a.jar")
        self.make(f"{dists}/gradle-8.5-bin/def/gradle-8.5/lib/b.jar")
        self.make(".gradle/caches/7.6/old/x")
        self.recent(self.make(".gradle/caches/8.5/fileHashes/fileHashes.lock"))
        report = cleanup.preview("gradle-wrapper")
        self.assertEqual(
            [f["path"] for f in report["folders"]], [f"~/{dists}/gradle-7.6-bin"]
        )
        self.assertEqual(
            report["skipped"],
            [
                {
                    "path": f"~/{dists}/gradle-8.5-bin",
                    "reason": "Version 8.5 ran in the last 60 days",
                }
            ],
        )
        browsers = cleanup.SCOPES["playwright_browsers"]["roots"][0]
        for rel in (
            "chromium-1100/a",
            "chromium-1150/a",
            "chromium-1200/a",
            "chromium_headless_shell-1100/a",
            "ffmpeg-1010/a",
            "b/x",
        ):
            self.make(f"{browsers}/{rel}")
        # Playwright's registry: one link per installed package, holding its path.
        package = self.home / "old-project/node_modules/playwright-core"
        self.make(
            "old-project/node_modules/playwright-core/browsers.json",
            b'{"browsers": [{"name": "chromium", "revision": "1150"},'
            b' {"name": "chromium-headless-shell", "revision": "1140",'
            b' "revisionOverrides": {"mac12": "1100"}}]}',
        )
        self.make(f"{browsers}/.links/a1", str(package).encode())
        self.make(f"{browsers}/.links/b2", str(self.home / "gone/playwright").encode())
        report = cleanup.preview("playwright-browsers")
        self.assertEqual(
            [f["path"] for f in report["folders"]], [f"~/{browsers}/chromium-1100"]
        )
        self.assertEqual(
            {s["path"].rsplit("/", 1)[1]: s["reason"] for s in report["skipped"]},
            {
                "chromium-1150": "A Playwright install still uses it",
                "chromium_headless_shell-1100": "Newest version, kept",
                "chromium-1200": "Newest version, kept",
                "ffmpeg-1010": "Newest version, kept",
            },
        )
        # A link that cannot be read keeps every build.
        self.make(f"{browsers}/.links/c3", b"not a path")
        report = cleanup.preview("playwright-browsers")
        self.assertEqual(report["folders"], [])
        self.assertIn(
            "Cannot read which Playwright installs use it",
            {s["reason"] for s in report["skipped"]},
        )
        if sys.platform != "darwin":
            return  # no Xcode on Linux
        support = "Library/Developer/Xcode/iOS DeviceSupport"
        for name in (
            "iPhone14,2 16.4 (20E247)",
            "iPhone15,2 17.0 (21A329)",
            "17.1 (21B80)",
            "iPad14,1 17.1 (21B80)",
        ):
            self.make(f"{support}/{name}/Symbols/x")
        report = cleanup.preview("xcode-device-support")
        self.assertEqual(
            sorted(f["path"].rsplit("/", 1)[1] for f in report["folders"]),
            ["iPhone14,2 16.4 (20E247)", "iPhone15,2 17.0 (21A329)"],
        )
        self.assertEqual(
            sorted(s["path"].rsplit("/", 1)[1] for s in report["skipped"]),
            ["17.1 (21B80)", "iPad14,1 17.1 (21B80)"],
        )

    def test_interrupted_folder_removal_is_put_back_or_finished(self):
        (self.home / DD).mkdir(parents=True)
        with cleanup.holding_directory():
            pass
        held = storage.STATE / "pending-files"
        with storage.db() as conn:
            claimed = conn.execute(
                "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(1,'xcode-derived-data',?,10,'pending','')",
                (f"~/{DD}/Claimed",),
            ).lastrowid
            deleting = conn.execute(
                "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(1,'xcode-derived-data',?,10,'deleting','')",
                (f"~/{DD}/Gone",),
            ).lastrowid
        (held / str(claimed) / "sub").mkdir(parents=True)
        (held / str(claimed) / "sub/file").write_text("keep")
        (held / str(deleting) / "sub").mkdir(parents=True)
        (held / str(deleting) / "sub/file").write_text("half deleted")
        cleanup.recover_pending()
        self.assertEqual((self.home / DD / "Claimed/sub/file").read_text(), "keep")
        self.assertFalse((held / str(deleting)).exists())
        self.assertFalse((self.home / DD / "Gone").exists())
        status = {h["id"]: (h["status"], h["reason"]) for h in cleanup.history()}
        self.assertEqual(status[claimed][0], "skipped")
        self.assertEqual(
            status[deleting], ("removed", "Finished after an interruption")
        )

    def test_docker_is_skipped_while_its_engine_is_down(self):
        calls = self.home / "docker-calls"
        sock = self.home / "d.sock"
        self.tool(
            ".local/bin/docker",
            f'echo "$@" >> "{calls}"\nif [ "$1" = context ]; then echo "unix://{sock}"; fi\n',
        )
        line = "docker builder prune --all --force --filter until=720h"
        report = cleanup.preview("docker-build-cache")
        self.assertEqual(report["commands"], [])
        self.assertEqual(
            report["skipped"], [{"item": line, "reason": "Docker is not running"}]
        )
        # A socket left behind by a stopped engine refuses connections.
        stale = socket.socket(socket.AF_UNIX)
        stale.bind(str(sock))
        stale.close()
        self.enable("docker-build-cache")
        cleanup.run_due(self.now)
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["status"], entry["path"], entry["reason"]),
            ("skipped", line, "Docker is not running"),
        )
        self.assertNotIn("builder", calls.read_text())
        # With the engine answering, the exact command runs.
        sock.unlink()
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(sock))
        server.listen(4)
        self.addCleanup(server.close)

        def answer():
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                with conn:
                    conn.recv(1024)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")

        threading.Thread(target=answer, daemon=True).start()
        report = cleanup.preview("docker-build-cache")
        self.assertEqual(report["commands"], ["~/.local/bin/" + line])
        cleanup.run_due(self.now + DAY)
        self.assertEqual(calls.read_text().splitlines()[-1], line.split(" ", 1)[1])
        self.assertEqual(cleanup.history()[0]["status"], "ran")

    @MAC_ONLY  # Homebrew
    def test_brew_and_pnpm_command_lines(self):
        scopes = {s["id"]: s for s in cleanup.scope_list()}
        self.assertEqual(scopes["brew_cleanup"]["command"], "brew cleanup --prune=N")
        self.assertEqual(
            scopes["docker_unused"]["command"],
            "docker system prune --force --filter 'until=N*24h'",
        )
        calls = self.home / "brew-calls"
        # brew cleanup would also uninstall unneeded dependencies (autoremove).
        self.tool(
            ".local/bin/brew",
            f'echo "$@ autoremove-off=$HOMEBREW_NO_AUTOREMOVE'
            f' update-off=$HOMEBREW_NO_AUTO_UPDATE" >> "{calls}"\n'
            'echo "==> Freed approximately 1.2GB of disk space."\n',
        )
        report = cleanup.preview("brew-cleanup")
        self.assertEqual(report["commands"], ["~/.local/bin/brew cleanup --prune=30"])
        self.enable("brew-cleanup", days=45)
        cleanup.run_due(self.now)
        self.assertEqual(
            calls.read_text(), "cleanup --prune=45 autoremove-off=1 update-off=1\n"
        )
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["status"], entry["reason"]),
            ("ran", "==> Freed approximately 1.2GB of disk space."),
        )
        self.tool("Library/pnpm/pnpm", "exit 0\n")
        self.assertEqual(
            cleanup.preview("pnpm-store")["commands"],
            ["~/Library/pnpm/pnpm store prune"],
        )

    def test_a_command_stopped_with_the_service_leaves_a_row(self):
        seen = self.home / "seen"
        self.tool(
            ".local/bin/uv",
            f'"{sys.executable}" -c "import sqlite3,sys;'
            f" c=sqlite3.connect(sys.argv[1]);"
            f" print(c.execute('SELECT status,reason FROM audit').fetchall())\""
            f' "{storage.STATE / "diskline.sqlite3"}" > "{seen}"\n',
        )
        self.enable("uv-cache")
        cleanup.run_due(self.now)
        # While the command ran, its row already said so.
        self.assertEqual(seen.read_text().strip(), "[('pending', 'Command running')]")
        self.assertEqual(cleanup.history()[0]["status"], "ran")
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(1,'uv-cache','uv cache prune',0,'pending',?)",
                (cleanup.COMMAND_RUNNING,),
            )
        cleanup.recover_pending()
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["status"], entry["reason"]),
            ("unknown", "Interrupted while the command ran"),
        )

    def test_new_starter_rules_are_seeded_once_on_an_existing_database(self):
        added = {key for key, *_ in storage.platform_rules(storage.TARGET_RULES)}
        with storage.db() as conn:
            conn.execute("UPDATE setting SET value='3' WHERE key='rule_seed'")
            conn.execute(
                f"DELETE FROM rule WHERE id IN ({','.join('?' * len(added))})",
                tuple(added),
            )
            conn.execute("DELETE FROM rule WHERE id='pip-cache'")
            conn.execute("UPDATE rule SET enabled=1,name='Mine' WHERE id='uv-cache'")
        storage.initialize()
        listed = {r["id"]: r for r in cleanup.rules()}
        self.assertTrue(added <= set(listed))
        self.assertFalse(any(listed[key]["enabled"] for key in added))
        self.assertNotIn("pip-cache", listed)
        self.assertEqual(
            (listed["uv-cache"]["enabled"], listed["uv-cache"]["name"]), (1, "Mine")
        )
        for key in added:
            self.assertIn(listed[key]["scope"], cleanup.SCOPES)
        cleanup.delete_rule("docker-unused", listed["docker-unused"]["version"])
        storage.initialize()
        self.assertNotIn("docker-unused", {r["id"] for r in cleanup.rules()})
        with storage.db() as conn:
            level = conn.execute(
                "SELECT value FROM setting WHERE key='rule_seed'"
            ).fetchone()[0]
        self.assertEqual(level, str(storage.RULE_SEED))

    @MAC_ONLY  # Xcode and consent-protected folders
    def test_targets_report_new_scopes_without_reading_locked_folders(self):
        import agent

        self.make(f"{DD}/P/a")
        self.node(DD, 5 * 2**30)
        self.make("app/package.json", b"{}")
        self.make("app/node_modules/a.js")
        self.node("app/node_modules", 300 * MiB)
        self.node(".nvm/versions/node/v20/lib/node_modules")
        listed = {t["scope"]: t for t in agent.cleanup_targets()}
        derived = listed["xcode_derived_data"]
        self.assertEqual(
            (derived["kind"], derived["present"], derived["recorded_bytes"]),
            ("folders", True, 5 * 2**30),
        )
        modules = listed["stale_node_modules"]
        self.assertEqual(
            (modules["folders"], modules["recorded_bytes"]), (1, 300 * MiB)
        )
        self.assertFalse(listed["xcode_device_support"]["present"])
        docker = listed["docker_build_cache"]
        self.assertEqual((docker["installed"], docker["present"]), (False, False))
        with patch.object(cleanup.os.path, "isdir", wraps=os.path.isdir) as isdir:
            cleanup.targets()
        looked = {str(call.args[0]) for call in isdir.call_args_list}
        self.assertFalse(any("Containers" in p for p in looked), looked)


if __name__ == "__main__":
    unittest.main()
