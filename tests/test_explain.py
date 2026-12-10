import contextlib
import http.client
import json
import os
import plistlib
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import cleanup
import explain
import space
import storage
import trash

MiB = 2**20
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

MAC_ONLY = unittest.skipUnless(sys.platform == "darwin", "macOS only")


def capped_notes(size_info):
    quiet = {"checked": True, "repos": [], "limit": None}
    explained = {
        "size": size_info,
        "git": quiet,
        "open_files": {"checked": True, "processes": []},
    }
    return explain.sentences(explained)[1]


def stop(pid):
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)


class ExplainTests(unittest.TestCase):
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
        storage.initialize()

    def blob(self, rel, size):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(size))
        return path

    def clone(self, source, rel):
        target = self.home / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        done = subprocess.run(
            ["/bin/cp", "-c", source, target], capture_output=True, check=False
        )
        if done.returncode:
            self.skipTest("The temporary volume cannot clone files (not APFS)")
        return target

    def size(self, rel):
        return explain.size(space.normalize("~/" + rel), [], explain.Budget(10))

    def git(self, repo, *args):
        return subprocess.run(
            ["/usr/bin/git", "-C", repo, *args],
            env=GIT_ENV,
            capture_output=True,
            check=True,
        ).stdout

    def repo(self, rel, remote=None):
        path = self.home / rel
        path.mkdir(parents=True)
        self.git(path, "init", "-q", "-b", "main")
        (path / "a.txt").write_text("one\n")
        self.git(path, "add", "a.txt")
        self.git(path, "commit", "-q", "-m", "one")
        if remote:
            self.git(path, "remote", "add", "origin", remote)
            self.git(path, "push", "-q", "origin", "main")
        return path

    def test_clones_share_space_and_only_unshared_space_is_freed(self):
        original = self.blob("pair/original.bin", 4 * MiB)
        self.clone(original, "pair/copy.bin")
        lone = self.blob("lone/data.bin", 4 * MiB)
        self.clone(lone, "elsewhere/data.bin")
        pair = self.size("pair")
        self.assertTrue(pair["checked"], pair)
        if pair["basis"] != "private":
            self.skipTest("The temporary volume does not report private sizes")
        self.assertAlmostEqual(pair["allocated"], 8 * MiB, delta=MiB // 4)
        # Both clones are inside: deleting the folder frees one copy.
        self.assertAlmostEqual(pair["frees"], 4 * MiB, delta=MiB // 4)
        alone = self.size("lone")
        self.assertAlmostEqual(alone["allocated"], 4 * MiB, delta=MiB // 4)
        self.assertLess(alone["frees"], MiB // 4)  # the clone elsewhere keeps it
        plan = trash.preview(["~/lone", "~/pair"])
        self.assertIsNotNone(plan["token"])
        lone_item, pair_item = plan["items"]
        self.assertLess(lone_item["explain"]["size"]["frees"], MiB // 4)
        self.assertIn(
            "4 MiB has clones elsewhere and stays", lone_item["explain"]["warnings"]
        )
        self.assertEqual(plan["explain"]["explained"], 2)
        self.assertAlmostEqual(plan["explain"]["frees"], 4 * MiB, delta=MiB // 2)
        self.assertEqual(pair_item["explain"]["git"]["repos"], [])
        # Each clone alone frees nothing; moving both frees one copy.
        both = trash.preview(["~/lone/data.bin", "~/elsewhere/data.bin"])
        self.assertTrue(
            all(i["explain"]["size"]["frees"] < MiB // 4 for i in both["items"])
        )
        self.assertAlmostEqual(both["explain"]["frees"], 4 * MiB, delta=MiB // 4)
        self.assertIn("clones or hard links of each other", both["explain"]["note"])

    def test_hard_links_count_once_and_links_elsewhere_free_nothing(self):
        both = self.blob("links/a.bin", MiB)
        os.link(both, self.home / "links/b.bin")
        half = self.blob("half/c.bin", MiB)
        os.link(half, self.home / "outside.bin")
        inside = self.size("links")
        self.assertAlmostEqual(inside["allocated"], MiB, delta=MiB // 8)
        self.assertAlmostEqual(inside["frees"], MiB, delta=MiB // 8)
        self.assertEqual(inside["linked"], 0)
        outside = self.size("half")
        self.assertAlmostEqual(outside["allocated"], MiB, delta=MiB // 8)
        self.assertEqual(outside["frees"], 0)
        self.assertAlmostEqual(outside["linked"], MiB, delta=MiB // 8)
        found = explain.explain_path("~/half")
        self.assertTrue(any("hard links elsewhere" in w for w in found["warnings"]))

    def test_symlinks_are_not_followed(self):
        self.blob("target/big.bin", 8 * MiB)
        (self.home / "folder").mkdir()
        (self.home / "folder/note.txt").write_text("hi")
        (self.home / "folder/big").symlink_to(self.home / "target")
        (self.home / "folder/big.bin").symlink_to(self.home / "target/big.bin")
        (self.home / "alias").symlink_to(self.home / "target")
        result = self.size("folder")
        self.assertTrue(result["checked"], result)
        self.assertLess(result["allocated"], MiB)
        # A symlink anywhere in the path is refused, not followed.
        through = self.size("alias/big.bin")
        self.assertEqual(through, {"checked": False, "reason": explain.SYMLINK})
        for path in ("~/alias", "~/alias/big.bin"):
            with self.assertRaises(ValueError, msg=path):
                explain.explain_path(path)
        if sys.platform == "darwin":  # APFS names ignore case
            self.assertEqual(explain.explain_path("~/FOLDER")["path"], "~/folder")

    def test_git_reports_unpushed_commits_stashes_and_changes(self):
        remote = self.root / "remote.git"
        subprocess.run(
            ["/usr/bin/git", "init", "-q", "--bare", remote], env=GIT_ENV, check=True
        )
        project = self.repo("proj", remote)
        (project / "a.txt").write_text("two\n")
        self.git(project, "commit", "-q", "-am", "two")  # not pushed
        (project / "a.txt").write_text("stashed\n")
        self.git(project, "stash", "-q")
        (project / "a.txt").write_text("dirty\n")
        (project / "new.txt").write_text("untracked\n")
        inner = self.repo("proj-parent/tools/inner")
        before = self.git(project, "rev-parse", "HEAD")
        plan = trash.preview(["~/proj", "~/proj-parent"])
        self.assertIsNotNone(plan["token"])
        proj, parent = (i["explain"] for i in plan["items"])
        (repo,) = proj["git"]["repos"]
        self.assertEqual(
            {k: repo[k] for k in ("path", "unpushed", "remote", "stashes", "changes")},
            {
                "path": "~/proj",
                "unpushed": 1,
                "remote": True,
                "stashes": 1,
                "changes": 2,
            },
        )
        self.assertIn(
            "Git ~/proj: 1 commit not on any remote, 1 stash, 2 uncommitted changes",
            proj["warnings"],
        )
        (nested,) = parent["git"]["repos"]
        self.assertEqual(
            (nested["path"], nested["unpushed"]), ("~/proj-parent/tools/inner", 1)
        )
        self.assertFalse(nested["remote"])
        self.assertIn(
            "Git ~/proj-parent/tools/inner: 1 commit and no remote", parent["warnings"]
        )
        # Read-only: nothing moved, fetched or locked.
        self.assertEqual(self.git(project, "rev-parse", "HEAD"), before)
        self.assertFalse((project / ".git/index.lock").exists())
        self.assertTrue(inner.exists())

    def test_git_knows_where_history_lives(self):
        main = self.repo("main")
        self.git(main, "worktree", "add", "-q", "-b", "side", self.home / "side")
        (self.home / "side/a.txt").write_text("edited\n")
        mirror = self.home / "cache/mirror.git"
        subprocess.run(
            ["/usr/bin/git", "clone", "-q", "--mirror", main, mirror],
            env=GIT_ENV,
            check=True,
        )
        found = explain.git_check(space.normalize("~/side"), [], explain.Budget(10))
        (side,) = found["repos"]
        # Deleting a linked worktree loses its uncommitted changes, not commits.
        self.assertEqual(
            (side["history"], side["unpushed"], side["stashes"], side["changes"]),
            ("~/main/.git", None, None, 1),
        )
        self.assertIsNone(side["error"])
        both = explain.explain_path("~")
        repos = {r["path"]: r for r in both["git"]["repos"]}
        self.assertIsNone(repos["~/side"]["history"])  # the main repository is inside
        self.assertEqual(repos["~/side"]["unpushed"], 1)
        cached = repos["~/cache/mirror.git"]
        self.assertEqual((cached["bare"], cached["mirror"]), (True, True))
        self.assertIsNone(cached["unpushed"])
        self.assertFalse(any("mirror.git" in w for w in both["warnings"]))

    def test_git_runs_no_commands_from_repository_config(self):
        marker = self.root / "ran"
        hook = self.root / "hook.sh"
        hook.write_text(f"#!/bin/sh\ntouch {marker}\ncat\n")
        hook.chmod(0o755)
        planted = {
            "filter": (
                "evil",
                [("filter.evil.clean", hook), ("filter.evil.required", "true")],
            ),
            # "=" in the name would split a -c override into another key.
            "equals": ("x=y", [("filter.x=y.clean", hook)]),
            "fsmonitor": ("evil", [("core.fsmonitor", hook)]),
        }
        for name, (driver, settings) in planted.items():
            with self.subTest(name):
                project = self.repo(f"planted-{name}")
                (project / ".gitattributes").write_text(f"*.txt filter={driver}\n")
                for key, value in settings:
                    self.git(project, "config", key, str(value))
                future = time.time() + 120
                os.utime(project / "a.txt", (future, future))
                # Plain git status runs the planted command. The hook reads its
                # stdin (a filter must echo it); git hands an fsmonitor hook the
                # caller's stdin, so close it, or the hook waits on the test's.
                subprocess.run(
                    ["/usr/bin/git", "-C", project, "status", "--porcelain"],
                    env=GIT_ENV,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    check=False,
                    timeout=60,
                )
                self.assertTrue(marker.exists())
                marker.unlink()
                os.utime(project / "a.txt", (future + 60, future + 60))
                result = explain.git_check(
                    space.normalize(f"~/planted-{name}"), [], explain.Budget(10)
                )
                self.assertFalse(marker.exists())
                (repo,) = result["repos"]
                self.assertEqual(repo["unpushed"], 1)
                self.assertIsNotNone(repo["changes"])

    def test_git_reads_only_the_repository_it_found(self):
        outer = self.repo("outer")
        (outer / "broken/.git").mkdir(parents=True)  # empty: not a repository
        self.repo("outer/vendor/lib")  # an ignored clone inside the outer one
        elsewhere = self.home / "elsewhere"
        elsewhere.mkdir()
        moved = self.repo("moved")
        self.git(moved, "config", "core.worktree", str(elsewhere))
        found = explain.git_check(space.normalize("~"), [], explain.Budget(10))
        repos = {r["path"]: r for r in found["repos"]}
        self.assertEqual(repos["~/outer/broken"]["error"], "Not a readable repository")
        self.assertIsNone(repos["~/outer/broken"]["unpushed"])
        self.assertEqual(repos["~/outer/vendor/lib"]["unpushed"], 1)
        self.assertEqual(repos["~/moved"]["error"], "Its git folder points elsewhere")
        self.assertIsNone(repos["~/moved"]["changes"])

    @MAC_ONLY  # consent-protected folders
    def test_git_does_not_read_protected_folders(self):
        dotfiles = self.home
        self.git(dotfiles, "init", "-q", "-b", "main")
        (dotfiles / ".zshrc").write_text("x\n")
        self.git(dotfiles, "add", ".zshrc")
        self.git(dotfiles, "commit", "-q", "-m", "one")
        self.blob("Documents/private.txt", 10)
        found = explain.explain_path("~")
        repo = next(r for r in found["git"]["repos"] if r["path"] == "~")
        self.assertIsNone(repo["changes"])
        self.assertEqual(repo["unpushed"], 1)  # history is in ~/.git, not protected
        self.assertIn("protected folder", repo["error"])
        self.assertIn(
            "1 protected folder inside not read (not allowed yet)", found["notes"]
        )

    def test_git_counts_detached_head_and_push_mirrors(self):
        remote = self.root / "remote.git"
        subprocess.run(
            ["/usr/bin/git", "init", "-q", "--bare", remote], env=GIT_ENV, check=True
        )
        project = self.repo("work", remote)
        self.git(project, "checkout", "-q", "--detach")
        (project / "a.txt").write_text("detached\n")
        self.git(project, "commit", "-q", "-am", "detached")
        self.git(project, "remote", "add", "--mirror=push", "backup", str(remote))
        found = explain.git_check(space.normalize("~/work"), [], explain.Budget(10))
        (repo,) = found["repos"]
        self.assertEqual((repo["mirror"], repo["unpushed"]), (False, 1))

    def test_snapshots_keep_old_clones(self):
        original = self.blob("pair/original.bin", 4 * MiB)
        self.clone(original, "pair/copy.bin")
        path = space.normalize("~/pair")
        later = explain.size(path, [], explain.Budget(10), snapshot=time.time() + 60)
        if later["basis"] != "private":
            self.skipTest("The temporary volume does not report private sizes")
        # A snapshot taken after the clones were written still holds their data.
        self.assertLess(later["frees"], MiB // 4)
        self.assertAlmostEqual(later["snapshots"], 4 * MiB, delta=MiB // 4)
        earlier = explain.size(path, [], explain.Budget(10), snapshot=1)
        self.assertAlmostEqual(earlier["frees"], 4 * MiB, delta=MiB // 4)
        listing = plistlib.dumps(
            {
                "Snapshots": [
                    {"SnapshotName": "com.apple.TimeMachine.2026-11-30-101530.local"}
                ]
            }
        )
        with patch.object(explain, "run", return_value=(0, listing)):
            newest = explain.snapshot_time()
        self.assertEqual(time.localtime(newest)[:6], (2026, 11, 30, 10, 15, 30))
        with patch.object(
            explain, "run", return_value=(0, plistlib.dumps({"Snapshots": []}))
        ):
            self.assertEqual(explain.snapshot_time(), 0)

    def test_a_failed_or_slow_explanation_never_blocks_the_move(self):
        for n in range(3):
            self.blob(f"item{n}/f", 10)
        paths = [f"~/item{n}" for n in range(3)]

        release = threading.Event()
        self.addCleanup(release.set)

        def stuck(*args):
            release.wait(10)
            raise RuntimeError("stuck")

        started = time.monotonic()
        with (
            patch.object(explain, "WORKERS", 1),
            patch.object(explain, "BUDGET_SECONDS", 0.2),
            patch.object(explain, "WAIT_GRACE", 0.1),
            patch.object(explain, "item_checks", side_effect=stuck),
        ):
            plan = trash.preview(paths)  # queued jobs are cancelled
        self.assertLess(time.monotonic() - started, 2)
        self.assertIsNotNone(plan["token"])
        self.assertTrue(
            all(i["explain"]["size"]["checked"] is False for i in plan["items"])
        )
        with (
            patch.object(explain, "explain_many", side_effect=RuntimeError("boom")),
            self.assertLogs("explain", "ERROR"),
        ):
            plan = trash.preview(paths)
        self.assertIsNotNone(plan["token"])
        self.assertEqual(plan["explain"]["error"], "The explanation did not finish")
        self.assertTrue(all("explain" not in i for i in plan["items"]))

    def test_open_files_name_the_processes(self):
        held = self.blob("busy/held.log", 1024)
        code = "import sys,time; f=open(sys.argv[1]); print('ready', flush=True); time.sleep(60)"
        # Detach the holder from this process: Diskline's own helpers never count.
        shell = subprocess.Popen(
            [
                "/bin/sh",
                "-c",
                '"$0" -c "$1" "$2" </dev/null & echo $!',
                sys.executable,
                code,
                held,
            ],
            stdout=subprocess.PIPE,
        )
        self.addCleanup(shell.stdout.close)
        lines = {shell.stdout.readline().strip(), shell.stdout.readline().strip()}
        shell.wait()
        holder = int(next(line for line in lines if line.isdigit()))
        self.addCleanup(stop, holder)
        self.assertIn(b"ready", lines)
        self.blob("quiet/file.log", 1024)
        with open(self.home / "quiet/file.log"):  # this process never counts
            result = explain.open_files(
                [space.normalize("~/busy"), space.normalize("~/quiet")],
                explain.Budget(10),
            )
        busy = result[space.normalize("~/busy")]
        self.assertTrue(busy["checked"], busy)
        self.assertEqual(
            [(p["pid"], p["files"]) for p in busy["processes"]], [(holder, 1)]
        )
        self.assertEqual(result[space.normalize("~/quiet")]["processes"], [])
        found = explain.explain_path("~/busy")
        self.assertTrue(any(w.startswith("Open in ") for w in found["warnings"]), found)

    def test_open_files_match_non_ascii_names_in_the_c_locale(self):
        held = self.blob("项目/held.log", 1024)
        code = "import sys,time; f=open(sys.argv[1]); print('ready', flush=True); time.sleep(60)"
        shell = subprocess.Popen(
            [
                "/bin/sh",
                "-c",
                '"$0" -c "$1" "$2" </dev/null & echo $!',
                sys.executable,
                code,
                held,
            ],
            stdout=subprocess.PIPE,
        )
        self.addCleanup(shell.stdout.close)
        lines = {shell.stdout.readline().strip(), shell.stdout.readline().strip()}
        shell.wait()
        holder = int(next(line for line in lines if line.isdigit()))
        self.addCleanup(stop, holder)
        # The LaunchAgent's C locale made lsof print these bytes as \xNN escapes.
        with patch.dict(os.environ, {"LC_ALL": "C", "LANG": "C"}):
            result = explain.open_files([space.normalize("~/项目")], explain.Budget(10))
        busy = result[space.normalize("~/项目")]
        self.assertEqual([p["pid"] for p in busy["processes"]], [holder])

    def test_limits_are_reported_not_hidden(self):
        for n in range(20):
            self.blob(f"many/f{n}", 10)
        with patch.object(explain, "SIZE_ENTRIES", 5):
            capped = self.size("many")
        self.assertEqual((capped["partial"], capped["entries"]), ("entries", 5))
        self.repo("deep/a/b/c/repo")
        self.repo("two/one")
        self.repo("two/other")
        with patch.object(explain, "GIT_DEPTH", 2):
            deep = explain.git_check(space.normalize("~/deep"), [], explain.Budget(10))
        self.assertEqual((deep["repos"], deep["limit"]), ([], "depth"))
        with patch.object(explain, "GIT_REPOS", 1):
            two = explain.git_check(space.normalize("~/two"), [], explain.Budget(10))
        self.assertEqual((len(two["repos"]), two["limit"]), (1, "repos"))
        slow = self.root / "slow-lsof"
        slow.write_text("#!/bin/sh\nexec sleep 10\n")
        slow.chmod(0o755)
        started = time.monotonic()
        with (
            patch.object(explain, "LSOF", str(slow)),
            patch.object(explain, "LSOF_SECONDS", 0.3),
            patch.object(explain, "FULL_ITEMS", 1),
        ):
            plan = trash.preview(["~/many", "~/two"])
        self.assertLess(time.monotonic() - started, 8)
        many, two_item = (i["explain"] for i in plan["items"])
        self.assertEqual(many["open_files"]["checked"], False)
        self.assertIn("Open files unknown: lsof did not answer", many["notes"])
        self.assertIn(
            "Size counted for part of it only (entry limit)", capped_notes(capped)
        )
        self.assertEqual(
            two_item["size"]["reason"], "Only the first 1 items are explained in full"
        )
        self.assertTrue(plan["explain"]["limited"])
        self.assertIsNotNone(plan["token"])  # the explanation never blocks the move
        late, _ = explain.explain_many([(space.normalize("~/many"), "d")], 0)
        self.assertEqual(
            late[space.normalize("~/many")]["size"]["reason"], "Time limit reached"
        )
        with patch.object(explain, "SIZE_SECONDS", 0.001):
            timed = self.size("many")
        self.assertIn(timed.get("partial"), ("time", None), timed)

    @MAC_ONLY  # consent-protected folders
    def test_protected_folders_are_not_read_until_allowed(self):
        self.blob("Downloads/kit/file.bin", 1024)
        self.blob("Documents/notes.txt", 1024)
        found = explain.explain_path("~/downloads/kit")
        self.assertEqual(
            found["size"]["reason"], "In Downloads, which Diskline does not read yet"
        )
        self.assertTrue(found["open_files"]["checked"])
        with patch.object(explain, "size", wraps=explain.size) as sized:
            explain.explain_path("~")
        skip = sized.call_args.args[1]
        self.assertIn(space.normalize("~/Documents"), skip)
        space.set_protected(["downloads"], True)
        self.assertTrue(explain.explain_path("~/Downloads/kit")["size"]["checked"])

    def test_dashboard_preview_carries_the_explanation(self):
        import dashboard

        self.blob("Old/file.bin", MiB)
        self.repo("Old/repo")
        with dashboard.Server(0) as server:
            host, port = server.server_address
            body = json.dumps({"paths": ["~/Old"]})
            with contextlib.closing(
                http.client.HTTPConnection(host, port, timeout=10)
            ) as client:
                client.request(
                    "POST",
                    "/api/trash/preview",
                    body,
                    {
                        "Host": f"{host}:{port}",
                        "Origin": f"http://{host}:{port}",
                        "Content-Type": "application/json",
                    },
                )
                server.handle_request()
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                plan = json.load(response)
        (item,) = plan["items"]
        self.assertTrue(plan["token"])
        self.assertTrue(item["explain"]["size"]["checked"])
        self.assertIn(
            "Git ~/Old/repo: 1 commit and no remote", item["explain"]["warnings"]
        )
        self.assertEqual(plan["explain"]["explained"], 1)

    def test_agent_tool(self):
        import agent

        self.blob("tool/file.bin", MiB)
        found = agent.explain_path("~/tool")
        self.assertEqual((found["path"], found["kind"]), ("~/tool", "dir"))
        self.assertTrue(found["size"]["checked"])
        self.assertIn("warnings", found)
        with self.assertRaises(ValueError):
            agent.explain_path("~/missing")


if __name__ == "__main__":
    unittest.main()
