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
import space
import storage

DAY = 86400

MAC_ONLY = unittest.skipUnless(sys.platform == "darwin", "macOS only")


class RuleTests(unittest.TestCase):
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
        # Keep real tools on this Mac out of the lookup.
        self.stack.enter_context(patch.object(cleanup, "SYSTEM_BIN", ()))
        self.stack.enter_context(patch("monitor.volume", return_value=(100, 50, 50)))
        storage.initialize()

    def make(self, rel, days=50, data=b"x" * 20):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        ts = time.time() - days * DAY
        os.utime(path, (ts, ts))
        return path

    def tool(self, rel, body):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)
        return path

    def enable(self, rule_id):
        rule = cleanup.get_rule(rule_id)
        return cleanup.set_enabled(rule_id, rule["version"], True)

    @MAC_ONLY  # Library rules; Linux in test_linux
    def test_custom_root_validation(self):
        ok = {
            "~/.cache/huggingface": ".cache/huggingface",
            "~/Library/Caches/App/": "Library/Caches/App",
            str(self.home) + "/work/build/tmp": "work/build/tmp",
            "~/Library/Application Support/Slack/Code Cache": (
                "Library/Application Support/Slack/Code Cache"
            ),
            "~/Library/Application Support/App/GPUCache": (
                "Library/Application Support/App/GPUCache"
            ),
            "~/Library/Application Support/App/CachedData": (
                "Library/Application Support/App/CachedData"
            ),
            "~/Library/Developer/Xcode/DerivedData": "Library/Developer/Xcode/DerivedData",
        }
        for given, expected in ok.items():
            self.assertEqual(cleanup.custom_root(given), expected, given)
        for bad in (
            "~/Documents/old",
            "~/Downloads/x",
            "~/.ssh/keys",
            "~/Library/Caches",
            "~/Library/Mobile Documents/x",
            "~/Library/Application Support/MobileSync/Backup",
            "~/.cache",
            "~",
            "/tmp/x",
            "~/.cache/../Documents",
            "~/proj/.git/objects",
            "~/proj/.GIT/objects",
            "~/documents/old",
            "~/DESKTOP/x",
            "~/library/caches",
            "~/library/mail/V10",
            "~/Library/application support/mobilesync/Backup",
            # Not disposable: app data, configs and source trees.
            "~/Library/Application Support/Google/Chrome",
            "~/Library/Application Support/MyBlog/drafts",
            "~/Library/Calendars/x/y",
            "~/.config/gh",
            "~/.local/share/keyrings",
            "~/projects/WS/src/Pkg",
            # Words that only start like a disposable word.
            "~/Library/Application Support/Logic/Patches",
            "~/Library/Application Support/Logseq/configs",
            "~/.config/templates",
            "~/Library/Application Support/Microsoft/Office/User Templates",
            "~/.config/login-items",
            "~/.config/builder/profiles",
            None,
        ):
            with self.assertRaises(ValueError, msg=bad):
                cleanup.custom_root(bad)
        (self.home / "Developer/proj/.git").mkdir(parents=True)
        (self.home / "wt").mkdir()
        (self.home / "wt/.git").write_text("gitdir: /elsewhere\n")
        for inside in ("~/Developer/proj/build", "~/wt/build/tmp"):
            with self.assertRaisesRegex(ValueError, "git", msg=inside):
                cleanup.custom_root(inside)
        with patch.object(cleanup, "PROJECT", self.home / "tools/diskline"):
            for overlap in (
                "~/tools/diskline/logs",
                "~/tools/diskline",
                "~/tools/cache",
            ):
                if overlap == "~/tools/cache":
                    self.assertEqual(cleanup.custom_root(overlap), "tools/cache")
                else:
                    with self.assertRaises(ValueError, msg=overlap):
                        cleanup.custom_root(overlap)
        self.assertEqual(
            cleanup.custom_patterns("*.log, *.tmp，*.log"), ["*.log", "*.tmp"]
        )
        for bad in ([], ["a/b"], ["*"] * 9, "", ["x" * 65]):
            with self.assertRaises(ValueError, msg=bad):
                cleanup.custom_patterns(bad)
        with self.assertRaises(ValueError):
            cleanup.save_rule("x", "npm_logs", 30, 10, 0, root="~/.cache/x")

    def test_custom_rule_removes_only_old_matches_outside_git(self):
        old = self.make(".cache/tool/old.tmp")
        nested = self.make(".cache/tool/sub/old2.tmp")
        kept = [
            self.make(".cache/tool/new.tmp", days=0),
            self.make(".cache/tool/keep.txt"),
            # Nested repositories are skipped whole, whether .git is a folder or a file.
            self.make(".cache/tool/vendor/.git/old.tmp"),
            self.make(".cache/tool/vendor/lib.tmp"),
            self.make(".cache/tool/wt/.git", data=b"gitdir: /elsewhere\n"),
            self.make(".cache/tool/wt/main.tmp"),
        ]
        rule = cleanup.save_rule(
            "Tool temp", "custom", 30, 10, 0, root="~/.cache/tool", patterns=["*.tmp"]
        )
        self.assertFalse(rule["enabled"])
        report = cleanup.preview(rule["id"])
        self.assertEqual(report["root"], "~/.cache/tool")
        self.assertEqual(
            sorted(f["path"] for f in report["files"]), ["old.tmp", "sub/old2.tmp"]
        )
        self.enable(rule["id"])
        cleanup.run_due()
        self.assertFalse(old.exists() or nested.exists())
        self.assertTrue(all(p.exists() for p in kept))
        self.assertEqual({h["status"] for h in cleanup.history()}, {"removed"})

    def test_root_that_became_a_repository_is_skipped(self):
        old = self.make(".cache/tool/old.tmp")
        rule = cleanup.save_rule(
            "Tool temp", "custom", 30, 10, 0, root="~/.cache/tool", patterns=["*"]
        )
        self.enable(rule["id"])
        (self.home / ".cache/tool/.git").write_text("gitdir: /elsewhere\n")
        self.assertTrue(cleanup.preview(rule["id"])["repository"])
        cleanup.run_due()
        self.assertTrue(old.exists())
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["status"], entry["reason"]),
            ("checked", "Folder is inside a git repository, skipped"),
        )

    def test_timeout_kills_the_process_group_and_output_holders_do_not_block(self):
        pid_file = self.home / "grandchild"
        hang = self.tool("bin/hang", f'sleep 60 &\necho $! > "{pid_file}"\nwait\n')
        started = time.monotonic()
        with patch.object(cleanup, "COMMAND_TIMEOUT", 1):
            outcome = cleanup.run_tool([str(hang)], dict(os.environ), None)
        self.assertEqual(outcome, ("failed", "Timed out and stopped"))
        self.assertLess(time.monotonic() - started, 10)
        grandchild = int(pid_file.read_text())
        for _ in range(50):
            try:
                os.kill(grandchild, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            self.fail("grandchild survived the timeout")
        quick = self.tool("bin/quick", "(sleep 5) &\necho done\n")
        started = time.monotonic()
        self.assertEqual(
            cleanup.run_tool([str(quick)], dict(os.environ), None), ("ran", "done")
        )
        self.assertLess(time.monotonic() - started, 3)

    def test_command_rule_runs_the_tool_at_most_daily(self):
        calls = self.home / "calls"
        self.tool(
            ".local/bin/uv",
            f'echo "$@" >> "{calls}"\necho "Removed 3 files (1.0MiB)"\n',
        )
        report = cleanup.preview("uv-cache")
        self.assertEqual(report["kind"], "command")
        self.assertEqual(report["commands"], ["~/.local/bin/uv cache prune"])
        self.enable("uv-cache")
        now = int(time.time())
        with patch("monitor.volume", side_effect=[(1, 1, 10), (1, 1, 30)]):
            cleanup.run_due(now)
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["status"], entry["path"], entry["bytes"], entry["reason"]),
            ("ran", "~/.local/bin/uv cache prune", 20, "Removed 3 files (1.0MiB)"),
        )
        cleanup.run_due(now + 3600)
        self.assertEqual(calls.read_text(), "cache prune\n")
        cleanup.run_due(now + DAY)
        self.assertEqual(calls.read_text(), "cache prune\ncache prune\n")

    @MAC_ONLY  # Library rules; Linux in test_linux
    def test_run_now_queues_enabled_rules_for_the_next_pass_only(self):
        calls = self.home / "calls"
        self.tool(".local/bin/uv", f'echo "$@" >> "{calls}"\n')
        self.enable("uv-cache")
        now = int(time.time())
        cleanup.run_due(now)
        cleanup.run_due(now + 60)  # ran within the day: not due
        self.assertEqual(calls.read_text(), "cache prune\n")
        for wrong in ("npm-cache", "no-such-rule", None, ["uv-cache"]):  # off, unknown, not a name
            with self.assertRaises(ValueError):
                cleanup.run_now(wrong)
        cleanup.WAKE.clear()
        self.assertEqual(cleanup.run_now("uv-cache"), {"queued": ["uv-cache"]})
        self.assertTrue(cleanup.WAKE.is_set())
        self.assertEqual(cleanup.queued(), ["uv-cache"])
        cleanup.run_due(now + 120)
        self.assertEqual(calls.read_text(), "cache prune\ncache prune\n")
        self.assertEqual(cleanup.queued(), [])  # finished: the page stops waiting
        cleanup.run_due(now + 180)  # the queue is used once
        self.assertEqual(calls.read_text(), "cache prune\ncache prune\n")
        cleanup.WAKE.clear()

    def test_a_rule_paused_or_deleted_after_asking_leaves_the_queue(self):
        self.enable("uv-cache")
        self.enable("npm-cache")
        cleanup.run_now("uv-cache")
        cleanup.run_now("npm-cache")
        with cleanup.db() as conn:
            conn.execute("UPDATE rule SET enabled=0 WHERE id='uv-cache'")
            conn.execute("DELETE FROM rule WHERE id='npm-cache'")
        cleanup.run_due()
        self.assertEqual(cleanup.queued(), [])
        cleanup.WAKE.clear()

    def test_the_scheduler_starts_a_pass_soon_after_a_run_is_asked_for(self):
        passes, stop = [], threading.Event()
        cleanup.WAKE.clear()
        with patch("cleanup.run_due", side_effect=lambda **_: passes.append(time.monotonic())), patch("cleanup.recover_pending"):
            worker = threading.Thread(target=cleanup.scheduler, args=(stop,), daemon=True)
            worker.start()
            deadline = time.monotonic() + 5
            while not passes and time.monotonic() < deadline:
                time.sleep(0.05)
            asked = time.monotonic()
            cleanup.WAKE.set()
            while len(passes) < 2 and time.monotonic() < deadline + 5:
                time.sleep(0.05)
            stop.set()
            worker.join(3)
        self.assertGreaterEqual(len(passes), 2)
        self.assertLess(passes[1] - asked, 2)  # not the five-minute wait
        self.assertFalse(worker.is_alive())

    def test_last_runs_sums_one_run_and_says_how_it_ended(self):
        cleanup.audit(100, "uv-cache", "a", 5, "ran", "")
        cleanup.audit(200, "uv-cache", "a", 7, "removed", "")
        cleanup.audit(200, "uv-cache", "b", 3, "trashed", "")
        cleanup.audit(300, "uv-cache", "c", 9, "pending", "")  # still running: not finished
        cleanup.audit(100, "npm-cache", "x", 0, "failed", "lock held")
        cleanup.audit(150, "npm-cache", "x", 0, "skipped", "Free space is above 20 GiB")
        cleanup.audit(100, "npm-logs", "x", 4, "held", "Partly removed")
        cleanup.audit(100, "npm-logs", "y", 0, "failed", "Folder unreadable")
        runs = cleanup.last_runs()
        self.assertEqual(runs["uv-cache"], {"ts": 200, "freed": 10, "outcome": "ran", "reason": ""})
        self.assertEqual(runs["npm-cache"], {"ts": 150, "freed": 0, "outcome": "skipped", "reason": "Free space is above 20 GiB"})
        self.assertEqual(runs["npm-logs"], {"ts": 100, "freed": 4, "outcome": "failed", "reason": "Folder unreadable"})

    def test_last_run_that_freed_space_keeps_what_it_skipped(self):
        cleanup.audit(100, "uv-cache", "a", 5, "ran", "a: pruned cache")
        cleanup.audit(100, "uv-cache", "b", 0, "skipped", "In use")
        run = cleanup.last_runs()["uv-cache"]
        self.assertEqual((run["outcome"], run["freed"], run["skipped"]), ("ran", 5, "In use"))

    def test_freed_lists_rule_runs_since_a_time(self):
        cleanup.audit(50, "uv-cache", "old", 9, "ran", "")  # before the window
        cleanup.audit(100, "uv-cache", "a", 5, "ran", "")
        cleanup.audit(100, "uv-cache", "b", 2, "removed", "")
        cleanup.audit(120, "npm-cache", "x", 0, "checked", "Nothing to free")  # freed nothing
        cleanup.audit(130, "npm-logs", "y", 4, "failed", "Folder unreadable")  # failed rows free nothing
        cleanup.audit(140, "manual", "~/big", 7, "trashed", "")  # not a rule
        cleanup.audit(150, "npm-logs", "z", 3, "held", "Partly removed")
        got = [(r["rule_id"], r["ts"], r["bytes"]) for r in cleanup.freed(60)]
        self.assertEqual(got, [("uv-cache", 100, 7), ("npm-logs", 150, 3)])
        self.assertEqual(cleanup.freed(60)[0]["scope"], "uv_cache")
        with self.assertRaises(ValueError):
            cleanup.freed("60")

    @MAC_ONLY  # Library rules; Linux in test_linux
    def test_run_now_says_why_a_free_space_rule_waits(self):
        calls = self.home / "calls"
        self.tool(".local/bin/uv", f'echo "$@" >> "{calls}"\n')
        self.enable("uv-cache")
        with cleanup.db() as conn:
            conn.execute("UPDATE rule SET below_gib=20 WHERE id='uv-cache'")
        cleanup.run_now("uv-cache")
        with patch("monitor.volume", return_value=(100 * 1024**3, 70 * 1024**3, 30 * 1024**3)):
            cleanup.run_due()
        entry = cleanup.history()[0]
        self.assertEqual((entry["status"], entry["reason"]), ("skipped", "Free space is above 20 GiB"))
        self.assertFalse(calls.exists())
        cleanup.WAKE.clear()

    def test_failing_counts_failed_runs_in_a_row_for_enabled_rules(self):
        self.enable("uv-cache")
        cleanup.audit(100, "uv-cache", "uv cache prune", 0, "failed", "old")
        cleanup.audit(200, "uv-cache", "uv cache prune", 5, "ran", "")
        cleanup.audit(300, "uv-cache", "uv cache prune", 0, "failed", "lock held")
        cleanup.audit(400, "uv-cache", "uv cache prune", 0, "failed", "lock held again")
        cleanup.audit(500, "uv-cache", "", None, "enabled", "By agent")  # not a run
        cleanup.audit(400, "npm-cache", "x", 0, "failed", "off rules are left out")
        [entry] = cleanup.failing()
        self.assertEqual(
            (entry["id"], entry["runs"], entry["since"], entry["reason"]),
            ("uv-cache", 2, 300, "lock held again"),
        )
        cleanup.audit(600, "uv-cache", "uv cache prune", 7, "ran", "")
        self.assertEqual(cleanup.failing(), [])

    def test_missing_and_failing_tools_are_recorded(self):
        self.enable("uv-cache")
        cleanup.run_due()
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["status"], entry["reason"]), ("checked", "Not installed")
        )
        self.assertIsNone(cleanup.preview("uv-cache")["program"])
        self.tool(
            ".local/bin/uv",
            'echo "cannot reach cache" >&2\nexit 2\n',
        )
        rule = cleanup.get_rule("uv-cache")
        rule = cleanup.save_rule(
            rule["name"], rule["scope"], 3, 100, 0, rule["id"], rule["version"]
        )
        self.enable(rule["id"])
        cleanup.run_due()
        entry = cleanup.history()[0]
        self.assertEqual(entry["status"], "failed")
        self.assertEqual(entry["reason"], "Exit code 2 · cannot reach cache")
        self.assertIn("cache prune", entry["path"])

    def test_seeds_once_migrates_old_tables_and_deleted_rules_stay_deleted(self):
        ids = {r["id"] for r in cleanup.rules()}
        expected = {"npm-logs", "uv-cache", "pip-cache", "npm-cache"}
        if sys.platform == "darwin":
            expected.add("unavailable-sims")
        self.assertTrue(expected <= ids)
        self.assertFalse(any(r["enabled"] for r in cleanup.rules()))
        rule = cleanup.get_rule("uv-cache")
        cleanup.delete_rule("uv-cache", rule["version"])
        storage.initialize()
        self.assertNotIn("uv-cache", {r["id"] for r in cleanup.rules()})
        with self.assertRaises(ValueError):
            cleanup.delete_rule("npm-logs", 99)
        with storage.db() as conn:
            conn.executescript(
                """DROP TABLE rule; DELETE FROM setting WHERE key='rule_seed';
                CREATE TABLE rule(id TEXT PRIMARY KEY, name TEXT, scope TEXT, days INTEGER,
                    cap_mib INTEGER, below_gib INTEGER, enabled INTEGER DEFAULT 0,
                    version INTEGER DEFAULT 1, last_run INTEGER DEFAULT 0);
                INSERT INTO rule(id,name,scope,days,cap_mib,below_gib,enabled)
                    VALUES('npm-logs','mine','npm_logs',9,9,0,1);"""
            )
        storage.initialize()
        kept = cleanup.get_rule("npm-logs")
        self.assertEqual(
            (kept["name"], kept["enabled"], kept["root"]), ("mine", 1, None)
        )
        self.assertIn("uv-cache", {r["id"] for r in cleanup.rules()})

    def test_upgrade_renames_untouched_chinese_starter_rules(self):
        english = {
            key: name
            for key, name, *_ in storage.platform_rules(
                storage.STARTER_RULES + storage.TARGET_RULES + storage.BUILD_RULES
            )
        }
        self.assertEqual({r["id"]: r["name"] for r in cleanup.rules()}, english)
        # Recreate a seed level 2 database: Chinese names, one renamed by the
        # owner, one enabled and edited, one deleted.
        with storage.db() as conn:
            conn.execute("UPDATE setting SET value='2' WHERE key='rule_seed'")
            conn.executemany(
                "UPDATE rule SET name=? WHERE id=?",
                [(old, key) for key, old in storage.LEGACY_NAMES.items()],
            )
            conn.execute("UPDATE rule SET name='Mine' WHERE id='npm-cache'")
            conn.execute("UPDATE rule SET enabled=1,version=5 WHERE id='uv-cache'")
            conn.execute("DELETE FROM rule WHERE id='pip-cache'")
        self.assertEqual(cleanup.get_rule("npm-logs")["name"], "npm \u65e7\u65e5\u5fd7")
        storage.initialize()
        names = {r["id"]: r["name"] for r in cleanup.rules()}
        del english["pip-cache"]
        self.assertEqual(names, english | {"npm-cache": "Mine"})
        uv = cleanup.get_rule("uv-cache")
        self.assertEqual(
            (uv["name"], uv["enabled"], uv["version"]), ("Tidy uv cache", 1, 5)
        )
        with storage.db() as conn:
            level = conn.execute(
                "SELECT value FROM setting WHERE key='rule_seed'"
            ).fetchone()[0]
        self.assertEqual(level, str(storage.RULE_SEED))
        # Later starts leave names alone, even one set back to the old default.
        with storage.db() as conn:
            conn.execute(
                "UPDATE rule SET name=? WHERE id='npm-logs'",
                (storage.LEGACY_NAMES["npm-logs"],),
            )
        storage.initialize()
        self.assertEqual(
            cleanup.get_rule("npm-logs")["name"], storage.LEGACY_NAMES["npm-logs"]
        )

    def test_agent_drafts_revises_and_deletes_without_enabling(self):
        import agent

        draft = agent.draft_cleanup_rule(
            "Old logs", "custom", 7, root="~/.cache/tool", patterns=["*.log"]
        )
        self.assertEqual((draft["enabled"], draft["root"]), (0, ".cache/tool"))
        revised = agent.draft_cleanup_rule(
            "Old logs",
            "custom",
            14,
            root="~/.cache/tool",
            patterns=["*.log", "*.tmp"],
            rule_id=draft["id"],
            version=draft["version"],
        )
        self.assertEqual(json.loads(revised["patterns"]), ["*.log", "*.tmp"])
        with self.assertRaises(ValueError):
            agent.draft_cleanup_rule(
                "x", "custom", 7, root="~/Documents/a", patterns=["*"]
            )
        listed = {t["scope"]: t for t in agent.cleanup_targets()}
        self.assertFalse(listed["uv_cache"]["installed"])
        self.assertIn("custom", {s["id"] for s in agent.cleanup_rules()["scopes"]})
        agent.delete_cleanup_rule(revised["id"], revised["version"])
        with self.assertRaises(ValueError):
            cleanup.get_rule(revised["id"])

    def test_agent_enables_only_the_previewed_version(self):
        import agent

        storage.set_agent_removal(True)

        draft = agent.draft_cleanup_rule(
            "Old logs", "custom", 7, root="~/.cache/tool", patterns=["*.log"]
        )
        stale = agent.preview_cleanup(draft["id"])["review_token"]
        revised = agent.draft_cleanup_rule(
            "Old logs",
            "custom",
            3,
            root="~/.cache/tool",
            patterns=["*.log"],
            rule_id=draft["id"],
            version=draft["version"],
        )
        with self.assertRaises(ValueError):  # previewed before the revision
            agent.enable_cleanup_rule(revised["id"], revised["version"], stale)
        with self.assertRaises(ValueError):
            agent.enable_cleanup_rule(revised["id"], revised["version"], "made-up")
        token = agent.preview_cleanup(revised["id"])["review_token"]
        on = agent.enable_cleanup_rule(revised["id"], revised["version"], token)
        self.assertEqual(on["enabled"], 1)
        with self.assertRaises(ValueError):  # single use
            agent.enable_cleanup_rule(revised["id"], on["version"], token)
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["status"], entry["reason"], entry["path"]),
            ("enabled", "By agent", "~/.cache/tool"),
        )
        off = agent.pause_cleanup_rule(on["id"], on["version"])
        self.assertEqual(off["enabled"], 0)
        self.assertEqual(cleanup.history()[0]["status"], "paused")

    def test_agent_toggles_command_rules_and_pause_is_idempotent(self):
        import agent

        storage.set_agent_removal(True)

        rule = cleanup.get_rule("uv-cache")
        token = agent.preview_cleanup("uv-cache")["review_token"]
        on = agent.enable_cleanup_rule("uv-cache", rule["version"], token)
        self.assertEqual(on["enabled"], 1)
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["status"], entry["path"]), ("enabled", "uv cache prune")
        )
        off = agent.pause_cleanup_rule("uv-cache", on["version"])
        again = agent.pause_cleanup_rule("uv-cache", off["version"])
        self.assertEqual((again["enabled"], again["version"]), (0, off["version"]))
        self.assertEqual(
            [h["status"] for h in cleanup.history() if h["rule_id"] == "uv-cache"],
            ["paused", "enabled"],
        )

    def test_agent_removal_needs_the_owners_switch(self):
        import agent
        import trash

        self.assertFalse(storage.agent_removal())  # off on a new install
        rule = cleanup.get_rule("uv-cache")
        token = agent.preview_cleanup("uv-cache")["review_token"]
        with self.assertRaises(ValueError):
            agent.enable_cleanup_rule("uv-cache", rule["version"], token)
        self.make("Downloads/old.dmg")
        plan = agent.preview_trash(["~/Downloads/old.dmg"])
        with patch.object(trash, "execute") as moved, self.assertRaises(ValueError):
            agent.move_to_trash(plan["token"])
        moved.assert_not_called()
        self.assertEqual(cleanup.get_rule("uv-cache")["enabled"], 0)
        storage.set_agent_removal(True)
        # The refused call did not use up the preview.
        on = agent.enable_cleanup_rule("uv-cache", rule["version"], token)
        self.assertEqual(on["enabled"], 1)
        storage.set_agent_removal(False)
        self.assertFalse(storage.agent_removal())
        with self.assertRaises(ValueError):
            storage.set_agent_removal("yes")

    @MAC_ONLY  # the macOS trash command
    def test_agent_moves_previewed_items_to_the_trash(self):
        import agent

        storage.set_agent_removal(True)
        import trash

        bin_ = self.home.parent / "trash-bin"
        bin_.mkdir()
        fake = self.tool("../bin/trash", f'shift\nexec /bin/mv "$1" "{bin_}/"\n')
        self.stack.enter_context(patch.object(trash, "TRASH", str(fake)))
        keep = self.make("Downloads/keep.zip")
        gone = self.make("Downloads/old.dmg")
        secrets = [
            self.make(rel)
            for rel in (
                ".ssh/id_ed25519",
                ".gnupg/secring.gpg",
                "Library/Keychains/login.keychain-db",
                ".config/gh/hosts.yml",
                ".netrc",
            )
        ]
        refused = agent.preview_trash(
            [
                "~/.ssh/id_ed25519",
                "~/.gnupg",
                "~/Library/Keychains/login.keychain-db",
                "~/.config/gh/hosts.yml",
                "~/.netrc",
            ]
        )
        self.assertIsNone(refused["token"])
        self.assertEqual(
            {i["reason"] for i in refused["items"]}, {"Credentials folder"}
        )
        self.assertTrue(all(p.exists() for p in secrets))
        plan = agent.preview_trash(["~/Downloads/old.dmg", "~/Downloads", "~/.ssh"])
        self.assertEqual([i["ok"] for i in plan["items"]], [True, False, False])
        done = agent.move_to_trash(plan["token"])
        self.assertEqual(done["trashed"], 1)
        self.assertFalse(gone.exists())
        self.assertTrue((bin_ / "old.dmg").exists() and keep.exists())
        with self.assertRaises(ValueError):
            agent.move_to_trash(plan["token"])
        entry = cleanup.history()[0]
        self.assertEqual(
            (entry["rule_id"], entry["status"], entry["path"]),
            ("agent", "trashed", "~/Downloads/old.dmg"),
        )

    @MAC_ONLY  # Full Disk Access and protected folders
    def test_agent_requests_reach_the_monitor_loop(self):
        import agent

        tracker = space.Space()
        tracker.fda_checked = 123
        self.assertTrue(agent.request_scan()["requested"])
        self.assertEqual(agent.full_disk_access()["opened"], False)
        tracker.take_requests()
        self.assertEqual((tracker.full_requested, tracker.fda_checked), ("agent", 0))
        health = storage.summary()["health"]
        self.assertNotIn("scan_request", health)
        self.assertNotIn("fda_check_request", health)
        tracker.full_requested = "manual"
        agent.request_scan()
        tracker.take_requests()
        self.assertEqual(tracker.full_requested, "manual")
        with patch.object(space, "open_fda_settings") as opened:
            agent.full_disk_access(open_settings=True)
        opened.assert_called_once()
        with self.assertRaises(ValueError):  # widening needs the owner's switch
            agent.set_protected_access(["documents"], True)
        self.assertNotIn("documents", space.allowed())
        storage.set_agent_removal(True)
        entry = cleanup.history()[0]
        self.assertEqual((entry["status"], entry["rule_id"]), ("enabled", "manual"))
        storage.set_agent_removal(True)  # unchanged: no second row
        self.assertEqual(len(cleanup.history()), 1)
        state = agent.set_protected_access(["documents"], True)["protected"]
        self.assertIn("documents", {p["key"] for p in state})
        self.assertIn("documents", space.allowed())
        with self.assertRaises(ValueError):
            agent.set_protected_access(["not-a-folder"], True)
        storage.status("scan_request", int(time.time()) - 7200)  # left while stopped
        tracker.full_requested = None
        tracker.take_requests()
        self.assertIsNone(tracker.full_requested)
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO scan(started,finished,kind,status) VALUES(?,?,'full','ok')",
                (int(time.time()) - 300, int(time.time()) - 60),
            )
        self.assertFalse(agent.request_scan()["requested"])
        self.assertNotIn("scan_request", storage.summary()["health"])


if __name__ == "__main__":
    unittest.main()
