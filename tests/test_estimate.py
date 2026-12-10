"""Could-free estimates: what a rule's next run would free, worked out in the
background from the candidates its preview lists, without removing anything."""

import contextlib
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import cleanup
import folders
import space
import storage

DAY = 86400
MiB = 1024**2
GiB = 1024**3


class EstimateTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.addCleanup(cleanup.WAKE.clear)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = tmp / "home"
        self.home.mkdir()
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "HOME", self.home))
            self.stack.enter_context(patch.object(module, "STATE", tmp / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(tmp)))
        self.stack.enter_context(patch.object(cleanup, "SYSTEM_BIN", ()))
        self.stack.enter_context(patch("monitor.volume", return_value=(100, 50, 50)))
        storage.initialize()
        with storage.db() as conn:  # only the rules a test makes
            conn.execute("DELETE FROM rule")

    def make(self, rel, days=50, size=8192):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x" * size)
        ts = time.time() - days * DAY
        os.utime(path, (ts, ts))
        return path

    def tool(self, rel, body):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)
        return path

    def stored(self, rule_id):
        return cleanup.rule_list()[[r["id"] for r in cleanup.rule_list()].index(rule_id)]

    def test_files_estimate_is_the_preview_candidates_and_removes_nothing(self):
        old = [self.make(f".npm/_logs/{n}.log") for n in range(3)]
        young = self.make(".npm/_logs/new.log", days=1)
        rule = cleanup.save_rule("Old npm logs", "npm_logs", 30, 100, 0)
        listed = self.stored(rule["id"])
        self.assertEqual((listed["estimate_bytes"], listed["estimate_at"]), (None, 0))
        now = int(time.time())
        cleanup.refresh_estimates(now)
        listed = self.stored(rule["id"])
        expected = sum(p.stat().st_blocks * 512 for p in old)
        self.assertEqual(listed["estimate_bytes"], expected)
        self.assertEqual(listed["estimate_at"], now)
        self.assertEqual(cleanup.preview(rule["id"])["bytes"], expected)
        for path in (*old, young):
            self.assertTrue(path.exists(), path)
        with storage.db() as conn:
            self.assertFalse(conn.execute("SELECT 1 FROM audit").fetchall())
        self.assertFalse(listed["enabled"])
        self.assertEqual(listed["version"], rule["version"])  # an estimate is no edit

    def test_estimates_go_stale_after_hours_and_reset_on_save_and_run(self):
        self.make(".npm/_logs/a.log")
        rule = cleanup.save_rule("Old npm logs", "npm_logs", 30, 100, 0)
        now = int(time.time())
        with patch.object(cleanup, "estimate", return_value=5 * MiB) as worked:
            cleanup.refresh_estimates(now)
            cleanup.refresh_estimates(now + cleanup.ESTIMATE_EVERY - 1)
            self.assertEqual(worked.call_count, 1)  # still fresh
            cleanup.refresh_estimates(now + cleanup.ESTIMATE_EVERY)
            self.assertEqual(worked.call_count, 2)
        self.assertEqual(self.stored(rule["id"])["estimate_bytes"], 5 * MiB)
        # Saving changes what the rule would free: the estimate is reset and redone.
        cleanup.WAKE.clear()
        saved = cleanup.save_rule("Old npm logs", "npm_logs", 60, 100, 0, rule["id"], rule["version"])
        self.assertTrue(cleanup.WAKE.is_set())
        self.assertEqual((saved["estimate_bytes"], saved["estimate_at"]), (None, 0))
        # Pausing and turning on keep it.
        cleanup.refresh_estimates(now)
        on = cleanup.set_enabled(saved["id"], saved["version"], True)
        self.assertIsNotNone(on["estimate_bytes"])
        # A run frees what it could: the estimate is reset until the next pass.
        cleanup.run_rule(on, now + 1, asked=True)
        after = cleanup.get_rule(on["id"])
        self.assertEqual((after["estimate_bytes"], after["estimate_at"]), (None, 0))
        cleanup.refresh_estimates(now + 2)
        self.assertEqual(cleanup.get_rule(on["id"])["estimate_bytes"], 0)

    def test_an_estimate_of_an_edited_rule_is_dropped(self):
        rule = cleanup.save_rule("Old npm logs", "npm_logs", 30, 100, 0)

        def edit_meanwhile(listed, now, opened=None):
            cleanup.save_rule("Renamed", "npm_logs", 30, 100, 0, rule["id"], rule["version"])
            return 7

        with patch.object(cleanup, "estimate", side_effect=edit_meanwhile):
            cleanup.refresh_estimates(int(time.time()))
        self.assertEqual(cleanup.get_rule(rule["id"])["estimate_at"], 0)

    def test_folders_estimate_uses_the_plan_with_open_files(self):
        rule = cleanup.save_rule("DerivedData", "xcode_derived_data", 14, 10240, 0)
        found = {"folders": [], "bytes": 3 * GiB}
        with (
            patch.object(folders, "open_files", return_value=set()) as opened,
            patch.object(folders, "plan", return_value=found) as plan,
            patch.object(folders, "apply") as apply,
        ):
            cleanup.refresh_estimates(int(time.time()))
        self.assertEqual(cleanup.get_rule(rule["id"])["estimate_bytes"], 3 * GiB)
        self.assertEqual(plan.call_args.args[2], set())  # open folders are left out
        opened.assert_called_once()
        apply.assert_not_called()
        # Unreadable open files: a run would remove nothing, so the estimate is unknown.
        with storage.db() as conn:
            conn.execute("UPDATE rule SET estimate_at=0")
        with patch.object(folders, "open_files", return_value=None), patch.object(folders, "plan") as plan:
            cleanup.refresh_estimates(int(time.time()))
        plan.assert_not_called()
        listed = cleanup.get_rule(rule["id"])
        self.assertIsNone(listed["estimate_bytes"])
        self.assertGreater(listed["estimate_at"], 0)

    def test_commands_estimate_only_from_a_dry_run(self):
        log = self.home / "calls.txt"
        self.tool(
            ".local/bin/brew",
            f'echo "$@" >> "{log}"\n'
            'case "$*" in *--dry-run*) echo "Would remove: x"; echo "==> This operation would free approximately 1.5GB of disk space.";; *) exit 9;; esac\n',
        )
        self.tool(".local/bin/uv", f'echo "uv $@" >> "{log}"\n')
        brew = cleanup.save_rule("Homebrew", "brew_cleanup", 30, 100, 0)
        uv = cleanup.save_rule("uv", "uv_cache", 30, 100, 0)
        cleanup.refresh_estimates(int(time.time()))
        self.assertEqual(cleanup.get_rule(brew["id"])["estimate_bytes"], int(1.5 * GiB))
        self.assertIsNone(cleanup.get_rule(uv["id"])["estimate_bytes"])  # no dry run: unknown
        self.assertEqual(log.read_text().split("\n")[:-1], ["cleanup --dry-run --prune=30"])

    def test_dry_run_results(self):
        rule = cleanup.save_rule("Homebrew", "brew_cleanup", 7, 100, 0)
        for body, expected in (
            ('echo "==> This operation would free approximately 512.3MB of disk space."', int(512.3 * MiB)),
            ('echo "==> This operation would free approximately 40KB of disk space."', 40 * 1024),
            ("true", 0),  # nothing to clean
            ("exit 1", None),
        ):
            self.tool(".local/bin/brew", body + "\n")
            with self.subTest(body=body):
                self.assertEqual(cleanup.dry_run_bytes(cleanup.get_rule(rule["id"])), expected)
        self.tool(".local/bin/brew", "sleep 5\n")
        with patch.object(cleanup, "DRY_RUN_TIMEOUT", 0.2):
            started = time.monotonic()
            self.assertIsNone(cleanup.dry_run_bytes(cleanup.get_rule(rule["id"])))
            self.assertLess(time.monotonic() - started, 4)

    def test_on_ac_rules_wait_on_battery_and_a_pass_is_time_boxed(self):
        self.make(".npm/_logs/a.log")
        mains = cleanup.save_rule("Old npm logs", "npm_logs", 30, 100, 0, on_ac=True)
        plain = cleanup.save_rule("pip", "pip_wheels", 30, 100, 0)
        with patch.object(cleanup, "on_ac_power", return_value=False):
            cleanup.refresh_estimates(int(time.time()))
        self.assertEqual(cleanup.get_rule(mains["id"])["estimate_at"], 0)
        self.assertGreater(cleanup.get_rule(plain["id"])["estimate_at"], 0)
        with patch.object(cleanup, "on_ac_power", return_value=True):
            cleanup.refresh_estimates(int(time.time()))
        self.assertGreater(cleanup.get_rule(mains["id"])["estimate_bytes"], 0)
        with storage.db() as conn:
            conn.execute("UPDATE rule SET estimate_at=0")
        with patch.object(cleanup, "estimate") as worked:
            cleanup.refresh_estimates(int(time.time()), budget=0)
        worked.assert_not_called()

    def test_older_databases_gain_the_estimate_columns(self):
        with storage.db() as conn:
            conn.execute("ALTER TABLE rule DROP COLUMN estimate_bytes")
            conn.execute("ALTER TABLE rule DROP COLUMN estimate_at")
        storage.initialize()
        rule = cleanup.save_rule("Old npm logs", "npm_logs", 30, 100, 0)
        self.assertEqual((rule["estimate_bytes"], rule["estimate_at"]), (None, 0))


if __name__ == "__main__":
    unittest.main()
