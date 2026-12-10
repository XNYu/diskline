import contextlib
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import cleanup
import explain
import space
import storage
import worktrees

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


class WorktreeTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        for mod in (storage, cleanup):
            self.stack.enter_context(patch.object(mod, "HOME", self.home))
            self.stack.enter_context(patch.object(mod, "STATE", self.root / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(self.root)))
        self.stack.enter_context(patch.object(explain, "lsof_files", return_value={}))
        storage.initialize()
        worktrees._previews.clear()
        self.main = self.home / "project"
        self.main.mkdir()
        self.git(self.main, "init", "-q", "-b", "main")
        (self.main / "file").write_text("one\n")
        self.git(self.main, "add", "file")
        self.git(self.main, "commit", "-qm", "initial")
        self.side = self.home / "elsewhere" / "side"
        self.git(self.main, "worktree", "add", "-qb", "side", str(self.side))
        (self.main / "node_modules").mkdir()
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO node(path,kind,bytes,mtime,updated) VALUES(?,?,?,?,?)",
                (space.from_disk(str(self.main / "node_modules")), "d", 99999, 1, 2),
            )
        self.stack.enter_context(patch.object(storage, "agent_removal", return_value=True))

    def git(self, root, *args):
        return subprocess.run(
            ["/usr/bin/git", "-C", str(root), *args],
            env=GIT_ENV, check=True, capture_output=True,
        ).stdout.decode().strip()

    def commit(self, root, contents):
        (root / "file").write_text(contents)
        self.git(root, "add", "file")
        self.git(root, "commit", "-qm", contents.strip())
        return self.git(root, "rev-parse", "HEAD")

    def preview(self):
        return worktrees.preview(str(self.side), "main", "Task complete; owner confirmed")

    def test_discovers_small_roots_from_recorded_descendants_and_deduplicates(self):
        result = worktrees.inventory()
        self.assertFalse(result["incomplete"], result)
        self.assertEqual(result["total"], 2)
        self.assertEqual({w["path"] for w in result["worktrees"]},
                         {"~/project", "~/elsewhere/side"})
        page = worktrees.inventory(str(self.main), limit=1)
        self.assertEqual(page["next_offset"], 1)
        self.assertEqual(worktrees.inventory(str(self.main), limit=1, offset=1)["next_offset"], None)
        with storage.db() as conn:
            conn.execute("UPDATE node SET updated=9999")
        self.assertEqual(
            [w["fingerprint"] for w in result["worktrees"]],
            [w["fingerprint"] for w in worktrees.inventory()["worktrees"]],
        )

    def test_unrecorded_repositories_are_not_claimed_as_discovered(self):
        with storage.db() as conn:
            conn.execute("DELETE FROM node")
        result = worktrees.inventory()
        self.assertEqual(result["total"], 0)
        self.assertIn("unrecorded", result["note"])
        self.assertEqual(worktrees.inventory(str(self.main))["total"], 2)

    def test_inspection_reports_ancestry_but_not_task_completion(self):
        result = worktrees.inspect(str(self.side), "main")
        self.assertEqual(result["target"]["state"], "ancestor")
        self.assertEqual(result["blockers"], [])
        self.assertIn("task/conversation", result["note"])
        self.assertIn("Main worktree", worktrees.inspect(str(self.main), "main")["blockers"])
        self.assertIsNone(worktrees.preview(str(self.main), "main", "done")["token"])

    def test_cherry_pick_is_reported_as_patch_equivalence_not_ancestry(self):
        commit = self.commit(self.side, "two\n")
        # Create a different parent so the cherry-picked commit has a new ID.
        (self.main / "other").write_text("independent")
        self.git(self.main, "add", "other")
        self.git(self.main, "commit", "-qm", "independent")
        self.git(self.main, "cherry-pick", commit)
        result = worktrees.inspect(str(self.side), "main")
        self.assertEqual(result["target"]["state"], "not_ancestor")
        self.assertEqual(result["target"]["equivalent_patches"], 1)
        self.assertEqual(result["target"]["unmatched_patches"], 0)
        self.assertIn("alone does not prove", result["target"]["note"])

    def test_revert_does_not_make_ancestry_proof_of_current_behavior(self):
        commit = self.commit(self.side, "two\n")
        self.git(self.main, "merge", "--ff-only", "side")
        self.git(self.main, "revert", "--no-edit", commit)
        result = worktrees.inspect(str(self.side), "main")
        self.assertEqual(result["target"]["state"], "ancestor")
        self.assertIn("Facts only", result["note"])

    def test_modified_untracked_and_ignored_files_block_removal(self):
        for name in ("file", "new-file"):
            (self.side / name).write_text("new\n")
            self.assertIsNone(self.preview()["token"])
            if name == "file":
                self.git(self.side, "restore", "file")
            else:
                (self.side / name).unlink()
        (self.main / ".git/info/exclude").write_text("ignored/\n")
        (self.side / "ignored").mkdir()
        (self.side / "ignored/data").write_text("do not lose")
        result = self.preview()
        self.assertIsNone(result["token"])
        self.assertIn("Ignored files need to be handled first", result["blockers"])

    def test_locks_git_operations_and_detached_head_are_kept(self):
        self.git(self.main, "worktree", "lock", str(self.side))
        self.assertIsNone(self.preview()["token"])
        self.git(self.main, "worktree", "unlock", str(self.side))
        gitdir = Path(self.git(self.side, "rev-parse", "--absolute-git-dir"))
        (gitdir / "index.lock").touch()
        self.assertIsNone(self.preview()["token"])
        (gitdir / "index.lock").unlink()
        self.git(self.side, "checkout", "--detach")
        self.assertIsNone(self.preview()["token"])

    def test_submodules_even_when_clean_are_kept(self):
        (self.side / ".gitmodules").write_text("")
        self.git(self.side, "add", ".gitmodules")
        self.git(self.side, "commit", "-qm", "submodule marker")
        self.assertIsNone(self.preview()["token"])

    def test_process_cwd_and_unknown_process_state_block_removal(self):
        with patch.object(explain, "lsof_files", return_value=None):
            self.assertIsNone(self.preview()["token"])
        held = {99999: {"name": "worker", "ppid": 1,
                        "names": {space.from_disk(str(self.side))}}}
        with patch.object(explain, "lsof_files", return_value=held):
            result = self.preview()
            self.assertIsNone(result["token"])
            self.assertEqual(result["open_files"]["total"], 1)

    def test_symlinks_protected_paths_and_external_history_are_refused(self):
        link = self.home / "alias"
        link.symlink_to(self.side, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            worktrees.inspect(str(link), "main")
        locked = {space.from_disk(str(self.side)): "Private"}
        with patch.object(explain, "locked_folders", return_value=locked):
            with self.assertRaises(ValueError):
                worktrees.inspect(str(self.side), "main")
            self.assertTrue(worktrees.inventory(str(self.main))["incomplete"])
        with patch.object(explain, "locked_folders", return_value={
            space.from_disk(str(self.main / ".git")): "Private history"
        }):
            with self.assertRaises(ValueError):
                worktrees.inspect(str(self.side), "main")

    def test_repository_config_cannot_execute_a_hook_or_fsmonitor(self):
        hook = self.home / "hook"
        witness = self.home / "executed"
        hook.write_text("#!/bin/sh\ntouch " + str(witness) + "\n")
        hook.chmod(0o700)
        self.git(self.main, "config", "core.fsmonitor", str(hook))
        self.git(self.main, "config", "core.hooksPath", str(self.home))
        result = worktrees.inspect(str(self.side), "main")
        self.assertEqual(result["blockers"], [])
        self.assertFalse(witness.exists())

    def test_remove_does_not_execute_repository_content_filters(self):
        (self.side / ".gitattributes").write_text("file filter=planted\n")
        self.git(self.side, "add", ".gitattributes")
        self.git(self.side, "commit", "-qm", "attributes")
        hook = self.home / "clean-filter"
        witness = self.home / "executed-filter"
        hook.write_text("#!/bin/sh\ntouch " + str(witness) + "\ncat\n")
        hook.chmod(0o700)
        self.git(self.main, "config", "filter.planted.clean", str(hook))
        os.utime(self.side / "file", ns=(time.time_ns(), time.time_ns()))
        token = self.preview()["token"]
        self.assertIsNotNone(token)
        self.assertFalse(witness.exists())
        result = worktrees.remove(token)
        self.assertEqual(result["status"], "removed", result)
        self.assertFalse(witness.exists())

    def test_index_flags_cannot_hide_local_modifications(self):
        for flag in ("assume-unchanged", "skip-worktree"):
            self.git(self.side, "update-index", "--" + flag, "file")
            (self.side / "file").write_text("LOCAL ONLY\n")
            result = self.preview()
            self.assertIsNone(result["token"])
            self.assertIn("Index has assume-unchanged or skip-worktree entries", result["blockers"])
            self.git(self.side, "update-index", "--no-" + flag, "file")
            self.git(self.side, "restore", "file")

    def test_submodule_filters_are_not_run_during_inspection(self):
        self.git(self.side, "-c", "protocol.file.allow=always", "submodule",
                 "add", "-q", str(self.main), "sub")
        sub = self.side / "sub"
        (sub / ".gitattributes").write_text("file filter=planted\n")
        self.git(sub, "add", ".gitattributes")
        self.git(sub, "commit", "-qm", "attribute")
        hook = self.home / "sub-filter"
        witness = self.home / "sub-filter-executed"
        hook.write_text("#!/bin/sh\ntouch " + str(witness) + "\ncat\n")
        hook.chmod(0o700)
        self.git(sub, "config", "filter.planted.clean", str(hook))
        os.utime(sub / "file", ns=(time.time_ns(), time.time_ns()))
        result = self.preview()
        self.assertIsNone(result["token"])
        self.assertFalse(witness.exists())

    def test_late_ignored_file_is_retained_and_worktree_restored(self):
        (self.main / ".git/info/exclude").write_text("late-output\n")
        token = self.preview()["token"]
        original = worktrees.mutation

        def write_after_move(repo, args, overrides):
            original(repo, args, overrides)
            if args[:2] == ["worktree", "move"] and args[-2] == str(self.side):
                (Path(args[-1]) / "late-output").write_text("keep this")

        with patch.object(worktrees, "mutation", side_effect=write_after_move):
            result = worktrees.remove(token)
        self.assertEqual(result["status"], "skipped", result)
        self.assertEqual((self.side / "late-output").read_text(), "keep this")
        self.assertEqual(self.git(self.side, "branch", "--show-current"), "side")

    def test_new_original_path_is_never_deleted(self):
        token = self.preview()["token"]
        original = worktrees.mutation

        def recreate_after_move(repo, args, overrides):
            original(repo, args, overrides)
            if args[:2] == ["worktree", "move"] and args[-2] == str(self.side):
                self.side.mkdir()
                (self.side / "new-work").write_text("new work")

        with patch.object(worktrees, "mutation", side_effect=recreate_after_move):
            result = worktrees.remove(token)
        self.assertEqual(result["status"], "removed", result)
        self.assertEqual((self.side / "new-work").read_text(), "new work")

    def test_failed_remove_retains_or_restores_directory_and_reports_failure(self):
        token = self.preview()["token"]
        original = worktrees.mutation

        def fail_removal(repo, args, overrides):
            if args[:2] == ["worktree", "remove"]:
                raise ValueError("simulated timeout")
            return original(repo, args, overrides)

        with patch.object(worktrees, "mutation", side_effect=fail_removal):
            result = worktrees.remove(token)
        self.assertEqual(result["status"], "failed", result)
        self.assertTrue((self.side / "file").exists())

    def test_failed_restore_reports_retained_path(self):
        (self.main / ".git/info/exclude").write_text("late-output\n")
        token = self.preview()["token"]
        original = worktrees.mutation

        def occupy_original(repo, args, overrides):
            original(repo, args, overrides)
            if args[:2] == ["worktree", "move"] and args[-2] == str(self.side):
                (Path(args[-1]) / "late-output").write_text("retained")
                self.side.mkdir()

        with patch.object(worktrees, "mutation", side_effect=occupy_original):
            result = worktrees.remove(token)
        self.assertEqual(result["status"], "skipped", result)
        retained = self.home / result["retained_path"][2:]
        self.assertEqual((retained / "late-output").read_text(), "retained")

    def test_rechecks_new_commit_target_changes_and_ignored_files(self):
        for change in ("commit", "target", "ignored"):
            with self.subTest(change=change):
                token = self.preview()["token"]
                self.assertIsNotNone(token)
                if change == "commit":
                    self.commit(self.side, "new\n")
                elif change == "target":
                    self.commit(self.main, "target\n")
                else:
                    (self.main / ".git/info/exclude").write_text("temp\n")
                    (self.side / "temp").write_text("keep")
                result = worktrees.remove(token)
                self.assertEqual(result["status"], "skipped")
                self.assertTrue(self.side.exists())
                if change == "ignored":
                    (self.side / "temp").unlink()

    def test_removal_preserves_branch_history_and_cannot_replay(self):
        before = self.git(self.main, "rev-parse", "refs/heads/side")
        token = self.preview()["token"]
        self.assertIsNotNone(token)
        result = worktrees.remove(token)
        self.assertEqual(result["status"], "removed", result)
        self.assertFalse(self.side.exists())
        self.assertEqual(self.git(self.main, "rev-parse", "refs/heads/side"), before)
        with self.assertRaises(ValueError):
            worktrees.remove(token)
        with storage.db() as conn:
            row = conn.execute("SELECT status,reason FROM audit ORDER BY id DESC").fetchone()
        self.assertEqual(row["status"], "removed")
        self.assertIn("Worktree:", row["reason"])

    def test_permission_revocation_and_expired_token_do_not_remove(self):
        token = self.preview()["token"]
        with patch.object(storage, "agent_removal", return_value=False):
            with self.assertRaises(ValueError):
                worktrees.remove(token)
        with patch.object(worktrees.time, "monotonic", return_value=time.monotonic()+1000):
            with self.assertRaises(ValueError):
                worktrees.remove(token)
        self.assertTrue(self.side.exists())

    def test_new_files_and_replaced_directory_invalidate_preview(self):
        token = self.preview()["token"]
        (self.side / "new").touch()
        self.assertEqual(worktrees.remove(token)["status"], "skipped")
        (self.side / "new").unlink()
        token = self.preview()["token"]
        moved = self.side.with_name("moved")
        self.side.rename(moved)
        self.side.symlink_to(moved, target_is_directory=True)
        self.assertEqual(worktrees.remove(token)["status"], "skipped")
        self.assertTrue(moved.exists())

    def test_invalid_inputs_and_discovery_limits_are_explicit(self):
        for target in ("--all", "main~1", "main^{commit}", "../main"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                worktrees.inspect(str(self.side), target)
        with self.assertRaises(ValueError):
            worktrees.inventory(limit=0)
        with self.assertRaises(ValueError):
            worktrees.preview(str(self.side), "main", "")
        with patch.object(worktrees, "DISCOVERY_FOLDERS", 1):
            self.assertTrue(worktrees.inventory()["incomplete"])
        with patch.object(explain, "git", return_value=None):
            with self.assertRaises(ValueError):
                worktrees.inspect(str(self.side), "main")

    def test_git_pointer_size_and_symlink_are_refused(self):
        (self.side / ".git").write_text("gitdir: " + "x" * 4096)
        with self.assertRaises(ValueError):
            worktrees.inspect(str(self.side), "main")
        (self.side / ".git").unlink()
        (self.side / ".git").symlink_to(self.main / ".git")
        with self.assertRaises(ValueError):
            worktrees.inspect(str(self.side), "main")


class WorktreeMcpTests(unittest.IsolatedAsyncioTestCase):
    async def test_stdio_tools_and_permission_boundary(self):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        import sys

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "home").mkdir()
            params = StdioServerParameters(
                command=sys.executable,
                args=[str(Path(__file__).resolve().parents[1] / "main.py"), "mcp"],
                env={**os.environ, "HOME": str(root / "home"),
                     "DISKLINE_STATE": str(root / "state")},
            )
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = {t.name: t for t in (await session.list_tools()).tools}
                    for name in ("list_worktrees", "inspect_worktree", "preview_worktree_cleanup"):
                        self.assertTrue(tools[name].annotations.readOnlyHint)
                    self.assertTrue(tools["remove_worktree"].annotations.destructiveHint)
                    result = await session.call_tool("list_worktrees", {})
                    self.assertFalse(result.isError, result)
                    result = await session.call_tool("remove_worktree", {"token": "no-consent"})
                    self.assertTrue(result.isError)


if __name__ == "__main__":
    unittest.main()
