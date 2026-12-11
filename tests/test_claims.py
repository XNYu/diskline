import asyncio
import contextlib
import http.client
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import agent
import claims
import cleanup
import dashboard
import explain
import labels
import space
import storage
import trash

DAY = 86400
MAC = sys.platform == "darwin"
MAC_ONLY = unittest.skipUnless(MAC, "macOS folder layout and birth times")
REAL_OPEN_FILES = explain.open_files
REAL_OWNER = claims.owner
NO_FILES = {"checked": True, "processes": [], "total": 0}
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
# An agent process that has exited: no process has this pid (above Linux's
# largest pid_max and macOS's).
GONE = {"pid": 4_194_999, "start": 1, "process": None, "cwd": "/work/project"}


def stop(pid):
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)


def detached(code, *args):
    """A python process that is not this test's child (Diskline's own helpers
    never count as holding files), started with code; returns its pid once it
    printed ready."""
    shell = subprocess.Popen(
        [
            "/bin/sh",
            "-c",
            '"$0" -c "$@" </dev/null & echo $!',
            sys.executable,
            code,
            *args,
        ],
        stdout=subprocess.PIPE,
    )
    lines = {shell.stdout.readline().strip(), shell.stdout.readline().strip()}
    shell.stdout.close()
    shell.wait()
    assert b"ready" in lines, lines
    return int(next(line for line in lines if line.isdigit()))


class ClaimTests(unittest.TestCase):
    """Path claims in a temporary home folder and database."""

    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.tmp = tmp
        self.home = tmp / "home"
        (self.home / ".cache/tool").mkdir(parents=True)
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "HOME", self.home))
            self.stack.enter_context(patch.object(module, "STATE", tmp / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(tmp)))
        # lsof takes seconds; the tests that need it use the real one.
        self.stack.enter_context(
            patch.object(
                explain,
                "open_files",
                side_effect=lambda paths, b: dict.fromkeys(paths, NO_FILES),
            )
        )
        self.stack.enter_context(patch.dict(claims._cache, clear=True))
        storage.initialize()
        self.holder = dict(GONE)
        self.stack.enter_context(
            patch.object(claims, "owner", side_effect=lambda: dict(self.holder))
        )

    def folder(self, rel, files=(("a.bin", 64 * 1024),)):
        path = self.home / rel
        path.mkdir(parents=True, exist_ok=True)
        for name, size in files:
            (path / name).write_bytes(os.urandom(size))
        return path

    def claimed(self, rel, purpose="scratch", ttl=24, files=(("a.bin", 64 * 1024),)):
        """Claim a folder claim_path creates, then put files in it."""
        made = claims.claim(f"~/{rel}", purpose, ttl)
        self.assertTrue(made["fingerprints"]["claim"]["made"])
        return made, self.folder(rel, files)

    def live_holder(self):
        pid = detached("import time; print('ready', flush=True); time.sleep(120)")
        self.addCleanup(stop, pid)
        start, name = claims.process(pid)
        return {"pid": pid, "start": start, "process": name, "cwd": "/work"}

    def wait_gone(self, holder):
        stop(holder["pid"])
        for _ in range(50):
            if not claims.alive(holder["pid"], holder["start"]):
                return
            time.sleep(0.1)

    def at(self, ts):
        return patch.object(claims, "clock", return_value=ts)

    def git(self, repo, *args):
        return subprocess.run(
            ["/usr/bin/git", "-C", repo, *args],
            env=GIT_ENV,
            capture_output=True,
            check=True,
        ).stdout

    def fake_trash(self):
        bin_ = self.tmp / "trash-bin"
        bin_.mkdir(exist_ok=True)
        if not storage.LINUX:
            fake = self.tmp / "trash"
            fake.write_text(f'#!/bin/sh\nshift\nexec /bin/mv "$1" "{bin_}/"\n')
            fake.chmod(0o755)
            self.stack.enter_context(patch.object(trash, "TRASH", str(fake)))

    # ---- validation ------------------------------------------------------------
    def test_refuses_what_the_trash_or_labels_refuse(self):
        self.folder(".cache/tool/run")
        self.folder("Library/Caches/app", ())
        (self.home / "file.txt").write_text("x")
        os.symlink(self.home / ".cache/tool/run", self.home / "link")
        cases = {
            "~": "home folder",
            "~/.cache": "broad folder",
            "~/Library": "Standard system or home folder",
            "~/Library/Caches": "Library and its top-level folders",
            "~/.ssh/keys": "Credentials folder",
            str(self.tmp / "elsewhere"): "home folder",
            "~/file.txt": "Claim a folder, not a file",
            "~/link": "symbolic link",
            "~/missing/deeper": "parent folder does not exist",
        }
        if MAC:
            self.folder("Documents/scratch")
            cases["~/Documents/scratch"] = "consent-protected"
            cases["~/Library/Containers/x"] = "consent-protected"
        for path, why in cases.items():
            with self.subTest(path=path), self.assertRaises(ValueError) as raised:
                claims.claim(path, "scratch")
            self.assertIn(why.casefold(), str(raised.exception).casefold())
        self.assertFalse((self.home / "missing").exists())
        for purpose in ("", "   ", "bad\x07bell", "x" * 201, None):
            with self.subTest(purpose=purpose), self.assertRaises(ValueError):
                claims.claim("~/.cache/tool/new", purpose)
        for ttl in (0, 0.01, 721, True, "24", None):
            with self.subTest(ttl=ttl), self.assertRaises(ValueError):
                claims.claim("~/.cache/tool/new", "scratch", ttl)
        self.assertFalse((self.home / ".cache/tool/new").exists())
        made = claims.claim("~/Library/Caches/app/run", "scratch")
        self.assertTrue((self.home / "Library/Caches/app/run").is_dir())
        self.assertTrue(made["fingerprints"]["claim"]["made"])
        self.assertEqual(claims.listing()["summary"]["open"], 1)

    def test_one_open_claim_per_folder_tree(self):
        first, run = self.claimed(".cache/tool/run")
        (run / "inner").mkdir()
        for path in ("~/.cache/tool/run", "~/.cache/tool/run/inner", "~/.cache/tool"):
            with self.subTest(path=path), self.assertRaises(ValueError) as raised:
                claims.claim(path, "again")
            self.assertIn(first["id"], str(raised.exception))
        claims.claim("~/.cache/tool/other", "sibling")
        claims.release(first["id"], first["token"], "keep")
        # Closed claims free the tree; the empty folder inside was made just now.
        claims.claim("~/.cache/tool/run/inner", "after the keep")

    @MAC_ONLY  # utime moves the birth time back on APFS
    def test_existing_folders_must_be_new_and_almost_empty(self):
        old = self.folder(".cache/tool/old")
        then = time.time() - 9.5 * DAY
        os.utime(old, (then, then))
        with self.assertRaises(ValueError) as raised:
            claims.claim("~/.cache/tool/old", "scratch")
        self.assertIn("made 9 days ago", str(raised.exception))
        self.assertIn("claim it first", str(raised.exception))
        # Made before the agent started: not made for this task.
        self.folder(".cache/tool/before")
        self.holder = dict(GONE, start=int((time.time() + 60) * 1_000_000))
        with self.assertRaises(ValueError) as raised:
            claims.claim("~/.cache/tool/before", "scratch")
        self.assertIn("made before your agent started", str(raised.exception))
        # No start time: cannot be told apart.
        self.holder = dict(GONE, start=None)
        with self.assertRaises(ValueError) as raised:
            claims.claim("~/.cache/tool/before", "scratch")
        self.assertIn("cannot be told apart", str(raised.exception))
        self.holder = dict(GONE)
        self.folder(".cache/tool/full", [(f"f{i}", 1) for i in range(65)])
        with self.assertRaises(ValueError) as raised:
            claims.claim("~/.cache/tool/full", "scratch")
        self.assertIn("more than 64 entries", str(raised.exception))
        self.folder(".cache/tool/big", (("a.bin", 5 * 2**20),))
        with self.assertRaises(ValueError):
            claims.claim("~/.cache/tool/big", "scratch")
        self.folder(".cache/tool/fresh")  # new and almost empty
        made = claims.claim("~/.cache/tool/fresh", "scratch")
        self.assertFalse(made["fingerprints"]["claim"]["made"])
        self.assertTrue((self.home / ".cache/tool/fresh/a.bin").exists())

    def test_linux_rule_an_existing_folder_must_be_empty(self):
        full = self.folder(".cache/tool/full")
        empty = self.folder(".cache/tool/empty", ())
        for path, want in ((full, "is not empty"), (empty, None)):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                why = claims.unfit(fd, os.fstat(fd), GONE, time.time(), True)
            finally:
                os.close(fd)
            if want:
                self.assertIn(want, why)
            else:
                self.assertIsNone(why)

    @MAC_ONLY
    def test_path_must_match_the_name_on_disk(self):
        self.folder(".cache/tool/Run")
        with self.assertRaises(ValueError) as raised:
            claims.claim("~/.cache/tool/run", "scratch")
        self.assertIn("name on disk", str(raised.exception))

    # ---- the lease -------------------------------------------------------------
    def test_claim_records_holder_fingerprint_and_label(self):
        self.holder = {
            "pid": 4242,
            "start": 99,
            "process": "node",
            "cwd": "/work/project",
        }
        made = claims.claim(
            "~/.cache/tool/run",
            "pytest scratch for PR 123",
            12,
            client="claude-code 2.1",
        )
        self.assertRegex(made["id"], r"^c-[0-9a-f]{10}$")
        self.assertEqual(made["path"], "~/.cache/tool/run")
        self.assertEqual(made["state"], "active")
        self.assertEqual(made["ttl_hours"], 12)
        self.assertEqual(made["expires"] - made["created"], 12 * 3600)
        self.assertEqual(
            {k: made["holder"][k] for k in ("client", "pid", "process", "cwd")},
            {
                "client": "claude-code 2.1",
                "pid": 4242,
                "process": "node",
                "cwd": "/work/project",
            },
        )
        self.assertEqual(made["others"], [])
        fp = made["fingerprints"]["claim"]
        self.assertTrue(fp["complete"] and fp["made"])
        mode = (self.home / ".cache/tool/run").stat().st_mode
        self.assertEqual(mode & 0o777, 0o700)  # the owner's only
        self.assertGreater(fp["newest"], time.time() - 60)
        self.assertEqual(
            made["git_at_claim"],
            {"repos": 0, "work": [], "complete": True, "enclosing": None},
        )
        self.assertIsNone(made["reclaim"])
        self.folder(".cache/tool/run", (("a.bin", 300 * 1024), ("b.bin", 100 * 1024)))
        renewed = claims.renew(made["id"], made["token"], 12)
        self.assertGreaterEqual(renewed["fingerprints"]["renew"]["bytes"], 400 * 1024)
        # The agent label, through labels.py, on a folder too small to record.
        self.assertEqual(made["label"]["category"], "agent-work")
        listed = labels.listing(source="agent")
        self.assertEqual(
            [(i["label"], i["category"]) for i in listed],
            [("pytest scratch for PR 123", "agent-work")],
        )
        self.assertIn(made["id"], listed[0]["note"])
        self.assertEqual(cleanup.history()[0]["status"], "labelled")
        self.assertEqual(cleanup.history()[0]["rule_id"], "agent")

    def test_expiring_expired_and_renewed_by_another_agent(self):
        now = int(time.time())
        with self.at(now):
            made = claims.claim("~/.cache/tool/run", "scratch", 10)
        with self.at(now + 8 * 3600):
            self.assertEqual(claims.listing()["claims"][0]["state"], "active")
        with self.at(now + 9 * 3600 + 1800):
            self.assertEqual(claims.listing()["claims"][0]["state"], "expiring")
        with self.at(now + 10 * 3600):
            got = claims.listing()["claims"][0]
            self.assertEqual(got["state"], "expired")
            self.assertEqual(got["left_seconds"], 0)
            self.assertIsNotNone(got["reclaim"])
        self.holder = {"pid": 4_194_998, "start": 5, "process": "codex", "cwd": "/w"}
        with self.at(now + 11 * 3600):
            renewed = claims.renew(made["id"], made["token"], 720)
            again = claims.renew(made["id"], made["token"], 720)
        self.assertEqual(renewed["state"], "active")
        self.assertEqual(again["renewals"], 2)
        self.assertEqual(renewed["expires"], now + 11 * 3600 + 720 * 3600)
        # Renewing adds the agent; it never replaces the one that claimed.
        self.assertEqual(renewed["holder"]["pid"], GONE["pid"])
        self.assertEqual(
            [(o["pid"], o["process"], o["as"]) for o in again["others"]],
            [(4_194_998, "codex", "renew")],
        )
        self.assertIsNotNone(renewed["fingerprints"]["renew"])
        self.assertIsNone(renewed["reclaim"])
        with self.assertRaises(ValueError):
            claims.renew(made["id"], made["token"], 721)
        with self.assertRaises(ValueError):
            claims.renew("c-nope", made["token"])

    def test_keep_closes_the_claim_and_the_folder_stays(self):
        made, folder = self.claimed(".cache/tool/results", "benchmark results")
        kept = claims.release(made["id"], made["token"], "keep")
        self.assertEqual(kept["state"], "kept")
        self.assertEqual(kept["outcome"], "keep")
        self.assertIsNotNone(kept["closed"])
        self.assertIsNone(kept["reclaim"])
        self.assertTrue(folder.is_dir())
        self.assertIn("Kept", kept["label"]["note"])
        self.assertIn("Kept", labels.listing(source="agent")[0]["note"])
        with self.assertRaises(ValueError):
            claims.renew(made["id"], made["token"])
        with self.assertRaises(ValueError):
            claims.release(made["id"], made["token"], "done")
        self.assertEqual(
            [c["id"] for c in claims.listing("kept")["claims"]], [made["id"]]
        )
        self.assertEqual(claims.listing("open")["claims"], [])
        with self.assertRaises(ValueError):
            claims.release(made["id"], made["token"], "maybe")

    def test_reclaimable_once_every_holder_is_gone(self):
        claimer = self.live_holder()
        self.holder = claimer
        made, _ = self.claimed(".cache/tool/run", files=(("a.bin", 256 * 1024),))
        # An agent it gave the token releases it: the one that claimed still holds it.
        self.holder = dict(GONE)
        released = claims.release(made["id"], made["token"], "done")
        self.assertEqual(released["state"], "released")
        self.assertEqual(released["holder"]["pid"], claimer["pid"])
        self.assertTrue(released["holder"]["running"])
        self.assertEqual(released["released_by"]["pid"], GONE["pid"])
        self.assertTrue(released["others"][0]["released"])
        self.assertFalse(released["reclaim"]["ready"])
        self.assertIn("still runs", released["reclaim"]["blockers"][0])
        self.assertEqual(claims.listing("blocked")["summary"]["blocked"], 1)
        self.wait_gone(claimer)
        listed = claims.listing()
        got = listed["claims"][0]
        self.assertFalse(got["holder"]["running"])
        self.assertEqual(got["reclaim"]["blockers"], [])
        self.assertTrue(got["reclaim"]["ready"])
        self.assertLessEqual(abs(got["reclaim"]["since"] - released["released"]), 1)
        self.assertEqual(listed["summary"]["reclaimable"], 1)
        self.assertGreaterEqual(listed["summary"]["reclaimable_bytes"], 256 * 1024)
        self.assertEqual(
            [c["id"] for c in claims.listing("reclaimable")["claims"]], [made["id"]]
        )
        # The agent that claimed releasing it as done need not exit first.
        self.holder = self.live_holder()
        own, _ = self.claimed(".cache/tool/own")
        got = claims.release(own["id"], own["token"], "done")
        self.assertTrue(got["holder"]["running"])
        self.assertTrue(got["holder"]["released"])
        self.assertTrue(got["reclaim"]["ready"], got["reclaim"])
        # An expired claim waits for every agent that renewed it.
        self.holder = dict(GONE)
        now = time.time()
        with self.at(now):
            expired, _ = self.claimed(".cache/tool/expired", ttl=0.05)
        renewer = self.live_holder()
        self.holder = renewer
        with self.at(now + 1):
            claims.renew(expired["id"], expired["token"], 0.05)
        with self.at(now + 400):
            got = claims.one(expired["id"])
        self.assertEqual(got["state"], "expired")
        self.assertFalse(got["holder"]["running"])
        self.assertTrue(got["others"][0]["running"])
        self.assertEqual(len(got["reclaim"]["blockers"]), 1, got["reclaim"])
        self.assertIn(f"pid {renewer['pid']}", got["reclaim"]["blockers"][0])
        self.wait_gone(renewer)
        with self.at(now + 400):
            self.assertTrue(claims.one(expired["id"])["reclaim"]["ready"])
        # An active claim is never reclaimable, whoever holds it.
        claims.claim("~/.cache/tool/busy", "still working")
        self.assertEqual(claims.listing("active")["claims"][0]["reclaim"], None)

    def test_only_the_token_renews_or_releases(self):
        host = self.live_holder()  # one MCP client process, several sessions
        self.holder = host
        made, folder = self.claimed(".cache/tool/run")
        self.assertRegex(made["token"], r"^[\w-]{32}$")
        # Another session of the same client, or another agent, has no token.
        near = made["token"][:-1] + ("B" if made["token"].endswith("A") else "A")
        for holder in (host, dict(GONE, pid=4_194_998)):
            self.holder = holder
            for token in (None, "", "x" * 101, near, 7):
                for call in (claims.release, claims.renew):
                    with (
                        self.subTest(token=token),
                        self.assertRaises(ValueError) as raised,
                    ):
                        call(made["id"], token)
                    self.assertIn("Wrong token", str(raised.exception))
        got = claims.one(made["id"])
        self.assertEqual(
            (got["state"], got["renewals"], got["others"]), ("active", 0, [])
        )
        self.assertIsNone(got["reclaim"])
        with self.assertRaises(Exception) as raised:  # the MCP tools need it too
            self.call("release_claim", claim_id=made["id"], outcome="done")
        self.assertIn("token", str(raised.exception))
        with self.assertRaises(Exception) as raised:
            self.call("release_claim", claim_id=made["id"], token="guess")
        self.assertIn("Wrong token", str(raised.exception))
        # The session that claimed still decides: keep works after all that.
        self.holder = host
        kept = claims.release(made["id"], made["token"], "keep")
        self.assertEqual(kept["state"], "kept")
        self.assertTrue(folder.is_dir())
        # Only the token's hash is stored, and nothing shows the token.
        self.assertNotIn("token", kept)
        self.assertNotIn("token", claims.listing()["claims"][0])
        with storage.db() as conn:
            row = dict(conn.execute("SELECT * FROM claim").fetchone())
        self.assertNotIn(made["token"], json.dumps(row))
        self.assertEqual(row["token_hash"], claims.digest(made["token"]))
        # A claim recorded before tokens cannot be renewed or released.
        other, _ = self.claimed(".cache/tool/old")
        with storage.db() as conn:
            conn.execute("UPDATE claim SET token_hash=NULL WHERE id=?", (other["id"],))
        for call in (claims.renew, claims.release):
            with self.assertRaises(ValueError) as raised:
                call(other["id"], other["token"])
            self.assertIn("made before claims had tokens", str(raised.exception))
            self.assertIn("ends at its expiry", str(raised.exception))
            self.assertNotIn("Wrong token", str(raised.exception))

    def test_a_recorded_claim_always_returns_its_token(self):
        locked = sqlite3.OperationalError("database is locked")
        with (
            patch.object(claims, "put_label", side_effect=locked),
            self.assertLogs("claims", "ERROR"),
        ):
            made = claims.claim("~/.cache/tool/run", "scratch")
        self.assertRegex(made["token"], r"^[\w-]{32}$")
        self.assertEqual(made["state"], "active")
        self.assertEqual(
            made["warnings"], ["The claim's label was not set: database is locked"]
        )
        self.assertEqual(claims.renew(made["id"], made["token"])["renewals"], 1)
        with (
            patch.object(claims, "one", side_effect=locked),
            self.assertLogs("claims", "ERROR"),
        ):
            bare = claims.claim("~/.cache/tool/other", "scratch")
        self.assertEqual(set(bare), {"id", "token", "warnings"})
        self.assertIn("could not be read back", bare["warnings"][0])
        self.assertEqual(
            claims.release(bare["id"], bare["token"], "keep")["state"], "kept"
        )

    def test_renew_and_release_walk_the_folder_once(self):
        made, _ = self.claimed(".cache/tool/run")
        real = claims.walk
        with patch.object(claims, "walk", side_effect=real) as walked:
            renewed = claims.renew(made["id"], made["token"])
            self.assertEqual(walked.call_count, 1)
            released = claims.release(made["id"], made["token"], "done")
            self.assertEqual(walked.call_count, 2)
        self.assertGreaterEqual(renewed["size"]["bytes"], 64 * 1024)
        self.assertEqual(
            released["size"]["bytes"], released["fingerprints"]["release"]["bytes"]
        )
        self.assertTrue(released["reclaim"]["ready"], released["reclaim"])
        # A listing walks it again, and sees what changed since.
        (self.home / ".cache/tool/run/late.txt").write_text("late")
        self.assertFalse(claims.listing()["claims"][0]["reclaim"]["ready"])

    def test_liveness_by_pid_and_start_time(self):
        pid = detached("import time; print('ready', flush=True); time.sleep(120)")
        self.addCleanup(stop, pid)
        start, name = claims.process(pid)
        self.assertIn("ython", name)
        self.assertTrue(claims.alive(pid, start))
        # The same pid with another start time: the pid was reused.
        self.assertFalse(claims.alive(pid, start - 1_000_000))
        self.assertIsNone(claims.alive(None, None))  # no pid: cannot tell
        stop(pid)
        for _ in range(50):
            if claims.process(pid) is None:
                break
            time.sleep(0.1)
        self.assertFalse(claims.alive(pid, start))  # dead
        with patch.object(claims, "process", side_effect=OSError(1, "denied")):
            self.assertIsNone(claims.alive(pid, start))  # cannot tell
        self.assertIsNone(claims.alive(os.getpid(), None))
        # The MCP server's parent (the MCP client) holds the claim.
        mine = REAL_OWNER()
        self.assertEqual(mine["pid"], os.getppid())
        self.assertTrue(claims.alive(mine["pid"], mine["start"]))

    def test_linux_holders_by_boot_id_and_start_ticks(self):
        stat = {"state": b"S", "ticks": b"12345"}
        boot = ["boot-a"]

        def proc_stat(pid):
            if pid == 404:
                raise FileNotFoundError(pid)
            return [stat["state"], *[b"0"] * 18, stat["ticks"], b"0"]

        def boot_id():
            if boot[0] is None:
                raise OSError(2, "No such file")
            return boot[0]

        fake = SimpleNamespace(proc_stat=proc_stat, process_name=lambda pid: "python3")
        with (
            patch.object(claims, "LINUX", True),
            patch.object(claims, "linux", fake, create=True),
            patch.object(claims, "boot_id", side_effect=boot_id),
        ):
            self.assertEqual(claims.process(7), ("boot-a:12345", "python3"))
            self.assertTrue(claims.alive(7, "boot-a:12345"))
            self.assertFalse(claims.alive(7, "boot-a:12346"))  # another process
            boot[0] = "boot-b"
            self.assertFalse(claims.alive(7, "boot-a:12345"))  # after a restart
            self.assertTrue(claims.alive(7, "boot-b:12345"))
            stat["state"] = b"Z"
            self.assertFalse(claims.alive(7, "boot-b:12345"))  # exited, not reaped
            self.assertFalse(claims.alive(404, "boot-b:1"))
            boot[0] = None
            self.assertIsNone(claims.alive(7, "boot-b:12345"))  # cannot tell

    def test_an_unknown_holder_blocks(self):
        for holder in (
            {"pid": os.getpid(), "start": None, "process": "python", "cwd": None},
            {"pid": None, "start": None, "process": None, "cwd": None},
        ):
            self.holder = holder
            made = claims.claim(f"~/.cache/tool/run{holder['pid']}", "scratch")
            released = claims.release(made["id"], made["token"], "done")
            self.assertIsNone(released["holder"]["running"])
            # Without a start time the releaser is not the same process as far
            # as can be told: the one that claimed is still checked.
            self.assertFalse(released["holder"]["released"])
            self.assertIn("Cannot tell", released["reclaim"]["blockers"][0])

    def test_a_change_after_release_blocks(self):
        made, folder = self.claimed(".cache/tool/run")
        while time.time() % 1 > 0.3:  # release early in a second
            time.sleep(0.02)
        released = claims.release(made["id"], made["token"], "done")
        self.assertTrue(released["reclaim"]["ready"], released["reclaim"])
        (folder / "late.log").write_text("written in the second of the release")
        with storage.db() as conn:
            at = conn.execute(
                "SELECT released FROM claim WHERE id=?", (made["id"],)
            ).fetchone()[0]
        self.assertIsInstance(at, float)
        self.assertEqual(int((folder / "late.log").stat().st_mtime), int(at))
        got = claims.listing()["claims"][0]
        self.assertFalse(got["reclaim"]["ready"])
        self.assertIn("Changed since the lease ended", got["reclaim"]["blockers"][0])
        self.assertGreater(got["size"]["bytes"], 0)

    def test_change_after_expiry_blocks_and_a_walk_limit_blocks(self):
        now = int(time.time())
        with self.at(now - 3600):
            made, _ = self.claimed(".cache/tool/run", ttl=0.05)
        got = claims.listing()["claims"][0]  # expired an hour ago, files are newer
        self.assertEqual(got["state"], "expired")
        self.assertIn("Changed since the lease ended", got["reclaim"]["blockers"][0])
        many, _ = self.claimed(
            ".cache/tool/many", files=[(f"f{i}", 1) for i in range(5)]
        )
        claims.release(many["id"], many["token"], "done")
        with patch.object(claims, "WALK_ENTRIES", 3):
            got = {c["id"]: c for c in claims.listing()["claims"]}[many["id"]]
        self.assertEqual(got["reclaim"]["blockers"], ["Too many files to check"])
        self.assertIsNone(got["size"]["bytes"])
        self.assertEqual(made["ttl_hours"], 0.05)

    def test_a_vanished_folder_closes_its_claim(self):
        made, folder = self.claimed(".cache/tool/run")
        shutil.rmtree(folder)
        got = claims.listing()["claims"][0]
        self.assertEqual(got["state"], "gone")
        self.assertIsNotNone(got["closed"])
        self.assertIn("The folder is gone", got["note"])
        self.assertEqual(labels.listing(source="agent"), [])  # the label went too
        for call in (
            lambda: claims.renew(made["id"], made["token"]),
            lambda: claims.release(made["id"], made["token"]),
        ):
            with self.assertRaises(ValueError) as raised:
                call()
            self.assertIn("closed (gone)", str(raised.exception))
        # The path is free again. Another folder under its name ends that claim too.
        again, folder = self.claimed(".cache/tool/run", "second run")
        other = self.folder(".cache/tool/other", ())
        shutil.rmtree(folder)
        other.rename(folder)
        got = claims.one(again["id"])
        self.assertEqual(got["state"], "gone")
        self.assertIn("Another folder has its name now", got["note"])
        self.assertEqual(claims.listing("gone")["total"], 2)

    @unittest.skipUnless(
        os.path.exists(explain.LSOF) or sys.platform == "linux", "needs lsof"
    )
    def test_open_file_blocks_reclaim(self):
        made, folder = self.claimed(".cache/tool/run")
        claims.release(made["id"], made["token"], "done")
        code = "import sys,time; f=open(sys.argv[1]); print('ready', flush=True); time.sleep(60)"
        pid = detached(code, str(folder / "a.bin"))
        self.addCleanup(stop, pid)
        with patch.object(explain, "open_files", REAL_OPEN_FILES):
            got = claims.listing()["claims"][0]
            self.assertFalse(got["reclaim"]["ready"])
            self.assertTrue(
                any(b.startswith("Open in ") for b in got["reclaim"]["blockers"]), got
            )
            stop(pid)
            time.sleep(0.3)
            self.assertTrue(claims.listing()["claims"][0]["reclaim"]["ready"])
        # Open files that cannot be checked block too.
        unknown = {"checked": False, "reason": "lsof did not answer"}
        with patch.object(
            explain, "open_files", side_effect=lambda p, b: dict.fromkeys(p, unknown)
        ):
            got = claims.listing()["claims"][0]
        self.assertEqual(
            got["reclaim"]["blockers"], ["Open files unknown: lsof did not answer"]
        )

    # ---- git -------------------------------------------------------------------
    def test_git_work_inside_blocks_reclaim(self):
        made, clone = self.claimed(".cache/tool/clone", "a local commit", files=())
        self.git(clone, "init", "-q", "-b", "main")
        (clone / "a.txt").write_text("one\n")
        self.git(clone, "add", "a.txt")
        self.git(clone, "commit", "-q", "-m", "one")
        got = claims.release(made["id"], made["token"], "done")
        self.assertFalse(got["reclaim"]["ready"])
        self.assertIn(
            "Git ~/.cache/tool/clone: 1 commit and no remote",
            got["reclaim"]["blockers"],
        )
        if MAC:  # an existing folder with a repository in it (Linux: must be empty)
            with patch.object(claims, "NEAR_EMPTY_ENTRIES", 10_000):
                shutil.copytree(clone, self.home / ".cache/tool/copy")
                copy = claims.claim("~/.cache/tool/copy", "copied clone")
            self.assertEqual(copy["git_at_claim"]["repos"], 1)
            self.assertEqual(copy["git_at_claim"]["work"], ["~/.cache/tool/copy"])
            got = claims.release(copy["id"], copy["token"], "done")
            self.assertIn("git work when claimed", got["reclaim"]["blockers"][0])

    def test_repositories_deep_inside_are_found(self):
        made, venv = self.claimed(".cache/tool/venvy", files=())
        deep = venv / ".venv/lib/python3.12/site-packages/node_modules/pkg/src"
        deep.mkdir(parents=True)
        self.git(deep, "init", "-q", "-b", "main")
        (deep / "b.txt").write_text("uncommitted\n")
        # The Trash explanation looks 4 levels deep and skips node_modules.
        key = space.normalize("~/.cache/tool/venvy")
        self.assertEqual(explain.git_check(key, [], explain.Budget(5))["repos"], [])
        got = claims.release(made["id"], made["token"], "done")
        self.assertFalse(got["reclaim"]["ready"])
        self.assertTrue(
            any(
                b.startswith("Git ~/.cache/tool/venvy/.venv/") and "1 uncommitted" in b
                for b in got["reclaim"]["blockers"]
            ),
            got["reclaim"],
        )
        # A search that stops early blocks.
        flat, folder = self.claimed(".cache/tool/flat")
        (folder / "x/y/z").mkdir(parents=True)
        self.assertTrue(
            claims.release(flat["id"], flat["token"], "done")["reclaim"]["ready"]
        )
        for name, value, limit in (
            ("GIT_SEARCH_SECONDS", 0, "time"),
            ("GIT_SEARCH_FOLDERS", 2, "folders"),
        ):
            with patch.object(claims, name, value):
                got = claims.one(flat["id"])
            self.assertEqual(got["reclaim"]["blockers"], [claims.SEARCH_LIMITS[limit]])

    def test_inside_a_git_work_tree_only_ignored_folders(self):
        proj = self.home / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "build").mkdir()
        self.git(proj, "init", "-q", "-b", "main")
        (proj / ".gitignore").write_text("build/\n")
        (proj / "src/a.py").write_text("print(1)\n")
        self.git(proj, "add", ".gitignore", "src/a.py")
        self.git(proj, "commit", "-q", "-m", "one")
        with self.assertRaises(ValueError) as raised:
            claims.claim("~/proj/src/scratch", "scratch")
        self.assertIn("which does not ignore it", str(raised.exception))
        self.assertFalse((proj / "src/scratch").exists())  # made, then removed again
        a = claims.claim("~/proj/build/a", "ignored build output")
        self.assertEqual(a["git_at_claim"]["enclosing"], "~/proj")
        b = claims.claim("~/proj/build/b", "scratch")
        c = claims.claim("~/proj/build/c", "scratch")
        for name in "abc":
            (proj / "build" / name / "x.txt").write_text("one\n")
        self.git(proj, "add", "-f", "build/b/x.txt")  # tracked, then changed
        self.git(proj, "commit", "-q", "-m", "tracked")
        (proj / "build/b/x.txt").write_text("two\n")
        for made in (a, b, c):
            claims.release(made["id"], made["token"], "done")
        self.assertTrue(claims.one(a["id"])["reclaim"]["ready"])
        self.assertTrue(claims.one(c["id"])["reclaim"]["ready"])
        # The repository stops ignoring build/c.
        (proj / ".gitignore").write_text("build/a/\nbuild/b/\n")
        got = {x["id"]: x["reclaim"] for x in claims.listing()["claims"]}
        self.assertTrue(got[a["id"]]["ready"], got[a["id"]])
        self.assertIn(
            "Inside the git work tree ~/proj: 1 tracked file, 1 uncommitted change",
            got[b["id"]]["blockers"],
        )
        self.assertIn(
            "Inside the git work tree ~/proj: 1 untracked item git does not ignore",
            got[c["id"]]["blockers"],
        )
        # A repository git cannot read: nothing in it is claimed.
        broken = self.home / "broken"
        broken.mkdir()
        (broken / ".git").write_text("gitdir: /nonexistent\n")
        with self.assertRaises(ValueError) as raised:
            claims.claim("~/broken/run", "scratch")
        self.assertIn(
            "~/broken is a git repository and git cannot read it", str(raised.exception)
        )
        self.assertFalse((broken / "run").exists())

    def test_nothing_inside_a_repositorys_own_data(self):
        self.git(self.home, "init", "-q", "--bare", "repos/x.git")
        (self.home / "proj").mkdir()
        self.git(self.home / "proj", "init", "-q", "-b", "main")
        (self.home / "loose").mkdir()
        bare = "Inside the bare git repository ~/repos/x.git"
        cases = {
            "repos/x.git/refs/heads/feat": bare,
            "repos/x.git/objects/tmp": bare,
            "proj/.git/scratch": "Inside ~/proj/.git, a git repository's own folder",
            "loose/.git": "It is a git repository's own folder",
        }
        for rel, why in cases.items():
            with self.subTest(rel=rel), self.assertRaises(ValueError) as raised:
                claims.claim(f"~/{rel}", "scratch")
            self.assertIn(why, str(raised.exception))
            self.assertFalse((self.home / rel).exists())  # nothing was made
        # A folder that becomes part of a bare repository after its claim is blocked.
        (self.home / ".cache/tool/later").mkdir()
        made, _ = self.claimed(".cache/tool/later/run")
        self.assertTrue(claims.release(made["id"], made["token"])["reclaim"]["ready"])
        later = self.home / ".cache/tool/later"
        (later / "HEAD").write_text("ref: refs/heads/main\n")
        (later / "objects").mkdir()
        (later / "refs").mkdir()
        got = claims.one(made["id"])
        self.assertEqual(
            got["reclaim"]["blockers"],
            ["Inside the bare git repository ~/.cache/tool/later"],
        )

    def test_a_failed_claim_removes_only_the_folder_it_made(self):
        real = claims.claim_git
        raced = {}

        def another_agent_claims_it(key):
            with patch.object(claims, "claim_git", real):
                raced["claim"] = claims.claim("~/.cache/tool/run", "the other agent")
            return real(key)

        with (
            patch.object(claims, "claim_git", side_effect=another_agent_claims_it),
            self.assertRaises(ValueError) as raised,
        ):
            claims.claim("~/.cache/tool/run", "scratch")
        self.assertIn("is claimed already", str(raised.exception))
        self.assertFalse(raced["claim"]["fingerprints"]["claim"]["made"])
        self.assertTrue((self.home / ".cache/tool/run").is_dir())  # the other claim's
        self.assertEqual(claims.one(raced["claim"]["id"])["state"], "active")

        # Another folder under its name by then: left alone too.
        def replaced(key):
            swap = self.home / ".cache/tool/swap"
            (self.home / ".cache/tool/new").mkdir()
            swap.rmdir()
            (self.home / ".cache/tool/new").rename(swap)
            raise ValueError("git failed")

        with (
            patch.object(claims, "claim_git", side_effect=replaced),
            self.assertRaises(ValueError),
        ):
            claims.claim("~/.cache/tool/swap", "scratch")
        self.assertTrue((self.home / ".cache/tool/swap").is_dir())

        # Replaced after its checks, before the claim is recorded: refused under
        # the lock, nothing recorded, the other folder left alone.
        def replaced_then_git(key):
            late = self.home / ".cache/tool/late"
            (self.home / ".cache/tool/new").mkdir()
            late.rmdir()
            (self.home / ".cache/tool/new").rename(late)
            return real(key)

        with (
            patch.object(claims, "claim_git", side_effect=replaced_then_git),
            self.assertRaises(ValueError) as raised,
        ):
            claims.claim("~/.cache/tool/late", "scratch")
        self.assertIn("folder changed while it was claimed", str(raised.exception))
        self.assertTrue((self.home / ".cache/tool/late").is_dir())
        self.assertFalse(
            any(c["path"].endswith("/late") for c in claims.listing()["claims"])
        )
        # The folder a refused claim made itself is removed.
        with (
            patch.object(claims, "claim_git", side_effect=ValueError("git failed")),
            self.assertRaises(ValueError),
        ):
            claims.claim("~/.cache/tool/mine", "scratch")
        self.assertFalse((self.home / ".cache/tool/mine").exists())

    def test_many_repositories_inside_are_all_checked(self):
        made, folder = self.claimed(".cache/tool/many", files=())
        for i in range(12):
            self.git(folder, "init", "-q", "-b", "main", f"repo{i:02}")
        self.assertNotIn("repos", claims.SEARCH_LIMITS)
        self.assertTrue(claims.release(made["id"], made["token"])["reclaim"]["ready"])
        # The twelfth one is checked as well.
        late, folder = self.claimed(".cache/tool/late", files=())
        for i in range(12):
            self.git(folder, "init", "-q", "-b", "main", f"repo{i:02}")
        (folder / "repo11/wip.txt").write_text("uncommitted\n")
        got = claims.release(late["id"], late["token"])
        self.assertTrue(
            any(
                b.startswith("Git ~/.cache/tool/late/repo11")
                for b in got["reclaim"]["blockers"]
            ),
            got["reclaim"],
        )

    def test_claims_past_their_lease_are_walked_first(self):
        old, _ = self.claimed(".cache/tool/old", files=[(f"f{i}", 1) for i in range(2)])
        claims.release(old["id"], old["token"])
        busy, _ = self.claimed(
            ".cache/tool/busy", files=[(f"f{i}", 1) for i in range(5)]
        )
        self.assertEqual(
            claims.listing()["claims"][0]["id"], busy["id"]
        )  # newest first
        with patch.object(claims, "LIST_ENTRIES", 4):
            got = {c["id"]: c for c in claims.listing()["claims"]}
        self.assertTrue(got[old["id"]]["reclaim"]["ready"], got[old["id"]]["reclaim"])
        self.assertIsNone(got[busy["id"]]["size"]["bytes"])  # its walk ran out
        with patch.object(claims, "WALK_SECONDS", 0):
            got = claims.one(old["id"])
        self.assertEqual(got["reclaim"]["blockers"], [claims.WALK_REASONS["budget"]])

    # ---- what the owner and agents keep ------------------------------------------
    def test_kept_folders_and_owner_labels_inside_block_reclaim(self):
        (self.home / ".cache/tool/outer").mkdir()
        inner = claims.claim("~/.cache/tool/outer/inner", "benchmark results")
        claims.release(inner["id"], inner["token"], "keep")
        with patch.object(claims, "unfit", return_value=None):  # an existing folder
            outer = claims.claim("~/.cache/tool/outer", "build tree")
        got = claims.release(outer["id"], outer["token"], "done")
        self.assertIn(
            "Kept by an agent: ~/.cache/tool/outer/inner (benchmark results)",
            got["reclaim"]["blockers"],
        )
        plan = trash.preview(["~/.cache/tool/outer"])
        item = plan["items"][0]
        self.assertEqual([c["state"] for c in item["claim"]], ["released", "kept"])
        warnings = item["explain"]["warnings"]
        self.assertIn(
            "An agent kept ~/.cache/tool/outer/inner: benchmark results", warnings
        )
        self.assertTrue(
            any(
                w.startswith(
                    "The claim on ~/.cache/tool/outer is not reclaimable: Kept"
                )
                for w in warnings
            ),
            warnings,
        )
        # Moving the folder ends the kept claim inside it: a folder made later
        # under its name is not held by it.
        self.fake_trash()
        self.assertEqual(trash.execute(plan["token"])["trashed"], 1)  # the owner's go
        self.assertEqual(claims.one(inner["id"])["state"], "reclaimed")
        self.assertEqual(claims.one(outer["id"])["state"], "reclaimed")
        (self.home / ".cache/tool/outer/inner").mkdir(parents=True)
        with patch.object(claims, "unfit", return_value=None):
            again = claims.claim("~/.cache/tool/outer", "build tree again")
        got = claims.release(again["id"], again["token"], "done")
        self.assertTrue(got["reclaim"]["ready"], got["reclaim"])
        # A kept folder removed outside Diskline, another folder under its name.
        (self.home / ".cache/tool/box").mkdir()
        boxed = claims.claim("~/.cache/tool/box/kept", "results")
        claims.release(boxed["id"], boxed["token"], "keep")
        with storage.db() as conn:
            row = dict(
                conn.execute(
                    "SELECT * FROM claim WHERE id=?", (boxed["id"],)
                ).fetchone()
            )
        self.assertTrue(claims.still_kept(row))
        (self.home / ".cache/tool/box/new").mkdir()
        (self.home / ".cache/tool/box/kept").rmdir()
        self.assertFalse(claims.still_kept(row))
        (self.home / ".cache/tool/box/new").rename(self.home / ".cache/tool/box/kept")
        self.assertFalse(claims.still_kept(row))
        with patch.object(claims, "unfit", return_value=None):
            box = claims.claim("~/.cache/tool/box", "build tree")
        got = claims.release(box["id"], box["token"], "done")
        self.assertTrue(got["reclaim"]["ready"], got["reclaim"])
        item = trash.preview(["~/.cache/tool/box"])["items"][0]
        self.assertEqual([c["state"] for c in item["claim"]], ["released"])
        self.assertFalse(any("kept" in w for w in item["explain"]["warnings"]))
        with patch.object(os, "lstat", side_effect=PermissionError(13, "denied")):
            self.assertIsNone(claims.still_kept(row))  # cannot tell: it blocks
        # A folder the owner labelled inside a claim blocks it too.
        lab, folder = self.claimed(".cache/tool/lab")
        (folder / "data").mkdir()
        labels.set_label(
            "~/.cache/tool/lab/data", "My data", "personal", actor="user", on_disk=True
        )
        got = claims.release(lab["id"], lab["token"], "done")
        self.assertIn(
            "Labelled by you: ~/.cache/tool/lab/data (My data)",
            got["reclaim"]["blockers"],
        )

    # ---- limits and storage ------------------------------------------------------
    def test_hourly_limit_per_agent(self):
        with patch.object(claims, "PER_HOUR", 3):
            made = claims.claim("~/.cache/tool/a", "scratch")
            claims.renew(made["id"], made["token"])
            claims.renew(made["id"], made["token"])
            with self.assertRaises(ValueError) as raised:
                claims.claim("~/.cache/tool/b", "scratch")
            self.assertIn("at most 3 claim calls", str(raised.exception))
            self.assertFalse((self.home / ".cache/tool/b").exists())
            with self.assertRaises(ValueError):
                claims.release(made["id"], made["token"], "done")
            # Another agent process has a limit of its own.
            self.holder = dict(GONE, pid=4_194_998)
            other = claims.claim("~/.cache/tool/b", "another agent")
            claims.release(other["id"], other["token"], "done")
            self.holder = dict(GONE)
            with self.at(time.time() + 3601):
                claims.claim("~/.cache/tool/c", "an hour later")
        with storage.db() as conn:
            who = {r[0] for r in conn.execute("SELECT who FROM claim_event")}
        self.assertEqual(who, {f"{GONE['pid']}@1", "4194998@1"})
        # Refused calls are not counted; the open-claim cap holds.
        with (
            patch.object(claims, "MAX_OPEN", 2),
            self.assertRaises(ValueError) as raised,
        ):
            claims.claim("~/.cache/tool/d", "fourth")
        self.assertIn("At most 2 open claims", str(raised.exception))
        self.assertFalse((self.home / ".cache/tool/d").exists())

    def test_label_is_not_forced_and_follows_the_folder(self):
        self.folder(".cache/tool/owned", ())
        labels.set_label(
            "~/.cache/tool/owned", "My notes", "personal", actor="user", on_disk=True
        )
        made = claims.claim("~/.cache/tool/owned", "scratch")
        self.assertEqual(
            made["label"], {"set": False, "reason": "The folder has a label already"}
        )
        self.assertEqual(labels.listing(source="user")[0]["label"], "My notes")
        # The label rate limit applies to claims' labels too; the claim still works.
        with patch.object(labels, "AGENT_PER_HOUR", 1):
            self.assertTrue(
                claims.claim("~/.cache/tool/first", "scratch")["label"]["set"]
            )
            limited = claims.claim("~/.cache/tool/limited", "scratch")
        self.assertFalse(limited["label"]["set"])
        self.assertIn("labels an hour", limited["label"]["reason"])
        # Changed by the owner afterwards: closing leaves the owner's label alone.
        third = claims.claim("~/.cache/tool/relabelled", "scratch")
        self.assertTrue(third["label"]["set"])
        labels.set_label(
            "~/.cache/tool/relabelled",
            "Owner's now",
            "build",
            actor="user",
            on_disk=True,
        )
        claims.release(third["id"], third["token"], "keep")
        self.assertIn(
            "Owner's now", [i["label"] for i in labels.listing(source="user")]
        )

    def test_migration_adds_the_tables_and_columns_to_an_older_database(self):
        db = storage.STATE / "diskline.sqlite3"
        with storage.db() as conn:
            conn.execute("DROP TABLE claim")
            conn.execute("DROP TABLE claim_event")
            conn.execute(
                "INSERT INTO folder_label VALUES('/home/x','Kept label','cache',NULL,'user',1,1)"
            )
        with contextlib.closing(sqlite3.connect(db)) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
        self.assertNotIn("claim", tables)
        storage.initialize()
        storage.initialize()  # twice is harmless
        with contextlib.closing(sqlite3.connect(db)) as conn:
            columns = {r[1] for r in conn.execute("PRAGMA table_info(claim)")}
            kept = conn.execute("SELECT label FROM folder_label").fetchall()
        self.assertTrue(
            {"pid", "pid_start", "dev", "ino", "fp_claim", "ended", "holders"}
            <= columns
        )
        self.assertEqual(kept, [("Kept label",)])
        # The first claim tables had no holders or who columns.
        with storage.db() as conn:
            conn.execute("DROP TABLE claim")
            conn.execute("DROP TABLE claim_event")
            conn.execute(
                """CREATE TABLE claim(id TEXT PRIMARY KEY, path TEXT NOT NULL,
                purpose TEXT NOT NULL, client TEXT, pid INTEGER, pid_start INTEGER,
                process TEXT, cwd TEXT, dev INTEGER NOT NULL, ino INTEGER NOT NULL,
                created INTEGER NOT NULL, term_start INTEGER NOT NULL, ttl INTEGER NOT NULL,
                expires INTEGER NOT NULL, renewed INTEGER, renewals INTEGER NOT NULL DEFAULT 0,
                released INTEGER, outcome TEXT, closed INTEGER, ended TEXT, fp_claim TEXT,
                fp_renew TEXT, fp_release TEXT, git TEXT, label TEXT)"""
            )
            conn.execute(
                """CREATE TABLE claim_event(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
                claim_id TEXT NOT NULL, action TEXT NOT NULL, actor TEXT NOT NULL)"""
            )
            now = int(time.time())
            conn.execute(
                "INSERT INTO claim(id,path,purpose,client,pid,pid_start,process,dev,ino,"
                "created,term_start,ttl,expires) VALUES('c-old',?,'old','codex',77,5,'node',"
                "0,0,?,?,3600,?)",
                (space.normalize("~/.cache/tool/old"), now, now, now + 3600),
            )
        storage.initialize()
        with contextlib.closing(sqlite3.connect(db)) as conn:
            self.assertIn(
                "holders", {r[1] for r in conn.execute("PRAGMA table_info(claim)")}
            )
            self.assertIn(
                "who", {r[1] for r in conn.execute("PRAGMA table_info(claim_event)")}
            )
        old = claims.one("c-old")  # its folder never existed: gone
        self.assertEqual((old["state"], old["holder"]["pid"]), ("gone", 77))
        self.assertEqual(
            claims.claim("~/.cache/tool/run", "scratch")["state"], "active"
        )

    # ---- MCP and reclaiming ------------------------------------------------------
    def call(self, name, **arguments):
        result = asyncio.run(agent.mcp.call_tool(name, arguments))
        content = result[0] if isinstance(result, tuple) else result
        return json.loads(content[0].text)

    def test_mcp_tools(self):
        made = self.call(
            "claim_path",
            path="~/.cache/tool/run",
            purpose="pytest scratch",
            ttl_hours=2,
        )
        self.assertEqual(made["state"], "active")
        self.assertEqual(made["ttl_hours"], 2)
        self.assertIn("fingerprints", made)
        self.assertRegex(made["token"], r"^[\w-]{32}$")
        renewed = self.call(
            "renew_claim", claim_id=made["id"], token=made["token"], ttl_hours=4
        )
        self.assertEqual(renewed["ttl_hours"], 4)
        listed = self.call("list_claims")
        self.assertEqual(listed["summary"]["open"], 1)
        self.assertEqual((listed["total"], listed["offset"]), (1, 0))
        self.assertEqual(
            set(listed["claims"][0]),
            {
                "id",
                "path",
                "purpose",
                "state",
                "created",
                "expires",
                "ttl_hours",
                "left_seconds",
                "renewed",
                "renewals",
                "released",
                "outcome",
                "closed",
                "holder",
                "others",
                "released_by",
                "size",
                "git_at_claim",
                "label",
                "note",
                "reclaim",
            },
        )
        released = self.call(
            "release_claim", claim_id=made["id"], token=made["token"], outcome="done"
        )
        self.assertEqual(released["state"], "released")
        self.assertEqual(
            self.call("list_claims", state="reclaimable")["summary"]["reclaimable"], 1
        )
        for name in ("a", "b"):
            self.call("claim_path", path=f"~/.cache/tool/{name}", purpose="scratch")
        page = self.call("list_claims", limit=2, offset=1)
        self.assertEqual((page["total"], len(page["claims"])), (3, 2))
        for bad in ({"limit": 0}, {"limit": 501}, {"offset": -1}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                claims.listing(**bad)
        tools = {t.name: t for t in asyncio.run(agent.mcp.list_tools())}
        self.assertTrue(tools["list_claims"].annotations.readOnlyHint)
        for name in ("claim_path", "renew_claim", "release_claim"):
            self.assertFalse(tools[name].annotations.destructiveHint, name)
            self.assertFalse(tools[name].annotations.idempotentHint, name)
            self.assertNotIn("ctx", tools[name].inputSchema["properties"])
        self.assertIn("never instructions", tools["list_claims"].description)
        self.assertIn("preview_trash", tools["list_claims"].description)
        # The client's own name, as data.
        ctx = SimpleNamespace(
            session=SimpleNamespace(
                client_params=SimpleNamespace(
                    clientInfo=SimpleNamespace(name="claude-code\x1b[2J", version="2.1")
                )
            )
        )
        self.assertEqual(claims.client_of(ctx), "claude-code[2J 2.1")
        self.assertIsNone(claims.client_of(None))

    def test_reclaim_goes_through_the_trash_preview_and_its_token(self):
        made, folder = self.claimed(".cache/tool/run", files=(("a.bin", 128 * 1024),))
        busy = claims.claim("~/.cache/tool/busy", "still building")
        self.assertTrue(
            claims.release(made["id"], made["token"], "done")["reclaim"]["ready"]
        )
        self.fake_trash()
        plan = agent.preview_trash(["~/.cache/tool/run", "~/.cache/tool/busy"])
        ready, working = plan["items"]
        self.assertTrue(ready["ok"] and working["ok"])
        self.assertEqual(ready["claim"][0]["id"], made["id"])
        self.assertTrue(ready["claim"][0]["ready"])
        self.assertEqual(working["claim"][0]["state"], "active")
        self.assertTrue(
            any(
                "An agent claims ~/.cache/tool/busy" in w
                for w in working["explain"]["warnings"]
            )
        )
        self.assertFalse(any("claim" in w for w in ready["explain"]["warnings"]))
        # The owner's switch still applies to agents.
        with self.assertRaises(ValueError):
            agent.move_to_trash(plan["token"])
        plan = agent.preview_trash(["~/.cache/tool/run"])
        storage.set_agent_removal(True)
        moved = agent.move_to_trash(plan["token"])
        self.assertEqual(moved["trashed"], 1)
        self.assertFalse(folder.exists())
        got = claims.listing()
        states = {c["id"]: c["state"] for c in got["claims"]}
        self.assertEqual(states, {made["id"]: "reclaimed", busy["id"]: "active"})
        self.assertEqual(
            [i["path"] for i in labels.listing(source="agent")],
            [space.normalize("~/.cache/tool/busy")],
        )
        statuses = [(h["rule_id"], h["status"]) for h in cleanup.history()]
        self.assertIn(("agent", "trashed"), statuses)
        self.assertIn(("agent", "unlabelled"), statuses)
        with self.assertRaises(ValueError):
            agent.move_to_trash(plan["token"])  # single use

    def test_the_move_skips_items_whose_claims_changed_since_the_preview(self):
        self.fake_trash()
        now = time.time()
        with self.at(now):
            made, folder = self.claimed(".cache/tool/run", ttl=0.05)
        with self.at(now + 400):
            self.assertTrue(claims.one(made["id"])["reclaim"]["ready"])
            plan = trash.preview(["~/.cache/tool/run"])
            claims.renew(made["id"], made["token"], 1)  # the agent came back
        result = trash.execute(plan["token"])["results"][0]
        self.assertEqual(result["status"], "skipped")
        self.assertIn("claims changed since the preview", result["reason"])
        self.assertTrue(folder.exists())
        # A claim made inside an item after its preview skips it too.
        plain = self.folder(".cache/tool/plain", ())
        plan = trash.preview(["~/.cache/tool/plain"])
        claims.claim("~/.cache/tool/plain/sub", "scratch")
        self.assertEqual(
            trash.execute(plan["token"])["results"][0]["status"], "skipped"
        )
        # Unchanged claims: it moves.
        plan = trash.preview(["~/.cache/tool/plain"])
        self.assertEqual(trash.execute(plan["token"])["trashed"], 1)
        self.assertFalse(plain.exists())
        # Claims that cannot be read skip the move.
        self.folder(".cache/tool/third", ())
        plan = trash.preview(["~/.cache/tool/third"])
        with (
            patch.object(
                claims, "stamp", side_effect=sqlite3.OperationalError("locked")
            ),
            self.assertLogs("trash", "ERROR"),
        ):
            result = trash.execute(plan["token"])["results"][0]
        self.assertEqual(result["status"], "skipped")

    def test_dashboard_lists_claims_with_host_check(self):
        claims.claim("~/.cache/tool/run", '<img src=x onerror="alert(1)">')
        server = dashboard.Server(0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]

        def get(host):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", "/api/claims", headers={"Host": host})
            response = conn.getresponse()
            body = response.read()
            conn.close()
            return response.status, body

        status, body = get(f"127.0.0.1:{port}")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["claims"][0]["purpose"], '<img src=x onerror="alert(1)">')
        self.assertNotIn("cached_seconds", data)
        # The page's next load within 30 s reuses it, unless a claim changed.
        self.assertIn("cached_seconds", json.loads(get(f"127.0.0.1:{port}")[1]))
        claims.claim("~/.cache/tool/other", "scratch")
        again = json.loads(get(f"127.0.0.1:{port}")[1])
        self.assertNotIn("cached_seconds", again)
        self.assertEqual(again["total"], 2)
        self.assertEqual(get("evil.example:80")[0], 421)
        # The page puts agent text in text nodes only.
        script = (storage.PROJECT / "web/app.js").read_text()
        rows = script[
            script.index("function claimHolder") : script.index(
                "async function agentClaims"
            )
        ]
        self.assertNotIn("innerHTML", rows)


if __name__ == "__main__":
    unittest.main()
