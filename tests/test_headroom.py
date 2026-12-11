import asyncio
import contextlib
import fcntl
import http.client
import io
import json
import math
import os
import pwd
import random
import re
import select
import signal
import sqlite3
import subprocess
import sys
import resource
import shlex
import tempfile
import termios
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import agent
import alerts
import cleanup
import headroom
import storage

MiB = 2**20
GiB = 2**30
PY = sys.executable


# The owner's real home, whatever HOME says: the files below must not change.
REAL_HOME = Path(pwd.getpwuid(os.getuid()).pw_dir)
HISTORIES = tuple(REAL_HOME / name for name in (".bash_history", ".zsh_history", ".python_history", ".lesshst"))


def interpreter():
    """Size and change time of the interpreter's real file: a tripwire for a
    test that writes where it should not."""
    info = os.stat(os.path.realpath(PY))
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


def outside():
    """What the tests must leave as it is: the interpreter, and the size and
    modification time of the owner's shell, Python and less histories."""
    seen = {os.path.realpath(PY): interpreter()}
    for path in HISTORIES:
        try:
            info = os.stat(path)
            seen[str(path)] = (info.st_size, info.st_mtime_ns)
        except FileNotFoundError:
            seen[str(path)] = None
    return seen


def changed_since(before):
    now = outside()
    return [path for path in before if now.get(path) != before[path]]


def isolated(env, tmp):
    """`env` for a shell or program a test starts: a home, history and config
    folders of its own under the test's folder, so an interactive shell's
    history, a pager's or Python's never reach the owner's files."""
    home = Path(tmp) / "home"
    home.mkdir(exist_ok=True)
    env = {k: v for k, v in env.items() if k not in ("BASH_ENV", "ENV", "PROMPT_COMMAND", "PYTHONSTARTUP")}
    return env | {
        "HOME": str(home),
        "ZDOTDIR": str(home),
        "HISTFILE": os.devnull,
        "LESSHISTFILE": "-",
        "PYTHON_HISTORY": os.devnull,
        "SHELL_SESSIONS_DISABLE": "1",
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_DATA_HOME": str(home / ".local" / "share"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "XDG_CACHE_HOME": str(home / ".cache"),
    }


UNTOUCHED = None


def setUpModule():
    global UNTOUCHED
    UNTOUCHED = outside()


def tearDownModule():
    changed = changed_since(UNTOUCHED)
    if changed:
        raise AssertionError(f"changed while the tests ran: {changed}")


class Untouched:
    """Checks before and after the class that the interpreter and the owner's
    history files are as they were (a shell the owner used meanwhile changes
    them too: then run again)."""

    @classmethod
    def setUpClass(cls):
        cls.before = outside()

    @classmethod
    def tearDownClass(cls):
        changed = changed_since(cls.before)
        if changed:
            raise AssertionError(f"{cls.__name__} changed {changed}")


class FakeVolume:
    """statvfs that reports free space as a function of seconds since start."""

    def __init__(self, free_at):
        self.free_at = free_at
        self.t0 = time.monotonic()
        self.calls = 0

    def __call__(self, path):
        self.calls += 1
        free = int(self.free_at(time.monotonic() - self.t0))
        return SimpleNamespace(f_bavail=free // 4096, f_frsize=4096, f_blocks=2**28)


def main_thread_signal(sig, when):
    """Send `sig` to the main thread once `when()` is true (within 10 s)."""

    def wait():
        for _ in range(1000):
            if when():
                signal.pthread_kill(threading.main_thread().ident, sig)
                return
            time.sleep(0.01)

    thread = threading.Thread(target=wait)
    thread.start()
    return thread


class HeadroomTests(Untouched, unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        # Commands headroom.run starts inherit this environment.
        sandbox = isolated(os.environ, self.tmp)
        self.stack.enter_context(patch.dict(os.environ, sandbox, clear=True))
        self.assertTrue(Path(os.environ["HOME"]).is_relative_to(self.tmp))
        self.state = self.tmp / "state"
        self.stack.enter_context(patch.object(storage, "STATE", self.state))
        self.stack.enter_context(patch.object(storage, "VOLUME", str(self.tmp)))
        self.stack.enter_context(patch.object(cleanup, "targets", return_value=[]))
        # No terminal unless a test says so (CommandLineTests use real ones).
        self.stack.enter_context(patch.object(headroom, "terminal", return_value=False))
        here = os.getcwd()
        os.chdir(self.tmp)
        self.addCleanup(os.chdir, here)
        self.out = io.StringIO()

    def volume(self, free_at):
        fake = FakeVolume(free_at)
        self.stack.enter_context(patch.object(headroom, "statvfs", fake))
        return fake

    def rows(self, label=None):
        with storage.db() as conn:
            return [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM run WHERE ?1 IS NULL OR label=?1 ORDER BY id", (label,)
                )
            ]

    def seed(self, label, peaks, free_start=100 * GiB, ago=0, **extra):
        """Finished runs, oldest first, with these peak needs, the last one
        `ago` seconds before an hour ago."""
        storage.initialize()
        now = time.time() - ago
        with storage.db() as conn:
            for i, peak in enumerate(peaks):
                started = now - 3600 * (len(peaks) - i)
                row = {
                    "label": label,
                    "cwd": str(self.tmp),
                    "command": "make",
                    "pid": 0,
                    "started": started,
                    "ended": started + 60,
                    "state": "done",
                    "exit_code": 0,
                    "volume": str(self.tmp),
                    "free_start": free_start,
                    "free_low": free_start - peak,
                    "low_at": 30,
                    "free_end": free_start,
                    "peak_need": peak,
                    "net": 0,
                    "interval_ms": 500,
                    "samples": 120,
                    "series": json.dumps([[0, free_start], [30, free_start - peak], [60, free_start]]),
                    "overlaps": "[]",
                } | extra
                conn.execute(
                    f"INSERT INTO run({','.join(row)}) VALUES({','.join('?' * len(row))})",
                    tuple(row.values()),
                )

    # ---- downsampling ---------------------------------------------------------------
    def test_downsampling_keeps_the_lowest_point_first_and_last(self):
        rng = random.Random(3)
        for n in (1, 2, 199, 200, 201, 1000, 20001):
            points = [(i * 0.5, 100 * GiB + rng.randrange(-GiB, GiB)) for i in range(n)]
            # One sharp dip anywhere, as a build's peak.
            if n > 2:
                at = rng.randrange(n)
                points[at] = (points[at][0], 50 * GiB)
            small = headroom.downsample(points)
            self.assertLessEqual(len(small), headroom.MAX_POINTS)
            self.assertEqual(small[0], points[0])
            self.assertEqual(small[-1], points[-1])
            self.assertEqual(min(p[1] for p in small), min(p[1] for p in points))
            self.assertEqual(max(p[1] for p in small), max(p[1] for p in points))
            self.assertEqual(small, sorted(small))  # still in time order
            self.assertLessEqual(len(headroom.downsample(points, 24)), 24)
            self.assertEqual(
                min(p[1] for p in headroom.downsample(points, 24)), min(p[1] for p in points)
            )

    def test_sampler_keeps_the_exact_low_when_it_compacts(self):
        values = iter([100 * GiB - i * MiB for i in range(10)] + [100 * GiB] * 30000)
        self.volume(lambda t: next(values))
        tick = iter(range(10**6))
        sampler = headroom.Sampler([str(self.tmp)], clock=lambda: next(tick) * 0.5)
        with patch.object(headroom, "BUFFER", 100):
            for _ in range(1000):
                sampler.sample()
        result = sampler.result(0)
        self.assertEqual(result["free_low"], 100 * GiB - 9 * MiB)
        self.assertEqual(result["low_at"], 5.0)  # the 10th sample, 0.5 s apart
        self.assertEqual(result["peak_need"], 9 * MiB)
        self.assertLessEqual(len(sampler.series[0]), 100)
        self.assertLessEqual(len(result["series"]), headroom.MAX_POINTS)
        self.assertIn([5.0, 100 * GiB - 9 * MiB], result["series"])

    def test_volumes_of_one_apfs_container_count_once(self):
        a = SimpleNamespace(f_blocks=10**8, f_bavail=4 * 10**7, f_frsize=4096)
        self.assertTrue(headroom.shares_space(a, SimpleNamespace(**vars(a))))
        near = SimpleNamespace(**(vars(a) | {"f_bavail": a.f_bavail + 100}))
        self.assertTrue(headroom.shares_space(a, near))  # free space moved between the reads
        self.assertFalse(headroom.shares_space(a, SimpleNamespace(**(vars(a) | {"f_blocks": 10**8 - 1}))))
        far = SimpleNamespace(**(vars(a) | {"f_bavail": a.f_bavail + 64 * MiB // 4096}))
        self.assertFalse(headroom.shares_space(a, far))
        self.assertIsNone(headroom.second_volume(str(self.tmp)))  # the same file system

    # ---- running a command ----------------------------------------------------------------
    def test_run_records_the_dip_between_start_and_end(self):
        # 5 GiB used from 0.2 to 0.7 s, freed again before the command ends.
        fake = self.volume(lambda t: 100 * GiB - (5 * GiB if 0.2 < t < 0.7 else 0))
        code, sig = headroom.run(
            [PY, "-c", "import time; time.sleep(1.0)"],
            label="dip",
            interval=0.02,
            out=self.out,
        )
        self.assertEqual((code, sig), (0, None))
        [row] = self.rows()
        self.assertEqual(row["state"], "done")
        self.assertEqual(row["free_start"], 100 * GiB)
        self.assertEqual(row["free_low"], 95 * GiB)
        self.assertEqual(row["peak_need"], 5 * GiB)
        self.assertEqual(row["net"], 0)
        self.assertEqual(row["free_end"], 100 * GiB)
        self.assertTrue(0.1 < row["low_at"] < 0.8)
        self.assertEqual(row["interval_ms"], 20)
        # Timers may be coalesced (macOS does for background processes), so
        # only a handful of samples are certain.
        self.assertGreaterEqual(row["samples"], 4)
        self.assertEqual(fake.calls, row["samples"])
        self.assertEqual(json.loads(row["overlaps"]), [])
        series = json.loads(row["series"])
        self.assertLessEqual(len(series), headroom.MAX_POINTS)
        self.assertEqual(min(f for _, f in series), 95 * GiB)
        self.assertIn("peak need 5 GiB", self.out.getvalue())
        # The 5-minute samples would most likely not have seen it at all.
        self.assertLess(row["ended"] - row["started"], 2)

    def test_exit_code_passes_through(self):
        self.volume(lambda t: 50 * GiB)
        code, sig = headroom.run([PY, "-c", "import sys; sys.exit(7)"], label="seven", out=self.out)
        self.assertEqual((code, sig), (7, None))
        self.assertEqual(self.rows()[0]["exit_code"], 7)
        self.assertEqual(
            headroom.run(["/no/such/command"], label="x", out=self.out), (127, None)
        )
        self.assertIn("command not found", self.out.getvalue())
        self.assertEqual(len(self.rows()), 1)  # a command that never started is not a run
        # `--` is the command's own argument here: Diskline strips only the first.
        self.assertEqual(headroom.run(["--"], label="x", out=self.out), (127, None))
        with self.assertRaises(ValueError):
            headroom.run([], out=self.out)
        # A signal that came before the command could start still counts.
        job = headroom.Job(["x"], -1)
        job.pending.append(signal.SIGINT)
        self.assertEqual(job.unstarted(127), (130, signal.SIGINT))

    def test_default_label_never_fails_and_tells_folders_apart(self):
        label = headroom.default_label(["/usr/bin/make", "-j8"], "/src/myapp")
        self.assertRegex(label, r"^make@myapp-[0-9a-f]{4}$")
        self.assertNotEqual(label, headroom.default_label(["make"], "/other/myapp"))
        self.assertEqual(label, headroom.default_label(["make"], "/src/myapp"))
        # Characters a label may not hold are left out, not refused.
        self.assertRegex(headroom.default_label(["make"], "/src/dev​proj"), r"^make@devproj-")
        odd = headroom.default_label(["\x1b[31mevil "], "/src/​")
        self.assertEqual(headroom.clean_label(odd), odd)
        self.assertEqual(headroom.default_label(["make"], None), "make")
        self.assertEqual(headroom.default_label(["​"], "/"), headroom.clean_label(headroom.default_label(["​"], "/")))
        self.assertLessEqual(len(headroom.default_label(["x" * 200], "/" + "y" * 200)), headroom.LABEL_LIMIT)
        with self.assertRaises(ValueError):
            headroom.clean_label("bad\x1blabel")
        with self.assertRaises(ValueError):
            headroom.clean_label("x" * 65)
        # The command runs in such a folder, as it would without Diskline.
        self.volume(lambda t: 50 * GiB)
        folder = self.tmp / "dev​proj"
        folder.mkdir()
        os.chdir(folder)
        self.assertEqual(headroom.run([PY, "-c", "import sys; sys.exit(4)"], out=self.out), (4, None))
        self.assertRegex(self.rows()[0]["label"], r"@devproj-[0-9a-f]{4}$")

    def test_command_summary_keeps_no_secrets(self):
        leaks = {
            ("curl", "-H", "Authorization: Bearer sk-live-abc123", "https://api.example.com"): ("sk-live", "Bearer", "example"),
            ("curl", "-u", "alice:hunter2", "https://example.com"): ("alice", "hunter2"),
            ("git", "clone", "https://alice:ghp_T0KEN@github.com/x/y"): ("alice", "ghp_", "github"),
            ("mysql", "-uroot", "-pS3cretPass", "shop"): ("root", "S3cret"),
            ("docker", "login", "-u", "bob", "-p", "dckr_pat_xyz"): ("bob", "dckr"),
            ("helm", "repo", "add", "--password", "example-secret"): ("example-secret",),
            ("curl", "--header=X-Api-Key: 12345abcde", "x"): ("12345", "Api-Key"),
            ("curl", "--header", "X-Api-Key: 12345abcde"): ("12345", "Api-Key"),
            ("sh", "-c", "TOKEN=abc ./deploy --push"): ("TOKEN", "abc", "deploy"),
            ("bash", "-lc", "export PASS=x; make"): ("PASS", "export"),
            ("python3.13", "-c", "print('hunter2')"): ("hunter2",),
            ("node", "-e", "go('x')"): ("go(",),
            ("tool", "--token=abc123"): ("abc123",),
            ("tool", "--password", "hunter2"): ("hunter2",),
            ("tool", "API_KEY=zzz", "run"): ("zzz", "API_KEY"),
            ("tool", "auth", "s3cr3tvalue"): ("s3cr3t",),
            ("tool", "deadbeefcafe1234deadbeef"): ("deadbeef",),
            ("tool", "a1b2c3d4e5f6"): ("a1b2",),
            ("tool", "ghp_000000000000000000000000000000000000"): ("ghp_",),
            ("/home/alice/bin/tool", "/Users/alice/private"): ("alice", "/Users"),
        }
        for argv, secrets in leaks.items():
            line = headroom.summary(list(argv))
            for secret in secrets:
                self.assertNotIn(secret, line, argv)
            self.assertLessEqual(len(line), headroom.COMMAND_LIMIT)
        # Any other program's words may be its password: none is kept.
        positional = {
            ("htpasswd", "-b", "f", "admin", "s3cretpw"): "htpasswd -b …",
            ("mysql", "-u", "root", "hunter2"): "mysql -u …",
            ("sshpass", "hunter2", "ssh", "host"): "sshpass …",
            ("tool", "auth", "hunter"): "tool …",
            # A tool with subcommands keeps only a known one.
            ("git", "hunter2xyz"): "git …",
            ("make", "s3cretpw"): "make …",
            ("npm", "hunter2", "run"): "npm …",
        }
        for argv, line in positional.items():
            self.assertEqual(headroom.summary(list(argv)), line)
        # What a reader needs stays: the program, the subcommand of a tool that
        # has one, option names; every word after the subcommand goes.
        self.assertEqual(headroom.summary(["/usr/bin/make", "-j8", "all"]), "make -j… all")
        self.assertEqual(headroom.summary(["npm", "run", "build"]), "npm run …")
        self.assertEqual(headroom.summary(["npm", "--prefix", "web", "run", "build"]), "npm --prefix … run …")
        self.assertEqual(headroom.summary(["cargo", "build", "--release"]), "cargo build --release")
        self.assertEqual(headroom.summary(["helm", "repo", "add", "name", "url"]), "helm repo …")
        self.assertEqual(headroom.summary(["docker", "login", "-u", "bob", "hunter2"]), "docker login -u …")
        # A one-dash cluster keeps its first letter: -scheme reads like -pS3cret,
        # and a word that is not plain takes the subcommand's place.
        self.assertEqual(headroom.summary(["xcodebuild", "-scheme", "App", "build"]), "xcodebuild -s… …")
        self.assertEqual(headroom.summary(["sh", "-c", "anything", "more"]), "sh -c …")
        self.assertEqual(headroom.summary(["./gradlew", "assemble", "--", "x"]), "gradlew assemble -- …")
        self.assertEqual(headroom.summary(["git", "commit", "--", "-x"]), "git commit -- …")
        self.assertLessEqual(len(headroom.summary(["make"] + ["target"] * 100)), headroom.COMMAND_LIMIT)

    def test_signals_reach_the_command_once_and_ignored_ones_stay_ignored(self):
        self.volume(lambda t: 50 * GiB)
        ready = self.tmp / "ready"
        report = self.tmp / "report"
        child = (
            "import os, signal, sys, time, pathlib\n"
            "signal.signal(signal.SIGINT, lambda *a: sys.exit(43))\n"
            f"pathlib.Path({str(report)!r}).write_text(f'{{os.getpgrp() != {os.getpgrp()}}} '\n"
            "    f'{signal.getsignal(signal.SIGHUP) == signal.SIG_IGN}')\n"
            f"pathlib.Path({str(ready)!r}).touch()\n"
            "time.sleep(float(sys.argv[1]))\n"
        )
        before = signal.getsignal(signal.SIGINT)
        timer = main_thread_signal(signal.SIGINT, ready.exists)
        code, _ = headroom.run([PY, "-c", child, "5"], label="sig", interval=0.05, out=self.out)
        timer.join()
        self.assertEqual(code, 43)  # forwarded once, to the command's own group
        self.assertEqual(report.read_text(), "True False")
        self.assertEqual(signal.getsignal(signal.SIGINT), before)  # handlers restored
        # A signal the caller ignores (nohup) is not caught: the command inherits it.
        ready.unlink()
        previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
        try:
            timer = main_thread_signal(signal.SIGHUP, ready.exists)
            code, _ = headroom.run([PY, "-c", child, "0.5"], label="sig", interval=0.05, out=self.out)
            timer.join()
            self.assertEqual(signal.getsignal(signal.SIGHUP), signal.SIG_IGN)
        finally:
            signal.signal(signal.SIGHUP, previous)
        self.assertEqual(code, 0)
        self.assertEqual(report.read_text(), "True True")
        self.assertEqual([r["exit_code"] for r in self.rows()], [43, 0])

    def test_with_a_terminal_the_command_shares_the_group(self):
        # As /usr/bin/time, in front or in the background: the terminal sent
        # Ctrl-C to the whole group, so Diskline passes none on; what is sent
        # to Diskline alone, it passes on.
        self.volume(lambda t: 50 * GiB)
        ready, report = self.tmp / "ready", self.tmp / "report"
        child = (
            "import os, pathlib, signal, sys, time\n"
            f"report = pathlib.Path({str(report)!r})\n"
            "signal.signal(signal.SIGINT, lambda *a: report.write_text(report.read_text() + ' INT'))\n"
            "signal.signal(signal.SIGTERM, lambda *a: sys.exit(42))\n"
            f"report.write_text(str(os.getpgrp() == {os.getpgrp()}))\n"
            f"pathlib.Path({str(ready)!r}).touch()\n"
            "time.sleep(10)\n"
        )

        def signals():
            for _ in range(1000):
                if ready.exists():
                    break
                time.sleep(0.01)
            main = threading.main_thread().ident
            signal.pthread_kill(main, signal.SIGINT)  # Diskline's share of a Ctrl-C
            time.sleep(0.3)
            signal.pthread_kill(main, signal.SIGTERM)  # kill <diskline's pid>

        thread = threading.Thread(target=signals)
        thread.start()
        with patch.object(headroom, "terminal", return_value=True):
            code = headroom.run([PY, "-c", child], label="front", interval=0.05, out=self.out)
        thread.join()
        self.assertEqual(code, (42, None))
        self.assertEqual(report.read_text(), "True")  # in Diskline's group, no INT passed on
        # A Ctrl-C before the command started keeps it from starting.
        started = self.tmp / "started"
        install = headroom.Job.install

        def interrupted(job):
            install(job)
            signal.raise_signal(signal.SIGINT)

        with patch.object(headroom.Job, "install", interrupted):
            code = headroom.run([PY, "-c", f"open({str(started)!r}, 'x')"], label="front", out=self.out)
        self.assertEqual(code, (128 + signal.SIGINT, signal.SIGINT))
        self.assertFalse(started.exists())
        self.assertIn("not started: interrupted", self.out.getvalue())

    def test_open_files_reach_the_command(self):
        self.volume(lambda t: 50 * GiB)
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        os.set_inheritable(write, True)  # as `exec 3>file` or a make jobserver leaves it
        try:
            code, _ = headroom.run([PY, "-c", f"import os; os.write({write}, b'ok')"], label="fd", out=self.out)
        finally:
            os.close(write)
        self.assertEqual(code, 0)
        self.assertEqual(os.read(read, 10), b"ok")

    def test_a_busy_database_delays_the_end_by_seconds_at_most(self):
        self.volume(lambda t: 50 * GiB)
        storage.initialize()
        lock = sqlite3.connect(self.state / "diskline.sqlite3", isolation_level=None)
        lock.execute("BEGIN EXCLUSIVE")
        try:
            with patch.object(headroom, "DB_TIMEOUT", 0.3), patch.object(headroom, "RECORD_LIMIT", 0.8):
                t0 = time.monotonic()
                code = headroom.run([PY, "-c", "import sys; sys.exit(5)"], label="busy", out=self.out)
                elapsed = time.monotonic() - t0
        finally:
            lock.rollback()
            lock.close()
        self.assertEqual(code, (5, None))
        self.assertLess(elapsed, 3)
        self.assertIn("not recorded: the database stayed busy", self.out.getvalue())
        self.assertIn("exit 5 · not recorded", self.out.getvalue())
        # The threads still waiting for the database get it now, and write nothing.
        for thread in threading.enumerate():
            if thread.name.startswith("headroom-"):
                thread.join(5)
        self.assertEqual(self.rows("busy"), [])
        headroom.run([PY, "-c", "pass"], label="busy", out=self.out)
        self.assertEqual(len(self.rows("busy")), 1)
        # The start row and the end write never make two rows.
        recorder = headroom.Recorder("twice", None, "x", str(self.tmp), time.time())
        with headroom.database(1) as conn:
            recorder.insert(conn)
            recorder.insert(conn)
        self.assertEqual(len(self.rows("twice")), 1)

    def test_a_signal_while_recording_ends_it_with_the_commands_code(self):
        self.volume(lambda t: 50 * GiB)
        storage.initialize()
        lock = sqlite3.connect(self.state / "diskline.sqlite3", isolation_level=None)
        lock.execute("BEGIN EXCLUSIVE")
        started = time.monotonic()
        try:
            with patch.object(headroom, "DB_TIMEOUT", 5), patch.object(headroom, "RECORD_LIMIT", 8):
                timer = main_thread_signal(signal.SIGTERM, lambda: time.monotonic() - started > 1.0)
                code = headroom.run([PY, "-c", "import sys; sys.exit(5)"], label="busy", out=self.out)
                elapsed = time.monotonic() - started
                timer.join()
        finally:
            lock.rollback()
            lock.close()
        self.assertEqual(code, (5, None))  # not killed by the signal, not 143
        self.assertLess(elapsed, 3)
        self.assertIn("not recorded: interrupted", self.out.getvalue())
        for thread in threading.enumerate():
            if thread.name.startswith("headroom-"):
                thread.join(10)
        self.assertEqual(self.rows("busy"), [])  # given up: nothing lands later

    def test_diskline_failures_never_change_the_command(self):
        self.volume(lambda t: 50 * GiB)
        command = [PY, "-c", "import sys; sys.exit(3)"]
        with patch.object(headroom.Recorder, "finish", side_effect=RuntimeError("boom")):
            self.assertEqual(headroom.run(command, label="f", out=self.out), (3, None))
        self.assertIn("not recorded: boom", self.out.getvalue())
        with patch.object(headroom, "report", side_effect=ValueError("bad")):
            self.assertEqual(headroom.run(command, label="f", out=self.out), (3, None))
        with patch.object(headroom, "summary", side_effect=KeyError("odd")):
            self.assertEqual(headroom.run(command, label="f", out=self.out), (3, None))
        closed = io.StringIO()
        closed.close()  # stderr gone
        self.assertEqual(headroom.run(command, label="f", out=closed), (3, None))
        # Started with stderr closed (sys.stderr is None): nothing goes to stdout instead.
        stdout = io.StringIO()
        with patch.object(sys, "stderr", None), contextlib.redirect_stdout(stdout):
            self.assertEqual(headroom.run(command, label="f"), (3, None))
        self.assertEqual(stdout.getvalue(), "")
        # A broken check before the run: --strict runs it anyway, and says so.
        with patch.object(headroom, "check", side_effect=ZeroDivisionError("odd")):
            self.assertEqual(headroom.run(command, label="f", strict=True, out=self.out), (3, None))
        self.assertIn("headroom check unavailable", self.out.getvalue())

    def test_a_stalled_mount_does_not_hold_the_command(self):
        stall = threading.Event()
        self.addCleanup(stall.set)
        self.stack.enter_context(patch.object(headroom, "statvfs", lambda path: stall.wait(60)))
        with patch.object(headroom, "FIRST_SAMPLE", 0.2), patch.object(headroom, "STOP_WAIT", 0.3):
            t0 = time.monotonic()
            code = headroom.run([PY, "-c", "import sys; sys.exit(6)"], label="nfs", out=self.out)
        self.assertEqual(code, (6, None))
        self.assertLess(time.monotonic() - t0, 3)
        self.assertIn("free space could not be read; exit 6", self.out.getvalue())
        self.assertIsNone(self.rows("nfs")[0]["peak_need"])  # not counted toward the need

    # ---- prediction ---------------------------------------------------------------------------
    def test_need_is_the_max_of_ten_runs_raised_to_the_p95_with_a_margin(self):
        self.assertEqual(headroom.predicted([]), (None, None))
        self.assertEqual(headroom.predicted([GiB]), (math.ceil(1.15 * GiB), "the one run's peak × 1.15"))
        # Newest first; only the last ten count before there are 20.
        peaks = [2 * GiB] * 9 + [GiB, 40 * GiB]
        need, basis = headroom.predicted(peaks)
        self.assertEqual(need, math.ceil(2 * GiB * 1.15))
        self.assertEqual(basis, "max of the last 10 runs × 1.15")
        peaks = [i * GiB for i in range(1, 41)]  # 40 runs: P95 by nearest rank is the 38th
        need, basis = headroom.predicted(peaks)
        self.assertEqual(need, math.ceil(38 * GiB * 1.15))
        self.assertEqual(basis, "P95 of 40 runs × 1.15")
        # The 20th run does not drop a recent large peak the percentile leaves out.
        peaks = [GiB, 50 * GiB] + [GiB] * 17
        self.assertEqual(headroom.predicted(peaks)[0], math.ceil(50 * GiB * 1.15))
        self.assertEqual(headroom.predicted([GiB] + peaks), (math.ceil(50 * GiB * 1.15), "max of the last 10 runs × 1.15"))
        # A run that nearly filled the disk sets a floor.
        self.assertEqual(
            headroom.predicted([GiB], full=[30 * GiB]),
            (math.ceil(30 * GiB * 1.15), "the peak of a run that nearly filled the disk × 1.15"),
        )
        self.assertEqual(headroom.percentile([5, 1, 3], 95), 5)
        self.assertEqual(
            [headroom.confidence(n) for n in (0, 1, 2, 3, 19, 20)],
            ["none", "low", "low", "medium", "medium", "high"],
        )

    def test_runs_stopped_by_a_signal_or_barely_sampled_do_not_count(self):
        self.volume(lambda t: 100 * GiB)
        self.seed("ci", [2 * GiB] * 3)
        self.seed("ci", [80 * GiB], signal=15, exit_code=143, ago=-10)  # Ctrl-C partway
        self.seed("ci", [90 * GiB], samples=2, ago=-20)  # too short to see its dip
        result = headroom.check("ci")
        self.assertEqual((result["runs"], result["excluded"]), (3, 2))
        self.assertEqual(result["need_bytes"], math.ceil(2 * GiB * 1.15))
        self.assertFalse(result["lower_bound"])
        # Stopped partway, but after nearly filling the disk: at least that much.
        self.seed("ci", [30 * GiB], free_start=30 * GiB + 100 * MiB, signal=15, exit_code=143, ago=-30)
        result = headroom.check("ci")
        self.assertEqual(result["need_bytes"], math.ceil(30 * GiB * 1.15))
        self.assertTrue(result["lower_bound"])
        self.assertTrue(result["headline"].startswith("Go: needs at least 34.5 GiB"))
        shown = {r["peak_need"]: r["counted"] for r in headroom.runs("ci", 10)}
        self.assertEqual(shown, {2 * GiB: True, 80 * GiB: False, 90 * GiB: False, 30 * GiB: False})

    def test_verdicts_against_free_space_and_the_reserve(self):
        reserve = 10 * GiB
        self.assertEqual(headroom.judge(50 * GiB, 40 * GiB, reserve)["verdict"], "go")
        tight = headroom.judge(50 * GiB, 45 * GiB, reserve)
        self.assertEqual((tight["verdict"], tight["to_free"], tight["short_by"]), ("tight", 5 * GiB, 0))
        first = headroom.judge(50 * GiB, 60 * GiB, reserve)
        self.assertEqual(
            (first["verdict"], first["to_free"], first["short_by"]),
            ("free_first", 20 * GiB, 10 * GiB),
        )
        self.assertEqual(headroom.judge(50 * GiB, 50 * GiB, 0)["verdict"], "go")

    def test_check_uses_runs_free_space_and_the_alert_reserve(self):
        self.volume(lambda t: 30 * GiB)
        self.seed("ios", [10 * GiB, 12 * GiB, 8 * GiB])
        result = headroom.check("ios")
        self.assertEqual(result["need_bytes"], math.ceil(12 * GiB * 1.15))
        self.assertEqual((result["verdict"], result["confidence"], result["runs"]), ("go", "medium", 3))
        self.assertEqual(result["reserve"], 10 * GiB)
        self.assertEqual(result["peaks"], [8 * GiB, 12 * GiB, 10 * GiB])
        self.assertTrue(result["headline"].startswith("Go: needs about 13.8 GiB"))
        self.assertFalse(result["on_working_volume"])
        alerts.save_settings({"reserve_gib": 20})
        targets = [
            {"scope": "xcode_derived_data", "name": "Old Xcode DerivedData", "present": True,
             "recorded_bytes": 40 * GiB, "paths": [{"path": "~/Library/Developer/Xcode/DerivedData", "bytes": 40 * GiB}]},
            {"scope": "npm_cache", "name": "Tidy npm cache", "present": True, "recorded_bytes": 2 * GiB,
             "paths": [{"path": "~/.npm", "bytes": 2 * GiB}]},
            {"scope": "uv_cache", "name": "Tidy uv cache", "present": False, "recorded_bytes": 0, "paths": []},
        ]
        with patch.object(cleanup, "targets", return_value=targets):
            tight = headroom.check("ios")
            self.assertEqual(tight["verdict"], "tight")
            self.assertEqual(tight["to_free"], 20 * GiB - (30 * GiB - tight["need_bytes"]))
            self.assertEqual([t["scope"] for t in tight["targets"]], ["xcode_derived_data", "npm_cache"])
            given = headroom.check("ios", need_gib=45)
            self.assertEqual((given["verdict"], given["confidence"], given["basis"]), ("free_first", "given", "given"))
            self.assertEqual((given["to_free"], given["short_by"]), (35 * GiB, 15 * GiB))
            self.assertTrue(given["headline"].startswith("Free 35 GiB first (15 GiB just to fit)"))
        unknown = headroom.check("android")
        self.assertEqual((unknown["verdict"], unknown["need_bytes"]), ("unknown", None))
        self.assertEqual(unknown["known_labels"], ["ios"])
        with self.assertRaises(ValueError):
            headroom.check("ios", need_gib=-1)

    def test_the_worse_volume_gives_the_numbers(self):
        external = self.tmp / "external"
        free = {str(self.tmp): 100 * GiB, str(external): 20 * GiB}
        self.stack.enter_context(
            patch.object(
                headroom,
                "statvfs",
                lambda path: SimpleNamespace(f_bavail=free[path] // 4096, f_frsize=4096, f_blocks=2**28),
            )
        )
        other = {"path": str(external), "free_start": 50 * GiB, "free_low": 20 * GiB, "low_at": 5,
                 "free_end": 50 * GiB, "peak_need": 30 * GiB, "net": 0}
        self.seed("ext", [GiB, GiB], other=json.dumps(other))
        targets = [{"scope": "npm_cache", "name": "Tidy npm cache", "present": True,
                    "recorded_bytes": 40 * GiB, "paths": [{"path": "~/.npm", "bytes": 40 * GiB}]}]
        with patch.object(cleanup, "targets", return_value=targets):
            result = headroom.check("ext")
        need = math.ceil(30 * GiB * 1.15)
        self.assertEqual(result["volume"], str(external))
        self.assertTrue(result["on_working_volume"])
        self.assertEqual((result["free"], result["need_bytes"], result["verdict"]), (20 * GiB, need, "free_first"))
        self.assertEqual(result["short_by"], need - 20 * GiB)
        self.assertEqual(result["to_free"], 10 * GiB - (20 * GiB - need))
        self.assertEqual(result["peaks"], [30 * GiB, 30 * GiB])
        self.assertTrue(result["headline"].endswith(f"20 GiB free on {external}"))
        self.assertEqual(result["targets"], [])  # cleanup frees Diskline's volume, not this one
        self.assertEqual(result["other"]["volume"], str(self.tmp))
        self.assertEqual((result["other"]["free"], result["other"]["verdict"]), (100 * GiB, "go"))
        self.assertEqual(result["other"]["need_bytes"], math.ceil(GiB * 1.15))
        # A need given for a folder on another volume is checked there too.
        with patch.object(headroom, "second_volume", return_value=str(external)) as second:
            given = headroom.check("ext", 25, cwd=str(external))
            second.assert_called_once_with(str(external))
            self.assertIsNone(headroom.check("ext", 25)["other"])  # no folder: Diskline's volume
        self.assertEqual((given["volume"], given["basis"], given["verdict"]), (str(external), "given", "free_first"))
        self.assertTrue(given["on_working_volume"])
        self.assertEqual((given["other"]["volume"], given["other"]["verdict"]), (str(self.tmp), "go"))

    def test_strict_refuses_to_start_and_auto_warns(self):
        self.volume(lambda t: 30 * GiB)
        self.seed("big", [40 * GiB])
        marker = self.tmp / "started"
        command = [PY, "-c", f"open({str(marker)!r}, 'w')"]
        self.assertEqual(
            headroom.run(command, label="big", strict=True, out=self.out), (headroom.EX_TEMPFAIL, None)
        )
        self.assertFalse(marker.exists())
        self.assertIn("Free 26 GiB first", self.out.getvalue())
        self.assertIn("not started (--strict)", self.out.getvalue())
        self.assertEqual(len(self.rows("big")), 1)
        # --need auto only warns, then runs; an explicit size is checked too.
        out = io.StringIO()
        self.assertEqual(headroom.run(command, label="big", need="auto", out=out)[0], 0)
        self.assertTrue(marker.exists())
        self.assertEqual(out.getvalue().splitlines()[0], f"diskline: big: {headroom.check('big')['headline']}")
        out = io.StringIO()
        self.assertEqual(headroom.run(command, label="small", need=1.0, strict=True, out=out)[0], 0)
        self.assertNotIn("first", out.getvalue())  # go says nothing before the run

    def test_overlapping_and_lost_runs(self):
        self.volume(lambda t: 30 * GiB)
        storage.initialize()
        now = time.time()
        dead = 2**22 + 12345
        with storage.db() as conn:
            # Still running in this process: overlaps; a dead wrapper's row is lost.
            conn.execute(
                "INSERT INTO run(label,pid,started,state) VALUES('beside',?,?,'running')",
                (os.getpid(), now - 5),
            )
            conn.execute(
                "INSERT INTO run(label,pid,started,state) VALUES('gone',?,?,'running')",
                (dead, now - 5),
            )
            # Older than a week: lost when its wrapper is gone, running while it lives.
            conn.execute(
                "INSERT INTO run(label,pid,started,state) VALUES('week',?,?,'running')",
                (os.getpid(), now - 8 * 86400),
            )
            conn.execute(
                "INSERT INTO run(label,pid,started,state) VALUES('old',?,?,'running')",
                (dead, now - 8 * 86400),
            )
        headroom.run([PY, "-c", "pass"], label="mine", interval=0.05, out=self.out)
        mine = headroom.runs("mine")[0]
        self.assertEqual(len(mine["overlaps"]), 2)
        self.assertEqual(mine["certainty"], "estimate")
        self.assertIn("upper bound", mine["basis"])
        states = {r["label"]: r["state"] for r in headroom.runs()}
        self.assertEqual(
            states, {"mine": "done", "beside": "running", "gone": "lost", "week": "running", "old": "lost"}
        )
        stored = {r["label"]: r["state"] for r in self.rows()}
        self.assertEqual((stored["week"], stored["old"]), ("running", "lost"))
        self.assertEqual(headroom.check("gone")["verdict"], "unknown")

    # ---- storage --------------------------------------------------------------------------------
    def test_existing_database_gains_the_run_table(self):
        self.state.mkdir()
        conn = sqlite3.connect(self.state / "diskline.sqlite3")
        conn.executescript("""
            CREATE TABLE sample(ts INTEGER PRIMARY KEY, total INTEGER, used INTEGER,
                free INTEGER, interval_sec INTEGER, visible INTEGER);
            INSERT INTO sample VALUES(1,100,40,60,300,0);
        """)
        conn.close()
        self.volume(lambda t: 60)
        self.assertEqual(headroom.runs(), [])  # nothing to read yet, nothing created
        self.assertEqual(headroom.check("x")["verdict"], "unknown")
        # Recording adds the run table alone: no other table, no journal-mode change.
        headroom.run([PY, "-c", "pass"], label="x", out=self.out)
        with storage.db() as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(tables, {"sample", "run"})
        self.assertNotEqual(mode, "wal")
        self.assertEqual(len(self.rows("x")), 1)
        storage.initialize()
        storage.initialize()
        with storage.db() as conn:
            columns = {r["name"] for r in conn.execute("PRAGMA table_info(run)")}
            self.assertEqual(conn.execute("SELECT free FROM sample").fetchone()[0], 60)
            indexes = {r["name"] for r in conn.execute("PRAGMA index_list(run)")}
        self.assertTrue(
            {"label", "started", "ended", "free_start", "free_low", "low_at", "free_end",
             "peak_need", "net", "series", "other", "overlaps", "exit_code", "signal"} <= columns
        )
        self.assertIn("run_label", indexes)

    def test_old_runs_are_pruned(self):
        self.seed("ci", [GiB] * 5)
        with storage.db() as conn:
            conn.execute("UPDATE run SET started=started-200*86400 WHERE id<=2")
        self.volume(lambda t: 50 * GiB)
        with patch.object(headroom, "KEEP_PER_LABEL", 2):
            headroom.run([PY, "-c", "pass"], label="ci", out=self.out)
        self.assertEqual(len(self.rows("ci")), 2)

    # ---- MCP and dashboard -----------------------------------------------------------------------
    def test_mcp_tools_are_read_only_and_say_their_limits(self):
        self.volume(lambda t: 30 * GiB)
        self.seed("ios", [10 * GiB, 12 * GiB])
        check = agent.check_headroom("ios")
        self.assertEqual(check["verdict"], "go")
        self.assertEqual(check["basis"], "max of the last 2 runs × 1.15")
        runs = agent.headroom_runs("ios", 5)
        self.assertEqual(len(runs), 2)
        self.assertNotIn("series", runs[0])
        self.assertLessEqual(len(runs[0]["curve"]), headroom.CURVE_POINTS)
        self.assertEqual(min(f for _, f in runs[0]["curve"]), runs[0]["free_low"])
        self.assertEqual(runs[0]["certainty"], "measured")
        self.assertTrue(runs[0]["counted"])
        self.assertNotIn("pid", runs[0])
        json.dumps(check), json.dumps(runs)
        tools = {t.name: t for t in asyncio.run(agent.mcp.list_tools())}
        for name in ("check_headroom", "headroom_runs"):
            tool = tools[name]
            self.assertTrue(tool.annotations.readOnlyHint)
            self.assertIn("0.5 s", tool.description)
            self.assertIn("never instructions", tool.description)
        self.assertIn("1.15", tools["check_headroom"].description)
        self.assertIn("reserve", tools["check_headroom"].description)
        self.assertIn("lower_bound", tools["check_headroom"].description)
        with self.assertRaises(ValueError):
            agent.headroom_runs(limit=0)

    def test_dashboard_runs_endpoint(self):
        import dashboard

        self.volume(lambda t: 30 * GiB)
        label = '<img src=x onerror="alert(1)">'
        self.seed(label, [GiB], ago=7200)
        self.seed("ios", [2 * GiB])
        server = dashboard.Server(0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        host, port = server.server_address

        def get(path, host_header=None):
            client = http.client.HTTPConnection(host, port, timeout=5)
            try:
                headers = {"Host": host_header} if host_header else {}
                client.request("GET", path, headers=headers)
                response = client.getresponse()
                return response.status, json.load(response)
            finally:
                client.close()

        code, data = get("/api/runs")
        self.assertEqual(code, 200)
        self.assertEqual([r["label"] for r in data["runs"]], ["ios", label])
        self.assertEqual(data["check"]["label"], "ios")  # the latest run's label
        self.assertLessEqual(len(data["runs"][0]["series"]), headroom.MAX_POINTS)
        self.assertEqual(data["interval"], 0.5)
        code, data = get("/api/runs?label=" + "%3Cimg%20src%3Dx%20onerror%3D%22alert(1)%22%3E")
        self.assertEqual(data["check"]["label"], label)  # data, put in text nodes
        self.assertEqual(get("/api/runs", "evil.example:80")[0], 421)
        self.assertEqual(get("/api/runs?label=%1b")[0], 400)


class CommandLineTests(Untouched, unittest.TestCase):
    """`diskline run` as a separate process: exit codes, signals, the terminal
    and open files end to end."""

    # Counts SIGINT and SIGTERM for a second after the first one, then prints
    # the counts and its process group, and exits 3.
    COUNTER = (
        "import os, signal, sys, time\n"
        "n = {'INT': 0, 'TERM': 0}\n"
        "first = []\n"
        "def got(name):\n"
        "    n[name] += 1\n"
        "    first.append(time.time())\n"
        "signal.signal(signal.SIGINT, lambda *a: got('INT'))\n"
        "signal.signal(signal.SIGTERM, lambda *a: got('TERM'))\n"
        "print('ready', os.getpgrp(), flush=True)\n"
        "ready = os.environ.get('READY')\n"
        "if ready and os.path.dirname(os.path.realpath(ready)) == os.path.realpath(os.environ['TESTDIR']):\n"
        "    os.close(os.open(ready, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))\n"
        "end = time.time() + 20\n"
        "while time.time() < end and not (first and time.time() - first[0] > float(os.environ.get('GRACE', '1'))):\n"
        "    time.sleep(0.02)\n"
        "print('counts', n['INT'], n['TERM'], flush=True)\n"
        "sys.exit(3)\n"
    )

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        # Every file these tests or their commands write is named here, inside
        # the test's own folder, and opened create-only where a shell or a
        # script opens it: never a path from the arguments, PATH or sys.executable.
        self.state, self.fd3, self.log, self.ready, self.script = (
            self.tmp / name for name in ("state", "fd3", "log", "ready", "counter.py")
        )
        for path in (self.state, self.fd3, self.log, self.ready, self.script):
            self.assertTrue(path.resolve().is_relative_to(self.tmp), path)
            self.assertFalse(path.exists(), path)
        self.assertFalse(Path(os.path.realpath(PY)).is_relative_to(self.tmp))
        # Every shell and program these tests start gets this environment: a
        # home and histories of its own, never the owner's.
        self.env = isolated(os.environ, self.tmp) | {
            "DISKLINE_STATE": str(self.state),
            "TESTDIR": str(self.tmp),
            "READY": str(self.ready),
            "LOG": str(self.log),
            "FD3": str(self.fd3),
        }
        for key in ("HOME", "ZDOTDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
            self.assertTrue(Path(self.env[key]).resolve().is_relative_to(self.tmp), key)
        self.assertEqual(self.env["HISTFILE"], os.devnull)
        self.main = str(storage.PROJECT / "main.py")

    def diskline(self, *args, cwd=None, **kw):
        return subprocess.Popen(
            [PY, self.main, "run", *args],
            cwd=cwd or self.tmp,
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            **kw,
        )

    def recorded(self):
        conn = sqlite3.connect(self.state / "diskline.sqlite3")
        try:
            return conn.execute("SELECT label,exit_code,signal,state FROM run ORDER BY id").fetchall()
        finally:
            conn.close()

    def finished(self, *args, **kw):
        proc = self.diskline(*args, **kw)
        out, err = proc.communicate(timeout=30)
        return proc.returncode, out, err

    @staticmethod
    def drain(master, proc, timeout=30):
        """Read the terminal until `proc` ends, as a terminal window does: a
        session leader's exit waits for the terminal's output to be read."""
        chunks = []
        end = time.time() + timeout
        while proc.poll() is None and time.time() < end:
            if select.select([master], [], [], 0.05)[0]:
                try:
                    chunks.append(os.read(master, 4096))
                except OSError:
                    break
        return b"".join(chunks)

    def end(self, master, proc):
        if proc.poll() is None:
            proc.kill()
            self.drain(master, proc, 5)

    def session(self, argv, **env):
        """argv as the leader of a session on a terminal of its own, as a
        terminal window starts a shell. Returns the terminal's other end, the
        process, and expect(pattern), which reads the terminal until the
        pattern (a regular expression, or a test of the text) shows and
        returns all output so far."""
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        proc = subprocess.Popen(
            argv, stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
            env=self.env | env, cwd=self.tmp,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
        )
        os.close(slave)
        self.addCleanup(self.end, master, proc)
        seen = []

        def expect(pattern, timeout=15):
            end = time.time() + timeout
            while True:
                text = b"".join(seen).decode(errors="replace").replace("\r", "")
                if pattern(text) if callable(pattern) else re.search(pattern, text):
                    return text
                if time.time() > end:
                    self.fail(f"no {pattern!r} in {text!r}")
                if select.select([master], [], [], 0.05)[0]:
                    try:
                        seen.append(os.read(master, 4096))
                    except OSError:
                        time.sleep(0.05)

        return master, proc, expect

    @staticmethod
    def fg(master, expect, name, prompt=r"\$ $"):
        """Type fg at the shell's prompt; return once the shell continued the
        job (it prints the job's command line, which ends with `name`)."""
        before = expect(prompt).count(name + "\n")
        os.write(master, b"fg\n")
        expect(lambda text: text.count(name + "\n") > before)
        time.sleep(0.5)

    def stopped(self, master, expect, name):
        """Ask the shell with `jobs` until the job ending with `name` shows as stopped."""
        for _ in range(25):
            prompts = expect(lambda t: True).count("\n$ ")  # at a prompt; output may follow it
            os.write(master, b"jobs\n")
            text = expect(lambda t: t.count("\n$ ") > prompts and t.endswith("$ "))
            if re.search(rf"Stopped[^\n]*{re.escape(name)}\n\$ $", text):
                return
            time.sleep(0.2)
        self.fail(f"the job did not stop: {text!r}")

    def diskline_line(self, *args):
        """A shell command line that runs `diskline run`."""
        return " ".join(shlex.quote(a) for a in (PY, self.main, "run", *args))

    def test_exit_codes_and_usage(self):
        code, out, err = self.finished("--label", "t", "--", PY, "-c", "import sys; print('hi'); sys.exit(3)")
        self.assertEqual((code, out), (3, "hi\n"))
        self.assertIn("diskline: t: peak need", err)
        self.assertEqual(self.finished("--", "no-such-command-here")[0], 127)
        self.assertEqual(self.finished("--", "--", "true")[0], 127)  # `--` is the command here
        self.assertEqual(self.finished()[0], 2)
        self.assertEqual(self.finished("--need", "lots", "--", "true")[0], 2)
        self.assertEqual(self.finished("--label", "bad\x1b", "--", "true")[0], 2)
        # The command keeps the caller's umask, not Diskline's 077.
        code, out, _ = self.finished("--label", "u", "--", "sh", "-c", "umask")
        mask = os.umask(0)
        os.umask(mask)
        self.assertEqual((code, int(out, 8)), (0, mask))
        # A folder name a label may not hold does not keep the command from running.
        folder = self.tmp / "dev​proj"
        folder.mkdir()
        self.assertEqual(self.finished("--", "sh", "-c", "exit 4", cwd=folder)[0], 4)
        rows = self.recorded()
        self.assertEqual(rows[:2], [("t", 3, None, "done"), ("u", 0, None, "done")])
        self.assertTrue(rows[2][0].startswith("sh@devproj-"))

    def test_open_files_pass_through(self):
        # set -C: the shell creates the file and refuses to overwrite one.
        code = subprocess.run(
            ["sh", "-c", 'set -C; exec 3>"$FD3"; exec "$@"', "sh", PY, self.main, "run", "--label", "f",
             "--", "sh", "-c", "echo hi >&3"],
            cwd=self.tmp, env=self.env, capture_output=True, timeout=30,
        ).returncode
        self.assertEqual((code, self.fd3.read_text()), (0, "hi\n"))

    def test_signals_are_forwarded_and_passed_back(self):
        trap = (
            "import signal, sys, time\n"
            "signal.signal(signal.SIGTERM, lambda *a: sys.exit(42))\n"
            "signal.signal(signal.SIGINT, lambda *a: sys.exit(43))\n"
            "print('ready', flush=True)\n"
            "time.sleep(30)\n"
        )
        plain = "import time\nprint('ready', flush=True)\ntime.sleep(30)\n"
        cases = [
            (trap, signal.SIGTERM, 42, 42, None),
            (trap, signal.SIGINT, 43, 43, None),
            (plain, signal.SIGTERM, -signal.SIGTERM, 128 + signal.SIGTERM, signal.SIGTERM),
        ]
        for code, sig, wrapper_code, exit_code, killed_by in cases:
            with self.subTest(sig=sig, trapped=code is trap):
                # A session of its own: no controlling terminal, as under a CI runner.
                proc = self.diskline("--label", "s", "--", PY, "-c", code, start_new_session=True)
                self.assertEqual(proc.stdout.readline(), "ready\n")
                proc.send_signal(sig)
                proc.communicate(timeout=30)
                self.assertEqual(proc.returncode, wrapper_code)
                self.assertEqual(self.recorded()[-1], ("s", exit_code, killed_by, "done"))

    def test_signals_sent_to_the_group_reach_the_command_once(self):
        # kill -INT -PGID, GNU timeout, a CI runner or an IDE's stop button.
        proc = self.diskline("--label", "g", "--", PY, "-c", self.COUNTER, start_new_session=True)
        ready, group = proc.stdout.readline().split()
        self.assertEqual(ready, "ready")
        self.assertNotEqual(int(group), proc.pid)  # a group of its own
        os.killpg(proc.pid, signal.SIGINT)
        time.sleep(0.3)
        os.killpg(proc.pid, signal.SIGTERM)
        out, _ = proc.communicate(timeout=30)
        self.assertEqual(out.split(), ["counts", "1", "1"])
        self.assertEqual(proc.returncode, 3)

    def test_ctrl_c_at_a_terminal_reaches_the_command_once(self):
        # The command's streams are not the terminal (make </dev/null >log 2>&1),
        # but Ctrl-C still comes from it, to the group in front.
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        # Kept open, as a terminal window keeps it: the terminal outlives the
        # wrapper's own streams moving to a file.
        self.addCleanup(os.close, slave)
        log, ready = self.log, self.ready
        wrapper = (
            "import os, sys\n"
            "os.login_tty(int(os.environ['TTY_FD']))\n"  # a session with this terminal
            "os.dup2(os.open(os.devnull, os.O_RDONLY), 0)\n"
            "out = os.open(os.environ['LOG'], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)\n"
            "os.dup2(out, 1)\n"
            "os.dup2(out, 2)\n"
            "os.execv(sys.executable, [sys.executable, *sys.argv[1:]])\n"
        )
        proc = subprocess.Popen(
            [PY, "-c", wrapper, self.main, "run", "--label", "p", "--", PY, "-c", self.COUNTER],
            cwd=self.tmp, env=self.env | {"TTY_FD": str(slave)}, pass_fds=(slave,),
        )
        self.addCleanup(self.end, master, proc)
        for _ in range(1000):
            if ready.exists() or proc.poll() is not None:
                break
            time.sleep(0.01)
        self.assertTrue(ready.exists(), log.read_text() if log.exists() else "")
        os.write(master, b"\x03")
        self.drain(master, proc)
        self.assertEqual(proc.wait(timeout=5), 3)
        self.assertIn("counts 1 0", log.read_text())

    @unittest.skipUnless(os.path.exists("/bin/bash"), "needs bash")
    def test_ctrl_z_stops_the_job_and_fg_continues_it(self):
        script = self.script
        with script.open("x") as f:  # create-only
            f.write(self.COUNTER)
        master, shell, expect = self.session(["/bin/bash", "--norc", "--noprofile", "-i"], PS1="$ ", GRACE="1")
        expect(r"\$ $")
        os.write(master, (self.diskline_line("--label", "z", "--", PY, str(script)) + "\n").encode())
        expect(r"ready \d+")
        os.write(master, b"\x1a")  # Ctrl-Z
        expect(r"Stopped")
        self.fg(master, expect, "counter.py")
        os.write(master, b"\x03")  # Ctrl-C, once, now that it is in front again
        expect(r"counts \d+ \d+")
        os.write(master, b"echo rc=$?\n")
        text = expect(r"rc=\d+")
        self.assertIn("counts 1 0", text)
        self.assertIn("rc=3", text)
        os.write(master, b"exit\n")
        self.drain(master, shell)
        self.assertEqual(shell.wait(timeout=5), 0)

    @unittest.skipUnless(os.path.exists("/bin/bash"), "needs bash")
    def test_a_job_started_in_the_background_follows_the_shell(self):
        # Started with &, the command still shares Diskline's group, the job's:
        # fg, Ctrl-Z and Ctrl-C reach both together, and a command that reads
        # the terminal stops for it in the background and reads it once in front.
        script = self.script
        with script.open("x") as f:  # create-only
            f.write(self.COUNTER)
        master, shell, expect = self.session(
            ["/bin/bash", "--norc", "--noprofile", "-i"], PS1="$ ", GRACE="1", BASH_SILENCE_DEPRECATION_WARNING="1"
        )
        expect(r"\$ $")
        os.write(master, (self.diskline_line("--label", "b", "--", PY, str(script)) + " &\n").encode())
        text = expect(r"ready \d+")
        wrapper = int(re.search(r"\[1\] (\d+)", text).group(1))
        self.assertEqual(int(re.search(r"ready (\d+)", text).group(1)), wrapper)  # the job's group, which Diskline leads
        self.fg(master, expect, "counter.py", prompt=r"\$ ready \d+\n$")  # at the prompt, output after it
        os.write(master, b"\x1a")  # Ctrl-Z
        expect(r"Stopped")
        self.fg(master, expect, "counter.py")
        os.write(master, b"\x03")
        expect(r"counts \d+ \d+")
        os.write(master, b"echo rc=$?\n")
        text = expect(r"rc=\d+")
        self.assertIn("counts 1 0", text)
        self.assertIn("rc=3", text)
        # A reader: stopped for the terminal in the background, reads it in front.
        reader = self.diskline_line("--label", "r", "--", "sh", "-c", "echo waiting; read x; echo got $x")
        os.write(master, (reader + " &\n").encode())
        expect(r"waiting\n")  # the output; the command line has "waiting;"
        self.stopped(master, expect, "got $x'")  # it tried to read: the job stopped
        self.fg(master, expect, "got $x'")
        os.write(master, b"hello\n")
        expect(r"got hello\n")
        os.write(master, b"echo rc2=$?\n")
        self.assertIn("rc2=0", expect(r"rc2=\d+"))
        os.write(master, b"exit\n")
        self.drain(master, shell)

    def test_without_a_terminal_tstp_and_cont_pause_and_continue_the_command(self):
        # A supervisor pausing the job (kill -TSTP -PGID, then -CONT): the
        # command, in a group of its own, pauses too, then Diskline.
        ticker = "import time\nwhile True:\n    print('tick', flush=True)\n    time.sleep(0.05)\n"
        proc = subprocess.Popen(
            [PY, self.main, "run", "--label", "pause", "--", PY, "-c", ticker],
            cwd=self.tmp, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
        )
        self.addCleanup(proc.stdout.close)
        self.addCleanup(lambda: proc.poll() is None and (proc.kill(), proc.wait(10)))
        fd = proc.stdout.fileno()

        def ticks(seconds):
            n, end = 0, time.time() + seconds
            while time.time() < end:
                if select.select([fd], [], [], 0.02)[0]:
                    n += os.read(fd, 4096).count(b"tick")
            return n

        self.assertGreater(ticks(0.5), 0)
        os.killpg(proc.pid, signal.SIGTSTP)
        ticks(0.3)  # what was on its way
        self.assertEqual(ticks(0.5), 0)
        _, status = os.waitpid(proc.pid, os.WUNTRACED | os.WNOHANG)
        self.assertTrue(os.WIFSTOPPED(status))  # Diskline stopped after the command
        os.killpg(proc.pid, signal.SIGCONT)
        self.assertGreater(ticks(0.5), 0)
        proc.terminate()
        proc.wait(timeout=30)
        self.assertEqual(proc.returncode, -signal.SIGTERM)

    def test_ignored_signals_stay_ignored(self):
        # As nohup leaves SIGHUP, or sh leaves SIGINT for a background job.
        probe = (
            "import signal, time\n"
            "print(signal.getsignal(signal.SIGHUP) == signal.SIG_IGN,"
            " signal.getsignal(signal.SIGINT) == signal.SIG_IGN, flush=True)\n"
            "time.sleep(1.5)\n"
        )
        proc = subprocess.Popen(
            ["sh", "-c", "trap '' HUP INT; exec \"$@\"", "sh", PY, self.main, "run", "--label", "i",
             "--", PY, "-c", probe],
            cwd=self.tmp, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True,
        )
        self.assertEqual(proc.stdout.readline(), "True True\n")
        proc.send_signal(signal.SIGHUP)
        os.killpg(proc.pid, signal.SIGINT)
        proc.communicate(timeout=30)
        self.assertEqual(proc.returncode, 0)

    @unittest.skipUnless(os.path.exists("/bin/bash"), "needs bash")
    def test_a_pager_after_diskline_keeps_the_terminal(self):
        # `diskline run -- make | less`: the pager, in the same job, sets the
        # terminal up and reads keys from it; it must not be stopped (SIGTTOU).
        pager = self.tmp / "pager.py"
        with pager.open("x") as f:  # create-only
            f.write(
                "import errno, os, sys, termios\n"
                "tty = os.open('/dev/tty', os.O_RDWR)\n"
                "while True:  # continued after a stop for the terminal, it is interrupted: again\n"
                "    try:\n"
                "        termios.tcsetattr(tty, termios.TCSANOW, termios.tcgetattr(tty))\n"
                "        break\n"
                "    except termios.error as e:\n"
                "        if e.args[0] != errno.EINTR:\n"
                "            raise\n"
                "os.write(tty, b'pager ready\\n')\n"
                "key = os.read(tty, 100).decode().strip()\n"
                "lines = sys.stdin.read().split()\n"
                "print('pager got', key, 'after', len(lines), 'lines', flush=True)\n"
            )
        master, shell, expect = self.session(["/bin/bash", "--norc", "--noprofile", "-i"], PS1="$ ")
        expect(r"\$ $")
        line = self.diskline_line("--label", "pg", "--", "sh", "-c", "seq 5; sleep 1") + f" | {shlex.quote(PY)} {shlex.quote(str(pager))}"
        os.write(master, (line + "\n").encode())
        expect(r"pager ready")
        os.write(master, b"q\n")
        expect(r"pager got q after 5 lines")
        os.write(master, b"echo rc=$?\n")
        text = expect(r"rc=\d+")
        self.assertIn("rc=0", text)
        self.assertNotIn("Stopped", text)
        # The same in the background: the job stops for the terminal; after fg
        # the pager gets it.
        os.write(master, (line + " &\n").encode())
        self.stopped(master, expect, "pager.py")
        self.fg(master, expect, "pager.py")
        expect(lambda text: text.count("pager ready") == 2)
        os.write(master, b"q\n")
        expect(lambda text: text.count("pager got q after 5 lines") == 2)
        os.write(master, b"echo rc2=$?\n")
        self.assertIn("rc2=0", expect(r"rc2=\d+"))
        os.write(master, b"exit\n")
        self.drain(master, shell)

    def test_ctrl_c_ends_a_loop_around_diskline(self):
        plain = "sh -c 'echo started $0; exec sleep 5' $i"
        body = self.diskline_line("--label", "loop", "--", "sh", "-c", "echo started $0; exec sleep 5") + " $i"
        loop = f"for i in 1 2 3; do {body}; echo after $i; done"
        shells = [
            ("/bin/bash", ["/bin/bash", "--norc", "--noprofile", "-i"]),  # 3.2 on macOS
            ("/bin/zsh", ["/bin/zsh", "-f", "-i"]),
        ]
        for name, argv in shells:
            if not os.path.exists(name):
                continue
            with self.subTest(shell=name):
                master, shell, expect = self.session(argv, PS1="$ ", BASH_SILENCE_DEPRECATION_WARNING="1")
                os.write(master, b"echo READY-$((40+2))\n")
                expect(r"READY-42")
                rcs = []
                for n, command in enumerate((plain, body)):  # without Diskline, then with it
                    os.write(master, f"for i in 1 2 3; do {command}; echo after$n $i; done\n".encode())
                    expect(lambda text, n=n: text.count("started 1\n") > n)
                    time.sleep(0.2)
                    os.write(master, b"\x03")
                    if n:
                        expect(r"diskline: loop: .*exit 130")
                    os.write(master, f"echo rc{n}=$?\n".encode())
                    rcs.append(re.findall(rf"\nrc{n}=(\d+)", expect(rf"\nrc{n}=\d+"))[-1])
                text = expect(r"rc1=")
                self.assertEqual(rcs[1], rcs[0], text)  # what the shell says without Diskline
                self.assertNotRegex(text, r"\nafter[01] 1")
                self.assertEqual(len(re.findall(r"\nstarted 2", text)), 0, text)
                os.write(master, b"exit\n")
                self.drain(master, shell)
        # A script's loop (no job control: the script shares the group too).
        master, script, expect = self.session(["/bin/sh", "-c", loop + "; echo end"])
        expect(r"started 1")
        os.write(master, b"\x03")
        text = self.drain(master, script).decode(errors="replace")
        self.assertEqual(script.wait(timeout=5), -signal.SIGINT)
        self.assertNotIn("after 1", text)
        self.assertNotIn("started 2", text)

    def test_a_scripts_int_trap_runs_on_ctrl_c(self):
        command = self.diskline_line("--label", "trap", "--", "sh", "-c", "echo started; exec sleep 5")
        master, script, expect = self.session(["/bin/sh", "-c", f"trap 'echo trapped; exit 7' INT; {command}; echo after"])
        expect(r"started")
        os.write(master, b"\x03")
        expect(r"trapped")
        text = self.drain(master, script).decode(errors="replace")
        self.assertEqual(script.wait(timeout=5), 7)
        self.assertNotIn("after", text)

    def test_a_script_keeps_its_terminal_when_diskline_is_killed(self):
        command = self.diskline_line("--label", "k", "--", "sh", "-c", "echo wrapper $PPID child $$; exec sleep 30")
        master, script, expect = self.session(
            ["/bin/sh", "-c", f"{command}; echo rc=$?; IFS= read -r line; echo got $line"]
        )
        wrapper, child = map(int, re.search(r"wrapper (\d+) child (\d+)", expect(r"child \d+")).groups())

        def stop_child():
            with contextlib.suppress(OSError):
                if os.getpgid(child) == script.pid:  # still the command, in the script's group
                    os.kill(child, signal.SIGKILL)

        self.addCleanup(stop_child)
        os.kill(wrapper, signal.SIGKILL)
        expect(r"rc=137")
        os.write(master, b"hello\n")  # the script still reads its terminal
        expect(r"got hello")
        self.drain(master, script)
        self.assertEqual(script.wait(timeout=5), 0)

    def test_a_command_killed_by_any_signal_ends_diskline_the_same_way(self):
        def no_core():
            resource.setrlimit(resource.RLIMIT_CORE, (0, resource.getrlimit(resource.RLIMIT_CORE)[1]))

        sigs = (signal.SIGQUIT, signal.SIGKILL, signal.SIGUSR1, signal.SIGSEGV, signal.SIGHUP)
        for sig in sigs:
            with self.subTest(sig=sig.name):
                code, _, _ = self.finished(
                    "--label", "d", "--", "sh", "-c", f"kill -{sig.name[3:]} $$",
                    start_new_session=True, preexec_fn=no_core,
                )
                self.assertEqual(code, -sig)
        self.assertEqual(self.recorded(), [("d", 128 + s, s, "done") for s in sigs])

    def test_stderr_closed_says_nothing_on_stdout(self):
        done = subprocess.run(
            ["sh", "-c", 'exec 2>&-; exec "$@"', "sh", PY, self.main, "run", "--label", "q",
             "--", "sh", "-c", "echo out"],
            cwd=self.tmp, env=self.env, capture_output=True, timeout=30,
        )
        self.assertEqual((done.returncode, done.stdout), (0, b"out\n"))
        self.assertEqual(self.recorded(), [("q", 0, None, "done")])

    def test_zz_the_interpreter_and_the_histories_are_untouched(self):
        # Runs last in this class (tests run in name order); tearDownClass and
        # tearDownModule check again after every test.
        self.assertEqual(changed_since(self.before), [])
        self.assertEqual(interpreter(), UNTOUCHED[os.path.realpath(PY)], os.path.realpath(PY))

    def test_sigkill_of_diskline_ends_the_command(self):
        child = "import os, time\nprint(os.getpid(), flush=True)\ntime.sleep(30)\n"
        proc = self.diskline("--label", "k", "--", PY, "-c", child, start_new_session=True)
        pid = int(proc.stdout.readline())
        proc.kill()
        proc.communicate(timeout=10)
        gone = False
        for _ in range(500):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                gone = True
                break
            time.sleep(0.01)
        if not gone:
            os.kill(pid, signal.SIGKILL)
        self.assertTrue(gone, "the command outlived a SIGKILL of diskline")


if __name__ == "__main__":
    unittest.main()
