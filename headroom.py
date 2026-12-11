"""Headroom: a command's low-water mark of free space, and a check before the next run.

`diskline run -- <command>` runs the command as if Diskline were not there (same
terminal, environment, folder, umask, open files, ignored signals and exit code)
while a thread reads free space with statvfs(3) every half second, the way
`/usr/bin/time -l` reports a process's maximum resident size: what matters is the
peak, not the end. The five-minute samples miss a build that fills 30 GiB and
frees it again in four minutes; a sampler can only see dips at least as long as
its interval (Nyquist-Shannon), so 0.5 s catches what a build does, at the cost
of one system call per volume.

With a terminal, in front or in the background, the command stays in
Diskline's process group, as /usr/bin/time leaves it: Ctrl-C, Ctrl-\\ and Ctrl-Z
reach the whole group from the terminal (a pipeline's pager, a script and its
traps included), and the shell's fg and bg move both, so Diskline passes none of
them on and never moves the terminal. Without a terminal the command gets a
group of its own and Diskline passes each signal it catches on once; a guard
shell leading that group kills it if Diskline dies first (SIGKILL cannot be
passed on).

Each run stores free space at start, at its lowest (and when) and at the end,
and a series of at most 200 points that keeps each bucket's lowest and highest
point (M4-style min/max bucketing, Jugel et al. 2014), so the low-water mark
survives downsampling. `check` predicts the next run's need as the Kubernetes
Vertical Pod Autoscaler recommends memory: a high percentile of observed peaks
plus a safety margin (here the max of the last 10 runs, raised to the P95 once
there are 20, times 1.15), and compares it with free space now and the alert
reserve.

Nothing here deletes anything or runs anything but the owner's own command.
Diskline's own failures (a busy or broken database, a stalled mount) are
reported and never change what the command does or its exit code.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import shlex
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import unicodedata

import storage
from storage import db

MiB = 2**20
GiB = 2**30
INTERVAL = 0.5  # seconds between statvfs samples
FIRST_SAMPLE = 0.5  # seconds to wait for free space at the start before starting
STOP_WAIT = 1.0  # seconds to wait for the last reading once the command ended
CHECK_TIMEOUT = 5  # seconds the check before a run may take
DB_TIMEOUT = 2  # seconds to wait for a busy database
RECORD_LIMIT = 3  # seconds recording may take once the command ended
MAX_POINTS = 200  # stored series per volume
CURVE_POINTS = 24  # the series MCP callers get
BUFFER = 20000  # raw samples kept in memory before they are compacted
RECENT = 10  # need: the largest peak of the last 10 runs ...
PERCENTILE_RUNS = 20  # ... raised to the 95th percentile once there are 20
WINDOW = 100  # runs the percentile looks at
MARGIN = 1.15
MIN_SAMPLES = 4  # fewer: a short dip can fall between samples
FULL = 256 * MiB  # lowest free under this: the run may have filled the disk
SAME_SPACE = 64 * MiB  # two volumes this close in free space share it (APFS)
KEEP_DAYS = 180
KEEP_PER_LABEL = 100
LOST_AFTER = 7 * 86400  # a run still "running" this long ago, by a dead wrapper, was lost
LABEL_LIMIT = 64
COMMAND_LIMIT = 160
ARG_LIMIT = 48
EX_TEMPFAIL = 75  # sysexits(3): temporary failure, try again later
# Signals Diskline catches while the command runs. Without a terminal the
# command is in a group of its own and gets INT, TERM, HUP and QUIT through its
# group (a CI runner or `kill -INT -PGID` signal Diskline's group, which no
# longer holds it), USR1 and USR2, which mean something only to the program they
# are sent to, as itself, and TSTP and CONT through its group (a supervisor
# pausing and continuing the job). Sharing Diskline's group with a terminal, it
# already got INT, QUIT and HUP with the group and stops and continues with it,
# so Diskline passes on only TERM, USR1 and USR2, which are sent to a process.
# Signals the caller ignores stay ignored (the command inherits that), and INT,
# TERM, HUP or QUIT before the command started keeps it from starting.
GROUP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
OWN_SIGNALS = (signal.SIGUSR1, signal.SIGUSR2)
FORWARDED = GROUP_SIGNALS + OWN_SIGNALS
PAUSE_SIGNALS = (signal.SIGTSTP, signal.SIGCONT)
# What the terminal (Ctrl-C, Ctrl-\, a hangup) or the shell on a hangup sends a
# whole job: not passed on when the command shares the group. (`kill %1` and
# `timeout` send TERM to the whole job too, but TERM usually comes to Diskline
# alone, so it is passed on: from them the command gets it twice.)
WHOLE_JOB = (signal.SIGINT, signal.SIGQUIT, signal.SIGHUP)
# Signals that do not end a process. A command killed by any other one (SIGKILL,
# SIGQUIT and SIGSEGV included): Diskline kills itself the same way after
# recording (without a core dump of its own), so a calling shell or script sees
# the signal, as it would without Diskline, and stops a loop on Ctrl-C.
NOT_ENDING = {
    getattr(signal, name)
    for name in ("SIGCHLD", "SIGCONT", "SIGURG", "SIGWINCH", "SIGINFO", "SIGTSTP", "SIGTTIN", "SIGTTOU", "SIGSTOP")
    if hasattr(signal, name)
}
# Leads the command's group; kills the group if Diskline dies without saying
# "done" (killed with SIGKILL), as the group would have been killed with it.
GUARD = (
    "trap '' INT TERM HUP QUIT TSTP TTIN TTOU USR1 USR2; "
    'IFS= read -r line; [ "$line" = done ] || kill -s KILL 0'
)
HIDDEN = "…"
SAFE_OPTION = re.compile(r"--?[A-Za-z][A-Za-z0-9-]{0,30}")
SCRIPT_OPTIONS = ("-c", "-e", "--command", "--eval", "--exec")
INTERPRETERS = ("sh", "bash", "zsh", "dash", "ksh", "fish", "python", "node", "ruby", "perl",
                "php", "osascript", "pwsh", "deno", "bun", "lua", "tclsh", "env")
# The subcommands (or common targets) a command's first plain word may be kept
# as, per tool: git commit, npm run, cargo build, make all. Any other first word,
# and every word of any other program, may be anything, a password included
# (git hunter2, sshpass hunter2 ssh, mysql -u root hunter2), so it shows as ….
_SUBCOMMANDS = (
    ("git", """add am apply archive bisect blame branch checkout cherry-pick clean clone commit
        config describe diff fetch format-patch gc grep init lfs log merge mv pull push rebase
        reflog remote reset restore revert rm show stash status submodule switch tag worktree"""),
    ("npm pnpm yarn bun", """add audit build ci create dlx exec i init install link list ls
        outdated pack publish remove run start test uninstall update x"""),
    ("cargo", "b bench build c check clean clippy doc fetch fmt install publish r run t test tree update"),
    ("rustup", "component default install show target toolchain update"),
    ("go", "build clean env fmt generate get install mod run test tool vet version work"),
    ("swift", "build package run test"),
    ("xcodebuild", "analyze archive build build-for-testing clean test test-without-building"),
    ("make gmake ninja", "all build check clean dist distclean docs install lint release test"),
    ("bazel bazelisk buck2", "build clean coverage fetch info query run test"),
    ("gradle gradlew", "assemble build bundle check clean install lint publish run test"),
    ("mvn mvnw", "clean compile deploy install package site test validate verify"),
    ("dotnet", "add build clean new pack publish restore run test"),
    ("flutter", "analyze build clean create doctor pub run test"),
    ("dart", "analyze compile format pub run test"),
    ("pod", "install repo update"),
    ("bundle", "exec install update"),
    ("rake", "build default release spec test"),
    ("poetry", "add build install lock publish remove run update"),
    ("uv", "add build lock pip publish remove run sync tool venv"),
    ("pip pip3", "download freeze install list show uninstall wheel"),
    ("brew", "bundle cleanup info install list reinstall uninstall update upgrade"),
    ("docker podman", """build buildx compose container exec image images login logout network
        ps pull push rm rmi run start stop system tag volume"""),
    ("kubectl", "apply config create delete describe exec get logs port-forward rollout scale"),
    ("helm", "dependency install lint package repo template uninstall upgrade"),
    ("terraform tofu", "apply destroy fmt import init output plan state validate"),
    ("mix", "compile deps.get format release run test"),
    ("composer", "dump-autoload install require update"),
    ("deno", "compile fmt lint run task test"),
    ("nx turbo", "affected build lint run serve test"),
)
SUBCOMMANDS = {tool: frozenset(words.split()) for tools, words in _SUBCOMMANDS for tool in tools.split()}
VERDICTS = ("go", "tight", "free_first", "unknown")


def statvfs(path):
    return os.statvfs(path)


def free_bytes(path):
    """Space available to this user, as df shows it."""
    st = statvfs(path)
    return st.f_bavail * st.f_frsize


def mount_of(path):
    """Mount point of the file system holding `path`."""
    path = os.path.realpath(path)
    device = os.stat(path).st_dev
    while path != "/":
        up = os.path.dirname(path)
        if os.stat(up).st_dev != device:
            break
        path = up
    return path


def shares_space(a, b):
    """Two statvfs results from one pool of free space, as APFS volumes of one
    container are: the same size and the same free space."""
    blocks = getattr(a, "f_blocks", None)
    return (
        blocks is not None
        and blocks == getattr(b, "f_blocks", None)
        and a.f_frsize == b.f_frsize
        and abs(a.f_bavail - b.f_bavail) * a.f_frsize < SAME_SPACE
    )


def second_volume(cwd):
    """The working folder's file system when it is not Diskline's and does not
    share its free space; None otherwise."""
    try:
        if os.stat(cwd).st_dev == os.stat(storage.VOLUME).st_dev:
            return None
        mount = mount_of(cwd)
        if shares_space(statvfs(storage.VOLUME), statvfs(mount)):
            return None
    except OSError:
        return None
    return mount


def quiet():
    """Block the caught signals in a helper thread, so the kernel hands them
    to the main thread, whose wait for the command they interrupt."""
    signal.pthread_sigmask(signal.SIG_BLOCK, FORWARDED + PAUSE_SIGNALS)


def say(out, text):
    """A line for the owner; a closed or broken stream never ends the run, and
    no stream at all (stderr closed when Diskline started) drops it."""
    if out is None:
        return
    try:
        print(text, file=out, flush=True)
    except Exception:
        pass


# ---- downsampling ----------------------------------------------------------------
def downsample(points, limit=MAX_POINTS):
    """At most `limit` (time, value) points: the first, the last, and the lowest
    and highest of each time bucket in between (min/max bucketing, as M4 keeps
    per pixel column). The overall lowest point is always one of them, which
    Largest-Triangle-Three-Buckets (Steinarsson 2013) does not promise."""
    points = [tuple(p) for p in points]
    if len(points) <= limit:
        return points
    first, last, inner = points[0], points[-1], points[1:-1]
    buckets = max(1, (limit - 2) // 2)
    t0, span = inner[0][0], (inner[-1][0] - inner[0][0]) or 1
    grouped = [[] for _ in range(buckets)]
    for p in inner:
        grouped[min(buckets - 1, int((p[0] - t0) / span * buckets))].append(p)
    out = [first]
    for chunk in grouped:
        if not chunk:
            continue
        low = min(chunk, key=lambda p: p[1])
        high = max(chunk, key=lambda p: p[1])
        out.extend(sorted({low, high}))
    out.append(last)
    return out


# ---- sampling ----------------------------------------------------------------------
class Sampler:
    """statvfs of each path every `interval` seconds in a daemon thread, with
    the exact lowest value kept apart from the (compacted) series. All readings
    happen in that thread, outside the lock, so a stalled mount stalls only it:
    the command, its signals and its exit code never wait for one."""

    def __init__(self, paths, interval=INTERVAL, clock=time.monotonic, cwd=None):
        self.paths = list(paths)
        self.cwd = cwd  # the working folder: its volume is added when it is another one
        self.interval = interval
        self.clock = clock
        self.t0 = clock()
        self.series = [[] for _ in self.paths]
        self.low = [None] * len(self.paths)
        self.count = 0
        self.errors = 0
        self.lock = threading.Lock()
        self.halt = threading.Event()
        self.first = threading.Event()
        self.thread = threading.Thread(target=self.loop, daemon=True, name="headroom")

    def sample(self):
        with self.lock:
            paths = list(self.paths)
        t = round(self.clock() - self.t0, 3)
        values = []
        for path in paths:
            try:
                values.append(free_bytes(path))
            except OSError:
                values.append(None)
        with self.lock:
            self.count += 1
            for i, free in enumerate(values):
                if free is None:
                    self.errors += 1
                    continue
                series = self.series[i]
                series.append((t, free))
                if self.low[i] is None or free < self.low[i][1]:
                    self.low[i] = (t, free)
                if len(series) > BUFFER:
                    self.series[i] = downsample(series, BUFFER // 2)

    def add(self, path):
        with self.lock:
            self.paths.append(path)
            self.series.append([])
            self.low.append(None)

    def loop(self):
        quiet()
        try:
            self.sample()  # free space at the start
            self.first.set()
            other = second_volume(self.cwd) if self.cwd else None
            if other:
                self.add(other)
                self.sample()
            while not self.halt.wait(self.interval):
                self.sample()
            self.sample()  # free space at the end
        except Exception:
            self.errors += 1
        finally:
            self.first.set()

    def start(self):
        """Start sampling, and wait briefly for free space at the start."""
        self.thread.start()
        self.first.wait(FIRST_SAMPLE)

    def stop(self):
        """Ask for the last reading (free space at the end) and wait a little for it."""
        self.halt.set()
        if self.thread.is_alive():
            self.thread.join(STOP_WAIT)

    def result(self, i):
        """One volume's numbers, or None when it could not be read."""
        with self.lock:
            if i >= len(self.paths):
                return None
            path, series, low = self.paths[i], list(self.series[i]), self.low[i]
        if not series or low is None:
            return None
        start, end = series[0][1], series[-1][1]
        low_at, low = low
        return {
            "path": path,
            "free_start": start,
            "free_low": low,
            "low_at": low_at,
            "free_end": end,
            "peak_need": max(0, start - low),
            "net": start - end,
            "series": [list(p) for p in downsample(series)],
        }


# ---- labels and commands --------------------------------------------------------------
def clean_label(value):
    import labels

    return labels.text(value, "Label", LABEL_LIMIT)


def plain(text):
    """Text without control, format or separator characters, spaces collapsed:
    what a label may hold."""
    text = unicodedata.normalize("NFC", text)
    kept = "".join(
        ch for ch in text if unicodedata.category(ch)[0] != "C" and ch not in "\u2028\u2029"
    )
    return " ".join(kept.split())


def default_label(argv, cwd):
    """The command's name, the working folder's, and a short hash of the
    folder's full path that tells same-named folders apart: make@myapp-3f2a.
    Never fails: characters a label may not hold are left out."""
    name = plain(os.path.basename(argv[0]) or argv[0])[:24] or "command"
    label = name
    if cwd:
        folder = plain(os.path.basename(cwd.rstrip("/")))[:28] or "/"
        tag = hashlib.sha1(os.fsencode(cwd)).hexdigest()[:4]
        label = f"{name}@{folder}-{tag}"
    try:
        return clean_label(label[:LABEL_LIMIT])
    except ValueError:
        return "command"


def prepare(argv, label=None):
    """The arguments checked before anything starts: (argv, label). A bad
    --label is the caller's mistake (ValueError); the default label never fails."""
    argv = list(argv)
    if not argv:
        raise ValueError("No command to run")
    if label is not None:
        return argv, clean_label(label)
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None
    return argv, default_label(argv, cwd)


def summary(argv):
    """The command as a short line that keeps no secret: the program's name,
    its subcommand when it is a known one of a tool that has them (git commit,
    cargo build, make all) and the names of its options. Every other word,
    option values and everything after -c or -e (a script) show as …."""
    program = plain(os.path.basename(argv[0]) or argv[0])[:ARG_LIMIT] or "?"
    interpreter = re.sub(r"[\d.]+$", "", program.lower()) in INTERPRETERS
    known = SUBCOMMANDS.get(program.lower())  # what the first plain word may be kept as
    words, value_next, operands = [shlex.quote(program)], False, False
    for arg in argv[1:]:
        if arg == "--":
            words.append(arg)
            value_next, operands = False, True
            continue
        if arg.startswith("-") and len(arg) > 1 and not operands:
            name, eq, _ = arg.partition("=")
            short = not arg.startswith("--")
            shown = name[:2] if short else name
            if not SAFE_OPTION.fullmatch(shown):
                words.append(HIDDEN)
                value_next = True
                continue
            attached = bool(eq) or (short and len(name) > 2)
            words.append(shown + (("=" if eq else "") + HIDDEN if attached else ""))
            if name in SCRIPT_OPTIONS or (short and interpreter and any(c in name[1:] for c in "ce")):
                words.append(HIDDEN)
                break
            value_next = not attached  # an option's value may be the next word
            continue
        keep = known is not None and not value_next and not operands and arg in known
        if not value_next and not operands:
            known = None  # only the first plain word can be the subcommand
        words.append(arg if keep else HIDDEN)
        value_next = False
    shown = []
    for word in words:
        if not (word == HIDDEN and shown and shown[-1] == HIDDEN):
            shown.append(word)
    text = " ".join(shown)
    return text if len(text) <= COMMAND_LIMIT else text[: COMMAND_LIMIT - 1] + HIDDEN


# ---- recording ---------------------------------------------------------------------------
def alive(pid):
    if not pid:
        return False
    try:
        os.kill(pid, 0)  # signal 0: only checks that the process exists
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


@contextlib.contextmanager
def database(timeout):
    """Diskline's database for recording, waiting at most `timeout` seconds for
    a busy one. An existing database only gains the run table, if it lacks it:
    no migrations, no journal-mode change. A new one is set up in full."""
    if not (storage.STATE / "diskline.sqlite3").exists():
        storage.initialize()
    with db(timeout=timeout) as conn:
        for statement in storage.RUN_SCHEMA:
            conn.execute(statement)
        yield conn


class Recorder:
    """Writes the run to Diskline's database: a running row at the start (in a
    thread, so a busy database never delays the command or signal handling),
    the numbers at the end. The row is keyed by this process and its start
    time, so the two writes never make two rows, whichever comes first."""

    KEY = ("label", "cwd", "command", "pid", "started", "volume")

    def __init__(self, label, cwd, command, volume, started):
        self.row = {
            "label": label,
            "cwd": cwd,
            "command": command,
            "pid": os.getpid(),
            "started": round(started, 3),
            "volume": volume,
        }
        self.error = None
        # cancel() and a commit never interleave: a write lands before the
        # run is given up, or not at all. (SQLite's own busy timeout is not
        # enough: builds without usleep retry only once a second.)
        self.lock = threading.Lock()
        self.cancelled = False  # recording ran out of time: nothing more is written
        self.written = False  # the end numbers are in
        self.thread = threading.Thread(target=self.begin, daemon=True, name="headroom-row")

    def start(self):
        self.thread.start()

    def insert(self, conn):
        conn.execute(
            """INSERT INTO run(label,cwd,command,pid,started,state,volume)
               SELECT ?,?,?,?,?,'running',? WHERE NOT EXISTS
               (SELECT 1 FROM run WHERE pid=? AND started=?)""",
            (*(self.row[k] for k in self.KEY), self.row["pid"], self.row["started"]),
        )

    def commit(self, conn, final=False):
        with self.lock:
            if self.cancelled:
                conn.rollback()
                return False
            conn.commit()
            self.written = self.written or final
            return True

    def cancel(self):
        """Give up recording. True when the end numbers made it in first."""
        locked = self.lock.acquire(timeout=1)  # a commit under way takes moments
        try:
            self.cancelled = True
            return self.written
        finally:
            if locked:
                self.lock.release()

    def begin(self):
        quiet()
        try:
            with database(DB_TIMEOUT) as conn:
                if not self.cancelled:
                    self.insert(conn)
                    self.commit(conn)
        except Exception as exc:
            self.error = exc

    def finish(self, ended, exit_code, sig, sampler, interval, deadline):
        if self.thread.is_alive():
            self.thread.join(max(0.0, min(1.0, deadline - time.monotonic())))
        main = sampler.result(0)
        other = sampler.result(1)
        values = {
            "ended": round(ended, 3),
            "state": "done",
            "exit_code": exit_code,
            "signal": sig,
            "interval_ms": int(interval * 1000),
            "samples": sampler.count,
            "free_start": main and main["free_start"],
            "free_low": main and main["free_low"],
            "low_at": main and main["low_at"],
            "free_end": main and main["free_end"],
            "peak_need": main and main["peak_need"],
            "net": main and main["net"],
            "series": json.dumps(main["series"]) if main else None,
            "other": json.dumps(other) if other else None,
        }
        pid, started = self.row["pid"], self.row["started"]
        with database(max(0.1, min(DB_TIMEOUT, deadline - time.monotonic()))) as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.insert(conn)
            run_id = conn.execute(
                "SELECT id FROM run WHERE pid=? AND started=?", (pid, started)
            ).fetchone()["id"]
            values["overlaps"] = json.dumps(overlapping(conn, run_id, started, values["ended"]))
            conn.execute(
                f"UPDATE run SET {','.join(f'{k}=?' for k in values)} WHERE id=?",
                (*values.values(), run_id),
            )
            prune(conn, self.row["label"], values["ended"])
            if not self.commit(conn, final=True):
                return None
        return run_id


def overlapping(conn, run_id, started, ended):
    """Recorded runs that ran at the same time as this one (at most 20 ids)."""
    found = []
    for row in conn.execute(
        """SELECT id,state,pid,ended FROM run WHERE id!=? AND started<?
           AND (ended>? OR (ended IS NULL AND state='running')) ORDER BY started DESC""",
        (run_id, ended, started),
    ):
        if row["state"] == "running" and not alive(row["pid"]):
            continue
        found.append(row["id"])
    return found[:20]


def prune(conn, label, now):
    conn.execute("DELETE FROM run WHERE started<?", (now - KEEP_DAYS * 86400,))
    conn.execute(
        """DELETE FROM run WHERE label=? AND id NOT IN
           (SELECT id FROM run WHERE label=? ORDER BY started DESC LIMIT ?)""",
        (label, label, KEEP_PER_LABEL),
    )
    # A long run whose wrapper still lives is still running.
    for row in conn.execute(
        "SELECT id,pid FROM run WHERE state='running' AND started<?", (now - LOST_AFTER,)
    ).fetchall():
        if not alive(row["pid"]):
            conn.execute("UPDATE run SET state='lost' WHERE id=?", (row["id"],))


# ---- reading ---------------------------------------------------------------------------------
def readable():
    """Whether there is a database with the run table to read."""
    if not (storage.STATE / "diskline.sqlite3").exists():
        return False
    with db() as conn:
        return bool(
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='run'"
            ).fetchone()
        )


def counted(run):
    """Whether a finished run's peak counts toward the need: not ended by a
    signal (stopped partway), and enough samples to have seen its dip."""
    return (
        run["peak_need"] is not None
        and run["signal"] is None
        and (run["samples"] or 0) >= MIN_SAMPLES
    )


def certainty(run):
    """measured: the volume's lowest at the sample times, nothing recorded
    beside it; estimate: few samples or another recorded run at the same time."""
    parts = [
        f"lowest of {run['samples']} statvfs samples about {run['mean_interval']:g} s apart; other writers to the volume count too"
    ]
    level = "measured"
    if (run["samples"] or 0) < MIN_SAMPLES:
        level = "estimate"
        parts.append(f"under {MIN_SAMPLES} samples, so a dip can fall between them")
    if run["overlaps"]:
        level = "estimate"
        parts.append("ran beside another recorded run, so an upper bound")
    if run["free_low"] is not None and run["free_low"] < FULL:
        parts.append("free space nearly ran out, so the command may have needed more")
    if run["signal"] is not None:
        parts.append("ended by a signal, so not counted toward the need")
    return level, "; ".join(parts)


def shaped(row, points=None):
    """A run row as callers see it. points: downsample the series to this many."""
    run = dict(row)
    run["overlaps"] = json.loads(run["overlaps"] or "[]")
    series = json.loads(run.pop("series") or "[]")
    other = json.loads(run["other"]) if run["other"] else None
    if run["state"] == "running" and not alive(run["pid"]):
        run["state"] = "lost"
    run.pop("pid")
    run["seconds"] = (
        round(run["ended"] - run["started"], 1) if run["ended"] is not None else None
    )
    run["hit_full"] = run["free_low"] is not None and run["free_low"] < FULL
    # Seconds between samples as they came (timers can run late), not as asked.
    run["mean_interval"] = (
        round(run["seconds"] / (run["samples"] - 1), 2)
        if run["seconds"] and (run["samples"] or 0) > 1
        else (run["interval_ms"] or 0) / 1000
    )
    if run["state"] == "done":
        run["certainty"], run["basis"] = certainty(run)
    else:
        run["certainty"], run["basis"] = "unknown", (
            "still running" if run["state"] == "running" else "stopped without recording"
        )
    run["counted"] = run["state"] == "done" and counted(run)
    key = "series" if points is None else "curve"
    run[key] = [list(p) for p in downsample(series, points or MAX_POINTS)]
    if other:
        other[key] = [list(p) for p in downsample(other.pop("series", []), points or MAX_POINTS)]
    run["other"] = other
    return run


def runs(label=None, limit=10, points=None):
    """Recorded runs, newest first, optionally of one label."""
    if type(limit) is not int or not 1 <= limit <= 50:
        raise ValueError("Limit must be 1 to 50")
    if label is not None:
        label = clean_label(label)
    if not readable():
        return []
    with db() as conn:
        rows = conn.execute(
            f"SELECT * FROM run {'WHERE label=?' if label else ''} ORDER BY started DESC LIMIT ?",
            (label, limit) if label else (limit,),
        ).fetchall()
    return [shaped(r, points) for r in rows]


def labels_seen(limit=20):
    """Labels with how many runs each has and when the last one started."""
    if not readable():
        return []
    with db() as conn:
        return storage.records(
            conn,
            """SELECT label, COUNT(*) AS runs, MAX(started) AS last FROM run
               GROUP BY label ORDER BY last DESC LIMIT ?""",
            (limit,),
        )


# ---- prediction --------------------------------------------------------------------------------
def percentile(values, p):
    """Nearest-rank percentile."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(p / 100 * len(ordered)) - 1)]


def predicted(peaks, full=()):
    """Need from counted peaks (newest first) and the peaks of runs that nearly
    filled the disk: (bytes, basis), or (None, None). The largest peak of the
    last 10 runs, raised to the P95 of up to 100 once there are 20 (which may
    leave out an old outlier, never a recent one), and to the peak of any run
    that nearly filled the disk; times 1.15."""
    if not peaks and not full:
        return None, None
    recent = peaks[:RECENT]
    base = max(recent, default=0)
    basis = "the one run's peak" if len(recent) == 1 else f"max of the last {len(recent)} runs"
    if len(peaks) >= PERCENTILE_RUNS:
        window = peaks[:WINDOW]
        p95 = percentile(window, 95)
        if p95 > base:
            base, basis = p95, f"P95 of {len(window)} runs"
    if full and max(full) > base:
        base, basis = max(full), "the peak of a run that nearly filled the disk"
    return math.ceil(base * MARGIN), f"{basis} × {MARGIN:g}"


def confidence(count):
    if count == 0:
        return "none"
    if count < 3:
        return "low"
    return "medium" if count < PERCENTILE_RUNS else "high"


def judge(free, need, reserve):
    """go: leaves the reserve; tight: fits, dips under it; free_first: does not fit."""
    after = free - need
    verdict = "go" if after >= reserve else "tight" if after >= 0 else "free_first"
    return {
        "verdict": verdict,
        "free_after": after,
        "to_free": max(0, reserve - after),
        "short_by": max(0, -after),
    }


def reserve_bytes():
    """The alert reserve (Cleanup › Alerts), 10 GiB before any database exists."""
    import alerts

    default = alerts.SETTINGS["reserve_gib"]["default"] * GiB
    if not (storage.STATE / "diskline.sqlite3").exists():
        return default
    try:
        return alerts.settings()["reserve_gib"] * GiB
    except sqlite3.OperationalError:  # a database older than the setting table
        return default


def cleanup_targets(limit=3):
    """The largest known cleanup targets by the size the scanner recorded."""
    import cleanup

    try:
        entries = cleanup.targets()
    except (OSError, ValueError, sqlite3.Error):
        return []
    found = [
        e
        for e in entries
        if e.get("present") and (e.get("recorded_bytes") or 0) >= FULL
    ]
    found.sort(key=lambda e: -e["recorded_bytes"])
    return [
        {
            "scope": e["scope"],
            "name": e["name"],
            "recorded_bytes": e["recorded_bytes"],
            "path": e["paths"][0]["path"] if e.get("paths") else None,
        }
        for e in found[:limit]
    ]


def size(value):
    import alerts

    return alerts.size(value)


def headline(result):
    """One line for the terminal and the dashboard."""
    label = result["label"]
    if result["verdict"] == "unknown":
        return f"No recorded runs of {label} yet"
    need = f"needs {'at least' if result.get('lower_bound') else 'about'} {size(result['need_bytes'])}"
    free = f"{size(result['free'])} free"
    if result.get("on_working_volume"):
        free += f" on {result['volume']}"
    if result["verdict"] == "go":
        return f"Go: {need}, {free}"
    if result["verdict"] == "tight":
        return f"Tight: {need}, {free}; dips {size(result['to_free'])} into the {size(result['reserve'])} reserve"
    return f"Free {size(result['to_free'])} first ({size(result['short_by'])} just to fit): {need}, {free}"


def assess(volume, entries, reserve, given=None):
    """One volume's answer. entries: (peak, lowest free, counted) per run, newest first."""
    peaks = [peak for peak, _, ok in entries if ok]
    full = [peak for peak, low, _ in entries if low is not None and low < FULL]
    free = free_bytes(volume)
    if given is not None:
        need, basis, sure = int(given * GiB), "given", "given"
    else:
        need, basis = predicted(peaks, full)
        sure = confidence(len(peaks) or (1 if full else 0))
    result = {
        "volume": volume,
        "free": free,
        "runs": len(peaks),
        "excluded": len(entries) - len(peaks),
        "peaks": peaks[:RECENT],
        "hit_full": len(full),
        "need_bytes": need,
        "basis": basis,
        "confidence": sure,
        # A run nearly filled the disk: it may have needed more than it got.
        "lower_bound": bool(full) and given is None,
    }
    if need is None:
        return result | {"verdict": "unknown", "free_after": None, "to_free": None, "short_by": None}
    return result | judge(free, need, reserve)


def check(label, need_gib=None, cwd=None):
    """Whether the label's next run fits in free space now. When the runs also
    recorded the working folder's volume (or, with a need given, `cwd` is on
    another volume), the worse of the two is the answer and the other is under
    `other`."""
    label = clean_label(label)
    if need_gib is not None:
        if type(need_gib) not in (int, float) or not 0 <= need_gib <= 65536:
            raise ValueError("need_gib must be 0 to 65536")
    rows = []
    if readable():
        with db() as conn:
            rows = conn.execute(
                """SELECT peak_need,overlaps,free_low,other,signal,samples FROM run WHERE label=?
                   AND state='done' AND peak_need IS NOT NULL ORDER BY started DESC LIMIT ?""",
                (label, WINDOW),
            ).fetchall()
    reserve = reserve_bytes()
    main = assess(
        storage.VOLUME, [(r["peak_need"], r["free_low"], counted(r)) for r in rows], reserve, need_gib
    )
    if need_gib is None:
        other = working_volume(rows, reserve)
    else:
        second = second_volume(cwd) if cwd else None
        other = assess(second, [], reserve, need_gib) if second else None
    first, second = main, other
    if (
        other
        and main["verdict"] != "unknown"
        and other["verdict"] != "unknown"
        and VERDICTS.index(other["verdict"]) > VERDICTS.index(main["verdict"])
    ):
        first, second = other, main
    used = rows[:RECENT] if len(rows) < PERCENTILE_RUNS else rows
    result = {"label": label, "reserve": reserve} | first | {
        "on_working_volume": first is other,
        "overlapped": sum(1 for r in used if r["overlaps"] not in (None, "[]")),
        "measured_at": int(time.time()),
        "other": second,
        "targets": [],
    }
    if result["verdict"] == "unknown":
        result["known_labels"] = [x["label"] for x in labels_seen(10)]
    elif result["verdict"] in ("tight", "free_first") and first is main:
        result["targets"] = cleanup_targets()  # they free space on Diskline's volume
    result["headline"] = headline(result)
    return result


def working_volume(rows, reserve):
    """The working folder's volume, when the label's runs recorded one."""
    others = [(json.loads(r["other"]), r) for r in rows if r["other"]]
    if not others:
        return None
    path = others[0][0]["path"]
    entries = [
        (o["peak_need"], o["free_low"], counted(r)) for o, r in others if o.get("path") == path
    ]
    try:
        return assess(path, entries, reserve)
    except OSError:
        return None


# ---- the command -----------------------------------------------------------------------------------
def terminal():
    """Whether Diskline has a controlling terminal, in front or in the background."""
    try:
        os.close(os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY))
        return True
    except OSError:
        return False


class Job:
    """The owner's command, which each signal reaches once.

    With a terminal (in front, or started in the background with &), the
    command stays in Diskline's process group, as /usr/bin/time leaves it, and
    the shell's job control works on both together. The terminal sends Ctrl-C,
    Ctrl-\\ and Ctrl-Z to the whole group (a pipeline's pager and a calling
    script included), and a hangup reaches the whole job, so Diskline waits
    through INT, QUIT and HUP, stops and continues with the group, never moves
    the terminal, and passes on only what is sent to its own process: TERM,
    USR1 and USR2. (`kill %1` and `timeout` send TERM to the whole job, so the
    command gets it twice.)

    Without a terminal (a CI runner, launchd, `ssh host cmd`), the command gets
    a group of its own, led by a guard that kills it if Diskline dies first.
    Diskline passes INT, TERM, HUP and QUIT to that group (a signal to
    Diskline's group no longer reaches it), USR1 and USR2 to the command, and
    TSTP and CONT to the group: TSTP pauses the command, then Diskline, and
    CONT continues both. SIGSTOP cannot be caught, so it stops Diskline alone."""

    def __init__(self, argv, umask):
        self.argv, self.umask = argv, umask
        self.proc = self.guard = self.pgid = self.release_fd = None
        self.shared = False
        self.pending = []
        self.ended = False  # the command has ended: a signal now ends recording
        self.abort = threading.Event()
        self.previous = {}

    def choose(self):
        """Share Diskline's group whenever there is a terminal."""
        self.shared = terminal()

    # -- signals
    def handle(self, signum, frame):
        try:
            if signum == signal.SIGCONT:
                if self.proc is not None and not self.ended:
                    os.killpg(self.pgid, signal.SIGCONT)
            elif signum == signal.SIGTSTP:
                self.pause()
            elif self.ended:
                self.abort.set()
            elif self.proc is None:
                self.pending.append(signum)
            else:
                self.send(signum)
        except Exception:  # a handler that raised would end the wait for the command
            pass

    def send(self, signum):
        if self.shared and signum in WHOLE_JOB:
            return  # the terminal or the shell sent it to the whole group, the command included
        try:
            if signum in GROUP_SIGNALS and not self.shared:
                os.killpg(self.pgid, signum)
            else:
                os.kill(self.proc.pid, signum)
        except OSError:
            pass

    def pause(self):
        """SIGTSTP to Diskline without a terminal (a supervisor pausing the
        job): pause the command's group, then Diskline; SIGCONT continues both."""
        if self.proc is not None and not self.ended:
            with contextlib.suppress(OSError):
                os.killpg(self.pgid, signal.SIGTSTP)
        with contextlib.suppress(OSError):
            os.kill(os.getpid(), signal.SIGSTOP)

    def install(self):
        caught = FORWARDED if self.shared else FORWARDED + PAUSE_SIGNALS
        for s in caught:
            try:
                if signal.getsignal(s) == signal.SIG_IGN:
                    continue  # ignored by the caller (nohup, a background job): the command inherits it
                self.previous[s] = signal.signal(s, self.handle)
            except (OSError, ValueError, TypeError):
                pass

    def restore(self):
        for s, handler in self.previous.items():
            try:
                signal.signal(s, handler if handler is not None else signal.SIG_DFL)
            except (OSError, ValueError, TypeError):
                pass
        self.previous = {}

    # -- the command
    def start_guard(self):
        try:
            read, self.release_fd = os.pipe()  # not inherited by the command
        except OSError:
            return None
        try:
            return subprocess.Popen(
                ["/bin/sh", "-c", GUARD],
                stdin=read,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                process_group=0,
            )
        except OSError:
            os.close(self.release_fd)
            self.release_fd = None
            return None
        finally:
            os.close(read)

    def spawn(self):
        """Start the command: FileNotFoundError or another OSError when it cannot."""
        # close_fds=False: open files the caller passed (a make jobserver,
        # flock, exec 3>) reach the command; Python's own are close-on-exec.
        options = {"umask": self.umask, "close_fds": False}
        if self.shared:
            self.proc = subprocess.Popen(self.argv, **options)
            return
        self.guard = self.start_guard()
        if self.guard is not None:
            try:
                self.proc = subprocess.Popen(self.argv, process_group=self.guard.pid, **options)
                self.pgid = self.guard.pid
                return
            except FileNotFoundError:
                raise
            except OSError:
                self.release()  # could not join the guard's group: run without it
        self.proc = subprocess.Popen(self.argv, process_group=0, **options)
        self.pgid = self.proc.pid

    def wait(self):
        """The command's wait status as Popen gives it."""
        return self.proc.wait()

    def release(self):
        """Tell the guard the command ended as it should, and reap it."""
        if self.release_fd is not None:
            with contextlib.suppress(OSError):
                os.write(self.release_fd, b"done\n")
            with contextlib.suppress(OSError):
                os.close(self.release_fd)
            self.release_fd = None
        if self.guard is not None:
            with contextlib.suppress(Exception):
                self.guard.wait(timeout=1)
            self.guard = None

    def close(self):
        """After the command: the guard released."""
        self.release()

    def ending(self):
        """A signal before the command started that would have ended it."""
        return next((s for s in self.pending if s in GROUP_SIGNALS), None)

    def unstarted(self, code):
        """The command never ran: a signal that came meanwhile still counts."""
        sig = self.ending() or (self.pending[0] if self.pending else None)
        if sig:
            return 128 + sig, sig
        return code, None


def clock(seconds):
    seconds = int(seconds)
    return f"{seconds // 60}:{seconds % 60:02d}" if seconds < 3600 else f"{seconds // 3600}h{seconds // 60 % 60:02d}"


def report(label, sampler, exit_code, recorded):
    main = sampler.result(0) if sampler else None
    if not main:
        return f"diskline: {label}: free space could not be read; exit {exit_code}"
    parts = [
        f"peak need {size(main['peak_need'])} (lowest {size(main['free_low'])} free at {clock(main['low_at'])})",
        f"net {size(main['net'])}",
        f"exit {exit_code}",
    ]
    if not recorded:
        parts.append("not recorded")
    return f"diskline: {label}: " + " · ".join(parts)


def precheck(label, need, out, cwd=None):
    """The check before the run, in a thread so a stalled mount or a busy
    database delays the command by CHECK_TIMEOUT at most. None when unavailable."""
    box = {}

    def work():
        quiet()
        try:
            box["result"] = check(label, None if need in (None, "auto") else need, cwd)
        except Exception as exc:
            box["error"] = exc

    worker = threading.Thread(target=work, daemon=True, name="headroom-check")
    worker.start()
    worker.join(CHECK_TIMEOUT)
    result = box.get("result")
    if result is None:
        say(out, f"diskline: headroom check unavailable: {box.get('error') or 'timed out'}")
        return None
    if result["verdict"] != "go":
        say(out, f"diskline: {label}: {result['headline']}")
    return result


def record(job, recorder, sampler, ended, exit_code, sig, interval):
    """Write the run within RECORD_LIMIT seconds; a signal ends it at once.
    None when written, otherwise why not. Never raises."""
    deadline = time.monotonic() + RECORD_LIMIT
    box = {}

    def work():
        quiet()
        try:
            box["id"] = recorder.finish(ended, exit_code, sig, sampler, interval, deadline)
        except Exception as exc:
            box["error"] = exc

    try:
        sampler.stop()
        worker = threading.Thread(target=work, daemon=True, name="headroom-finish")
        worker.start()
        while worker.is_alive() and not job.abort.is_set() and time.monotonic() < deadline:
            worker.join(0.05)
        if worker.is_alive():
            if recorder.cancel():
                return None  # written just as time ran out
            return "interrupted" if job.abort.is_set() else "the database stayed busy"
    except Exception as exc:
        return str(exc) or type(exc).__name__
    if "error" in box:
        return str(box["error"]) or type(box["error"]).__name__
    return None


def run(argv, label=None, need=None, strict=False, umask=-1, interval=INTERVAL, out=None):
    """Run argv while sampling free space; record it. Returns (exit code, signal):
    the command's code, 128 + N when signal N killed it (signal N), 127 when it
    cannot be found, 126 when it cannot run, 75 when --strict refused it.
    Diskline's own failures are reported on `out` and change none of these."""
    out = out if out is not None else sys.stderr  # None when stderr was closed: say nothing
    argv, label = prepare(argv, label)
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None
    if need is not None or strict:
        result = precheck(label, need, out, cwd)
        if strict and result and result["verdict"] == "free_first":
            say(out, "diskline: not started (--strict)")
            return EX_TEMPFAIL, None
    sampler = recorder = None
    try:
        sampler = Sampler([storage.VOLUME], interval, cwd=cwd)
        sampler.start()
        recorder = Recorder(label, cwd, summary(argv), storage.VOLUME, time.time())
    except Exception as exc:
        say(out, f"diskline: not recording: {exc}")
        recorder = None
    job = Job(argv, umask)
    try:
        job.choose()
        job.install()
        if job.ending():
            say(out, "diskline: not started: interrupted")
            return job.unstarted(0)
        try:
            job.spawn()
        except FileNotFoundError:
            say(out, f"diskline: {argv[0]}: command not found")
            return job.unstarted(127)
        except OSError as exc:
            say(out, f"diskline: {argv[0]}: {exc.strerror or exc}")
            return job.unstarted(126)
        for signum in job.pending:
            job.send(signum)
        job.pending = []
        if recorder is not None:
            try:
                recorder.start()
            except Exception:
                pass
        code = job.wait()
        ended = time.time()
        job.ended = True
        job.close()
        sig = -code if code < 0 else None
        exit_code = 128 + sig if sig else code
        problem = "not recording"
        if recorder is not None and sampler is not None:
            problem = record(job, recorder, sampler, ended, exit_code, sig, interval)
        if problem:
            say(out, f"diskline: run not recorded: {problem}")
        try:
            say(out, report(label, sampler, exit_code, problem is None))
        except Exception:
            pass
        return exit_code, sig
    finally:
        if sampler is not None:
            sampler.halt.set()
        job.close()
        job.restore()


def exit_like(exit_code, sig):
    """End this process as the command ended: killed by the same signal, so
    the caller sees it (a shell stops a loop on Ctrl-C and names the signal),
    without a core dump of Diskline's own; otherwise with the exit code."""
    if sig and sig not in NOT_ENDING:
        with contextlib.suppress(Exception):
            sys.stdout.flush()
            sys.stderr.flush()
        with contextlib.suppress(Exception):
            import resource

            resource.setrlimit(resource.RLIMIT_CORE, (0, resource.getrlimit(resource.RLIMIT_CORE)[1]))
        with contextlib.suppress(OSError, ValueError):
            signal.signal(sig, signal.SIG_DFL)  # SIGKILL's cannot be set: it is always the default
        with contextlib.suppress(OSError, ValueError):
            signal.pthread_sigmask(signal.SIG_UNBLOCK, (sig,))
        with contextlib.suppress(OSError, ValueError):
            os.kill(os.getpid(), sig)
        time.sleep(1)
    raise SystemExit(exit_code)
