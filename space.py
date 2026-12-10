"""Folder-size tree for the Data volume, with change-only history per folder.

A full scan walks the whole volume. File-system events (FSEvents on macOS,
inotify on recorded folders on Linux) mark the deepest recorded folder under
each change as dirty; an incremental scan re-walks only those folders and
reuses stored totals for every clean recorded subtree beneath them.
"""

from __future__ import annotations

import collections
import contextlib
import errno
import json
import logging
import os
import selectors
import signal
import sqlite3
import subprocess
import sys
import threading
import time

import certainty
import churn
import owners
import storage
from storage import LINUX, db, records

DATA = "/System/Volumes/Data"
MIN_BYTES = 16 * 2**20  # Folders and files at least this large are recorded.
DROP_BYTES = 4 * 2**20  # Recorded entries shrinking below this stop being recorded.
POINT_STEP = 2**20  # History keeps a point when a size moves at least this much.
CHANGE_FLOOR = 8 * 2**20  # The change list skips entries that moved less than this.
FULL_EVERY = 86400
GAP_FULL_AFTER = (
    6 * 3600
)  # after dropped events, wait at least this long since the last full scan
DEEP_FILES = 300_000  # a re-walk request this large waits for the next full scan
FULL_TIMEOUT = 3600  # a full scan that takes longer is stopped and retried later
INCREMENTAL_EVERY = 600
# Incremental scans measure only the copies of a clone family inside the
# folders they walk, and carry the rest of an unchanged family forward (the
# share table). Once the shared bytes they saw change add up to CLONE_DRIFT, a
# full scan measures attributed and exclusive sizes again, at most
# CLONE_FULL_AFTER after the last one.
CLONE_DRIFT = 2**30
CLONE_FULL_AFTER = 6 * 3600
SCAN_RETRY_INITIAL = 60
SCAN_RETRY_MAX = 1800
PROBE_HEARTBEAT = 30
WINDOWS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
# Folders macOS guards with a consent prompt or Full Disk Access. They stay
# unread until the owner opts in on the dashboard.
PROTECTED = {
    "desktop": ("Desktop", "Desktop"),
    "documents": ("Documents", "Documents"),
    "downloads": ("Downloads", "Downloads"),
    "pictures": ("Pictures", "Pictures"),
    "movies": ("Movies", "Movies"),
    "music": ("Music", "Music"),
    "icloud": ("iCloud Drive", "Library/Mobile Documents"),
    "containers": ("App containers", "Library/Containers"),
    "groups": ("App group containers", "Library/Group Containers"),
    "cloud": ("Cloud storage", "Library/CloudStorage"),
}
RESTART_FULL_AFTER = 3600  # Linux: events while stopped are lost; rescan on start
if LINUX:
    # The home file system; "/" in paths is its mount point. There are no
    # consent prompts, and inotify is not recursive: growth in unrecorded
    # subfolders waits for a full scan, so full scans run more often.
    DATA, PROTECTED = storage.VOLUME, {}
    FULL_EVERY = 6 * 3600
    # A cold scan of a large Linux root file system (17.8 million inodes)
    # took 12 minutes; leave room for a busy disk.
    FULL_TIMEOUT = 2 * 3600
KINDS = {"d": "dir", "f": "file", "s": "locked", "x": "denied"}
# Lists and the sunburst rank by attributed size; bytes until it is measured.
RANK = "COALESCE(attributed_bytes,bytes)"
FDA_EVERY = 300
FDA_TIMEOUT = 20
FDA_SYSTEM_PATHS = ("/Library/Application Support/com.apple.TCC",)
FDA_HOME_PATHS = ("Library/Safari", "Library/Mail", "Library/Messages")


def probe_path():
    return storage.SCANNER


def full_disk_access():
    """Whether the scanner itself (not its parent) holds Full Disk Access.

    Lists folders readable only with that permission; macOS denies such reads
    without prompting. None when the answer is unknown (always on Linux)."""
    if LINUX:
        return None
    paths = [str(storage.HOME / p) for p in FDA_HOME_PATHS] + list(FDA_SYSTEM_PATHS)
    try:
        with subprocess.Popen(
            [str(probe_path()), "access", "--own", *paths],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        ) as child:
            try:
                code = child.wait(timeout=FDA_TIMEOUT)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                return None  # Popen.__exit__ reaps the direct child.
    except (OSError, subprocess.SubprocessError):
        return None
    return {0: True, 1: False}.get(code)


FDA_SETTINGS = (
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
)


def open_fda_settings():
    """macOS has no consent prompt for Full Disk Access. Select the scanner in
    Finder and open the settings list so it can be dragged in and switched on."""
    if LINUX:
        raise ValueError("Full Disk Access is a macOS setting")
    for args in (["-R", str(probe_path())], [FDA_SETTINGS]):
        subprocess.run(
            ["/usr/bin/open", *args], check=False, timeout=15, capture_output=True
        )


# Requests from processes other than the monitor, picked up by its scan loop.
REQUESTS = {"scan": "scan_request", "fda": "fda_check_request"}
REQUEST_TTL = 3600


def leave_request(kind):
    """Ask the monitor service for a full scan or an access check. Its loop
    reads requests about every 15 seconds; a running scan finishes first."""
    storage.status(REQUESTS[kind], int(time.time()))


def refresh_target(path):
    """The recorded folder a refresh re-reads. The whole volume is a full
    scan, not a refresh; files and unrecorded paths are refused."""
    path = normalize(path)
    if path == "/":
        raise ValueError("The whole volume is a full scan, not a folder refresh")
    with db() as conn:
        row = conn.execute("SELECT kind FROM node WHERE path=?", (path,)).fetchone()
    if row is None:
        raise ValueError("Not scanned yet, or smaller than 16 MiB")
    if row[0] not in ("d", "s", "x"):
        raise ValueError("Only folders can be refreshed")
    return path


def leave_refresh(path):
    """Ask the monitor service to re-read one folder, from another process."""
    path = refresh_target(path)
    with db() as conn:
        conn.execute(
            "INSERT INTO refresh_request(path,at) VALUES(?,?)", (path, int(time.time()))
        )
    return path


def probe_build():
    stamp = storage.SCANNER_STAMP
    try:
        return stamp.read_text().strip()
    except OSError:
        try:
            return str(int(probe_path().stat().st_mtime))
        except OSError:
            return None


def access_state(conn):
    """Full Disk Access as last checked (on, off or None) and whether it waits
    for a re-grant: off now, though it was on for an earlier build. macOS ties
    the grant to the scanner's signature, so a re-signed or ad-hoc rebuilt
    scanner needs it granted again."""
    rows = dict(
        conn.execute("SELECT key,value FROM health WHERE key IN ('fda','fda_build')")
    )
    fda = rows.get("fda")
    granted = rows.get("fda_build")
    regrant = fda == "off" and granted is not None and granted != (probe_build() or "")
    return fda, regrant


def parent(path):
    if path == "/":
        return None
    head = path.rsplit("/", 1)[0]
    return head or "/"


def ancestors(path):
    node = parent(path)
    while node is not None:
        yield node
        node = parent(node)


def home_key():
    home = str(storage.HOME)
    return home[len(DATA) :] if home.startswith(DATA + "/") else home


def to_disk(path):
    return DATA if path == "/" else DATA.rstrip("/") + path


def from_disk(raw):
    if raw == DATA:
        return "/"
    if raw.startswith(DATA + "/"):
        return raw[len(DATA) :]
    return raw.rstrip("/") or "/"


def normalize(path):
    """Accept ~, ~/x, absolute or Data-volume paths from users and agents."""
    if not isinstance(path, str) or not path or "\0" in path:
        raise ValueError("Invalid path")
    if path == "~" or path.startswith("~/"):
        path = home_key() + path[1:]
    elif LINUX and linked_home(path):
        path = str(storage.HOME) + path[len(storage.HOME_LINK) :]
    if not path.startswith("/"):
        raise ValueError("Path must start with / or ~")
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise ValueError("Invalid path")
    return from_disk("/" + "/".join(parts))


def linked_home(path):
    """Whether path is under the home folder as $HOME names it, when that is a
    link to the real folder (/home/me -> /local/home/me when home is a symlink)."""
    link = storage.HOME_LINK
    return link != str(storage.HOME) and (path == link or path.startswith(link + "/"))


def shown_home(path):
    """A disk path under the real home folder, spelled through $HOME."""
    home, link = str(storage.HOME), storage.HOME_LINK
    if link != home and (path == home or path.startswith(home + "/")):
        return link + path[len(home) :]
    return path


def protected_paths():
    base = home_key()
    return {key: base + "/" + rel for key, (_, rel) in PROTECTED.items()}


def allowed():
    with db() as conn:
        return protected_keys(conn)


def protected_keys(conn):
    row = conn.execute("SELECT value FROM setting WHERE key='protected'").fetchone()
    return set(row[0].split(",")) - {""} if row else set()


class Space:
    def __init__(self):
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.health = storage.WorkerHealth("scan")
        self.dirty = {}  # recorded folder -> True when the subtree must be fully re-walked
        self.activity = collections.Counter()
        self.full_requested = None  # reason for a requested full scan or retry
        self.urgent = False
        self.gap = False
        self.files = {}
        self.fda_checked = 0
        self.event_id = None
        self.progress = None
        self.dirs = set()
        self.blocked = set()
        self.restarted = LINUX  # inotify cannot resume from an event ID
        self.generation = 0  # bumped whenever the recorded folders are reloaded
        self.reload()

    def reload(self):
        with db() as conn:
            fda = conn.execute("SELECT value FROM health WHERE key='fda'").fetchone()
            rows = conn.execute("SELECT path,kind,files FROM node").fetchall()
            migration = conn.execute(
                "SELECT value FROM health WHERE key=?", (storage.MIGRATION_SCAN,)
            ).fetchone()
        with self.lock:
            self.fda = fda is not None and fda[0] == "on"
            self.dirs = {p for p, k, _ in rows if k == "d"}
            self.files = {p: f for p, k, f in rows if k == "d"}
            self.blocked = {p for p, k, _ in rows if k in ("s", "x")}
            # Upgraded from before attributed and exclusive sizes (or shared
            # groups) existed: only a full scan measures them. Asked once: the
            # first full scan clears it, even on a volume where sizes stay
            # unknown (no clone details, an older macOS, out of memory).
            if migration is not None:
                self.full_requested = self.full_requested or migration[0]
            self.generation += 1

    def watch_targets(self):
        """Disk paths of recorded folders, shallowest first, except Diskline's own."""
        state = from_disk(str(storage.STATE))
        with self.lock:
            dirs = [
                d for d in self.dirs if d != state and not d.startswith(state + "/")
            ]
        dirs.sort(key=lambda d: (d.count("/"), d))
        return [to_disk(d) for d in dirs]

    # ---- events -------------------------------------------------------------
    def note(self, raw, flags, event_id):
        if flags & 0xF0 or not raw:  # history done, root changed, mount, unmount
            return
        path = from_disk(raw)
        state = from_disk(str(storage.STATE))
        if path == state or path.startswith(state + "/"):
            return  # this tool's own database writes
        with self.lock:
            if event_id:
                self.event_id = max(self.event_id or 0, event_id)
            if flags & 0x6 or flags & 0x8:  # dropped events or wrapped ids
                self.gap = True
                return
            if not self.dirs:
                return
            node = path
            while node is not None and node not in self.dirs:
                if node in self.blocked:
                    return
                node = parent(node)
            if node is None:
                return
            deep = bool(flags & 0x1)  # MustScanSubDirs
            if deep and self.files.get(node, 0) > DEEP_FILES:
                self.gap, deep = True, False
            self.dirty[node] = self.dirty.get(node, False) or deep
            self.activity[node] += 1

    def flush_activity(self, ts):
        with self.lock:
            counts, self.activity = self.activity, collections.Counter()
        if counts:
            with db() as conn:
                conn.executemany(
                    """INSERT INTO activity VALUES(?,?,?) ON CONFLICT(ts,path)
                       DO UPDATE SET events=events+excluded.events""",
                    [(ts - ts % 60, path, n) for path, n in counts.items()],
                )

    def request_full(self):
        with self.lock:
            self.full_requested = "manual"
        self.wake.set()

    def refresh(self, path):
        """Re-read one recorded folder at the next loop, after a running scan."""
        path = refresh_target(path)
        self.request([path])
        return path

    def take_requests(self):
        """Pick up requests other processes (MCP clients) left in the database.
        A request left more than an hour ago, while the service was stopped,
        is dropped. Errors here never delay scans."""
        keys = tuple(REQUESTS.values())
        marks = ",".join("?" * len(keys))
        query = f"SELECT key,value FROM health WHERE key IN ({marks})"
        try:
            with db() as conn:
                waiting = conn.execute(query, keys).fetchall() or conn.execute(
                    "SELECT 1 FROM refresh_request LIMIT 1"
                ).fetchone()
                if not waiting:
                    return
                conn.execute("BEGIN IMMEDIATE")
                found = dict(conn.execute(query, keys).fetchall())
                conn.execute(f"DELETE FROM health WHERE key IN ({marks})", keys)
                folders = conn.execute("SELECT path,at FROM refresh_request").fetchall()
                conn.execute("DELETE FROM refresh_request")
        except sqlite3.Error as exc:
            self.health.failed("request_error", exc)
            return
        now = time.time()
        fresh = {
            key
            for key, value in found.items()
            if value.isdecimal() and now - int(value) <= REQUEST_TTL
        }
        if REQUESTS["fda"] in fresh:
            self.check_now()
        if REQUESTS["scan"] in fresh:
            with self.lock:
                self.full_requested = self.full_requested or "agent"
        paths = [path for path, at in folders if now - at <= REQUEST_TTL]
        if paths:
            self.request(paths)

    def request(self, paths, deep=True):
        with self.lock:
            for path in paths:
                if path in self.dirs or path in self.blocked:
                    self.dirty[path] = self.dirty.get(path, False) or deep
                    continue
                # Not recorded yet (or too small): re-walk the nearest recorded folder.
                node = parent(path)
                while node is not None and node not in self.dirs:
                    node = parent(node)
                if node is not None:
                    self.dirty[node] = self.dirty.get(node, False)
            self.urgent = True
        self.wake.set()

    # ---- scheduling ---------------------------------------------------------
    def due(self, now):
        with db() as conn:
            access = conn.execute(
                "SELECT MAX(path='/') FROM visibility_request"
            ).fetchone()[0]
            full = conn.execute(
                "SELECT MAX(finished) FROM scan WHERE kind='full' AND status='ok'"
            ).fetchone()[0]
            last = conn.execute(
                "SELECT MAX(finished) FROM scan WHERE status='ok'"
            ).fetchone()[0]
            drift = conn.execute(
                "SELECT value FROM health WHERE key='clone_drift'"
            ).fetchone()
        with self.lock:
            if (
                full
                and drift
                and drift[0].isdecimal()
                and int(drift[0]) >= CLONE_DRIFT
                and now - full >= CLONE_FULL_AFTER
            ):
                self.full_requested = self.full_requested or "clones"
            if (
                access == 1
                or self.full_requested
                or not full
                or now - full >= FULL_EVERY
            ):
                return "full"
            if self.gap and now - full >= GAP_FULL_AFTER:
                return "full"
            if self.restarted:
                self.restarted = False
                if now - full >= RESTART_FULL_AFTER:
                    self.full_requested = "restart"
                    return "full"
            if access == 0 or (
                self.dirty and (self.urgent or now - (last or 0) >= INCREMENTAL_EVERY)
            ):
                return "incremental"
        return None

    def check_access(self, now):
        """Switch scans to the scanner's own permission once it is granted."""
        if LINUX or now - self.fda_checked < FDA_EVERY:
            return
        self.fda_checked = now
        granted = full_disk_access()
        if granted is None:
            return
        value = "on" if granted else "off"
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT value FROM health WHERE key='fda'").fetchone()
            if row is not None:
                changed = row[0] != value
            else:
                changed = (
                    granted
                    and conn.execute("SELECT 1 FROM node LIMIT 1").fetchone()
                    is not None
                )
            if changed:
                conn.execute("INSERT INTO visibility_request(path) VALUES('/')")
            conn.execute("INSERT OR REPLACE INTO health VALUES('fda',?)", (value,))
            # Remember which build held the grant: when a later one is denied,
            # the grant no longer matches it and is waiting to be renewed.
            if granted:
                conn.execute(
                    "INSERT OR REPLACE INTO health VALUES('fda_build',?)",
                    (probe_build() or "",),
                )
            elif row is not None and row[0] == "on":
                conn.execute(
                    "INSERT OR IGNORE INTO health VALUES('fda_build','earlier')"
                )
        self.fda = granted
        if changed:
            self.wake.set()
        if not granted:
            self.prompt_once()

    def prompt_once(self):
        """Open the settings once per scanner build: a new signature (an ad-hoc
        rebuild, or the switch to the local signing identity) drops the grant."""
        build = probe_build()
        with db() as conn:
            row = conn.execute(
                "SELECT value FROM health WHERE key='fda_prompted'"
            ).fetchone()
        if not build or (row and row[0] == build):
            return False
        storage.status("fda_prompted", build)
        open_fda_settings()
        return True

    def check_now(self):
        self.fda_checked = 0
        self.wake.set()

    def loop(self, stop):
        retry_at = 0
        delay = SCAN_RETRY_INITIAL
        while not stop.is_set():
            self.health.beat()
            try:
                self.take_requests()
                self.check_access(time.time())
                self.flush_activity(int(time.time()))
                if time.monotonic() >= retry_at:
                    kind = self.due(time.time())
                    if kind:
                        self.run(kind == "full")
                        delay = SCAN_RETRY_INITIAL
            except Exception as exc:
                if time.monotonic() >= retry_at:
                    retry_at = time.monotonic() + delay
                    delay = min(delay * 2, SCAN_RETRY_MAX)
                self.health.failed("scan_error", exc)
            self.wake.wait(15)
            self.wake.clear()

    # ---- scanning -----------------------------------------------------------
    def run(self, full):
        with self.lock:
            dirty, self.dirty = self.dirty, {}
            urgent = self.urgent
            self.urgent = False
            reason = "incremental"
            if full:
                reason = self.full_requested or ("event_gap" if self.gap else "daily")
                self.full_requested, self.gap = None, False
            event_id = self.event_id
        started = time.time()
        try:
            summary = scan(full, dirty, self.report, own=self.fda, reason=reason)
        except BaseException:
            with self.lock:
                for path, deep in dirty.items():
                    self.dirty[path] = self.dirty.get(path, False) or deep
                self.urgent |= urgent
                if full:
                    self.full_requested = self.full_requested or reason
            raise
        finally:
            self.progress = None
        with self.lock:  # folders this scan kept as last seen are read again next time
            for path in summary.get("held", ()):
                self.dirty[path] = True
        if event_id:
            storage.status("fsevents_id", event_id)
        storage.status("scan_seconds", round(time.time() - started, 1))
        self.reload()
        return summary

    def report(self, files, kind):
        self.health.beat()
        self.progress = {"files": files, "kind": kind, "since": int(time.time())}


def control(roots, tracked, pruned, skip):
    out = bytearray()
    for path in roots:
        out += b"R" + os.fsencode(to_disk(path)) + b"\0"
    for path in tracked:
        out += b"T" + os.fsencode(to_disk(path)) + b"\0"
    for path, row in pruned:
        out += b"P%d\t%d\t%d\t%d\t" % (
            row["bytes"],
            row["files"],
            row["dirs"],
            row["unreadable"],
        )
        for column in storage.SIZE_COLUMNS:
            value = row.get(column)
            out += b"-\t" if value is None else b"%d\t" % value
        out += os.fsencode(to_disk(path)) + b"\0"
    for path in skip:
        out += b"S" + os.fsencode(to_disk(path)) + b"\0"
    return bytes(out)


class ProbeFailed(RuntimeError):
    """The scanner stopped early: its exit status (an errno) and, when it said,
    the folder it stopped at."""

    def __init__(self, code, path=None):
        self.code, self.path = code, path
        super().__init__(f"Scan did not finish ({code})" + (f" at {path}" if path else ""))


def run_probe(payload, timeout, on_progress, own=False):
    mode = ["--own"] if own else []
    # The Linux scanner lowers its own CPU and I/O priority.
    nice = [] if LINUX else ["/usr/bin/nice", "-n", "10"]
    child = subprocess.Popen(
        [*nice, str(probe_path()), "scan", *mode, str(MIN_BYTES)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,  # the respawned scanner is killed with its parent
    )

    def kill():
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except OSError:
            child.kill()

    timer = threading.Timer(timeout, kill)
    timer.start()
    out, fragment = [], b""
    failure = ()  # (errno, path) from an e record
    group = None  # where the last g record sits in out; -1 once it was dropped
    try:
        child.stdin.write(payload)
        child.stdin.close()
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            files_seen = 0
            last_report = time.monotonic()
            while True:
                ready = selector.select(timeout=PROBE_HEARTBEAT)
                if time.monotonic() - last_report >= PROBE_HEARTBEAT:
                    # The native probe can traverse many directories between reports.
                    on_progress(files_seen)
                    last_report = time.monotonic()
                if not ready:
                    continue
                data = os.read(child.stdout.fileno(), 1 << 20)
                if not data:
                    break
                *items, fragment = (fragment + data).split(b"\0")
                for item in items:
                    kind, size, files, dirs, unreadable, mtime, attr, excl, raw = (
                        item.split(b"\t", 8)
                    )
                    kind = kind.decode()
                    if kind == "e":
                        failure = (int(size), from_disk(os.fsdecode(raw)))
                        continue
                    if kind == "n":
                        files_seen = int(files)
                        on_progress(files_seen)
                        last_report = time.monotonic()
                        continue
                    if kind == "g":
                        group = len(out)
                    elif kind == "m" and group == -1:
                        continue
                    if LINUX:
                        try:
                            raw.decode()
                        except UnicodeDecodeError:
                            # Linux names need not be UTF-8 and the database
                            # cannot store them; the bytes stay in the parent.
                            # A shared group with such a folder is not kept.
                            if kind == "m":
                                del out[group:]
                                group = -1
                            continue
                    out.append(
                        (
                            kind,
                            from_disk(os.fsdecode(raw)) if raw else None,
                            int(size),
                            int(files),
                            int(dirs),
                            int(unreadable),
                            int(mtime),
                            None if attr == b"-" else int(attr),
                            None if excl == b"-" else int(excl),
                        )
                    )
        code = child.wait()
    finally:
        timer.cancel()
        if child.poll() is None:
            kill()
            child.wait()
        child.stdout.close()
    if code:
        raise ProbeFailed(code, failure[1] if failure and failure[0] == code else None)
    return out


def plan(full, dirty, nodes):
    """Choose scan roots and the clean subtrees whose totals can be reused."""
    if full or "/" not in nodes:
        return ["/"], [], set()
    recorded = set()
    for path in dirty:
        while path not in nodes or nodes[path]["kind"] == "f":
            path = parent(path)
        recorded.add(path)
    roots = [p for p in recorded if not any(a in recorded for a in ancestors(p))]
    needed = set(recorded)
    for path in recorded:
        needed.update(ancestors(path))
    # Only the originally dirty subtree needs a deep walk. A promoted root
    # may have large, clean siblings whose totals are still reusable.
    deep = [p for p, d in dirty.items() if d]

    def under_deep(path):
        return any(path == d or path.startswith(d.rstrip("/") + "/") for d in deep)

    pruned = [
        (p, row)
        for p, row in nodes.items()
        if row["kind"] == "d" and p not in needed and not under_deep(p)
    ]
    return sorted(roots), pruned, needed


def inside(path, root):
    return root == "/" or path == root or path.startswith(root + "/")


def looked(path, roots, reused):
    """Whether a scan read what path holds now: it lies in one of the walked
    roots and in no subtree the scan reused."""
    root = next((r for r in roots if inside(path, r)), None)
    if root is None:
        return False
    node = path
    while node != root:
        if node in reused:
            return False
        node = parent(node)
    return True


def lowest(paths):
    """The lowest folder holding every path."""
    common = paths[0]
    for path in paths[1:]:
        while not inside(path, common):
            common = parent(common)
    return common


def fresh_shares(found):
    """Rows for the share table from a scan's g records: groups seen whole
    whose members sit in more than one recorded folder."""
    out = []
    for share in found:
        places = sorted(set(share["places"]))
        if len(places) > 1:
            out.append(
                (
                    lowest(places),
                    share["owner"],
                    json.dumps(places),
                    share["attributed"] or 0,
                    share["exclusive"] or 0,
                )
            )
    return out


# Folders one scan may keep as last seen when reading them was interrupted.
HOLD_MAX = 3


def held_folder(exc, roots, nodes, held):
    """The recorded folder to keep as last scanned when the scanner was
    interrupted (EINTR) inside it, or None when the scan has to fail."""
    if exc.code != errno.EINTR or not exc.path or len(held) >= HOLD_MAX:
        return None
    node = exc.path
    while node not in nodes or nodes[node]["kind"] != "d":
        if node == "/":
            return None
        node = parent(node)
    if node == "/" or node in held or not any(inside(node, r) for r in roots):
        return None
    return node


def scan(full, dirty, on_progress=lambda files, kind: None, own=False, reason=None):
    started = int(time.time())
    reason = reason or ("manual" if full else "incremental")
    with db() as conn:
        # Capture the scope and its pending requests in the same read snapshot.
        conn.execute("BEGIN")
        nodes = {r["path"]: r for r in records(conn, "SELECT * FROM node")}
        shares = records(conn, "SELECT * FROM share")
        ok = protected_keys(conn)
        pending = conn.execute(
            "SELECT id,path FROM visibility_request ORDER BY id"
        ).fetchall()
    visibility_id = None
    if pending:
        visibility_id = pending[-1]["id"]
        reason = "access_change"
        dirty = dict(dirty)
        for _, path in pending:
            if path == "/":
                full = True
            else:
                dirty[path] = True
    roots, pruned, _ = plan(full, dirty, nodes)
    if not roots:
        return {
            "kind": "incremental",
            "reason": reason,
            "roots": 0,
            "entries": 0,
            "removed": 0,
            "points": 0,
        }
    kind = "full" if roots == ["/"] and not pruned else "incremental"
    skip = [p for key, p in protected_paths().items() if key not in ok]
    keep = {p for key, p in protected_paths().items() if key in ok}
    tracked = sorted({p for p in nodes if p != "/"} | keep)
    timeout = FULL_TIMEOUT if kind == "full" else 900
    held = []
    try:
        while True:
            payload = control(roots, tracked, pruned, skip)
            try:
                rows = run_probe(payload, timeout, lambda files: on_progress(files, kind), own)
                break
            except ProbeFailed as exc:
                folder = held_folder(exc, roots, nodes, held)
                if folder is None:
                    raise
                # Read it again next time; until then it keeps its last snapshot,
                # reused like a clean folder so the folders above stay right.
                logging.warning("Scan interrupted at %s: %s keeps its last size", exc.path, folder)
                held.append(folder)
                if folder in roots:
                    roots.remove(folder)
                else:
                    pruned.append((folder, nodes[folder]))
                if not roots:
                    return {"kind": "incremental", "reason": reason, "roots": 0, "entries": 0,
                            "removed": 0, "points": 0, "held": held}
                kind = "full" if roots == ["/"] and not pruned else "incremental"
        summary = apply(
            rows,
            roots,
            nodes,
            started,
            kind,
            keep,
            reason=reason,
            visibility_id=visibility_id,
            shares=shares,
        )
        summary["held"] = held
        return summary
    except Exception as exc:
        with db() as conn:
            conn.execute(
                "INSERT INTO scan(started,finished,kind,reason,roots,entries,files,status) VALUES(?,?,?,?,?,?,?,?)",
                (
                    started,
                    int(time.time()),
                    kind,
                    reason,
                    len(roots),
                    0,
                    0,
                    str(exc)[:200],
                ),
            )
        raise


def apply(
    rows,
    roots,
    nodes,
    started,
    kind,
    keep=frozenset(),
    *,
    reason="unknown",
    visibility_id=None,
    shares=(),
):
    now = int(time.time())
    emitted, reused, missing, charges, found = {}, set(), set(), [], []
    for k, path, size, files, dirs, unreadable, mtime, attr, excl in rows:
        if k == "p":
            reused.add(path)
        elif k == "-":
            missing.add(path)
        elif k == "c":
            charges.append((path, attr))
        elif k == "g":
            found.append(
                {"owner": path, "attributed": attr, "exclusive": excl, "places": []}
            )
        elif k == "m" and found:
            found[-1]["places"].append(path)
        elif k in KINDS:
            emitted[path] = {
                "kind": k,
                "bytes": size,
                "files": files,
                "dirs": dirs,
                "unreadable": unreadable,
                "mtime": mtime,
                "attributed_bytes": attr,
                "exclusive_bytes": excl,
            }
    for path in missing:
        emitted.pop(path, None)

    def add_up(path, column, amount):  # to path and every walked row above it
        node = path
        while node is not None:
            e = emitted.get(node)
            if e and e[column] is not None:
                e[column] += amount
            if node in roots:
                break
            node = parent(node)

    # A clone family whose original is gone belongs to its oldest copy, known
    # only once the walk ends: add it to that copy and every row above it.
    for path, shared in charges:
        add_up(path, "attributed_bytes", shared)
    # Groups seen whole by an earlier walk that this one saw only in part
    # (some members sit in subtrees it reused or outside its roots) keep what
    # they contributed: the lowest folder holding them all still frees their
    # data, and the owner still holds its charge. Groups it walked whole are
    # in found again, or are gone.
    carried, dropped = 0, []
    if kind != "full":
        for share in shares:
            if all(looked(p, roots, reused) for p in json.loads(share["places"])):
                dropped.append(share["id"])
                continue
            carried += 1
            at, owner = emitted.get(share["at"]), share["owner"]
            if at and at["kind"] == "d":
                add_up(share["at"], "exclusive_bytes", share["exclusive"])
            if owner in emitted:
                add_up(owner, "attributed_bytes", share["attributed"])
    # Exclusive <= attributed <= bytes; hard-link shares round down per link.
    for e in emitted.values():
        if e["attributed_bytes"] is not None:
            e["attributed_bytes"] = min(e["bytes"], e["attributed_bytes"])
            if e["exclusive_bytes"] is not None:
                e["exclusive_bytes"] = min(e["attributed_bytes"], e["exclusive_bytes"])
    drift = 0 if kind == "full" else clone_drift(roots, emitted, nodes, missing)
    gone = {}  # path -> last known size (0 when deleted)
    # Entries that shrank to almost nothing stop being recorded. Unreadable or
    # skipped entries are kept only below a recorded parent.
    alive = set(nodes) | set(emitted)
    gone_attributed = {}  # an item dropped below DROP_BYTES keeps its last Size
    for path in sorted(emitted, key=len):
        if path in roots:
            continue
        e = emitted[path]
        # Opted-in protected folders stay recorded however small they are.
        small = e["kind"] in "df" and e["bytes"] < DROP_BYTES and path not in keep
        if small or parent(path) not in alive:
            if path in nodes:
                gone[path] = e["bytes"] if small else 0
                if small:
                    gone_attributed[path] = e["attributed_bytes"]
            emitted.pop(path)
            alive.discard(path)
    for root in roots:
        for path in nodes:
            if path in emitted or path in gone or not inside(path, root):
                continue
            if root in missing or not any(
                a in reused for a in (path, *ancestors(path))
            ):
                gone[path] = 0

    # A folder that became readable (or stopped being readable) changes what the
    # scan can see, not what is on disk. Rewrite history so it does not read as growth.
    flips = {}
    for path, e in emitted.items():
        old = nodes.get(path)
        if old and (old["kind"] in "sx") != (e["kind"] in "sx"):
            flips[path] = e["bytes"] - old["bytes"]
    hidden = {p for p in gone if any(a in flips for a in ancestors(p))}

    # Folders above the walked roots move by the roots' changes. An unknown
    # size (None) before or after leaves the folders above unknown too.
    totals = collections.defaultdict(lambda: [0, 0, 0, 0, 0, 0])
    for root in roots:
        new = None if root in missing else emitted.get(root)
        old = nodes.get(root)
        delta = [
            (new or {}).get(f, 0) - ((old or {}).get(f) or 0)
            for f in ("bytes", "files", "dirs", "unreadable")
        ]
        for f in storage.SIZE_COLUMNS:
            after = new.get(f) if new else 0
            before = old.get(f) if old else 0
            delta.append(None if after is None or before is None else after - before)
        for anc in ancestors(root):
            for i, d in enumerate(delta):
                if totals[anc][i] is not None:
                    totals[anc][i] = None if d is None else totals[anc][i] + d

    shifts = flips.copy()
    if visibility_id is not None:
        for path, entry in emitted.items():
            if path not in nodes:
                shifts[path] = entry["bytes"]
    # A directory's size already contains its descendants' shares.
    revealed = {
        p: shift
        for p, shift in shifts.items()
        if not any(a in shifts for a in ancestors(p))
    }

    changed = 0
    with db() as conn:
        for path, shift in revealed.items():
            prefix = path.rstrip("/") + "/"
            # '0' follows '/' in SQLite's binary ordering. This bounds the
            # descendant range on the (path, ts) index, including literal glob characters.
            conn.execute(
                "DELETE FROM point WHERE path=? OR (path>=? AND path<?)",
                (path, prefix, path.rstrip("/") + "0"),
            )
            if not shift:
                continue
            for anc in ancestors(path):
                # The attributed size before is not known any more.
                conn.execute(
                    "UPDATE point SET bytes=MAX(0,bytes+?),attributed=NULL WHERE path=? AND ts<=?",
                    (shift, anc, now),
                )
                conn.execute(
                    "UPDATE node SET pbytes=pbytes+? WHERE path=? AND pbytes IS NOT NULL",
                    (shift, anc),
                )
        for path, e in emitted.items():
            seen = (
                0
                if path in revealed or any(a in revealed for a in ancestors(path))
                else now
            )
            conn.execute(
                """INSERT INTO node(path,parent,kind,bytes,files,dirs,unreadable,mtime,first_seen,updated,pbytes,
                   attributed_bytes,exclusive_bytes)
                   VALUES(?,?,?,?,?,?,?,?,?,?,NULL,?,?)
                   ON CONFLICT(path) DO UPDATE SET kind=excluded.kind,bytes=excluded.bytes,
                   files=excluded.files,dirs=excluded.dirs,unreadable=excluded.unreadable,
                   mtime=excluded.mtime,updated=excluded.updated,
                   attributed_bytes=excluded.attributed_bytes,exclusive_bytes=excluded.exclusive_bytes,
                   first_seen=MIN(COALESCE(node.first_seen,excluded.first_seen),excluded.first_seen)""",
                (
                    path,
                    parent(path),
                    e["kind"],
                    e["bytes"],
                    e["files"],
                    e["dirs"],
                    e["unreadable"],
                    e["mtime"],
                    seen,
                    now,
                    e["attributed_bytes"],
                    e["exclusive_bytes"],
                ),
            )
            if path in flips:
                conn.execute("UPDATE node SET pbytes=NULL WHERE path=?", (path,))
        for path, (b, f, d, u, a, x) in totals.items():
            if (
                path in nodes
                and path not in gone
                and (a is None or x is None or any((b, f, d, u, a, x)))
            ):
                # Exclusive <= attributed <= bytes. NULL (unknown) stays NULL.
                conn.execute(
                    """UPDATE node SET bytes=MAX(0,bytes+?),files=MAX(0,files+?),dirs=MAX(0,dirs+?),
                       unreadable=MAX(0,unreadable+?),
                       attributed_bytes=MIN(MAX(0,bytes+?),MAX(0,attributed_bytes+?)),
                       exclusive_bytes=MIN(MAX(0,bytes+?),MAX(0,attributed_bytes+?),MAX(0,exclusive_bytes+?)),
                       updated=? WHERE path=?""",
                    (b, f, d, u, b, a, b, a, x, now, path),
                )
        for path, final in gone.items():
            conn.execute("DELETE FROM node WHERE path=?", (path,))
            if path in hidden:
                conn.execute("DELETE FROM point WHERE path=?", (path,))
            elif nodes[path]["pbytes"] is not None and nodes[path]["pbytes"] != final:
                conn.execute(
                    "INSERT OR REPLACE INTO point(path,ts,bytes,attributed) VALUES(?,?,?,?)",
                    (path, now, final, gone_attributed.get(path, 0 if not final else None)),
                )
        for path in set(emitted) | set(totals):
            row = conn.execute(
                "SELECT bytes,pbytes,attributed_bytes FROM node WHERE path=?", (path,)
            ).fetchone()
            if row and not (row[1] is None or abs(row[0] - row[1]) >= POINT_STEP):
                # Clones change Size without changing du: keep those points too.
                last = conn.execute(
                    "SELECT attributed FROM point WHERE path=? ORDER BY ts DESC LIMIT 1",
                    (path,),
                ).fetchone()
                moved = row[2] is not None and (
                    last is None or last[0] is None or abs(row[2] - last[0]) >= POINT_STEP
                )
            else:
                moved = row is not None
            if moved:
                conn.execute(
                    "INSERT OR REPLACE INTO point(path,ts,bytes,attributed) VALUES(?,?,?,?)",
                    (path, now, row[0], row[2]),
                )
                conn.execute("UPDATE node SET pbytes=? WHERE path=?", (row[0], path))
                changed += 1
        root = conn.execute(
            "SELECT files,attributed_bytes FROM node WHERE path='/'"
        ).fetchone()
        # The root's attributed size: the change list compares the volume's
        # used change with it (certainty.unseen_rows).
        conn.execute(
            """INSERT INTO scan(started,finished,kind,reason,roots,entries,files,status,seconds,
               attributed) VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                started,
                now,
                kind,
                reason,
                len(roots),
                len(emitted),
                root[0] if root else 0,
                "ok",
                now - started,
                root[1] if root else None,
            ),
        )
        if kind == "full":
            conn.execute("DELETE FROM share")
        else:
            conn.executemany("DELETE FROM share WHERE id=?", [(i,) for i in dropped])
        conn.executemany(
            "INSERT INTO share(at,owner,places,attributed,exclusive) VALUES(?,?,?,?,?)",
            fresh_shares(found),
        )
        if kind == "full":
            compact(conn, now)
            conn.execute("INSERT OR REPLACE INTO health VALUES('clone_drift','0')")
            conn.execute(
                "DELETE FROM health WHERE key=?", (storage.MIGRATION_SCAN,)
            )
        elif drift:
            conn.execute(
                """INSERT INTO health VALUES('clone_drift',?) ON CONFLICT(key)
                   DO UPDATE SET value=CAST(CAST(value AS INTEGER)+? AS TEXT)""",
                (str(drift), drift),
            )
        if visibility_id is not None:
            conn.execute("DELETE FROM visibility_request WHERE id<=?", (visibility_id,))
    return {
        "kind": kind,
        "reason": reason,
        "roots": len(roots),
        "entries": len(emitted),
        "removed": len(gone),
        "points": changed,
        "carried": carried,
    }


def clone_drift(roots, emitted, nodes, missing):
    """Bytes whose sharing changed under the walked roots: how far the folders
    an incremental scan did not walk may have drifted. Copies of a clone family
    outside the walk keep what the last scan recorded, so cloning, deleting or
    editing copies moves bytes minus attributed or bytes minus exclusive. Plain
    growth and deletion move all three alike and count nothing."""

    def gap(row, column):  # bytes not counted in column; None when unknown
        if row is None:
            return 0
        return None if row[column] is None else (row["bytes"] or 0) - row[column]

    total = 0
    for root in roots:
        new = None if root in missing else emitted.get(root)
        old = nodes.get(root)
        moved = [
            abs(gap(new, column) - gap(old, column))
            for column in storage.SIZE_COLUMNS
            if gap(new, column) is not None and gap(old, column) is not None
        ]
        total += max(moved, default=0)
    return total


def compact(conn, now):
    """Keep one baseline before ninety days and hourly resolution after two days."""
    cutoff, hourly = now - 90 * 86400, now - 2 * 86400
    conn.execute(
        """DELETE FROM point WHERE rowid IN (
               SELECT id FROM (
                   SELECT rowid AS id, ROW_NUMBER() OVER (
                       PARTITION BY path, CASE WHEN ts>=? THEN ts/3600 END
                       ORDER BY ts DESC
                   ) AS position FROM point WHERE ts<?
               ) WHERE position>1
           )""",
        (cutoff, hourly),
    )
    conn.execute("DELETE FROM activity WHERE ts<?", (now - 86400,))
    conn.execute("DELETE FROM scan WHERE finished<?", (now - 90 * 86400,))


# ---- queries ------------------------------------------------------------------
def window_seconds(window):
    if window not in WINDOWS:
        raise ValueError("Window must be 1h, 24h, 7d or 30d")
    return WINDOWS[window]


def coverage(conn):
    return conn.execute(
        "SELECT MIN(finished) FROM scan WHERE kind='full' AND status='ok'"
    ).fetchone()[0]


def baseline(conn, window, now=None):
    now = now or int(time.time())
    first = coverage(conn)
    target = now - window_seconds(window)
    return (max(target, first) if first else None), first


# A point's size as Size shows it: attributed (each block once), else du for
# points recorded before history kept attributed sizes.
POINT_SIZE = "COALESCE(attributed,bytes)"


def base_point(conn, path, at):
    """(du, attributed) at `at`, or None."""
    return conn.execute(
        "SELECT bytes,attributed FROM point WHERE path=? AND ts<=? ORDER BY ts DESC LIMIT 1",
        (path, at),
    ).fetchone()


def first_point(conn, path, at):
    """Earliest (du, attributed) after `at`: the baseline for entries revealed later."""
    return conn.execute(
        "SELECT bytes,attributed FROM point WHERE path=? AND ts>? ORDER BY ts LIMIT 1",
        (path, at),
    ).fetchone()


def base_bytes(conn, path, at):
    row = conn.execute(
        f"SELECT {POINT_SIZE} FROM point WHERE path=? AND ts<=? ORDER BY ts DESC LIMIT 1",
        (path, at),
    ).fetchone()
    return row[0] if row else None


def paired(du, attributed, base_du, base_attributed):
    """Size now and at the baseline in one basis, and whether it is a bound.

    Changes count attributed size, so new or deleted clones of data kept
    elsewhere are not growth or freeing. A baseline recorded before history
    kept attributed sizes has only du: the change is then at most the size now
    (attributed growth cannot exceed it) and at least du's change, so the
    smaller of the two, marked as an estimate. Without attributed now, du."""
    if base_du is None:
        return (du if attributed is None else attributed), None, False
    if attributed is None:
        return du, base_du, False
    if base_attributed is not None:
        return attributed, base_attributed, False
    delta = min(du - base_du, attributed)
    return attributed, attributed - delta, delta != du - base_du


def tighten(deltas, info, sizes, children):
    """A change counted from a du-only start is at most the Size now, which
    charges everything the folder held at the start as growth. Its children say
    more: the folder changed by what they changed (measured, or bounded in turn,
    or at most their Size now when unknown) plus what it holds directly, which
    held at least nothing at the start. Deepest first, so a bounded child is
    tightened before its parent. Only when every child has a Size; the top
    folder keeps its bound, so what no folder explains stays as it was."""
    bounded = [p for p, i in info.items() if i.get("delta_bound") and p != "/"]
    for path in sorted(bounded, key=lambda p: -p.count("/")):
        kids = children.get(path, [])
        if sizes.get(path) is None or any(k in sizes and sizes[k] is None for k in kids):
            continue
        held = max(0, sizes[path] - sum(sizes[k] for k in kids if k in sizes))
        most = held + sum(deltas[k] if k in deltas else sizes[k] for k in kids)
        if most < deltas[path]:
            deltas[path] = most
            info[path]["base"] = info[path]["bytes"] - most


TIGHTEN_BUDGET = 200  # folders read per tightened change; past it the bound stays


def tightened(conn, path, at, size, delta, seen=None):
    """One folder's change from a du-only start, tightened like `tighten`
    does for the whole change list, read from the database: its children's
    changes (bounded children tightened in turn), those of children gone
    since `at`, and at most what it holds directly. `seen` carries results
    and the folder budget across calls."""
    seen = {"budget": TIGHTEN_BUDGET} if seen is None else seen
    if path in seen:
        return seen[path]
    if path == "/" or size is None or seen["budget"] <= 0:
        return delta
    seen["budget"] -= 1
    kids = conn.execute(
        "SELECT path,bytes,attributed_bytes,first_seen FROM node WHERE parent=?", (path,)
    ).fetchall()
    if any(k[2] is None for k in kids):  # a child sized only by du
        return delta
    total = 0
    for kpath, du, attributed, first in kids:
        point = base_point(conn, kpath, at)
        if point is None and first == 0:
            point = first_point(conn, kpath, at)
        if point is None:  # new since `at`, or unknown then: at most its Size now
            total += attributed
            continue
        ksize, kbase, bound = paired(du, attributed, *point)
        kdelta = ksize - kbase
        total += tightened(conn, kpath, at, ksize, kdelta, seen) if bound else kdelta
    names = {k[0] for k in kids}
    prefix = path.rstrip("/") + "/"
    for (gone,) in conn.execute(
        "SELECT DISTINCT path FROM point WHERE path>? AND path<?", (prefix, prefix[:-1] + "0")
    ):
        if gone not in names and parent(gone) == path:
            was = base_bytes(conn, gone, at)
            total -= was or 0
    held = max(0, size - sum(k[2] for k in kids))
    seen[path] = min(delta, total + held)
    return seen[path]


def with_change(conn, row, at, seen=None):
    row = dict(row)
    if at is None:
        row.update(base=None, delta=None, new=False)
        return row
    point = base_point(conn, row["path"], at)
    if point is None and row["first_seen"] == 0:
        point = first_point(conn, row["path"], at)  # counted from when it became readable
    size, base, bound = paired(
        row["bytes"], row.get("attributed_bytes"), *(point or (None, None))
    )
    row["base"] = base
    row["new"] = base is None and row["first_seen"] > at
    row["delta"] = size - base if base is not None else (size if row["new"] else None)
    if bound:
        row["delta"] = tightened(conn, row["path"], at, size, row["delta"], seen)
        row["base"] = size - row["delta"]
    row["delta_bound"] = bound
    return row


def sparks(conn, paths, since, at):
    out = {p: [] for p in paths}
    if not paths:
        return out
    marks = ",".join("?" * len(paths))
    for path, ts, size in conn.execute(
        f"SELECT path,ts,{POINT_SIZE} FROM point WHERE path IN ({marks}) AND ts>? ORDER BY path,ts",
        (*paths, since),
    ):
        out[path].append([ts, size])
    if at is not None:
        for path in paths:
            base = base_bytes(conn, path, at)
            if base is not None:
                out[path].insert(0, [at, base])
    return out


def folder(path="/", window="24h", limit=60, depth=3):
    path = normalize(path)
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("Limit must be 1 to 200")
    if type(depth) is not int or not 1 <= depth <= 4:
        raise ValueError("Depth must be 1 to 4")
    now = int(time.time())
    with db() as conn:
        row = conn.execute("SELECT * FROM node WHERE path=?", (path,)).fetchone()
        if row is None:
            raise ValueError("Not scanned yet, or smaller than 16 MiB")
        at, first = baseline(conn, window, now)
        seen = {"budget": TIGHTEN_BUDGET}
        node = with_change(conn, row, at, seen)
        # Ranked by attributed size (each block once); rows recorded before it
        # existed fall back to bytes.
        kids = [
            with_change(conn, r, at, seen)
            for r in conn.execute(
                f"""SELECT * FROM node WHERE parent=?
                    ORDER BY {RANK} DESC, bytes DESC, path LIMIT ?""",
                (path, limit),
            )
        ]
        total_kids = conn.execute(
            """SELECT COUNT(*), COALESCE(SUM(bytes),0), SUM(attributed_bytes),
               SUM(exclusive_bytes), COUNT(*)-COUNT(attributed_bytes),
               COUNT(*)-COUNT(exclusive_bytes) FROM node WHERE parent=?""",
            (path,),
        ).fetchone()
        spark = sparks(
            conn,
            [k["path"] for k in kids[:40]] + [path],
            now - window_seconds(window),
            at,
        )
        for k in kids:
            k["spark"] = spark.get(k["path"])
        node["spark"] = spark[path]
        owners.attach([node, *kids])
        # Rings for the sunburst: descendants up to `depth` levels, at least
        # 0.15% of this folder, by attributed size, which adds up level by level.
        # A folder whose attributed size is 0 (all of it clones of data kept
        # elsewhere) is laid out by du instead: rings_by says which.
        size = node["attributed_bytes"]
        size = node["bytes"] if size is None else size
        rings_by = "attributed"
        if not size and node["bytes"]:
            rings_by, size = "bytes", node["bytes"]
        measure = RANK if rings_by == "attributed" else "bytes"
        rings, level, floor = [], [path], max(1, size) * 0.0015
        for _ in range(depth):
            if not level:
                break
            marks = ",".join("?" * len(level))
            found = records(
                conn,
                f"""SELECT path,parent,kind,bytes,attributed_bytes FROM node
                    WHERE parent IN ({marks}) AND {measure}>=?
                    ORDER BY {measure} DESC LIMIT 600""",
                (*level, floor),
            )
            rings.append(found)
            level = [r["path"] for r in found if r["kind"] == "d"]
        crumbs = [path, *ancestors(path)][::-1]
        # Each segment's own category, so a label filter fades exactly the
        # segments outside it; the label text stays with the list rows.
        placed = [r for ring in rings for r in ring]
        for r, found in zip(placed, owners.attach([{"path": r["path"]} for r in placed])):
            r["category"] = found["category"]

    def rest(column, listed, unknown):
        # The roll-up of items under 16 MiB. Attributed adds up exactly;
        # exclusive is the folder's minus its listed items', so it also holds
        # copies shared between items that only go when they all go.
        if node[column] is None or unknown:
            return None
        return max(0, node[column] - (listed or 0))

    return {
        "node": node,
        "children": kids,
        "children_count": total_kids[0],
        "other_bytes": max(0, node["bytes"] - total_kids[1]),
        "other_attributed_bytes": rest(
            "attributed_bytes", total_kids[2], total_kids[4]
        ),
        "other_exclusive_bytes": rest("exclusive_bytes", total_kids[3], total_kids[5]),
        "rings": rings,
        "rings_by": rings_by,
        "crumbs": crumbs,
        "window": window,
        "baseline": at,
        "coverage": first,
    }


def changes(window="24h", limit=30):
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Limit must be 1 to 100")
    now = int(time.time())
    with db() as conn:
        # Free space over the window, from the samples, like summary free_day:
        # known before the first scan, so it is also at the top level.
        free_delta = storage.free_change(
            conn,
            conn.execute("SELECT ts,free FROM sample ORDER BY ts DESC LIMIT 1").fetchone(),
            window_seconds(window),
        )
        at, first = baseline(conn, window, now)
        if at is None:
            return {
                "window": window,
                "baseline": None,
                "coverage": None,
                "sources": [],
                "summary": None,
                "free_delta": free_delta,
            }
        rows = conn.execute(
            """SELECT n.path,n.parent,n.kind,n.bytes,n.attributed_bytes,n.first_seen,n.unreadable,
               (SELECT bytes FROM point p WHERE p.path=n.path AND p.ts<=? ORDER BY ts DESC LIMIT 1),
               (SELECT attributed FROM point p WHERE p.path=n.path AND p.ts<=? ORDER BY ts DESC LIMIT 1),
               (SELECT bytes FROM point p WHERE p.path=n.path AND p.ts>? ORDER BY ts LIMIT 1),
               (SELECT attributed FROM point p WHERE p.path=n.path AND p.ts>? ORDER BY ts LIMIT 1)
               FROM node n""",
            (at, at, at, at),
        ).fetchall()
        deltas, info = {}, {}
        sizes, children = {}, collections.defaultdict(list)
        root_by_size = False
        facts = certainty.Facts()  # what could not be seen, for certainty
        for (path, par, kind, du, attributed, seen, unreadable,
             base_du, base_attributed, later_du, later_attributed) in rows:
            facts.node(path, kind, unreadable)
            sizes[path] = attributed
            if par is not None:
                children[par].append(path)
            if base_du is None and seen == 0:
                # revealed after the baseline: count from then
                base_du, base_attributed = later_du, later_attributed
                if base_du is not None:
                    facts.reveal(path)
            if base_du is None and seen <= at:
                continue
            size, base, bound = paired(du, attributed, base_du, base_attributed)
            if path == "/":
                root_by_size = attributed is not None and base_attributed is not None
            deltas[path] = size - (base or 0)
            info[path] = {
                "path": path,
                "parent": par,
                "kind": kind,
                "bytes": size,
                "base": base,
                "new": base is None,
                "change": None,
                "delta_bound": bound,
            }
        # Recorded entries that disappeared since the baseline.
        for path, base in conn.execute(
            f"""SELECT p.path,(SELECT {POINT_SIZE} FROM point q WHERE q.path=p.path AND q.ts<=? ORDER BY ts DESC LIMIT 1)
               FROM (SELECT DISTINCT path FROM point WHERE ts>?) p
               WHERE p.path NOT IN (SELECT path FROM node)""",
            (at, at),
        ):
            if base:
                deltas[path] = -base
                info[path] = {
                    "path": path,
                    "parent": parent(path),
                    "kind": "gone",
                    "bytes": 0,
                    "base": base,
                    "new": False,
                    "change": None,
                }
        for path in deltas.keys() - sizes.keys():  # gone since the baseline
            if info[path]["parent"] is not None:
                children[info[path]["parent"]].append(path)
        tighten(deltas, info, sizes, children)
        root = deltas.get("/")
        facts.finish()
        # Replaced temp copies and moved folders become one entry each.
        churn.fold(deltas, info)
        kids = collections.defaultdict(list)
        for path in deltas:
            if info[path]["parent"] is not None:
                kids[info[path]["parent"]].append(path)
        floor = CHANGE_FLOOR
        sources = []
        for path, d in deltas.items():
            moved = info[path].get("moved_bytes", 0)
            if (abs(d) < floor and moved < floor) or path == "/":
                continue
            # Skip a folder when one child accounts for most of its change.
            if any(
                deltas[c] * d > 0 and abs(deltas[c]) >= 0.7 * abs(d)
                for c in kids.get(path, [])
            ):
                continue
            sources.append(dict(info[path], delta=d))

        # Folded entries rank by the bytes they moved, so they keep the place
        # the separate growth and shrink entries would have had.
        def weight(r):
            return max(abs(r["delta"]), r.get("moved_bytes", 0))

        sources.sort(key=lambda r: -weight(r))
        sources = sources[:limit]
        owners.attach(sources)
        spark = sparks(
            conn, [s["path"] for s in sources], now - window_seconds(window), at
        )
        for s in sources:
            s["spark"] = spark[s["path"]]
        # How sure each entry is, then what no scanned folder explains.
        certainty.via_moves(info, sources)
        certainty.annotate(conn, sources, facts, at, MIN_BYTES)
        for s in sources:
            for key in ("members", "members_count", "via_move", "delta_bound"):
                s.pop(key, None)
        extra, unseen = certainty.unseen_rows(conn, at, root, root_by_size)
        sources = sorted(sources + extra, key=lambda r: -weight(r))[:limit]
        volume = conn.execute(
            "SELECT used FROM sample WHERE ts<=? ORDER BY ts DESC LIMIT 1", (at,)
        ).fetchone()
        latest = conn.execute(
            "SELECT used FROM sample ORDER BY ts DESC LIMIT 1"
        ).fetchone()
        scanned = [s for s in sources if not s.get("synthetic")]
        listed = {s["path"] for s in scanned}
        top = [
            s["delta"]
            for s in scanned
            if not any(a in listed for a in ancestors(s["path"]))
        ]
        grew = sum(d for d in top if d > 0)
        shrank = sum(d for d in top if d < 0)
    return {
        "window": window,
        "baseline": at,
        "coverage": first,
        "sources": sources,
        "free_delta": free_delta,
        "summary": {
            "free_delta": free_delta,
            "scanned_delta": root,
            "volume_delta": latest[0] - volume[0] if volume and latest else None,
            "grew": grew,
            "shrank": shrank,
            "moved": sum(s.get("moved_bytes", 0) for s in sources),
        }
        | unseen,
    }


def history(path, days=30):
    path = normalize(path)
    if type(days) is not int or not 1 <= days <= 90:
        raise ValueError("Days must be 1 to 90")
    now = int(time.time())
    with db() as conn:
        row = conn.execute("SELECT * FROM node WHERE path=?", (path,)).fetchone()
        since = now - days * 86400
        points = conn.execute(
            f"SELECT ts,{POINT_SIZE} FROM point WHERE path=? AND ts>? ORDER BY ts",
            (path, since),
        ).fetchall()
        before = base_bytes(conn, path, since)
        first = coverage(conn)
        # Change over each window by the rule the change list uses (paired).
        deltas = {}
        for window in ("24h", "7d", "30d"):
            at = now - window_seconds(window)
            point = base_point(conn, path, at) if first and first <= at else None
            if point is None:
                deltas[window] = None
            elif row is None:  # gone: what it held then
                was = point[1] if point[1] is not None else point[0]
                deltas[window] = {"delta": -was, "bound": False}
            else:
                size, base, bound = paired(row["bytes"], row["attributed_bytes"], *point)
                delta = size - base
                if bound:
                    delta = tightened(conn, path, at, size, delta)
                deltas[window] = {"delta": delta, "bound": bound}
    series = ([[since, before]] if before is not None else []) + [
        list(p) for p in points
    ]
    return {
        "path": path,
        "node": dict(row) if row else None,
        "points": series,
        "deltas": deltas,
        "since": since,
        "coverage": first,
    }


def largest_files(limit=20, under="/"):
    under = normalize(under)
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Limit must be 1 to 100")
    prefix = "/" if under == "/" else under + "/"
    with db() as conn:
        found = records(
            conn,
            """SELECT path,bytes,attributed_bytes,exclusive_bytes,mtime FROM node
               WHERE kind='f' AND substr(path,1,?)=? ORDER BY bytes DESC LIMIT ?""",
            (len(prefix), prefix, limit),
        )
    return owners.attach(found)


def active(limit=12):
    if type(limit) is not int or not 1 <= limit <= 40:
        raise ValueError("Limit must be 1 to 40")
    now = int(time.time())
    with db() as conn:
        at, _ = baseline(conn, "1h", now)
        rows = conn.execute(
            """SELECT a.path,SUM(a.events) AS events,n.bytes,n.first_seen,n.attributed_bytes FROM activity a
               JOIN node n ON n.path=a.path WHERE a.ts>=? GROUP BY a.path
               ORDER BY events DESC LIMIT ?""",
            (now - 3600, limit),
        ).fetchall()
        out = []
        for path, events, size, seen, attributed in rows:
            point = base_point(conn, path, at) if at else None
            now_size, base, _ = paired(size, attributed, *(point or (None, None)))
            out.append(
                {
                    "path": path,
                    "events": events,
                    "bytes": size,
                    "delta": now_size - base if base is not None else None,
                }
            )
    return out


def protected_state():
    if not PROTECTED:
        return []
    ok = allowed()
    paths = protected_paths()
    with db() as conn:
        found = {
            r["path"]: r
            for r in records(
                conn,
                f"SELECT path,kind,bytes FROM node WHERE path IN ({','.join('?' * len(paths))})",
                tuple(paths.values()),
            )
        }
    out = []
    for key, (label, rel) in PROTECTED.items():
        row = found.get(paths[key])
        if key not in ok:
            state = "locked" if row else "absent"
        elif row is None:
            state = "pending" if os.path.isdir(to_disk(paths[key])) else "absent"
        elif row["kind"] == "x":
            state = "denied"
        else:
            state = "readable"
        out.append(
            {
                "key": key,
                "label": label,
                "path": paths[key],
                "state": state,
                "bytes": row["bytes"] if row and row["kind"] == "d" else None,
            }
        )
    return out


def set_protected(keys, allow):
    if not isinstance(keys, list) or not keys or any(k not in PROTECTED for k in keys):
        raise ValueError("Invalid folder")
    if type(allow) is not bool:
        raise ValueError("Invalid action")
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        previous = protected_keys(conn)
        ok = previous | set(keys) if allow else previous - set(keys)
        if ok == previous:
            return ok
        conn.execute(
            "INSERT OR REPLACE INTO setting VALUES('protected',?)",
            (",".join(sorted(ok)),),
        )
        paths = protected_paths()
        roots = [paths[k] for k in ok - previous] if allow else ["/"]
        conn.executemany(
            "INSERT INTO visibility_request(path) VALUES(?)", [(p,) for p in roots]
        )
    return ok


def scan_state(space=None):
    with db() as conn:
        last = conn.execute("SELECT * FROM scan ORDER BY id DESC LIMIT 1").fetchone()
        full = conn.execute(
            "SELECT * FROM scan WHERE kind='full' AND status='ok' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        root = conn.execute(
            """SELECT bytes,attributed_bytes,exclusive_bytes,files,dirs,unreadable
               FROM node WHERE path='/'"""
        ).fetchone()
        count = conn.execute("SELECT COUNT(*) FROM node").fetchone()[0]
        fda, regrant = access_state(conn)
    return {
        "platform": sys.platform,
        "volume_name": storage.VOLUME_NAME,
        "fda": fda,
        "fda_regrant": regrant,
        "probe": str(probe_path()),
        "last": dict(last) if last else None,
        "last_full": dict(full) if full else None,
        "root": dict(root) if root else None,
        "recorded": count,
        "progress": space.progress if space else None,
        "home": home_key(),
        "min_bytes": MIN_BYTES,
    }
