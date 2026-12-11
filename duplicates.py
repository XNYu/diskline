"""Duplicate large files, and what removing the extra copies really frees.

Candidates are the files the scanner recorded (16 MiB and up), stated again
now. As fclones and jdupes do, files of one exact size are split in stages,
cheapest first: the first 64 KiB, the last 64 KiB, then the whole file
(BLAKE2b, read 1 MiB at a time). Hard links are one file. APFS clones of one
data stream (the same clone ID, every block shared) are identical by
construction, so only one of them is read in full, and none when they are
all there is. What removing all copies but one frees comes from the
scanner's size check (explain.size), the Frees of a Trash preview: clones
that share all their blocks free about nothing.

Only a loose document of the owner's is ever offered for removal: a copy
in Desktop, Documents, Downloads, Movies, Music, Pictures or a folder the
owner labelled as their own data, with no hidden folder, package, Python or
conda environment, node_modules, versioned package cache or repository data
on its path, and not tracked by git. Every other copy is kept and shown with
what it is part of (an app, an install, a package, the Trash ...). The copy
kept is a loose document when there is one, never a copy in the Trash while
another exists.

Reading runs at low I/O priority, within a byte budget per run, and a hash
cache keyed by path, device, inode, size, modification and change time makes
reruns cheap. Consent-protected folders the owner has not allowed are never
opened, no path is followed through a symbolic link (macOS), and files whose
data is in the cloud only (dataless) are not read, since reading would
download them. Nothing is moved or deleted here.
"""

from __future__ import annotations

import collections
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import logging
import os
import re
import sqlite3
import stat
import struct
import threading
import time
import unicodedata

import explain
import owners
import space
import storage
import trash
from storage import LINUX, db

log = logging.getLogger(__name__)
MiB = 2**20
GiB = 2**30
EDGE = 64 * 1024  # bytes hashed at each end
CHUNK = MiB
MIN_MIB = 16  # the scanner records files from 16 MiB
MAX_MIB = 1024 * 1024
BUDGET_GIB = 20
MAX_BUDGET_GIB = 1024
MAX_LIMIT = 100
AGENT_COPIES = 20  # copies listed per group for agents; the keeper first
KEEP_GROUPS = 500  # groups stored per run; the rest count in the totals
KEEP_RUNS = 10
CACHE_DAYS = 60  # cache rows unused this long are dropped
SAVE_SECONDS = 10  # hashes read are saved at least this often during a run
STALE = 60  # a running search whose heartbeat is older has stopped
BEAT = 1.0
WAIT = 20  # seconds find_duplicates waits before reporting progress
SIZE_SECONDS = 5
GIT_SECONDS = 4  # per repository, for git ls-files
GIT_PATHS = 1000  # paths per git ls-files call
# Folder names that mark copies to remove first.
DISPOSABLE_NAMES = {
    "cache": "cache",
    "caches": "cache",
    ".cache": "cache",
    "tmp": "temp",
    "temp": "temp",
    ".tmp": "temp",
    "backup": "backup",
    "backups": "backup",
    ".trash": "trash",
    "trash": "trash",
}
DISPOSABLE_CATEGORIES = {"cache": "cache", "temp": "temp", "backup": "backup", "build": "build"}
# What a copy can be part of, so that it cannot go on its own: label, advice.
INSIDE = {
    "app": ("In an app", "Part of an app or framework bundle: remove or update the whole app, not one file in it"),
    "install": ("In an install", "In one installed version of a tool: remove old versions with the tool's own cleanup, or the whole version folder"),
    "node_modules": ("In node_modules", "Installed by a package manager: remove the whole node_modules (the Stale node_modules rule) or reinstall"),
    "build": ("Build output", "Build output: clean the project or remove the whole build folder"),
    "simulator": ("Simulator", "Simulator data: delete unused simulators in Xcode or with xcrun simctl delete unavailable"),
    "git": ("In a repository", "In a git work tree: its files, tracked, ignored or untracked, belong to the project; clean it with git or the project's tools"),
    "project": ("In a project", "In a project folder: its files belong to the project; clean it with the project's tools"),
    "program": ("Program file", "A program or library something may run: remove it with what installed it"),
    "package": ("In a package", "Part of a package macOS shows as one item, such as a Photos library, a project or a virtual machine: manage it in its app"),
    "library": ("In a media library", "Managed by Music or TV: remove it in that app"),
    "device_backup": ("Device backup", "Part of an iPhone or iPad backup: delete whole backups in Finder"),
    "trash": ("In the Trash", "Already in the Trash: emptying it removes this copy, so a copy outside the Trash is kept"),
    "other": ("Not offered", "Only loose files in Desktop, Documents, Downloads, Movies, Music, Pictures or a folder you labelled Your own data are offered, outside hidden folders, packages, environments, repositories and projects"),
}
GIT_DATA_HINT = "Data of a version control repository: removing it breaks the repository"
HOME_GIT = ("Tracked in git", "Tracked in your home folder's git repository: removing it changes the repository")
# The owner's own folders: only loose files in them are offered.
USER_FOLDERS = ("Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures") + (("Videos",) if LINUX else ())
# Where files land on their way in: a copy filed elsewhere is the one kept.
INBOX_FOLDERS = ("Downloads", "Desktop")
VCS_DIRS = (".git", ".hg", ".svn", ".jj")
# A folder holding one of these is a project's root: its files belong to it.
PROJECT_FILES = frozenset(
    name.casefold()
    for name in (
        "Package.swift", "package.json", "Cargo.toml", "pyproject.toml", "setup.py", "go.mod",
        "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "Gemfile",
        "composer.json", "CMakeLists.txt", "Podfile", "pubspec.yaml", "deno.json",
    )
)
PROJECT_SUFFIXES = (".xcodeproj", ".xcworkspace", ".sln", ".csproj")
PROJECT_KINDS = ("git", "project")
# Folders macOS shows as one item (the CFURL package check covers types apps declare).
PACKAGE_SUFFIXES = (
    ".photoslibrary", ".musiclibrary", ".tvlibrary", ".fcpbundle", ".imovielibrary", ".logicx",
    ".band", ".sparsebundle", ".utm", ".pvm", ".vmwarevm", ".xcarchive", ".xcodeproj",
    ".xcworkspace", ".playground", ".rtfd", ".pages", ".numbers", ".key", ".photobooth",
    ".aplibrary", ".lrlibrary", ".scptd", ".pkg", ".mpkg",
)
# Folders the Music and TV apps manage.
LIBRARY_ROOTS = ("~/Music/Music", "~/Music/iTunes", "~/Movies/TV")
CONDA_HOMES = ("miniconda3", "anaconda3", "miniforge3", "mambaforge", "micromamba", ".conda")
LIBRARY_SUFFIXES = (".dylib", ".so", ".node")
BACKUP_SUFFIXES = (".bak", ".old", ".orig", "~")
BUNDLE_SUFFIXES = (
    ".app", ".framework", ".bundle", ".appex", ".plugin", ".kext", ".xpc", ".prefpane",
    ".qlgenerator", ".mdimporter", ".saver", ".driver", ".systemextension",
)
# Folders whose children, this many levels down, are one installed version.
INSTALL_ROOTS = (
    ("~/.local/share/mise/installs", 2),
    ("~/.asdf/installs", 2),
    ("~/.nvm/versions", 2),
    ("~/.volta/tools/image", 2),
    ("~/.sdkman/candidates", 2),
    ("~/.pyenv/versions", 1),
    ("~/.rbenv/versions", 1),
    ("~/.rustup/toolchains", 1),
    ("~/.local/share/uv/tools", 1),
    ("~/.local/share/uv/python", 1),
    ("/opt/homebrew/Cellar", 2),
    ("/opt/homebrew/Caskroom", 2),
    ("/usr/local/Cellar", 2),
    ("/usr/local/Caskroom", 2),
    *((f"~/{name}/envs", 1) for name in CONDA_HOMES),
    *((f"~/{name}", 0) for name in CONDA_HOMES if not name.startswith(".")),
)
VERSION = re.compile(r"v?\d+(\.\d+)+([-+._].*)?", re.I)
# sys/attr.h, sys/fcntl.h, sys/resource.h and sys/stat.h
ATTR_BIT_MAP_COUNT = 5
ATTR_CMN_RETURNED_ATTRS = 0x80000000
ATTR_CMNEXT_CLONEID = 0x00000100
ATTR_CMNEXT_EXT_FLAGS = 0x00000200
ATTR_CMNEXT_CLONE_REFCNT = 0x00001000
FSOPT_NOFOLLOW = 0x00000001
FSOPT_ATTR_CMN_EXTENDED = 0x00000020
FSOPT_NOFOLLOW_ANY = 0x00000800
EF_MAY_SHARE_BLOCKS = 0x00000001
EF_SHARES_ALL_BLOCKS = 0x00000040
SF_DATALESS = getattr(stat, "SF_DATALESS", 0x40000000)
# macOS: fail when any part of the path is a symbolic link (it cannot be
# combined with O_NOFOLLOW, which covers only the last part).
NOFOLLOW_ANY = 0 if LINUX else getattr(os, "O_NOFOLLOW_ANY", 0x20000000)
NOFOLLOW = NOFOLLOW_ANY or os.O_NOFOLLOW
IOPOL_TYPE_DISK, IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES = 0, 3
IOPOL_SCOPE_THREAD = 1
IOPOL_DEFAULT, IOPOL_THROTTLE = 0, 3
IOPOL_MATERIALIZE_DATALESS_FILES_OFF = 1
SCHEMA = """
CREATE TABLE IF NOT EXISTS hash_cache(path TEXT PRIMARY KEY, dev INTEGER NOT NULL,
    ino INTEGER NOT NULL, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
    head TEXT, tail TEXT, full TEXT, used INTEGER NOT NULL, ctime_ns INTEGER);
CREATE TABLE IF NOT EXISTS duplicate_run(id INTEGER PRIMARY KEY, started INTEGER NOT NULL,
    updated INTEGER NOT NULL, finished INTEGER, under TEXT NOT NULL,
    min_bytes INTEGER NOT NULL, budget INTEGER NOT NULL, status TEXT NOT NULL,
    progress TEXT, result TEXT, error TEXT);
"""
_ready = set()
_lock = threading.Lock()
_threads = {}
_local = threading.local()


class Changed(Exception):
    """The file changed, moved or was replaced while it was read."""


class Offline(Exception):
    """The file's data is in the cloud only: reading would download it."""


class Stopped(Exception):
    """This search's run is no longer running (marked stopped, or removed)."""


def ensure(conn):
    key = str(storage.STATE)
    if key not in _ready:
        conn.executescript(SCHEMA)
        columns = {row[1] for row in conn.execute("PRAGMA table_info(hash_cache)")}
        if "ctime_ns" not in columns:  # caches from before change times were kept
            conn.execute("ALTER TABLE hash_cache ADD COLUMN ctime_ns INTEGER")
        _ready.add(key)


# ---------- reading ----------


class _AttrList(ctypes.Structure):
    _fields_ = [
        ("bitmapcount", ctypes.c_ushort),
        ("reserved", ctypes.c_uint16),
        ("commonattr", ctypes.c_uint32),
        ("volattr", ctypes.c_uint32),
        ("dirattr", ctypes.c_uint32),
        ("fileattr", ctypes.c_uint32),
        ("forkattr", ctypes.c_uint32),
    ]


_libc = None


def libc():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
    return _libc


def clone_info(disk_path):
    """(clone ID, extended flags, clone count) of an APFS file, from
    getattrlist following no symbolic link anywhere in the path; None where
    macOS or the volume does not report all three (Linux, other file systems)."""
    if LINUX:
        return None
    try:
        call = libc().getattrlist
    except AttributeError:
        return None
    call.argtypes = [
        ctypes.c_char_p,
        ctypes.POINTER(_AttrList),
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_uint,
    ]
    wanted = ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS | ATTR_CMNEXT_CLONE_REFCNT
    request = _AttrList(ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_RETURNED_ATTRS, 0, 0, 0, wanted)
    buffer = ctypes.create_string_buffer(64)
    options = FSOPT_NOFOLLOW | FSOPT_NOFOLLOW_ANY | FSOPT_ATTR_CMN_EXTENDED
    if call(os.fsencode(disk_path), ctypes.byref(request), buffer, 64, options):
        return None
    raw = buffer.raw
    got = struct.unpack_from("5I", raw, 4)[4]
    if got & wanted != wanted:
        return None
    clone, flags = struct.unpack_from("QQ", raw, 24)
    (refcnt,) = struct.unpack_from("I", raw, 40)
    return clone, flags, refcnt


def set_io(low):
    """This thread's disk I/O priority: throttled (macOS) or the idle class
    (Linux) when low, else the process's own. True when it was set."""
    if LINUX:
        number = {"x86_64": 251, "aarch64": 30}.get(os.uname().machine)  # ioprio_set
        value = 3 << 13 if low else 2 << 13 | 4
        return bool(number) and libc().syscall(number, 1, threading.get_native_id(), value) == 0
    policy = IOPOL_THROTTLE if low else IOPOL_DEFAULT
    return libc().setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, policy) == 0


def throttle():
    """Lower this thread's I/O priority (and on Linux nice 19), and on macOS
    turn off downloading dataless files it touches. Returns what was set."""
    level = "normal"
    try:
        if LINUX:
            os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 19)
            level = "nice"
        else:
            libc().setiopolicy_np(
                IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                IOPOL_SCOPE_THREAD,
                IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
            )
        if set_io(True):
            _local.low = True
            level = "idle" if LINUX else "throttled"
    except (AttributeError, OSError):
        pass
    return level


@contextlib.contextmanager
def writing():
    """The database at normal I/O priority: a throttled thread holding its
    write lock would hold up everyone else's writes while it waits."""
    low = getattr(_local, "low", False)
    if low:
        with contextlib.suppress(AttributeError, OSError):
            set_io(False)
    try:
        with db() as conn:
            ensure(conn)
            yield conn
    finally:
        if low:
            with contextlib.suppress(AttributeError, OSError):
                set_io(True)


def identity(st):
    # The change time catches a rewrite that kept size and modification time.
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def stat_strict(disk_path):
    """lstat, except that on macOS no part of the path may be a symbolic link
    (a folder swapped for a link into a protected folder is not entered): the
    file is opened with O_NOFOLLOW_ANY, without reading, and stated."""
    if not NOFOLLOW_ANY:
        return os.lstat(disk_path)
    fd = os.open(disk_path, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW)
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


def linked(error):
    return error.errno == errno.ELOOP


def cost(unit, length):
    """Budget a read uses: a sparse or compressed file is charged its
    allocated size, not its length."""
    size = unit["id"][2]
    if length <= EDGE or not size:
        return length
    return min(length, length * unit["allocated"] // size)


def digest(unit, start, length, run):
    """BLAKE2b of length bytes from start in the unit's file, read through one
    descriptor that follows no symbolic link."""
    path = space.to_disk(unit["paths"][0])
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or identity(st) != unit["id"]:
            raise Changed
        if getattr(st, "st_flags", 0) & SF_DATALESS:
            raise Offline  # evicted since it was listed
        if length > EDGE:
            with contextlib.suppress(AttributeError, OSError):
                if LINUX:
                    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_SEQUENTIAL)
                else:  # do not fill the cache with what is read once
                    fcntl.fcntl(fd, fcntl.F_NOCACHE, 1)
        ratio = cost(unit, length) / length if length else 1
        hasher = hashlib.blake2b(digest_size=32 if length > EDGE else 16)
        buffer = bytearray(min(CHUNK, length))
        view = memoryview(buffer)
        left = length
        os.lseek(fd, start, os.SEEK_SET)
        with open(fd, "rb", buffering=0, closefd=False) as handle:
            while left:
                n = handle.readinto(view[: min(CHUNK, left)])
                if not n:
                    raise Changed  # shorter than it was
                hasher.update(view[:n])
                left -= n
                run.read(n, n * ratio)
        if LINUX and length > EDGE:
            with contextlib.suppress(AttributeError, OSError):
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        if identity(os.fstat(fd)) != unit["id"]:
            raise Changed
        return hasher.hexdigest()
    finally:
        os.close(fd)


def measure(unit, stage, run):
    """Fill unit[stage] by reading; False when the file changed meanwhile."""
    size = unit["id"][2]
    edge = min(EDGE, size)
    start, length = {"head": (0, edge), "tail": (size - edge, edge), "full": (0, size)}[stage]
    try:
        value = digest(unit, start, length, run)
        # The name must still lead to the same, unchanged file.
        if identity(stat_strict(space.to_disk(unit["paths"][0]))) != unit["id"]:
            raise Changed
    except (Changed, FileNotFoundError, NotADirectoryError):
        unit["changed"] = True
        return False
    except Offline:
        unit["offline"] = True
        return False
    except OSError as error:
        unit["changed" if linked(error) else "unreadable"] = True
        return False
    unit[stage] = value
    unit["fresh"].add(stage)
    return True


# ---------- progress ----------


class Run:
    """Bytes read against the budget and the progress of one search."""

    WEIGHTS = {"list": (0, 0.02), "head": (0.02, 0.08), "tail": (0.10, 0.08),
               "full": (0.18, 0.77), "frees": (0.95, 0.05)}

    def __init__(self, run_id, budget):
        self.id = run_id
        self.budget = budget
        self.bytes = 0  # read
        self.spent = 0  # charged to the budget (allocated bytes)
        self.stage = "list"
        self.done = 0
        self.of = 0
        self.full_need = 0
        self.full_read = 0
        self.next_beat = 0

    def read(self, n, charged):
        self.bytes += n
        self.spent += charged
        if self.stage == "full":
            self.full_read += charged
        self.beat()

    def fits(self, n):
        return self.spent + n <= self.budget

    def enter(self, stage, of):
        self.stage, self.done, self.of = stage, 0, of
        self.beat(force=True)

    def step(self):
        self.done += 1
        self.beat()

    def progress(self):
        base, span = self.WEIGHTS[self.stage]
        if self.stage == "full":
            part = self.full_read / self.full_need if self.full_need else 1
        else:
            part = self.done / self.of if self.of else 1
        return {
            "stage": self.stage,
            "done": self.done,
            "of": self.of,
            "bytes_hashed": self.bytes,
            "budget_bytes": self.budget,
            "fraction": round(min(1.0, base + span * min(1.0, part)), 3),
        }

    def beat(self, force=False):
        """Record progress; raise Stopped when this run is no longer running,
        so a search marked stopped (or replaced) ends instead of going on."""
        now = time.monotonic()
        if self.id is None or (not force and now < self.next_beat):
            return
        self.next_beat = now + BEAT
        try:
            with writing() as conn:
                moved = conn.execute(
                    "UPDATE duplicate_run SET updated=?,progress=? WHERE id=? AND status='running'",
                    (int(time.time()), json.dumps(self.progress()), self.id),
                ).rowcount
        except sqlite3.Error:
            return  # busy: the next beat tries again
        if not moved:
            raise Stopped


# ---------- cache ----------


def load_cache(units):
    """Fill digests the cache holds for these exact files."""
    paths = [u["paths"][0] for u in units]
    found = {}
    with db() as conn:
        ensure(conn)
        for i in range(0, len(paths), 500):
            part = paths[i : i + 500]
            found.update(
                (row["path"], row)
                for row in conn.execute(
                    f"SELECT * FROM hash_cache WHERE path IN ({','.join('?' * len(part))})",
                    part,
                )
            )
    hits = 0
    for unit in units:
        row = found.get(unit["paths"][0])
        if row and (row["dev"], row["ino"], row["size"], row["mtime_ns"], row["ctime_ns"]) == unit["id"]:
            for stage in ("head", "tail", "full"):
                unit[stage] = row[stage]
            unit["cached"] = True
            hits += 1
    return hits


# A row's digests are kept only while it is the same file, unchanged.
SAME_FILE = (
    "dev=excluded.dev AND ino=excluded.ino AND size=excluded.size"
    " AND mtime_ns=excluded.mtime_ns AND ctime_ns IS excluded.ctime_ns"
)


def save_cache(units):
    """Remember what was read now, and when cached rows were last used."""
    now = int(time.time())
    rows = [
        (u["paths"][0], *u["id"], u["head"], u["tail"], u.get("read_full"), now)
        for u in units
        if (u["fresh"] or u.get("cached")) and not u.get("changed")
    ]
    if not rows:
        return
    keep = {
        stage: f"CASE WHEN {SAME_FILE} THEN COALESCE(excluded.{stage},{stage}) ELSE excluded.{stage} END"
        for stage in ("head", "tail", "full")
    }
    with writing() as conn:
        conn.executemany(
            f"""INSERT INTO hash_cache(path,dev,ino,size,mtime_ns,ctime_ns,head,tail,full,used)
               VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET
               head={keep["head"]},tail={keep["tail"]},full={keep["full"]},
               dev=excluded.dev,ino=excluded.ino,size=excluded.size,mtime_ns=excluded.mtime_ns,
               ctime_ns=excluded.ctime_ns,used=excluded.used""",
            rows,
        )
        conn.execute("DELETE FROM hash_cache WHERE used<?", (now - CACHE_DAYS * 86400,))


class Saver:
    """Saves the hashes read so far every SAVE_SECONDS, so a search cut
    short (an agent's client closed, the service stopped) keeps its work."""

    def __init__(self):
        self.pending = {}
        self.due = time.monotonic() + SAVE_SECONDS

    def add(self, units, force=False):
        for unit in units:
            if unit["fresh"]:
                self.pending[id(unit)] = unit
        if self.pending and (force or time.monotonic() >= self.due):
            save_cache(list(self.pending.values()))
            self.pending.clear()
            self.due = time.monotonic() + SAVE_SECONDS


# ---------- finding ----------


def stream_of(unit):
    """Copies with the same key share one APFS data stream: a full clone's
    key is its clone ID, any other file's its inode."""
    info = unit["clone"]
    dev, ino = unit["id"][:2]
    if info and info[1] & EF_SHARES_ALL_BLOCKS and info[2] > 1:
        return ("clone", dev, info[0])
    return ("file", dev, ino)


def split(groups, stage):
    out = []
    for group in groups:
        parts = collections.defaultdict(list)
        for unit in group:
            if unit.get(stage) is not None:
                parts[unit[stage]].append(unit)
        out += [part for part in parts.values() if len(part) > 1]
    return out


def potential(group):
    return group[0]["id"][2] * (len(group) - 1)


def candidates(under, min_bytes, cover, locked):
    """Distinct files (hard links collapsed) recorded under a folder, stated now."""
    prefix = "/" if under == "/" else under.rstrip("/") + "/"
    with db() as conn:
        ensure(conn)
        rows = conn.execute(
            "SELECT path FROM node WHERE kind='f' AND (path=? OR substr(path,1,?)=?) ORDER BY path",
            (under, len(prefix), prefix),
        ).fetchall()
    cover["recorded"] = len(rows)
    skipped = cover["skipped"]
    home = space.home_key()
    units = {}
    for (path,) in rows:
        if explain.locked_label(path, locked):
            skipped["protected"] += 1  # never opened, not even stated
            continue
        if path.startswith("/Volumes/") or (
            path.startswith("/Users/")
            and not path.startswith((home + "/", "/Users/Shared/"))
        ):
            skipped["unreadable"] += 1  # another volume or another user's home
            continue
        try:
            st = stat_strict(space.to_disk(path))
        except (FileNotFoundError, NotADirectoryError):
            skipped["gone"] += 1
            continue
        except OSError as error:
            skipped["gone" if linked(error) else "unreadable"] += 1
            continue
        if not stat.S_ISREG(st.st_mode):
            skipped["gone"] += 1
            continue
        if st.st_size < min_bytes:
            cover["smaller"] += 1
            continue
        if getattr(st, "st_flags", 0) & SF_DATALESS:
            skipped["offline"] += 1  # reading would download it
            continue
        key = (st.st_dev, st.st_ino)
        if key in units:
            units[key]["paths"].append(path)
            cover["hard_links"] += 1
            continue
        units[key] = {
            "paths": [path],
            "id": identity(st),
            "allocated": st.st_blocks * 512,
            "birth": getattr(st, "st_birthtime", st.st_mtime),
            "mtime": int(st.st_mtime),
            "nlink": st.st_nlink,
            # Something may run it: an executable or a loadable library.
            "program": bool(st.st_mode & 0o111) or path.endswith(LIBRARY_SUFFIXES),
            "clone": None,
            "head": None,
            "tail": None,
            "full": None,
            "fresh": set(),
        }
    return list(units.values())


def coverage():
    return {
        "recorded": 0,
        "files": 0,
        "smaller": 0,
        "hard_links": 0,
        "stages": {"size": 0, "head": 0, "tail": 0, "full": 0},
        "files_hashed": 0,
        "bytes_hashed": 0,
        "cached": 0,
        "clone_matched": 0,
        "skipped": {
            "protected": 0,
            "changed": 0,
            "budget": 0,
            "unreadable": 0,
            "offline": 0,
            "gone": 0,
        },
        "budget_skipped_bytes": 0,
        "partial": False,
    }


def find(under="~", min_bytes=MIN_MIB * MiB, budget=BUDGET_GIB * GiB, run=None):
    """Search once, in this thread. Returns the result a run stores."""
    began = time.time()
    under = space.normalize(under)
    run = run or Run(None, budget)
    cover = coverage()
    locked = explain.locked_folders()
    units = candidates(under, min_bytes, cover, locked)
    cover["files"] = len(units)
    by_size = collections.defaultdict(list)
    for unit in units:
        by_size[unit["id"][2]].append(unit)
    groups = sorted((g for g in by_size.values() if len(g) > 1), key=potential, reverse=True)
    pool = [u for g in groups for u in g]
    cover["stages"]["size"] = len(pool)
    cover["cached"] = load_cache(pool)
    for unit in pool:
        unit["clone"] = clone_info(space.to_disk(unit["paths"][0]))
    skipped = cover["skipped"]
    saver = Saver()

    def drop(unit):
        for reason in ("changed", "offline", "unreadable"):
            if unit.get(reason):
                skipped[reason] += 1
                return

    def short(group, need):
        skipped["budget"] += len(group)
        cover["budget_skipped_bytes"] += need
        cover["partial"] = True

    try:
        # Each end of the file, for every file of a size group.
        for stage in ("head", "tail"):
            cover["stages"][stage] = sum(len(g) for g in groups)
            run.enter(stage, cover["stages"][stage])
            kept = []
            for group in groups:
                need = sum(EDGE for u in group if u[stage] is None)
                if not run.fits(need):
                    short(group, need)
                    continue
                for unit in group:
                    if unit[stage] is None and not measure(unit, stage, run):
                        drop(unit)
                    run.step()
                kept.append(group)
                saver.add(group)
            groups = sorted(split(kept, stage), key=potential, reverse=True)
        # Whole files: one per data stream; a group that is one stream needs none.
        cover["stages"]["full"] = sum(len(g) for g in groups)
        plans = []
        for group in groups:
            streams = collections.defaultdict(list)
            for unit in group:
                streams[stream_of(unit)].append(unit)
            plans.append((group, streams))

        def unread(members):
            return all(u["full"] is None for u in members)

        run.full_need = sum(
            cost(m[0], m[0]["id"][2])
            for _, streams in plans
            if len(streams) > 1
            for m in streams.values()
            if unread(m)
        )
        run.enter("full", cover["stages"]["full"])
        kept = []
        for group, streams in plans:
            if len(streams) == 1:
                # One data stream: identical by construction, whatever the cache holds.
                ((key, members),) = streams.items()
                for unit in members:
                    unit["full"] = f"stream:{key[1]}:{key[2]}"
                    unit["match"] = "clone"
                cover["clone_matched"] += len(members)
                kept.append(group)
                continue
            need = sum(cost(m[0], m[0]["id"][2]) for m in streams.values() if unread(m))
            if not run.fits(need):
                short(group, need)
                continue
            over = False
            for members in streams.values():
                value = next((u["full"] for u in members if u["full"]), None)
                readers = iter(members)
                while value is None:
                    unit = next(readers, None)
                    if unit is None:
                        break
                    # A failed read means reading another copy: check again.
                    if not run.fits(cost(unit, unit["id"][2])):
                        over = True
                        break
                    if measure(unit, "full", run):
                        value = unit["full"]
                        unit["read_full"] = value
                    else:
                        drop(unit)
                if over:
                    break
                for unit in members:
                    if unit.get("changed") or unit.get("unreadable") or unit.get("offline"):
                        continue
                    if "full" in unit["fresh"] or (unit.get("cached") and unit["full"] == value):
                        unit["match"] = "content"
                    elif value is not None:
                        unit["match"] = "clone"
                        cover["clone_matched"] += 1
                    unit["full"] = value  # one stream, one value
                run.step()
            saver.add(group)
            if over:
                short(group, sum(cost(m[0], m[0]["id"][2]) for m in streams.values() if unread(m)))
                continue
            kept.append(group)
        found = split(kept, "full")
    finally:
        saver.add(pool, force=True)
    cover["files_hashed"] = sum(1 for u in pool if u["fresh"])
    cover["bytes_hashed"] = run.bytes
    save_cache([u for u in pool if u.get("cached") and not u["fresh"]])  # when last used
    run.enter("frees", len(found))
    own, snapshot = explain.own_permission(), explain.snapshot_time() if found else 0
    classify([u for group in found for u in group], {"roots": {}, "locked": locked, "folders": {}})
    described = []
    for group in found:
        described.append(describe(group, own, snapshot))
        run.step()
    described.sort(key=lambda g: (-(g["frees"] or 0), -g["duplicate_bytes"], g["keeper"]["path"]))
    return {
        "under": explain.display(under),
        "min_bytes": min_bytes,
        "budget_bytes": budget,
        "started": int(began),
        "finished": int(time.time()),
        "seconds": round(time.time() - began, 1),
        "summary": summarize(described),
        "groups": described[:KEEP_GROUPS],
        # The groups that free least, past what is stored: in totals only.
        "beyond": summarize(described[KEEP_GROUPS:]) if len(described) > KEEP_GROUPS else None,
        "coverage": cover,
    }


# ---------- describing a group ----------


def disposable(path, category):
    """Why a copy is the one to remove first: in a cache, temporary, build,
    backup or Trash folder, by its label or its folder names; else None."""
    if category in DISPOSABLE_CATEGORIES:
        return DISPOSABLE_CATEGORIES[category]
    if path.startswith(("/private/var/folders/", "/private/tmp/")):
        return "temp"
    parts = path.casefold().split("/")
    for part in parts[:-1]:
        if part in DISPOSABLE_NAMES:
            return DISPOSABLE_NAMES[part]
        if "backup" in part:
            return "backup"
    if parts[-1].endswith(BACKUP_SUFFIXES) or ".backup" in parts[-1]:
        return "backup"
    return None


def runs_from(path):
    """Whether a program here is likely run by a tool or app: in a hidden
    folder, ~/Library or outside the home folder, where tools keep what they
    run, rather than a folder the owner manages."""
    home = space.home_key()
    if not path.startswith(home + "/"):
        return True
    rel = path[len(home) + 1 :].split("/")
    return rel[0] == "Library" or any(part.startswith(".") for part in rel[:-1])


def in_trash(path):
    """The Trash folder a copy is in (~/.Trash, a volume's .Trashes, the
    freedesktop Trash), or None."""
    parts = path.split("/")
    for i, part in enumerate(parts[:-1]):
        if i and part in (".Trash", ".Trashes"):
            return "/".join(parts[: i + 1])
    home = space.home_key()
    if path.startswith(home + "/.local/share/Trash/"):
        return home + "/.local/share/Trash"
    return None


def has_entry(disk_path):
    """Whether a name exists (not followed). A failure other than "not there"
    counts as there: the safe side for the checks that use it."""
    try:
        os.lstat(disk_path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return True


def inside(path):
    """What whole a copy is part of, so that removing it alone would break
    that whole: {"kind", "root"} for the outermost app or framework bundle,
    package, repository data, installed version of a tool or environment,
    node_modules, build output folder, simulator, device backup or media
    library, or None. path is a recorded (Data volume) path."""
    home = space.home_key()
    parts = path.split("/")
    folders = parts[:-1]
    found = []  # (index of the root's last part, kind)

    def under(prefix, depth, kind="install"):
        base = (home + prefix[1:]) if prefix.startswith("~") else prefix
        base_parts = base.split("/")
        n = len(base_parts)
        if folders[:n] == base_parts and len(folders) >= n + depth:
            found.append((n + depth - 1, kind))

    for prefix, depth in INSTALL_ROOTS:
        under(prefix, depth)
    for prefix in LIBRARY_ROOTS:
        under(prefix, 0, "library")
    home_parts = home.split("/")
    below_home = folders[: len(home_parts)] == home_parts and len(folders) > len(home_parts)
    top = folders[len(home_parts)] if below_home else ""
    for i, part in enumerate(folders):
        if i == 0:
            continue
        folded = part.casefold()
        following = folders[i + 1] if i + 1 < len(folders) else None
        if part in VCS_DIRS:
            found.append((i - 1, "git_data"))  # the work tree it belongs to
        elif folded.endswith(BUNDLE_SUFFIXES) or (
            following == "Contents"
            and has_entry(space.to_disk("/".join(parts[: i + 1])) + "/Contents/Info.plist")
        ):
            found.append((i, "app"))
        elif folded.endswith(PACKAGE_SUFFIXES):
            found.append((i, "package"))
        elif part == "node_modules":
            found.append((i, "node_modules"))
        elif folded in ("site-packages", "dist-packages"):
            # lib/pythonX.Y/site-packages: the environment is three levels up.
            env = i >= 3 and folders[i - 2] == "lib" and folders[i - 1].startswith("python")
            found.append((i - 3 if env else i, "install"))
        elif (
            part == "packages"
            and following
            and i + 2 < len(folders)
            and folders[i + 2].startswith(following + "-")
            and VERSION.fullmatch(folders[i + 2][len(following) + 1 :])
        ):
            found.append((i + 2, "install"))  # a package cache: packages/<P>/<P>-<version>
        elif part == "Backup" and folders[i - 1] == "MobileSync" and following:
            found.append((i + 1, "device_backup"))
        elif part in ("target", ".build") and following and (
            following in ("debug", "release") or following.count("-") >= 2
        ):
            found.append((i, "build"))
        elif part == "DerivedData" and folders[i - 1] == "Xcode" and following:
            found.append((i + 1, "build"))
        elif part == "CoreSimulator" and folders[i - 1] == "Developer" and following:
            deeper = following == "Devices" and i + 2 < len(folders)
            found.append((i + 2 if deeper else i + 1, "simulator"))
        elif part in ("versions", "releases", "toolchains") and following and VERSION.fullmatch(following):
            found.append((i + 1, "install"))
        elif (
            below_home
            and i > len(home_parts)
            and top.startswith(".")
            and top not in (".Trash", ".Trashes")
            and VERSION.fullmatch(part)
        ):
            found.append((i, "install"))  # a tool's versioned folder in a dot folder
        if below_home and i == len(home_parts) and folded.startswith(".codex") and following == "packages":
            found.append((i + 2 if i + 2 < len(folders) else i + 1, "install"))
    if not found:
        return None
    found.sort()
    end, kind = found[0]
    if kind == "install":  # the version folder itself, above any app inside it
        limit = min((i for i, k in found if k != "install"), default=len(parts))
        end = max(i for i, k in found if k == "install" and i < limit)
    if kind == "git_data":
        return {"kind": "git", "root": "/".join(parts[: end + 1]), "data": True}
    return {"kind": kind, "root": "/".join(parts[: end + 1])}


_cf = None


def corefoundation():
    global _cf
    if _cf is None:
        lib = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        lib.CFURLCreateFromFileSystemRepresentation.restype = ctypes.c_void_p
        lib.CFURLCreateFromFileSystemRepresentation.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_bool,
        ]
        lib.CFURLCopyResourcePropertyForKey.restype = ctypes.c_bool
        lib.CFURLCopyResourcePropertyForKey.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.CFBooleanGetValue.restype = ctypes.c_bool
        lib.CFBooleanGetValue.argtypes = [ctypes.c_void_p]
        lib.CFRelease.argtypes = [ctypes.c_void_p]
        _cf = (lib, ctypes.c_void_p.in_dll(lib, "kCFURLIsPackageKey").value)
    return _cf


def is_package(disk_path):
    """Whether macOS treats a folder as a package (kCFURLIsPackageKey: the
    bundle bit, or a package type the system or an app declares). Unknown
    counts as a package."""
    if LINUX:
        return False
    try:
        cf, key = corefoundation()
    except (OSError, ValueError, AttributeError):
        return True
    raw = os.fsencode(disk_path)
    url = cf.CFURLCreateFromFileSystemRepresentation(None, raw, len(raw), True)
    if not url:
        return True
    value, error = ctypes.c_void_p(), ctypes.c_void_p()
    try:
        if not cf.CFURLCopyResourcePropertyForKey(url, key, ctypes.byref(value), ctypes.byref(error)):
            if error.value:
                cf.CFRelease(error)
            return True
        if not value.value:
            return False
        try:
            return bool(cf.CFBooleanGetValue(value))
        finally:
            cf.CFRelease(value)
    finally:
        cf.CFRelease(url)


def structure(folder, context):
    """What a folder is by what it holds: "package" (macOS shows it as one
    item), "install" (a Python virtual environment or a conda environment)
    or None. Cached per search."""
    cache = context["folders"]
    if folder not in cache:
        disk = space.to_disk(folder)
        kind = None
        if (
            folder.casefold().endswith(BUNDLE_SUFFIXES + PACKAGE_SUFFIXES)
            or has_entry(disk + "/Contents/Info.plist")
            or is_package(disk)
        ):
            kind = "package"
        elif has_entry(disk + "/pyvenv.cfg") or has_entry(disk + "/conda-meta"):
            kind = "install"
        cache[folder] = kind
    return cache[folder]


def offerable(unit, context):
    """Positive evidence that every name of a copy is a loose document of the
    owner's: in Desktop, Documents, Downloads, Movies, Music, Pictures or a
    folder (strictly inside home) the owner labelled as their own data, with
    no hidden folder, package, environment, node_modules or site-packages on
    the way. Returns (ok, inside): inside is a package or environment found
    on the way, else None."""
    home = space.home_key()
    for path in unit["paths"]:
        if not path.startswith(home + "/"):
            return False, None
        rel = path[len(home) + 1 :].split("/")
        entry = context["entries"].get(path) or {}
        where = entry.get("label_path")
        own = (
            entry.get("label_source") == "user"
            and entry.get("category") == "personal"
            and isinstance(where, str)
            and where.startswith(home + "/")
            and (path == where or path.startswith(where + "/"))
            and rel[0] not in ("Library", "Applications")
        )
        if len(rel) < 2 or not (rel[0] in USER_FOLDERS or own):
            return False, None
        if any(part.startswith(".") for part in rel):
            return False, None
        if any(part.casefold() in ("site-packages", "dist-packages", "node_modules") for part in rel[:-1]):
            return False, None
        folder = home
        for part in rel[:-1]:
            folder += "/" + part
            kind = structure(folder, context)
            if kind:
                return False, {"kind": kind, "root": folder}
    return True, None


def classify(units, context):
    """Say for every copy of every group what it is part of and whether it
    may be offered. Every name of a hard-linked copy counts: one that belongs
    to something keeps the copy. Git runs at most once, for the home folder's
    own work tree."""
    names = [{"path": p} for unit in units for p in unit["paths"]]
    owners.attach(names)
    context["entries"] = {e["path"]: e for e in names}
    home = space.home_key()
    context["own"] = {
        e["label_path"]
        for e in names
        if e.get("label_source") == "user"
        and e.get("category") == "personal"
        and isinstance(e.get("label_path"), str)
        and e["label_path"].startswith(home + "/")
    }
    for unit in units:
        unit["entry"] = context["entries"][unit["paths"][0]]
        bin_ = next((t for t in map(in_trash, unit["paths"]) if t), None)
        unit["trash"] = bin_ is not None
        unit["inside"] = (
            {"kind": "trash", "root": bin_} if bin_ else next(filter(None, map(inside, unit["paths"])), None)
        )
        entry = unit["entry"]
        why = disposable(entry["path"], entry.get("category"))
        unit["disposable"] = why
        if unit["inside"] is None and why is None and unit.get("program"):
            ran = next((p for p in unit["paths"] if runs_from(p)), None)
            if ran:
                # A program outside cache, temp, build, backup and Trash folders
                # may be what a tool runs (such as an agent runtime helper).
                unit["inside"] = {"kind": "program", "root": ran}
    projects(units, context)
    for unit in units:
        own, found = offerable(unit, context)
        if unit["inside"] is None and found:
            unit["inside"] = found
        unit["offer"] = unit["inside"] is None and own
        # A copy in a project in your folders stays with it: the one to keep.
        unit["project"] = bool(
            own and unit["inside"] and unit["inside"]["kind"] in PROJECT_KINDS and not unit["inside"].get("data")
        )
        if not unit["offer"] and unit["inside"] is None:
            unit["inside"] = {"kind": "other", "root": space.parent(unit["paths"][0])}
        if not unit["offer"]:
            unit["disposable"] = None


def project(path, context):
    """The git work tree or project folder path is in, or None: {"kind":
    "git", "root", "checkable"} for a folder with a .git entry (one that
    cannot be looked at counts too), {"kind": "project", "root", "marker"}
    for a folder holding a project file such as package.json or an
    .xcodeproj. The nearest folder above the file wins, up to the home
    folder, which counts only as a git work tree (dotfiles). Cached per
    search."""
    home = space.home_key()
    if not path.startswith(home + "/"):
        return None
    roots, seen = context["roots"], []
    folder = space.parent(path)
    found = None
    while True:
        if folder in roots:
            found = roots[folder]
            break
        seen.append(folder)
        marker = space.to_disk(folder) + "/.git"
        try:
            st = stat_strict(marker)
        except (FileNotFoundError, NotADirectoryError):
            st = None
        except OSError:
            found = {"kind": "git", "root": folder, "checkable": False}  # a link or no access
            break
        if st is not None:
            found = {"kind": "git", "root": folder, "checkable": git_data_allowed(marker, st, context["locked"])}
            break
        if folder == home or len(folder) <= len(home):
            break
        # Desktop, Documents, Downloads... and a folder you labelled your own
        # data are no project themselves, whatever file lies loose in them.
        loose = (space.parent(folder) == home and folder[len(home) + 1 :] in USER_FOLDERS) or folder in context.get(
            "own", ()
        )
        name = None if loose else project_file(folder)
        if name:
            found = {"kind": "project", "root": folder, "marker": name}
            break
        folder = space.parent(folder)
    for f in seen:
        roots[f] = found
    return found


def project_file(folder):
    """The first project file in a folder (package.json, Cargo.toml, an
    .xcodeproj...), or None."""
    try:
        with os.scandir(space.to_disk(folder)) as names:
            for entry in names:
                name = entry.name.casefold()
                if name in PROJECT_FILES or name.endswith(PROJECT_SUFFIXES):
                    return entry.name
    except OSError:
        pass
    return None


def git_data_allowed(marker, st, locked):
    """A .git file (linked worktree, submodule) names where its data is; git
    must not be sent into a protected folder."""
    if stat.S_ISDIR(st.st_mode):
        return True
    try:
        fd = os.open(marker, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW)
        with open(fd, "rb") as handle:
            text = handle.read(4096).decode("utf8", "replace")
    except OSError:
        return False
    line = text.strip().splitlines()[0] if text.strip() else ""
    if not line.startswith("gitdir:"):
        return False
    target = os.path.normpath(os.path.join(os.path.dirname(marker), line[7:].strip()))
    key = space.from_disk(target)
    return not explain.locked_label(key, locked) and not key.startswith("/Volumes/")


def projects(units, context):
    """Mark copies in a git work tree or project folder below home as part of
    it, whatever git says of them (tracked, ignored or untracked). In the
    home folder's own work tree (dotfiles) only what git tracks, or cannot
    tell about, is: one git ls-files for the copies of all groups."""
    home = space.home_key()
    at_home = []
    for unit in units:
        if unit["inside"] is not None:
            continue
        for path in unit["paths"]:
            found = project(path, context)
            if found is None:
                continue
            if found["root"] == home:
                at_home.append((unit, path, found["checkable"]))
                continue
            unit["inside"] = {k: v for k, v in found.items() if k != "checkable"}
            break
    members = [(unit, path) for unit, path, _ in at_home if unit["inside"] is None]
    if not members:
        return
    listed = None
    if at_home[0][2]:
        listed = set()
        rels = sorted({path[len(home) + 1 :] for _, path in members})
        budget = explain.Budget(GIT_SECONDS)
        for start in range(0, len(rels), GIT_PATHS):
            done = explain.git(
                space.to_disk(home),
                ["--literal-pathspecs", "ls-files", "-z", "--", *rels[start : start + GIT_PATHS]],
                budget,
            )
            if done is None or done[0] != 0:
                listed = None
                break
            listed.update(
                unicodedata.normalize("NFC", name)
                for name in done[1].decode("utf8", "surrogateescape").split("\0")
                if name
            )
    for unit, path in members:
        rel = unicodedata.normalize("NFC", path[len(home) + 1 :])
        if unit["inside"] is None and (listed is None or rel in listed):
            # Tracked, or git could not tell: the safe side is to keep it.
            unit["inside"] = {"kind": "git", "root": home, "tracked": True, "checked": listed is not None}


def words(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def sharing(unit):
    """How a copy shares its blocks: full (an APFS clone of every block),
    partial (some blocks, such as a clone edited afterwards), none, or None
    when the volume does not say."""
    info = unit["clone"]
    if info is None:
        return None
    if info[1] & EF_SHARES_ALL_BLOCKS and info[2] > 1:
        return "full"
    return "partial" if info[1] & EF_MAY_SHARE_BLOCKS else "none"


def inside_entry(found):
    if found is None:
        return None
    label, hint = INSIDE[found["kind"]]
    if found.get("data"):
        label, hint = "Repository data", GIT_DATA_HINT
    elif found.get("tracked"):
        label, hint = HOME_GIT
        if not found.get("checked", True):
            hint = "In your home folder's git work tree, which git could not check: kept to be safe"
    elif found["kind"] == "project" and found.get("marker"):
        hint = f"In a project folder (it has {found['marker']}): its files belong to the project; clean it with the project's tools"
    return {"kind": found["kind"], "label": label, "root": explain.display(found["root"]), "hint": hint}


def top(unit):
    """The folder in home a copy's first name is in, such as Downloads."""
    home = space.home_key()
    path = unit["paths"][0]
    return path[len(home) + 1 :].split("/")[0] if path.startswith(home + "/") else ""


def inbox(unit):
    """Whether every name of a copy is in Downloads or Desktop, where files
    land on their way in."""
    home = space.home_key()
    return all(
        p.startswith(home + "/") and p[len(home) + 1 :].split("/")[0] in INBOX_FOLDERS for p in unit["paths"]
    )


def expected(unit):
    """Size, modification and change time of a copy when it was compared;
    the times are strings, which JavaScript numbers would round."""
    return {"size": unit["id"][2], "mtime_ns": str(unit["id"][3]), "ctime_ns": str(unit["id"][4])}


def describe(units, own, snapshot):
    """One group of identical copies (classified before): the copy to keep,
    the copies offered and what moving them frees."""
    streams = collections.Counter(stream_of(u) for u in units)
    for unit in units:
        key = stream_of(unit)
        unit["clones_elsewhere"] = (
            max(0, unit["clone"][2] - streams[key]) if unit["clone"] and key[0] == "clone" else 0
        )
        # Removing it would free little anyway: a clone or hard link elsewhere keeps its blocks.
        unit["elsewhere"] = unit["clones_elsewhere"] > 0 or unit["nlink"] > len(unit["paths"])
    # Never keep a copy in the Trash while another exists. Keep a copy in
    # your folders: a loose document filed away, else one in a project (it
    # stays with the project anyway, but goes with it, as git clean -fdx
    # removes an ignored file), else one in Downloads or Desktop; then one
    # outside disposable folders, preferably one whose blocks stay anyway,
    # then the oldest.
    ranked = sorted(
        units,
        key=lambda u: (
            u["trash"],
            not (u["project"] or u["offer"]),
            0 if u["offer"] and not inbox(u) else 1 if u["project"] else 2,
            inbox(u),
            u["disposable"] is not None,
            not u["elsewhere"],
            u["birth"],
            len(u["paths"][0]),
            u["paths"][0],
        ),
    )
    keeper = ranked[0]
    held = [u for u in ranked[1:] if not u["offer"]]
    offered = [u for u in ranked[1:] if u["offer"]]
    # One Trash preview takes MAX_ITEMS names: frees is what that one move frees.
    batch, rest, names = [], [], 0
    for unit in offered:
        if not rest and names + len(unit["paths"]) <= trash.MAX_ITEMS:
            batch.append(unit)
            names += len(unit["paths"])
        else:
            rest.append(unit)
    others = sorted({u["disposable"] for u in batch if u["disposable"]})
    outside = [f"{words(others)} folders"] if keeper["disposable"] is None and others else []
    if not inbox(keeper):  # named when an older copy there goes
        outside += sorted({top(u) for u in batch if inbox(u) and u["birth"] < keeper["birth"]})
    if keeper["project"] and offered:
        spots = words(sorted({top(u) for u in batch or offered}))
        reason = f"{inside_entry(keeper['inside'])['label']}: it stays with the project, so loose copies in {spots} can go"
    elif not keeper["offer"]:
        kind = keeper["inside"]["kind"]
        reason = {
            "other": "No copy is a loose file in your own folders",
            "trash": "Every copy is in the Trash",
        }.get(kind, f"{inside_entry(keeper['inside'])['label']}, so it stays")
    elif not offered:
        reason = "Your only loose copy: the others stay with what they belong to"
    elif keeper["elsewhere"] and any(not u["elsewhere"] for u in batch):
        reason = "Its blocks stay on disk anyway (a clone or link elsewhere), so keeping it frees most"
    elif outside:
        reason = f"Oldest copy outside {words(outside)}"
    else:
        reason = "Oldest copy"
    extra_paths = [p for u in batch for p in u["paths"]]
    if extra_paths:
        measured = explain.size(
            extra_paths, [], explain.Budget(SIZE_SECONDS + 1), own, SIZE_SECONDS, snapshot
        )
    else:
        measured = {"checked": True, "nothing": True}
    numbers = {}
    copies = []
    for unit in ranked:
        key = stream_of(unit)
        entry = unit["entry"]
        copies.append(
            {
                "path": explain.display(unit["paths"][0]),
                "links": [explain.display(p) for p in unit["paths"][1:]],
                "keeper": unit is keeper,
                "removable": unit in offered,
                "inside": inside_entry(unit["inside"]),
                "modified": unit["mtime"],
                "sharing": sharing(unit),
                # Copies with the same stream number share one data stream.
                "stream": numbers.setdefault(key, len(numbers) + 1),
                "clones_elsewhere": unit["clones_elsewhere"],
                "disposable": unit["disposable"],
                "label": entry.get("label"),
                "category": entry.get("category"),
                "label_source": entry.get("label_source"),
                "_id": list(unit["id"]),
                "_path": unit["paths"][0],
            }
        )
    size = keeper["id"][2]
    group = {
        "name": os.path.basename(keeper["paths"][0]),
        "size": size,
        "copies": len(units),
        "duplicate_bytes": size * (len(units) - 1),
        "keeper": {"path": explain.display(keeper["paths"][0]), "reason": reason},
        "extras": [explain.display(p) for p in extra_paths],
        # What the copies to move and the one to keep were when compared: a
        # Trash preview passed this refuses a copy edited since.
        "expected": {
            explain.display(p): expected(u)
            for u in [keeper, *batch]
            for p in (u["paths"] if u is not keeper else u["paths"][:1])
        },
        "offered": len(offered),
        "move": len(batch),
        "more_extras": sum(len(u["paths"]) for u in rest),
        "kept_inside": len(held),
        "inside_bytes": size * len(held),
        "inside": sorted({u["inside"]["kind"] for u in units if u["inside"]}),
        "entries": copies,
        "match": "clone" if all(u.get("match") == "clone" for u in units) else "content",
    }
    group.update(freed(measured))
    if len(streams) == 1:
        how = "One APFS data stream (same clone ID, every block shared), first and last 64 KiB compared"
    elif any(u.get("match") == "clone" for u in units):
        how = "Whole files compared (BLAKE2b); clones of one data stream read once"
    else:
        how = "Whole files compared (BLAKE2b)"
    basis = f"{how}. {group.pop('frees_basis')}"
    if held and offered:
        basis += f". {len(held)} more {'copy stays' if len(held) == 1 else 'copies stay'}: only loose files in your own folders are offered"
    if rest:
        later = sum(u["allocated"] for u in rest)
        basis += f". Frees counts one Trash move of {len(batch)} {'copy' if len(batch) == 1 else 'copies'}; {len(rest)} more ({explain.amount(later)} allocated) can go in a next one"
    group["basis"] = basis
    return group


def freed(measured):
    """frees, kind, certainty and their basis from the scanner's size check."""
    if measured.get("nothing"):
        return {
            "frees": 0,
            "allocated": 0,
            "shared_bytes": 0,
            "snapshots": 0,
            "kind": "kept",
            "certainty": "likely",
            "frees_basis": "Nothing is offered: only loose files in your own folders can go, and no copy but the one kept is one",
        }
    if not measured.get("checked"):
        return {
            "frees": None,
            "allocated": None,
            "shared_bytes": None,
            "snapshots": None,
            "kind": "unknown",
            "certainty": "unknown",
            "frees_basis": f"Frees not measured: {measured.get('reason') or 'size check failed'}",
        }
    frees, allocated = measured["frees"], measured["allocated"]
    held = measured.get("snapshots") or 0
    # Space a local snapshot holds is freed when the snapshot expires: these
    # are still real duplicates, not clones.
    ratio = (frees + held) / allocated if allocated else 1
    kind = "duplicates" if ratio >= 0.9 else "cloned" if ratio < 0.1 else "partial"
    certain = "measured"
    if measured["basis"] != "private":
        certain = "estimate"
        why = "Frees is the allocated size: the volume does not report shared space"
    elif measured["partial"]:
        certain = "estimate"
        why = "Frees counted in part (limit reached)"
    elif LINUX:
        why = "Frees from allocated sizes, hard links elsewhere left out"
    else:
        why = "Frees from APFS private sizes, as in a Trash preview"
    if held:
        why += f"; {explain.amount(held)} more once the local snapshots holding it expire"
    return {
        "frees": frees,
        "allocated": allocated,
        "shared_bytes": max(0, allocated - frees - held),
        "snapshots": held,
        "kind": kind,
        "certainty": certain,
        "frees_basis": why,
    }


def summarize(groups, beyond=None):
    """Totals of groups, plus the summary of groups found but not stored."""
    kinds = collections.Counter(g["kind"] for g in groups)
    total = {
        "groups": len(groups),
        "copies": sum(g["copies"] for g in groups),
        "duplicate_bytes": sum(g["duplicate_bytes"] for g in groups),
        "allocated": sum(g["allocated"] or 0 for g in groups),
        "frees": sum(g["frees"] or 0 for g in groups),
        "snapshots": sum(g.get("snapshots") or 0 for g in groups),
        "inside_bytes": sum(g.get("inside_bytes") or 0 for g in groups),
        "unknown_frees": sum(1 for g in groups if g["frees"] is None),
        "offered": sum(g.get("offered") or 0 for g in groups),
        "kinds": {k: kinds.get(k, 0) for k in ("duplicates", "partial", "cloned", "kept", "unknown")},
    }
    for key, value in (beyond or {}).items():
        if key == "kinds":
            total["kinds"] = {k: n + value.get(k, 0) for k, n in total["kinds"].items()}
        else:
            total[key] = total.get(key, 0) + value
    return total


# ---------- runs ----------


def check(under, min_size_mib, budget_gib):
    if type(min_size_mib) is not int or not MIN_MIB <= min_size_mib <= MAX_MIB:
        raise ValueError(f"min_size_mib must be {MIN_MIB} to {MAX_MIB}")
    if type(budget_gib) is not int or not 1 <= budget_gib <= MAX_BUDGET_GIB:
        raise ValueError(f"budget_gib must be 1 to {MAX_BUDGET_GIB}")
    return space.normalize(under), min_size_mib * MiB, budget_gib * GiB


def active(conn):
    """The search running now, in this or another process, or None. A search
    whose heartbeat stopped is marked stopped."""
    now = int(time.time())
    conn.execute(
        "UPDATE duplicate_run SET status='stopped',finished=? WHERE status='running' AND updated<?",
        (now, now - STALE),
    )
    row = conn.execute(
        "SELECT * FROM duplicate_run WHERE status='running' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return dict(row) if row else None


def state(row):
    """A run as the dashboard and agents see it, without its result."""
    if row is None:
        return None
    progress = json.loads(row["progress"]) if row["progress"] else None
    return {
        "id": row["id"],
        "under": explain.display(row["under"]),
        "status": row["status"],
        "started": row["started"],
        "finished": row["finished"],
        "progress": progress,
        "error": row["error"],
    }


def start(under="~", min_size_mib=MIN_MIB, budget_gib=BUDGET_GIB):
    """Start a search in a background thread at low I/O priority, unless one
    is running already (then that one is returned, with started false)."""
    key, min_bytes, budget = check(under, min_size_mib, budget_gib)
    with _lock:
        with db() as conn:
            ensure(conn)
            conn.execute("BEGIN IMMEDIATE")
            running = active(conn)
            if running:
                return state(running) | {"started_now": False}
            now = int(time.time())
            run_id = conn.execute(
                """INSERT INTO duplicate_run(started,updated,under,min_bytes,budget,status,progress)
                   VALUES(?,?,?,?,?,'running',?)""",
                (now, now, key, min_bytes, budget, json.dumps(Run(None, budget).progress())),
            ).lastrowid
        worker = threading.Thread(
            target=work, args=(run_id, key, min_bytes, budget), name="duplicates", daemon=True
        )
        _threads[run_id] = worker
        worker.start()
    return status(run_id) | {"started_now": True}


def work(run_id, under, min_bytes, budget):
    run = Run(run_id, budget)
    priority = throttle()
    try:
        result = find(under, min_bytes, budget, run)
        result["coverage"]["io_priority"] = priority
        with writing() as conn:
            stored = conn.execute(
                """UPDATE duplicate_run SET status='done',finished=?,updated=?,progress=?,result=?
                   WHERE id=? AND status='running'""",
                (result["finished"], result["finished"], json.dumps(run.progress()),
                 json.dumps(result), run_id),
            ).rowcount
            conn.execute(
                "DELETE FROM duplicate_run WHERE id NOT IN (SELECT id FROM duplicate_run ORDER BY id DESC LIMIT ?)",
                (KEEP_RUNS,),
            )
        if not stored:
            log.info("Duplicate search %s was stopped; its result is not kept", run_id)
    except Stopped:
        log.info("Duplicate search %s stopped", run_id)
    except Exception as exc:
        log.exception("Duplicate search failed")
        with contextlib.suppress(Exception), writing() as conn:
            conn.execute(
                "UPDATE duplicate_run SET status='failed',finished=?,error=? WHERE id=? AND status='running'",
                (int(time.time()), f"{type(exc).__name__}: {exc}"[:300], run_id),
            )
    finally:
        _threads.pop(run_id, None)


def status(run_id):
    with db() as conn:
        ensure(conn)
        row = conn.execute("SELECT * FROM duplicate_run WHERE id=?", (run_id,)).fetchone()
    return state(row)


def wait(run_id, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        worker = _threads.get(run_id)
        if worker:
            worker.join(min(0.5, max(0, deadline - time.monotonic())))
        else:
            time.sleep(0.25)
        current = status(run_id)
        if current is None or current["status"] != "running":
            return current
    return status(run_id)


def latest(under=None, min_bytes=MIN_MIB * MiB):
    """The newest finished search of under (any folder when None) that looked
    at files of min_bytes or smaller, with its result."""
    with db() as conn:
        ensure(conn)
        if under is None:
            row = conn.execute(
                "SELECT * FROM duplicate_run WHERE status='done' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        else:
            row = conn.execute(
                """SELECT * FROM duplicate_run WHERE status='done' AND under=? AND min_bytes<=?
                   ORDER BY id DESC LIMIT 1""",
                (under, min_bytes),
            ).fetchone()
    if row is None:
        return None
    return json.loads(row["result"]) | {"run": row["id"]}


def listing(result, limit=20, min_bytes=0, copies=None):
    """A stored result for display: groups whose copies all still exist
    unchanged (stated again, protected folders not allowed now left alone),
    at least min_bytes each, largest frees first. copies caps the copies
    listed per group, and extras at what one Trash preview takes."""
    locked = explain.locked_folders()
    groups, stale = [], 0
    for group in result["groups"]:
        if group["size"] < min_bytes:
            continue
        fresh = True
        for entry in group["entries"]:
            path = entry["_path"]
            try:
                fresh = not explain.locked_label(path, locked) and list(
                    identity(stat_strict(space.to_disk(path)))
                ) == entry["_id"]
            except OSError:
                fresh = False
            if not fresh:
                break
        if not fresh:
            stale += 1
            continue
        groups.append(
            group | {"entries": [{k: v for k, v in e.items() if not k.startswith("_")}
                                 for e in group["entries"]]}
        )
    shown = groups[:limit]
    if copies:
        shown = [trimmed(g, copies) for g in shown]
    # Groups past those stored count in the totals, but only when no larger
    # minimum size leaves part of them out (they were not kept to filter).
    beyond = result.get("beyond")
    beyond = beyond if beyond and min_bytes <= result["min_bytes"] else None
    return {
        "under": result["under"],
        "searched_at": result["finished"],
        "age_seconds": max(0, int(time.time()) - result["finished"]),
        "min_bytes": max(min_bytes, result["min_bytes"]),
        "summary": summarize(groups, beyond),
        "groups": shown,
        "more": len(groups) - len(shown) + (beyond["groups"] if beyond else 0),
        "stale": stale,
        "coverage": result["coverage"],
        "partial": result["coverage"]["partial"],
        "seconds": result.get("seconds"),
    }


def trimmed(group, copies):
    entries, extras = group["entries"], group["extras"]
    if len(entries) <= copies and len(extras) <= trash.MAX_ITEMS:
        return group
    return group | {
        "entries": entries[:copies],
        "more_entries": max(0, len(entries) - copies),
        "extras": extras[: trash.MAX_ITEMS],
        "more_extras": group.get("more_extras", 0) + max(0, len(extras) - trash.MAX_ITEMS),
    }


def report(under="~", min_size_mib=MIN_MIB, limit=20, budget_gib=BUDGET_GIB, fresh=False, seconds=WAIT):
    """What find_duplicates returns: the stored result, or a new search
    waited on for a while, or its progress."""
    key, min_bytes, _ = check(under, min_size_mib, budget_gib)
    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
        raise ValueError(f"limit must be 1 to {MAX_LIMIT}")
    if type(fresh) is not bool:
        raise ValueError("fresh must be true or false")
    if not fresh:
        stored = latest(key, min_bytes)
        if stored:
            return {"status": "done", "stored": True} | listing(stored, limit, min_bytes, AGENT_COPIES)
    begun = start(key, min_size_mib, budget_gib)
    if not begun["started_now"] and begun["under"] != explain.display(key):
        return {
            "status": "busy",
            "running": begun,
            "note": "Another duplicate search is running. Call again when it finishes.",
        }
    ended = wait(begun["id"], seconds)
    if ended and ended["status"] == "done":
        stored = latest(key, min_bytes)
        if stored and stored["run"] == ended["id"]:
            return {"status": "done", "stored": False} | listing(stored, limit, min_bytes, AGENT_COPIES)
    if ended and ended["status"] == "failed":
        raise RuntimeError(ended["error"] or "The duplicate search failed")
    return {
        "status": "running",
        "running": ended,
        "note": "Still reading at low priority. Call find_duplicates again with fresh false in a minute for the result.",
    }


def overview(under="~", limit=40):
    """The dashboard's Duplicates section: the latest result for under, and
    the search running now, if any."""
    key = space.normalize(under)
    with db() as conn:
        ensure(conn)
        running = state(active(conn))
    stored = latest(key)
    return {
        "under": explain.display(key),
        "running": running,
        "result": listing(stored, limit) if stored else None,
        "budget_gib": BUDGET_GIB,
    }
