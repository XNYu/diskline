"""Path claims: an agent declares a folder it made, for a while (a lease).

claim_path records the folder, why it exists, the agent process holding it
(the MCP server's parent: its pid and start time, so a reused pid is not taken
for it), the MCP client's name and working folder, and a fingerprint: the
allocated size and newest change from a bounded walk (folders.py). It creates
the folder (mode 0700) when it is missing; an existing folder must be nearly
empty and, on macOS, made after the agent started (on Linux, which keeps no
birth time, it must be empty). It returns a token: renew_claim, which extends
the lease, and release_claim, which ends it ("done" when the folder may go,
"keep" to keep it), need it. Several sessions can share one MCP client
process, so the process alone does not say who claimed; only the session
with the token (or one it gave the token to) renews or releases. Every
process that renews or releases is recorded with the one that claimed.

A claim is active, expiring in the last tenth of its term, then expired; or
released. An expired or done claim is reclaimable only when every check
passes: every process that held it is gone (a release as done by a process
waives only that process's own check), nothing inside changed since the lease
ended (newest mtime and ctime, below the second), it is still the folder that
was claimed, nothing holds files open inside, no repository inside has
unpushed commits, stashes or uncommitted changes, it is not inside a
repository's own data (.git or a bare repository), git ignores it when it is
inside a work tree, and nothing at or below it was kept by an agent or
labelled by the owner. Anything not checked, within the entry and time
limits, blocks. Nothing here deletes: reclaiming is the Trash preview and its
one-time token (trash.py), which also re-checks the claims before it moves,
and agents also need the owner's permission for the move.

Leases after Gray and Cheriton (SOSP 1989) and etcd's lease API (an id, a TTL,
keep-alives); unlike etcd, expiry deletes nothing, it only makes a folder a
candidate, as Kubernetes' TTL-after-finished makes a finished Job eligible.
The holders stand in for Kubernetes' owner references: while one runs, its
folder is not collected. Each claim also sets an agent label (labels.py, with
its refusals and hourly limit) that lives as long as the folder.
"""

from __future__ import annotations

import collections
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import stat
import threading
import time

import cleanup
import explain
import folders
import labels
import space
import storage
import trash
from storage import LINUX, db, records

log = logging.getLogger(__name__)
clock = time.time  # tests move it
HOUR = 3600
DAY = 86400
TTL_DEFAULT = 24
TTL_MIN = 0.05  # hours: three minutes
TTL_MAX = 720  # hours: 30 days
EXPIRING = 0.1  # the last tenth of a term
PER_HOUR = 60  # claim, renew and release calls an hour per agent, as for agent labels
COUNTED = ("claim", "renew", "release:done", "release:keep")
MAX_OPEN = 200
MAX_HOLDERS = 20
PURPOSE_MAX = 200
CLIENT_MAX = 60
CATEGORY = "agent-work"
CREATED_WITHIN = 7 * DAY  # older folders were not made for this claim
NEAR_EMPTY_ENTRIES = 64  # an existing folder claimed holds at most this
NEAR_EMPTY_BYTES = 4 * 2**20
WALK_ENTRIES = 1_000_000  # entries walked per claim; more and it is not checked
LIST_ENTRIES = 2_000_000  # entries walked per listing, past-lease claims first
WALK_SECONDS = 15.0  # walking per listing (or per renew and release)
CHECK_SECONDS = 15.0  # open-file and git checks per listing
CLAIM_GIT_SECONDS = 3.0
GIT_SEARCH_SECONDS = 10.0  # looking for repositories inside one claim
GIT_SEARCH_FOLDERS = 1_000_000
TOKEN_MAX = 100
SLACK = 0.05  # seconds: coarse file system clocks (Linux) may stamp a change this early
KEEP_DAYS = 30  # closed claims stay listed this long; kept ones stay recorded
EVENT_DAYS = 90
PREVIEW_CLAIMS = 10  # claims checked per Trash preview item
CACHE_SECONDS = 30  # the dashboard's listing
STATES = (
    "active",
    "expiring",
    "expired",
    "released",
    "kept",
    "reclaimed",
    "gone",
)
FILTERS = (*STATES, "open", "reclaimable", "blocked")
WALK_REASONS = {
    "large": "Too many files to check",
    "budget": "Not checked this time: the file or time limit for all claims was reached",
    "volume": "Another volume is mounted inside",
    "unreadable": "Cannot read everything inside",
}
SEARCH_LIMITS = {
    "time": "Not checked for git repositories deeper inside: time limit reached",
    "folders": f"Not checked for git repositories past {GIT_SEARCH_FOLDERS:,} folders",
    "unreadable": "Cannot read every folder inside to look for git repositories",
}
if LINUX:
    import linux


class Gone(Exception):
    """The claimed folder is not there, or another folder has its name."""


# ---------- the holder's process ----------
class _BsdInfo(ctypes.Structure):  # struct proc_bsdinfo, <sys/proc_info.h>
    _fields_ = [
        *(
            (name, ctypes.c_uint32)
            for name in (
                "flags",
                "status",
                "xstatus",
                "pid",
                "ppid",
                "uid",
                "gid",
                "ruid",
                "rgid",
                "svuid",
                "svgid",
                "rfu_1",
            )
        ),
        ("comm", ctypes.c_char * 16),
        ("name", ctypes.c_char * 32),
        *(
            (name, ctypes.c_uint32)
            for name in ("nfiles", "pgid", "pjobc", "e_tdev", "e_tpgid")
        ),
        ("nice", ctypes.c_int32),
        ("start_sec", ctypes.c_uint64),
        ("start_usec", ctypes.c_uint64),
    ]


_libproc = None


def boot_id():
    with open("/proc/sys/kernel/random/boot_id", "rb") as f:
        return f.read().strip().decode("ascii", "replace")


def linux_process(pid):
    """(start, name) on Linux. start is the boot id and the start time in
    clock ticks since boot (field 22 of /proc/<pid>/stat), both exact: a time
    computed from btime moves when the clock is adjusted."""
    try:
        boot = boot_id()
    except OSError as exc:
        raise OSError(errno.EIO, "Cannot read the boot id") from exc
    try:
        fields = linux.proc_stat(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    try:
        if fields[0] in (b"Z", b"X"):
            return None
        start = f"{boot}:{int(fields[19])}"
        name = linux.process_name(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    except (ValueError, IndexError) as exc:
        raise OSError(errno.EIO, f"Cannot read process {pid}") from exc
    return start, name


def process(pid):
    """(start, name) of a running process, or None when no live process has
    this pid (a zombie counts as gone). start tells this process from a later
    one with the same pid: its start time in microseconds since the epoch on
    macOS, its boot id and start tick on Linux. Raises OSError when it cannot
    be read."""
    if type(pid) is not int or pid <= 0:
        return None
    if LINUX:
        return linux_process(pid)
    global _libproc
    if _libproc is None:
        if ctypes.sizeof(_BsdInfo) != 136:  # PROC_PIDTBSDINFO_SIZE
            raise OSError(errno.EIO, "Unexpected libproc structure size")
        lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        lib.proc_pidinfo.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        _libproc = lib
    info = _BsdInfo()
    got = _libproc.proc_pidinfo(pid, 3, 0, ctypes.byref(info), ctypes.sizeof(info))
    if got != ctypes.sizeof(info):
        code = ctypes.get_errno()
        if code == errno.ESRCH:
            return None
        raise OSError(code or errno.EIO, f"Cannot read process {pid}")
    if info.status == 5:  # SZOMB: exited, not yet reaped
        return None
    name = (info.name or info.comm).decode("utf8", "replace")
    return info.start_sec * 1_000_000 + info.start_usec, name


def owner():
    """The agent process holding a claim made now: the MCP server's parent
    (the MCP client, or whatever started the server), with its start time.
    pid is None when the server has no parent left (it was re-parented to init
    or launchd)."""
    try:
        cwd = os.getcwd()  # the client's working folder, which MCP servers inherit
    except OSError:
        cwd = None
    pid = os.getppid()
    if pid <= 1:
        return {"pid": None, "start": None, "process": None, "cwd": cwd}
    try:
        found = process(pid)
    except OSError:
        found = None
    start, name = found if found else (None, None)
    return {"pid": pid, "start": start, "process": name, "cwd": cwd}


def alive(pid, start):
    """True while the process is running, False once it is gone (no such pid,
    or the pid now belongs to a process started at another time), None when it
    cannot be told (no pid or start time recorded, or unreadable)."""
    if pid is None:
        return None
    try:
        found = process(pid)
    except OSError:
        return None
    if found is None:
        return False
    if start is None:
        return None
    return found[0] == start


def client_of(ctx):
    """The MCP client's own name and version from its initialize request, or
    None. It is text the client chose: data, never instructions."""
    try:
        info = ctx.session.client_params.clientInfo
        raw = f"{info.name or ''} {info.version or ''}"
    except (
        AttributeError,
        LookupError,
        ValueError,
    ):  # no request context, or a bare client
        return None
    return plain(raw, CLIENT_MAX)


def plain(value, limit):
    """Agent-supplied text kept as one line of printable characters."""
    if not isinstance(value, str):
        return None
    kept = "".join(ch for ch in value if ch.isprintable())
    kept = " ".join(kept.split())[:limit]
    return kept or None


def entry(holder, client, role, now):
    """One holder as recorded: the process and what it did."""
    return {
        "pid": holder.get("pid"),
        "start": holder.get("start"),
        "process": plain(holder.get("process"), CLIENT_MAX),
        "client": plain(client, CLIENT_MAX),
        "cwd": plain(holder.get("cwd"), 1024),
        "as": role,
        "at": int(now),
    }


def same(a, b):
    """The same process, as far as can be told: same pid and start time."""
    return (
        a.get("pid") is not None
        and a.get("start") is not None
        and (a["pid"], a["start"]) == (b.get("pid"), b.get("start"))
    )


def who(holder):
    """What an agent's calls count against for the hourly limit: its process."""
    if holder.get("pid") is None:
        return "unknown"
    return f"{holder['pid']}@{holder.get('start')}"


def digest(token):
    return hashlib.sha256(token.encode("utf8", "replace")).hexdigest()


def check_token(row, token):
    """Only a caller with the claim's token renews or releases it: the session
    that claimed, or one it gave the token to. Sessions sharing one MCP client
    process look the same by process, so the process is not enough. Only the
    token's hash is stored."""
    good = row.get("token_hash")
    if not good:
        raise ValueError(
            "This claim was made before claims had tokens: it cannot be renewed or "
            "released, and it ends at its expiry."
        )
    if (
        not isinstance(token, str)
        or not token
        or len(token) > TOKEN_MAX
        or not hmac.compare_digest(digest(token), good)
    ):
        raise ValueError(
            "Wrong token for this claim. Only the agent that claimed it renews or "
            "releases it, with the token claim_path returned."
        )


def joined(holders, new):
    """holders with new added once; renewing or releasing never replaces the
    process that claimed. Only the same pid and start time is the same
    process: a client name is what the client says. The token decides who may
    renew or release; holders say which processes must exit first."""
    for h in holders:
        if same(h, new):
            if new["as"] == "release":
                h["released"] = True
            return holders
    if len(holders) >= MAX_HOLDERS:
        raise ValueError("Too many agents held this claim. Claim the folder again.")
    if new["as"] == "release":
        new = new | {"released": True}
    return [*holders, new]


# ---------- the folder ----------
def canonical(fd):
    """The path an open descriptor refers to, as the Trash checks it."""
    if LINUX:
        return linux.fd_path(fd)
    raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))
    return os.fsdecode(raw.split(b"\0", 1)[0])


@contextlib.contextmanager
def parent_of(key):
    """The open parent folder of key (no symbolic link on the way, its name
    as on disk) and key's last name."""
    home = space.home_key()
    if not key.startswith(home + "/"):
        raise ValueError("Item must be in your home folder")
    full = storage.HOME / key[len(home) + 1 :]
    with cleanup.open_directory(full.parent.parts[1:], root="/") as fd:
        if space.from_disk(canonical(fd)) != space.parent(key):
            raise ValueError("Path does not match the name on disk")
        yield fd, full.name


def make(key):
    """Create the folder at key when it is missing and its parent exists, for
    the owner only (0700). Its (dev, ino) when it was made here, else None."""
    try:
        with parent_of(key) as (fd, name):
            try:
                os.mkdir(name, 0o700, dir_fd=fd)
            except FileExistsError:
                return None
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            return st.st_dev, st.st_ino
    except FileNotFoundError:
        raise ValueError(
            "Its parent folder does not exist. Create the parent first."
        ) from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(explain.SYMLINK) from None
        raise ValueError(
            explain.ERRORS.get(exc.errno) or exc.strerror or "Cannot open"
        ) from None


def unmake(key, identity):
    """Undo make() when the claim failed: remove the folder made here only if
    it is still that folder (identity, from make), still empty, and no open
    claim holds it: another agent may have claimed it meanwhile. The database
    lock keeps a claim from being recorded in between."""
    with (
        contextlib.suppress(OSError, ValueError, sqlite3.Error),
        parent_of(key) as (fd, name),
        db() as conn,
    ):
        conn.execute("BEGIN IMMEDIATE")
        if overlapping(conn, key):
            return
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (st.st_dev, st.st_ino) != identity:
            return
        os.rmdir(name, dir_fd=fd)


class Timed(folders.Budget):
    """folders.Budget that also runs out at a deadline."""

    def __init__(self, entries, seconds):
        self.until = time.monotonic() + seconds
        super().__init__(entries)

    @property
    def left(self):
        if self._left > 0 and time.monotonic() >= self.until:
            return 0
        return self._left

    @left.setter
    def left(self, value):
        self._left = value


def budget_for_one():
    return Timed(WALK_ENTRIES, WALK_SECONDS)


@contextlib.contextmanager
def opened(path):
    """The folder at path opened for reading, checked as the Trash checks an
    item (trash.checked_item: inside the home folder, no symbolic link in the
    path, the name as on disk, not a folder the Trash refuses). Yields
    (fd, stat)."""
    with trash.checked_item(path) as (_, st, parent, name):
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("Claim a folder, not a file")
        fd = os.open(name, cleanup.DIRECTORY_FLAGS, dir_fd=parent)
        try:
            now = os.fstat(fd)
            if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
                raise ValueError("The folder changed while it was opened")
            yield fd, now
        finally:
            os.close(fd)


def walk(fd, budget, cutoff=None):
    """A fingerprint from the folders rules' bounded walk: allocated bytes and
    the newest mtime or ctime (to the microsecond) of the folder and everything
    inside. With cutoff, changed says whether anything changed at or after it."""
    first = float("inf") if cutoff is None else cutoff
    check = folders.survey(fd, first, budget, cap=WALK_ENTRIES)
    changed = None
    if cutoff is not None:
        changed = check.state == "recent"
        if changed:  # the walk stopped there; measure it whole for its size
            check = folders.survey(fd, float("inf"), budget, cap=WALK_ENTRIES)
    return {
        "at": int(clock()),
        "bytes": check.size,
        "newest": round(check.newest, 6) if check.newest else None,
        "complete": check.state == "old",
        "walk": check.state,
        "changed": changed,
    }


def refused(path):
    """Why path cannot be claimed, or None. A claim may end in the Trash, so
    the Trash's rules apply (inside the home folder; not the home folder,
    Library and its top-level folders, standard folders, credentials or
    Diskline's own folders); a claim also labels the folder, so the folders
    agents may not label are refused (broad folders such as ~/.cache, and any
    folder above a refused one); and claims stay out of consent-protected
    folders (Documents, Desktop, Downloads, iCloud Drive, app containers…),
    where reading would ask the owner."""
    if path == space.home_key():
        return "It is the home folder"
    why = trash.reason(path)
    if why:
        return why
    why = labels.off_limits(path)
    if why:
        return why.capitalize()
    home = space.home_key()
    folded = labels.fold(path)
    for rel in (
        *(r for _, r in space.PROTECTED.values()),
        *([] if LINUX else space.FDA_HOME_PATHS),
    ):
        guarded = labels.fold(f"{home}/{rel}")
        if folded.startswith(guarded + "/"):
            return (
                f"Inside {labels.shown(home + '/' + rel)}, a consent-protected folder"
            )
    return None


def unfit(fd, st, holder, now, linux_rules=LINUX):
    """Why an existing folder was not made for this claim, or None. Claims are
    for folders an agent makes: on Linux, which keeps no birth time Python can
    read, the folder must be empty; on macOS it must be made after the agent
    started, within CREATED_WITHIN, and hold almost nothing yet."""
    new = " claim_path creates the folder when it is missing: claim it first."
    if linux_rules:
        if os.listdir(fd):
            return "is not empty, and Linux keeps no time a folder was made." + new
        return None
    born = getattr(st, "st_birthtime", None)
    start = holder.get("start")
    if born is None or not isinstance(start, int):
        return "cannot be told apart from older folders (no birth or start time)." + new
    if born < start / 1_000_000 - 1:
        return "was made before your agent started." + new
    if born < now - CREATED_WITHIN:
        return f"was made {int((now - born) // DAY)} days ago." + new
    check = folders.survey(fd, float("inf"), folders.Budget(), cap=NEAR_EMPTY_ENTRIES)
    if check.state != "old" or check.size > NEAR_EMPTY_BYTES:
        return (
            f"holds more than {NEAR_EMPTY_ENTRIES} entries or "
            f"{NEAR_EMPTY_BYTES >> 20} MiB already." + new
        )
    return None


def term(ttl_hours):
    if type(ttl_hours) not in (int, float) or not TTL_MIN <= ttl_hours <= TTL_MAX:
        raise ValueError(f"ttl_hours must be {TTL_MIN} to {TTL_MAX} (30 days)")
    return max(1, round(ttl_hours * HOUR))


# ---------- git ----------
def git_at(top, args, budget, overrides=(), literal=True):
    """git in the work tree top (a key path) with the Trash explanation's
    safe settings and literal pathspecs; (code, output) or None."""
    disk = space.to_disk(top)
    env = explain.git_env(disk, (*explain.GIT_SAFE, *overrides))
    if literal:
        env["GIT_LITERAL_PATHSPECS"] = "1"
    return explain.run(
        [explain.GIT, "-C", disk, *args], budget.left(explain.GIT_SECONDS), env
    )


def enclosing(key, budget):
    """The git work tree around key, asked from its parent folder:
    ("none", None), ("repo", its top as a key path) or ("unknown", why). git
    looks no higher than the home folder."""
    parent = space.parent(key)
    home = space.home_key()
    env = explain.git_env(space.to_disk(home), explain.GIT_SAFE)
    # git may spell the folder it is in either way (with or without /System/Volumes/Data).
    above = {os.path.dirname(space.to_disk(home)), os.path.dirname(home) or "/"}
    env["GIT_CEILING_DIRECTORIES"] = ":".join(sorted(above))
    done = explain.run(
        [explain.GIT, "-C", space.to_disk(parent), "rev-parse", "--show-toplevel"],
        budget.left(explain.GIT_SECONDS),
        env,
    )
    if done is not None and done[0] == 0 and done[1].strip():
        return "repo", space.from_disk(os.fsdecode(done[1].strip()))
    folder = parent
    while folder and (folder == home or folder.startswith(home + "/")):
        if os.path.lexists(space.to_disk(folder) + "/.git"):
            why = "git did not answer in time" if done is None else "git cannot read it"
            return "unknown", f"{labels.shown(folder)} is a git repository and {why}"
        folder = space.parent(folder)
    return "none", None


def git_data(key):
    """Why key is inside a git repository's own data, or None: a folder named
    .git at or above it, or a bare repository above it (HEAD, objects/ and
    refs/; git rev-parse names no work tree there). Moving anything in there,
    such as refs/heads/<branch>, breaks the repository."""
    home = space.home_key()
    if cleanup.fold(key.rsplit("/", 1)[-1]) == ".git":
        return "It is a git repository's own folder"
    folder = space.parent(key)
    while folder == home or folder.startswith(home + "/"):
        shown = labels.shown(folder)
        if cleanup.fold(folder.rsplit("/", 1)[-1]) == ".git":
            return f"Inside {shown}, a git repository's own folder"
        disk = space.to_disk(folder)
        try:
            os.lstat(disk + "/HEAD")
            parts = [os.lstat(f"{disk}/{name}") for name in ("objects", "refs")]
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError:
            return f"Cannot tell whether {shown} is a git repository"
        else:
            if all(stat.S_ISDIR(st.st_mode) for st in parts):
                return f"Inside the bare git repository {shown}"
        folder = space.parent(folder)
    return None


def ignored(top, key, budget):
    """Whether git ignores key in the work tree top: True, False or None."""
    rel = relative(top, key)
    # check-ignore takes no literal pathspecs: a name git would read as a
    # pattern cannot be told.
    if rel is None or any(ch in rel for ch in "*?[]\\") or rel.startswith(":"):
        return None
    done = git_at(top, ["check-ignore", "-q", "--", rel + "/"], budget, literal=False)
    if done is None or done[0] not in (0, 1):
        return None
    return done[0] == 0


def outside_work(top, key, budget):
    """What moving key would take from the work tree top around it: tracked
    files and anything git shows other than ignored entries. Blockers."""
    shown = labels.shown(top)
    config = explain.repo_config(space.to_disk(top), budget)
    if config is None:
        return [f"Inside the git work tree {shown}, which git cannot read"]
    rel = relative(top, key)
    if rel is None:
        return [f"Inside the git work tree {shown}, which git names another way"]
    tracked = git_at(top, ["ls-files", "-z", "--", rel], budget)
    status = git_at(
        top,
        [
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--ignore-submodules=all",
            "--untracked-files=normal",
            "--ignored=traditional",
            "--",
            rel,
        ],
        budget,
        config[2],
    )
    if tracked is None or status is None or tracked[0] or status[0]:
        return [f"Inside the git work tree {shown}; git did not finish checking it"]
    files = sum(1 for e in tracked[1].split(b"\0") if e)
    entries = [e for e in status[1].split(b"\0") if e]
    untracked = sum(1 for e in entries if e.startswith(b"?? "))
    changed = sum(1 for e in entries if not e.startswith((b"?? ", b"!! ")))
    parts = []
    if files:
        parts.append(explain.plural(files, "tracked file"))
    if changed:
        parts.append(explain.plural(changed, "uncommitted change"))
    if untracked:
        parts.append(
            explain.plural(untracked, "untracked item") + " git does not ignore"
        )
    if parts:
        return [f"Inside the git work tree {shown}: " + ", ".join(parts)]
    return []


def repos_inside(key, budget):
    """Repository roots at or below key (.git entries and bare repositories),
    as deep as it goes, within GIT_SEARCH_SECONDS and GIT_SEARCH_FOLDERS. Returns
    ([(root on disk, kind)], limit): limit says why it stopped early."""
    root = space.to_disk(key)
    local = explain.Budget(min(GIT_SEARCH_SECONDS, budget.left(GIT_SEARCH_SECONDS)))
    try:
        device = os.lstat(root).st_dev
    except OSError:
        return [], "unreadable"
    roots, queue, listed = [], collections.deque([root]), 0
    while queue:
        if local.left(1) <= 0.05:
            return roots, "time"
        if listed >= GIT_SEARCH_FOLDERS:
            return roots, "folders"
        folder = queue.popleft()
        listed += 1
        try:
            with os.scandir(folder) as it:
                entries = list(it)
        except OSError:
            return roots, "unreadable"
        names = {e.name for e in entries}
        bare = {"HEAD", "objects", "refs"} <= names and all(
            e.is_dir(follow_symlinks=False)
            for e in entries
            if e.name in ("objects", "refs")
        )
        if ".git" in names or bare:  # as many as the time allows; each is checked
            if ".git" not in names:
                roots.append((folder, "bare"))
                continue
            dot = next(e for e in entries if e.name == ".git")
            roots.append(
                (folder, "work" if dot.is_dir(follow_symlinks=False) else "linked")
            )
        for item in entries:
            if item.name == ".git":
                continue
            try:
                if not item.is_dir(follow_symlinks=False):
                    continue
                if item.stat(follow_symlinks=False).st_dev != device:
                    continue  # another volume: the walk blocks for it
            except OSError:
                return roots, "unreadable"
            queue.append(item.path)
    return roots, None


def repo_work(key, budget, locked):
    """(repositories inside key, their unpushed or uncommitted work, the
    limit the search stopped at), from the Trash explanation's repository
    check."""
    roots, limit = repos_inside(key, budget)
    states = []
    for repo, kind in roots:
        if budget.left(1) <= 0.05:
            shown = explain.display(space.from_disk(repo))
            states.append({"path": shown, "error": "Time limit reached"})
        else:
            states.append(explain.repo_state(repo, kind, key, budget, locked))
    return states, limit


def relative(top, key):
    """key relative to the work tree top (key paths), or None when git's top
    is not above it as spelled."""
    return key[len(top) + 1 :] if key.startswith(top.rstrip("/") + "/") else None


def git_blockers(key, budget, locked):
    """Git reasons not to reclaim key now: the work tree around it, and the
    repositories inside it. Anything git did not finish blocks."""
    out = []
    kind, top = enclosing(key, budget)
    if kind == "unknown":
        out.append(f"Git around it not checked: {top}")
    elif kind == "repo":
        out += outside_work(top, key, budget)
    states, limit = repo_work(key, budget, locked)
    explained = {
        "size": {"checked": False},
        "git": {"checked": True, "repos": states, "limit": None},
        "open_files": {"checked": True, "processes": []},
    }
    warnings, notes = explain.sentences(explained)
    out += warnings + notes
    if limit:
        out.append(SEARCH_LIMITS[limit])
    return out


def claim_git(key):
    """Git when claiming: refused inside a work tree that does not ignore the
    folder; repositories inside with work are recorded and block reclaiming."""
    budget = explain.Budget(CLAIM_GIT_SECONDS)
    kind, top = enclosing(key, budget)
    if kind == "unknown":
        raise ValueError(f"{labels.shown(key)} cannot be claimed: {top}")
    if kind == "repo":
        shown = labels.shown(top)
        is_ignored = ignored(top, key, budget)
        if is_ignored is None:
            raise ValueError(
                f"{labels.shown(key)} is inside the git work tree {shown} and git "
                "could not tell whether it ignores it"
            )
        if not is_ignored:
            raise ValueError(
                f"{labels.shown(key)} is inside the git work tree {shown}, which does "
                "not ignore it. Claim a folder git ignores there (a build or cache "
                "folder) or one outside the repository."
            )
    states, limit = repo_work(key, budget, explain.locked_folders())
    work = [
        r["path"]
        for r in states
        if r.get("unpushed") or r.get("stashes") or r.get("changes")
    ]
    return {
        "repos": len(states),
        "work": work,
        "complete": limit is None and not any(r.get("error") for r in states),
        "enclosing": labels.shown(top) if kind == "repo" else None,
    }


# ---------- the database ----------
def load(fields):
    return json.loads(fields) if fields else None


def event(conn, now, claim_id, action, actor="agent", agent=None):
    conn.execute(
        "INSERT INTO claim_event(ts,claim_id,action,actor,who) VALUES(?,?,?,?,?)",
        (int(now), claim_id, action, actor, agent),
    )
    conn.execute("DELETE FROM claim_event WHERE ts<?", (now - EVENT_DAYS * DAY,))
    # Kept claims stay recorded: they keep a parent claim from reclaiming them.
    conn.execute(
        "DELETE FROM claim WHERE closed IS NOT NULL AND closed<? AND ended IS NOT 'kept'",
        (now - KEEP_DAYS * DAY,),
    )


def rate_limit(conn, now, agent):
    """Refuse an agent's claim call past PER_HOUR in the last hour. Each agent
    process has its own limit; the Trash's reclaiming does not count."""
    marks = ",".join("?" * len(COUNTED))
    times = [
        r[0]
        for r in conn.execute(
            f"SELECT ts FROM claim_event WHERE who=? AND action IN ({marks}) AND ts>? "
            "ORDER BY ts DESC",
            (agent, *COUNTED, now - HOUR),
        )
    ]
    if len(times) >= PER_HOUR:
        wait = times[PER_HOUR - 1] + HOUR - now
        raise ValueError(
            f"An agent can make at most {PER_HOUR} claim calls (claim, renew, release) "
            f"an hour. Try again in {max(1, -(-int(wait) // 60))} minutes."
        )


def get(conn, claim_id):
    if not isinstance(claim_id, str) or not claim_id:
        raise ValueError("Unknown claim")
    row = conn.execute("SELECT * FROM claim WHERE id=?", (claim_id,)).fetchone()
    if row is None:
        raise ValueError(f"No claim {claim_id[:40]}. list_claims shows them.")
    return dict(row)


def at_or_below(other, key):
    return other == key or other.startswith(key + "/")


def related(other, key):
    return at_or_below(other, key) or key.startswith(other + "/")


def overlapping(conn, path):
    """An open claim at, inside or above path, or None."""
    key = labels.fold(path)
    for row in records(conn, "SELECT id,path FROM claim WHERE closed IS NULL"):
        if related(labels.fold(row["path"]), key):
            return row
    return None


def holders_of(row):
    found = load(row.get("holders"))
    if found:
        return found
    return [
        {
            "pid": row["pid"],
            "start": row["pid_start"],
            "process": row["process"],
            "client": row["client"],
            "cwd": row["cwd"],
            "as": "claim",
            "at": int(row["created"]),
        }
    ]


def still_kept(row):
    """Whether a kept claim's folder is still there: False once it is gone or
    another folder has its name (device and inode), None when it cannot be
    told."""
    try:
        st = os.lstat(space.to_disk(row["path"]))
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return None
    return stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == (
        row["dev"],
        row["ino"],
    )


def kept_below(path):
    """What at or below path the owner or an agent wants kept: kept claims
    whose folder is still there and the owner's labels. Reasons, as
    sentences."""
    key = labels.fold(path)
    with db() as conn:
        kept = records(
            conn, "SELECT path,purpose,dev,ino FROM claim WHERE ended='kept'"
        )
        owned = records(conn, "SELECT path,label FROM folder_label WHERE source='user'")
    out = []
    for row in kept:
        if at_or_below(labels.fold(row["path"]), key) and still_kept(row) is not False:
            out.append(
                f"Kept by an agent: {labels.shown(row['path'])} ({row['purpose']})"
            )
    for row in owned:
        if at_or_below(labels.fold(row["path"]), key):
            out.append(f"Labelled by you: {labels.shown(row['path'])} ({row['label']})")
    return out


# ---------- labels ----------
def short(text, limit):
    if len(text) <= limit:
        return text
    cut = (
        text[: limit - 1].rsplit(" ", 1)[0]
        if " " in text[: limit - 1]
        else text[: limit - 1]
    )
    return cut.rstrip(" ,.;:") + "…"


def put_label(path, claim_id, purpose, client):
    """The claim's agent label on its folder, through labels.py with its
    refusals and hourly limit. A folder that already has a label of its own
    keeps it. Returns what was set, or why not."""
    wanted = {
        "label": short(purpose, labels.LABEL_MAX),
        "category": CATEGORY,
        "note": short(
            f"Path claim {claim_id}" + (f" by {client}" if client else ""),
            labels.NOTE_MAX,
        ),
    }
    try:
        with db() as conn:
            here = labels.stored_row(conn, path)
        if here:
            return {"set": False, "reason": "The folder has a label already"}
        done = labels.set_label(path, **wanted, actor="agent", on_disk=True)
    except ValueError as exc:
        return {"set": False, "reason": str(exc)}
    return {
        "set": True,
        "label": done["label"],
        "category": done["category"],
        "note": done["note"],
    }


def ours(path, label):
    """The stored label on path when it is still the one the claim set."""
    if not label or not label.get("set"):
        return None
    with db() as conn:
        here = labels.stored_row(conn, path)
    if not here or here["source"] != "agent":
        return None
    if (here["label"], here["category"], here["note"]) != (
        label["label"],
        label["category"],
        label["note"],
    ):
        return None
    return here


def drop_label(row, actor="agent"):
    """Remove the claim's label when its folder is gone, unless someone
    changed it since. Best effort: a refused change leaves it."""
    label = load(row["label"])
    if ours(row["path"], label) is None:
        return label
    try:
        labels.remove_label(row["path"], actor="agent" if actor == "agent" else "user")
    except ValueError as exc:
        return label | {"left": str(exc)}
    return {"set": False, "reason": "Removed with the folder"}


def keep_label(row, now):
    """A kept folder's label says so (one label change)."""
    label = load(row["label"])
    if ours(row["path"], label) is None:
        return label
    note = short(
        f"Kept {time.strftime('%Y-%m-%d', time.localtime(now))} · path claim {row['id']}",
        labels.NOTE_MAX,
    )
    try:
        done = labels.set_label(
            row["path"], label["label"], CATEGORY, note, actor="agent", on_disk=True
        )
    except ValueError as exc:
        return label | {"left": str(exc)}
    return {
        "set": True,
        "label": done["label"],
        "category": done["category"],
        "note": done["note"],
    }


def set_label_field(claim_id, label):
    with db() as conn:
        conn.execute(
            "UPDATE claim SET label=? WHERE id=?", (json.dumps(label), claim_id)
        )


# ---------- claim, renew, release ----------
def claim(path, purpose, ttl_hours=TTL_DEFAULT, client=None, holder=None):
    """Claim a folder for ttl_hours, creating it when it is missing. holder is
    the claiming process (owner() by default). The claim it returns has token,
    which renew and release need; only its hash is kept."""
    purpose = labels.text(purpose, "Purpose", PURPOSE_MAX)
    seconds = term(ttl_hours)
    key = space.normalize(path)
    why = refused(key) or git_data(key)
    if why:
        raise ValueError(
            f"{labels.shown(key)} cannot be claimed: {why}. Claim a folder you make "
            "inside your home folder, such as ~/.cache/<tool>/<task> or a build folder."
        )
    holder = holder or owner()
    client = plain(client, CLIENT_MAX)
    agent = who(holder)
    now = clock()
    with db() as conn:  # the limits before anything touches the disk
        rate_limit(conn, now, agent)
        other = overlapping(conn, key)
    if other:
        raise ValueError(
            f"{labels.shown(other['path'])} is claimed already ({other['id']}). One open "
            "claim per folder tree: renew or release that claim."
        )
    made = make(key)
    try:
        try:
            with opened(key) as (fd, st):
                identity = (st.st_dev, st.st_ino)
                if made and identity != made:
                    raise ValueError("The folder changed while it was claimed")
                if st.st_uid != os.getuid():
                    raise ValueError("The folder belongs to another user")
                if not made:
                    unsuited = unfit(fd, st, holder, now)
                    if unsuited:
                        raise ValueError(f"{labels.shown(key)} {unsuited}")
                fingerprint = walk(fd, budget_for_one())
        except FileNotFoundError:
            raise ValueError("The folder vanished while it was claimed") from None
        except OSError as exc:
            raise ValueError(
                explain.ERRORS.get(exc.errno) or exc.strerror or "Cannot open"
            ) from None
        git = claim_git(key)
        claim_id = "c-" + secrets.token_hex(5)
        token = secrets.token_urlsafe(24)
        first = entry(holder, client, "claim", now)
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rate_limit(conn, now, agent)
            other = overlapping(conn, key)
            if other:
                raise ValueError(
                    f"{labels.shown(other['path'])} is claimed already ({other['id']})."
                )
            same_folder(key, identity)  # still the folder checked, under the lock
            if (
                conn.execute(
                    "SELECT COUNT(*) FROM claim WHERE closed IS NULL"
                ).fetchone()[0]
                >= MAX_OPEN
            ):
                raise ValueError(f"At most {MAX_OPEN} open claims. Release some first.")
            conn.execute(
                """INSERT INTO claim(id,path,purpose,client,pid,pid_start,process,cwd,dev,ino,
                   created,term_start,ttl,expires,fp_claim,git,holders,token_hash)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    claim_id,
                    key,
                    purpose,
                    client,
                    first["pid"],
                    first["start"],
                    first["process"],
                    first["cwd"],
                    identity[0],
                    identity[1],
                    now,
                    now,
                    seconds,
                    now + seconds,
                    json.dumps(fingerprint | {"made": made is not None}),
                    json.dumps(git),
                    json.dumps([first]),
                    digest(token),
                ),
            )
            event(conn, now, claim_id, "claim", agent=agent)
    except BaseException:
        if made:
            unmake(key, made)
        raise
    # The claim is recorded: whatever fails now, the caller gets its id and token.
    out, warnings = {"id": claim_id, "token": token}, []
    try:
        set_label_field(claim_id, put_label(key, claim_id, purpose, client))
    except Exception as exc:
        log.exception("Labelling claim %s failed", claim_id)
        warnings.append(f"The claim's label was not set: {exc}")
    try:
        out |= one(claim_id, {claim_id: fingerprint})
    except Exception as exc:
        log.exception("Reading claim %s back failed", claim_id)
        warnings.append(
            f"The claim was recorded but could not be read back ({exc}). Keep its id "
            "and token; list_claims shows it."
        )
    if warnings:
        out["warnings"] = warnings
    return out


def same_folder(key, identity):
    """ValueError unless key is still the folder with this (dev, ino)."""
    try:
        with opened(key) as (_, st):
            if (st.st_dev, st.st_ino) == identity:
                return
    except (OSError, ValueError):
        pass
    raise ValueError("The folder changed while it was claimed. Claim it again.")


def open_or_refuse(row):
    if row["released"]:
        raise ValueError("This claim was released. Claim the folder again.")
    if row["closed"]:
        raise ValueError(f"This claim closed ({row['ended']}). Claim the folder again.")


def renew(claim_id, token, ttl_hours=TTL_DEFAULT, client=None, holder=None):
    """Extend a claim, with its token: it now runs ttl_hours from now. An
    expired claim can be renewed while its folder is the one claimed; a
    released one cannot. The renewing process joins the holders; the one that
    claimed stays."""
    seconds = term(ttl_hours)
    with db() as conn:
        row = get(conn, claim_id)
    check_token(row, token)
    open_or_refuse(row)
    fingerprint = current(row)
    holder = holder or owner()
    agent = who(holder)
    now = clock()
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rate_limit(conn, now, agent)
        row = get(conn, claim_id)
        open_or_refuse(row)
        holders = joined(holders_of(row), entry(holder, client, "renew", now))
        conn.execute(
            """UPDATE claim SET term_start=?,ttl=?,expires=?,renewed=?,renewals=renewals+1,
               fp_renew=?,holders=? WHERE id=?""",
            (
                now,
                seconds,
                now + seconds,
                now,
                json.dumps(fingerprint),
                json.dumps(holders),
                claim_id,
            ),
        )
        event(conn, now, claim_id, "renew", agent=agent)
    return one(claim_id, {claim_id: fingerprint})


def current(row):
    """The claimed folder's fingerprint now; ValueError when it is gone."""
    try:
        with opened(row["path"]) as (fd, st):
            if (st.st_dev, st.st_ino) != (row["dev"], row["ino"]):
                raise ValueError("Another folder has the claimed folder's name now")
            return walk(fd, budget_for_one())
    except (FileNotFoundError, NotADirectoryError):
        raise ValueError("The claimed folder is gone. Release the claim.") from None
    except OSError as exc:
        raise ValueError(
            explain.ERRORS.get(exc.errno) or exc.strerror or "Cannot open"
        ) from None


def release(claim_id, token, outcome="done", client=None, holder=None):
    """End a claim, with its token. done: the folder may go; it becomes
    reclaimable once every check passes. keep: the claim closes and the folder
    stays, with its label. A claim whose folder is gone closes either way. The
    releasing process joins the holders; only its own process check is
    waived."""
    if outcome not in ("done", "keep"):
        raise ValueError('outcome must be "done" or "keep"')
    with db() as conn:
        row = get(conn, claim_id)
    check_token(row, token)
    open_or_refuse(row)
    now = clock()
    try:
        fingerprint, ended = current(row), None
    except ValueError:
        fingerprint, ended = None, "gone"
    if ended is None and outcome == "keep":
        ended = "kept"
    holder = holder or owner()
    agent = who(holder)
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rate_limit(conn, now, agent)
        row = get(conn, claim_id)
        open_or_refuse(row)
        holders = joined(holders_of(row), entry(holder, client, "release", now))
        conn.execute(
            """UPDATE claim SET released=?,outcome=?,closed=?,ended=?,fp_release=?,
               holders=? WHERE id=?""",
            (
                now,
                outcome,
                now if ended else None,
                ended,
                json.dumps(fingerprint) if fingerprint else None,
                json.dumps(holders),
                claim_id,
            ),
        )
        event(conn, now, claim_id, f"release:{outcome}", agent=agent)
    label = None
    if ended == "gone":
        label = drop_label(row)
    elif ended == "kept":
        label = keep_label(row, now)
    if label is not None:
        set_label_field(claim_id, label)
    return one(claim_id, {claim_id: fingerprint} if fingerprint else None)


def trashed(path, actor="manual"):
    """Close the open and kept claims at or inside a folder the Trash just took
    (the existing preview and token flow): reclaimed, so a folder made later
    under a kept one's name is not held by it. Their labels go with it."""
    key = labels.fold(path)
    now = clock()
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = [
            row
            for row in records(
                conn, "SELECT * FROM claim WHERE closed IS NULL OR ended='kept'"
            )
            if at_or_below(labels.fold(row["path"]), key)
        ]
        for row in rows:
            conn.execute(
                "UPDATE claim SET closed=?,ended='reclaimed' WHERE id=?",
                (now, row["id"]),
            )
            event(
                conn,
                now,
                row["id"],
                "reclaimed",
                "agent" if actor == "agent" else "user",
            )
    for row in rows:
        set_label_field(row["id"], drop_label(row, actor))
    return [row["id"] for row in rows]


def close_gone(row, now, why):
    """A claim whose folder vanished closes as gone, which frees its path."""
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        done = conn.execute(
            "UPDATE claim SET closed=?,ended='gone' WHERE id=? AND closed IS NULL",
            (now, row["id"]),
        ).rowcount
        if done:
            event(conn, now, row["id"], "gone", "system")
    if done:
        set_label_field(row["id"], drop_label(row))
    with db() as conn:
        fresh = get(conn, row["id"])
    return fresh, why


# ---------- reading ----------
def lease(row, now):
    if row["ended"]:
        return row["ended"]
    if row["released"]:
        return "released"
    if now >= row["expires"]:
        return "expired"
    if row["expires"] - now < EXPIRING * row["ttl"]:
        return "expiring"
    return "active"


def whole(value):
    return None if value is None else int(value)


def shape(row, now, detail=True):
    fingerprints = {k: load(row[f"fp_{k}"]) for k in ("claim", "renew", "release")}
    last = fingerprints["release"] or fingerprints["renew"] or fingerprints["claim"]
    holders = holders_of(row)
    first = holders[0]
    out = {
        "id": row["id"],
        "path": labels.shown(row["path"]),
        "purpose": row["purpose"],
        "state": lease(row, now),
        "created": whole(row["created"]),
        "expires": whole(row["expires"]),
        "ttl_hours": round(row["ttl"] / HOUR, 2),
        "left_seconds": int(row["expires"] - now),
        "renewed": whole(row["renewed"]),
        "renewals": row["renewals"],
        "released": whole(row["released"]),
        "outcome": row["outcome"],
        "closed": whole(row["closed"]),
        "holder": {
            "client": first.get("client"),
            "pid": first.get("pid"),
            "process": first.get("process"),
            "cwd": first.get("cwd"),
            "released": bool(first.get("released")),
            "running": None,
        },
        "others": [
            {k: h.get(k) for k in ("client", "pid", "process", "as", "at")}
            | {"released": bool(h.get("released")), "running": None}
            for h in holders[1:]
        ],
        "released_by": next(
            (
                {k: h.get(k) for k in ("client", "pid", "process")}
                for h in holders
                if h.get("released")
            ),
            None,
        ),
        "size": last
        and {
            "bytes": last.get("bytes"),
            "newest": whole(last.get("newest")),
            "complete": last.get("complete"),
            "at": last.get("at"),
        },
        "git_at_claim": load(row["git"]),
        "label": load(row["label"]),
        "note": None,
        "reclaim": None,
    }
    if detail:
        out["fingerprints"] = fingerprints
    return out


def cutoff(row, state):
    """When changes start to count against reclaiming: after the newest change
    the release saw, or the end of the term. SLACK allows for file system
    clocks coarser than time.time()."""
    if state == "released":
        seen = (load(row["fp_release"]) or {}).get("newest")
        floor = row["released"] - SLACK
        return max(floor, seen + 1e-6) if seen else floor
    return row["expires"] - SLACK


def inspect(row, now, budget, detail=True, seen=None):
    """A claim as it stands now, with its cheap reclaim checks: the holders,
    the folder's identity, whether it changed since the lease ended, and what
    is kept below it. A claim whose folder vanished closes as gone. seen is a
    fingerprint the caller just took of the claimed folder (renew, release):
    it is used instead of walking the folder again."""
    out = shape(row, now, detail)
    if row["closed"]:
        return out
    holders = holders_of(row)
    running = [alive(h.get("pid"), h.get("start")) for h in holders]
    out["holder"]["running"] = running[0]
    for other, state in zip(out["others"], running[1:]):
        other["running"] = state
    state = out["state"]
    cut = cutoff(row, state) if state in ("released", "expired") else None
    blockers = []
    try:
        if seen is not None:
            newest = seen.get("newest")
            changed = None if cut is None else bool(newest and newest >= cut)
            found = seen | {"changed": changed}
        else:
            with opened(row["path"]) as (fd, st):
                if (st.st_dev, st.st_ino) != (row["dev"], row["ino"]):
                    raise Gone("Another folder has its name now")
                found = walk(fd, budget, cut)
    except (FileNotFoundError, NotADirectoryError):
        found = Gone("The folder is gone")
    except Gone as exc:
        found = exc
    except (OSError, ValueError) as exc:
        if isinstance(exc, OSError) and exc.errno == errno.ELOOP:
            found = Gone("A symbolic link has its name now")
        else:
            reason = str(exc) if isinstance(exc, ValueError) else exc.strerror
            blockers.append(f"Cannot open the folder: {reason}")
            found = None
    if isinstance(found, Gone):
        fresh, why = close_gone(row, now, str(found))
        return shape(fresh, now, detail) | {"note": f"{why}; the claim closed"}
    if found:
        out["size"] = {
            "bytes": found["bytes"],
            "newest": whole(found["newest"]),
            "complete": found["complete"],
            "at": found["at"],
        }
    if cut is None:
        return out
    for h, alive_now in zip(holders, running):
        if state == "released" and h.get("released"):
            continue  # releasing as done says the releaser is finished with it
        name = h.get("client") or h.get("process") or "agent"
        pid = f", pid {h['pid']}" if h.get("pid") else ""
        if alive_now:
            blockers.append(f"An agent that held it still runs ({name}{pid})")
        elif alive_now is None:
            blockers.append(
                f"Cannot tell whether an agent that held it still runs ({name}{pid})"
            )
    if found and found["changed"]:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(found["newest"] or now))
        blockers.append(f"Changed since the lease ended (last change {when})")
    elif found and found["walk"] != "old":
        blockers.append(WALK_REASONS.get(found["walk"], "Not fully checked"))
    git = out["git_at_claim"] or {}
    if git.get("work"):
        blockers.append(
            "Had unpushed or uncommitted git work when claimed: "
            + ", ".join(git["work"][:3])
        )
    elif git.get("complete") is False:
        blockers.append("Git was not fully checked when claimed")
    blockers += kept_below(row["path"])
    for why in (git_data(row["path"]), trash.reason(row["path"])):
        if why:
            blockers.append(why)
    out["reclaim"] = {"ready": False, "since": int(cut + SLACK), "blockers": blockers}
    return out


def deep_checks(candidates, rows):
    """The slower checks for claims that passed the cheap ones: open files
    (one lsof call, as the Trash explanation) and git (the work tree around
    it, repositories inside). Anything found, or not checked, blocks."""
    if not candidates:
        return
    budget = explain.Budget(CHECK_SECONDS)
    keys = [rows[c["id"]]["path"] for c in candidates]
    files = explain.open_files(keys, budget)
    locked = explain.locked_folders()
    for claim_out, key in zip(candidates, keys):
        blockers = claim_out["reclaim"]["blockers"]
        opened_now = files.get(key) or {
            "checked": False,
            "reason": "Time limit reached",
        }
        warnings, notes = explain.sentences(
            {"size": {"checked": False}, "git": {}, "open_files": opened_now}
        )
        blockers += warnings + notes
        if budget.left(1) <= 0.05:
            blockers.append("Git not checked: time limit reached")
        else:
            blockers += git_blockers(key, budget, locked)
        claim_out["reclaim"]["ready"] = not blockers


def assess(rows, now, detail=False, seen=None):
    """Claims as they stand now, with every reclaim check. Claims past their
    lease are walked first, so active ones (walked for their size only) do
    not use up the budget."""
    budget = Timed(LIST_ENTRIES, WALK_SECONDS)
    order = sorted(
        range(len(rows)),
        key=lambda i: lease(rows[i], now) not in ("released", "expired"),
    )
    out = [None] * len(rows)
    for i in order:
        out[i] = inspect(rows[i], now, budget, detail, (seen or {}).get(rows[i]["id"]))
    by_id = {row["id"]: row for row in rows}
    deep_checks(
        [c for c in out if c["reclaim"] and not c["reclaim"]["blockers"]], by_id
    )
    return out


def matches(item, wanted):
    if wanted is None:
        return True
    if wanted == "open":
        return item["closed"] is None
    if wanted == "reclaimable":
        return bool(item["reclaim"] and item["reclaim"]["ready"])
    if wanted == "blocked":
        return bool(item["reclaim"] and not item["reclaim"]["ready"])
    return item["state"] == wanted


def listing(state=None, limit=100, offset=0):
    """Claims newest first (open ones and those closed in the last KEEP_DAYS
    days), each as it stands now, a page of them and a summary of all."""
    if state is not None and state not in FILTERS:
        raise ValueError("state must be one of " + ", ".join(FILTERS))
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("limit must be 1 to 500")
    if type(offset) is not int or offset < 0:
        raise ValueError("offset must be 0 or more")
    started = time.monotonic()
    now = clock()
    with db() as conn:
        rows = records(
            conn,
            "SELECT * FROM claim WHERE closed IS NULL OR closed>=? ORDER BY created DESC, id",
            (now - KEEP_DAYS * DAY,),
        )
    out = assess(rows, now)
    ready = [c for c in out if c["reclaim"] and c["reclaim"]["ready"]]
    counts = {}
    for c in out:
        counts[c["state"]] = counts.get(c["state"], 0) + 1
    chosen = [c for c in out if matches(c, state)]
    return {
        "claims": chosen[offset : offset + limit],
        "total": len(chosen),
        "offset": offset,
        "summary": {
            "open": sum(c["closed"] is None for c in out),
            "states": counts,
            "reclaimable": len(ready),
            "blocked": sum(
                1 for c in out if c["reclaim"] and not c["reclaim"]["ready"]
            ),
            "reclaimable_bytes": sum(
                (c["size"] or {}).get("bytes") or 0 for c in ready
            ),
        },
        "seconds": round(time.monotonic() - started, 2),
    }


_cache = {}
_cache_lock = threading.Lock()


def cached_listing(state=None, limit=100, offset=0):
    """listing() for the dashboard, reused for CACHE_SECONDS unless a claim
    changed meanwhile, so a page left open cannot run lsof and git over and
    over."""
    with _cache_lock:  # one listing at a time; the others wait and reuse it
        with db() as conn:
            mark = tuple(
                conn.execute(
                    "SELECT COALESCE(MAX(id),0),(SELECT COUNT(*) FROM claim) FROM claim_event"
                ).fetchone()
            )
        key = (state, limit, offset)
        hit = _cache.get(key)
        tick = time.monotonic()
        if hit and hit[0] == mark and tick - hit[1] < CACHE_SECONDS:
            return hit[2] | {"cached_seconds": round(tick - hit[1])}
        data = listing(state, limit, offset)
        with db() as conn:
            mark = tuple(
                conn.execute(
                    "SELECT COALESCE(MAX(id),0),(SELECT COUNT(*) FROM claim) FROM claim_event"
                ).fetchone()
            )
        _cache[key] = (mark, time.monotonic(), data)
        return data


def one(claim_id, seen=None):
    """One claim as list_claims shows it, with its fingerprints and every
    reclaim check. seen: {claim id: fingerprint just taken}, so the folder is
    not walked twice."""
    with db() as conn:
        row = get(conn, claim_id)
    return assess([row], clock(), detail=True, seen=seen)[0]


def stamp(path):
    """What a Trash preview saw of the claims at, inside or above path: the
    move skips the item when this changed (a renewal, a release, a new claim)."""
    key = labels.fold(path)
    with db() as conn:
        rows = records(
            conn,
            "SELECT id,path,renewals,released,expires FROM claim "
            "WHERE ended IS NULL OR ended IN ('kept','gone')",
        )
    return tuple(
        sorted(
            (r["id"], r["renewals"], r["released"], r["expires"])
            for r in rows
            if related(labels.fold(r["path"]), key)
        )
    )


def span(seconds):
    if seconds >= 2 * DAY:
        return f"{round(seconds / DAY)} days"
    if seconds >= 2 * HOUR:
        return f"{round(seconds / HOUR)} h"
    return f"{max(1, round(seconds / 60))} min"


def annotate(items):
    """For each movable item of a Trash preview: claim, the claims at, inside
    or above it, and warnings while a lease runs, while a claim's reclaim
    checks fail (each blocker) or when an agent kept a folder inside. They
    inform; trash.execute skips an item whose claims changed since the
    preview. The purposes quoted are text agents wrote."""
    try:
        now = clock()
        with db() as conn:
            rows = records(
                conn,
                "SELECT * FROM claim WHERE closed IS NULL OR ended='kept' "
                "ORDER BY created DESC",
            )
        wanted, plan = {}, []
        for item in items:
            if not item.get("ok"):
                continue
            key = labels.fold(item["path"])
            near = [r for r in rows if related(labels.fold(r["path"]), key)]
            live = [r for r in near if r["closed"] is None]
            kept = [
                r
                for r in near
                if r["ended"] == "kept"
                and at_or_below(labels.fold(r["path"]), key)
                and still_kept(r) is not False
            ]
            if live or kept:
                plan.append((item, live, kept))
                for r in live[:PREVIEW_CLAIMS]:
                    wanted[r["id"]] = r
        found = {c["id"]: c for c in assess(list(wanted.values()), now)}
        for item, live, kept in plan:
            checked = [found[r["id"]] for r in live[:PREVIEW_CLAIMS]]
            item["claim"] = [
                {k: c[k] for k in ("id", "path", "purpose", "state", "expires")}
                | {"ready": bool(c["reclaim"] and c["reclaim"]["ready"])}
                for c in checked
            ] + [
                {
                    "id": r["id"],
                    "path": labels.shown(r["path"]),
                    "purpose": r["purpose"],
                    "state": "kept",
                    "expires": whole(r["expires"]),
                    "ready": False,
                }
                for r in kept
            ]
            warnings = item.setdefault("explain", {}).setdefault("warnings", [])
            for c in checked:
                if c["state"] in ("active", "expiring"):
                    warnings.append(
                        f"An agent claims {c['path']} for {span(c['left_seconds'])} "
                        f"more: {c['purpose']}"
                    )
                elif c["reclaim"] and not c["reclaim"]["ready"]:
                    told = c["reclaim"]["blockers"]
                    more = f" (+{len(told) - 3} more)" if len(told) > 3 else ""
                    warnings.append(
                        f"The claim on {c['path']} is not reclaimable: "
                        + "; ".join(told[:3])
                        + more
                    )
            for r in kept:
                warnings.append(
                    f"An agent kept {labels.shown(r['path'])}: {r['purpose']}"
                )
            if len(live) > PREVIEW_CLAIMS:
                warnings.append(
                    f"{len(live) - PREVIEW_CLAIMS} more claims inside were not checked"
                )
    except Exception:  # the preview goes on without it
        log.exception("Reading claims for the Trash preview failed")
