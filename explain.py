"""Explain what moving an item to the Trash really does, before it moves.

Every check is read-only and bounded in time and work:

- size: what the item occupies and about how much deleting it frees. APFS
  clones, hard links and snapshots keep shared blocks in use, so the
  scanner's `size` command reads each file's private size.
- git: repositories in the item with commits on no remote, stashes and
  uncommitted changes. Git never fetches and runs no repository commands.
- open files: processes that hold files open inside the item (one lsof
  call for the whole preview).

The explanation informs; it never blocks a move.
"""

from __future__ import annotations

import collections
import concurrent.futures
import contextlib
import errno
import fcntl
import logging
import os
import plistlib
import re
import signal
import stat
import subprocess
import time
import unicodedata
from pathlib import Path

import space
import storage
from cleanup import open_directory
from storage import LINUX, db

log = logging.getLogger(__name__)
FULL_ITEMS = 10  # items per preview that get size and git checks
BUDGET_SECONDS = 4.0  # whole explanation of one preview
SIZE_ENTRIES = 200_000
SIZE_SECONDS = 2.0
GIT = "/usr/bin/git"
GIT_DEPTH = 4  # folder levels searched for repositories
GIT_FOLDERS = 2000  # folders listed while searching
GIT_REPOS = 8  # repositories checked per item
GIT_SECONDS = 2.0
LSOF = "/usr/sbin/lsof"
# lsof escapes bytes it cannot print in the C locale (\xe9\xa1\xb9 for 项).
LSOF_ESCAPE = re.compile(rb"\\x([0-9a-fA-F]{2})")
LSOF_SECONDS = 3.0
PROCESS_LIST = 20  # processes listed per item; total counts all
WORKERS = 6
WAIT_GRACE = 3  # seconds past the budget for helpers to be stopped and reaped
SEARCH_SKIP = {"node_modules", ".Trash"}
NOTE_BYTES = 2**20  # shared space below this is not worth a warning
SYMLINK = "A symbolic link is in the path; not followed"
ERRORS = {
    errno.ENOENT: "No longer exists",
    errno.ENOTDIR: "No longer exists",
    errno.ELOOP: SYMLINK,
    errno.EPERM: "No access",
    errno.EACCES: "No access",
}


class Budget:
    def __init__(self, seconds):
        self.deadline = time.monotonic() + seconds

    def left(self, cap):
        return min(cap, self.deadline - time.monotonic())


def run(argv, timeout, env=None):
    """Run a helper in its own process group; None when it fails to start or
    does not finish in time (the whole group is then killed)."""
    if timeout <= 0.05:
        return None
    try:
        child = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
        )
    except OSError:
        return None
    try:
        out, _ = child.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(child.pid, signal.SIGKILL)
        try:
            child.communicate(timeout=2)
        except subprocess.TimeoutExpired:  # a process outside the group kept the pipe
            child.stdout.close()
            child.wait()
        return None
    return child.returncode, out


def display(path):
    home = space.home_key()
    if path == home:
        return "~"
    return "~" + path[len(home) :] if path.startswith(home + "/") else path


def amount(value):
    """Binary units, as on the dashboard."""
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    n, i = float(value), 0
    while n >= 1024 and i < len(units) - 1:
        n /= 1024
        i += 1
    digits = 0 if i < 2 or n >= 100 else 1
    text = f"{n:,.{digits}f}"
    if "." in text:  # at most one decimal, as on the dashboard: 4 MiB, 3.8 MiB
        text = text.rstrip("0").rstrip(".")
    return f"{text} {units[i]}"


def plural(n, word, many=None):
    return f"{n:,} {word if n == 1 else many or word + 's'}"


# ---------- privacy ----------


def locked_folders():
    """Consent-protected folders the owner has not allowed: key path -> label."""
    ok = space.allowed()
    return {
        path: space.PROTECTED[key][0]
        for key, path in space.protected_paths().items()
        if key not in ok
    }


def locked_label(path, locked):
    folded = path.casefold()
    for folder, label in locked.items():
        if folded == folder.casefold() or folded.startswith(folder.casefold() + "/"):
            return label
    return None


def locked_inside(paths, locked):
    """Locked folders below any of paths: the size walk does not enter them."""
    prefixes = [p.casefold().rstrip("/") + "/" for p in paths]
    return [f for f in locked if any(f.casefold().startswith(p) for p in prefixes)]


def own_permission():
    with db() as conn:
        row = conn.execute("SELECT value FROM health WHERE key='fda'").fetchone()
    return bool(row) and row[0] == "on"


# ---------- size ----------


def snapshot_time():
    """Newest local APFS snapshot of the Data volume, in epoch seconds; 0 when
    there is none. Snapshots without a dated Time Machine name count as now.
    Linux has no such snapshots."""
    if LINUX:
        return 0
    done = run(
        ["/usr/sbin/diskutil", "apfs", "listSnapshots", storage.VOLUME, "-plist"], 3
    )
    if not done or done[0]:
        return 0
    try:
        snapshots = plistlib.loads(done[1]).get("Snapshots") or []
    except (plistlib.InvalidFileException, ValueError, AttributeError):
        return 0
    newest = 0
    for snap in snapshots:
        name = str(snap.get("SnapshotName", "")) if isinstance(snap, dict) else ""
        found = re.search(r"(\d{4}-\d{2}-\d{2}-\d{6})", name)
        try:
            when = time.mktime(time.strptime(found[1], "%Y-%m-%d-%H%M%S"))
        except (TypeError, ValueError, OverflowError):
            when = time.time()
        newest = max(newest, int(when))
    return newest


def size(paths, skip, budget, own=False, cap=SIZE_SECONDS, snapshot=0):
    """Allocated and exclusive size from the scanner, bounded in entries and time.

    Several paths are measured together: hard links and clones shared only
    between them are freed when all of them go. snapshot is the newest local
    snapshot's time: full clones written before it stay in the snapshot."""
    paths = [paths] if isinstance(paths, str) else paths
    seconds = budget.left(cap)
    if seconds <= 0.05:
        return {"checked": False, "reason": "Time limit reached"}
    argv = [str(space.probe_path()), "size", *(["--own"] if own else [])]
    argv += [str(SIZE_ENTRIES), str(int(seconds * 1000)), str(int(snapshot))]
    argv += [space.to_disk(p) for p in paths]
    if skip:
        argv += ["--skip", *(space.to_disk(p) for p in skip)]
    done = run(argv, seconds + 2)
    if not done or done[0]:
        return {"checked": False, "reason": "Size check did not finish"}
    fields = dict(
        part.split("=", 1)
        for part in done[1].decode("utf8", "replace").split()
        if "=" in part
    )
    if "error" in fields:
        code = int(fields["error"]) if fields["error"].isdigit() else errno.EIO
        return {"checked": False, "reason": ERRORS.get(code) or os.strerror(code)}
    try:
        numbers = {
            key: int(fields[key])
            for key in (
                "allocated",
                "private",
                "snapshots",
                "linked",
                "cloned",
                "unknown",
                "entries",
                "unreadable",
                "skipped",
                "protected",
            )
        }
    except (KeyError, ValueError):
        return {"checked": False, "reason": "Size check did not finish"}
    known = numbers["unknown"] == 0
    return {
        "checked": True,
        "allocated": numbers["allocated"],
        # Without private sizes the volume cannot say what is shared. On Linux
        # private is the allocated size less hard links kept elsewhere.
        "frees": numbers["private"] if known or LINUX else numbers["allocated"],
        "basis": "private" if known else "allocated",
        "snapshots": numbers["snapshots"],
        "linked": numbers["linked"],
        "cloned": numbers["cloned"],
        "entries": numbers["entries"],
        "unreadable": numbers["unreadable"],
        "skipped": numbers["skipped"],
        "protected": numbers["protected"],
        "partial": None if fields.get("partial") == "no" else fields.get("partial"),
    }


# ---------- git ----------


def find_repos(path, skip, budget):
    """Repository roots at or below path, breadth first and bounded.

    Returns (roots, limit): limit says why the search stopped early, if it did."""
    root = space.to_disk(path)
    skip = {space.to_disk(p) for p in skip}
    try:
        device = os.lstat(root).st_dev
    except OSError:
        return [], None
    roots, queue, listed, limit = [], collections.deque([(root, 0)]), 0, None
    while queue:
        if budget.left(1) <= 0.05:
            return roots, "time"
        if listed >= GIT_FOLDERS:
            return roots, "folders"
        folder, depth = queue.popleft()
        listed += 1
        try:
            with os.scandir(folder) as it:
                entries = list(it)
        except OSError:
            continue
        names = {e.name for e in entries}
        bare = {"HEAD", "objects", "refs"} <= names and all(
            e.is_dir(follow_symlinks=False)
            for e in entries
            if e.name in ("objects", "refs")
        )
        if ".git" in names or bare:
            if len(roots) == GIT_REPOS:
                return roots, "repos"
            if ".git" not in names:
                roots.append((folder, "bare"))  # or a .git folder itself
                continue
            dot = next(e for e in entries if e.name == ".git")
            # A .git file: a linked worktree or a submodule.
            roots.append(
                (folder, "work" if dot.is_dir(follow_symlinks=False) else "linked")
            )
            # Keep searching inside: ignored clones and submodules are repositories too.
        for entry in entries:
            if entry.name in SEARCH_SKIP or entry.name == ".git" or entry.path in skip:
                continue
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
                if entry.stat(follow_symlinks=False).st_dev != device:
                    continue
            except OSError:
                continue
            if depth >= GIT_DEPTH:
                limit = "depth"
                break
            queue.append((entry.path, depth + 1))
    return roots, limit


def git_env(repo, settings):
    """A clean environment for one repository.

    Settings go through GIT_CONFIG_COUNT rather than -c, whose key=value
    form a key containing "=" (a filter named "x=y") could subvert. The
    ceiling keeps git from using an enclosing repository when this one's
    .git is broken."""
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "LC_ALL": "C",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_PAGER": "cat",
        "GIT_ASKPASS": "/usr/bin/false",
        "SSH_ASKPASS": "/usr/bin/false",
        "GIT_CEILING_DIRECTORIES": os.path.dirname(repo.rstrip("/")) or "/",
    }
    for key in ("HOME", "USER", "TMPDIR", "DEVELOPER_DIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    env["GIT_CONFIG_COUNT"] = str(len(settings))
    for n, (key, value) in enumerate(settings):
        env[f"GIT_CONFIG_KEY_{n}"] = key
        env[f"GIT_CONFIG_VALUE_{n}"] = value
    return env


# Repository config is not trusted: a planted .git/config can name commands.
# These keep git from running any of them or reaching the network.
GIT_SAFE = (
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("protocol.allow", "never"),
    ("submodule.recurse", "false"),
    ("log.showSignature", "false"),
)


def git(repo, args, budget, overrides=()):
    env = git_env(repo, (*GIT_SAFE, *overrides))
    return run([GIT, "-C", repo, *args], budget.left(GIT_SECONDS), env)


def repo_config(repo, budget):
    """Remotes and content filters from the repository's effective config.

    Returns None when git cannot read it, else (has_remote, mirror,
    filter_overrides). A fetch mirror's branches are copies of its remote's,
    so counting them as unpushed would be wrong. Content filters (clean,
    smudge, process) are turned off because git status would otherwise run
    them for files whose timestamps changed."""
    done = git(repo, ["config", "-z", "--get-regexp", r"^(remote|filter)\."], budget)
    if done is None or done[0] not in (0, 1):  # 1: no such settings
        return None
    remote = mirror = False
    filters = set()
    for entry in done[1].decode("utf8", "replace").split("\0"):
        key, _, value = entry.partition("\n")
        section, _, rest = key.partition(".")
        name, _, field = rest.rpartition(".")
        if not name:
            continue
        if section == "filter":
            filters.add(name)
        elif field == "url":
            remote = True
        elif field == "fetch":
            # remote.X.mirror alone may be a push mirror; the refspec tells.
            target = value.rpartition(":")[2]
            mirror |= target == "refs/*" or target.startswith("refs/heads/")
    overrides = []
    for name in sorted(filters):
        overrides += [
            (f"filter.{name}.{key}", "") for key in ("clean", "smudge", "process")
        ]
        overrides.append((f"filter.{name}.required", "false"))
    return remote, mirror, overrides


def inside(path, root):
    return path == root or path.startswith(root.rstrip("/") + "/")


def layout(repo, kind, budget, locked):
    """Where git finds this repository's history and work tree, as key paths.

    Returns (git_dir, common_dir, problem). problem is set when git would read
    another folder than the one found (core.worktree, a broken .git) or a
    consent-protected folder the owner has not allowed."""
    args = ["rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir"]
    done = git(repo, args + ([] if kind == "bare" else ["--show-toplevel"]), budget)
    if done is None:
        return None, None, "Git did not answer in time"
    lines = os.fsdecode(done[1]).splitlines()
    if done[0] or len(lines) != (2 if kind == "bare" else 3):
        return None, None, "Not a readable repository"
    git_dir, common, *top = (space.from_disk(line) for line in lines)
    here = space.from_disk(repo)
    if (top[0] if top else git_dir) != here:
        return git_dir, common, "Its git folder points elsewhere"
    if locked_label(git_dir, locked) or locked_label(common, locked):
        return git_dir, common, "Its history is in a protected folder"
    alternates = Path(space.to_disk(common)) / "objects/info/alternates"
    with contextlib.suppress(OSError):
        for line in alternates.read_text("utf8", "replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                target = os.path.normpath(alternates.parent.parent / line)
                if locked_label(space.from_disk(target), locked):
                    return git_dir, common, "Its history is in a protected folder"
    return git_dir, common, None


def repo_state(repo, kind, item, budget, locked):
    """What deleting the repository at repo (an on-disk path) inside item loses."""
    state = {
        "path": display(space.from_disk(repo)),
        "bare": kind == "bare",
        "remote": None,
        "mirror": False,
        "history": None,
        "unpushed": None,
        "stashes": None,
        "changes": None,
        "error": None,
    }

    def output(args, overrides=()):
        done = git(repo, args, budget, overrides)
        return None if done is None or done[0] else done[1]

    def number(args):
        out = output(args)
        with contextlib.suppress(TypeError, ValueError):
            return int(out.strip() or b"0")
        return None

    _, common, problem = layout(repo, kind, budget, locked)
    if problem:
        state["error"] = problem
        return state
    config = repo_config(repo, budget)
    if config is None:
        state["error"] = "Not a readable repository"
        return state
    state["remote"], state["mirror"], overrides = config
    # A linked worktree's commits and stashes live in its main repository.
    keeps_history = inside(common, item)
    if not keeps_history:
        state["history"] = display(common)
    pending = []
    if keeps_history and not state["mirror"]:
        # HEAD too: commits on a detached HEAD (mid-rebase, bisect) are on no branch.
        unpushed = ["rev-list", "--count", "--ignore-missing", "--branches", "HEAD"]
        state["unpushed"] = number([*unpushed, "--not", "--remotes"])
        pending.append("unpushed")
    if keeps_history:
        state["stashes"] = number(
            ["rev-list", "--count", "--walk-reflogs", "--ignore-missing", "refs/stash"]
        )
        pending.append("stashes")
    if kind != "bare":
        if locked_inside([space.from_disk(repo)], locked):
            # Status would read the protected folder inside the work tree.
            state["error"] = (
                "Uncommitted changes not checked: it holds a protected folder"
            )
            return state
        status = [
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--ignore-submodules=all",
        ]
        out = output(status, overrides)
        if out is not None:
            state["changes"] = sum(1 for entry in out.split(b"\0") if entry)
        pending.append("changes")
    if any(state[key] is None for key in pending):
        state["error"] = "Some git checks did not finish"
    return state


def git_check(path, skip, budget, locked=None):
    locked = locked_folders() if locked is None else locked
    roots, limit = find_repos(path, skip, budget)
    repos = []
    for repo, kind in roots:
        if budget.left(1) <= 0.05:
            repos.append(
                {"path": display(space.from_disk(repo)), "error": "Time limit reached"}
            )
            continue
        repos.append(repo_state(repo, kind, path, budget, locked))
    return {"checked": True, "repos": repos, "limit": limit}


# ---------- open files ----------


def open_files(paths, budget):
    """Processes of this user holding files open inside each path: path -> result."""
    procs = proc_files() if LINUX and not linux_lsof() else lsof_files(budget)
    if procs is None:
        unknown = {"checked": False, "reason": "lsof did not answer"}
        if LINUX and not linux_lsof():
            unknown = {"checked": False, "reason": "Processes could not be read"}
        return dict.fromkeys(paths, unknown)
    return held_by(procs, paths)


def linux_lsof():
    import linux

    return linux.lsof()


def proc_files():
    """Linux without lsof: this user's processes and the paths they hold, from
    /proc, in the shape lsof_files returns. None when /proc cannot be read."""
    import linux

    found = linux.open_paths()
    if found is None:
        return None
    for proc in found.values():
        proc["names"] = {
            space.from_disk(unicodedata.normalize("NFC", n)) for n in proc["names"]
        }
    return found


def lsof_files(budget):
    """{pid: {"name", "ppid", "names"}} from one lsof call, or None."""
    # In the C locale (the LaunchAgent's) lsof prints non-ASCII names as \xNN
    # escapes, which would never match; a UTF-8 locale prints them as they are.
    done = run(
        [linux_lsof() if LINUX else LSOF, "-n", "-P", "-w", "-F", "pcRn"]
        + ["-u", str(os.getuid())],
        budget.left(LSOF_SECONDS),
        dict(os.environ, LC_ALL="en_US.UTF-8"),
    )
    if done is None or done[0] not in (0, 1) or not done[1]:
        return None
    procs, current = {}, None
    for line in done[1].decode("utf8", "surrogateescape").split("\n"):
        tag, value = line[:1], line[1:]
        if tag == "p":
            current = None
            if value.isdigit():
                current = procs.setdefault(
                    int(value), {"name": "", "ppid": 0, "names": set()}
                )
        elif current is None:
            continue
        elif tag == "c":
            current["name"] = value
        elif tag == "R":
            current["ppid"] = int(value) if value.isdigit() else 0
        elif tag == "n" and value.startswith("/"):
            # Count a name both as printed and with \xNN escapes decoded, in NFC.
            raw = value.encode("utf8", "surrogateescape")
            for form in {raw, LSOF_ESCAPE.sub(lambda m: bytes([int(m[1], 16)]), raw)}:
                name = unicodedata.normalize(
                    "NFC", form.decode("utf8", "surrogateescape")
                )
                current["names"].add(space.from_disk(name))
    return procs


def held_by(procs, paths):
    # Diskline's own process and its helpers (this check included) do not count.
    ours = {os.getpid()}
    grew = True
    while grew:
        grew = False
        for pid, proc in procs.items():
            if pid not in ours and proc["ppid"] in ours:
                ours.add(pid)
                grew = True
    result = {}
    for path in paths:
        path_key = path
        path = unicodedata.normalize("NFC", path)
        prefix = path.rstrip("/") + "/"
        found = []
        for pid, proc in procs.items():
            if pid in ours:
                continue
            count = sum(1 for n in proc["names"] if n == path or n.startswith(prefix))
            if count:
                found.append({"name": proc["name"], "pid": pid, "files": count})
        found.sort(key=lambda p: (-p["files"], p["name"], p["pid"]))
        result[path_key] = {
            "checked": True,
            "processes": found[:PROCESS_LIST],
            "total": len(found),
        }
    return result


# ---------- putting it together ----------


def sentences(explained):
    """Plain-language (warnings, notes): warnings are what deleting may lose or
    not free; notes say what was not checked or only partly checked."""
    warn, note = [], []
    size_info = explained["size"]
    if size_info.get("checked"):
        if size_info["snapshots"] >= NOTE_BYTES:
            warn.append(
                f"{amount(size_info['snapshots'])} stays in local snapshots until they expire"
            )
        if size_info["linked"] >= NOTE_BYTES:
            warn.append(
                f"{amount(size_info['linked'])} has hard links elsewhere and stays"
            )
        if size_info["cloned"] >= NOTE_BYTES:
            warn.append(f"{amount(size_info['cloned'])} has clones elsewhere and stays")
        if size_info["partial"]:
            why = {"entries": "entry limit", "time": "time limit"}.get(
                size_info["partial"], "limit"
            )
            note.append(f"Size counted for part of it only ({why})")
        if size_info["basis"] == "allocated":
            note.append("This volume does not report shared space")
        if size_info["protected"]:
            note.append(
                f"{plural(size_info['protected'], 'protected folder')} inside not read"
                " (not allowed yet)"
            )
        if size_info["unreadable"]:
            note.append(
                f"{plural(size_info['unreadable'], 'item')} inside could not be read"
            )
        if size_info["skipped"]:
            note.append(
                f"{plural(size_info['skipped'], 'other volume')} inside not counted"
            )
    elif size_info.get("reason"):
        note.append(f"Size not checked: {size_info['reason']}")
    git_info = explained["git"]
    if git_info.get("checked"):
        for repo in git_info["repos"]:
            parts = []
            if repo.get("unpushed"):
                commits = plural(repo["unpushed"], "commit")
                parts.append(
                    f"{commits} not on any remote"
                    if repo.get("remote")
                    else f"{commits} and no remote"
                )
            if repo.get("stashes"):
                parts.append(plural(repo["stashes"], "stash", "stashes"))
            if repo.get("changes"):
                parts.append(plural(repo["changes"], "uncommitted change"))
            if parts:
                warn.append(f"Git {repo['path']}: " + ", ".join(parts))
            if repo.get("error"):
                note.append(f"Git {repo['path']} not fully checked: {repo['error']}")
        limit = git_info.get("limit")
        if limit:
            note.append(
                "Git not checked deeper: "
                + {
                    "depth": f"searched {GIT_DEPTH} folder levels",
                    "folders": f"stopped after {GIT_FOLDERS:,} folders",
                    "repos": f"checked the first {GIT_REPOS} repositories",
                    "time": "time limit reached",
                }[limit]
            )
    elif git_info.get("reason") and git_info["reason"] != size_info.get("reason"):
        note.append(f"Git not checked: {git_info['reason']}")
    opened = explained["open_files"]
    if opened.get("checked") and opened["processes"]:
        procs = opened["processes"]
        names = [f"{p['name']} ({plural(p['files'], 'file')})" for p in procs[:3]]
        total = opened.get("total", len(procs))
        more = f" and {total - 3} more" if total > 3 else ""
        warn.append("Open in " + ", ".join(names) + more)
    elif not opened.get("checked"):
        note.append(f"Open files unknown: {opened['reason']}")
    return warn, note


def item_checks(path, kind, locked, budget, own, snapshot):
    label = locked_label(path, locked)
    if label:
        why = f"In {label}, which Diskline does not read yet"
        skipped = {"checked": False, "reason": why}
        return {"size": skipped, "git": skipped}
    skip = locked_inside([path], locked)
    result = {"size": size(path, skip, budget, own, snapshot=snapshot)}
    if kind == "d":
        result["git"] = git_check(path, skip, budget, locked)
    else:
        result["git"] = {"checked": True, "repos": [], "limit": None}
    return result


def finished(job):
    """A job's result, or None when it was cancelled, failed or is still running."""
    if job is None or not job.done() or job.cancelled() or job.exception():
        return None
    return job.result()


def explain_many(entries, budget_seconds=None):
    """entries: [(path, kind)]. Returns ({path: explanation}, summary)."""
    started = time.monotonic()
    budget = Budget(BUDGET_SECONDS if budget_seconds is None else budget_seconds)
    locked = locked_folders()
    own = own_permission()
    full = entries[:FULL_ITEMS]
    pool = concurrent.futures.ThreadPoolExecutor(WORKERS)
    try:
        opened = pool.submit(open_files, [p for p, _ in entries], budget)
        snapshot = snapshot_time() if full else 0
        jobs = {
            path: pool.submit(item_checks, path, kind, locked, budget, own, snapshot)
            for path, kind in full
        }
        waiting = [opened, *jobs.values()]
        wait = max(0, budget.left(60)) + WAIT_GRACE
        concurrent.futures.wait(waiting, timeout=wait)
    finally:
        # Jobs still queued are cancelled; running ones end with their timeouts.
        pool.shutdown(wait=False, cancel_futures=True)
    results = {path: finished(job) for path, job in jobs.items()}
    sizes = {path: r["size"] for path, r in results.items() if r}
    # Hard links or full clones whose other copies are outside one item may sit
    # in another selected item: measure those items together, so they count once.
    sharing = [
        path
        for path, info in sizes.items()
        if info.get("checked")
        and not info["partial"]
        and info["linked"] + info["cloned"]
    ]
    together = None
    if len(sharing) > 1:
        skip = locked_inside(sharing, locked)
        result = size(sharing, skip, budget, own, 60, snapshot)
        if result.get("checked") and not result["partial"]:
            together = {**result, "paths": sharing}
    late = {"checked": False, "reason": "Time limit reached"}
    rest = {
        "checked": False,
        "reason": f"Only the first {FULL_ITEMS} items are explained in full",
    }
    files = finished(opened) or {}
    out = {}
    for path, _ in entries:
        if path not in jobs:
            checks = {"size": rest, "git": rest}
        else:
            checks = results[path] or {"size": late, "git": late}
        explained = {
            **checks,
            "open_files": files.get(
                path, {"checked": False, "reason": "Time limit reached"}
            ),
        }
        explained["warnings"], explained["notes"] = sentences(explained)
        out[path] = explained
    summary = {
        "explained": len(full),
        "of": len(entries),
        "limited": len(entries) > FULL_ITEMS,
        "together": together,
        "seconds": round(time.monotonic() - started, 2),
    }
    return out, summary


def attach(items):
    """Add an explain section to each movable item of a Trash preview.

    Returns a summary whose frees estimates the space freed by moving all
    movable items and emptying the Trash: measured together when that run
    finished, so clones of each other count once; otherwise the sum per
    item. Items whose size was not checked count with their recorded size.
    The explanation only informs: if it fails, the preview goes on without it."""
    ready = [i for i in items if i["ok"]]
    if not ready:
        return None
    try:
        return explain_items(ready)
    except Exception:  # a failed explanation must not block the move
        log.exception("Explaining the Trash preview failed")
        for item in ready:
            item.pop("explain", None)
        return {"error": "The explanation did not finish", "frees": None, "note": None}


def explain_items(ready):
    found, summary = explain_many([(i["path"], i["kind"]) for i in ready])
    together = summary.pop("together")
    covered = set(together["paths"]) if together else set()
    frees = together["frees"] if together else 0
    alone, compared = 0, bool(together)
    for item in ready:
        item["explain"] = found[item["path"]]
        size_info = item["explain"]["size"]
        measured = size_info.get("checked") and not size_info["partial"]
        if item["path"] in covered:
            alone += size_info["frees"] if measured else 0
            compared &= bool(measured)
            continue
        frees += size_info["frees"] if size_info.get("checked") else item["bytes"] or 0
    summary["frees"] = frees
    notes = []
    if compared and together["frees"] - alone >= NOTE_BYTES:
        notes.append(
            "Some items are clones or hard links of each other; together they"
            f" free about {amount(together['frees'] - alone)} more than each shows alone."
        )
    if summary["limited"]:
        notes.append(f"Only the first {FULL_ITEMS} items are explained in full.")
    summary["note"] = " ".join(notes) or None
    return summary


def explain_path(raw):
    """Explanation for one file or folder anywhere on the Data volume."""
    path = space.normalize(raw)
    locked = locked_folders()
    kind = None
    if not locked_label(path, locked):
        path, kind = canonical(path)
    found, summary = explain_many([(path, kind)])
    return {
        "path": display(path),
        "kind": {"d": "dir", "f": "file"}.get(kind),
        **found[path],
        "seconds": summary["seconds"],
    }


def canonical(path):
    """The item's name on disk and its kind, refusing a symlink in any part
    of the path so the item explained is the one the path names."""
    full = Path(space.to_disk(path))
    try:
        with open_directory(full.parent.parts[1:], root="/") as parent:
            if LINUX:  # O_PATH opens a symlink itself; refuse it as macOS does
                fd = os.open(full.name or "/", os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
            else:
                fd = os.open(
                    full.name or "/", os.O_EVTONLY | os.O_NOFOLLOW, dir_fd=parent
                )
            try:
                st = os.fstat(fd)
                if LINUX and stat.S_ISLNK(st.st_mode):
                    raise OSError(errno.ELOOP, os.strerror(errno.ELOOP))
                if LINUX:
                    raw = os.fsencode(os.readlink(f"/proc/self/fd/{fd}")) + b"\0"
                else:
                    raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))
            finally:
                os.close(fd)
    except (FileNotFoundError, NotADirectoryError):
        raise ValueError("No such file or folder") from None
    except OSError as exc:
        raise ValueError(
            ERRORS.get(exc.errno) or exc.strerror or "Cannot open"
        ) from None
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise ValueError("Only regular files and folders can be explained")
    kind = "d" if stat.S_ISDIR(st.st_mode) else "f"
    return space.from_disk(os.fsdecode(raw.split(b"\0", 1)[0])), kind
