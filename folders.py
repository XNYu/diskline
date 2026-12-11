"""Folders rules: remove whole folders of regenerable data untouched for N days.

Candidates are real folders at a fixed depth under a scope's fixed roots (Xcode
DerivedData, device support, Gradle distributions, browser builds), or
node_modules and build-output folders (builds.py) the scanner recorded.
"Untouched" means the newest mtime or ctime of the folder and everything
inside it is older than the cutoff. The
walk never follows symlinks, stays on one volume and stops at an entry cap; a
folder that hits the cap counts as recently touched.

Removal follows the files rules: every path component is opened with
O_NOFOLLOW, the folder's device and inode must match the plan, and an audit row
is written before anything moves. The folder is claimed by renaming it into the
private holding folder on the same volume, checked again (identity, open files,
untouched) and only then deleted, without following symlinks. A folder that
fails the second check is put back. After an interruption a claimed folder is
put back, and one already being deleted is finished.
"""

from __future__ import annotations

import fcntl
import os
import re
import sqlite3
import stat
import subprocess
import time
import unicodedata
from collections import namedtuple

import cleanup
from storage import LINUX

clock = time.time  # previews read the time here; tests move it
DAY = 86400
MiB = 2**20
MAX_FOLDERS = 20  # folders removed per run
WALK_ENTRIES = 250_000  # entries checked per folder; more counts as touched
WALK_BUDGET = 1_000_000  # entries checked per preview or run
USED_ENTRIES = 20_000  # entries checked to see whether a Gradle version ran
MAX_DEPTH = 64
DELETE_DEPTH = 160
NODE_ROWS = 2000  # recorded node_modules folders considered per run
MAX_LINKS = 1000  # Playwright install links read; more and nothing is removed
MAX_SKIPPED = 50
LSOF = "/usr/sbin/lsof"
LSOF_TIMEOUT = 30
GIT_TIMEOUT = 20
GIT_PATHS = 100_000  # bytes of paths per git call (macOS allows 1 MiB of arguments)
DATA = "/System/Volumes/Data"
# node_modules is never touched in Library (app data, iCloud, caches), in
# Applications or Public, inside app bundles, or under any hidden folder: those
# hold the Trash, credentials, editor extensions and global packages (~/.Trash,
# ~/.ssh, ~/.vscode/extensions, ~/.nvm, ~/.config/yarn/global).
NODE_DENY_TOP = {"library", "applications", "public"}
BUNDLES = (".app", ".framework", ".bundle", ".plugin", ".appex", ".xpc", ".kext")
REASONS = {
    "large": "Too many files to check",
    "volume": "Another volume is mounted inside",
    "unreadable": "Cannot read everything inside",
    "owner": "Holds files another user owns",
    "git": "Holds a git repository",
}
# lsof escapes bytes it cannot print in the C locale (\xe9\xa1\xb9 for 项).
LSOF_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "en_US.UTF-8"}
LSOF_ESCAPE = re.compile(rb"\\x([0-9a-fA-F]{2})")
# How a node_modules folder itself is checked: every entry, all owned by this
# user, and no repository inside.
NODE_CHECK = {"owned": True, "no_git": True}
# Folders under fixed roots may hold git checkouts (SwiftPM in DerivedData),
# which their tool recreates.
ROOT_CHECK = {"owned": True}

Survey = namedtuple("Survey", "state newest size")


class Budget:
    """Entries a preview or run may still check across all folders."""

    def __init__(self, entries=WALK_BUDGET):
        self.left = entries


class _Stop(Exception):
    pass


def survey(
    fd,
    cutoff,
    budget,
    *,
    cap=WALK_ENTRIES,
    levels=None,
    skip=(),
    prune=(),
    top_ctime=True,
    owned=False,
    no_git=False,
):
    """Newest change time and allocated size of an open folder and what it holds.

    state is "old" when nothing changed since cutoff, "recent" when something
    did (the walk stops there), "large" at the entry cap or depth limit,
    "budget" when the run's budget is spent, "volume" when another volume is
    mounted inside and "unreadable" on a read error. levels limits how deep the
    walk goes. Folders named in skip count with their own times but are not
    entered, as are the folders at the relative paths (tuples) in prune.
    top_ctime=False ignores the folder's own ctime, which the claiming
    rename changes. owned=True stops with "owner" at an entry another user owns;
    no_git=True stops with "git" at any .git entry (a repository inside)."""
    top = os.fstat(fd)
    device = top.st_dev
    newest = max(top.st_mtime, top.st_ctime) if top_ctime else top.st_mtime
    if newest >= cutoff:
        return Survey("recent", newest, None)
    size = top.st_blocks * 512
    seen = 0
    uid = os.getuid()

    def walk(dfd, level, prefix):
        nonlocal newest, size, seen
        for name in os.listdir(dfd):
            seen += 1
            if seen > cap:
                raise _Stop("large")
            if budget.left <= 0:
                raise _Stop("budget")
            budget.left -= 1
            if no_git and cleanup.fold(name) == ".git":
                raise _Stop("git")
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            changed = max(st.st_mtime, st.st_ctime)
            newest = max(newest, changed)
            if changed >= cutoff:
                raise _Stop("recent")
            if owned and st.st_uid != uid:
                raise _Stop("owner")
            size += st.st_blocks * 512
            if not stat.S_ISDIR(st.st_mode) or name in skip:
                continue
            here = (*prefix, name) if prune else prefix
            if prune and here in prune:
                continue
            if st.st_dev != device:
                raise _Stop("volume")
            if levels is not None and level >= levels:
                continue
            if level >= MAX_DEPTH:
                raise _Stop("large")
            sub = os.open(name, cleanup.DIRECTORY_FLAGS, dir_fd=dfd)
            try:
                walk(sub, level + 1, here)
            finally:
                os.close(sub)

    try:
        walk(fd, 1, ())
    except _Stop as stop:
        return Survey(stop.args[0], newest, None)
    except OSError:
        return Survey("unreadable", newest, None)
    return Survey("old", newest, size)


def normal(path):
    """Compare form of a path: no Data-volume prefix, NFC (APFS keeps names as
    created, so the same folder can be NFC in one place and NFD in another)."""
    path = path[len(DATA) :] if path.startswith(DATA + "/") else path
    return unicodedata.normalize("NFC", path)


def open_files():
    """Every folder that holds a file open in a visible process other than
    Diskline itself (lsof), or None when lsof fails; callers then remove
    nothing. On Linux without lsof, this user's processes are read from /proc
    (open files, working folders, programs and mapped files); None when one of
    them cannot be read. Diskline's own process and its children are left out:
    the folder it has just claimed is open in it."""
    if LINUX:
        import linux

        program = linux.lsof()
        if program is None:
            found = linux.open_paths()
            if found is None:
                return None
            mine = ours(found)
            return held_names(
                n
                for pid, proc in found.items()
                if pid not in mine
                for n in proc["names"]
            )
        return run_lsof(program)
    return run_lsof(LSOF)


def ours(procs):
    """Diskline's own pid and its descendants among {pid: {"ppid", ...}}."""
    mine = {os.getpid()}
    grew = True
    while grew:
        grew = False
        for pid, proc in procs.items():
            if pid not in mine and proc["ppid"] in mine:
                mine.add(pid)
                grew = True
    return mine


def run_lsof(program):
    try:
        done = subprocess.run(
            [program, "-nPw", "-F", "pRn"],
            capture_output=True,
            timeout=LSOF_TIMEOUT,
            stdin=subprocess.DEVNULL,
            env=LSOF_ENV,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode or not done.stdout:
        return None
    return held_folders(done.stdout)


def held_folders(output):
    """Folders holding the files named in lsof -F pRn output, in compare form,
    leaving out Diskline's own process and its children. A name with \\xNN
    escapes counts both as printed and decoded: a literal backslash in a name
    then marks one extra folder as busy, never one fewer."""
    procs, current = {}, None
    for line in output.split(b"\n"):
        tag, value = line[:1], line[1:]
        if tag == b"p":
            current = procs.setdefault(
                int(value) if value.isdigit() else -1, {"ppid": 0, "names": []}
            )
        elif tag == b"R" and current is not None:
            current["ppid"] = int(value) if value.isdigit() else 0
        elif tag == b"n" and value.startswith(b"/"):
            if current is None:  # names before any process line: count them
                current = procs.setdefault(-1, {"ppid": 0, "names": []})
            current["names"].append(value)
    mine = ours(procs)
    held = set()
    for pid, proc in procs.items():
        if pid in mine:
            continue
        for value in proc["names"]:
            forms = {value, LSOF_ESCAPE.sub(lambda m: bytes([int(m[1], 16)]), value)}
            for raw in forms:
                path = normal(raw.decode(errors="surrogateescape"))
                while path not in held and len(path) > 1:
                    held.add(path)
                    path = path.rsplit("/", 1)[0] or "/"
    return held


def held_names(names):
    """Folders holding the given absolute paths, in compare form."""
    held = set()
    for name in names:
        path = normal(name)
        while path not in held and len(path) > 1:
            held.add(path)
            path = path.rsplit("/", 1)[0] or "/"
    return held


def full_path(parts):
    return normal(str(cleanup.HOME.joinpath(*parts)))


def held_path(fd):
    if LINUX:
        return normal(os.readlink(f"/proc/self/fd/{fd}"))
    raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))
    return normal(os.fsdecode(raw.split(b"\0", 1)[0]))


def display(parts):
    return "~/" + "/".join(parts)


def spec_of(rule):
    return cleanup.SCOPES[rule["scope"]]


def subfolders(rfd, depth):
    """(path inside the root, lstat) of real folders at depth below an open root.
    Hidden names are skipped."""
    found = []

    def walk(fd, prefix, level):
        for name in sorted(os.listdir(fd)):
            if name.startswith("."):
                continue
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode):
                continue
            if level == depth:
                found.append(((*prefix, name), st))
                continue
            sub = os.open(name, cleanup.DIRECTORY_FLAGS, dir_fd=fd)
            try:
                walk(sub, (*prefix, name), level + 1)
            finally:
                os.close(sub)

    walk(rfd, (), 1)
    return found


def version_key(spec, match, name):
    value = match.groupdict().get("version")
    if value is None and spec.get("version"):
        found = re.search(spec["version"], name)
        value = found.group(1) if found else None
    return tuple(int(n) for n in re.findall(r"\d+", value)) if value else ()


def skip(result, parts, reason):
    if len(result["skipped"]) < MAX_SKIPPED:
        result["skipped"].append({"path": display(parts), "reason": reason})


def tally(result, check, parts):
    if check.state == "recent":
        result["recent"] += 1
    elif check.state == "budget":
        result["limited"] = True
    else:
        skip(result, parts, REASONS[check.state])


def survey_at(parts, sig, cutoff, budget, **options):
    """Survey a folder by path, or None when it is no longer the planned folder."""
    with cleanup.open_directory(parts) as fd:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != sig:
            return None
        return survey(fd, cutoff, budget, **options)


def under_roots(spec, now, cutoff, budget, result):
    pattern = re.compile(spec.get("match", r"[^.].*"))
    depth = spec.get("depth", 1)
    listed = []
    for root in spec["roots"]:
        base = tuple(root.split("/"))
        try:
            with cleanup.open_directory(base) as rfd:
                result["scope_exists"] = True
                device = os.fstat(rfd).st_dev
                for inside, st in subfolders(rfd, depth):
                    match = pattern.fullmatch(inside[-1])
                    if match and st.st_uid == os.getuid() and st.st_dev == device:
                        listed.append((base + inside, st, match))
        except FileNotFoundError:
            continue
        except OSError:
            result["scope_exists"] = True
            result["unreadable"] += 1
    listed.sort(key=lambda item: item[1].st_mtime)
    found, groups = [], {}
    for parts, st, match in listed:
        group = groups.setdefault((parts[:-1], match.groupdict().get("group")), [])
        entry = {
            "parts": parts,
            "sig": (st.st_dev, st.st_ino),
            "version": version_key(spec, match, parts[-1]),
            "match": match,
            "touched": float("inf"),
        }
        group.append(entry)
        if budget.left <= 0 or len(found) >= 2 * MAX_FOLDERS:
            result["limited"] = True
            continue
        try:
            check = survey_at(parts, entry["sig"], cutoff, budget, **ROOT_CHECK)
        except OSError:
            result["unreadable"] += 1
            continue
        if check is None:
            continue
        if check.state != "old":
            tally(result, check, parts)
            continue
        entry |= {"touched": check.newest, "bytes": check.size}
        found.append(entry)
    if spec.get("keep_newest"):
        for members in groups.values():
            # Every folder at the highest version stays (one per device model
            # for device support); without versions, the last touched one.
            top = max(e["version"] for e in members)
            newest = (
                [e for e in members if e["version"] == top]
                if top
                else [max(members, key=lambda e: e["touched"])]
            )
            for entry in newest:
                if entry in found:
                    found.remove(entry)
                    skip(result, entry["parts"], "Newest version, kept")
    users = playwright_users(spec)
    kept = []
    for entry in found:
        if users is None:
            why = "Cannot read which Playwright installs use it"
        elif entry["parts"][-1] in users:
            why = "A Playwright install still uses it"
        else:
            why = in_use(spec, entry, now, cutoff, budget)
        if why:
            skip(result, entry["parts"], why)
            continue
        entry["reason"] = f"Untouched for {int((now - entry['touched']) // DAY)} days"
        kept.append(entry)
    return kept


def locked(parts, allowed):
    """True for home-relative parts inside a consent-protected folder the owner
    has not allowed; reading there could raise a macOS prompt."""
    import space

    folded = [cleanup.fold(p) for p in parts]
    for key, (_, rel) in space.PROTECTED.items():
        guarded = [cleanup.fold(p) for p in rel.split("/")]
        if folded[: len(guarded)] == guarded and key not in allowed:
            return True
    return False


def quiet(path, allowed):
    """Whether an absolute path can be read without a consent prompt: in home
    outside locked folders, or outside /Users and /Volumes altogether."""
    home = str(cleanup.HOME)
    if path.startswith(home + "/"):
        return not locked(path[len(home) + 1 :].split("/"), allowed)
    return not path.startswith(("/Users/", "/Volumes/", DATA + "/"))


def playwright_users(spec):
    """Build folders installed Playwright packages still list, read as
    Playwright's own cleanup reads them: <root>/.links holds one file per
    package with the package's path, and its browsers.json names the builds
    (folder: browser name with _ for -, a dash, the revision; every platform
    override counts). A link whose package is gone is stale. None when a link
    cannot be read, so nothing is removed. Other scopes get an empty set."""
    if spec.get("registry") != "playwright":
        return set()
    import json

    import space

    texts = []
    try:
        with cleanup.open_directory(spec["roots"][0].split("/")) as rfd:
            try:
                lfd = os.open(".links", cleanup.DIRECTORY_FLAGS, dir_fd=rfd)
            except FileNotFoundError:
                return set()
            try:
                names = os.listdir(lfd)
                if len(names) > MAX_LINKS:
                    return None
                for name in names:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=lfd)
                    with os.fdopen(fd, "rb") as handle:
                        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                            return None
                        texts.append(handle.read(4097))
            finally:
                os.close(lfd)
    except FileNotFoundError:
        return set()
    except OSError:
        return None
    allowed = space.allowed()
    users = set()
    for text in texts:
        package = os.path.normpath(text.decode("utf8", "replace").strip())
        if len(text) > 4096 or not package.startswith("/"):
            return None
        if not quiet(package, allowed):
            return None
        try:
            fd = os.open(
                os.path.join(package, "browsers.json"),
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            )
            with os.fdopen(fd, "rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    return None  # a FIFO or device would block the read
                data = json.loads(handle.read(MiB))
        except (FileNotFoundError, NotADirectoryError):
            continue  # the package is gone; Playwright drops such a link itself
        except (OSError, ValueError):
            return None
        browsers = data.get("browsers") if isinstance(data, dict) else None
        if not isinstance(browsers, list):
            return None
        for browser in browsers:
            if not isinstance(browser, dict) or not isinstance(
                browser.get("name"), str
            ):
                return None
            overrides = browser.get("revisionOverrides") or {}
            if not isinstance(overrides, dict):
                return None
            folder = browser["name"].replace("-", "_")
            for revision in (browser.get("revision"), *overrides.values()):
                if isinstance(revision, str) and revision:
                    users.add(f"{folder}-{revision}")
    return users


def in_use(spec, entry, now, cutoff, budget):
    """Why a folder is still in use by the tool that owns it: a Gradle
    distribution counts as used while that version writes to its caches."""
    if not spec.get("used_by"):
        return None
    version = entry["match"].groupdict().get("version")
    days = round((now - cutoff) / DAY)
    for template in spec["used_by"]:
        rel = template.format(version=version)
        try:
            with cleanup.open_directory(rel.split("/")) as fd:
                check = survey(fd, cutoff, budget, cap=USED_ENTRIES, levels=2)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            return f"Cannot tell whether version {version} still runs"
        if check.state == "recent":
            return f"Version {version} ran in the last {days} days"
        if check.state != "old":
            return f"Cannot tell whether version {version} still runs"
    return None


def node_excluded(parts, allowed):
    """True for node_modules in places Diskline never cleans (see NODE_DENY_TOP)."""
    folded = [cleanup.fold(p) for p in parts]
    if folded[0] in NODE_DENY_TOP or any(p.startswith(".") for p in parts):
        return True
    if any(p.endswith(BUNDLES) for p in folded):
        return True
    if locked(parts, allowed):
        return True
    for own in (cleanup.PROJECT, cleanup.STATE):
        mine = cleanup.inside_home(own)
        if mine and folded[: len(mine)] == [cleanup.fold(p) for p in mine]:
            return True
    return False


def recorded_node_modules():
    """Outermost node_modules folders the scanner recorded in eligible places:
    (parts relative to home, recorded bytes), largest first."""
    import space

    home = space.home_key()
    allowed = space.allowed()
    with cleanup.db() as conn:
        rows = conn.execute(
            """SELECT path,bytes FROM node WHERE kind='d' AND substr(path,1,?)=?
               AND path LIKE '%/node_modules' ORDER BY bytes DESC LIMIT ?""",
            (len(home) + 1, home + "/", NODE_ROWS),
        ).fetchall()
    found = []
    for path, size in rows:
        parts = tuple(path[len(home) + 1 :].split("/"))
        if parts[-1] != "node_modules" or "node_modules" in parts[:-1]:
            continue
        if not node_excluded(parts, allowed):
            found.append((parts, size or 0))
    return found


def project_root(parent):
    """(project, in a repository): the nearest folder from parent up to (not
    including) home that holds a .git entry, so a monorepo counts as one
    project; else parent itself."""
    for depth in range(len(parent), 0, -1):
        try:
            os.lstat(cleanup.HOME.joinpath(*parent[:depth], ".git"))
        except FileNotFoundError:
            continue
        except OSError:
            return parent[:depth], True
        return parent[:depth], True
    return parent, False


def project_survey(project, cutoff, budget, prune=()):
    """A project's survey: node_modules and the outputs at the relative
    paths in prune are left to their own surveys."""
    with cleanup.open_directory(project) as fd:
        return survey(fd, cutoff, budget, skip=("node_modules",), prune=frozenset(prune))


def node_modules(now, cutoff, budget, result):
    found, projects = [], {}
    rows = recorded_node_modules()
    result["scope_exists"] = bool(rows)
    for parts, size in rows:
        if budget.left <= 0 or len(found) >= 2 * MAX_FOLDERS:
            result["limited"] = True
            break
        try:
            with cleanup.open_directory(parts[:-1]) as parent:
                manifest = os.stat("package.json", dir_fd=parent, follow_symlinks=False)
                st = os.stat("node_modules", dir_fd=parent, follow_symlinks=False)
                if (
                    not stat.S_ISREG(manifest.st_mode)
                    or not stat.S_ISDIR(st.st_mode)
                    or st.st_uid != os.getuid()
                    or st.st_dev != os.fstat(parent).st_dev
                ):
                    continue
            project, repo = project_root(parts[:-1])
            if project not in projects:
                projects[project] = project_survey(project, cutoff, budget)
            idle = projects[project]
            if idle.state != "old":
                tally(result, idle, parts)
                continue
            # Everything inside counts too: edits under a package's dist, and a
            # dependency cloned in place with its own commits (a .git entry).
            own = survey_at(parts, (st.st_dev, st.st_ino), cutoff, budget, **NODE_CHECK)
        except FileNotFoundError:
            continue
        except OSError:
            result["unreadable"] += 1
            continue
        if own is None:
            continue
        if own.state != "old":
            tally(result, own, parts)
            continue
        touched = max(own.newest, idle.newest)
        found.append(
            {
                "parts": parts,
                "sig": (st.st_dev, st.st_ino),
                "bytes": size,
                "touched": touched,
                "project": project,
                "repo": repo,
                "reason": f"Project untouched for {int((now - touched) // DAY)} days",
            }
        )
    return found


def tracked(entry):
    """True when git tracks files inside the folder, None when unknown.

    The repository's config is not trusted (a planted core.fsmonitor would run
    when git reads the index), so git runs with explain's clean environment and
    overrides. Its ceiling is the project's parent: a broken .git in the
    project cannot make git use an enclosing repository such as ~/.git."""
    import explain

    project = str(cleanup.HOME.joinpath(*entry["project"]))
    inside = "/".join(entry["parts"][len(entry["project"]) :])
    _, _, problem = explain.layout(
        project, "work", explain.Budget(GIT_TIMEOUT), explain.locked_folders()
    )
    if problem:
        return None
    done = explain.run(
        [explain.GIT, "--literal-pathspecs", "-C", project, "ls-files", "-z", "--", inside],
        GIT_TIMEOUT,
        explain.git_env(project, explain.GIT_SAFE),
    )
    if done is None or done[0]:
        return None
    return bool(done[1])


def unignored(entry):
    """True when the folder holds files git neither tracks nor ignores (work a
    person may have made there), None when unknown. Run as tracked() runs git."""
    import explain

    project = str(cleanup.HOME.joinpath(*entry["project"]))
    inside = "/".join(entry["parts"][len(entry["project"]) :])
    done = explain.run(
        [
            explain.GIT,
            "--literal-pathspecs",
            "-C",
            project,
            "ls-files",
            "-z",
            "--others",
            "--exclude-standard",
            "--directory",
            "--no-empty-directory",
            "--",
            inside,
        ],
        GIT_TIMEOUT,
        explain.git_env(project, explain.GIT_SAFE),
    )
    if done is None or done[0]:
        return None
    return bool(done[1])


def git_kept(entry):
    """Why git keeps a folder in a repository: tracked, or git cannot tell; a
    review-tier build output must also be ignored. None when it may go."""
    if not entry.get("repo"):
        return None
    known = tracked(entry)
    if known is None or known:
        return "Tracked by git" if known else "Cannot check git"
    if entry.get("tier") == "review":
        loose = unignored(entry)
        if loose is None or loose:
            return "Not ignored by git" if loose else "Cannot check git"
    return None


def git_listed(project, options, paths):
    """What git ls-files -z with these options lists under the paths
    (relative to the home-relative project), run as tracked() runs git, with
    the paths in batches of at most GIT_PATHS bytes: folded paths without a
    trailing slash, or None when git fails."""
    import explain

    where = str(cleanup.HOME.joinpath(*project))
    env = explain.git_env(where, explain.GIT_SAFE)
    batches, size = [[]], 0
    for path in paths:
        size += len(os.fsencode(path)) + 1
        if batches[-1] and size > GIT_PATHS:
            batches.append([])
            size = len(os.fsencode(path)) + 1
        batches[-1].append(path)
    listed = []
    for batch in batches:
        done = explain.run(
            [explain.GIT, "--literal-pathspecs", "-C", where, "ls-files", "-z", *options]
            + ["--", *batch],
            GIT_TIMEOUT,
            env,
        )
        if done is None or done[0]:
            return None
        for raw in done[1].split(b"\0"):
            if raw:
                listed.append(cleanup.fold(os.fsdecode(raw)).rstrip("/"))
    return listed


def git_kept_all(project, entries):
    """git_kept of several folders in the repository at project, asking git
    once per question for all of them (one layout check, one tracked listing,
    one listing of loose files for the review tier) instead of once per
    folder. Each listed path is mapped back to the folders it is in, or that
    are in it; when one matches none (git spelled it differently), every
    folder is asked on its own. Returns the reasons in the order of entries."""
    import explain

    _, _, problem = explain.layout(
        str(cleanup.HOME.joinpath(*project)),
        "work",
        explain.Budget(GIT_TIMEOUT),
        explain.locked_folders(),
    )
    if problem:
        return ["Cannot check git"] * len(entries)
    rel = ["/".join(entry["parts"][len(project) :]) for entry in entries]
    exact, around = {}, {}
    for i, path in enumerate(rel):
        bits = cleanup.fold(path).split("/")
        exact.setdefault("/".join(bits), set()).add(i)
        for depth in range(1, len(bits)):
            around.setdefault("/".join(bits[:depth]), set()).add(i)

    def owners(path):
        bits = path.split("/")
        found = set(around.get(path, ()))
        for depth in range(1, len(bits) + 1):
            found |= exact.get("/".join(bits[:depth]), set())
        return found

    reasons = [None] * len(entries)
    asks = (
        ((), range(len(entries)), "Tracked by git"),
        (
            ("--others", "--exclude-standard", "--directory", "--no-empty-directory"),
            None,
            "Not ignored by git",
        ),
    )
    for options, among, why in asks:
        if among is None:
            among = [
                i for i, e in enumerate(entries) if e.get("tier") == "review" and not reasons[i]
            ]
        if not among:
            continue
        listed = git_listed(project, options, [rel[i] for i in among])
        if listed is None:
            for i in among:
                reasons[i] = "Cannot check git"
            continue
        wanted = set(among)
        for path in listed:
            hit = owners(path) & wanted
            if not hit:
                return [git_kept(entry) for entry in entries]
            for i in hit:
                reasons[i] = why
    return reasons


def plan(rule, now, opened, others=False):
    """Folders the rule would remove now, oldest first, within the per-run caps.
    opened is the open_files() set; None skips the open-files filter (preview).
    For build outputs, others=True also lists under "others" the folders of
    the other tier that pass the same checks (they are never removed), with
    their keep lines and limit in "others_report", apart from the rule's."""
    spec = spec_of(rule)
    cutoff = now - rule["days"] * DAY
    budget = Budget()
    result = {
        "folders": [],
        "skipped": [],
        "bytes": 0,
        "recent": 0,
        "limited": False,
        "unreadable": 0,
        "scope_exists": False,
    }
    shown, aside = [], None
    if spec.get("finder") == "node_modules":
        found = node_modules(now, cutoff, budget, result)
    elif spec.get("finder") == "build_outputs":
        import builds

        if others:
            aside = {"skipped": [], "recent": 0, "limited": False, "unreadable": 0}
        found, shown = builds.find(spec["tiers"], now, cutoff, budget, result, aside)
    else:
        found = under_roots(spec, now, cutoff, budget, result)
    found.sort(key=lambda entry: entry["touched"])
    cap = rule["cap_mib"] * MiB
    # Claiming renames into the holding folder, which only works on its volume.
    with cleanup.holding_directory() as holding:
        device = os.fstat(holding).st_dev
    for entry in found:
        if entry["sig"][0] != device:
            skip(result, entry["parts"], "Folder is on another volume")
            continue
        if opened is not None and full_path(entry["parts"]) in opened:
            skip(result, entry["parts"], "Files open inside")
            continue
        if (
            len(result["folders"]) >= MAX_FOLDERS
            or result["bytes"] + entry["bytes"] > cap
        ):
            result["limited"] = True
            continue
        # Build outputs come with git's verdict (builds.git_checked).
        why = entry["git"] if "git" in entry else git_kept(entry)
        if why:
            skip(result, entry["parts"], why)
            continue
        result["bytes"] += entry["bytes"]
        result["folders"].append(entry)
    if aside is not None:
        result["others"], result["others_report"] = [], aside
        for entry in sorted(shown, key=lambda entry: entry["touched"]):
            if entry["sig"][0] != device:
                skip(aside, entry["parts"], "Folder is on another volume")
            elif opened is not None and full_path(entry["parts"]) in opened:
                skip(aside, entry["parts"], "Files open inside")
            elif len(result["others"]) >= MAX_FOLDERS:
                aside["limited"] = True
            else:
                result["others"].append(entry)
    return result


def preview(rule, now=None):
    now = clock() if now is None else now
    opened = open_files()
    spec = spec_of(rule)
    outputs = spec.get("finder") == "build_outputs"
    result = plan(rule, now, opened, others=outputs)
    folders = [shown_entry(f) for f in result.pop("folders")]
    extra = {}
    if outputs:
        import builds

        others = [shown_entry(f) for f in result.pop("others")]
        aside = result.pop("others_report")
        extra = builds.summary(folders, others, spec["tiers"]) | {
            "not_included": others,
            "not_included_skipped": aside["skipped"],
            "not_included_limited": aside["limited"],
        }
    return result | extra | {
        "kind": "folders",
        "root": cleanup.label(rule),
        "roots": [cleanup.shown(r) for r in spec["roots"]],
        "folders": folders,
        "files": [],
        "repository": False,
        "open_files_checked": opened is not None,
        "max_folders": MAX_FOLDERS,
        "note": spec.get("note", ""),
    }


def shown_entry(entry):
    """A planned folder as previews show it; build outputs add their project
    (the folder with the marker), types, tier and output name."""
    shown = {
        "path": display(entry["parts"]),
        "bytes": entry["bytes"],
        "touched": int(entry["touched"]),
        "reason": entry["reason"],
    }
    if "tier" in entry:
        shown |= {
            "project": display(entry["marker"]),
            "types": entry["types"],
            "tier": entry["tier"],
            "artifact": entry["artifact"],
        }
    return shown


def still_on(rule):
    try:
        current = cleanup.get_rule(rule["id"])
    except ValueError:
        return False
    return bool(current["enabled"]) and current["version"] == rule["version"]


def run(rule, now, beat=None):
    """One run of an enabled folders rule, outside the cleanup lock. The rule is
    read again before each folder, so pausing or editing it stops the run."""
    where = cleanup.label(rule)
    opened = open_files()
    if opened is None:
        cleanup.audit(now, rule["id"], where, 0, "skipped", "Cannot check open files")
        return
    result = plan(rule, now, opened)
    # A project is checked once, before its first folder goes: removing that
    # folder changes the project folder's own times.
    projects = {}
    for entry in result["folders"]:
        if not still_on(rule):
            break
        apply(rule, entry, now, beat, projects)
        if beat:
            beat()
    if not result["folders"]:
        reason = (
            "Folder unreadable"
            if result["unreadable"]
            else f"Kept {len(result['skipped'])} · {result['skipped'][0]['reason']}"
            if result["skipped"]
            else f"No folders untouched for {rule['days']} days"
            if result["scope_exists"]
            else "Folder does not exist"
        )
        cleanup.audit(now, rule["id"], where, 0, "checked", reason)


def project_idle(entry, cutoff, projects=None):
    """Whether the planned folder's project is still untouched. Build outputs
    reuse the answer for the project's later folders in the same run."""
    reuse = projects is not None and "prune" in entry
    if reuse and entry["project"] in projects:
        return projects[entry["project"]]
    idle = (
        project_survey(entry["project"], cutoff, Budget(), entry.get("prune", ())).state
        == "old"
    )
    if reuse:
        projects[entry["project"]] = idle
    return idle


def apply(rule, entry, now, beat=None, projects=None):
    """Claim, check again and delete one planned folder. Returns the outcome."""
    parts, name = entry["parts"], entry["parts"][-1]
    cutoff = now - rule["days"] * DAY
    with cleanup.db() as conn:
        audit_id = conn.execute(
            "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,?)",
            (now, rule["id"], display(parts), entry["bytes"], "pending", ""),
        ).lastrowid
    ticket = str(audit_id)
    try:
        with (
            cleanup.open_directory(parts[:-1]) as parent,
            cleanup.holding_directory() as holding,
        ):
            st = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if (
                not stat.S_ISDIR(st.st_mode)
                or (st.st_dev, st.st_ino) != entry["sig"]
                or st.st_uid != os.getuid()
            ):
                outcome, reason = "skipped", "Folder changed"
            elif os.fstat(holding).st_dev != st.st_dev:
                outcome, reason = "skipped", "Folder is on another volume"
            elif entry.get("project") is not None and not project_idle(
                entry, cutoff, projects
            ):
                outcome, reason = "skipped", "Project changed"
            else:
                # The rename is the claim: after it, nothing can open the folder by
                # its old path, and a folder swapped in meanwhile is not the one moved.
                cleanup.rename_exclusive(parent, name, holding, ticket)
                outcome, reason = settle(entry, holding, ticket, cutoff, audit_id, beat)
    except OSError as exc:
        outcome, reason = "skipped", exc.strerror or "Cannot open the folder"
    with cleanup.db() as conn:
        conn.execute(
            "UPDATE audit SET status=?,reason=? WHERE id=?", (outcome, reason, audit_id)
        )
    return outcome


def settle(entry, holding, ticket, cutoff, audit_id, beat):
    """Check a claimed folder again, then delete it; put it back when a check fails."""
    try:
        fd = os.open(ticket, cleanup.DIRECTORY_FLAGS, dir_fd=holding)
    except OSError:
        return put_back(holding, ticket, entry["parts"], "Folder changed")
    try:
        why = recheck(fd, entry, cutoff)
    except OSError:
        why = "Cannot check the folder"
    if not why:
        try:
            # Recorded first: after an interruption, a "deleting" folder is
            # finished rather than put back half-deleted.
            with cleanup.db() as conn:
                conn.execute(
                    "UPDATE audit SET status='deleting' WHERE id=?", (audit_id,)
                )
        except sqlite3.Error:
            why = "Could not record the removal"
    if why:
        os.close(fd)
        return put_back(holding, ticket, entry["parts"], why)
    try:
        left = delete_contents(fd, beat)
    except OSError:
        left = 1
    finally:
        os.close(fd)
    return finish(holding, ticket, left)


def recheck(fd, entry, cutoff):
    st = os.fstat(fd)
    if (st.st_dev, st.st_ino) != entry["sig"]:
        return "Folder changed"
    opened = open_files()
    if opened is None:
        return "Cannot check open files"
    if held_path(fd) in opened or full_path(entry["parts"]) in opened:
        return "Files open inside"
    node = entry.get("project") is not None
    check = survey(
        fd, cutoff, Budget(), top_ctime=False, **(NODE_CHECK if node else ROOT_CHECK)
    )
    if check.state == "old":
        return None
    return REASONS.get(check.state, "Folder changed")


def put_back(holding, ticket, parts, why):
    try:
        with cleanup.open_directory(parts[:-1]) as parent:
            cleanup.rename_exclusive(holding, ticket, parent, parts[-1])
        return "skipped", why
    except OSError as exc:
        kept = cleanup.STATE / "pending-files" / ticket
        return "held", f"{why}; folder kept at {kept} ({exc.strerror})"


def delete_contents(fd, beat=None):
    st = os.fstat(fd)
    if st.st_mode & 0o700 != 0o700 and st.st_uid == os.getuid():
        os.fchmod(fd, stat.S_IMODE(st.st_mode) | 0o700)
    return remove_tree(fd, st.st_dev, beat, 0, [0])


def remove_tree(fd, device, beat, depth, count):
    """Delete everything inside an open folder without following symlinks or
    leaving its volume. Returns how many entries were left behind."""
    left = 0
    try:
        names = os.listdir(fd)
    except OSError:
        return 1
    for name in names:
        count[0] += 1
        if beat and count[0] % 5000 == 0:
            beat()
        try:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode):
                os.unlink(name, dir_fd=fd)
                continue
            if st.st_dev != device or depth >= DELETE_DEPTH:
                left += 1
                continue
            if st.st_mode & 0o700 != 0o700 and st.st_uid == os.getuid():
                os.chmod(
                    name,
                    stat.S_IMODE(st.st_mode) | 0o700,
                    dir_fd=fd,
                    follow_symlinks=False,
                )
            sub = os.open(name, cleanup.DIRECTORY_FLAGS, dir_fd=fd)
            try:
                if os.fstat(sub).st_ino != st.st_ino:
                    left += 1
                    continue
                inner = remove_tree(sub, device, beat, depth + 1, count)
            finally:
                os.close(sub)
            if inner:
                left += inner
                continue
            os.rmdir(name, dir_fd=fd)
        except OSError:
            left += 1
    return left


def finish(holding, ticket, left):
    if not left:
        try:
            os.rmdir(ticket, dir_fd=holding)
        except OSError:
            left = 1
    if left:
        kept = cleanup.STATE / "pending-files" / ticket
        return "held", f"Partly removed; {left} items kept at {kept}"
    return "removed", ""


def recover():
    """Finish folders whose deletion had started when Diskline was interrupted.
    Claimed folders not yet checked stay 'pending' and are put back by
    cleanup.recover_pending."""
    with cleanup.exclusive():
        with cleanup.db() as conn:
            rows = cleanup.records(conn, "SELECT id FROM audit WHERE status='deleting'")
        if not rows:
            return
        with cleanup.holding_directory() as holding:
            for row in rows:
                ticket = str(row["id"])
                try:
                    fd = os.open(ticket, cleanup.DIRECTORY_FLAGS, dir_fd=holding)
                except FileNotFoundError:
                    outcome, reason = "removed", "Finished before an interruption"
                except OSError as exc:
                    kept = cleanup.STATE / "pending-files" / ticket
                    outcome, reason = "held", f"Folder kept at {kept} ({exc.strerror})"
                else:
                    try:
                        left = delete_contents(fd)
                    except OSError:
                        left = 1
                    finally:
                        os.close(fd)
                    outcome, reason = finish(holding, ticket, left)
                    if outcome == "removed":
                        reason = "Finished after an interruption"
                with cleanup.db() as conn:
                    conn.execute(
                        "UPDATE audit SET status=?,reason=? WHERE id=?",
                        (outcome, reason, row["id"]),
                    )


def target(key, spec):
    """cleanup_targets entry: where the scope's folders are and their recorded size."""
    if spec.get("finder") == "build_outputs":
        import builds

        return builds.target(key, spec)
    entry = {"scope": key, "name": spec["name"], "kind": "folders"}
    if spec.get("finder") == "node_modules":
        rows = recorded_node_modules()
        entry |= {
            "present": bool(rows),
            "folders": len(rows),
            "paths": [{"path": display(p), "bytes": b} for p, b in rows[:10]],
            "recorded_bytes": sum(b for _, b in rows),
        }
    else:
        found = [
            {"path": cleanup.shown(r), "bytes": cleanup.recorded(r)}
            for r in spec["roots"]
            if cleanup.target_exists(r)
        ]
        entry |= {
            "present": bool(found),
            "paths": found,
            "recorded_bytes": sum(f["bytes"] or 0 for f in found),
        }
    entry["note"] = spec.get("note", "")
    return entry
