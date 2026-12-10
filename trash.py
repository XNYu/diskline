"""Move files and folders the owner or an agent selected to the Trash.

Moves are recoverable (Finder's Put Back works; on Linux the freedesktop.org
home Trash, which file managers restore from) and limited to the home folder.
A preview binds the exact items by file identity; executing it re-checks that
identity so a path swapped in the meantime is skipped.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import secrets
import stat
import subprocess
import threading
import time

import explain
import space
import storage
from cleanup import open_directory
from storage import LINUX, db

if LINUX:
    import linux

TRASH = "/usr/bin/trash"
MAX_ITEMS = 50
TOKEN_SECONDS = 600
# Direct children of home that are never moved as a whole.
KEEP_IN_HOME = {
    "Library",
    "Desktop",
    "Documents",
    "Downloads",
    "Pictures",
    "Movies",
    "Music",
    "Public",
    "Applications",
    ".Trash",
    ".ssh",
    ".gnupg",
    ".config",
    ".local",
    ".aws",
    ".kube",
}

# Credentials: neither these folders nor anything inside them moves.
SECRETS = {
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
}
SECRET_NESTED = {
    ("Library", "Keychains"),
    ("Library", "Accounts"),
    ("Library", "Cookies"),
    (".config", "gh"),
    (".cargo", "credentials"),
    (".cargo", "credentials.toml"),
}

if LINUX:
    # Direct children of home that never move as a whole on Linux.
    KEEP_IN_HOME = {
        ".ssh",
        ".config",
        ".local",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        "Desktop",
        "Documents",
        "Downloads",
        "Music",
        "Pictures",
        "Public",
        "Templates",
        "Videos",
    }

_tokens = {}
_lock = threading.Lock()


def reason(path):
    """Why `path` cannot be moved, or None when it can."""
    home = space.home_key()
    if not path.startswith(home + "/"):
        return "Item must be in your home folder"
    rel = path[len(home) + 1 :].split("/")
    if rel[0] in SECRETS or tuple(rel[:2]) in SECRET_NESTED:
        return "Credentials folder"
    if len(rel) == 1 and rel[0] in KEEP_IN_HOME:
        return "Standard system or home folder"
    if LINUX:
        trash = space.from_disk(str(linux.trash_dir(storage.HOME)))
        if path == trash or path.startswith(trash + "/"):
            return "Already in the Trash"
        if trash.startswith(path + "/"):
            return "Contains the Trash"
    elif rel[0] == "Library" and len(rel) <= 2:
        return "Library and its top-level folders"
    elif rel[0] == ".Trash":
        return "Already in the Trash"
    for keep in (storage.PROJECT, storage.STATE):
        keep = space.from_disk(str(keep))
        if keep == path or keep.startswith(path + "/"):
            return "Contains Diskline itself"
        if LINUX and path.startswith(keep + "/"):
            return "Inside Diskline's own folders"
    return None


def allowed(path):
    """Dashboard hint based on the scanned path, without opening the live item."""
    return reason(path) is None


@contextlib.contextmanager
def checked_item(path):
    home = space.home_key()
    if not path.startswith(home + "/"):
        raise ValueError("Item must be in your home folder")
    full = storage.HOME / path[len(home) + 1 :]
    with open_directory(full.parent.parts[1:], root="/") as parent:
        if LINUX:  # O_PATH opens without reading; a symlink is refused below
            fd = os.open(full.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        else:
            fd = os.open(full.name, os.O_EVTONLY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            if LINUX:
                canonical = linux.fd_path(fd)
            else:
                raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))
                canonical = os.fsdecode(raw.split(b"\0", 1)[0])
            if space.from_disk(canonical) != path:
                raise ValueError("Path does not match the name on disk")
            why = reason(path)
            if why:
                raise ValueError(why)
            st = os.fstat(fd)
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                raise ValueError("Only regular files and folders can be moved")
            yield canonical, st, parent, full.name
        finally:
            os.close(fd)


def preview(paths):
    if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_ITEMS:
        raise ValueError(f"Select 1 to {MAX_ITEMS} items")
    items, seen = [], set()
    for raw in paths:
        path = space.normalize(raw)
        item = {"path": path, "ok": False, "bytes": None, "kind": None}
        why = None
        spellings = (path, space.to_disk(path), _display(path))
        if LINUX:  # through $HOME when it links to the real home folder
            spellings += (space.shown_home(space.to_disk(path)),)
        if raw not in spellings:
            why = "Path does not match the name on disk"
        elif path in seen:
            continue
        else:
            seen.add(path)
            try:
                with checked_item(path) as (_, st, _, _):
                    item["kind"] = "d" if stat.S_ISDIR(st.st_mode) else "f"
                    item["identity"] = (st.st_dev, st.st_ino)
                    if item["kind"] == "f":
                        item["bytes"] = st.st_blocks * 512
            except FileNotFoundError:
                why = "No longer exists"
            except (OSError, ValueError) as exc:
                why = str(exc) if isinstance(exc, ValueError) else exc.strerror
        item["reason"] = why
        item["ok"] = why is None
        items.append(item)
    # A selected item inside another selected folder moves with that folder.
    chosen = {i["path"] for i in items if i["ok"]}
    for item in items:
        if item["ok"] and any(a in chosen for a in space.ancestors(item["path"])):
            item.update(ok=False, reason="Included in a selected folder")
    with db() as conn:
        for item in items:
            row = conn.execute(
                "SELECT bytes FROM node WHERE path=?", (item["path"],)
            ).fetchone()
            if row:
                item["bytes"] = row[0]
    token = secrets.token_urlsafe(24)
    ready = [(i["path"], i.pop("identity")) for i in items if i["ok"]]
    for item in items:
        item.pop("identity", None)
    with _lock:
        now = time.monotonic()
        for key in [k for k, (_, expires) in _tokens.items() if expires < now]:
            del _tokens[key]
        if ready:
            _tokens[token] = (ready, now + TOKEN_SECONDS)
    # Informs only: what deleting each item frees and what it may lose.
    summary = explain.attach(items)
    return {
        "items": items,
        "bytes": sum(i["bytes"] or 0 for i in items if i["ok"]),
        "token": token if ready else None,
        "explain": summary,
    }


def execute(token, tracker=None, actor="manual"):
    """Move a preview's items. actor ("manual" or "agent") is kept in the history."""
    if actor not in ("manual", "agent"):
        raise ValueError("Invalid actor")
    with _lock:
        entry = _tokens.pop(token, None) if isinstance(token, str) else None
    if not entry or entry[1] < time.monotonic():
        raise ValueError("Preview expired. Select the items again.")
    results, touched = [], set()
    now = int(time.time())
    for path, identity in entry[0]:
        status, why = "trashed", ""
        size = None
        with db() as conn:
            row = conn.execute(
                "SELECT bytes FROM node WHERE path=?", (path,)
            ).fetchone()
            size = row[0] if row else 0
        try:
            with checked_item(path) as (canonical, st, parent, name):
                if (st.st_dev, st.st_ino) != identity:
                    status, why = "skipped", "Item changed"
                elif LINUX:
                    linux.move_to_trash(parent, name, canonical, identity, storage.HOME)
                else:
                    done = subprocess.run(
                        [TRASH, "-s", canonical],
                        capture_output=True,
                        timeout=300,
                        check=False,
                    )
                    if done.returncode:
                        status = "skipped"
                        why = (
                            done.stderr.decode("utf8", "replace").strip()[:200]
                            or "Could not move to Trash"
                        )
        except FileNotFoundError:
            status, why = "skipped", "No longer exists"
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            status, why = "skipped", str(exc)[:200]
        with db() as conn:
            conn.execute(
                "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,?)",
                (now, actor, _display(path), size, status, why),
            )
        if status == "trashed":
            touched.add(space.parent(path))
        results.append({"path": path, "status": status, "reason": why, "bytes": size})
    if tracker and touched:
        if LINUX:
            touched.add(space.from_disk(str(linux.trash_dir(storage.HOME) / "files")))
        else:
            touched.add(space.home_key() + "/.Trash")
        tracker.request(sorted(touched), deep=False)
    return {
        "results": results,
        "trashed": sum(r["status"] == "trashed" for r in results),
    }


def _display(path):
    home = space.home_key()
    if path == home:
        return "~"
    return "~" + path[len(home) :] if path.startswith(home + "/") else path
