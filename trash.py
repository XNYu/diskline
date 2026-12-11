"""Move files and folders the owner or an agent selected to the Trash.

Moves are recoverable (Finder's Put Back works; on Linux the freedesktop.org
home Trash, which file managers restore from) and limited to the home folder.
A preview binds the exact items by file identity; executing it re-checks that
identity so a path swapped in the meantime is skipped.
"""

from __future__ import annotations

import contextlib
import fcntl
import logging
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
MAX_KEEP = 10  # copies a preview checks are still there, unchanged, when moving
# macOS: fail when any part of the path is a symbolic link.
NOFOLLOW = os.O_NOFOLLOW if LINUX else getattr(os, "O_NOFOLLOW_ANY", 0x20000000)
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
            canonical = disk_name(fd)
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


def disk_name(fd):
    """The name on disk an open descriptor refers to (F_GETPATH on macOS)."""
    if LINUX:
        return linux.fd_path(fd)
    raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))
    return os.fsdecode(raw.split(b"\0", 1)[0])


def kept_identity(path):
    """(dev, ino, size, mtime_ns, ctime_ns) of a file that must stay, such as
    the copy of a duplicate that is kept; opened without following links,
    never in a consent-protected folder the owner has not allowed. path must
    be the name on disk: another spelling of it (another case, on a volume
    that ignores case) is refused."""
    if not path.startswith(space.home_key() + "/"):
        raise ValueError("The copy to keep must be in your home folder")
    if explain.locked_label(path, explain.locked_folders()):
        raise ValueError("The copy to keep is in a protected folder Diskline may not read")
    fd = os.open(space.to_disk(path), os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW)
    try:
        if space.from_disk(disk_name(fd)) != path:
            raise ValueError("The copy to keep does not match the name on disk")
        st = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("The copy to keep is not a file")
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def kept_folders(path):
    """(dev, ino) of every folder in home that holds path: a folder with one
    of these identities contains the copy to keep, however it is spelled."""
    home = space.home_key()
    found = set()
    for folder in space.ancestors(path):
        if not folder.startswith(home + "/"):
            break
        st = os.lstat(space.to_disk(folder))
        found.add((st.st_dev, st.st_ino))
    return found


def unchanged(kept):
    """Whether every file a preview was told to keep is still there as it was."""
    for path, identity in kept:
        try:
            if kept_identity(path) != identity:
                return False
        except (OSError, ValueError):
            return False
    return True


def expectations(expected):
    """{path: (size, mtime_ns, ctime_ns)} from a find_duplicates group's
    expected: what each copy was when compared. Times may be strings of
    digits, as JavaScript cannot hold them exactly."""
    if expected is None:
        return {}
    if not isinstance(expected, dict) or len(expected) > MAX_ITEMS + MAX_KEEP:
        raise ValueError(f"expected takes at most {MAX_ITEMS + MAX_KEEP} paths")
    found = {}
    for raw, value in expected.items():
        fields = []
        for key in ("size", "mtime_ns", "ctime_ns"):
            number = value.get(key) if isinstance(value, dict) else None
            if isinstance(number, str) and 0 < len(number) <= 21 and number.lstrip("-").isdigit() and number.isascii():
                number = int(number)
            if type(number) is not int:
                raise ValueError("expected takes size, mtime_ns and ctime_ns for each path")
            fields.append(number)
        found[space.normalize(raw)] = tuple(fields)
    return found


def spellings(path):
    """How a path may be written: as recorded, on disk or with ~."""
    found = (path, space.to_disk(path), _display(path))
    if LINUX:  # through $HOME when it links to the real home folder
        found += (space.shown_home(space.to_disk(path)),)
    return found


def as_found(st):
    return (st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def preview(paths, keep=None, expected=None):
    """Check items before moving them. keep lists files (at most MAX_KEEP)
    that must still exist unchanged when the items move, such as the copy of
    a duplicate that stays: if one is gone or changed by then, nothing moves.
    expected maps paths to what they were when a duplicate search compared
    them (size, mtime_ns, ctime_ns): an item changed since is not ok, a copy
    to keep changed since stops all, and an item changed by the move is
    skipped. With keep (removing duplicates), expected must cover every item
    and every copy to keep."""
    if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_ITEMS:
        raise ValueError(f"Select 1 to {MAX_ITEMS} items")
    keep = [] if keep is None else keep
    if not isinstance(keep, list) or len(keep) > MAX_KEEP or not all(isinstance(k, str) for k in keep):
        raise ValueError(f"keep takes at most {MAX_KEEP} paths")
    want = expectations(expected)
    if keep and any(space.normalize(p) not in want for p in [*paths, *keep]):
        raise ValueError(
            "With keep, expected must give size, mtime_ns and ctime_ns for every item and copy to keep:"
            " pass the find_duplicates group's expected unchanged"
        )
    kept, folders, lost = [], set(), None
    for raw in keep:
        path = space.normalize(raw)
        try:
            if raw not in spellings(path):
                raise ValueError("The copy to keep does not match the name on disk")
            identity = kept_identity(path)
            folders |= kept_folders(path)
            kept.append((path, identity))
            if path in want and identity[2:] != want[path]:
                lost = "The copy to keep changed since the search"
        except FileNotFoundError:
            lost = "The copy to keep no longer exists"
        except (OSError, ValueError) as exc:
            lost = str(exc) if isinstance(exc, ValueError) else f"The copy to keep: {exc.strerror}"
    items, seen = [], set()
    for raw in paths:
        path = space.normalize(raw)
        item = {"path": path, "ok": False, "bytes": None, "kind": None}
        why = None
        if raw not in spellings(path):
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
                    if path in want and as_found(st) != want[path]:
                        why = "Changed since the search"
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
    kept_files = {identity[:2] for _, identity in kept}
    kept_paths = {path for path, _ in kept}
    for item in items:
        if not item["ok"]:
            continue
        if lost:
            item.update(ok=False, reason=lost)
        elif item["path"] in kept_paths or item.get("identity") in kept_files:
            item.update(ok=False, reason="The same file as the copy to keep")
        elif item.get("identity") in folders or any(p.startswith(item["path"] + "/") for p in kept_paths):
            item.update(ok=False, reason="Contains the copy to keep")
    with db() as conn:
        for item in items:
            row = conn.execute(
                "SELECT bytes FROM node WHERE path=?", (item["path"],)
            ).fetchone()
            if row:
                item["bytes"] = row[0]
    token = secrets.token_urlsafe(24)
    # The claims each item has now (claims.py) and, for a duplicates search,
    # each copy as compared: the move skips an item if either changes.
    ready = [
        (i["path"], i.pop("identity"), claim_stamp(i["path"]), want.get(i["path"]))
        for i in items
        if i["ok"]
    ]
    for item in items:
        item.pop("identity", None)
    with _lock:
        now = time.monotonic()
        for key in [k for k, entry in _tokens.items() if entry[1] < now]:
            del _tokens[key]
        if ready:
            _tokens[token] = (ready, now + TOKEN_SECONDS, kept)
    # Informs only: what deleting each item frees and what it may lose.
    summary = explain.attach(items)
    # And which items an agent claimed (claims.py): a running lease, a claim
    # that is not reclaimable yet (each reason) or a folder an agent kept.
    import claims

    claims.annotate(items)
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
    kept = entry[2]
    moved = set()  # moving one name of a file sets its change time
    for path, identity, stamp, want in entry[0]:
        status, why = "trashed", ""
        if kept and not unchanged(kept):
            results.append({"path": path, "status": "skipped", "reason": "Keeper changed", "bytes": None})
            with db() as conn:
                conn.execute(
                    "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,?)",
                    (now, actor, _display(path), None, "skipped", "Keeper changed"),
                )
            continue
        size = None
        with db() as conn:
            row = conn.execute(
                "SELECT bytes FROM node WHERE path=?", (path,)
            ).fetchone()
            size = row[0] if row else 0
        # Size and modification time only, once another name of it moved.
        fields = 2 if identity in moved else 3
        try:
            with checked_item(path) as (canonical, st, parent, name):
                if (st.st_dev, st.st_ino) != identity:
                    status, why = "skipped", "Item changed"
                elif stamp is None or claim_stamp(path) != stamp:
                    status = "skipped"
                    why = "Its claims changed since the preview. Preview it again."
                elif want and as_found(st)[:fields] != want[:fields]:
                    status, why = "skipped", "Changed since the search"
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
            closed_claims(path, actor)
            moved.add(identity)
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


def claim_stamp(path):
    """What the claims at, inside or above path are now (claims.stamp), or
    None when they cannot be read, which skips the move."""
    import claims

    try:
        return claims.stamp(path)
    except Exception:
        logging.getLogger(__name__).exception("Reading claims failed")
        return None


def closed_claims(path, actor):
    """Claims at or inside a moved item end as reclaimed (claims.py). The move
    is done either way."""
    import claims

    try:
        claims.trashed(path, actor)
    except Exception:  # bookkeeping only; never undo or fail a move for it
        logging.getLogger(__name__).exception(
            "Closing claims after a Trash move failed"
        )


def _display(path):
    home = space.home_key()
    if path == home:
        return "~"
    return "~" + path[len(home) :] if path.startswith(home + "/") else path
