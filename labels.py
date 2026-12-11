"""Folder labels: what a recorded folder is for, and its category.

Labels come from three sources. Built-ins ship in owners.py; the owner sets
labels in the dashboard ("user"); AI agents set them over MCP ("agent"). A
label covers its folder and everything below it, and the most specific label
covering a path wins. On the same folder the owner's label beats an agent's,
which beats a built-in. Agents create, change and remove only agent labels,
never on the home folder, broad, standard, protected or credentials folders,
the folders above them, or managed built-ins (off_limits), and at most
AGENT_PER_HOUR changes an hour.

Every change is written to the history (the audit table). Agent changes also
keep the label as it was before, so the owner can undo them.
"""

from __future__ import annotations

import json
import time
import unicodedata

import owners
import space
import storage
import trash
from storage import LINUX, db, records

SOURCES = ("builtin", "user", "agent")
FILTERS = (*owners.CATEGORIES, "unlabeled")
LABEL_MAX = 48
NOTE_MAX = 240
MAX_LABELS = 5000
CHANGE_DAYS = 90
# Agent label changes (sets and removals) per hour. Each writes a History row,
# so a runaway agent cannot bury the History in them.
AGENT_PER_HOUR = 60
# Paths on the root volume that are symbolic links into the Data volume.
ROOT_LINKS = {"var": "/private/var", "tmp": "/private/tmp", "etc": "/private/etc"}
if LINUX:
    ROOT_LINKS = {}
FOLDER_KINDS = ("d", "s", "x")
# Folders Finder shows as one item: unlabeled_folders lists the package, not
# what is inside it.
PACKAGES = (
    ".app",
    ".bundle",
    ".framework",
    ".photoslibrary",
    ".xcarchive",
    ".sparsebundle",
)
# Folders that only gather other folders; unlabeled_folders lists what is in
# them instead. Relative paths are in the home folder.
BROAD = (
    "Library",
    "Library/Application Support",
    "Library/Containers",
    "Library/Group Containers",
    "Library/Developer",
    ".cache",
    ".config",
    ".local",
    ".local/share",
    "/Applications",
    "/Library/Application Support",
    "/private/var",
    "/usr/local",
    "/opt",
)
if LINUX:
    BROAD = (
        ".cache",
        ".config",
        ".local",
        ".local/share",
        "/usr/local",
        "/opt",
        "/var/lib",
        "/var/cache",
    )
# A label covers everything inside its folder, so agents may not label these
# folders, nor any folder above them or above BROAD, the home folder or a
# managed built-in: their contents would all read as, say, cache. Standard
# home folders, the consent-protected ones (iCloud Drive, app containers, cloud
# storage) and the personal data macOS guards with Full Disk Access. Relative
# paths are in the home folder. The owner can label them.
STANDARD = tuple(
    dict.fromkeys(
        (
            *sorted(trash.KEEP_IN_HOME),
            *(rel for _, rel in space.PROTECTED.values()),
            *space.FDA_HOME_PATHS,
        )
    )
)
# Credentials, as for the Trash: agents label neither these, anything inside
# them nor the folders above them.
CREDENTIALS = (
    *sorted(trash.SECRETS),
    *sorted("/".join(parts) for parts in trash.SECRET_NESTED),
)
NOT_RECORDED = (
    "Not a folder Diskline records. Use a folder from folder_sizes or "
    "unlabeled_folders; symbolic links are not followed."
)
OWNERS_LABEL = "The owner labelled this folder. Agents cannot change or remove it."
# A folder's three recorded sizes, as folder_sizes gives them.
SIZES = ("bytes", "attributed_bytes", "exclusive_bytes")
# Built-ins agents may not override or shadow, on the folder or inside it, so
# IT-managed data is never relabelled as something to clean.
LOCKED_CATEGORY = "managed"
FIELDS = ("label", "category", "note", "source")


def managed_by(path):
    """The managed built-in covering path, or None."""
    return owners.match(path, LOCKED_CATEGORY)


def categories():
    return [{"key": k, "label": v} for k, v in owners.CATEGORIES.items()]


def text(value, what, limit, required=True):
    """Plain one-line text: no control, format or separator characters."""
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{what} must be text")
    value = unicodedata.normalize("NFC", value)
    if any(unicodedata.category(ch)[0] == "C" or ch in "\u2028\u2029" for ch in value):
        raise ValueError(f"{what} contains control or invisible characters")
    value = " ".join(value.split())
    if not value:
        if required:
            raise ValueError(f"{what} is empty")
        return None
    if len(value) > limit:
        raise ValueError(f"{what} is longer than {limit} characters")
    return value


def category_of(value):
    if value not in owners.CATEGORIES:
        raise ValueError("Category must be one of " + ", ".join(owners.CATEGORIES))
    return value


def folder_key(raw):
    """A user's or agent's path in the scanner's form: ~ and /System/Volumes/Data
    as everywhere (space.normalize), and /var, /tmp and /etc, which macOS links
    into /private on the root volume. On Linux, also the home folder as $HOME
    spells it (/home/me for /local/home/me when home is a symlink)."""
    path = space.normalize(raw)
    head, _, rest = path[1:].partition("/")
    link = ROOT_LINKS.get(head.casefold())
    if link:
        path = link + ("/" + rest if rest else "")
    return path


def fold(path):
    """A path as the file system compares names: APFS ignores case and Unicode
    form; Linux file systems compare names byte for byte."""
    if LINUX:
        return path
    return unicodedata.normalize("NFC", path).casefold()


def recorded(conn, path):
    """(path as recorded, kind) for a recorded entry, matching case and Unicode
    form as APFS does, or None. Reads the database only, never the disk, so a
    protected folder is not touched."""
    row = conn.execute("SELECT path,kind FROM node WHERE path=?", (path,)).fetchone()
    if row:
        return row["path"], row["kind"]
    current = "/"
    for part in [p for p in path.split("/") if p]:
        want = fold(part)
        prefix = "/" if current == "/" else current + "/"
        hit = None
        for child in conn.execute(
            "SELECT path,kind FROM node WHERE parent=?", (current,)
        ):
            if fold(child["path"][len(prefix) :]) == want:
                hit = child
                break
        if hit is None:
            return None
        current = hit["path"]
    return (current, hit["kind"]) if current != "/" else None


def shown(path):
    """~ for paths in the home folder, as the history shows them."""
    home = space.home_key()
    if path == home:
        return "~"
    return "~" + path[len(home) :] if path.startswith(home + "/") else path


def table(conn):
    return {fold(r["path"]): r for r in records(conn, "SELECT * FROM folder_label")}


def depth(path):
    return len([p for p in path.split("/") if p])


def effective(path, own):
    """The label covering path: the most specific of the stored labels on it or
    an ancestor and the built-ins; a stored label wins over a built-in on the
    same folder. {"label", "category", "note", "source", "path"} or None."""
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    stored, node = None, path
    while node not in (None, "/"):
        stored = own.get(fold(node))
        if stored:
            break
        node = space.parent(node)
    builtin = owners.match(path)
    if stored and (not builtin or depth(stored["path"]) >= builtin["depth"]):
        return {k: stored[k] for k in FIELDS} | {"path": stored["path"]}
    if builtin:
        pattern = builtin["pattern"]
        if pattern == "~" or pattern.startswith("~/"):
            pattern = space.home_key() + pattern[1:]
        return {
            "label": builtin["label"],
            "category": builtin["category"],
            "note": builtin["note"],
            "source": "builtin",
            "path": pattern,
        }
    return None


def attach(entries, conn=None):
    """Add label, category, note, label_source and label_path (the folder or
    built-in pattern the label sits on) to each entry dict in place; all None
    for unlabelled paths."""
    if conn is None:
        with db() as fresh:
            own = table(fresh)
    else:
        own = table(conn)
    for entry in entries:
        found = effective(entry.get("path"), own) or {}
        entry["label"] = found.get("label")
        entry["category"] = found.get("category")
        entry["note"] = found.get("note")
        entry["label_source"] = found.get("source")
        entry["label_path"] = found.get("path")
    return entries


def matches(entry, wanted):
    """Whether an attached entry passes a category filter ("unlabeled" for
    none). Synthetic change rows (what no scanned folder explains, the other
    volumes) stand for no folder, so they pass no category, not even
    unlabeled."""
    if wanted is None:
        return True
    if entry.get("synthetic"):
        return False
    return (entry.get("category") or "unlabeled") == wanted


def sized(entry):
    """An entry's size as lists rank it: attributed_bytes (each block once),
    or bytes (du) until a full scan measures it."""
    size = entry.get("attributed_bytes")
    return entry.get("bytes") if size is None else size


def counts(entries):
    """{category: {"count", "bytes"}} over attached entries, unlabelled
    included, synthetic rows left out; bytes sums their sized() sizes."""
    out = {}
    for entry in entries:
        if entry.get("synthetic"):
            continue
        key = entry.get("category") or "unlabeled"
        slot = out.setdefault(key, {"count": 0, "bytes": 0})
        slot["count"] += 1
        slot["bytes"] += max(sized(entry) or 0, 0)
    return out


def check_filter(value):
    if value in (None, ""):
        return None
    if value not in FILTERS:
        raise ValueError("Filter must be one of " + ", ".join(FILTERS))
    return value


def lookup(path):
    """The label covering one path for the details panel, and the stored label
    sitting exactly on it, if any."""
    key = folder_key(path)
    with db() as conn:
        own = table(conn)
    here = own.get(fold(key))
    return {
        "current": effective(key, own),
        "here": {k: here[k] for k in FIELDS} if here else None,
    }


def state(row):
    return {k: row[k] for k in FIELDS} if row else None


def log(conn, now, actor, path, before, after, undo=False):
    """One history row per change, marked with who made it. Agent changes also
    keep the label before and after them, for the Agent view's Undo."""
    if after:
        reason = f"{after['label']} · {after['category']}"
        if before and before["label"] != after["label"]:
            reason += f" (was {before['label']})"
    else:
        reason = f"{before['label']} · {before['category']}"
    if undo:
        reason = "Undid an agent's change · " + reason
    conn.execute(
        "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,?)",
        (
            now,
            "agent" if actor == "agent" else "manual",
            shown(path),
            None,
            "labelled" if after else "unlabelled",
            reason,
        ),
    )
    if actor == "agent":
        conn.execute(
            "INSERT INTO label_change(ts,path,actor,before,after) VALUES(?,?,?,?,?)",
            (
                now,
                path,
                actor,
                json.dumps(before) if before else None,
                json.dumps(after) if after else None,
            ),
        )
    conn.execute("DELETE FROM label_change WHERE ts<?", (now - CHANGE_DAYS * 86400,))


def write(conn, path, new, now):
    conn.execute(
        """INSERT INTO folder_label(path,label,category,note,source,created,updated)
           VALUES(?,?,?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET label=excluded.label,
           category=excluded.category,note=excluded.note,source=excluded.source,
           updated=excluded.updated""",
        (path, new["label"], new["category"], new["note"], new["source"], now, now),
    )


def stored_row(conn, key):
    """The stored label on a path, matching case and Unicode form."""
    row = conn.execute("SELECT * FROM folder_label WHERE path=?", (key,)).fetchone()
    if row:
        return dict(row)
    return table(conn).get(fold(key))


def off_limits(path):
    """Why an agent may not label path, or None. A label covers everything
    inside its folder, so agents stay off the home folder, BROAD, STANDARD and
    CREDENTIALS folders and every folder above them or above a managed
    built-in, and out of credentials folders."""
    home = space.home_key()
    key = fold(path)
    full = lambda rel: rel if rel.startswith("/") else f"{home}/{rel}"
    # (folder, what it is, whether its inside is refused too)
    guarded = [
        *((full(r), "a credentials folder", True) for r in CREDENTIALS),
        *((full(r), "a broad folder that only gathers others", False) for r in BROAD),
        *((full(r), "a standard or consent-protected folder", False) for r in STANDARD),
    ]
    if key == fold(home):
        return "is the home folder"
    for folder, what, _ in guarded:
        if key == fold(folder):
            return f"is {what}"
    for folder, what, inside in guarded:
        if inside and key.startswith(fold(folder) + "/"):
            return f"is inside {what} ({shown(folder)})"
    if fold(home).startswith(key + "/"):
        return "holds the home folder"
    managed = owners.below(path, LOCKED_CATEGORY)
    if managed:
        return (
            f"holds {managed['label']} ({managed['pattern']}), managed by IT or "
            "security software"
        )
    for folder, what, inside in guarded:
        if fold(folder).startswith(key + "/"):
            return f"holds {what} ({shown(folder)})" if inside else f"holds {shown(folder)}"
    return None


def refuse(path, actor):
    """Refuse an agent's label on a managed built-in or inside one, and on the
    folders off_limits names."""
    if actor != "agent":
        return
    managed = managed_by(path)
    if managed:
        raise ValueError(
            f"{shown(path)} is in {managed['label']} ({managed['pattern']}), managed by IT "
            "or security software. Agents cannot label it or anything inside it; only "
            "the owner can."
        )
    why = off_limits(path)
    if why:
        raise ValueError(
            f"{shown(path)} {why}. A label covers everything inside its folder, so "
            "agents cannot label this one; label a more specific folder that one app "
            "or tool owns. Only the owner can label it."
        )


def rate_limit(conn, now):
    """Refuse an agent's label change past AGENT_PER_HOUR in the last hour."""
    times = [
        r[0]
        for r in conn.execute(
            "SELECT ts FROM label_change WHERE actor='agent' AND ts>? ORDER BY ts DESC",
            (now - 3600,),
        )
    ]
    if len(times) >= AGENT_PER_HOUR:
        wait = times[AGENT_PER_HOUR - 1] + 3600 - now
        raise ValueError(
            f"Agents can change at most {AGENT_PER_HOUR} labels an hour. "
            f"Try again in {max(1, -(-wait // 60))} minutes."
        )


def set_label(path, label, category, note=None, actor="user", on_disk=False):
    """Create or change the label on a recorded folder. actor is "user" (the
    dashboard) or "agent" (MCP); an agent cannot touch the owner's label.
    on_disk: the caller opened path as a real folder (claims.py labels the
    folder it claims, which the scanner records only from 16 MiB); never set
    from a tool argument."""
    if actor not in ("user", "agent"):
        raise ValueError("Invalid actor")
    new = {
        "label": text(label, "Label", LABEL_MAX),
        "category": category_of(category),
        "note": text(note, "Note", NOTE_MAX, required=False),
        "source": actor,
    }
    key = folder_key(path)
    if key == "/":
        raise ValueError(f"Label a folder, not the whole {storage.VOLUME_NAME}")
    refuse(key, actor)
    now = int(time.time())
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        found = recorded(conn, key)
        if not found and on_disk is True:
            found = (key, "d")
        if not found or found[1] not in FOLDER_KINDS:
            raise ValueError(NOT_RECORDED)
        key = found[0]
        refuse(key, actor)
        old = stored_row(conn, key)
        if old and old["source"] == "user" and actor == "agent":
            raise ValueError(OWNERS_LABEL)
        if old and state(old) == new and old["path"] == key:
            return describe(old)
        if actor == "agent":
            rate_limit(conn, now)
        if old and old["path"] != key:
            # The folder's name changed case or form; keep one row for it.
            conn.execute("DELETE FROM folder_label WHERE path=?", (old["path"],))
        if not old:
            total = conn.execute("SELECT COUNT(*) FROM folder_label").fetchone()[0]
            if total >= MAX_LABELS:
                raise ValueError(f"At most {MAX_LABELS} labels. Remove some first.")
        write(conn, key, new, now)
        log(conn, now, actor, key, state(old), new)
        row = conn.execute("SELECT * FROM folder_label WHERE path=?", (key,)).fetchone()
    return describe(dict(row))


def remove_label(path, actor="user"):
    """Remove the stored label on a folder. An agent removes only agent labels;
    built-ins cannot be removed, only replaced by a label of your own."""
    if actor not in ("user", "agent"):
        raise ValueError("Invalid actor")
    key = folder_key(path)
    now = int(time.time())
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        old = stored_row(conn, key)
        if old is None:
            builtin = owners.match(key)
            if builtin and builtin["depth"] == depth(key):
                raise ValueError(
                    "Built-in labels cannot be removed. Set a label of your own to replace it."
                )
            raise ValueError("This folder has no label of its own")
        if old["source"] == "user" and actor == "agent":
            raise ValueError(OWNERS_LABEL)
        if actor == "agent":
            rate_limit(conn, now)
        conn.execute("DELETE FROM folder_label WHERE path=?", (old["path"],))
        log(conn, now, actor, old["path"], state(old), None)
        now_covering = effective(old["path"], table(conn))
    return {"removed": old["path"], "label": now_covering}


def undo(change_id):
    """The owner undoes an agent's change: the folder gets back the label it
    had before, or none. Refused when the label changed since."""
    if type(change_id) is not int:
        raise ValueError("Invalid change")
    now = int(time.time())
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        change = conn.execute(
            "SELECT * FROM label_change WHERE id=? AND actor='agent'", (change_id,)
        ).fetchone()
        if change is None or change["undone"]:
            raise ValueError("Nothing to undo")
        row = stored_row(conn, change["path"])
        after = json.loads(change["after"]) if change["after"] else None
        if state(row) != after:
            raise ValueError("The label changed since. Refresh and try again.")
        before = json.loads(change["before"]) if change["before"] else None
        # Act on the folder's row as it is now: since the change, the folder
        # may have been labelled again under another case or Unicode form.
        if row:
            path = row["path"]
        else:
            found = recorded(conn, change["path"])
            path = found[0] if found else change["path"]
        if before:
            write(conn, path, before, now)
        else:
            conn.execute("DELETE FROM folder_label WHERE path=?", (path,))
        conn.execute("UPDATE label_change SET undone=1 WHERE id=?", (change_id,))
        log(conn, now, "user", path, after, before, undo=True)
    return {"path": path, "restored": before}


def describe(row):
    return {
        "path": row["path"],
        "label": row["label"],
        "category": row["category"],
        "note": row["note"],
        "source": row["source"],
        "created": row["created"],
        "updated": row["updated"],
    }


def agent_changes(limit=40):
    """The latest agent change per folder (newest first), with whether the
    owner can still undo it: the label is as the agent left it."""
    with db() as conn:
        rows = records(
            conn,
            "SELECT * FROM label_change WHERE actor='agent' AND undone=0 ORDER BY id DESC LIMIT 1000",
        )
        own = table(conn)
    out, seen = [], set()
    for row in rows:
        key = fold(row["path"])
        if key in seen:
            continue
        seen.add(key)
        before = json.loads(row["before"]) if row["before"] else None
        after = json.loads(row["after"]) if row["after"] else None
        current = state(own.get(key))
        out.append(
            {
                "id": row["id"],
                "ts": row["ts"],
                "path": row["path"],
                "action": "removed" if not after else "changed" if before else "set",
                "before": before,
                "after": after,
                "current": current,
                "undoable": current == after,
            }
        )
        if len(out) >= limit:
            break
    return out


def listing(category=None, source=None):
    """Stored and built-in labels, optionally of one category or source, with
    the folder's recorded SIZES as folder_sizes gives them (null when not
    recorded, or for a built-in pattern with globs)."""
    if category is not None and category not in owners.CATEGORIES:
        raise ValueError("Category must be one of " + ", ".join(owners.CATEGORIES))
    if source is not None and source not in SOURCES:
        raise ValueError("Source must be one of " + ", ".join(SOURCES))
    out = []
    home = space.home_key()
    with db() as conn:

        def size(path):
            row = conn.execute(
                f"SELECT {','.join(SIZES)} FROM node WHERE path=?", (path,)
            ).fetchone()
            return dict(row) if row else dict.fromkeys(SIZES)

        if source != "builtin":
            for row in records(
                conn, "SELECT * FROM folder_label ORDER BY updated DESC, path"
            ):
                if (category or row["category"]) != row["category"]:
                    continue
                if (source or row["source"]) != row["source"]:
                    continue
                out.append(describe(row) | size(row["path"]))
        if source in (None, "builtin"):
            for item in owners.builtins():
                if (category or item["category"]) != item["category"]:
                    continue
                pattern = item["pattern"]
                path = home + pattern[1:] if pattern.startswith("~") else pattern
                glob = any(c in pattern for c in "*?[")
                out.append(
                    {
                        "path": path,
                        "pattern": pattern,
                        "label": item["label"],
                        "category": item["category"],
                        "note": item["note"],
                        "source": "builtin",
                    }
                    | (dict.fromkeys(SIZES) if glob else size(path))
                )
    return out


def inside_package(path):
    parts = [p.casefold() for p in path.split("/") if p]
    return any(p.endswith(PACKAGES) for p in parts[:-1])


def unlabeled(min_size=2**30, limit=20):
    """The largest recorded folders no label covers and an agent may label
    (not off_limits). Sizes are attributed (each block on disk once, so
    clones do not inflate them), or du bytes for rows a full scan has not
    measured yet. unlabelled_bytes is the folder's size less its labelled
    subfolders'; a folder is left out when one unlabelled subfolder holds most
    of that, as that subfolder is listed. Packages such as apps are listed
    whole, never what is inside them."""
    if type(min_size) is not int or not space.MIN_BYTES <= min_size <= 2**50:
        raise ValueError("min_size must be a whole number of bytes, at least 16 MiB")
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Limit must be 1 to 100")
    home = space.home_key()
    with db() as conn:
        own = table(conn)
        folders = records(
            conn,
            f"""SELECT path,parent,{','.join(SIZES)},files,dirs,mtime,{space.RANK} AS size
               FROM node WHERE kind='d' AND {space.RANK}>=? ORDER BY {space.RANK} DESC
               LIMIT 5000""",
            (min_size,),
        )
        candidates = [
            f
            for f in folders
            if f["path"] not in ("/", home)
            and depth(f["path"]) >= 2
            and not inside_package(f["path"])
            and effective(f["path"], own) is None
            and off_limits(f["path"]) is None
        ]
        kids = {}
        paths = [f["path"] for f in candidates]
        for start in range(0, len(paths), 500):
            chunk = paths[start : start + 500]
            for row in records(
                conn,
                f"""SELECT path,parent,{space.RANK} AS size FROM node
                    WHERE parent IN ({','.join('?' * len(chunk))})""",
                chunk,
            ):
                kids.setdefault(row["parent"], []).append(row)
    out = []
    for folder in candidates:
        labelled = unlabelled_top = 0
        for kid in kids.get(folder["path"], []):
            if effective(kid["path"], own):
                labelled += kid["size"] or 0
            else:
                unlabelled_top = max(unlabelled_top, kid["size"] or 0)
        free = folder.pop("size") - labelled
        package = folder["path"].casefold().endswith(PACKAGES)
        if free < min_size or (unlabelled_top >= 0.7 * free and not package):
            continue
        out.append(folder | {"unlabelled_bytes": free})
    out.sort(key=lambda f: -f["unlabelled_bytes"])
    return out[:limit]
