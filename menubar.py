"""The menu bar item: what it shows, the "Show in menu bar" setting and the
launchd job that runs ~/Applications/Diskline.app.

The app (native/menubar) is a thin shell around two dashboard pages: /menubar
in its popover and / in its window. Everything it shows comes from `status`;
it writes nothing itself. Scan and other writes go through the dashboard's
own requests from those pages, with their usual checks.
"""

from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import sys
import time

import alerts
import cleanup
import ledger
import space
import storage
from storage import db

log = logging.getLogger("diskline.menubar")

LABEL = "local.diskline.menubar"  # launchd job
BUNDLE_ID = "local.diskline.app"
NAME = "Diskline.app"
# Darwin notification the app listens for: read the setting again now.
NOTIFY = b"local.diskline.menubar.changed"
SETTING = "menubar"
SERIES_DAYS = 7
PARTS = 4  # largest top-level parts in the capacity bar; the rest is Other
GROWN = 3
SEEN_FOR = 150  # the app polls every 60 s; after this long it counts as gone
DAY = 86400


def app_path():
    return storage.HOME / "Applications" / NAME


def agent_path():
    return storage.HOME / "Library/LaunchAgents" / f"{LABEL}.plist"


def shown():
    """Whether the owner wants the menu bar item. On until switched off."""
    with db() as conn:
        row = conn.execute(
            "SELECT value FROM setting WHERE key=?", (SETTING,)
        ).fetchone()
    return not row or row[0] != "off"


def set_shown(value):
    """Switch the menu bar item on or off and tell the app."""
    if type(value) is not bool:
        raise ValueError("Invalid value")
    with db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO setting VALUES(?,?)",
            (SETTING, "on" if value else "off"),
        )
    apply(value)
    return value


def apply(value):
    """Tell a running app to read the setting again, and start the app's
    launchd job when the item is switched on. Nothing is stopped from here:
    the app hides its item, and quits once no window of it is open."""
    if sys.platform != "darwin":
        return
    try:
        ctypes.CDLL("/usr/lib/libSystem.B.dylib").notify_post(NOTIFY)
    except (OSError, AttributeError):
        log.exception("Could not notify the menu bar app")
    plist = agent_path()
    if not value or not plist.is_file():
        return
    domain = f"gui/{os.getuid()}"
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "timeout": 10}
    # kickstart starts a loaded job that is not running and leaves a running
    # one alone; a job that is not loaded is bootstrapped, which runs it.
    kick = ["/bin/launchctl", "kickstart", f"{domain}/{LABEL}"]
    if subprocess.run(kick, check=False, **quiet).returncode:
        load = ["/bin/launchctl", "bootstrap", domain, str(plist)]
        subprocess.run(load, check=False, **quiet)


def base(path):
    if path == space.home_key():
        return "~"
    return path.rsplit("/", 1)[-1] or path


def churn(entry):
    """A Replaced entry: a folder's items matching a name pattern."""
    return entry.get("change") == "churn" and bool(entry.get("parent"))


# Folders inside an app or framework bundle say little on their own.
INNER = {"Contents", "Versions", "Resources", "Frameworks", "MacOS", "Current", "A"}
BUNDLES = (".app", ".framework", ".bundle", ".appex", ".xpc", ".plugin", ".kext")


def held_in(path):
    """The folder a row speaks for: a bundle-internal folder such as
    …/Foo.app/Contents stands for its nearest bundle, Foo.app."""
    if base(path) in INNER:
        for above in space.ancestors(path):
            if above.endswith(BUNDLES):
                return above
    return path


def name_of(entry):
    """What a change row calls an entry: its last path component, or a
    Replaced entry's folder and name pattern (archive-v0/*)."""
    if churn(entry):
        return f"{base(entry['parent'])}/{entry.get('pattern') or '*'}"
    held = held_in(entry["path"])
    if held == space.home_key():
        return "Home"
    if held != entry["path"]:  # a bundle, named as Finder shows it
        return base(held).rsplit(".", 1)[0]
    return base(held)


def opens(entry):
    """The Space view folder that shows where an entry grew."""
    if churn(entry):
        return entry["parent"]
    return entry["path"] if entry["kind"] == "d" else space.parent(entry["path"])


def sized(entry):
    """A recorded item's Size, as the Overview and Space count it: each block
    on disk once (attributed_bytes), or du (bytes) for rows recorded before
    attributed sizes, until a full scan."""
    size = entry.get("attributed_bytes")
    return (entry.get("bytes") if size is None else size) or 0


def capacity(sample):
    """The capacity bar, split as on the Overview: the largest top-level
    folders (the home folder apart from the rest of /Users), Other, Hidden
    space, the container's other volumes and Free. kind picks the look.
    Folders count by Size, so the parts add up to the space in use and Hidden
    is the Overview's hidden space; with clones counted in full (du) the
    scanned total would be too large and hide real hidden space."""
    if sample is None:
        return []
    parts = []
    try:
        top = space.folder("/", "24h", 12, 1)
    except ValueError:
        top = None
    try:
        home = space.folder("~", "24h", 12, 1)
    except ValueError:
        home = None
    if top:
        root = sized(top["node"])
        found = []
        home_size = sized(home["node"]) if home else 0
        home_parent = home and space.parent(home["node"]["path"])
        for child in top["children"]:
            if home and child["path"] == home_parent:
                found.append(("Home", home_size, home["node"]["path"]))
                rest = sized(child) - home_size
                if rest > 0:
                    found.append((name_of(child), rest, child["path"]))
            elif home and child["path"] == home["node"]["path"]:
                found.append(("Home", sized(child), child["path"]))
            elif child["kind"] in ("d", "f"):
                found.append((name_of(child), sized(child), child["path"]))
        found.sort(key=lambda p: -p[1])
        listed = sum(sized(c) for c in top["children"])
        other = sum(p[1] for p in found[PARTS:]) + max(0, root - listed)
        parts = [
            {"label": label, "bytes": size, "kind": "folder", "path": path}
            for label, size, path in found[:PARTS]
        ]
        if other > 0:
            parts.append(
                {"label": "Other", "bytes": other, "kind": "other", "path": "/"}
            )
        parts.append(
            {
                "label": "Hidden",
                "bytes": max(0, sample["used"] - root),
                "kind": "hidden",
            }
        )
    else:
        parts.append({"label": "Used", "bytes": sample["used"], "kind": "folder"})
    # The stored probe only: the menu bar never waits for diskutil.
    probe = ledger.cached() or {}
    others = (probe.get("container") or {}).get("others") or 0
    if others > 0:
        parts.append({"label": "Volumes", "bytes": others, "kind": "volumes"})
    parts.append({"label": "Free", "bytes": sample["free"], "kind": "free"})
    return parts


def series(now):
    """Free space over the last 7 days, one point per hour (its last sample)."""
    hourly = {}
    for row in storage.trend(SERIES_DAYS * 24):
        hourly[row["ts"] // 3600] = (row["ts"], row["free"])
    return [list(hourly[k]) for k in sorted(hourly)]


def grew(changes):
    """The entries that grew most in 24 hours, with their purpose label: the
    Overview's change list without what shrank, was deleted or only moved.
    Each row keeps its certainty and basis, as the Overview shows them."""
    # Synthetic rows (growth no scanned folder explains, other volumes) have
    # no path and are not one folder, as in the growth alerts.
    found = [
        s
        for s in changes["sources"]
        if s["kind"] != "gone"
        and not s.get("synthetic")
        and s.get("path")
        and not alerts.noise(s)
        and s["delta"] >= space.CHANGE_FLOOR
    ]
    # The change list can name a folder next to its children; the folder
    # speaks for them, as in the growth alerts.
    listed = {s["path"] for s in found}
    found = [
        s for s in found if not any(a in listed for a in space.ancestors(s["path"]))
    ]
    rows = []
    for s in sorted(found, key=lambda s: -s["delta"])[:GROWN]:
        held = s["parent"] if churn(s) else held_in(s["path"])
        rows.append(
            {
                "name": name_of(s),
                "label": alerts.label_of(s),
                "path": alerts.shown(alerts.where_of(s)),
                # The folder it is in, for entries without a label.
                "where": "~"
                if held == space.home_key()
                else base(space.parent(held) or "/"),
                "open": opens(s),
                "delta": s["delta"],
                "bytes": s["bytes"],
                "certainty": s.get("certainty"),
                "basis": s.get("basis"),
            }
        )
    return rows


def sizes(paths):
    """Size (sized) the scanner recorded for these folders (~/… or absolute),
    by the path as given; folders without a record are left out."""
    keys = {}
    for path in paths:
        try:
            keys[space.normalize(path)] = path
        except ValueError:
            continue
    if not keys:
        return {}
    marks = ",".join("?" * len(keys))
    with db() as conn:
        rows = conn.execute(
            f"SELECT path,bytes,attributed_bytes FROM node WHERE path IN ({marks})",
            list(keys),
        ).fetchall()
    return {keys[r["path"]]: sized(dict(r)) for r in rows}


def target():
    """The largest cleanup target on this Mac, by the Size the scanner
    recorded for its folders, as the capacity bar and Space count them (what
    a rule frees can be less)."""
    import folders as folder_rules

    best = None
    for t in cleanup.targets():
        if not (t["present"] and t["recorded_bytes"]):
            continue
        # (path, du) of every folder the target counts. node_modules lists
        # only its largest folders; its size counts all of them.
        held = [(p["path"], p["bytes"]) for p in t["paths"]]
        if t.get("folders") is not None:
            held = [
                (folder_rules.display(parts), du)
                for parts, du in folder_rules.recorded_node_modules()
            ]
        found = sizes([path for path, _ in held])
        paths = sorted(
            ((path, found.get(path, du) or 0) for path, du in held),
            key=lambda p: -p[1],
        )
        size = sum(s for _, s in paths)
        if size and (best is None or size > best[1]):
            best = (t, size, paths)
    if best is None:
        return None
    t, size, paths = best
    return {
        "scope": t["scope"],
        "name": t["name"],
        "bytes": size,
        "path": paths[0][0] if paths else None,
        "folders": t.get("folders"),
    }


def status(tracker=None, brief=False):
    """What the menu bar item and its popover show. brief is what the label
    needs (free space, alerts, the setting) and skips the folder records."""
    now = int(time.time())
    config = alerts.settings()
    with db() as conn:
        latest = conn.execute(
            "SELECT ts,total,used,free FROM sample ORDER BY ts DESC LIMIT 1"
        ).fetchone()
        day = storage.free_day(conn, latest)
    sample = dict(latest) if latest else None
    forecast = alerts.forecast(now, config["reserve_gib"])
    found = alerts.space_conditions(now, config, forecast)
    scan = space.scan_state(tracker)
    progress = scan["progress"]
    result = {
        "shown": shown(),
        "sample": sample,
        "stale": sample is None or now - sample["ts"] > 2 * storage.INTERVAL,
        # Low space first: it is the more urgent of the two.
        "alert": next(({"kind": c[0], "message": c[3]} for c in found), None),
        "scanning": bool(progress),
    }
    if brief:
        return result
    changes = space.changes("24h", 40)
    full = scan["last_full"]
    return result | {
        "failing": cleanup.failing(),
        "forecast": {
            key: forecast[key]
            for key in (
                "status",
                "falling",
                "confidence",
                "bytes_per_day",
                "days_to_full",
                "days_to_reserve",
                # Days of history the pace came from: a forecast that is not
                # filling reads "> N d" (it sees no fill over that span).
                "days_sampled",
                "reserve",
                "headline",
                "detail",
            )
        },
        "series": series(now),
        "capacity": capacity(sample),
        "free_day": day,
        "baseline": changes["baseline"] is not None,
        "grew": grew(changes),
        # Only worth a place while space is short.
        "target": target() if result["alert"] else None,
        "scan": {
            "kind": progress.get("kind"),
            "files": progress.get("files"),
            "total": full["files"] if full else None,
        }
        if progress
        else None,
    }
