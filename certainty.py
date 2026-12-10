"""How sure Diskline is of each change entry and hidden-space part.

Every change entry and hidden-space part carries `certainty`, one of four
levels from strongest to weakest, and `basis`, a short sentence saying what
Diskline saw:

- measured: the sizes at both ends come from complete walks of that path
  (full scans, or incremental re-walks of what FSEvents marked), with nothing
  unreadable or skipped inside; or macOS itself reported the number.
- likely: the sizes are measured, but which items belong together is
  inferred: a Replaced or Moved entry pairs old and new items by name or size,
  a folder leaves out a move inferred inside it, a came-back match ties
  regrowth to an earlier cleanup.
- estimate: part of the change was not seen. Something inside cannot be read
  or is not allowed yet, the folder became readable during the period, or the
  start size is uncertain by at least a tenth of the change (an item under
  the 16 MiB recording threshold, a scan that found the change only after a
  pause in watching, or hourly history).
- unknown: Diskline can say how much but not where: growth no scanned folder
  explains, or a hidden-space part whose size needs root.

A purpose label ("uv cache"), whether built in, the owner's or an agent's
(labels.py), does not change the level.
"""

from __future__ import annotations

import bisect
import itertools
import time

import storage

LEVELS = ("measured", "likely", "estimate", "unknown")
RANK = {level: i for i, level in enumerate(LEVELS)}
MiB = 2**20
SHARE = 0.1  # an unseen part this large a share of the change makes it an estimate
HOURLY_AFTER = 2 * 86400  # history older than this keeps one point an hour
NEAR = 15 * 60  # a capacity sample this close to a scan stands for its moment
WATCHED = 11 * 60  # while watching, a change is recorded within this time
UNSEEN_FLOOR = 512 * MiB  # synthetic rows smaller than this are not listed
# Synthetic rows stand for no folder: every label field is null, as on an
# unlabelled entry.
NO_LABEL = dict.fromkeys(("label", "category", "note", "label_source", "label_path"))


def size(value, signed=False):
    """Binary units, as the dashboard writes them: 12.4 GiB, +512 MiB."""
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    n, i = abs(value), 0
    while n >= 1024 and i < len(units) - 1:
        n /= 1024
        i += 1
    digits = 0 if i < 2 or n >= 100 else 1
    number = f"{n:.{digits}f}".removesuffix(".0")
    sign = "−" if value < 0 else "+" if signed and value > 0 else ""
    return f"{sign}{number} {units[i]}"


def when(ts):
    t = time.localtime(ts)
    return f"{time.strftime('%b', t)} {t.tm_mday} {t.tm_hour:02d}:{t.tm_min:02d}"


def ancestors(path):
    while path not in ("/", ""):
        path = path.rsplit("/", 1)[0] or "/"
        yield path


def pick(reasons):
    """The weakest (level, basis) of reasons; the first one listed at that level."""
    level, basis = reasons[0]
    for found, text in reasons[1:]:
        if RANK[found] > RANK[level]:
            level, basis = found, text
    return level, basis


def material(unseen, delta):
    """Whether an unseen part could change the number noticeably."""
    return unseen >= max(MiB, SHARE * abs(delta or 0))


# ---- facts gathered while the change list is built ----------------------------
class Facts:
    """What the node table says about readability, for every recorded path.

    unread: paths with unreadable items inside, and how many (current scan).
    skipped: paths holding a protected folder that is not allowed (kind s).
    revealed: paths readable only since inside the period (counted from then).
    opened: paths with such a newly readable folder inside.
    """

    def __init__(self):
        self.unread = {}
        self.skipped = set()
        self.revealed = set()
        self.opened = set()

    def node(self, path, kind, unreadable):
        if unreadable:
            self.unread[path] = unreadable
        if kind == "s":
            self.skipped.update(ancestors(path))

    def reveal(self, path):
        self.revealed.add(path)

    def finish(self):
        for path in self.revealed:
            if not any(a in self.revealed for a in ancestors(path)):
                self.opened.update(ancestors(path))

    def seen(self, conn, path, at):
        """Partial-walk reasons for one path."""
        out = []
        if path in self.revealed:
            later = first_after(conn, path, at)
            since = f" since {when(later[0])}" if later else ""
            out.append(("estimate", f"Readable only{since}; counted from then"))
        n = self.unread.get(path)
        if n:
            noun = "item" if n == 1 else "items"
            out.append(
                (
                    "estimate",
                    f"{n:,} {noun} inside can't be read; counts only what the scanner could read",
                )
            )
        if path in self.skipped:
            out.append(
                (
                    "estimate",
                    "Holds protected folders not allowed yet; they are not counted",
                )
            )
        if path in self.opened:
            out.append(
                (
                    "estimate",
                    "Items inside became readable; counted as unchanged before then",
                )
            )
        return out


class Scans:
    """Successful scans, to tell when a recorded change could have happened.

    A point is written by the scan that finished at its time. While the
    service watches (capacity samples every five minutes, no gap), FSEvents
    marks a change and the next incremental scan, at most about ten minutes
    later, records it. After a gap in watching (sleep or a stopped service),
    the first scan records what changed at any time during the gap. A full scan
    after macOS dropped file events records what FSEvents missed since the
    full scan before it.

    On Linux inotify watches only the recorded folders, each without its
    subfolders: a change deeper down is found when a scan next walks there,
    by the next full scan at the latest, so it may be from any time since the
    full scan before.
    """

    def __init__(self, conn):
        self.rows = conn.execute(
            "SELECT started,finished,kind,reason FROM scan WHERE status='ok' ORDER BY finished"
        ).fetchall()
        self.finished = [r[1] for r in self.rows]
        self.full = [r for r in self.rows if r[2] == "full"]
        self.full_finished = [r[1] for r in self.full]
        self.samples = [r[0] for r in conn.execute("SELECT ts FROM sample ORDER BY ts")]

    def resumed(self, a, b):
        """When watching last resumed between a and b after a pause (no sample
        for 15 minutes), or None when it never paused."""
        lo = bisect.bisect_right(self.samples, a)
        hi = bisect.bisect_left(self.samples, b)
        marks = [a, *self.samples[lo:hi], b]
        ends = [y for x, y in itertools.pairwise(marks) if y - x > NEAR]
        return ends[-1] if ends else None

    def since(self, ts):
        """(earliest time the change recorded at ts may have happened, why),
        or None when no scan wrote it or nothing earlier is known."""
        i = bisect.bisect_left(self.finished, ts)
        if i >= len(self.rows) or self.rows[i][1] != ts or i == 0:
            return None
        started, _, kind, reason = self.rows[i]
        if storage.LINUX:
            j = bisect.bisect_left(self.full_finished, ts)
            if j > 0:
                return (
                    self.full[j - 1][0],
                    "on Linux, where inotify does not watch every folder",
                )
        if kind == "full" and reason == "event_gap":
            j = bisect.bisect_left(self.full_finished, ts)
            if j > 0:
                return self.full[j - 1][0], "after macOS dropped file events"
        previous = self.rows[i - 1][0]
        back = self.resumed(previous, started)
        if back is not None and started - back <= WATCHED:
            return previous, "after a pause in watching (sleep or the service stopped)"
        # Watched since the scan before, or since watching resumed: FSEvents
        # marked the change and this scan followed within minutes.
        return max(previous, back or previous, started - WATCHED), None

    def compacted(self):
        return self.full_finished[-1] if self.full_finished else None


def first_after(conn, path, at):
    return conn.execute(
        "SELECT ts,COALESCE(attributed,bytes) FROM point WHERE path=? AND ts>? ORDER BY ts LIMIT 1",
        (path, at),
    ).fetchone()


def start_reasons(conn, scans, entry, at):
    """Reasons the start size of one entry may be off: a change found only
    after a pause in watching, or a start point thinned to hourly history."""
    path = entry["path"]
    later = first_after(conn, path, at)
    if later is None:
        return []
    ts, value = later
    base = entry.get("base") or 0
    unseen = abs(value - base)
    if not material(unseen, entry["delta"]):
        return []
    out = []
    found = scans.since(ts)
    if found and found[1] and found[0] < at - NEAR:
        out.append(
            (
                "estimate",
                f"Found at {when(ts)} {found[1]}; up to {size(unseen)} of it may predate the period",
            )
        )
    compacted = scans.compacted()
    hour_end = (at // 3600 + 1) * 3600
    if compacted and at < compacted - HOURLY_AFTER and ts < hour_end:
        out.append(
            (
                "estimate",
                f"Start size from hourly history; up to {size(unseen)} uncertain",
            )
        )
    return out


# ---- change entries ---------------------------------------------------------------
def entry_reasons(conn, scans, facts, entry, at, min_bytes, final=None):
    """(level, basis) reasons for one change entry; the weakest one wins."""
    change = entry.get("change")
    path = entry["path"]
    if change == "churn":
        old, new = entry.get("members_count") or (
            len(entry.get("moved_from", [])),
            len(entry.get("moved_to", [])),
        )
        reasons = [
            (
                "likely",
                f"{old} old and {new} new items paired by their name pattern; sizes scanned",
            )
        ]
        for member in entry.get("members") or ():
            reasons += facts.seen(conn, member, at)
        return reasons
    if change == "moved":
        reasons = [
            (
                "likely",
                "Paired as one move by name or contents within 1%; sizes scanned",
            )
        ]
        for member in (path, *entry.get("moved_from", [])):
            reasons += facts.seen(conn, member, at)
        return reasons
    if entry["kind"] == "gone":
        if final:
            text = (
                f"Shrank to {size(final)} and is no longer recorded; counted as deleted"
            )
            level = "estimate" if material(final, entry["delta"]) else "measured"
            reasons = [(level, text)]
        else:
            reasons = [("measured", "Recorded at the start; deleted since")]
    elif entry.get("new"):
        if material(min_bytes, entry["delta"]):
            text = f"Under {size(min_bytes)} or absent at the start; counted from zero"
            reasons = [("estimate", text)]
        else:
            text = f"New: under {size(min_bytes)} or absent at the start, scanned completely now"
            reasons = [("measured", text)]
    else:
        reasons = [("measured", "Scanned completely at both ends")]
    if entry.get("delta_bound"):
        reasons.append(
            (
                "estimate",
                "Start recorded only by du (clones in full): at most what its subfolders changed and what it holds directly",
            )
        )
    if entry.get("via_move"):
        reasons.append(("likely", "Leaves out a move Diskline inferred inside it"))
    if entry["kind"] != "gone":
        reasons += facts.seen(conn, path, at)
    if path not in facts.revealed:
        reasons += start_reasons(conn, scans, entry, at)
    return reasons


def annotate(conn, sources, facts, at, min_bytes):
    """Set certainty and basis on each listed change entry, in place."""
    scans = Scans(conn)
    for entry in sources:
        final = None
        if entry["kind"] == "gone" and not entry.get("change"):
            row = conn.execute(
                "SELECT bytes FROM point WHERE path=? ORDER BY ts DESC LIMIT 1",
                (entry["path"],),
            ).fetchone()
            final = row[0] if row else None
        entry["certainty"], entry["basis"] = pick(
            entry_reasons(conn, scans, facts, entry, at, min_bytes, final)
        )
    return sources


def via_moves(info, sources):
    """Mark listed folders whose change leaves out an inferred move: those
    between a Moved entry's two ends and their common ancestor."""
    listed = {s["path"]: s for s in sources}
    for entry in info.values():
        if entry.get("change") != "moved":
            continue
        here = set(ancestors(entry["path"]))
        for old in entry.get("moved_from", []):
            there = set(ancestors(old))
            for path in here ^ there:
                if path in listed:
                    listed[path]["via_move"] = True


# ---- synthetic rows: what no scanned folder explains -------------------------------
def nearest(conn, ts):
    """The capacity sample closest to ts, if one is within NEAR of it."""
    rows = conn.execute(
        """SELECT * FROM (SELECT ts,total,used,free FROM sample WHERE ts<=? ORDER BY ts DESC LIMIT 1)
           UNION ALL SELECT * FROM (SELECT ts,total,used,free FROM sample WHERE ts>? ORDER BY ts LIMIT 1)""",
        (ts, ts),
    ).fetchall()
    rows = [r for r in rows if abs(r[0] - ts) <= NEAR]
    return min(rows, key=lambda r: abs(r[0] - ts)) if rows else None


def size_change(conn, at, scanned_at):
    """The whole volume's scanned change by attributed size (each block once)
    from the last scan at or before at to the scan that finished at
    scanned_at, or None when either scan did not record it (scans from before
    it was recorded, or a volume without clone details)."""
    start = conn.execute(
        """SELECT attributed FROM scan WHERE status='ok' AND finished<=?
           ORDER BY finished DESC, id DESC LIMIT 1""",
        (at,),
    ).fetchone()
    end = conn.execute(
        """SELECT attributed FROM scan WHERE status='ok' AND finished=?
           ORDER BY id DESC LIMIT 1""",
        (scanned_at,),
    ).fetchone()
    if start is None or end is None or start[0] is None or end[0] is None:
        return None
    return end[0] - start[0]


def volume_name():
    name = storage.VOLUME_NAME
    return name[:1].upper() + name[1:]


def unseen_basis(used, scanned, by_size, grew):
    if storage.LINUX:
        # No clones or snapshots: Size and du are the same.
        return f"{volume_name()} used {size(used, True)}, scanned folders {size(scanned, True)}. " + (
            "Where Diskline can't see: unreadable folders, deleted files still open"
            if grew
            else "Freed where Diskline can't see: unreadable folders, deleted files that were held open"
        )
    if by_size:
        return f"Data volume used {size(used, True)}, scanned folders {size(scanned, True)} by Size (each block once). " + (
            "Where Diskline can't see: local snapshots, unreadable or protected folders, deleted files still open, or edited clones, whose shared part Size estimates"
            if grew
            else "Freed where Diskline can't see (snapshots, unreadable folders), or edited clones, whose shared part Size estimates"
        )
    # du counts every clone in full: copying one adds to it while the disk
    # uses nothing more, and deleting one takes from it while nothing is freed.
    return f"Data volume used {size(used, True)}, scanned folders {size(scanned, True)} by du, which counts every clone in full (sizes were not measured at both ends). " + (
        "Deleted clones free nothing, so this may be them; or where Diskline can't see: local snapshots, unreadable or protected folders, deleted files still open"
        if grew
        else "New clones take no space, so this may be them; or freed where Diskline can't see (snapshots, unreadable folders)"
    )


def unseen_rows(conn, at, scanned, scanned_by_size=False):
    """Synthetic change rows for the period from the five-minute samples.

    - unseen (unknown): the Data volume's used change minus the scanned
      change, by attributed size (each block once, recorded with every scan)
      when it is known at both ends, else the root's history (scanned): by
      Size too when scanned_by_size, else by du, which counts every clone in full. Both ends are compared at the same
      moments: the sample at or before the baseline, which is what the folder
      history holds at the baseline too (sleep or a stopped service leaves
      both at the last moment before the gap), and the sample nearest the
      last scan, so changes since that scan do not count as unseen. Listed
      from 512 MiB either way; the summary keeps the amount however small.
    - volumes (measured): the change of the container's other volumes (total
      less Data used and free), as macOS reports it, from the same start
      sample to the latest one. Also listed from 512 MiB.
    """
    empty = {"unseen": None, "unseen_basis": None, "other_volumes": None}
    start = conn.execute(
        "SELECT ts,total,used,free FROM sample WHERE ts<=? ORDER BY ts DESC LIMIT 1",
        (at,),
    ).fetchone() or nearest(conn, at)
    latest = conn.execute(
        "SELECT ts,total,used,free FROM sample ORDER BY ts DESC LIMIT 1"
    ).fetchone()
    if start is None or latest is None or latest[0] <= start[0]:
        return [], dict(empty)
    rows, summary = [], dict(empty)
    scanned_at = conn.execute(
        "SELECT MAX(finished) FROM scan WHERE status='ok'"
    ).fetchone()[0]
    end = nearest(conn, scanned_at) if scanned_at else None
    by_size = size_change(conn, at, scanned_at) if scanned_at else None
    if by_size is not None:
        scanned = by_size
    by_size_known = by_size is not None or (scanned is not None and scanned_by_size)
    if scanned is not None and end is not None and end[0] > start[0]:
        used = end[2] - start[2]
        unseen = used - scanned
        basis = "attributed" if by_size_known else "bytes"
        summary["unseen"], summary["unseen_basis"] = unseen, basis
        if abs(unseen) >= UNSEEN_FLOOR:
            grew = unseen > 0
            rows.append(
                {
                    "path": None,
                    "parent": None,
                    "kind": "unseen",
                    "synthetic": True,
                    "name": "Not seen in any scanned folder"
                    if grew
                    else "Freed outside scanned folders",
                    "bytes": None,
                    "base": None,
                    "new": False,
                    "change": None,
                    "delta": unseen,
                    **NO_LABEL,
                    "spark": [],
                    "certainty": "unknown",
                    "scanned_basis": basis,
                    "basis": unseen_basis(used, scanned, by_size_known, grew),
                }
            )
    if storage.LINUX:  # total less used and free is the root reserve there
        return rows, summary
    other = (latest[1] - latest[2] - latest[3]) - (start[1] - start[2] - start[3])
    summary["other_volumes"] = other
    if abs(other) >= UNSEEN_FLOOR:
        rows.append(
            {
                "path": None,
                "parent": None,
                "kind": "volumes",
                "synthetic": True,
                "name": "Other volumes",
                "bytes": latest[1] - latest[2] - latest[3],
                "base": start[1] - start[2] - start[3],
                "new": False,
                "change": None,
                "delta": other,
                **NO_LABEL,
                "spark": [
                    [ts, total - used - free]
                    for ts, total, used, free in conn.execute(
                        "SELECT ts,total,used,free FROM sample WHERE ts>=? ORDER BY ts",
                        (start[0],),
                    )
                ],
                "certainty": "measured",
                "basis": "macOS reported it for the disk's other volumes (swap, sleep image, system, your own); Diskline can't see which files",
            }
        )
    return rows, summary


# ---- hidden space -------------------------------------------------------------------
def hidden_space(result):
    """Set certainty and basis on the hidden-space ledger's parts, purgeable
    space, swap and the other volumes, in place. Returns result."""
    for part in result.get("parts", []):
        part["certainty"], part["basis"] = hidden_part(part)
    if result.get("residual") is not None:
        result["certainty"] = "measured"
        result["basis"] = f"{volume_name()} used (df) minus the scanned total"
    else:
        result["certainty"], result["basis"] = (
            "unknown",
            "Waiting for a sample and a scan",
        )
    purge = result.get("purgeable")
    if purge is not None:
        if purge.get("bytes") is None:
            purge["certainty"], purge["basis"] = "unknown", "macOS did not report it"
        else:
            purge["certainty"] = "measured"
            purge["basis"] = "macOS reported it (capacity for important use minus free)"
    swap = result.get("swap")
    if swap is not None:
        swap["certainty"], swap["basis"] = (
            "measured",
            "macOS reported it (vm.swapusage)",
        )
    box = result.get("container")
    if box:
        box["certainty"], box["basis"] = (
            "measured",
            "macOS reported it (diskutil apfs list)",
        )
        for volume in box.get("volumes", []):
            volume["certainty"] = "measured"
            volume["basis"] = "macOS reported it (diskutil apfs list); not scanned"
    return result


def hidden_part(part):
    key = part.get("key")
    if key == "unreadable":
        if not part.get("count"):
            return "measured", "The scanner read every folder it reached"
        return (
            "unknown",
            "The scanner was denied these folders; their sizes are unknown",
        )
    if key == "protected":
        if not part.get("count"):
            return "measured", "No protected folder is waiting to be allowed"
        return "unknown", "Not read until you allow them; sizes are unknown"
    if key == "snapshots":
        if part.get("count") is None:
            return "unknown", "diskutil and tmutil did not list snapshots"
        if not part["count"]:
            return "measured", "diskutil and tmutil list none"
        return (
            "unknown",
            "Listed by diskutil and tmutil; macOS gives their sizes only to root",
        )
    if key == "mounts":
        if part.get("count") is None:
            return "unknown", "/proc/self/mountinfo could not be read"
        return "measured", "Listed in /proc/self/mountinfo; the scanner counts each folder once"
    if key == "open_deleted" and storage.LINUX:
        if part.get("bytes") is None:
            return "unknown", "/proc could not be read"
        if part.get("capped"):
            return "estimate", "Listed from /proc; more than the residual, so capped to it"
        if part.get("logical_bytes"):
            return "estimate", "Listed from /proc; some sizes are logical, not allocated"
        return "measured", "Listed from /proc with allocated sizes; your processes only"
    if key == "open_deleted":
        if part.get("bytes") is None:
            return "unknown", "lsof did not answer"
        if part.get("capped"):
            return "estimate", "Listed by lsof; more than the residual, so capped to it"
        if part.get("logical_bytes"):
            return "estimate", "Listed by lsof; some sizes are logical, not allocated"
        return "measured", "Listed by lsof with allocated sizes; your processes only"
    if key == "unexplained":
        if part.get("bytes") is None:
            return "unknown", "Waiting for a sample and a scan"
        return "unknown", "What is left of the residual; Diskline can't see where it is"
    return "unknown", "Not measured"
