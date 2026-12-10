"""Fold change pairs that are not new data into one entry.

Two kinds of pairs read as growth plus shrink in a plain change list:

- churn: items replaced by siblings whose names differ only in a random or
  version part, such as a mktemp suffix (code_sign_clone.6EVaet and
  code_sign_clone.ZhpLH4), a UUID, a hex hash, a cache id or a version
  number. They become one entry for the folder and name pattern, e.g.
  ~/.cache/uv/archive-v0/*, whose delta is the net change of the group:
  a cache that grew while replacing its items still shows that growth.
- moved: a deleted and a new item within 1% of each other's size that are
  the same thing at a new place: a folder renamed in its folder with the same
  recorded contents, or an item moved to another folder under the same name
  (with the same recorded contents when it is a folder). Unrelated names never
  pair, however close the sizes: many folders hold items of similar size.

Folded entries carry change ("churn" or "moved"), moved_from (old paths) and
moved_bytes (bytes that left them); churn entries add pattern and moved_to
(the present members). Entries below the folded ones are explained by them
and are dropped.
"""

from __future__ import annotations

import bisect
import collections
import re

MOVE_SHARE = 0.01  # sizes within 1% match as a move
SIMILAR = 0.5  # random tokens sharing more of their characters are not random
NEAR_COPIES = 0.1  # share of checked pairs that may look alike by chance
FULL_CHECK = 64  # larger groups compare each name with its sorted neighbours
LISTED = 20  # paths kept in moved_from and moved_to
# Names too common to show that one folder moved to another.
GENERIC = {
    ".git",
    ".venv",
    "build",
    "cache",
    "caches",
    "contents",
    "data",
    "deriveddata",
    "dist",
    "node_modules",
    "out",
    "target",
    "tmp",
    "venv",
}

# Name pieces: a UUID, a version number, or a run of letters, digits and _.
PIECE = re.compile(
    r"(?P<uuid>[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})"
    r"|(?P<ver>(?<![\d.])\d+(?:\.\d+)+)"
    r"|(?P<tok>[A-Za-z0-9_]+)"
)
HEX = re.compile(r"(?=.*\d)(?=.*[a-fA-F])[0-9a-fA-F]{8,}")
# Plain words: Title or lower case, camel case (optionally ending in one
# capital, as in ProjectA), capitals, each with trailing digits, or digits
# then a word.
WORD = re.compile(
    r"[A-Z]?[a-z]+\d*|[a-z]+(?:[A-Z][a-z]+)+[A-Z]?\d*|(?:[A-Z][a-z]+)+[A-Z]?\d*"
    r"|[A-Z]+\d*|\d+[A-Z]?[a-z]+"
)
PLACEHOLDER = re.compile(r"\0[a-z]+\d*\0")


def parent(path):
    head = path.rsplit("/", 1)[0]
    return head or "/"


def basename(path):
    return path.rsplit("/", 1)[1]


def ancestors(path):
    while path != "/":
        path = parent(path)
        yield path


def random_part(part):
    """A mktemp-style piece: 6+ characters mixing cases or digits."""
    if len(part) < 6 or part.isdigit():
        return False
    if part.isalpha() and part.islower():
        return len(part) >= 20  # e.g. Xcode's DerivedData suffix
    if part.isalpha() and part.isupper():
        return len(part) >= 12
    if WORD.fullmatch(part):
        return False
    rest = part[1:] if part[0].isupper() else part
    classes = (
        any(c.islower() for c in rest)
        + any(c.isupper() for c in rest)
        + any(c.isdigit() for c in rest)
    )
    return classes >= 2


def shape(name):
    """(key, variable pieces) where key is name with random-looking pieces
    replaced by placeholders, or None when nothing in name looks random.
    A name made only of random pieces, such as a uv cache id, is one piece."""
    out, pieces, at = [], [], 0
    for match in PIECE.finditer(name):
        out.append(name[at : match.start()])
        kind, text = match.lastgroup, match.group()
        if kind == "tok":
            if text.isdigit():
                kind = "num" if len(text) >= 6 else None
            elif HEX.fullmatch(text):
                kind = "hex"
            elif any(random_part(p) for p in text.split("_")):
                kind = "rand"
            else:
                kind = None
        if kind is None:
            out.append(text)
        else:
            size = "" if kind in ("uuid", "ver") else str(len(text))
            out.append(f"\0{kind}{size}\0")
            pieces.append((kind, text))
        at = match.end()
    out.append(name[at:])
    if not pieces:
        return None
    key = "".join(out)
    # A cache id such as yz4l61PD-Y7E1728 or s3-8EHoiIWDMTj0W is one random
    # piece, however its separators split it.
    literal = re.sub(r"[^A-Za-z0-9]", "", PLACEHOLDER.sub("", key))
    if (
        key != f"\0rand{len(name)}\0"
        and re.fullmatch(r"[A-Za-z0-9_-]{12,}", name)
        and any(c.isdigit() for c in name)
        and len(literal) <= 3
        and all(kind in ("rand", "hex", "num") for kind, _ in pieces)
    ):
        return f"\0rand{len(name)}\0", [("rand", name)]
    return key, pieces


def pattern(key):
    return PLACEHOLDER.sub("*", key)


def similar(a, b):
    """Whether two names share a random piece too closely to be random."""
    for (kind, x), (_, y) in zip(a, b):
        if kind in ("uuid", "ver"):
            continue
        if sum(p == q for p, q in zip(x, y)) > SIMILAR * len(x):
            return True
    return False


def unrelated(members):
    """Checked pairs of names differ in each random piece, as random names do;
    names like cache.ab12CD and cache.ab12CE are kept apart. Large groups
    compare each name with its neighbours in name order and in reversed-name
    order, where near-copies sort, and allow a few pairs to look alike by
    chance."""
    if len(members) <= FULL_CHECK:
        pairs = (
            (members[i], members[j])
            for i in range(len(members))
            for j in range(i + 1, len(members))
        )
    else:
        orders = (
            sorted(members, key=lambda m: m[0]),
            sorted(members, key=lambda m: m[0][::-1]),
        )
        pairs = (
            (order[i], order[i + step])
            for order in orders
            for step in (1, 2)
            for i in range(len(order) - step)
        )
    checked = alike = 0
    for a, b in pairs:
        checked += 1
        alike += similar(a[1], b[1])
    return alike <= NEAR_COPIES * checked


def fold(deltas, info):
    """Fold churn, then moves, in place. deltas maps path to bytes changed;
    info maps path to its entry (kind, bytes, base, new, parent)."""
    for step in (fold_churn, fold_moves):
        prune(deltas, info, step(deltas, info))


def prune(deltas, info, absorbed):
    """Drop folded members and everything below them, keeping folded entries."""
    if not absorbed:
        return
    for path in [
        p for p in info if p in absorbed or any(a in absorbed for a in ancestors(p))
    ]:
        if info[path].get("change") is None:
            del info[path]
            deltas.pop(path, None)


def fold_churn(deltas, info):
    groups = collections.defaultdict(list)
    for path, entry in info.items():
        if path == "/" or entry.get("change"):
            continue
        if not (entry["new"] or entry["kind"] == "gone"):
            continue
        found = shape(basename(path))
        if found is None:
            continue
        key, pieces = found
        literal = re.sub(r"[^A-Za-z0-9]", "", PLACEHOLDER.sub("", key))
        if not literal and any(
            kind == "rand" and not any(c.isdigit() for c in text)
            for kind, text in pieces
        ):
            continue  # a bare word-like name, e.g. a CamelCase folder
        groups[entry["parent"], key].append((path, pieces))
    # Groups with the same folder and pattern (e.g. ids of 12 and 16
    # characters) become one entry.
    folded = collections.defaultdict(list)
    for (where, key), members in sorted(groups.items()):
        gone = [p for p, _ in members if info[p]["kind"] == "gone"]
        new = [p for p, _ in members if info[p]["new"]]
        if gone and new and unrelated(members):
            folded[where, pattern(key)].append((gone, new))
    absorbed = set()
    for (where, text), parts in folded.items():
        path = where.rstrip("/") + "/" + text
        if path in info:
            continue  # a real entry has this name
        gone = sorted(p for g, _ in parts for p in g)
        new = sorted(p for _, n in parts for p in n)
        moved = sum(info[p]["base"] or 0 for p in gone)
        present = sum(info[p]["bytes"] for p in new)
        biggest = max(new, key=lambda p: (info[p]["bytes"], p))
        info[path] = {
            "path": path,
            "parent": where,
            "kind": info[biggest]["kind"],
            "bytes": present,
            "base": moved,
            "new": False,
            "change": "churn",
            "pattern": text,
            "moved_from": gone[:LISTED],
            "moved_to": new[:LISTED],
            "moved_bytes": moved,
            # Every member, for the certainty rules; space.changes drops these.
            "members": gone + new,
            "members_count": (len(gone), len(new)),
        }
        deltas[path] = present - moved
        absorbed.update(gone)
        absorbed.update(new)
    return absorbed


def fold_moves(deltas, info):
    def root(path, flag):
        above = info.get(info[path]["parent"])
        return not (above and flag(above))

    gone = sorted(
        (
            p
            for p, e in info.items()
            if e["kind"] == "gone"
            and e.get("change") is None
            and (e["base"] or 0) > 0
            and root(p, lambda a: a["kind"] == "gone")
        ),
        key=lambda p: (-info[p]["base"], p),
    )
    new = [
        p
        for p, e in info.items()
        if e["new"]
        and e.get("change") is None
        and e["bytes"] > 0
        and root(p, lambda a: a["new"])
    ]
    children = collections.defaultdict(set)
    for path, entry in info.items():
        if path != "/":
            children[entry["parent"]].add(basename(path))
    # Candidates sorted by size per bucket: same folder and a child name
    # (renames), or the same name (moves). Lookups only read a size window.
    buckets = collections.defaultdict(list)
    for path in new:
        size = info[path]["bytes"]
        where = info[path]["parent"]
        for child in children.get(path, ()):
            buckets["in", where, child].append((size, path))
        buckets["as", basename(path)].append((size, path))
    for bucket in buckets.values():
        bucket.sort()

    def same_contents(a, b):
        left, right = children.get(a, set()), children.get(b, set())
        if not left and not right:
            return None  # nothing recorded below either
        return bool(left & right) and len(left & right) >= 0.75 * len(left | right)

    def window(key, size):
        bucket = buckets.get(key, ())
        lo = bisect.bisect_left(bucket, (int(size * (1 - MOVE_SHARE)), ""))
        hi = size / (1 - MOVE_SHARE)
        for now, path in bucket[lo:]:
            if now > hi:
                break
            yield path

    taken, absorbed = set(), set()
    for old in gone:
        size, name, where = info[old]["base"], basename(old), info[old]["parent"]
        found = set()
        for child in children.get(old, ()):
            found.update(window(("in", where, child), size))
        if name.casefold() not in GENERIC:
            found.update(window(("as", name), size))
        best = None
        for path in found - taken:
            now = info[path]["bytes"]
            if abs(now - size) > MOVE_SHARE * max(size, now):
                continue
            contents = same_contents(old, path)
            if info[path]["parent"] == where:
                # A rename needs recorded contents to show it is the same folder.
                if not contents or path == old:
                    continue
            elif basename(path) != name or contents is False:
                continue
            elif contents is None and info[path]["kind"] != "f":
                continue  # a folder shows it moved only by its recorded contents
            score = (-abs(now - size), path)
            if best is None or score > best[0]:
                best = (score, path)
        if best is None:
            continue
        path = best[1]
        taken.add(path)
        now = info[path]["bytes"]
        info[path] = dict(
            info[path],
            base=size,
            new=False,
            change="moved",
            moved_from=[old],
            moved_bytes=size,
        )
        deltas[path] = now - size
        # Folders between each end and their common ancestor no longer carry
        # the move: the old side did not shrink and the new side holds only
        # the net change.
        here, there = set(ancestors(path)), set(ancestors(old))
        for anc in there - here:
            if anc in info:
                deltas[anc] += size
                if info[anc]["base"] is not None:
                    info[anc]["base"] -= size
        for anc in here - there:
            if anc in info:
                deltas[anc] -= size
                if info[anc]["base"] is not None:
                    info[anc]["base"] += size
        absorbed.add(old)
        absorbed.add(path)
    return absorbed
