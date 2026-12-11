"""Stale build outputs: regenerable folders next to a project file.

A table of project types, after kondo's and npkill's
(https://github.com/tbillington/kondo, kondo-lib/src/lib.rs;
https://github.com/voidcosmos/npkill, docs/profiles.md): marker files in a
project folder name the build-output folders next to them, e.g. target next
to Cargo.toml. Each output has a tier, as StorageRadar's Safe / Caution /
Dangerous and poo's junk ... review tiers do:

  safe    pure outputs and caches a build recreates (target, .gradle, .next).
  review  generic names or environment state that can hold hand-made files
          (build, dist, bin, .venv, Pods, .terraform).

Candidates are folders the scanner recorded (at least 16 MiB), found and
removed by the hardened folders-rule path (folders.py): the project and the
folder itself untouched for N days, no .git inside, untracked by git, no open
files, identity checks, the holding folder and the per-run caps. On top of
that a folder is an output only when a type claims it: its marker is a
regular file in the parent folder (and, for some types, a file the tool
writes is inside it, as npkill checks pyvenv.cfg, PEP 405). Only the
outermost output counts, nothing inside node_modules (the node_modules
rule's), never the project folder itself and never a folder holding a
project file of its own. A review-tier folder must also be ignored by git in
a repository, and outside one hold what its tool writes.
"""

from __future__ import annotations

import fnmatch
import os
import stat
import sys
from collections import namedtuple

import cleanup
import folders

# name: as shown; markers: files in the project folder (globs allowed);
# safe/review: output folders next to them, relative paths (project/target)
# or globs (cmake-build-*); contains: an output counts only when it holds one
# of these entries its tool writes; evidence: entries its tool writes that a
# review-tier output outside a git repository must hold (in a repository,
# being ignored by git is the evidence). An entry ending in / is a folder with
# something in it, any other a regular file (see holds). A review-tier output
# outside a repository stays when one of the types claiming it has neither.
Type = namedtuple("Type", "name markers safe review contains evidence", defaults=({},))
TYPES = (
    # Cargo writes CACHEDIR.TAG and .rustc_info.json into target, Maven
    # target/classes and target/maven-status.
    Type(
        "Cargo", ("Cargo.toml",), ("target",), (), {"target": ("CACHEDIR.TAG", ".rustc_info.json")}
    ),
    Type("Maven", ("pom.xml",), ("target",), (), {"target": ("classes/", "maven-status/")}),
    Type("sbt", ("build.sbt",), ("target", "project/target"), (), {}),
    # Gradle compiles into build/classes (JVM), build/kotlin (Kotlin) or
    # build/intermediates (Android).
    Type(
        "Gradle",
        ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"),
        (".gradle",),
        ("build",),
        {},
        {"build": ("classes/", "kotlin/", "intermediates/")},
    ),
    # CMake's own cache file marks a build tree (CLion's cmake-build-debug too).
    Type(
        "CMake",
        ("CMakeLists.txt",),
        ("cmake-build-*",),
        ("build",),
        {"cmake-build-*": ("CMakeCache.txt",), "build": ("CMakeCache.txt",)},
    ),
    Type("Swift PM", ("Package.swift",), (".build",), (), {}),
    Type("Zig", ("build.zig",), ("zig-cache", ".zig-cache", "zig-out"), (), {}),
    Type("Dart", ("pubspec.yaml",), (".dart_tool",), ("build",), {}),
    Type("Elixir", ("mix.exs",), ("_build",), ("deps",), {}),
    Type("Stack", ("stack.yaml",), (".stack-work",), (), {}),
    Type(
        "Cabal",
        ("cabal.project", "*.cabal"),
        ("dist-newstyle",),
        (),
        {"dist-newstyle": ("cache/",)},
    ),
    # NuGet restore writes project.assets.json into obj (npkill's dotnet
    # check); dotnet build writes bin/<configuration>.
    Type(
        ".NET",
        ("*.csproj", "*.fsproj"),
        (),
        ("bin", "obj"),
        {"obj": ("project.assets.json",)},
        {"bin": ("Debug/", "Release/")},
    ),
    # Every virtual environment holds pyvenv.cfg (PEP 405).
    Type(
        "Python",
        (
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            "requirements*.txt",
            "Pipfile",
            "tox.ini",
            "noxfile.py",
        ),
        (".tox", ".nox", ".pytest_cache", ".mypy_cache", ".ruff_cache"),
        (".venv", "venv"),
        {".venv": ("pyvenv.cfg",), "venv": ("pyvenv.cfg",)},
    ),
    # Nitro writes nitro.json into .output (npkill's check); a Next.js static
    # export puts _next into out.
    Type(
        "JavaScript",
        ("package.json",),
        (".next", ".nuxt", ".output", ".svelte-kit", ".angular", ".turbo", ".parcel-cache"),
        ("dist", "out"),
        {".output": ("nitro.json",)},
        {"out": ("_next/",)},
    ),
    # terraform init writes providers (plugins before 0.13) and modules, and
    # .terraform/terraform.tfstate for a configured backend.
    Type(
        "Terraform",
        ("*.tf", ".terraform.lock.hcl"),
        (),
        (".terraform",),
        {},
        {".terraform": ("providers/", "plugins/", "modules/", "terraform.tfstate")},
    ),
    Type("CocoaPods", ("Podfile",), (), ("Pods",), {"Pods": ("Manifest.lock",)}),
)
KINDS = {kind.name: kind for kind in TYPES}
TIERS = ("safe", "review")
# Project files of other tools: a folder directly holding one of these or a
# marker above is a project of its own, not output (Makefile is not one: CMake
# writes it into its build folders).
OTHER_PROJECT_FILES = (
    "go.mod",
    "Gemfile",
    "composer.json",
    "deno.json",
    "meson.build",
    "BUILD.bazel",
    "MODULE.bazel",
    "WORKSPACE",
    "flake.nix",
    "*.sln",
)
# Project files a tool writes into its own output: Next.js writes
# .next/package.json ({"type": "commonjs"}).
WRITES = {".next": ("package.json",)}
LIST_ENTRIES = 20_000  # entries read from a folder; more: cannot be read
CLAIMED = 4000  # recorded outputs claimed per preview or run


def outputs(tiers=TIERS):
    """(type, relative path, tier) for every output of the given tiers."""
    return [
        (t, rel, tier)
        for t in TYPES
        for tier in tiers
        for rel in (t.safe if tier == "safe" else t.review)
    ]


def last_names():
    """Exact last names and globs of every output, for the recorded-folder
    query (none holds a GLOB character other than the globs' *)."""
    names = {rel.rsplit("/", 1)[-1] for _, rel, _ in outputs()}
    return sorted(n for n in names if "*" not in n), sorted(n for n in names if "*" in n)


def matches(pattern, name):
    return fnmatch.fnmatchcase(name, pattern) if "*" in pattern else name == pattern


Listing = namedtuple("Listing", "files dirs other")


def listing(parts, cache):
    """Listing of the names directly in a home-relative folder, without
    following symbolic links: regular files, folders and the rest (symbolic
    links and the like); None when it cannot be read or holds more than
    LIST_ENTRIES entries."""
    if parts in cache:
        return cache[parts]
    found = None
    try:
        with cleanup.open_directory(parts) as fd, os.scandir(fd) as entries:
            files, dirs, other = set(), set(), set()
            for n, entry in enumerate(entries):
                if n >= LIST_ENTRIES:
                    raise OverflowError
                if entry.is_file(follow_symlinks=False):
                    files.add(entry.name)
                elif entry.is_dir(follow_symlinks=False):
                    dirs.add(entry.name)
                else:
                    other.add(entry.name)
            found = Listing(frozenset(files), frozenset(dirs), frozenset(other))
    except (OSError, ValueError, OverflowError):
        found = None
    cache[parts] = found
    return found


def holds(parts, entries, cache):
    """True when the folder at parts holds one of entries, as its tool writes
    them: a name ending in / is a folder with something in it other than
    .DS_Store, any other name a regular file."""
    inside = listing(parts, cache)
    if inside is None:
        return False
    for entry in entries:
        if not entry.endswith("/"):
            if entry in inside.files:
                return True
            continue
        if entry[:-1] in inside.dirs:
            sub = listing(parts + (entry[:-1],), cache)
            if sub is not None and (sub.files | sub.dirs | sub.other) - {".DS_Store"}:
                return True
    return False


def has_marker(kind, files):
    return any(any(matches(m, f) for f in files) for m in kind.markers)


PROJECT_FILES = tuple(
    cleanup.fold(p) for p in [m for kind in TYPES for m in kind.markers] + list(OTHER_PROJECT_FILES)
)


def project_file(found, written=()):
    """True when a Listing holds a project file: any type's marker or another
    tool's (OTHER_PROJECT_FILES), as a regular file or a symbolic link, in any
    case (cargo.toml on a case-insensitive volume is Cargo.toml). Regular
    files named in written (what a tool writes there itself) do not count."""
    names = {n for n in found.files if n not in written} | found.other
    return any(
        fnmatch.fnmatchcase(cleanup.fold(name), p) if "*" in p else cleanup.fold(name) == p
        for name in names
        for p in PROJECT_FILES
    )


def claims(parts, cache):
    """[(type, relative path, tier)] of the types that claim the folder at
    home-relative parts as build output: the marker is a regular file in the
    project folder, and what the type expects inside is there (holds)."""
    found = []
    for kind, rel, tier in outputs():
        tail = rel.split("/")
        project = parts[: -len(tail)]
        if not project or len(parts) <= len(tail):
            continue
        if not all(matches(p, n) for p, n in zip(tail, parts[-len(tail) :])):
            continue
        around = listing(project, cache)
        if around is None or not has_marker(kind, around.files):
            continue
        wanted = kind.contains.get(rel)
        if wanted and not holds(parts, wanted, cache):
            continue
        found.append((kind, rel, tier))
    return found


def holds_own(parts):
    """True when Diskline's own folders are inside the folder at parts: its
    checkout, its state and the Python environment it runs in (a .venv)."""
    folded = [cleanup.fold(p) for p in parts]
    for own in (cleanup.PROJECT, cleanup.STATE, sys.prefix):
        mine = cleanup.inside_home(own)
        if mine and [cleanup.fold(p) for p in mine][: len(folded)] == folded:
            return True
    return False


def recorded():
    """Recorded folders whose last name is an output's, at least two levels
    under home and not inside node_modules (the node_modules rule's), a hidden
    folder, Library, Applications or Public: (home-relative parts, recorded
    bytes), largest first, and whether the row limit cut the list. Names match
    case-sensitively (GLOB), so Xcode's Build is not build."""
    import space

    exact, globs = last_names()
    terms = ["rel GLOB ?" for _ in exact] + ["(rel GLOB ? AND rel NOT GLOB ?)" for _ in globs]
    values = ["*/" + n for n in exact] + [v for g in globs for v in ("*/" + g, f"*/{g}/*")]
    home = space.home_key()
    with cleanup.db() as conn:
        rows = conn.execute(
            f"""WITH r AS (SELECT path, bytes, substr(path, ?) AS rel FROM node
                    WHERE kind='d' AND substr(path, 1, ?) = ?)
                SELECT path, bytes FROM r
                WHERE ({" OR ".join(terms)})
                  AND rel NOT GLOB 'node_modules/*' AND rel NOT GLOB '*/node_modules/*'
                  AND rel NOT GLOB '.*/*' AND rel NOT GLOB '*/.*/*'
                  AND lower(rel) NOT GLOB 'library/*'
                  AND lower(rel) NOT GLOB 'applications/*'
                  AND lower(rel) NOT GLOB 'public/*'
                ORDER BY bytes DESC LIMIT ?""",
            (len(home) + 2, len(home) + 1, home + "/", *values, folders.NODE_ROWS),
        ).fetchall()
    found = []
    for path, size in rows:
        parts = tuple(path[len(home) + 1 :].split("/"))
        if "node_modules" in parts or len(parts) < 2:
            continue
        if parts[-1] in exact or any(fnmatch.fnmatchcase(parts[-1], g) for g in globs):
            found.append((parts, size or 0))
    return found, len(rows) >= folders.NODE_ROWS


def claimed(cache, limit=CLAIMED, result=None):
    """Recorded outputs in eligible places, each once: dicts with parts,
    marker (the project folder), artifact (relative path), types, tier and
    recorded bytes, plus kept: why a claimed folder is left alone (or None).
    The outermost output wins: a folder inside another output is not one.
    Folders in places never cleaned are not read at all. With result, a list
    cut by its limits sets result["limited"]."""
    import space

    allowed = space.allowed()
    names = {rel.rsplit("/", 1)[-1] for _, rel, _ in outputs()}
    listed = []
    rows, full = recorded()
    for parts, size in rows:
        if len(listed) >= limit:
            full = True
            break
        # Checked before anything is read: Library, hidden and locked folders,
        # app bundles and Diskline's own folders (node_excluded of a folder
        # holds for every folder inside it).
        if folders.node_excluded(parts[:-1], allowed) or holds_own(parts):
            continue
        found = claims(parts, cache)
        if not found:
            continue
        # The longest match names the project folder: x/project/target is
        # sbt's when x holds build.sbt.
        rel = max((r for _, r, _ in found), key=len)
        found = [claim for claim in found if claim[1] == rel]
        marker = parts[: -len(rel.split("/"))]
        if any(
            any(matches(n, parts[i - 1]) for n in names) and claims(parts[:i], cache)
            for i in range(2, len(parts))
        ):
            continue  # inside another build output
        tier = "review" if any(t == "review" for _, _, t in found) else "safe"
        inside = listing(parts, cache)
        if inside is None:
            kept = "Cannot read the folder"
        elif project_file(inside, WRITES.get(rel, ())):
            kept = "Holds a project file"
        else:
            kept = None
        listed.append(
            {
                "parts": parts,
                "marker": marker,
                "artifact": rel,
                "types": sorted({kind.name for kind, _, _ in found}),
                "tier": tier,
                "recorded": size,
                "kept": kept,
            }
        )
    if full and result is not None:
        result["limited"] = True
    return listed


def evidence_kept(item, cache):
    """Why a review-tier output outside a git repository stays, or None: it
    must hold what its tool writes (contains or evidence in TYPES, see holds),
    and every type claiming it must name something (pubspec.yaml next to
    build.gradle: Gradle's classes say nothing about Dart's build)."""
    wanted = set()
    for name in item["types"]:
        kind = KINDS[name]
        own = set(kind.contains.get(item["artifact"], ())) | set(
            kind.evidence.get(item["artifact"], ())
        )
        if not own:
            return "Not in a git repository"
        wanted |= own
    return None if holds(item["parts"], sorted(wanted), cache) else "No build files inside"


def project_of(marker, cache):
    """(project, in a repository) of an output whose project file is in the
    folder marker: the nearest folder up with .git (folders.project_root);
    else the nearest folder above marker holding a project file, but never
    one directly in home (a stray package.json in ~/Developer would join
    every project below it); else marker."""
    project, repo = folders.project_root(marker)
    if repo:
        return project, True
    for depth in range(len(marker) - 1, 1, -1):
        found = listing(marker[:depth], cache)
        if found is not None and project_file(found):
            return marker[:depth], False
    return marker, False


def candidates(cache, result=None):
    """claimed() plus each output's project (where activity counts, see
    project_of) and whether it is in a git repository. A review-tier output
    outside a repository also needs what its tool writes inside."""
    listed = claimed(cache, result=result)
    for item in listed:
        item["project"], item["repo"] = project_of(item["marker"], cache)
        if not item["kept"] and item["tier"] == "review" and not item["repo"]:
            item["kept"] = evidence_kept(item, cache)
    return listed


def git_checked(items):
    """Sets item["git"] on the outputs not kept that have none yet: why git
    keeps it (None: it may go), asked once per repository for all of its
    outputs (folders.git_kept_all), not once per output; None outside one."""
    ask = {}
    for item in items:
        if item["kept"] or "git" in item:
            continue
        if item["repo"]:
            ask.setdefault(item["project"], []).append(item)
        else:
            item["git"] = None
    for project, group in ask.items():
        for item, why in zip(group, folders.git_kept_all(project, group)):
            item["git"] = why


def under_projects(listed):
    """{project: the outputs below it}, over every project of listed, so each
    project's outputs are found without going through all of them."""
    roots = {item["project"] for item in listed}
    under = {root: [] for root in roots}
    for item in listed:
        parts = item["parts"]
        for depth in range(1, len(parts)):
            if parts[:depth] in roots:
                under[parts[:depth]].append(item)
    return under


def pruned(root, under):
    """Relative paths of the outputs under a project folder (under: those
    below it) that its survey leaves to their own: those not kept, and that
    git lets go (git_checked). An output that is kept, or that git keeps
    (tracked, or in the review tier not ignored), is project content, so
    changes in it count as the project's."""
    git_checked(under)
    return tuple(
        sorted({i["parts"][len(root) :] for i in under if not i["kept"] and not i["git"]})
    )


def find(tiers, now, cutoff, budget, result, aside=None):
    """Build outputs a folders rule of these tiers would remove, and with a
    report dict in aside also those of the other tiers that pass the same
    checks (shown in a preview, never removed). The rule's own folders are
    surveyed first with the rule's budget, exactly as a run does; the others
    after them with their own budget, reporting into aside. Returns (found,
    shown).

    A project is the nearest folder up with .git (a whole monorepo), else the
    nearest folder above with a project file, not one in home (project_of). It is idle
    when nothing in it changed for N days outside node_modules and its
    removable outputs; each output must also be idle inside, own every entry
    and hold no repository."""
    cache = {}
    listed = candidates(cache, result)
    result["scope_exists"] = bool(listed)
    found, shown, projects, prunes = [], [], {}, {}
    under = under_projects(listed)
    passes = [(True, found, result, budget)]
    if aside is not None:
        passes.append((False, shown, aside, folders.Budget()))
    for included, bucket, report, walk in passes:
        for item in listed:
            if (item["tier"] in tiers) != included:
                continue
            parts = item["parts"]
            if walk.left <= 0 or len(bucket) >= 2 * folders.MAX_FOLDERS:
                report["limited"] = True
                continue
            if item["kept"]:
                folders.skip(report, parts, item["kept"])
                continue
            root, repo = item["project"], item["repo"]
            if root not in prunes:
                prunes[root] = pruned(root, under[root])
            if item["git"]:
                folders.skip(report, parts, item["git"])
                continue
            try:
                with cleanup.open_directory(parts[:-1]) as parent:
                    st = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                    if (
                        not stat.S_ISDIR(st.st_mode)
                        or st.st_uid != os.getuid()
                        or st.st_dev != os.fstat(parent).st_dev
                    ):
                        continue
                if root not in projects:
                    projects[root] = folders.project_survey(root, cutoff, walk, prunes[root])
                idle = projects[root]
                if idle.state != "old":
                    folders.tally(report, idle, parts)
                    continue
                own = folders.survey_at(
                    parts, (st.st_dev, st.st_ino), cutoff, walk, **folders.NODE_CHECK
                )
            except FileNotFoundError:
                continue
            except (OSError, ValueError):
                report["unreadable"] += 1
                continue
            if own is None:
                continue
            if own.state != "old":
                folders.tally(report, own, parts)
                continue
            touched = max(own.newest, idle.newest)
            bucket.append(
                {
                    "parts": parts,
                    "sig": (st.st_dev, st.st_ino),
                    "bytes": own.size,
                    "touched": touched,
                    "project": root,
                    "repo": repo,
                    "git": None,
                    "prune": prunes[root],
                    "marker": item["marker"],
                    "artifact": item["artifact"],
                    "types": item["types"],
                    "tier": item["tier"],
                    "reason": f"Project untouched for {int((now - touched) // folders.DAY)} days",
                }
            )
    return found, shown


def summary(listed, others, tiers):
    """Preview fields: the folders grouped by project (largest first), each
    with its outputs (included: whether this rule removes it), and totals per
    tier. listed and others are preview entries (folders.shown_entry)."""
    groups, totals = {}, {t: {"bytes": 0, "folders": 0, "included": t in tiers} for t in TIERS}
    for entry, included in [(e, True) for e in listed] + [(e, False) for e in others]:
        group = groups.setdefault(
            entry["project"],
            {
                "path": entry["project"],
                "types": set(),
                "bytes": 0,
                "included_bytes": 0,
                "touched": 0,
                "folders": [],
            },
        )
        group["types"].update(entry["types"])
        group["bytes"] += entry["bytes"]
        group["included_bytes"] += entry["bytes"] if included else 0
        group["touched"] = max(group["touched"], entry["touched"])
        group["folders"].append(
            {
                "path": entry["path"],
                "name": entry["artifact"],
                "bytes": entry["bytes"],
                "tier": entry["tier"],
                "touched": entry["touched"],
                "types": entry["types"],
                "included": included,
            }
        )
        totals[entry["tier"]]["bytes"] += entry["bytes"]
        totals[entry["tier"]]["folders"] += 1
    projects = sorted(groups.values(), key=lambda g: (-g["bytes"], g["path"]))
    for group in projects:
        group["types"] = sorted(group["types"])
        group["folders"].sort(key=lambda f: (-f["bytes"], f["name"]))
    return {"projects": projects, "tiers": totals, "included_tiers": list(tiers)}


def scope_info(spec):
    """cleanup_rules fields of a build-outputs scope: its tiers and, per
    project type, the markers and the outputs of those tiers."""
    tiers = spec["tiers"]
    types = []
    for kind in TYPES:
        names = [rel for owner, rel, _ in outputs(tiers) if owner is kind]
        if names:
            types.append({"type": kind.name, "markers": list(kind.markers), "folders": names})
    return {"tiers": list(tiers), "project_types": types}


def target(key, spec):
    """cleanup_targets entry: recorded outputs in eligible places that pass
    the checks on their contents and place, by tier, without checking
    activity or git (a preview does that)."""
    listed = [i for i in candidates({}) if not i["kept"]]
    tiers = spec["tiers"]
    mine = [i for i in listed if i["tier"] in tiers]
    by_tier = {t: {"folders": 0, "recorded_bytes": 0} for t in TIERS}
    for item in listed:
        by_tier[item["tier"]]["folders"] += 1
        by_tier[item["tier"]]["recorded_bytes"] += item["recorded"]
    return {
        "scope": key,
        "name": spec["name"],
        "kind": "folders",
        "present": bool(mine),
        "folders": len(mine),
        "tiers": list(tiers),
        "by_tier": by_tier,
        "paths": [
            {
                "path": folders.display(i["parts"]),
                "bytes": i["recorded"],
                "project": folders.display(i["marker"]),
                "types": i["types"],
                "tier": i["tier"],
            }
            for i in mine[:10]
        ],
        "recorded_bytes": sum(i["recorded"] for i in mine),
        "note": spec.get("note", ""),
    }
