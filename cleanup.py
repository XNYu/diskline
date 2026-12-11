from __future__ import annotations

import contextlib
import ctypes
import datetime
import fcntl
import fnmatch
import json
import os
import re
import secrets
import shlex
import signal
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
import unicodedata
import uuid
from pathlib import Path

from storage import (
    HOME,
    HOME_LINK,
    LINUX,
    PROJECT,
    STATE,
    WorkerHealth,
    db,
    records,
    status,
)

# Named scopes keep rule input separate from filesystem paths.
#   files:   Diskline removes old files matching the patterns under fixed roots.
#   command: the tool's own cleanup command runs. Some caches must not be edited
#            by hand (uv: "it's never safe to modify the cache directly").
# Targets and notes follow the tools' documentation and GetSetMac's Clean disk catalog.
#   folders: Diskline removes whole folders of regenerable data untouched for N days.
# Disk images of Docker Desktop, OrbStack and Colima; pruning frees space inside them.
DOCKER_DATA = (
    "Library/Containers/com.docker.docker/Data",
    "Library/Group Containers/HUAQ24HBR6.dev.orbstack/data",
    ".colima",
)
SCOPES = {
    "npm_logs": {
        "kind": "files",
        "name": "npm logs",
        "roots": (".npm/_logs",),
        "patterns": ("*.log",),
    },
    "pip_wheels": {
        "kind": "files",
        "name": "pip build cache",
        "roots": ("Library/Caches/pip/wheels",),
        "patterns": ("*.whl",),
    },
    "brew_downloads": {
        "kind": "files",
        "name": "Homebrew downloads",
        "roots": ("Library/Caches/Homebrew/downloads",),
        "patterns": (
            "*--*.tar.gz",
            "*--*.tar.xz",
            "*--*.zip",
            "*--*.bottle.tar.gz",
            "*--*.bottle.tar.zst",
        ),
    },
    "diagnostic_reports": {
        "kind": "files",
        "name": "Diagnostic reports",
        "roots": ("Library/Logs/DiagnosticReports",),
        "patterns": ("*.ips", "*.crash", "*.diag"),
    },
    "uv_cache": {
        "kind": "command",
        "name": "uv cache",
        "program": "uv",
        "args": ("cache", "prune"),
        "targets": (".cache/uv", "Library/Caches/uv"),
        "note": "Removes only unreferenced entries. Waits for a running uv to finish.",
    },
    "npm_cache": {
        "kind": "command",
        "name": "npm cache",
        "program": "npm",
        "args": ("cache", "verify"),
        "targets": (".npm/_cacache",),
        "note": "Verifies the cache and reclaims data it no longer needs.",
    },
    "unavailable_simulators": {
        "kind": "command",
        "name": "Unavailable simulators",
        "program": "/usr/bin/xcrun",
        "args": ("simctl", "delete", "unavailable"),
        "targets": ("Library/Developer/CoreSimulator/Devices",),
        "note": "Deletes only simulators whose runtime is uninstalled and can no longer boot.",
    },
    # https://docs.brew.sh/Manpage#cleanup-options-formulacask-
    "brew_cleanup": {
        "kind": "command",
        "name": "Homebrew cleanup",
        "program": "brew",
        "args": ("cleanup", "--prune={days}"),
        # Read-only: lists what cleanup would remove and how much it frees.
        "dry_run": ("cleanup", "--dry-run", "--prune={days}"),
        # Without HOMEBREW_NO_AUTOREMOVE, brew cleanup also uninstalls formulae
        # that were installed only as dependencies and are no longer needed.
        "env": {"HOMEBREW_NO_AUTOREMOVE": "1", "HOMEBREW_NO_AUTO_UPDATE": "1"},
        "targets": ("Library/Caches/Homebrew",),
        "days": True,
        "note": "Removes cached downloads older than N days, old versions of installed formulae and casks, and stale locks. Installed formulae stay: dependency autoremove and auto-update are turned off. Old versions cannot be switched back to afterwards.",
    },
    # https://docs.docker.com/reference/cli/docker/builder/prune/
    "docker_build_cache": {
        "kind": "command",
        "name": "Docker build cache",
        "program": "docker",
        "program_dirs": (".docker/bin", ".orbstack/bin", ".rd/bin"),
        "args": ("builder", "prune", "--all", "--force", "--filter", "until={hours}h"),
        "targets": DOCKER_DATA,
        "days": True,
        "needs": "docker",
        "note": "Removes build cache not used for N days; the next build is slower. Skipped while Docker is not running; Diskline never starts it.",
    },
    # https://docs.docker.com/reference/cli/docker/system/prune/
    "docker_unused": {
        "kind": "command",
        "name": "Docker unused data",
        "program": "docker",
        "program_dirs": (".docker/bin", ".orbstack/bin", ".rd/bin"),
        "args": ("system", "prune", "--force", "--filter", "until={hours}h"),
        "targets": DOCKER_DATA,
        "days": True,
        "needs": "docker",
        "note": "Removes stopped containers, unused networks and untagged images created more than N days ago, and unused build cache. A stopped container's files go with it. Tagged images and volumes stay. Skipped while Docker is not running.",
    },
    # https://pnpm.io/cli/store#prune
    "pnpm_store": {
        "kind": "command",
        "name": "pnpm store",
        "program": "pnpm",
        "program_dirs": ("Library/pnpm",),
        "args": ("store", "prune"),
        "targets": ("Library/pnpm/store", ".local/share/pnpm/store"),
        "note": "Removes packages no project references. pnpm downloads them again if a project needs them later.",
    },
    # Folders rules remove whole folders untouched for N days (folders.py).
    # https://help.apple.com/xcode/mac/current/en.lproj/deva52afe8a4.html
    "xcode_derived_data": {
        "kind": "folders",
        "name": "Xcode DerivedData",
        "roots": ("Library/Developer/Xcode/DerivedData",),
        "note": "Project folders Xcode has not written to for N days. Xcode recreates them from source on the next build or index. Folders with files open are skipped.",
    },
    # https://developer.apple.com/forums/thread/812408
    "xcode_device_support": {
        "kind": "folders",
        "name": "Old Xcode device support",
        "roots": tuple(
            f"Library/Developer/Xcode/{os_name} DeviceSupport"
            for os_name in ("iOS", "watchOS", "tvOS", "visionOS")
        ),
        "version": r"(?:^| )(\d+(?:\.\d+)+)(?: |$)",
        "keep_newest": True,
        "note": "Debug symbols copied from devices. Keeps every folder of the newest OS version of each platform. Xcode copies them again when a device on a removed version connects, which takes a few minutes.",
    },
    # https://docs.gradle.org/current/userguide/directory_layout.html#dir:gradle_user_home:cache_cleanup
    "gradle_wrapper": {
        "kind": "folders",
        "name": "Old Gradle distributions",
        "roots": (".gradle/wrapper/dists",),
        "match": r"gradle-(?P<version>.+)-(?:bin|all)",
        "used_by": (".gradle/caches/{version}", ".gradle/daemon/{version}"),
        "note": "Wrapper downloads whose Gradle version has not run for N days. The wrapper downloads them again when a project needs them. Gradle cleans its own caches, so they are left to it.",
    },
    # https://playwright.dev/docs/browsers#managing-browser-binaries
    "playwright_browsers": {
        "kind": "folders",
        "name": "Old Playwright browsers",
        "roots": ("Library/Caches/ms-playwright",),
        "match": r"(?P<group>[a-z][a-z0-9_]*)-(?P<version>\d+)",
        "keep_newest": True,
        "registry": "playwright",
        "note": "Browser builds installed more than N days ago that no installed Playwright package lists (Playwright's .links folder). Keeps the newest build of each browser. npx playwright install gets one back.",
    },
    # https://pptr.dev/browsers-api
    "puppeteer_browsers": {
        "kind": "folders",
        "name": "Old Puppeteer browsers",
        "roots": (".cache/puppeteer",),
        "depth": 2,
        "match": r"[a-z0-9_]+-(?P<version>\d[0-9.]*)",
        "keep_newest": True,
        "note": "Browser builds installed more than N days ago. Keeps the newest build of each browser. A project that needs a removed build gets it back with npx puppeteer browsers install.",
    },
    "stale_node_modules": {
        "kind": "folders",
        "name": "Stale node_modules",
        "roots": (),
        "finder": "node_modules",
        "where": "node_modules in idle projects",
        "note": "node_modules of at least 16 MiB where nothing, in the project or inside node_modules, has changed for N days. Run npm, pnpm or yarn install to get it back. Hidden folders, Library, app bundles, locked folders, node_modules tracked by git and node_modules holding a git repository are left alone.",
    },
    # Build outputs next to a project file (builds.py, after kondo and npkill).
    # Two tiers, one scope each, so the review tier is a separate opt-in rule.
    "build_outputs": {
        "kind": "folders",
        "name": "Stale build outputs",
        "roots": (),
        "finder": "build_outputs",
        "tiers": ("safe",),
        "where": "Build outputs in idle projects",
        "note": "Build outputs and caches of at least 16 MiB next to their project file (target by Cargo.toml or pom.xml, .gradle, .build, .next, .pytest_cache and more) where nothing in the project or inside has changed for N days. The next build recreates them. Hidden folders, Library, app bundles, locked folders, folders tracked by git and folders holding a git repository or a project file are left alone. Generic folders such as build, dist, bin and .venv are only listed; the review rule removes them.",
    },
    "build_outputs_review": {
        "kind": "folders",
        "name": "Stale build outputs (review)",
        "roots": (),
        "finder": "build_outputs",
        "tiers": ("review",),
        "where": "Generic build folders and environments in idle projects",
        "note": "Folders with generic names or environment state (build, dist, out, bin, obj, deps, .venv, venv, Pods, .terraform) next to the project file that makes them outputs, in projects where nothing has changed for N days. They can hold hand-made files, so each must hold no project file of its own and, in a repository, be ignored by git; outside one it must hold what its tool writes (a Debug folder in bin, providers in .terraform), and dist, deps and Dart's build stay. Get them back with the tool: the build, uv sync or pip install, pod install, terraform init, mix deps.get.",
    },
}
# Linux offers the scopes that exist there, with Linux paths. Xcode,
# simulators, Homebrew and diagnostic reports are
# macOS-only and not offered.
LINUX_SCOPES = {
    "npm_logs": {},
    "pip_wheels": {"roots": (".cache/pip/wheels",)},
    "uv_cache": {"targets": (".cache/uv",)},
    "npm_cache": {},
    "docker_build_cache": {
        "targets": ("/var/lib/docker", ".local/share/docker"),
        "program_dirs": (".docker/bin",),
    },
    "docker_unused": {
        "targets": ("/var/lib/docker", ".local/share/docker"),
        "program_dirs": (".docker/bin",),
    },
    "pnpm_store": {
        "program_dirs": (".local/share/pnpm",),
        "targets": (".local/share/pnpm/store",),
    },
    "gradle_wrapper": {},
    "playwright_browsers": {"roots": (".cache/ms-playwright",)},
    "puppeteer_browsers": {},
    "stale_node_modules": {
        "note": "node_modules of at least 16 MiB where nothing, in the project or inside node_modules, has changed for N days. Run npm, pnpm or yarn install to get it back. Hidden folders, node_modules tracked by git and node_modules holding a git repository are left alone.",
    },
    "build_outputs": {
        "note": "Build outputs and caches of at least 16 MiB next to their project file (target by Cargo.toml or pom.xml, .gradle, .build, .next, .pytest_cache and more) where nothing in the project or inside has changed for N days. The next build recreates them. Hidden folders, folders tracked by git and folders holding a git repository or a project file are left alone. Generic folders such as build, dist, bin and .venv are only listed; the review rule removes them.",
    },
    "build_outputs_review": {},
}
CATALOG = SCOPES  # every scope, macOS-only ones included
if LINUX:
    SCOPES = {key: CATALOG[key] | change for key, change in LINUX_SCOPES.items()}
CUSTOM = "custom"
MAX_FILES = 200
MAX_ENTRIES = 25000
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
COMMAND_TIMEOUT = 1800
COMMAND_RUNNING = "Command running"  # reason of a command's pending audit row
# A rule's default schedule: every N hours, files rules hourly, the others daily.
INTERVAL = {"files": 3600, "command": 86400, "folders": 86400}
# How often a rule runs: every N hours, daily or weekly at a local time, or only
# when asked. Columns in storage.RULE_SCHEDULE_COLUMNS.
FREQUENCIES = ("every", "daily", "weekly", "manual")
SCHEDULE = ("frequency", "every_hours", "at_time", "weekday", "on_ac", "idle_min", "above_gib")
CLOCK = re.compile(r"([01][0-9]|2[0-3]):[0-5][0-9]")
POWER_SUPPLY = Path("/sys/class/power_supply")
# Rules asked to run now. The scheduler takes them on its next pass, through
# the same checks and locks as a scheduled run; WAKE starts that pass early.
FORCED = set()
FORCED_LOCK = threading.Lock()
WAKE = threading.Event()
# Per-run byte cap in MiB: files and command rules, then folders rules.
CAP_MIB = {"files": 2048, "command": 2048, "folders": 65536}
# Could-free estimates: a rule's is worked out again at most this often (sooner
# once it is saved or has run), one scheduler pass spends at most ESTIMATE_PASS
# seconds starting them, and a tool's dry run is stopped after DRY_RUN_TIMEOUT.
ESTIMATE_EVERY = 4 * 3600
ESTIMATE_PASS = 60
DRY_RUN_TIMEOUT = 120
# brew cleanup --dry-run: "This operation would free approximately 1.2GB of disk
# space." Homebrew's units are binary (1 GB = 1024**3 bytes).
WOULD_FREE = re.compile(r"would free approximately ([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?B)\b")
# The service runs under launchd with a minimal PATH, so tools are looked up here.
SYSTEM_BIN = ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin")
# A custom root must name a disposable folder: some folder on its path contains one of
# these whole words (CachedData, GPUCache, Code Cache, logs, DerivedData, build). Whole
# words keep Logic, Logseq, templates and builder out.
DISPOSABLE = {
    "cache",
    "caches",
    "cached",
    "log",
    "logs",
    "tmp",
    "temp",
    "crash",
    "crashes",
    "crashpad",
    "derived",
    "build",
    "builds",
}
WORDS = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
# Custom roots never reach personal documents, credentials or synced data.
DENY_TOP = {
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
    ".aws",
    ".kube",
}
DENY_LIBRARY = {
    "Mobile Documents",
    "CloudStorage",
    "Keychains",
    "Mail",
    "Messages",
    "Containers",
    "Group Containers",
    "Photos",
    "Safari",
    "Accounts",
    "Cookies",
    "Preferences",
}
DENY_NESTED = set()  # folded home-relative prefixes a custom root cannot be under
if LINUX:
    # No Library on Linux. The XDG folders, credentials and the Trash stay out.
    DENY_TOP = {
        "Desktop",
        "Documents",
        "Downloads",
        "Pictures",
        "Videos",
        "Music",
        "Public",
        "Templates",
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker",
        ".password-store",
    }
    DENY_NESTED = {
        (".local", "share", "trash"),
        (".local", "share", "keyrings"),
        (".config", "gh"),
    }


def kind(rule):
    return "files" if rule["scope"] == CUSTOM else SCOPES[rule["scope"]]["kind"]


def roots(rule):
    if rule["scope"] == CUSTOM:
        return (rule["root"],)
    return SCOPES[rule["scope"]]["roots"]


def patterns(rule):
    if rule["scope"] == CUSTOM:
        return tuple(json.loads(rule["patterns"]))
    return SCOPES[rule["scope"]]["patterns"]


def shown(rel):
    return rel if rel.startswith("/") else "~/" + rel


def where(paths):
    """Sibling folders read as their parent and names: ~/A · x, y."""
    parents = {p.rsplit("/", 1)[0] for p in paths}
    if len(paths) == 1 or len(parents) != 1:
        return " · ".join(shown(p) for p in paths)
    names = ", ".join(p.rsplit("/", 1)[1] for p in paths)
    return f"{shown(parents.pop())} · {names}"


def scope_list():
    listed = []
    for key, spec in SCOPES.items():
        entry = {"id": key, "name": spec["name"], "kind": spec["kind"]}
        if spec["kind"] == "files":
            entry |= {
                "paths": [shown(r) for r in spec["roots"]],
                "where": where(spec["roots"]),
                "patterns": list(spec["patterns"]),
            }
        elif spec["kind"] == "folders":
            entry |= {
                "paths": [shown(r) for r in spec["roots"]],
                "where": spec.get("where") or where(spec["roots"]),
                "uses_days": True,
            }
            if spec.get("finder") == "build_outputs":
                import builds

                entry |= builds.scope_info(spec)
        else:
            entry |= {
                "paths": [shown(t) for t in spec["targets"]],
                "command": command_line(spec),
                "uses_days": spec.get("days", False),
            }
        entry["note"] = spec.get("note", "")
        entry["cap_max"] = CAP_MIB[spec["kind"]]
        listed.append(entry)
    listed.append(
        {
            "id": CUSTOM,
            "name": "Custom folder",
            "kind": "files",
            "custom": True,
            "note": (
                "A folder in your home folder with a folder like cache, logs, tmp or build on its path. Not Documents, Desktop, Downloads, Pictures, the Trash, credentials or inside a git repository."
                if LINUX
                else "A folder in your home folder with a folder like cache, logs, tmp or build on its path. Not Documents, Desktop, Downloads, Pictures, iCloud, credentials or inside a git repository."
            ),
            "cap_max": CAP_MIB["files"],
        }
    )
    return listed


def shaped(row):
    """A rule row as callers see it: on_ac as true or false, and every_hours
    filled in with the kind's interval when the rule keeps the default."""
    rule = dict(row)
    rule["on_ac"] = bool(rule["on_ac"])
    if rule["frequency"] == "every" and rule["every_hours"] is None:
        rule["every_hours"] = default_hours(rule)
    return rule


def default_hours(rule):
    spec = CATALOG.get(rule["scope"])
    return INTERVAL[spec["kind"] if spec else "files"] // 3600


def rules():
    with db() as conn:
        return [shaped(r) for r in conn.execute("SELECT * FROM rule ORDER BY name,id")]


def get_rule(rule_id):
    with db() as conn:
        row = conn.execute("SELECT * FROM rule WHERE id=?", (rule_id,)).fetchone()
    if row is None:
        raise ValueError("Rule not found")
    return shaped(row)


@contextlib.contextmanager
def exclusive():
    with (STATE / "cleanup.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def inside_home(path):
    try:
        return Path(path).resolve().relative_to(HOME.resolve()).parts
    except ValueError:
        return None


def custom_root(root):
    """Validate a custom root and return it relative to home."""
    if not isinstance(root, str) or "\0" in root:
        raise ValueError("Enter a folder")
    text = root.strip()
    home = str(HOME)
    if text.startswith("~/"):
        rel = text[2:]
    elif text.startswith(home + "/"):
        rel = text[len(home) + 1 :]
    elif LINUX and text.startswith(HOME_LINK + "/"):  # /home/me when it is a link
        rel = text[len(HOME_LINK) + 1 :]
    else:
        raise ValueError("Folder must be inside your home folder, starting with ~/")
    parts = rel.strip("/").split("/")
    if any(p in ("", ".", "..") for p in parts) or len(parts) > 24:
        raise ValueError("Invalid folder path")
    # APFS is case- and normalization-insensitive by default: ~/documents is ~/Documents.
    key = tuple(fold(p) for p in parts)
    if key[0] in {fold(p) for p in DENY_TOP}:
        raise ValueError("Personal and credential folders are not allowed")
    if ".git" in key:
        raise ValueError("Folder cannot be inside a git repository")
    if any(key[: len(deny)] == deny for deny in DENY_NESTED):
        raise ValueError("The Trash, keyrings and credentials are not allowed")
    if LINUX:
        if len(key) < 2:
            raise ValueError("Choose a specific cache folder, e.g. ~/.cache/AppName")
    elif key[0] == "library":
        if len(key) < 3:
            raise ValueError(
                "Under Library, choose an app folder, e.g. ~/Library/Caches/AppName"
            )
        if key[1] in {fold(p) for p in DENY_LIBRARY} or key[1:3] == (
            "application support",
            "mobilesync",
        ):
            raise ValueError(
                "Mail, Messages, Keychains, iCloud and app data are not allowed"
            )
    elif len(key) < 2:
        raise ValueError("Choose a specific cache folder, e.g. ~/.cache/AppName")
    for own in (PROJECT, STATE):
        mine = inside_home(own)
        if mine is not None:
            mine = tuple(fold(p) for p in mine)
            if key[: len(mine)] == mine or mine[: len(key)] == key:
                raise ValueError("Folder overlaps Diskline's own folders")
    if not disposable(parts):
        raise ValueError(
            "Path must include a cache, log, temp, crash or build folder, e.g. cache, logs, tmp or build"
        )
    rel = "/".join(parts)
    if in_repository(rel):
        raise ValueError("Folder is inside a git repository")
    return rel


def fold(name):
    return unicodedata.normalize("NFC", name).casefold()


def disposable(parts):
    """True when a folder name on the path has a disposable word. Words split at
    punctuation and camel case before folding: GPUCache is GPU + Cache."""
    for part in parts:
        text = unicodedata.normalize("NFC", part)
        if any(fold(word) in DISPOSABLE for word in WORDS.findall(text)):
            return True
    return False


def in_repository(rel):
    """True when the folder or a folder above it, up to home, has a .git entry.
    Worktrees and submodules keep .git as a file, so any entry type counts.
    Home itself is not checked: a dotfiles repository at ~/.git would otherwise
    block every custom root; nested repositories are still skipped while walking."""
    parts = rel.split("/")
    for depth in range(1, len(parts) + 1):
        try:
            os.lstat(HOME.joinpath(*parts[:depth], ".git"))
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return True
        return True
    return False


def custom_patterns(value):
    if isinstance(value, str):
        # Also split on the fullwidth comma (U+FF0C) and ideographic comma (U+3001),
        # so patterns typed with a CJK input method still separate.
        value = re.split(r"[,，、\n]", value)
    if not isinstance(value, list):
        raise TypeError("Enter 1 to 8 file name patterns")
    value = [p.strip() if isinstance(p, str) else p for p in value]
    value = [p for p in value if p != ""]
    if not 1 <= len(value) <= 8:
        raise ValueError("Enter 1 to 8 file name patterns")
    for p in value:
        if not isinstance(p, str) or not 1 <= len(p) <= 64 or "/" in p or "\0" in p:
            raise ValueError(
                "Patterns cannot contain / and must be 64 characters or fewer"
            )
    return list(dict.fromkeys(value))


def save_rule(
    name,
    scope,
    days,
    cap_mib,
    below_gib,
    rule_id=None,
    version=None,
    *,
    root=None,
    patterns=None,
    frequency="every",
    every_hours=None,
    at_time=None,
    weekday=None,
    on_ac=False,
    idle_min=0,
    above_gib=0,
):
    if (
        not isinstance(name, str)
        or not 1 <= len(name.strip()) <= 60
        or (scope not in SCOPES and scope != CUSTOM)
    ):
        raise ValueError("Check the rule name and scope")
    cap_high = CAP_MIB["files" if scope == CUSTOM else SCOPES[scope]["kind"]]
    for value, low, high in (
        (days, 1, 3650),
        (cap_mib, 1, cap_high),
        (below_gib, 0, 1024),
    ):
        if type(value) is not int or not low <= value <= high:
            raise ValueError("Rule settings out of range")
    if scope == CUSTOM:
        root, patterns = custom_root(root), json.dumps(custom_patterns(patterns))
    elif root or patterns:
        raise ValueError("Folder and file names apply only to custom folders")
    else:
        root = patterns = None
    timing = schedule(frequency, every_hours, at_time, weekday, on_ac, idle_min, above_gib)
    values = (name.strip(), scope, days, cap_mib, below_gib, root, patterns, *timing)
    with exclusive(), db() as conn:
        if rule_id is None:
            rule_id = uuid.uuid4().hex
            conn.execute(
                """INSERT INTO rule(name,scope,days,cap_mib,below_gib,root,patterns,
                        frequency,every_hours,at_time,weekday,on_ac,idle_min,above_gib,id)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (*values, rule_id),
            )
        else:
            changed = conn.execute(
                """UPDATE rule SET name=?,scope=?,days=?,cap_mib=?,below_gib=?,root=?,patterns=?,
                        frequency=?,every_hours=?,at_time=?,weekday=?,on_ac=?,idle_min=?,above_gib=?,
                        enabled=0,last_run=0,estimate_bytes=NULL,estimate_at=0,
                        version=version+1 WHERE id=? AND version=?""",
                (*values, rule_id, version),
            ).rowcount
            if not changed:
                raise ValueError("Rule changed. Refresh and try again.")
    WAKE.set()  # the next scheduler pass works out what the rule could free
    return get_rule(rule_id)


def stored_schedule(rule_id, version):
    """A rule's schedule and conditions as stored (every_hours null: the kind's
    default), for a revision that must keep them."""
    with db() as conn:
        row = conn.execute("SELECT * FROM rule WHERE id=?", (rule_id,)).fetchone()
    if row is None or row["version"] != version:
        raise ValueError("Rule changed. Refresh and try again.")
    kept = {key: row[key] for key in SCHEDULE}
    kept["on_ac"] = bool(kept["on_ac"])
    return kept


def schedule(frequency, every_hours, at_time, weekday, on_ac, idle_min, above_gib):
    """Check a rule's schedule and conditions; the values to store, in SCHEDULE order.
    A field the frequency does not use must be left out (null)."""
    if type(frequency) is not str or frequency not in FREQUENCIES:
        raise ValueError("Frequency must be every, daily, weekly or manual")
    if frequency == "every":
        if every_hours is not None and (type(every_hours) is not int or not 1 <= every_hours <= 168):
            raise ValueError("Every must be 1 to 168 hours")
    elif every_hours is not None:
        raise ValueError("Hours apply only to every N hours")
    if frequency in ("daily", "weekly"):
        if type(at_time) is not str or not CLOCK.fullmatch(at_time):
            raise ValueError("Time must be HH:MM, 00:00 to 23:59")
    elif at_time is not None:
        raise ValueError("A time applies only to daily and weekly rules")
    if frequency == "weekly":
        if type(weekday) is not int or not 0 <= weekday <= 6:
            raise ValueError("Weekday must be 0 (Monday) to 6 (Sunday)")
    elif weekday is not None:
        raise ValueError("A weekday applies only to weekly rules")
    if type(on_ac) is not bool:
        raise ValueError("on_ac must be true or false")
    for value, high, what in ((idle_min, 1440, "Idle minutes"), (above_gib, 4096, "Target size")):
        if type(value) is not int or not 0 <= value <= high:
            raise ValueError(f"{what} must be 0 to {high}")
    if idle_min and LINUX:
        raise ValueError("Idle time is not available on Linux")
    return frequency, every_hours, at_time, weekday, int(on_ac), idle_min, above_gib


def slot_after(rule, ts):
    """A daily or weekly rule's first scheduled time after ts. Wall-clock time
    in the local zone: across a daylight saving change the slot stays at HH:MM;
    a time the change skips falls an hour later, a repeated one counts once."""
    hour, minute = map(int, rule["at_time"].split(":"))
    day = datetime.date.fromtimestamp(ts)
    for offset in range(9):
        date = day + datetime.timedelta(days=offset)
        if rule["frequency"] == "weekly" and date.weekday() != rule["weekday"]:
            continue
        slot = int(datetime.datetime(date.year, date.month, date.day, hour, minute).timestamp())
        if slot > ts:
            return slot
    raise ValueError("No scheduled time")  # unreachable: a week has every weekday


def next_due(rule):
    """When a rule is next due (epoch seconds), None for a manual rule. A time
    at or before now runs on the current pass. Every N hours counts from the last
    run; daily and weekly take the first slot after the last run (or after it was
    turned on), so slots missed while the Mac slept or was off fold into one run:
    that run sets last_run past all of them."""
    if rule["frequency"] == "manual":
        return None
    if rule["frequency"] == "every":
        return rule["last_run"] + (rule["every_hours"] or default_hours(rule)) * 3600
    return slot_after(rule, max(rule["last_run"], rule["enabled_at"]))


def due(rule, now):
    when = next_due(rule)
    return when is not None and when <= now


def on_ac_power():
    """True on mains power, False on battery, None when it cannot be told.
    A computer without a battery is always on mains power."""
    if LINUX:
        return linux_on_ac(POWER_SUPPLY)
    try:
        done = subprocess.run(
            ["/usr/bin/pmset", "-g", "ps"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode:
        return None
    source = re.search(r"drawing from '([^']+)'", done.stdout)
    if source:
        return source.group(1) == "AC Power"
    return None if "Battery" in done.stdout else True


def linux_on_ac(base):
    """From /sys/class/power_supply: on mains when a mains or USB supply is
    online, or when no system battery is discharging (none at all included)."""
    try:
        supplies = list(base.iterdir())
    except FileNotFoundError:
        return True
    except OSError:
        return None

    def read(supply, name):
        try:
            return (supply / name).read_text().strip()
        except OSError:
            return ""

    batteries = []
    for supply in supplies:
        kind = read(supply, "type")
        if kind == "Battery" and read(supply, "scope") != "Device":
            batteries.append(read(supply, "status"))
        elif kind in ("Mains", "USB", "USB_C", "USB_PD") and read(supply, "online") == "1":
            return True
    return "Discharging" not in batteries


def idle_seconds():
    """Seconds since the last keyboard, mouse or trackpad input (HIDIdleTime),
    or None when it cannot be read."""
    if LINUX:
        return None
    try:
        done = subprocess.run(
            ["/usr/sbin/ioreg", "-c", "IOHIDSystem", "-d", "4"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    found = re.search(r'"HIDIdleTime" = (\d+)', done.stdout or "")
    return int(found.group(1)) / 1e9 if found and not done.returncode else None


def target_bytes(rule):
    """The size the scanner recorded for a rule's targets, as targets() reports
    it (a custom rule: its root), or None when none of them is recorded."""
    if rule["scope"] == CUSTOM:
        return recorded(rule["root"])
    entry = target_entry(rule["scope"], SCOPES[rule["scope"]])
    if not any(p["bytes"] is not None for p in entry["paths"]):
        return None
    return entry["recorded_bytes"]


def held(rule):
    """Why a rule's conditions do not hold now, or None when all of them do."""
    from monitor import volume

    if rule["below_gib"] and volume()[2] >= rule["below_gib"] * 1024**3:
        return f"Free space is above {rule['below_gib']} GiB"
    if rule["on_ac"]:
        power = on_ac_power()
        if power is None:
            return "Power source unavailable"
        if not power:
            return "On battery"
    if rule["idle_min"]:
        idle = idle_seconds()
        if idle is None:
            return "Idle time unavailable"
        if idle < rule["idle_min"] * 60:
            return f"Idle under {rule['idle_min']} min"
    if rule["above_gib"]:
        size = target_bytes(rule)
        if size is None:
            return "Target size unknown"
        if size <= rule["above_gib"] * 1024**3:
            return f"Target under {rule['above_gib']} GiB"
    return None


def rule_list(now=None):
    """Rules with next_run (epoch seconds; null when off or manual, now when due)
    and waiting (why a due rule is held by a condition, else null)."""
    now = int(time.time()) if now is None else now
    listed = rules()
    for rule in listed:
        when = None
        if rule["enabled"] and (rule["scope"] == CUSTOM or rule["scope"] in SCOPES):
            when = next_due(rule)
        rule["next_run"] = None if when is None else max(when, now)
        rule["waiting"] = None
        if when is not None and when <= now:
            try:
                rule["waiting"] = held(rule)
            except (OSError, ValueError, IndexError, sqlite3.Error, subprocess.SubprocessError):
                rule["waiting"] = None
    return listed


def delete_rule(rule_id, version):
    with exclusive(), db() as conn:
        if not conn.execute(
            "DELETE FROM rule WHERE id=? AND version=?", (rule_id, version)
        ).rowcount:
            raise ValueError("Rule changed. Refresh and try again.")
    return {"deleted": rule_id}


def set_enabled(rule_id, version, enabled, actor=None):
    """Turn a rule on or off; a rule already in that state is left as it is.
    An agent's change is written to the history in the same transaction."""
    with exclusive(), db() as conn:
        row = conn.execute("SELECT * FROM rule WHERE id=?", (rule_id,)).fetchone()
        if row is None or row["version"] != version:
            raise ValueError(
                "Rule changed. Preview it again."
                if enabled
                else "Rule changed. Refresh and try again."
            )
        if row["enabled"] == int(enabled):
            return shaped(row)
        # enabled_at: a daily or weekly rule turned on waits for its next time.
        conn.execute(
            "UPDATE rule SET enabled=?,enabled_at=CASE WHEN ? THEN ? ELSE enabled_at END,version=version+1 WHERE id=?",
            (int(enabled), int(enabled), int(time.time()), rule_id),
        )
        rule = shaped(
            conn.execute("SELECT * FROM rule WHERE id=?", (rule_id,)).fetchone()
        )
        if actor:
            conn.execute(
                "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,?)",
                (
                    int(time.time()),
                    rule_id,
                    label(rule),
                    None,
                    "enabled" if enabled else "paused",
                    f"By {actor}",
                ),
            )
    return rule


def label(rule):
    """Where a rule acts, as the history shows it."""
    if kind(rule) == "command":
        return command_line(SCOPES[rule["scope"]], days=rule["days"])
    if kind(rule) == "folders":
        return SCOPES[rule["scope"]].get("where") or where(roots(rule))
    return where(roots(rule))


class Reviews:
    """Single-use tokens that tie enabling a rule to a preview of that exact
    version, so a rule only runs after its candidates were shown."""

    SECONDS = 600

    def __init__(self):
        self.tokens = {}
        self.lock = threading.Lock()

    def issue(self, rule):
        token = secrets.token_urlsafe(24)
        with self.lock:
            now = time.monotonic()
            self.tokens = {k: v for k, v in self.tokens.items() if v[2] > now}
            self.tokens[token] = (rule["id"], rule["version"], now + self.SECONDS)
        return token

    def consume(self, token, rule_id, version):
        with self.lock:
            entry = self.tokens.pop(token, None) if isinstance(token, str) else None
        if not entry or entry[:2] != (rule_id, version) or entry[2] < time.monotonic():
            raise ValueError("Preview expired. Preview the rule again.")


@contextlib.contextmanager
def open_directory(parts, *, root=None):
    fd = os.open(HOME if root is None else root, DIRECTORY_FLAGS)
    try:
        for part in parts:
            if part in ("", ".", "..") or "/" in part:
                raise ValueError("Invalid folder")
            child = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def signature(st):
    return (
        st.st_dev,
        st.st_ino,
        st.st_ctime_ns,
        st.st_mtime_ns,
        st.st_size,
        st.st_blocks,
    )


def eligible(st, device, cutoff):
    return (
        stat.S_ISREG(st.st_mode)
        and st.st_dev == device
        and st.st_uid == os.getuid()
        and st.st_nlink == 1
        and st.st_mtime < cutoff
        and st.st_size > 0
    )


def candidates(rule, now):
    wanted = patterns(rule)
    cap = rule["cap_mib"] * 1024**2
    result = {
        "files": [],
        "bytes": 0,
        "visited": 0,
        "limited": False,
        "unreadable": 0,
        "scope_exists": False,
        "repository": False,
    }

    def walk(fd, base, prefix, device):
        with os.scandir(fd) as entries:
            for entry in entries:
                if (
                    result["visited"] >= MAX_ENTRIES
                    or len(result["files"]) >= MAX_FILES
                    or result["bytes"] >= cap
                ):
                    result["limited"] = True
                    return
                result["visited"] += 1
                name = entry.name
                if fold(name) == ".git":
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                    if st.st_dev != device:
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        if len(prefix) >= 32:
                            result["limited"] = True
                            continue
                        sub = os.open(name, DIRECTORY_FLAGS, dir_fd=fd)
                        try:
                            if not has_git(
                                sub
                            ):  # nested repositories are skipped whole
                                walk(sub, base, (*prefix, name), device)
                        finally:
                            os.close(sub)
                        continue
                    if not any(
                        fnmatch.fnmatchcase(name, p) for p in wanted
                    ) or not eligible(st, device, now - rule["days"] * 86400):
                        continue
                    size = st.st_blocks * 512
                    if result["bytes"] + size > cap:
                        result["limited"] = True
                        continue
                    result["bytes"] += size
                    result["files"].append(
                        {
                            "root": base,
                            "path": "/".join((*prefix, name)),
                            "bytes": size,
                            "modified": int(st.st_mtime),
                            "sig": signature(st),
                        }
                    )
                except OSError:
                    result["unreadable"] += 1

    for base in roots(rule):
        if rule["scope"] == CUSTOM and in_repository(base):
            # A repository may have appeared after the rule was saved.
            result["scope_exists"] = result["repository"] = True
            continue
        try:
            with open_directory(base.split("/")) as fd:
                result["scope_exists"] = True
                walk(fd, base, (), os.fstat(fd).st_dev)
        except FileNotFoundError:
            pass
        except OSError:
            result["scope_exists"] = True
            result["unreadable"] += 1
    return result


def has_git(fd):
    try:
        os.stat(".git", dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def recorded(path):
    """Size the folder scanner last recorded, or None."""
    import space

    try:
        key = space.normalize(shown(path) if not path.startswith("/") else path)
        with db() as conn:
            row = conn.execute("SELECT bytes FROM node WHERE path=?", (key,)).fetchone()
    except (ValueError, sqlite3.Error):
        return None
    return row[0] if row else None


def target_exists(rel):
    """Whether a target folder exists, without reading consent-protected folders
    the owner has not allowed: those count as present when the scanner recorded them."""
    if not rel.startswith("/"):
        import space

        parts = tuple(fold(p) for p in rel.split("/"))
        locked = set(space.PROTECTED) - space.allowed()
        for key in locked:
            guarded = tuple(fold(p) for p in space.PROTECTED[key][1].split("/"))
            if parts[: len(guarded)] == guarded:
                return recorded(rel) is not None
    return os.path.isdir(rel if rel.startswith("/") else HOME / rel)


def program_path(name, extra=()):
    if name.startswith("/"):
        return name if os.access(name, os.X_OK) else None
    dirs = [str(HOME / ".local/bin"), *SYSTEM_BIN]
    dirs += [str(HOME / d) for d in extra]
    nvm = HOME / ".nvm/versions/node"
    with contextlib.suppress(OSError):
        versions = sorted(
            (p for p in nvm.iterdir() if p.name.startswith("v")),
            key=lambda p: [int(n) for n in re.findall(r"\d+", p.name)],
            reverse=True,
        )
        dirs += [str(p / "bin") for p in versions]
    for d in dirs:
        candidate = os.path.join(d, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def command_line(spec, **values):
    words = [os.path.basename(spec["program"])]
    for arg in spec["args"]:
        words.append(expand(arg, values.get("days")))
    return shlex.join(words)


def expand(arg, days):
    """Fill in a command argument; without days it reads N (and N*24 for hours)."""
    if days is None:
        return arg.format(days="N", hours="N*24")
    return arg.format(days=days, hours=days * 24)


def display(cmd):
    return shlex.join(cmd).replace(str(HOME) + "/", "~/")


def docker_state(exe):
    """None when the Docker engine answers on a local socket, otherwise why the
    rule is skipped. Only the context (a local file read) and the socket are
    asked, so nothing here starts Docker Desktop or another engine."""
    env = {"PATH": f"{os.path.dirname(exe)}:/usr/bin:/bin", "HOME": str(HOME)}
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"):
        if key in os.environ:
            env[key] = os.environ[key]
    try:
        done = subprocess.run(
            [exe, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            capture_output=True,
            text=True,
            timeout=15,
            stdin=subprocess.DEVNULL,
            env=env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "Cannot read the Docker context"
    host = done.stdout.strip() if done.returncode == 0 else ""
    if not host:
        return "Cannot read the Docker context"
    if not host.startswith("unix://"):
        return "Docker runs on another machine"
    return None if docker_ping(host[len("unix://") :]) else "Docker is not running"


def docker_ping(path, timeout=3):
    """True when the engine behind a Unix socket answers GET /_ping."""
    import socket

    try:
        if not stat.S_ISSOCK(os.stat(path).st_mode):
            return False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(path)
            sock.sendall(b"GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n")
            status_line = sock.recv(256).split(b"\r\n", 1)[0]
    except OSError:
        return False
    return status_line.startswith(b"HTTP/1.") and b" 200 " in status_line + b" "


def plan(rule):
    spec = SCOPES[rule["scope"]]
    exe = program_path(spec["program"], spec.get("program_dirs", ()))
    if exe is None:
        return {"program": None, "commands": [], "skipped": []}
    if spec.get("needs") == "docker":
        why = docker_state(exe)
        if why:
            item = command_line(spec, days=rule["days"])
            return {
                "program": exe,
                "commands": [],
                "skipped": [{"item": item, "reason": why}],
            }
    args = [expand(a, rule["days"]) for a in spec["args"]]
    commands, skipped = [[exe, *args]], []
    return {"program": exe, "commands": commands, "skipped": skipped}


def preview(rule_id):
    from monitor import volume

    rule = get_rule(rule_id)
    free = volume()[2]
    pressure_ok = not rule["below_gib"] or free < rule["below_gib"] * 1024**3
    if kind(rule) == "folders":
        import folders as folder_rules

        return folder_rules.preview(rule) | {
            "rule": rule,
            "free": free,
            "pressure_ok": pressure_ok,
        }
    if kind(rule) == "command":
        spec = SCOPES[rule["scope"]]
        p = plan(rule)
        folders = [
            {"path": shown(t), "bytes": recorded(t), "exists": target_exists(t)}
            for t in spec["targets"]
        ]
        present = [f for f in folders if f["exists"]]
        return {
            "rule": rule,
            "kind": "command",
            "root": " · ".join(f["path"] for f in present) or folders[0]["path"],
            "targets": folders,
            "program": p["program"],
            "commands": [display(c) for c in p["commands"]],
            "skipped": p["skipped"],
            "note": spec.get("note", ""),
            "free": free,
            "pressure_ok": pressure_ok,
            "files": [],
            "bytes": sum(f["bytes"] or 0 for f in present),
            "limited": False,
            "unreadable": 0,
            "scope_exists": p["program"] is not None,
        }
    scan = candidates(rule, time.time())
    for file in scan["files"]:
        file.pop("sig")
    listed = roots(rule)
    note = "" if rule["scope"] == CUSTOM else SCOPES[rule["scope"]].get("note", "")
    return dict(
        rule=rule,
        kind="files",
        root=where(listed),
        roots=[shown(r) for r in listed],
        patterns=list(patterns(rule)),
        note=note,
        free=free,
        pressure_ok=pressure_ok,
        **scan,
    )


def history(limit=40):
    """The newest history rows, newest first. Label changes fill at most a
    quarter of them while there are more cleanup rows (rule runs, Trash moves,
    enables) to show, so a burst of label changes cannot push those out of view."""
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("Limit must be 1 to 200")
    query = """SELECT a.*,r.name AS rule_name FROM audit a LEFT JOIN rule r ON a.rule_id=r.id
               WHERE COALESCE(a.status,'') {} IN ('labelled','unlabelled')
               ORDER BY a.id DESC LIMIT ?"""
    with db() as conn:
        actions = records(conn, query.format("NOT"), (limit,))
        changes = records(conn, query.format(""), (limit,))
    room = max(min(len(changes), limit // 4), limit - len(actions))
    rows = actions[: limit - min(room, len(changes))] + changes[:room]
    return sorted(rows, key=lambda r: -r["id"])


RUN_STATUSES = ("ran", "removed", "trashed", "held", "failed", "checked", "skipped")
FREED = ("ran", "removed", "trashed", "held")


def failing():
    """Enabled rules whose latest run failed: how many runs in a row, since
    when, and the latest reason. One run writes its rows with one timestamp."""
    found = []
    marks = ",".join("?" * len(RUN_STATUSES))
    with db() as conn:
        for rule in records(conn, "SELECT id,name,scope FROM rule WHERE enabled=1 ORDER BY name"):
            rows = records(
                conn,
                f"SELECT ts,status,reason FROM audit WHERE rule_id=? AND status IN ({marks}) ORDER BY ts DESC,id DESC LIMIT 200",
                (rule["id"], *RUN_STATUSES),
            )
            runs = []
            for row in rows:
                if not runs or runs[-1]["ts"] != row["ts"]:
                    runs.append({"ts": row["ts"], "failed": None, "ok": False})
                if row["status"] == "failed":
                    runs[-1]["failed"] = runs[-1]["failed"] or row["reason"]
                else:
                    runs[-1]["ok"] = True
            streak = 0
            for run in runs:
                if not run["failed"] or run["ok"]:
                    break
                streak += 1
            if streak:
                found.append(
                    {
                        "id": rule["id"],
                        "name": rule["name"],
                        "scope": rule["scope"],
                        "runs": streak,
                        "since": runs[streak - 1]["ts"],
                        "reason": runs[0]["failed"],
                    }
                )
    return found


def last_runs():
    """Each rule's latest finished run: when, bytes freed, and how it ended
    (failed, held, skipped, checked or ran) with the first reason it gave."""
    marks = ",".join("?" * len(RUN_STATUSES))
    with db() as conn:
        rows = records(
            conn,
            f"""SELECT a.rule_id,a.ts,a.status,a.bytes,a.reason FROM audit a
                JOIN (SELECT rule_id,MAX(ts) AS ts FROM audit WHERE status IN ({marks}) GROUP BY rule_id) m
                  ON a.rule_id=m.rule_id AND a.ts=m.ts
                WHERE a.status IN ({marks}) ORDER BY a.id""",
            (*RUN_STATUSES, *RUN_STATUSES),
        )
    found = {}
    for row in rows:
        run = found.setdefault(row["rule_id"], {"ts": row["ts"], "freed": 0, "statuses": {}})
        if row["status"] in FREED:
            run["freed"] += row["bytes"] or 0
        run["statuses"].setdefault(row["status"], row["reason"] or "")
    for run in found.values():
        statuses = run.pop("statuses")
        outcome = next(
            (s for s in ("failed", "held") if s in statuses),
            next(iter(statuses)) if len(statuses) == 1 and statuses.keys() <= {"skipped", "checked"} else "ran",
        )
        run.update(outcome=outcome, reason=statuses.get(outcome, ""))
        # A run that freed space can still have left something out (an old
        # version still running): its first skip reason.
        if outcome != "skipped" and statuses.get("skipped"):
            run["skipped"] = statuses["skipped"]
    return found


def freed(since):
    """What each rule's runs freed since a time, one entry per run with
    something freed: rule id and name, the run's time and bytes, oldest first.
    Moves to the Trash by hand or by agents are not rule runs and stay out."""
    if type(since) is not int:
        raise ValueError("Since must be a Unix time")
    marks = ",".join("?" * len(FREED))
    with db() as conn:
        return records(
            conn,
            f"""SELECT a.rule_id,r.name,r.scope,a.ts,SUM(a.bytes) AS bytes FROM audit a
                JOIN rule r ON r.id=a.rule_id
                WHERE a.ts>=? AND a.status IN ({marks})
                GROUP BY a.rule_id,a.ts HAVING SUM(a.bytes)>0 ORDER BY a.ts""",
            (since, *FREED),
        )


def audit(now, rule_id, path, size, outcome, reason):
    with db() as conn:
        conn.execute(
            "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,?)",
            (now, rule_id, path, size, outcome, reason),
        )


def rename_exclusive(source_fd, source, target_fd, target):
    if LINUX:  # renameat2 with RENAME_NOREPLACE
        import linux

        return linux.rename_noreplace(source_fd, source, target_fd, target)
    # Darwin's RENAME_EXCL refuses to overwrite an entry that appeared concurrently.
    rename = ctypes.CDLL(None, use_errno=True).renameatx_np
    rename.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )
    if rename(
        source_fd, os.fsencode(source), target_fd, os.fsencode(target), 0x00000004
    ):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


@contextlib.contextmanager
def holding_directory():
    path = STATE / "pending-files"
    path.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(path, DIRECTORY_FLAGS)
    try:
        yield fd
    finally:
        os.close(fd)


def restore_file(holding, ticket, full):
    try:
        with open_directory(full.parent.parts) as parent:
            rename_exclusive(holding, ticket, parent, full.name)
        return "skipped", "File restored"
    except OSError as exc:
        return (
            "held",
            f"File kept at {STATE / 'pending-files' / ticket} ({exc.strerror})",
        )


def apply_candidate(rule, file, now):
    full = Path(file["root"]) / file["path"]
    with db() as conn:
        audit_id = conn.execute(
            "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,?)",
            (now, rule["id"], "~/" + str(full), file["bytes"], "pending", ""),
        ).lastrowid
    ticket = str(audit_id)
    try:
        with (
            open_directory(full.parent.parts) as parent,
            holding_directory() as holding,
        ):
            st = os.stat(full.name, dir_fd=parent, follow_symlinks=False)
            if signature(st) != file["sig"] or not eligible(
                st, file["sig"][0], now - rule["days"] * 86400
            ):
                outcome, reason = "skipped", "File changed"
            else:
                # Claim the directory entry before unlinking. A concurrent replacement
                # at the original name can never be unlinked by the following operation.
                rename_exclusive(parent, full.name, holding, ticket)
                try:
                    claimed = os.stat(ticket, dir_fd=holding, follow_symlinks=False)
                    sig = signature(claimed)
                    # rename changes ctime. Identity, mtime, size and allocation must still agree.
                    if sig[:2] + sig[3:] != file["sig"][:2] + file["sig"][
                        3:
                    ] or not eligible(
                        claimed, file["sig"][0], now - rule["days"] * 86400
                    ):
                        outcome, reason = restore_file(holding, ticket, full)
                    else:
                        os.unlink(ticket, dir_fd=holding)
                        outcome, reason = "removed", ""
                except OSError:
                    outcome, reason = restore_file(holding, ticket, full)
    except OSError as exc:
        outcome, reason = "skipped", exc.strerror
    with db() as conn:
        conn.execute(
            "UPDATE audit SET status=?,reason=? WHERE id=?", (outcome, reason, audit_id)
        )


def recover_pending():
    import folders as folder_rules

    # Folders already verified for deletion are finished; others are put back below.
    folder_rules.recover()
    with exclusive(), db() as conn:
        pending = records(
            conn, "SELECT id,path,reason FROM audit WHERE status='pending'"
        )
        if not pending:
            return
        with holding_directory() as holding:
            for row in pending:
                ticket = str(row["id"])
                full = Path(row["path"].removeprefix("~/"))
                if row["reason"] == COMMAND_RUNNING:
                    outcome, reason = "unknown", "Interrupted while the command ran"
                    conn.execute(
                        "UPDATE audit SET status=?,reason=? WHERE id=?",
                        (outcome, reason, row["id"]),
                    )
                    continue
                try:
                    os.stat(ticket, dir_fd=holding, follow_symlinks=False)
                except FileNotFoundError:
                    outcome, reason = "unknown", "Interrupted, result unverified"
                else:
                    outcome, reason = restore_file(holding, ticket, full)
                conn.execute(
                    "UPDATE audit SET status=?,reason=? WHERE id=?",
                    (outcome, reason, row["id"]),
                )


def last_line(text):
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return lines[-1][:200] if lines else ""


def free_bytes():
    from monitor import volume

    try:
        return volume()[2]
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return None


def background():
    """The prefix that runs a tool at background CPU and I/O priority."""
    if not LINUX:
        return ["/usr/sbin/taskpolicy", "-b"]
    found = ["/usr/bin/nice", "-n", "19"]
    if os.access("/usr/bin/ionice", os.X_OK):
        found += ["/usr/bin/ionice", "-c3"]
    return found


def run_tool(cmd, env, beat):
    """Run one command in its own process group at background priority. Output
    goes to a file so a grandchild holding it open cannot delay completion."""
    with tempfile.TemporaryFile() as out:
        # Background CPU and I/O priority: taskpolicy -b, or nice and ionice.
        proc = subprocess.Popen(
            [*background(), *cmd],
            cwd=HOME,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        deadline = time.monotonic() + COMMAND_TIMEOUT
        while True:
            try:
                code = proc.wait(timeout=max(0.1, min(60, deadline - time.monotonic())))
                break
            except subprocess.TimeoutExpired:
                if beat:
                    beat()  # a long command must not make the cleanup worker look stale
                if time.monotonic() >= deadline:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                    return "failed", "Timed out and stopped"
        out.seek(0)
        tail = last_line(out.read()[-8192:].decode(errors="replace"))
    if code:
        return "failed", f"Exit code {code}" + (f" · {tail}" if tail else "")
    return "ran", tail


def run_commands(rule, now, beat=None):
    """Run a command rule outside the cleanup lock. Freed space is the change in
    free space while each command ran, so other writes make it approximate."""
    spec = SCOPES[rule["scope"]]
    p = plan(rule)
    if p["program"] is None:
        audit(now, rule["id"], command_line(spec), 0, "checked", "Not installed")
        return
    for item in p["skipped"]:
        audit(now, rule["id"], item["item"], 0, "skipped", item["reason"])
    if not p["commands"]:
        if not p["skipped"]:
            audit(now, rule["id"], command_line(spec), 0, "checked", "Nothing to clean")
        return
    env = tool_env(p["program"], spec)
    for cmd in p["commands"]:
        # A row first, so a service stopped mid-command still leaves a trace;
        # recover_pending marks it interrupted.
        with db() as conn:
            row = conn.execute(
                "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,?)",
                (now, rule["id"], display(cmd), 0, "pending", COMMAND_RUNNING),
            ).lastrowid
        before = free_bytes()
        try:
            outcome, reason = run_tool(cmd, env, beat)
        except OSError as exc:
            outcome, reason = "failed", exc.strerror or "Could not start"
        after = free_bytes()
        freed = max(0, after - before) if None not in (before, after) else 0
        with db() as conn:
            conn.execute(
                "UPDATE audit SET bytes=?,status=?,reason=? WHERE id=?",
                (freed, outcome, reason, row),
            )


def tool_env(program, spec):
    """The environment a scope's tool runs in: its own folder first on PATH."""
    env = dict(os.environ)
    env["PATH"] = ":".join(
        [
            os.path.dirname(program),
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
        ]
    )
    env.update(spec.get("env", {}))
    return env


def dry_run_bytes(rule):
    """What a command rule would free by its tool's own read-only dry run, or
    None when the tool offers none, is missing, fails or takes too long."""
    spec = SCOPES[rule["scope"]]
    if "dry_run" not in spec:
        return None
    exe = program_path(spec["program"], spec.get("program_dirs", ()))
    if exe is None:
        return None
    cmd = [exe, *(expand(a, rule["days"]) for a in spec["dry_run"])]
    try:
        proc = subprocess.Popen(
            [*background(), *cmd],
            cwd=HOME,
            env=tool_env(exe, spec),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except OSError:
        return None
    try:
        out, _ = proc.communicate(timeout=DRY_RUN_TIMEOUT)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        return None
    if proc.returncode:
        return None
    found = WOULD_FREE.search(out[-65536:].decode(errors="replace"))
    if not found:
        return 0  # the tool ran and found nothing to remove
    power = " KMGT".index(found.group(2)[0] if len(found.group(2)) == 2 else " ")
    return int(float(found.group(1)) * 1024**power)


def estimate(rule, now, opened=None):
    """Bytes the rule's next run would free, from the candidates its preview
    lists (within the per-run cap), or None when that cannot be told: a command
    whose tool has no dry run, or folders while open files cannot be read.
    Only reads: nothing is moved, deleted or run that changes anything."""
    rule_kind = kind(rule)
    if rule_kind == "files":
        return candidates(rule, now)["bytes"]
    if rule_kind == "folders":
        import folders as folder_rules

        if opened is None:
            return None
        return folder_rules.plan(rule, now, opened)["bytes"]
    return dry_run_bytes(rule)


def refresh_estimates(now=None, budget=ESTIMATE_PASS, beat=None):
    """Work out the estimate of each rule whose estimate is older than
    ESTIMATE_EVERY (or was reset by a save or a run), off the request path.
    A rule that runs only on mains power is left for later while on battery.
    The estimate is stored only if the rule did not change meanwhile."""
    now = int(time.time()) if now is None else now
    deadline = time.monotonic() + budget
    power = opened = None
    looked = False  # open files are read once per pass, when a folders rule needs them
    for rule in rules():
        if time.monotonic() >= deadline:
            break
        if rule["scope"] != CUSTOM and rule["scope"] not in SCOPES:
            continue
        if rule["estimate_at"] and now - rule["estimate_at"] < ESTIMATE_EVERY:
            continue
        if rule["on_ac"]:
            if power is None:
                power = on_ac_power()
            if power is not True:
                continue
        if kind(rule) == "folders" and not looked:
            import folders as folder_rules

            opened, looked = folder_rules.open_files(), True
        try:
            value = estimate(rule, now, opened)
        except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError):
            value = None
        with db() as conn:
            conn.execute(
                "UPDATE rule SET estimate_bytes=?,estimate_at=? WHERE id=? AND version=?",
                (value, now, rule["id"], rule["version"]),
            )
        if beat:
            beat()


def run_due(now=None, beat=None):
    now = int(time.time()) if now is None else now
    listed = rules()
    for rule in listed:
        with FORCED_LOCK:
            asked = rule["id"] in FORCED
        try:
            run_rule(rule, now, beat, asked)
        finally:
            if asked:  # finished, so the page asking stops waiting
                with FORCED_LOCK:
                    FORCED.discard(rule["id"])
    with FORCED_LOCK:  # a rule deleted after it was asked for
        FORCED.intersection_update(r["id"] for r in listed)


def run_rule(listed, now, beat=None, asked=False):
    """One rule's turn in a pass: when it is due, or asked for now. A condition
    that does not hold leaves last_run as it is, so a scheduled pass retries on
    the next pass; a run asked for records why it was skipped."""
    if not listed["enabled"]:
        return
    if listed["scope"] != CUSTOM and listed["scope"] not in SCOPES:
        return  # a scope this platform does not have
    with exclusive():
        rule = get_rule(listed["id"])
        rule_kind = kind(rule)
        if not rule["enabled"] or not (asked or due(rule, now)):
            return
        why = held(rule)
        if why:
            if asked:  # a scheduled pass skips quietly; one asked for says why
                audit(now, rule["id"], rule.get("root") or rule["scope"], 0, "skipped", why)
            return
        with db() as conn:
            # What it could free changes with the run: worked out again after it.
            conn.execute(
                "UPDATE rule SET last_run=?,estimate_bytes=NULL,estimate_at=0 WHERE id=?",
                (now, rule["id"]),
            )
        if rule_kind == "files":
            scan = candidates(rule, now)
            for file in scan["files"]:
                apply_candidate(rule, file, now)
            if not scan["files"] or scan["unreadable"] or scan["repository"]:
                reason = (
                    "Folder is inside a git repository, skipped"
                    if scan["repository"]
                    else "Folder unreadable"
                    if scan["unreadable"]
                    else "No matching files"
                )
                audit(
                    now,
                    rule["id"],
                    " · ".join(shown(r) for r in roots(rule)),
                    0,
                    "checked",
                    reason,
                )
            return
    # Commands and folder removals can take minutes; edits and other rules
    # must not wait on the lock.
    if rule_kind == "folders":
        import folders as folder_rules

        folder_rules.run(rule, now, beat)
        return
    run_commands(rule, now, beat)


def targets():
    """Known cleanup targets on this Mac, with the size the scanner recorded."""
    return [target_entry(key, spec) for key, spec in SCOPES.items()]


def target_entry(key, spec):
    """One scope's targets: which folders exist and their recorded size."""
    import folders as folder_rules

    if spec["kind"] == "folders":
        return folder_rules.target(key, spec)
    paths = spec["roots"] if spec["kind"] == "files" else spec["targets"]
    found = [{"path": shown(p), "bytes": recorded(p)} for p in paths if target_exists(p)]
    entry = {
        "scope": key,
        "name": spec["name"],
        "kind": spec["kind"],
        "present": bool(found),
        "paths": found,
        "recorded_bytes": sum(f["bytes"] or 0 for f in found),
        "note": spec.get("note", ""),
    }
    if spec["kind"] == "command":
        entry["command"] = command_line(spec)
        entry["installed"] = (
            program_path(spec["program"], spec.get("program_dirs", ())) is not None
        )
    return entry


def run_now(rule_id):
    """Ask the scheduler to run one enabled rule on a pass that starts now."""
    if type(rule_id) is not str:
        raise ValueError("Rule not found")
    if not get_rule(rule_id)["enabled"]:
        raise ValueError("Rule is not enabled")
    with FORCED_LOCK:
        FORCED.add(rule_id)
    WAKE.set()
    return {"queued": [rule_id]}


def queued():
    """Rules asked for whose run has not finished yet."""
    with FORCED_LOCK:
        return sorted(FORCED)


def scheduler(stop):
    health = WorkerHealth("cleanup")
    recovered = False
    while not stop.is_set():
        health.beat()
        try:
            if not recovered:
                recover_pending()
                recovered = True
            run_due(beat=health.beat)
            refresh_estimates(beat=health.beat)
            with db() as conn:
                conn.execute(
                    "DELETE FROM audit WHERE ts<? AND status NOT IN ('held','pending','deleting')",
                    (time.time() - 90 * 86400,),
                )
            status("cleanup", "active")
        except Exception as exc:
            health.failed("cleanup", exc)
        # Five minutes, cut short by stop or by a run-now request.
        until = time.monotonic() + 300
        while not WAKE.is_set():
            left = until - time.monotonic()
            if left <= 0 or stop.wait(min(1, left)):
                break
        WAKE.clear()
