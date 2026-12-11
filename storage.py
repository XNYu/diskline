from __future__ import annotations

import contextlib
import logging
import os
import plistlib
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

LINUX = sys.platform == "linux"
PROJECT = Path(__file__).resolve().parent
# The native scanner. Its file name is what macOS shows under Full Disk Access.
SCANNER = PROJECT / "native/Diskline"
SCANNER_STAMP = PROJECT / "native/.scanner.sha256"
HOME = Path.home()
HOME_LINK = str(HOME)  # the home folder as $HOME names it
STATE = Path(
    os.environ.get("DISKLINE_STATE", HOME / "Library/Application Support/Diskline")
)
VOLUME = "/System/Volumes/Data"
VOLUME_NAME = "Data volume"
EVENTS = "fsevents"  # name of the file-system event worker
if LINUX:
    import linux

    # Some Linux hosts link /home/<user> to /local/home/<user>; scans see real paths.
    HOME = HOME.resolve()
    _xdg = os.environ.get("XDG_STATE_HOME", "")
    STATE = Path(
        os.environ.get("DISKLINE_STATE")
        or (Path(_xdg) if _xdg.startswith("/") else HOME / ".local/state") / "diskline"
    ).resolve()
    # The file system that holds the home folder; "/" in paths is its mount point.
    VOLUME = linux.mount_root(HOME)
    VOLUME_NAME = "home file system"
    EVENTS = "inotify"
INTERVAL = 300
# node columns beside bytes (allocated, every clone in full): each block once,
# and what deleting the item frees. NULL means not measured yet.
SIZE_COLUMNS = ("attributed_bytes", "exclusive_bytes")
# A health key asking the monitor for one full scan after an upgrade that
# needs one (sizes not measured yet, or no shared groups to carry forward).
# The first full scan clears it, whatever it could measure.
MIGRATION_SCAN = "migration_scan"
RULE_SEED = 5
# Last seed level that added starter rules. Level 3 only renames them, so
# upgrading from 2 does not bring back a starter rule the owner deleted.
STARTER_SEED = 2
# Level 4 adds TARGET_RULES once, disabled; deleting one keeps it deleted.
TARGET_SEED = 4
TARGET_RULES = (
    ("brew-cleanup", "Homebrew cleanup", "brew_cleanup", 30, 100, 0),
    ("docker-build-cache", "Docker build cache", "docker_build_cache", 30, 100, 0),
    ("docker-unused", "Docker unused data", "docker_unused", 30, 100, 0),
    ("pnpm-store", "Tidy pnpm store", "pnpm_store", 30, 100, 0),
    ("xcode-derived-data", "Old Xcode DerivedData", "xcode_derived_data", 30, 10240, 0),
    (
        "xcode-device-support",
        "Old Xcode device support",
        "xcode_device_support",
        90,
        20480,
        0,
    ),
    ("gradle-wrapper", "Old Gradle distributions", "gradle_wrapper", 60, 4096, 0),
    (
        "playwright-browsers",
        "Old Playwright browsers",
        "playwright_browsers",
        90,
        4096,
        0,
    ),
    ("puppeteer-browsers", "Old Puppeteer browsers", "puppeteer_browsers", 90, 4096, 0),
    ("stale-node-modules", "Stale node_modules", "stale_node_modules", 90, 10240, 0),
)
# Level 5 adds the build-output rules once, disabled: the safe tier, and the
# review tier as its own rule so including it is a separate choice.
BUILD_SEED = 5
BUILD_RULES = (
    ("build-outputs", "Stale build outputs", "build_outputs", 90, 20480, 0),
    (
        "build-outputs-review",
        "Stale build outputs (review)",
        "build_outputs_review",
        180,
        10240,
        0,
    ),
)
# Rule columns added for schedules and run conditions (cleanup.py):
# frequency every|daily|weekly|manual; every_hours for every (NULL: the kind's
# interval); at_time HH:MM local and weekday 0 (Monday) to 6 for daily and
# weekly; on_ac, idle_min and above_gib conditions (0: off); enabled_at, when
# the rule was last turned on, so a daily or weekly rule waits for its next time.
RULE_SCHEDULE_COLUMNS = (
    ("frequency", "TEXT NOT NULL DEFAULT 'every'"),
    ("every_hours", "INTEGER"),
    ("at_time", "TEXT"),
    ("weekday", "INTEGER"),
    ("on_ac", "INTEGER NOT NULL DEFAULT 0"),
    ("idle_min", "INTEGER NOT NULL DEFAULT 0"),
    ("above_gib", "INTEGER NOT NULL DEFAULT 0"),
    ("enabled_at", "INTEGER NOT NULL DEFAULT 0"),
)
# What a rule's next run would free, from a read-only preview of its candidates
# (cleanup.refresh_estimates): bytes, NULL when it cannot be told, and when it
# was worked out (0: not yet, or the rule changed or ran since).
RULE_ESTIMATE_COLUMNS = (
    ("estimate_bytes", "INTEGER"),
    ("estimate_at", "INTEGER NOT NULL DEFAULT 0"),
)
# Disabled starter rules: id, name, scope, days, cap_mib, below_gib.
STARTER_RULES = (
    ("npm-logs", "Old npm logs", "npm_logs", 30, 100, 0),
    ("pip-cache", "pip build cache", "pip_wheels", 60, 256, 0),
    ("uv-cache", "Tidy uv cache", "uv_cache", 30, 100, 0),
    ("npm-cache", "Tidy npm cache", "npm_cache", 30, 100, 0),
    (
        "unavailable-sims",
        "Unavailable simulators",
        "unavailable_simulators",
        30,
        100,
        0,
    ),
)
# Scopes macOS alone has; Linux seeds no starter rules for them.
MAC_SCOPES = {
    "brew_downloads",
    "diagnostic_reports",
    "unavailable_simulators",
    "brew_cleanup",
    "xcode_derived_data",
    "xcode_device_support",
}
# Names the starter rules had up to seed level 2, in Chinese. Escaped to keep
# the source ASCII; only rules still carrying these names are renamed.
LEGACY_NAMES = {
    "npm-logs": "npm \u65e7\u65e5\u5fd7",
    "pip-cache": "pip \u6784\u5efa\u7f13\u5b58",
    "uv-cache": "uv \u7f13\u5b58\u6574\u7406",
    "npm-cache": "npm \u7f13\u5b58\u6574\u7406",
    "unavailable-sims": "\u4e0d\u53ef\u7528\u7684\u6a21\u62df\u5668",
}
# Allow for the normal wait between iterations plus time spent doing work.
THREAD_STALE_AFTER = {
    EVENTS: 120,
    "sampler": 120,
    "scan": 120,
    "cleanup": 900,
    "alerts": 300,
}


@contextlib.contextmanager
def db(timeout=12):
    conn = sqlite3.connect(STATE / "diskline.sqlite3", timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


# Commands run with `diskline run` (headroom.py): free space of the volume at
# start, lowest (low_at: seconds after start) and end, in bytes; state running,
# done or lost; series a JSON list of at most 200 [seconds, free] points that
# keeps the lowest; other the same for the working folder's volume when it is
# another one; overlaps the ids of recorded runs that ran at the same time.
# headroom.py adds only these to an existing database, without initialize().
RUN_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS run(id INTEGER PRIMARY KEY, label TEXT NOT NULL, cwd TEXT,
        command TEXT, pid INTEGER, started REAL NOT NULL, ended REAL,
        state TEXT NOT NULL DEFAULT 'running', exit_code INTEGER, signal INTEGER,
        volume TEXT, free_start INTEGER, free_low INTEGER, low_at REAL, free_end INTEGER,
        peak_need INTEGER, net INTEGER, interval_ms INTEGER, samples INTEGER,
        series TEXT, other TEXT, overlaps TEXT)""",
    "CREATE INDEX IF NOT EXISTS run_label ON run(label, started)",
)


def platform_rules(rules):
    """Starter rules whose scope exists on this platform."""
    return [r for r in rules if not LINUX or r[2] not in MAC_SCOPES]


def initialize():
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if LINUX:  # the dashboard socket lives here
        STATE.chmod(0o700)
    with db() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS sample(ts INTEGER PRIMARY KEY, total INTEGER, used INTEGER,
                free INTEGER, interval_sec INTEGER, visible INTEGER);
            CREATE TABLE IF NOT EXISTS writer(ts INTEGER REFERENCES sample ON DELETE CASCADE,
                pid INTEGER, name TEXT, lifetime INTEGER, delta INTEGER, PRIMARY KEY(ts,pid));
            CREATE TABLE IF NOT EXISTS baseline(pid INTEGER PRIMARY KEY, start INTEGER, lifetime INTEGER);
            CREATE TABLE IF NOT EXISTS activity(ts INTEGER, path TEXT, events INTEGER,
                PRIMARY KEY(ts,path));
            DROP TABLE IF EXISTS measure;
            CREATE TABLE IF NOT EXISTS node(path TEXT PRIMARY KEY, parent TEXT, kind TEXT, bytes INTEGER,
                files INTEGER, dirs INTEGER, unreadable INTEGER, mtime INTEGER, first_seen INTEGER,
                updated INTEGER, pbytes INTEGER, attributed_bytes INTEGER, exclusive_bytes INTEGER);
            CREATE INDEX IF NOT EXISTS node_parent ON node(parent, bytes);
            CREATE TABLE IF NOT EXISTS point(path TEXT, ts INTEGER, bytes INTEGER, attributed INTEGER,
                PRIMARY KEY(path,ts));
            CREATE TABLE IF NOT EXISTS scan(id INTEGER PRIMARY KEY, started INTEGER, finished INTEGER,
                kind TEXT, roots INTEGER, entries INTEGER, files INTEGER, seconds INTEGER, status TEXT,
                reason TEXT NOT NULL DEFAULT 'unknown', attributed INTEGER);
            CREATE TABLE IF NOT EXISTS visibility_request(id INTEGER PRIMARY KEY AUTOINCREMENT,
                path TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS refresh_request(id INTEGER PRIMARY KEY AUTOINCREMENT,
                path TEXT NOT NULL, at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS setting(key TEXT PRIMARY KEY, value TEXT);
            DELETE FROM activity WHERE path LIKE '~%';
            CREATE TABLE IF NOT EXISTS health(key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE IF NOT EXISTS rule(id TEXT PRIMARY KEY, name TEXT, scope TEXT, days INTEGER,
                cap_mib INTEGER, below_gib INTEGER, enabled INTEGER DEFAULT 0, version INTEGER DEFAULT 1,
                last_run INTEGER DEFAULT 0, root TEXT, patterns TEXT);
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER, rule_id TEXT,
                path TEXT, bytes INTEGER, status TEXT, reason TEXT);
            CREATE TABLE IF NOT EXISTS alert(id INTEGER PRIMARY KEY, ts INTEGER, kind TEXT,
                subject TEXT, level REAL, message TEXT, sent INTEGER);
            CREATE TABLE IF NOT EXISTS alert_state(subject TEXT PRIMARY KEY, kind TEXT, ts INTEGER,
                level REAL, active INTEGER);
            CREATE TABLE IF NOT EXISTS digest(id INTEGER PRIMARY KEY, ts INTEGER, since INTEGER,
                summary TEXT, data TEXT);
            -- Folder labels set by the owner or agents; built-ins live in owners.py.
            CREATE TABLE IF NOT EXISTS folder_label(path TEXT PRIMARY KEY, label TEXT NOT NULL,
                category TEXT NOT NULL, note TEXT,
                source TEXT NOT NULL CHECK(source IN ('user','agent')),
                created INTEGER NOT NULL, updated INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS label_change(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
                path TEXT NOT NULL, actor TEXT NOT NULL, before TEXT, after TEXT,
                undone INTEGER NOT NULL DEFAULT 0);
            -- Coding-agent sessions (sessions.py): one agent process by pid and
            -- start key, its sampled writes (written) and what its processes had
            -- written before they were first seen (written_before), kept 30 days.
            -- agent_process holds the member processes (pid, start key, boot)
            -- still running or seen in the last hour: a process's earlier
            -- writes count only once.
            CREATE TABLE IF NOT EXISTS agent_session(id TEXT PRIMARY KEY, agent TEXT NOT NULL,
                pid INTEGER NOT NULL, start INTEGER NOT NULL, program TEXT, cwd TEXT,
                cwd_basis TEXT, parent TEXT, first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL, alive INTEGER NOT NULL DEFAULT 1,
                written INTEGER NOT NULL DEFAULT 0, written_before INTEGER NOT NULL DEFAULT 0,
                processes INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS agent_process(
                session TEXT REFERENCES agent_session ON DELETE CASCADE,
                pid INTEGER, start INTEGER, seen INTEGER NOT NULL, boot TEXT,
                PRIMARY KEY(session,pid,start)) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS agent_process_key ON agent_process(pid,start);
            CREATE TABLE IF NOT EXISTS agent_sample(ts INTEGER REFERENCES sample ON DELETE CASCADE,
                session TEXT REFERENCES agent_session ON DELETE CASCADE, written INTEGER,
                processes INTEGER, PRIMARY KEY(session,ts));
            CREATE INDEX IF NOT EXISTS agent_sample_ts ON agent_sample(ts);
            -- Sampled writes of every visible process, beside the agents' share.
            CREATE TABLE IF NOT EXISTS write_total(ts INTEGER PRIMARY KEY
                REFERENCES sample ON DELETE CASCADE, written INTEGER NOT NULL);
            -- Path claims (claims.py): a folder an agent made, its lease, the
            -- process holding it (pid and start time in microseconds), the
            -- folder's identity (dev, ino) and fingerprints (JSON) at claim,
            -- renew and release, and the SHA-256 of the token renewing and
            -- releasing need. ended is kept, reclaimed or gone once closed.
            CREATE TABLE IF NOT EXISTS claim(id TEXT PRIMARY KEY, path TEXT NOT NULL,
                purpose TEXT NOT NULL, client TEXT, pid INTEGER, pid_start INTEGER, process TEXT,
                cwd TEXT, dev INTEGER NOT NULL, ino INTEGER NOT NULL, created INTEGER NOT NULL,
                term_start INTEGER NOT NULL, ttl INTEGER NOT NULL, expires INTEGER NOT NULL,
                renewed INTEGER, renewals INTEGER NOT NULL DEFAULT 0, released INTEGER,
                outcome TEXT CHECK(outcome IN ('done','keep')), closed INTEGER,
                ended TEXT CHECK(ended IN ('kept','reclaimed','gone')),
                fp_claim TEXT, fp_renew TEXT, fp_release TEXT, git TEXT, label TEXT,
                holders TEXT, token_hash TEXT);
            CREATE INDEX IF NOT EXISTS claim_open ON claim(closed, path);
            CREATE TABLE IF NOT EXISTS claim_event(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
                claim_id TEXT NOT NULL, action TEXT NOT NULL, actor TEXT NOT NULL, who TEXT);
        """ + ";".join(RUN_SCHEMA))
        conn.execute("BEGIN IMMEDIATE")
        # Agent members before seen and boot: keep the rows (what was already
        # counted); seen 0 lets exited ones go, boot NULL is any boot.
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(agent_process)")}
        if "seen" not in columns:
            conn.execute("ALTER TABLE agent_process ADD COLUMN seen INTEGER NOT NULL DEFAULT 0")
        if "boot" not in columns:
            conn.execute("ALTER TABLE agent_process ADD COLUMN boot TEXT")
        # Path claims: every process that held a claim (a JSON list), the
        # token's hash, and the agent process each call counts against.
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(claim)")}
        if "holders" not in columns:
            conn.execute("ALTER TABLE claim ADD COLUMN holders TEXT")
        if "token_hash" not in columns:
            conn.execute("ALTER TABLE claim ADD COLUMN token_hash TEXT")
        columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(claim_event)")
        }
        if "who" not in columns:
            conn.execute("ALTER TABLE claim_event ADD COLUMN who TEXT")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(scan)")}
        if "reason" not in columns:
            conn.execute(
                "ALTER TABLE scan ADD COLUMN reason TEXT NOT NULL DEFAULT 'unknown'"
            )
        # The root's attributed size after each scan; NULL for scans before.
        if "attributed" not in columns:
            conn.execute("ALTER TABLE scan ADD COLUMN attributed INTEGER")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(rule)")}
        for column in ("root", "patterns"):
            if column not in columns:
                conn.execute(f"ALTER TABLE rule ADD COLUMN {column} TEXT")
        # Schedules and run conditions came later. The defaults run a rule as
        # before: every N hours, where NULL is its kind's interval (files 1 h,
        # command and folders 24 h), with no condition besides below_gib.
        for column, definition in (*RULE_SCHEDULE_COLUMNS, *RULE_ESTIMATE_COLUMNS):
            if column not in columns:
                conn.execute(f"ALTER TABLE rule ADD COLUMN {column} {definition}")
        # Attributed and exclusive sizes came later. Rows recorded before stay
        # NULL (unknown, not 0) until the next full scan measures them.
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(point)")}
        # History's attributed size came later: NULL in points recorded before.
        if "attributed" not in columns:
            conn.execute("ALTER TABLE point ADD COLUMN attributed INTEGER")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(node)")}
        added = [column for column in SIZE_COLUMNS if column not in columns]
        for column in added:
            conn.execute(f"ALTER TABLE node ADD COLUMN {column} INTEGER")
        # Clone families and hard-linked files whose members sit in more than
        # one recorded folder, as the last walk that saw them whole found them:
        # at is the lowest folder holding them all, places (a JSON list) the
        # lowest recorded folder of each member, owner where an owner charge
        # went (NULL: none). Incremental scans carry them forward (space.py).
        shared = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='share'"
        ).fetchone()
        if not shared:
            conn.execute("""CREATE TABLE share(id INTEGER PRIMARY KEY, at TEXT NOT NULL,
                owner TEXT, places TEXT NOT NULL, attributed INTEGER NOT NULL,
                exclusive INTEGER NOT NULL)""")
        if (added or not shared) and conn.execute(
            "SELECT 1 FROM node LIMIT 1"
        ).fetchone():
            conn.execute(
                "INSERT OR REPLACE INTO health VALUES(?,'sizes')", (MIGRATION_SCAN,)
            )
        # Seed disabled starter rules once per seed level that adds rules, so a
        # rule the owner deleted does not come back on the next start.
        seeded = conn.execute(
            "SELECT value FROM setting WHERE key='rule_seed'"
        ).fetchone()
        level = int(seeded[0]) if seeded else 0
        if level < STARTER_SEED:
            conn.executemany(
                "INSERT OR IGNORE INTO rule(id,name,scope,days,cap_mib,below_gib) VALUES(?,?,?,?,?,?)",
                platform_rules(STARTER_RULES),
            )
        if level < TARGET_SEED:
            conn.executemany(
                "INSERT OR IGNORE INTO rule(id,name,scope,days,cap_mib,below_gib) VALUES(?,?,?,?,?,?)",
                platform_rules(TARGET_RULES),
            )
        if level < BUILD_SEED:
            conn.executemany(
                "INSERT OR IGNORE INTO rule(id,name,scope,days,cap_mib,below_gib) VALUES(?,?,?,?,?,?)",
                platform_rules(BUILD_RULES),
            )
        if level < 3:
            # Give starter rules their English name unless the owner renamed them.
            # Version and enabled stay as they are.
            conn.executemany(
                "UPDATE rule SET name=? WHERE id=? AND name=?",
                [(name, key, LEGACY_NAMES[key]) for key, name, *_ in STARTER_RULES],
            )
        if level < RULE_SEED:
            conn.execute(
                "INSERT OR REPLACE INTO setting VALUES('rule_seed',?)",
                (str(RULE_SEED),),
            )


AGENT_REMOVAL = "agent_removal"


def agent_removal():
    """Whether MCP agents may enable cleanup rules and move items to the Trash.
    Off until the owner turns it on in the dashboard's Agent view."""
    with db() as conn:
        row = conn.execute(
            "SELECT value FROM setting WHERE key=?", (AGENT_REMOVAL,)
        ).fetchone()
    return bool(row and row[0] == "on")


def set_agent_removal(allowed):
    """Change the owner's switch. A change is written to the cleanup history."""
    if type(allowed) is not bool:
        raise ValueError("Invalid value")
    value = "on" if allowed else "off"
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT value FROM setting WHERE key=?", (AGENT_REMOVAL,)
        ).fetchone()
        if (row[0] if row else "off") != value:
            conn.execute(
                "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,?)",
                (
                    int(time.time()),
                    "manual",
                    "Agents may enable cleanup rules and move items to the Trash",
                    None,
                    "enabled" if allowed else "paused",
                    "From the dashboard",
                ),
            )
        conn.execute(
            "INSERT OR REPLACE INTO setting VALUES(?,?)", (AGENT_REMOVAL, value)
        )
    return allowed


def status(key, value):
    with db() as conn:
        conn.execute("INSERT OR REPLACE INTO health VALUES (?,?)", (key, str(value)))


class WorkerHealth:
    def __init__(self, name):
        self.name = name
        self.next_beat = 0

    def record(self, key, value):
        try:
            status(key, value)
        except Exception:
            logging.exception("%s could not record %s", self.name, key)

    def beat(self):
        now = time.monotonic()
        if now >= self.next_beat:
            self.next_beat = now + 30
            self.record(f"thread_{self.name}_last_run", int(time.time()))

    def failed(self, key, exc):
        logging.exception("%s iteration failed", self.name)
        self.record(key, f"{type(exc).__name__}: {exc}"[:500])


def thread_states(health):
    now = int(time.time())
    result = {}
    for name, limit in THREAD_STALE_AFTER.items():
        raw = health.get(f"thread_{name}_last_run", "")
        last = int(raw) if raw.isdecimal() else None
        state = "unknown"
        if last is not None:
            state = "active" if 0 <= now - last <= limit else "stale"
        result[name] = {"last_run": last, "state": state}
    return result


def records(conn, sql, args=()):
    return [dict(row) for row in conn.execute(sql, args)]


def trend(hours=24):
    if type(hours) is not int or not 1 <= hours <= 720:
        raise ValueError("Hours must be 1 to 720")
    with db() as conn:
        return records(
            conn,
            "SELECT ts,total,used,free FROM sample WHERE ts>=? ORDER BY ts",
            (int(time.time()) - hours * 3600,),
        )


def writers(mode="interval", limit=12):
    if (
        mode not in ("interval", "lifetime")
        or type(limit) is not int
        or not 1 <= limit <= 30
    ):
        raise ValueError("Invalid process sort or limit")
    column = "delta" if mode == "interval" else "lifetime"
    with db() as conn:
        return records(
            conn,
            f"""SELECT pid,name,lifetime,delta FROM writer WHERE ts=(SELECT MAX(ts) FROM sample)
                           AND {column} IS NOT NULL ORDER BY {column} DESC,pid LIMIT ?""",
            (limit,),
        )


def free_change(conn, latest, seconds):
    """Free space at the latest sample minus free space `seconds` earlier (the
    last sample at or before then). None until a sample is that old."""
    if not latest:
        return None
    then = conn.execute(
        "SELECT free FROM sample WHERE ts<=? ORDER BY ts DESC LIMIT 1",
        (latest["ts"] - seconds,),
    ).fetchone()
    return latest["free"] - then[0] if then else None


def free_day(conn, latest):
    """Free space now minus free space 24 hours earlier, from the samples:
    the one 24-hour change the dashboard, its sidebar and the menu bar show.
    None until a sample is that old."""
    return free_change(conn, latest, 86400)


_volume_label = None


def volume_label():
    """The volume's own name for the dashboard: what Finder calls the startup
    disk on a Mac ("Macintosh HD"), the mount point of the file system that
    holds the home folder on Linux. Read once; VOLUME_NAME if it can't be."""
    global _volume_label
    if _volume_label is None:
        name = None
        if LINUX:
            name = VOLUME
        else:
            with contextlib.suppress(Exception):
                out = subprocess.run(
                    ["/usr/sbin/diskutil", "info", "-plist", "/"],
                    capture_output=True,
                    timeout=5,
                    check=True,
                ).stdout
                name = plistlib.loads(out).get("VolumeName")
        if not isinstance(name, str) or not name.strip():
            name = VOLUME_NAME[:1].upper() + VOLUME_NAME[1:]
        _volume_label = name.strip()[:80]
    return _volume_label


def summary():
    with db() as conn:
        latest = conn.execute(
            "SELECT * FROM sample ORDER BY ts DESC LIMIT 1"
        ).fetchone()
        health = dict(conn.execute("SELECT key,value FROM health"))
        enabled = conn.execute("SELECT COUNT(*) FROM rule WHERE enabled=1").fetchone()[
            0
        ]
        first = conn.execute("SELECT MIN(ts) FROM sample").fetchone()[0]
        day = free_day(conn, latest)
    return {
        "volume": VOLUME,
        "volume_name": volume_label(),
        "current": dict(latest) if latest else None,
        "first_sample": first,
        "free_day": day,
        "interval_seconds": INTERVAL,
        "enabled_rules": enabled,
        "health": health,
        "threads": thread_states(health),
    }
