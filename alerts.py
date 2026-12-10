"""Free-space forecast, notifications, weekly digest and "came back" detection.

The monitor service runs `loop` in its own thread. Everything here reads the
5-minute samples, the folder history and the cleanup audit; nothing deletes
files. `send` is the only place that shows a notification.
"""

from __future__ import annotations

import itertools
import json
import logging
import sqlite3
import statistics
import subprocess
import time
import unicodedata

import cleanup
import space
import storage
from storage import WorkerHealth, db, records

log = logging.getLogger("diskline.alerts")
MiB = 2**20
GiB = 2**30
DAY = 86400
OSASCRIPT = "/usr/bin/osascript"
TITLE = "Diskline"

# Forecast. One or two steps in a row that move free space far from what was
# expected (a cleanup, a big deletion or download) are a jump and are left out.
WEEK = 7 * DAY
CONTINUOUS = 3 * storage.INTERVAL  # longer steps are gaps (sleep, service stopped)
JUMP_FLOOR = GiB  # smaller differences always count
JUMP_SPREAD = 10  # ... and so do those within ten robust deviations
RUN_STEPS = 3  # this many large steps in a row in one direction are the trend
MIN_COVERAGE = 6 * 3600  # sampled time a day (or the last 24 hours) needs
STABLE_PER_DAY = 256 * MiB  # losing less than this a day is "not filling"
FRESH_SAMPLE = 3600
ALERT_HISTORY = DAY  # a low-confidence forecast alerts only with this much history

# Alerts
CHECK_EVERY = 300
REPEAT_AFTER = DAY
MAX_GROWTH_NOTICES = 3  # per pass; the last one sums up the rest
KEEP_ALERTS = 90 * DAY
DIGEST_EVERY = WEEK
KEEP_DIGESTS = 365 * DAY

# Came back: something cleaned in the last 14 days that grew again by at least
# 1 GiB or half of what was freed. Cleanups under 256 MiB are not followed.
CAME_BACK_DAYS = 14
CAME_BACK_MIN_FREED = 256 * MiB
CAME_BACK_BYTES = GiB
CAME_BACK_SHARE = 0.5

PREFIX = "alert_"
SETTINGS = {
    "enabled": {"default": True, "label": "Notifications"},
    "free_gib": {
        "default": 20,
        "min": 0,
        "max": 4096,
        "label": "Free space below, GiB",
    },
    "free_percent": {
        "default": 10,
        "min": 0,
        "max": 50,
        "label": "Free space below, %",
    },
    "reserve_gib": {"default": 10, "min": 0, "max": 4096, "label": "Reserve, GiB"},
    "forecast_days": {
        "default": 3,
        "min": 0,
        "max": 90,
        "label": "Reserve reached within, days",
    },
    "growth_gib": {
        "default": 10,
        "min": 0,
        "max": 4096,
        "label": "One folder grew in 24 hours, GiB",
    },
    "digest": {"default": True, "label": "Weekly digest"},
}


# ---- settings -----------------------------------------------------------------
def fields():
    """Setting definitions for forms: key, label, default and range."""
    return [{"key": key} | spec for key, spec in SETTINGS.items()]


def parse(spec, raw):
    default = spec["default"]
    if raw is None:
        return default
    if isinstance(default, bool):
        return {"1": True, "0": False}.get(raw, default)
    if raw.isdecimal() and spec["min"] <= int(raw) <= spec["max"]:
        return int(raw)
    return default


def settings():
    """Current alert settings; keys never saved use their defaults."""
    with db() as conn:
        saved = dict(
            conn.execute(
                "SELECT key,value FROM setting WHERE substr(key,1,?)=?",
                (len(PREFIX), PREFIX),
            ).fetchall()
        )
    return {key: parse(spec, saved.get(PREFIX + key)) for key, spec in SETTINGS.items()}


def validate(changes):
    if not isinstance(changes, dict) or not changes:
        raise ValueError("No alert settings to change")
    clean = {}
    for key, value in changes.items():
        spec = SETTINGS.get(key)
        if spec is None:
            raise ValueError(f"Unknown alert setting: {str(key)[:40]}")
        if isinstance(spec["default"], bool):
            if type(value) is not bool:
                raise ValueError(f"{spec['label']} must be on or off")
        elif type(value) is not int or not spec["min"] <= value <= spec["max"]:
            raise ValueError(
                f"{spec['label']} must be a whole number from {spec['min']} to {spec['max']}"
            )
        clean[key] = value
    return clean


def save_settings(changes):
    """Change some alert settings and return all of them. 0 turns a check off."""
    clean = validate(changes)
    with db() as conn:
        conn.executemany(
            "INSERT OR REPLACE INTO setting VALUES(?,?)",
            [
                (
                    PREFIX + key,
                    str(int(value)) if isinstance(value, bool) else str(value),
                )
                for key, value in clean.items()
            ],
        )
    return settings()


# ---- text helpers -------------------------------------------------------------
def size(value, signed=False):
    """Binary units as the dashboard shows them: 12.4 GiB, +512 MiB."""
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    n, i = abs(value), 0
    while n >= 1024 and i < len(units) - 1:
        n /= 1024
        i += 1
    digits = 0 if i < 2 or n >= 100 else 1
    number = f"{n:.{digits}f}".removesuffix(".0")
    sign = "−" if value < 0 else "+" if signed and value > 0 else ""
    return f"{sign}{number} {units[i]}"


def shown(path, limit=72):
    """A scanner path as the owner reads it: ~ for the home folder, and the
    middle of a long path left out."""
    home = space.home_key()
    if path == "/":
        return storage.VOLUME_NAME
    if path == home:
        return "~"
    text = "~" + path[len(home) :] if path.startswith(home + "/") else path
    parts = text.split("/")
    if len(text) <= limit or len(parts) <= 4:
        return text
    head, tail = parts[:2], parts[2:]
    while len(tail) > 2 and len("/".join([*head, "…", *tail])) > limit:
        tail.pop(0)
    return "/".join([*head, "…", *tail])


def label_of(entry):
    """The optional purpose label (a string such as "uv cache", or null) that
    change entries may carry."""
    label = entry.get("label")
    return label.strip()[:80] if isinstance(label, str) and label.strip() else None


def where_of(entry):
    """The path a change entry stands for. Replaced temp copies ("churn") stand
    for their name pattern in their folder, e.g. …/code_sign_clone.*."""
    if entry.get("change") == "churn" and entry.get("pattern"):
        return space.parent(entry["path"]).rstrip("/") + "/" + entry["pattern"]
    return entry["path"]


def named(entry):
    """Path with its label when known: ~/Library/Caches/pip (pip cache)."""
    label = label_of(entry)
    path = shown(where_of(entry))
    return f"{path} ({label})" if label else path


def short(entry):
    """Label or last path component, for one-line notifications."""
    return label_of(entry) or shown(where_of(entry)).rsplit("/", 1)[-1]


def amount(entry, signed=True):
    """An entry's change as text, hedged by its certainty: about +2 GiB for an
    estimate, +2 GiB (likely) for an inferred pairing. Entries without a
    certainty read as measured."""
    text = size(entry["delta"], signed)
    level = entry.get("certainty")
    if level == "estimate":
        return f"about {text}"
    if level == "likely":
        return f"{text} (likely)"
    return text


def about(entry):
    return "about " if entry.get("certainty") == "estimate" else ""


def hedge(entry):
    """' (estimate: 3 items inside can't be read)' for a notification, or ''
    for a measured entry: the first clause of the basis says why."""
    level, basis = entry.get("certainty"), entry.get("basis")
    if level in (None, "measured") or not basis:
        return ""
    reason = basis.split(";")[0].strip()
    return f" ({level}: {reason[:1].lower()}{reason[1:]})"


# A rename or replaced temp copy whose net change is below this is noise.
NOISE = 16 * MiB


def noise(entry):
    """A rename ("moved") or a replaced temp copy ("churn") whose net change is
    about zero. With a larger net change it is real growth or shrinkage."""
    return entry.get("change") in ("moved", "churn") and abs(entry["delta"]) < NOISE


def level(entry):
    """The size that keeps rising while something grows, for "worse" checks.
    A Replaced entry's own bytes count only its members that are new in the
    window, so it uses the size of its folder."""
    if entry.get("change") == "churn" and entry.get("parent"):
        with db() as conn:
            row = conn.execute(
                "SELECT bytes FROM node WHERE path=?", (entry["parent"],)
            ).fetchone()
        if row and row[0] is not None:
            return row[0]
    return entry["bytes"]


def days_text(days):
    if days < 1:
        return "less than a day"
    if days > 365:
        return "more than a year"
    n = round(days)
    return f"~{n} day" + ("" if n == 1 else "s")


def date_text(ts):
    t = time.localtime(ts)
    return f"{time.strftime('%b', t)} {t.tm_mday}"


# ---- forecast -----------------------------------------------------------------
def steps_of(samples):
    """(end time, seconds, change in free bytes) between adjacent samples."""
    return [
        (t1, t1 - t0, f1 - f0)
        for (t0, f0), (t1, f1) in itertools.pairwise(samples)
        if t1 > t0
    ]


def jumps(steps):
    """Mark the jumps among steps, and what each step was expected to change.

    Between continuous samples the expected change is the usual pace: the
    median change per sample interval. Across a gap (sleep, service stopped)
    it is no change, so a quiet night never takes the awake pace. A step is
    large when it differs from that by at least 1 GiB and by ten robust
    deviations (the median absolute deviation of continuous steps, scaled by
    the square root of a gap's length). Only one or two large steps in a row
    in one direction are a jump; three or more are a sustained fill or drain
    and stay in the trend. Returns flags, expected changes and the pace per
    second."""
    if not steps:
        return [], [], 0.0
    interval = storage.INTERVAL
    rates = [d * interval / dt for _, dt, d in steps if dt <= CONTINUOUS] or [0.0]
    pace = statistics.median(rates)
    spread = 1.4826 * statistics.median(abs(r - pace) for r in rates)
    expected, signs = [], []
    for _, dt, d in steps:
        e = 0.0 if dt > CONTINUOUS else pace * dt / interval
        limit = max(JUMP_FLOOR, JUMP_SPREAD * spread * max(1.0, dt / interval) ** 0.5)
        expected.append(e)
        signs.append(0 if abs(d - e) < limit else 1 if d > e else -1)
    flags = [False] * len(steps)
    for sign, run in itertools.groupby(range(len(steps)), key=signs.__getitem__):
        run = list(run)
        if sign and len(run) < RUN_STEPS:
            for i in run:
                flags[i] = True
    return flags, expected, pace / interval


def drift(steps):
    """Change in free bytes per day over the steps, and the seconds they cover."""
    covered = sum(dt for _, dt, _ in steps)
    if not covered:
        return None, 0
    return sum(d for *_, d in steps) / covered * DAY, covered


def forecast(now=None, reserve_gib=None):
    """When the Data volume reaches the reserve and zero at the current pace.

    Jumps are left out first (see `jumps`). The pace is the median of the last
    7 days' daily drift (each day needs 6 hours of samples, at least 3 days);
    when the last 24 hours fall clearly faster, or with less history, it is
    the last 24 hours' drift (basis "24h"). Rates are per calendar day, so
    sleep counts as time with no change. bytes_per_day is free space lost per
    day (negative when it grows); daily_bytes_per_day lists each sampled day,
    newest first; net_bytes_per_day is the 7-day rate with the jumps;
    sampled_hours is the time the 7-day samples span. Confidence is high with
    5 or more sampled days that mostly agree with each other and with the last
    24 hours, low otherwise, none without 6 hours of samples."""
    now = int(time.time()) if now is None else int(now)
    if reserve_gib is None:
        reserve_gib = settings()["reserve_gib"]
    reserve = reserve_gib * GiB
    with db() as conn:
        latest = conn.execute(
            "SELECT ts,free,total FROM sample WHERE ts<=? AND free IS NOT NULL ORDER BY ts DESC LIMIT 1",
            (now,),
        ).fetchone()
        samples = conn.execute(
            "SELECT ts,free FROM sample WHERE ts>=? AND ts<=? AND free IS NOT NULL ORDER BY ts",
            (now - WEEK - CONTINUOUS, now),
        ).fetchall()
    steps = [s for s in steps_of(samples) if s[0] > now - WEEK]
    flags, expected, _ = jumps(steps)
    kept, ignored, ignored_bytes = [], 0, 0
    for (end, dt, d), jump, e in zip(steps, flags, expected):
        if jump:
            ignored += 1
            ignored_bytes += d - e
            d = e  # the usual pace while awake; no change across a gap
        kept.append((end, dt, d))
    recent, recent_covered = drift([s for s in kept if s[0] > now - DAY])
    net, net_covered = drift(steps)
    daily = []
    for k in range(7):
        rate, covered = drift(
            [s for s in kept if now - (k + 1) * DAY < s[0] <= now - k * DAY]
        )
        if covered >= MIN_COVERAGE:
            daily.append(rate)
    result = {
        "status": "unknown",
        "falling": False,
        "confidence": "none",
        "basis": None,
        "bytes_per_day": None,
        "recent_bytes_per_day": int(-recent)
        if recent_covered >= MIN_COVERAGE
        else None,
        "daily_bytes_per_day": [int(-r) for r in daily],
        "net_bytes_per_day": int(-net) if net_covered >= MIN_COVERAGE else None,
        "days_sampled": len(daily),
        "sampled_hours": round(net_covered / 3600, 1),
        "free": latest["free"] if latest else None,
        "total": latest["total"] if latest else None,
        "as_of": latest["ts"] if latest else None,
        "reserve": reserve,
        "days_to_reserve": None,
        "days_to_full": None,
        "reserve_at": None,
        "full_at": None,
        "ignored_jumps": ignored,
        "ignored_bytes": int(ignored_bytes),
    }
    near = recent if recent_covered >= MIN_COVERAGE else None
    if len(daily) >= 3:
        rate, basis = statistics.median(daily), "7d"
        # A fill going on now must not hide behind a quieter week: the last
        # 24 hours win when they lose twice the weekly pace plus 1 GiB a day.
        if near is not None and -near >= 2 * max(-rate, 0) + GiB:
            rate, basis = near, "24h"
    elif near is not None:
        rate, basis = near, "24h"
    else:
        return result | text(result)
    loss = -rate
    falling = loss >= STABLE_PER_DAY

    def agrees(day_rate):
        lost = -day_rate
        return lost >= STABLE_PER_DAY / 2 if falling else lost < 2 * STABLE_PER_DAY

    # Days mostly agree, and their spread is small next to the pace.
    spread = statistics.median(abs(r - rate) for r in daily) if daily else 0
    consistent = sum(map(agrees, daily)) >= 0.7 * len(daily) and spread <= max(
        0.5 * abs(rate), STABLE_PER_DAY
    )
    high = (
        basis == "7d"
        and len(daily) >= 5
        and consistent
        and (recent is None or recent_covered < MIN_COVERAGE or agrees(recent))
    )
    result |= {
        "status": "falling" if falling else "stable",
        "falling": falling,
        "confidence": "high" if high else "low",
        "basis": basis,
        "bytes_per_day": int(loss),
    }
    free = result["free"]
    if falling and free is not None:
        to_full = max(0.0, free / loss)
        to_reserve = max(0.0, (free - reserve) / loss)
        result |= {
            "days_to_full": round(to_full, 2),
            "days_to_reserve": round(to_reserve, 2),
            "full_at": int(result["as_of"] + to_full * DAY),
            "reserve_at": int(result["as_of"] + to_reserve * DAY),
        }
    return result | text(result)


def text(f):
    """Headline and one detail line for a forecast."""
    if f["status"] == "unknown":
        return {
            "headline": "Not enough data yet",
            "detail": "A forecast needs 6 hours of samples",
        }
    confidence = f"{f['confidence']} confidence"
    if not f["falling"]:
        return {
            "headline": "Not filling",
            "detail": f"Free space is stable or rising · {confidence}",
        }
    pace = f"{size(-f['bytes_per_day'])}/day"
    reserve = size(f["reserve"])
    if f["free"] is not None and f["free"] <= f["reserve"]:
        where = f"Below the {reserve} reserve"
    else:
        where = f"{reserve} reserve in {days_text(f['days_to_reserve'])}"
    return {
        "headline": f"Full in {days_text(f['days_to_full'])}",
        "detail": f"{where} · {pace} · {confidence}",
    }


# ---- notifications --------------------------------------------------------------
BIDI = {chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))}


def quote(value, limit=240):
    """An AppleScript string literal. Control and bidirectional characters become
    spaces, backslashes and quotes are escaped, so text cannot leave the string."""
    chars = []
    for ch in str(value):
        bad = unicodedata.category(ch) in ("Cc", "Zl", "Zp") or ch in BIDI
        chars.append(" " if bad else ch)
    clean = " ".join("".join(chars).split())
    if len(clean) > limit:
        clean = clean[: limit - 1] + "…"
    return '"' + clean.replace("\\", "\\\\").replace('"', '\\"') + '"'


def send(message, title=TITLE):
    """Show one macOS notification. osascript runs without a shell; the text is
    escaped into AppleScript string literals. True when it was shown. On Linux
    nothing is sent: alerts are recorded and shown on the dashboard only."""
    if storage.LINUX:
        return False
    script = f"display notification {quote(message)} with title {quote(title, 60)}"
    try:
        done = subprocess.run(
            [OSASCRIPT, "-e", script],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("Notification failed: %s", exc)
        return False
    if done.returncode:
        log.warning("Notification failed with exit code %s", done.returncode)
    return done.returncode == 0


def record(conn, now, kind, subject, level, message, sent):
    conn.execute(
        "INSERT INTO alert(ts,kind,subject,level,message,sent) VALUES(?,?,?,?,?,?)",
        (now, kind, subject, level, message, int(bool(sent))),
    )


def recent(limit=20):
    """Latest recorded alerts and digests, newest first."""
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("Limit must be 1 to 200")
    with db() as conn:
        rows = records(
            conn,
            "SELECT ts,kind,subject,message,sent FROM alert ORDER BY id DESC LIMIT ?",
            (limit,),
        )
    for row in rows:
        row["sent"] = bool(row["sent"])
    return rows


def active_conditions():
    with db() as conn:
        return records(
            conn,
            "SELECT subject,kind,ts AS notified,level FROM alert_state WHERE active=1 ORDER BY ts DESC",
        )


# ---- conditions -----------------------------------------------------------------
def worse(kind, new, old, config):
    """When a condition already notified, whether it got worse enough to
    notify again. level is free bytes (low_space), days to the reserve
    (forecast) or the folder's size at the notice (growth)."""
    if kind == "low_space":  # 20% less free space, and at least 1 GiB less
        return new <= old * 0.8 and old - new >= GiB
    if kind == "forecast":  # the reserve is 30% closer
        return new < old * 0.7
    # The folder grew by the threshold again since the last notice, so steady
    # runaway growth keeps notifying once a day.
    return new >= old + config["growth_gib"] * GiB


# Which way makes each check fire later (looser): free space and the forecast
# window fire later when lowered, the growth check when raised.
LOOSER = {
    "free_gib": -1,
    "free_percent": -1,
    "reserve_gib": -1,
    "forecast_days": -1,
    "growth_gib": 1,
}


def turns_off(changes):
    """Settings in `changes` that switch notifications or a check off, or make a
    check fire later than it does now."""
    current = settings()
    loose = []
    for key, value in changes.items():
        off = (type(value) is bool and not value) or (type(value) is int and value == 0)
        later = (
            key in LOOSER
            and type(value) is int
            and (value - current[key]) * LOOSER[key] > 0
        )
        if off or later:
            loose.append(key)
    return loose


def conditions(now, config):
    """Conditions that hold now: (kind, subject, level, message, name)."""
    found = space_conditions(now, config)
    if config["growth_gib"]:
        try:
            changed = space.changes("24h", 100)
        except (ValueError, sqlite3.Error):
            log.exception("Growth check failed")
            changed = {"sources": []}
        # A rename or replaced temp copy counts by its net change, so only
        # one that nets about zero is left out.
        # Synthetic rows (growth no scanned folder explains, other volumes)
        # are not one folder.
        grown = [
            s
            for s in changed["sources"]
            if s["kind"] != "gone"
            and not s.get("synthetic")
            and not noise(s)
            and s["delta"] > config["growth_gib"] * GiB
        ]
        # The change list can name a folder next to its children; the folder
        # speaks for them.
        listed = {s["path"] for s in grown}
        grown = [
            s for s in grown if not any(a in listed for a in space.ancestors(s["path"]))
        ]
        for s in sorted(grown, key=lambda s: -s["delta"]):
            found.append(
                (
                    "growth",
                    "growth:" + where_of(s),
                    level(s),
                    f"{named(s)} grew {about(s)}{size(s['delta'])} in 24 hours{hedge(s)}.",
                    short(s),
                )
            )
    return found


def space_conditions(now, config, f=None):
    """The low-space and forecast conditions that hold now, as in `conditions`.
    The menu bar item shows them too, so they are cheap: no folder history.
    f is the forecast with config's reserve when the caller has one."""
    found = []
    low = False
    with db() as conn:
        latest = conn.execute(
            "SELECT ts,free,total FROM sample ORDER BY ts DESC LIMIT 1"
        ).fetchone()
    fresh = latest is not None and now - latest["ts"] <= FRESH_SAMPLE
    if fresh:
        free, total = latest["free"], latest["total"]
        by_size = config["free_gib"] and free < config["free_gib"] * GiB
        by_share = (
            config["free_percent"] and free * 100 < total * config["free_percent"]
        )
        if by_size or by_share:
            low = True
            share = 100 * free / total if total else 0
            found.append(
                (
                    "low_space",
                    "low_space",
                    free,
                    f"Only {size(free)} free on the {storage.VOLUME_NAME} ({share:.0f}% of {size(total)}).",
                    None,
                )
            )
    if fresh and config["forecast_days"]:
        if f is None:
            f = forecast(now, config["reserve_gib"])
        if (
            f["falling"]
            # a low-confidence forecast needs a day of history
            and (
                f["confidence"] == "high"
                or (
                    f["confidence"] == "low"
                    and f["sampled_hours"] * 3600 >= ALERT_HISTORY
                )
            )
            and f["days_to_reserve"] is not None
            and f["days_to_reserve"] <= config["forecast_days"]
            # below the reserve the low-space alert already says it
            and not (low and f["days_to_reserve"] <= 0)
        ):
            reserve = size(f["reserve"])
            if f["days_to_reserve"] <= 0:
                when = f"is below the {reserve} reserve"
            else:
                when = f"reaches the {reserve} reserve in {days_text(f['days_to_reserve'])}"
            found.append(
                (
                    "forecast",
                    "forecast",
                    f["days_to_reserve"],
                    f"Free space {when} at {size(-f['bytes_per_day'])}/day ({f['confidence']} confidence).",
                    None,
                )
            )
    return found


def check(now, config):
    """Notify conditions that hold now, at most once per condition a day, and
    again only when it got worse. At most MAX_GROWTH_NOTICES growth
    notifications go out per pass; the last one sums up the rest, which are
    recorded and rate-limited like the others. Returns the alerts recorded."""
    found = conditions(now, config)
    with db() as conn:
        state = {
            r["subject"]: dict(r) for r in conn.execute("SELECT * FROM alert_state")
        }
    due = []
    for item in found:
        kind, subject, level = item[:3]
        row = state.get(subject)
        if row and now - row["ts"] < REPEAT_AFTER:
            continue
        if row and row["active"] and not worse(kind, level, row["level"], config):
            continue
        due.append(item)
    growth = [c for c in due if c[0] == "growth"]
    notices = [(c[3], [c]) for c in due if c[0] != "growth"]
    if len(growth) > MAX_GROWTH_NOTICES:
        head, rest = growth[: MAX_GROWTH_NOTICES - 1], growth[MAX_GROWTH_NOTICES - 1 :]
        names = ", ".join(c[4] for c in rest)
        summary = f"{len(rest)} more folders grew more than {config['growth_gib']} GiB in 24 hours: {names}."
        notices += [(c[3], [c]) for c in head] + [(summary, rest)]
    else:
        notices += [(c[3], [c]) for c in growth]
    # Notify outside the database transaction; osascript can take a moment.
    shown_ = [(items, send(message)) for message, items in notices]
    holding = {c[1] for c in found}
    with db() as conn:
        for items, ok in shown_:
            for kind, subject, level, message, _ in items:
                record(conn, now, kind, subject, level, message, ok)
                conn.execute(
                    "INSERT OR REPLACE INTO alert_state(subject,kind,ts,level,active) VALUES(?,?,?,?,1)",
                    (subject, kind, now, level),
                )
        cleared = [s for s, row in state.items() if row["active"] and s not in holding]
        conn.executemany(
            "UPDATE alert_state SET active=0 WHERE subject=?", [(s,) for s in cleared]
        )
    return [
        {"kind": c[0], "subject": c[1], "message": c[3], "sent": ok}
        for items, ok in shown_
        for c in items
    ]


# ---- came back --------------------------------------------------------------------
def scope_folders(rule):
    """Folders a rule cleans, relative to home or absolute."""
    if rule["scope"] == cleanup.CUSTOM:
        return (rule["root"],) if rule.get("root") else ()
    spec = cleanup.SCOPES.get(rule["scope"], {})
    return tuple(spec.get("paths") or spec.get("targets") or spec.get("roots") or ())


def key_of(path):
    try:
        return space.normalize(
            cleanup.shown(path) if not path.startswith(("/", "~")) else path
        )
    except ValueError:
        return None


def folders_of(row, rule):
    """Recorded folders an audit row freed space in, with who freed it."""
    path = key_of(row["path"]) if row["status"] != "ran" else None
    if row["status"] == "trashed":
        return [(path, "Trash")] if path else []
    if rule is None:
        return [(space.parent(path), "Deleted rule")] if path else []
    if row["status"] == "ran":
        return [(k, rule["name"]) for k in map(key_of, scope_folders(rule)) if k]
    if path is None:
        return []
    for root in map(key_of, scope_folders(rule)):
        if root and path.startswith(root + "/"):
            return [(root, rule["name"])]
    return [(space.parent(path), rule["name"])]


def came_back(now=None):
    """Folders cleaned by a rule or moved to the Trash in the last 14 days that
    grew back by at least 1 GiB or half of what was freed. regrown is the
    current size minus the lowest size recorded since the first cleanup. What
    a command freed is shared by its target folders the scanner has recorded,
    so it counts once."""
    now = int(time.time()) if now is None else int(now)
    since = now - CAME_BACK_DAYS * DAY
    with db() as conn:

        def recorded(path):
            return (
                conn.execute(
                    "SELECT 1 FROM node WHERE path=? UNION ALL SELECT 1 FROM point WHERE path=? LIMIT 1",
                    (path, path),
                ).fetchone()
                is not None
            )

        rules = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM rule")}
        rows = conn.execute(
            """SELECT ts,rule_id,path,bytes,status FROM audit WHERE ts>=? AND bytes>0
               AND status IN ('removed','ran','trashed') ORDER BY ts""",
            (since,),
        ).fetchall()
        groups = {}
        for row in rows:
            targets = [
                (folder, by)
                for folder, by in folders_of(row, rules.get(row["rule_id"]))
                if folder is not None
            ]
            if row["status"] == "ran":
                targets = [t for t in targets if recorded(t[0])]
            for folder, by in targets:
                group = groups.setdefault(
                    folder,
                    {"path": folder, "freed": 0, "cleaned_at": row["ts"], "by": by},
                )
                group["freed"] += row["bytes"] // len(targets)
                group["last_cleaned"] = row["ts"]
                if row["status"] == "ran":
                    group["command"] = True  # freed space estimated from free space
        found = []
        for group in groups.values():
            if group["freed"] < CAME_BACK_MIN_FREED:
                continue
            node = conn.execute(
                "SELECT bytes FROM node WHERE path=?", (group["path"],)
            ).fetchone()
            low = conn.execute(
                "SELECT MIN(bytes) FROM point WHERE path=? AND ts>=?",
                (group["path"], group["cleaned_at"]),
            ).fetchone()[0]
            if node is None and low is None:
                continue  # never recorded: still under 16 MiB
            current = node[0] if node else 0
            after = current if low is None else min(low, current)
            regrown = current - after
            if regrown <= 0 or (
                regrown < CAME_BACK_BYTES and regrown < CAME_BACK_SHARE * group["freed"]
            ):
                continue
            how = (
                f"it was moved to the Trash on {date_text(group['cleaned_at'])}"
                if group["by"] == "Trash"
                else f"“{group['by']}” cleaned it on {date_text(group['cleaned_at'])}"
            )
            # The regrowth is scanned; tying it to the cleanup is inferred.
            basis = "Matched to the cleanup by folder; regrowth scanned" + (
                ", freed space estimated from free space before and after the command"
                if group.pop("command", False)
                else ""
            )
            found.append(
                group
                | {
                    "after": after,
                    "bytes": current,
                    "regrown": regrown,
                    "certainty": "likely",
                    "basis": basis,
                    "message": f"{shown(group['path'])} came back: {size(regrown, True)} since {how} ({size(group['freed'])} freed).",
                }
            )
    found.sort(key=lambda g: -g["regrown"])
    return found


# ---- weekly digest ----------------------------------------------------------------
def entry(source):
    return {
        "path": source["path"],
        "kind": source["kind"],
        "delta": source["delta"],
        "bytes": source["bytes"],
        "label": label_of(source),
        # Who wrote the label: an agent's text is not the owner's word.
        "label_source": source.get("label_source") if label_of(source) else None,
        "certainty": source.get("certainty"),
        "basis": source.get("basis"),
    }


def unseen_line(source):
    """A digest line for a synthetic row: what no scanned folder explains, or
    the other volumes' change as macOS reports it. Compared by du, deleted or
    new clones read as unseen space, so the line names them first."""
    if source["kind"] == "volumes":
        return f"Other volumes {size(source['delta'], True)}, reported by macOS; Diskline can't see which files."
    if storage.LINUX:  # no clones or snapshots there
        why = "unreadable folders, deleted files still open and the like"
    elif source.get("scanned_basis") == "attributed":
        why = "local snapshots, unreadable folders, edited clones and the like"
    else:
        why = "clones, which du counts in full, local snapshots, unreadable folders and the like"
    return f"{source['name']}: {size(source['delta'], True)}, cause unknown ({why})."


def build_digest(now=None):
    """A plain-language summary of the last 7 days. Read-only: nothing is stored."""
    now = int(time.time()) if now is None else int(now)
    since = now - WEEK
    with db() as conn:
        start = (
            conn.execute(
                "SELECT ts,free,used FROM sample WHERE ts<=? ORDER BY ts DESC LIMIT 1",
                (since,),
            ).fetchone()
            or conn.execute(
                "SELECT ts,free,used FROM sample WHERE ts>? ORDER BY ts LIMIT 1",
                (since,),
            ).fetchone()
        )
        end = conn.execute(
            "SELECT ts,free,used FROM sample WHERE ts<=? ORDER BY ts DESC LIMIT 1",
            (now,),
        ).fetchone()
        freed = {
            (r["actor"], r["status"]): (r["bytes"] or 0, r["items"])
            for r in conn.execute(
                """SELECT CASE WHEN rule_id IN ('manual','agent') THEN 'trash' ELSE 'rule' END AS actor,
                   status,SUM(bytes) AS bytes,COUNT(*) AS items FROM audit
                   WHERE ts>=? AND status IN ('removed','ran','trashed') GROUP BY actor,status""",
                (since,),
            )
        }
    try:
        changed = space.changes("7d", 100)
    except (ValueError, sqlite3.Error):
        changed = {"sources": [], "baseline": None}
    # Renames and replaced temp copies that net about zero are not news. The
    # change list ranks folded entries by the bytes they moved, so rank by net.
    synthetic = [s for s in changed["sources"] if s.get("synthetic")]
    sources = [
        s
        for s in changed["sources"]
        if s["delta"] and not noise(s) and not s.get("synthetic")
    ]
    grew = sorted((s for s in sources if s["delta"] > 0), key=lambda s: -s["delta"])[:3]
    shrank = sorted((s for s in sources if s["delta"] < 0), key=lambda s: s["delta"])[
        :3
    ]
    rule_files = freed.get(("rule", "removed"), (0, 0))
    rule_runs = freed.get(("rule", "ran"), (0, 0))
    trashed = freed.get(("trash", "trashed"), (0, 0))
    rules_bytes = rule_files[0] + rule_runs[0]
    current = forecast(now)
    back = came_back(now)

    lines = []
    if start and end and end["ts"] > start["ts"]:
        delta = end["free"] - start["free"]
        period = (
            "this week"
            if start["ts"] <= since + DAY
            else f"since {date_text(start['ts'])}"
        )
        if abs(delta) < GiB / 2:
            lines.append(
                f"Free space stayed about the same {period}, at {size(end['free'])}."
            )
        else:
            way = "fell" if delta < 0 else "rose"
            lines.append(
                f"Free space {way} {size(abs(delta))} {period}, to {size(end['free'])}."
            )
    else:
        delta = None
        lines.append("Not enough samples for a weekly change yet.")
    if grew:
        lines.append(
            "Grew most: " + ", ".join(f"{named(s)} {amount(s)}" for s in grew) + "."
        )
    if shrank:
        lines.append(
            "Shrank most: "
            + ", ".join(
                f"{named(s)} {amount(s)}"
                + (" (deleted)" if s["kind"] == "gone" else "")
                for s in shrank
            )
            + "."
        )
    for item in synthetic:
        lines.append(unseen_line(item))
    if not changed.get("baseline"):
        lines.append("Folder changes appear after the first full scan.")
    cleaned = []
    if rules_bytes:
        cleaned.append(f"cleanup rules freed {size(rules_bytes)}")
    if trashed[0]:
        cleaned.append(f"{size(trashed[0])} moved to the Trash")
    if cleaned:
        sentence = ", ".join(cleaned) + "."
        lines.append(sentence[0].upper() + sentence[1:])
    else:
        lines.append("No cleanup this week.")
    line = f"Forecast: {current['headline']} ({current['detail']})."
    jumped = current["ignored_jumps"]
    if jumped and current["status"] != "unknown":
        # Only changes of 1 GiB or more count as jumps; a quiet sleep never does.
        noun = "change" if jumped == 1 else "changes"
        line += f" It leaves out {jumped} sudden {noun} of 1 GiB or more, such as cleanups or big downloads."
    lines.append(line)
    for item in back[:3]:
        lines.append(item["message"])

    summary = [
        f"Free space {size(delta, True)} this week"
        if delta is not None
        else "Weekly digest"
    ]
    if grew:
        summary.append(f"grew most: {short(grew[0])} {amount(grew[0])}")
    if back:
        summary.append(f"{shown(back[0]['path']).rsplit('/', 1)[-1]} came back")
    summary.append(current["headline"])
    return {
        "ts": now,
        "since": since,
        "free": end["free"] if end else None,
        "free_delta": delta,
        "used_delta": end["used"] - start["used"]
        if start and end and delta is not None
        else None,
        "grew": [entry(s) for s in grew],
        "shrank": [entry(s) for s in shrank],
        # What no scanned folder explains, and the other volumes' change.
        "unseen": [
            {
                k: s[k]
                for k in ("kind", "name", "delta", "certainty", "basis", "scanned_basis")
                if k in s
            }
            for s in synthetic
        ],
        "cleanup": {
            "rules_bytes": rules_bytes,
            "rule_files": rule_files[1],
            "rule_commands": rule_runs[1],
            "trash_bytes": trashed[0],
            "trash_items": trashed[1],
        },
        "forecast": {
            k: current[k]
            for k in (
                "status",
                "confidence",
                "bytes_per_day",
                "days_to_full",
                "days_to_reserve",
                "headline",
                "detail",
            )
        },
        "came_back": back,
        "lines": lines,
        "text": "\n".join(lines),
        "summary": " · ".join(summary) + ".",
    }


def store_digest(digest):
    with db() as conn:
        conn.execute(
            "INSERT INTO digest(ts,since,summary,data) VALUES(?,?,?,?)",
            (digest["ts"], digest["since"], digest["summary"], json.dumps(digest)),
        )


def latest_digest():
    """The last stored weekly digest, or None."""
    with db() as conn:
        row = conn.execute(
            "SELECT data FROM digest ORDER BY ts DESC, id DESC LIMIT 1"
        ).fetchone()
    return json.loads(row[0]) if row else None


def digest_due(now):
    """A week after the last digest; the first once samples cover a week."""
    with db() as conn:
        last = conn.execute("SELECT MAX(ts) FROM digest").fetchone()[0]
        first = conn.execute("SELECT MIN(ts) FROM sample").fetchone()[0]
    if last is not None:
        return now - last >= DIGEST_EVERY
    return first is not None and now - first >= DIGEST_EVERY


# ---- worker -------------------------------------------------------------------------
def tick(now=None):
    """One pass of the alerts worker: conditions, then the weekly digest."""
    now = int(time.time()) if now is None else int(now)
    config = settings()
    if config["enabled"]:
        check(now, config)
    if digest_due(now):
        digest = build_digest(now)
        store_digest(digest)
        if config["enabled"] and config["digest"]:
            ok = send(digest["summary"])
            with db() as conn:
                record(conn, now, "digest", "digest", None, digest["summary"], ok)
    with db() as conn:
        conn.execute("DELETE FROM alert WHERE ts<?", (now - KEEP_ALERTS,))
        conn.execute(
            "DELETE FROM alert_state WHERE active=0 AND ts<?", (now - KEEP_ALERTS,)
        )
        conn.execute("DELETE FROM digest WHERE ts<?", (now - KEEP_DIGESTS,))


def loop(stop):
    """Monitor-service thread: check about every 5 minutes, beat every minute."""
    health = WorkerHealth("alerts")
    next_check = 0.0
    while not stop.is_set():
        health.beat()
        if time.monotonic() >= next_check:
            next_check = time.monotonic() + CHECK_EVERY
            try:
                tick()
                with db() as conn:  # active again: an old error no longer applies
                    conn.execute(
                        "INSERT OR REPLACE INTO health VALUES('alerts','active')"
                    )
                    conn.execute("DELETE FROM health WHERE key='alerts_error'")
            except Exception as exc:  # noqa: BLE001 - the thread must outlive any pass
                health.failed("alerts_error", exc)
        stop.wait(60)
