from __future__ import annotations

import logging
import os
import selectors
import subprocess
import threading
import time

import sessions
import space
from storage import EVENTS, INTERVAL, LINUX, SCANNER, VOLUME, WorkerHealth, db, status

if LINUX:
    import linux

PROBE = SCANNER
FLUSH_EVERY = 4  # seconds; inotify events are folded per folder like FSEvents latency


def volume():
    if LINUX:
        return linux.capacity(VOLUME)
    line = (
        subprocess.check_output(["/bin/df", "-kP", VOLUME], timeout=8)
        .splitlines()[-1]
        .split()
    )
    return tuple(int(n) * 1024 for n in line[1:4])


def processes():
    if LINUX:
        return linux.writers()
    raw = subprocess.check_output([PROBE, "writers"], timeout=15)
    snapshot = {}
    for record in raw.split(b"\0"):
        if record:
            pid, start, birth, lifetime, name = record.split(b"\t", 4)
            snapshot[int(pid), int(start)] = (
                name.decode("utf8", "replace"),
                int(lifetime),
                int(birth),
            )
    return snapshot


class Collector:
    def __init__(self):
        self.stop = threading.Event()
        self.space = space.Space()
        self.previous = {}
        self.last_ts = None
        self.boot = (
            linux.boot_id()
            if LINUX
            else subprocess.check_output(
                ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], timeout=5
            )
            .decode()
            .strip()
        )
        with db() as conn:
            boot = conn.execute(
                "SELECT value FROM health WHERE key='baseline_boot'"
            ).fetchone()
            if boot and boot[0] == self.boot:
                self.last_ts = conn.execute("SELECT MAX(ts) FROM sample").fetchone()[0]
                self.previous = {
                    (pid, start): written
                    for pid, start, written in conn.execute(
                        "SELECT pid,start,lifetime FROM baseline"
                    )
                }
        self.watcher = None
        self.watch_runs = 0
        self.threads = []

    def start(self):
        for method in (self.watch, self.collect, self.scan, self.alerts):
            thread = threading.Thread(target=method, daemon=True, name=method.__name__)
            self.threads.append(thread)
            thread.start()

    def close(self):
        self.stop.set()
        self.space.wake.set()
        watcher = self.watcher
        if watcher is not None:
            watcher.terminate()
        for thread in self.threads:
            thread.join(timeout=2)

    def watch(self):
        health = WorkerHealth(EVENTS)
        while not self.stop.is_set():
            health.beat()
            try:
                self.watch_stream(health)
            except Exception as exc:
                health.failed("watch_error", exc)
            health.record("watch", "offline")
            self.stop.wait(10)

    def watch_inotify(self, health):
        """Watch recorded folders; sync the watch set after every scan reload."""
        with linux.Inotify() as events:
            status("watch", "active")
            # A restart after a failure missed whatever changed in between.
            pending = {None} if self.watch_runs else set()
            self.watch_runs += 1
            generation, flushed = None, time.monotonic()
            while not self.stop.is_set():
                health.beat()
                if generation != self.space.generation:
                    generation = self.space.generation
                    complete = events.sync(
                        self.space.watch_targets(), linux.watch_cap()
                    )
                    status("watch", "active" if complete else "capped")
                    if not complete:
                        pending.add(None)
                pending.update(events.read(timeout=2))
                if pending and time.monotonic() - flushed >= FLUSH_EVERY:
                    for path in pending - {None}:
                        self.space.note(path, 0, None)
                    if None in pending:  # dropped events or folders left unwatched
                        status("last_event_gap", int(time.time()))
                        self.space.note(space.DATA, 0x2, None)
                    pending, flushed = set(), time.monotonic()

    def watch_stream(self, health):
        if LINUX:
            return self.watch_inotify(health)
        with db() as conn:
            row = conn.execute(
                "SELECT value FROM health WHERE key='fsevents_id'"
            ).fetchone()
        since = ["--since", row[0]] if row and row[0].isdigit() else []
        with subprocess.Popen(
            [PROBE, "watch", *since, "/"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        ) as child:
            self.watcher = child
            try:
                status("watch", "active")
                fragment = b""
                with selectors.DefaultSelector() as selector:
                    selector.register(child.stdout, selectors.EVENT_READ)
                    while not self.stop.is_set():
                        health.beat()
                        if not selector.select(timeout=10):
                            continue
                        data = os.read(child.stdout.fileno(), 65536)
                        if not data:
                            return
                        *items, fragment = (fragment + data).split(b"\0")
                        for item in items:
                            flags, event_id, raw = item.split(b"\t", 2)
                            flags = int(flags)
                            if flags & 0x6:  # UserDropped or KernelDropped
                                status("last_event_gap", int(time.time()))
                            self.space.note(os.fsdecode(raw), flags, int(event_id))
            finally:
                child.kill()
                self.watcher = None

    def scan(self):
        self.space.loop(self.stop)

    def alerts(self):
        import alerts

        alerts.loop(self.stop)

    def sample(self):
        now = int(time.time())
        total, used, free = volume()
        try:
            current = processes()
            status("writers", "active")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            current = {}
            status("writers", str(exc))
        # The process tree right after the counters, for agent sessions.
        table = failed = None
        if current:
            try:
                table = sessions.process_table()
            except Exception as exc:  # never costs the sample
                failed = exc
        interval = (
            now - self.last_ts
            if self.last_ts and now > self.last_ts and self.previous
            else None
        )
        rows, deltas = [], {}
        for key, (name, lifetime, birth) in current.items():
            delta = None
            if interval:
                if key in self.previous:
                    delta = max(0, lifetime - self.previous[key])
                elif birth > self.last_ts:
                    delta = lifetime
            deltas[key] = delta
            rows.append((now, key[0], name, lifetime, delta))
        top = {r[1]: r for r in sorted(rows, key=lambda r: r[3], reverse=True)[:30]}
        top.update(
            (r[1], r)
            for r in sorted(
                rows, key=lambda r: r[4] if r[4] is not None else -1, reverse=True
            )[:30]
        )
        with db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO sample VALUES(?,?,?,?,?,?)",
                (now, total, used, free, interval, len(rows)),
            )
            conn.executemany("INSERT INTO writer VALUES(?,?,?,?,?)", top.values())
            conn.execute("DELETE FROM baseline")
            conn.executemany(
                "INSERT INTO baseline VALUES(?,?,?)",
                [(pid, start, p[1]) for (pid, start), p in current.items()],
            )
            conn.execute(
                "INSERT OR REPLACE INTO health VALUES('baseline_boot',?)", (self.boot,)
            )
            conn.execute("DELETE FROM sample WHERE ts<?", (now - 30 * 86400,))
            conn.execute("DELETE FROM activity WHERE ts<?", (now - 86400,))
        self.previous = {key: p[1] for key, p in current.items()}
        self.last_ts = now
        status("collector", "active")
        if table is not None:
            self.sessions(now, table, current, deltas, interval)
        elif failed is not None:
            status("sessions", f"{type(failed).__name__}: {failed}"[:500])

    def sessions(self, now, table, current, deltas, interval):
        """Agent sessions in their own transaction, after the sample is saved:
        a failure here never costs the sample."""
        try:
            observed = sessions.observe(table, current, deltas, boot=self.boot)
            total = sum(d for d in deltas.values() if d) if interval else None
            alive = {(p.pid, sessions.skey(p)) for p in table.values()}
            with db() as conn:
                sessions.record(conn, now, observed, total, alive, self.boot)
        except Exception as exc:
            logging.exception("Agent sessions failed")
            status("sessions", f"{type(exc).__name__}: {exc}"[:500])
            return
        status("sessions", "active")

    def collect(self):
        health = WorkerHealth("sampler")
        next_sample = None
        while not self.stop.is_set():
            health.beat()
            try:
                if next_sample is None:
                    with db() as conn:
                        latest = conn.execute("SELECT MAX(ts) FROM sample").fetchone()[
                            0
                        ]
                    delay = (
                        max(0, min(INTERVAL, latest + INTERVAL - time.time()))
                        if latest
                        else 0
                    )
                    next_sample = time.monotonic() + delay
                if time.monotonic() >= next_sample:
                    self.sample()
                    next_sample = time.monotonic() + INTERVAL
            except Exception as exc:
                health.failed("collector", exc)
            self.stop.wait(10)
