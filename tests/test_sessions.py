import asyncio
import contextlib
import http.client
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import agent
import cleanup
import linux
import monitor
import sessions
import space
import storage

MiB = 2**20
GiB = 2**30
DAY = 86400
LINUX = sys.platform == "linux"
MAC = sys.platform == "darwin"
P = sessions.Proc


def table(*procs):
    return {p.pid: p for p in procs}


class SessionTests(unittest.TestCase):
    """Agent sessions on synthetic process tables and a temporary database."""

    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.tmp = tmp
        self.home = tmp / "home"
        self.home.mkdir()
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "HOME", self.home))
            self.stack.enter_context(patch.object(module, "STATE", tmp / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(tmp)))
        storage.initialize()
        self.base = space.home_key()  # "/home" here
        self.cwds = {}

    def cwd(self, pid):
        return self.cwds.get(pid)

    # ---- which process is an agent ---------------------------------------------------
    def test_identify_known_agents_by_program_script_and_package(self):
        cases = [
            ("claude", None, "claude"),
            ("codex", None, "codex"),
            ("cursor-agent", None, "cursor"),
            ("Claude", None, None),  # the desktop app is not the CLI
            ("Codex (Aperitif)", None, None),
            ("zsh", ["zsh", "-c", "claude"], None),  # only interpreters are read
            ("node", ["node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"], "claude"),
            ("node", ["claude", "--resume"], "claude"),  # process.title
            ("node", ["node", "--no-warnings", "/opt/homebrew/bin/gemini"], "gemini"),
            ("node", ["node", "/x/node_modules/@github/copilot/index.js"], "copilot"),
            ("node", ["node", "/x/@openai/codex/bin/codex.js"], "codex"),
            ("node", ["node", "/x/@anthropic-ai/claude-code-mcp/dist/index.js"], None),
            ("node", ["node", "./mcp/server.mjs"], None),
            ("node", ["node", "/srv/app.js", "claude"], None),  # an argument, not the script
            ("python3.12", ["python3", "-m", "aider", "--model", "x"], "aider"),
            ("Python", ["Python", "/Users/me/.local/bin/aider"], "aider"),
            ("bun", ["bun", "/x/opencode-ai/bin/opencode"], "opencode"),
            ("node", None, None),
            # Options whose value is the next argument are not the script.
            ("node", ["node", "--max-old-space-size", "8192", "/x/@anthropic-ai/claude-code/cli.js"], "claude"),
            ("node", ["node", "--require", "/x/hook.js", "/x/node_modules/.bin/codex"], "codex"),
            ("node", ["node", "-e", "require('claude')"], None),
            ("node", ["node", "--max-old-space-size", "8192", "/srv/app.js", "claude"], None),
            # -m names a module only before the script; after it, it is the script's own.
            ("python3", ["python3", "-X", "dev", "-m", "aider"], "aider"),
            ("python3", ["python3", "eval.py", "-m", "claude"], None),
            ("node", ["node", "server.js", "-m", "gemini"], None),
            ("python3", ["python3", "-m", "pytest", "-k", "claude"], None),
        ]
        for name, argv, want in cases:
            with self.subTest(name=name, argv=argv):
                self.assertEqual(sessions.identify(name, argv), want)
        # Native installs named by their version, and names other tools share.
        home = "/Users/me"
        paths = [
            ("2.0.52", None, f"{home}/.local/share/claude/versions/2.0.52", "claude"),
            ("2.0.52", ["claude", "--resume"], None, "claude"),  # argv[0] of an unknown executable
            ("1.4.0", None, "/opt/tool/1.4.0", None),
            ("1.4.0", ["tool"], "/opt/tool/1.4.0", None),
            ("goose", ["goose", "up"], f"{home}/go/bin/goose", None),  # database migrations
            ("goose", ["goose", "status"], "/opt/homebrew/Cellar/goose/3.26.0/bin/goose", None),
            ("goose", None, "/opt/homebrew/Cellar/block-goose-cli/1.9.0/bin/goose", "goose"),
            ("goose", ["goose", "session"], f"{home}/go/bin/goose", "goose"),
            ("claude", None, f"{home}/.local/bin/claude", "claude"),
        ]
        for name, argv, path, want in paths:
            with self.subTest(name=name, argv=argv, path=path):
                self.assertEqual(sessions.identify(name, argv, path), want)
        self.assertTrue(all(map(sessions.needs_argv, ("node", "python3.12", "2.0.52", "goose"))))
        self.assertFalse(any(map(sessions.needs_argv, ("claude", "zsh", "Codex (Aperitif)"))))

    def test_parse_procargs(self):
        argv = [b"/opt/homebrew/bin/node", b"/x/cli.js", b"--flag"]
        raw = (
            len(argv).to_bytes(4, sys.byteorder)
            + b"/opt/homebrew/Cellar/node/24/bin/node\0\0\0\0"
            + b"\0".join(argv)
            + b"\0HOME=/Users/me\0"
        )
        self.assertEqual(sessions.parse_procargs(raw), [os.fsdecode(a) for a in argv])
        self.assertIsNone(sessions.parse_procargs(b"\1\0"))
        self.assertIsNone(sessions.parse_procargs((5).to_bytes(4, sys.byteorder) + b"x\0a\0"))

    # ---- the process tree --------------------------------------------------------------
    def tree(self):
        """A terminal running Claude Code through a launcher, a build below
        it, a nested Codex and a later nested Claude, an orphan, and a
        process whose parent pid was reused."""
        return table(
            P(100, 1, 1000, "zsh", None),
            P(200, 100, 1010, "claude", None),  # bin/claude
            P(201, 200, 1010, "launcher", None),
            P(202, 201, 1011, "claude", None),  # the real Claude Code, 1 s later
            P(210, 202, 1100, "bash", None),
            P(211, 210, 1101, "make", None),
            P(300, 210, 1200, "codex", None),  # nested agent
            P(301, 300, 1201, "cargo", None),
            P(310, 202, 1300, "node", ["claude", "-p", "x"]),  # claude -p, much later
            P(311, 310, 1301, "git", None),
            P(400, 1, 1050, "sleep", None),  # orphan: no agent above
            P(500, 200, 900, "cc", None),  # its parent pid 200 is younger: reused
        )

    def test_tree_innermost_launchers_nesting_orphans_and_reuse(self):
        owner, roots = sessions.tree(self.tree())
        self.assertEqual(
            {pid: owner.get(pid) for pid in (100, 200, 201, 202, 210, 211, 300, 301, 310, 311, 400, 500)},
            {
                100: None,
                200: 200,
                201: 200,
                202: 200,  # launcher folded in
                210: 200,
                211: 200,
                300: 300,  # innermost agent wins
                301: 300,
                310: 310,  # same agent, but not a launcher (290 s later)
                311: 310,
                400: None,
                500: None,
            },
        )
        self.assertEqual(roots, {200: ("claude", None), 300: ("codex", 200), 310: ("claude", 200)})

    def test_a_nested_agent_started_right_away_is_not_a_launcher(self):
        # Same agent within 5 seconds, but its parent also runs an MCP server:
        # a real session with a nested one, not a launcher.
        procs = table(
            P(600, 1, 5000, "claude", None),
            P(601, 600, 5001, "node", ["node", "/x/mcp/server.js"]),
            P(602, 600, 5002, "claude", None),
        )
        owner, roots = sessions.tree(procs)
        self.assertEqual(owner, {600: 600, 601: 600, 602: 602})
        self.assertEqual(roots, {600: ("claude", None), 602: ("claude", 600)})

    def test_tree_survives_loops_and_missing_parents(self):
        loop = table(
            P(10, 11, 100, "claude", None),
            P(11, 10, 100, "codex", None),
            P(12, 11, 100, "bash", None),
            P(13, 99, 100, "codex", None),
        )
        owner, roots = sessions.tree(loop)
        self.assertEqual(owner[12], owner[11])
        self.assertEqual(set(roots), {owner[10], owner[11], 13})

    def test_observe_gives_each_delta_to_its_session(self):
        procs = self.tree()
        self.cwds = {200: "/work/app", 300: "/", 301: "/work/app/crate", 310: "/work/app"}
        current = {
            (202, 7): ("claude", 5000, 1011),
            (211, 7): ("make", 900, 1101),
            (301, 7): ("cargo", 4000, 1201),
            (311, 7): ("git", 30, 1301),
            (400, 7): ("sleep", 70, 1050),  # orphan: nobody's
            (210, 7): ("bash", 10, 999),  # a different process under pid 210
        }
        deltas = {(202, 7): 300, (211, 7): None, (301, 7): 4000, (311, 7): 30, (400, 7): 70, (210, 7): 5}
        found = sessions.observe(procs, current, deltas, self.cwd)
        self.assertEqual(set(found), {"200-1010", "300-1200", "310-1300"})
        claude, codex, nested = found["200-1010"], found["300-1200"], found["310-1300"]
        self.assertEqual((claude["written"], claude["before"]), (300, {(202, 1011): 4700, (211, 1101): 900}))
        self.assertEqual((codex["written"], codex["before"]), (4000, {}))
        self.assertEqual((nested["written"], nested["parent"]), (30, "200-1010"))
        self.assertEqual(codex["parent"], "200-1010")
        # The agent's own folder, else where its processes work.
        self.assertEqual((claude["cwd"], claude["cwd_basis"]), ("/work/app", "process"))
        self.assertEqual((codex["cwd"], codex["cwd_basis"]), ("/work/app/crate", "children"))
        self.assertEqual(
            claude["members"], [(200, 1010), (201, 1010), (202, 1011), (210, 1100), (211, 1101)]
        )

    # ---- persistence through the collector -----------------------------------------
    def collector(self, steps, boot=None):
        """Run Collector.sample over (time, writers, process table) steps."""
        c = monitor.Collector()
        if boot:
            c.boot = boot
        self.boot = c.boot
        clock = {"now": 0}
        with (
            patch("monitor.volume", return_value=(1000 * GiB, 600 * GiB, 300 * GiB)),
            patch("monitor.processes", side_effect=[s[1] for s in steps]),
            patch.object(sessions, "process_table", side_effect=[s[2] for s in steps]),
            patch.object(sessions, "cwd_of", side_effect=self.cwd),
            patch("time.time", side_effect=lambda: clock["now"]),
        ):
            for now, _, _ in steps:
                clock["now"] = now
                c.sample()
        return c

    def sid(self, pid, key):
        return f"{pid}-{key}-{sessions.boot_tag(self.boot)}"

    def sessions(self):
        with storage.db() as conn:
            return {r["id"]: r for r in storage.records(conn, "SELECT * FROM agent_session")}

    def test_sessions_persist_across_samples_exit_and_pid_reuse(self):
        t0 = int(time.time()) - 3600
        agent1 = P(200, 100, t0 - 600, "claude", None)
        build = P(210, 200, t0 + 200, "cargo", None)
        shell = P(100, 1, t0 - 900, "zsh", None)
        reused = P(200, 100, t0 + 700, "claude", None)  # same pid, a new process
        self.cwds = {200: str(self.home / "app")}
        self.collector(
            [
                (t0, {(200, 1): ("claude", 1000, t0 - 600)}, table(shell, agent1)),
                (
                    t0 + 300,
                    {(200, 1): ("claude", 1500, t0 - 600), (210, 2): ("cargo", 800, t0 + 200)},
                    table(shell, agent1, build),
                ),
                (t0 + 600, {(100, 0): ("zsh", 5, t0 - 900)}, table(shell)),  # the agent exited
                (t0 + 900, {(200, 3): ("claude", 40, t0 + 700)}, table(shell, reused)),
            ]
        )
        found = self.sessions()
        self.assertEqual(set(found), {self.sid(200, t0 - 600), self.sid(200, t0 + 700)})
        old, new = found[self.sid(200, t0 - 600)], found[self.sid(200, t0 + 700)]
        # First sample: no interval yet, so what it had written counts as before.
        self.assertEqual((old["written_before"], old["written"]), (1000, 500 + 800))
        self.assertEqual((old["first_seen"], old["last_seen"], old["alive"]), (t0, t0 + 300, 0))
        self.assertEqual((old["processes"], old["cwd"], old["agent"]), (2, str(self.home / "app"), "claude"))
        self.assertEqual((new["written"], new["written_before"], new["alive"]), (40, 0, 1))
        with storage.db() as conn:
            series = conn.execute("SELECT ts,session,written FROM agent_sample ORDER BY ts").fetchall()
            totals = dict(conn.execute("SELECT ts,written FROM write_total").fetchall())
        self.assertEqual(
            [tuple(r) for r in series],
            [(t0 + 300, old["id"], 1300), (t0 + 900, new["id"], 40)],
        )
        self.assertEqual(totals, {t0 + 300: 1300, t0 + 600: 0, t0 + 900: 40})
        self.assertEqual(storage.summary()["health"]["sessions"], "active")

    def total(self, out=None):
        out = out or sessions.listing("24h", 12)
        return sum(s["written_total"] for s in out["sessions"])

    def test_a_launcher_exit_continues_its_session_without_counting_twice(self):
        t0 = int(time.time()) - 3000
        S = t0 - 100
        zsh = P(100, 1, S - 50, "zsh", None)
        outer = P(200, 100, S, "claude", None)  # bin/claude
        inner = P(202, 200, S + 1, "claude", None)  # the real Claude Code, folded in
        orphan = P(202, 1, S + 1, "claude", None)  # bin/claude exited: re-parented
        self.cwds = {200: str(self.home / "app"), 202: str(self.home / "app")}
        self.collector(
            [
                (t0, {(202, 1): ("claude", 100 * MiB, S + 1)}, table(zsh, outer, inner)),
                (t0 + 300, {(202, 1): ("claude", 200 * MiB, S + 1)}, table(zsh, outer, inner)),
                (t0 + 600, {(202, 1): ("claude", 210 * MiB, S + 1)}, table(zsh, orphan)),
            ]
        )
        [row] = self.sessions().values()
        self.assertEqual(row["id"], self.sid(200, S))
        self.assertEqual((row["written_before"], row["written"]), (100 * MiB, 110 * MiB))
        self.assertEqual((row["alive"], row["pid"], row["processes"]), (1, 202, 2))
        out = sessions.listing("24h", 12)
        self.assertEqual(out["totals"]["written"], 210 * MiB)  # what the process really wrote
        self.assertEqual(self.total(out), 210 * MiB)
        self.assertEqual(out["totals"]["sampled"], 110 * MiB)

    def test_a_new_agent_inside_a_session_counts_earlier_writes_once(self):
        # node sets process.title after starting: a tool first seen as plain
        # node shows up as Codex a sample later, a session of its own.
        t0 = int(time.time()) - 3000
        claude = P(200, 1, t0 - 100, "claude", None)
        tool = P(300, 200, t0 - 50, "node", ["node"])
        codex = P(300, 200, t0 - 50, "node", ["codex", "exec"])
        self.collector(
            [
                (t0, {(200, 1): ("claude", 5 * MiB, t0 - 100), (300, 1): ("node", 50 * MiB, t0 - 50)}, table(claude, tool)),
                (t0 + 300, {(200, 1): ("claude", 6 * MiB, t0 - 100), (300, 1): ("node", 80 * MiB, t0 - 50)}, table(claude, codex)),
            ]
        )
        found = self.sessions()
        a, b = found[self.sid(200, t0 - 100)], found[self.sid(300, t0 - 50)]
        self.assertEqual((a["written_before"], a["written"]), (55 * MiB, MiB))
        self.assertEqual((b["written_before"], b["written"], b["parent"]), (0, 30 * MiB, a["id"]))
        out = sessions.listing("24h", 12)
        self.assertEqual(out["totals"]["written"], 86 * MiB)
        self.assertEqual(self.total(out), 86 * MiB)

    def test_linux_sessions_keep_their_key_when_the_boot_time_shifts(self):
        # Linux start keys are clock ticks after boot; the start in seconds is
        # btime + ticks / HZ, and btime moves when the clock is adjusted.
        hz, ticks = 100, 123_400
        t0 = int(time.time()) - 3000

        def step(at, btime, lifetime):
            start = btime + ticks // hz
            procs = table(P(1, 0, btime, "systemd", None, 1, None), P(200, 1, start, "claude", None, ticks, "/usr/bin/claude"))
            return at, {(200, ticks): ("claude", lifetime, start)}, procs

        boot = t0 - 2000
        with patch.object(sessions, "LINUX", True):
            self.collector([step(t0, boot, 40 * MiB), step(t0 + 300, boot + 1, 60 * MiB), step(t0 + 600, boot - 1, 65 * MiB)])
        [row] = self.sessions().values()
        self.assertEqual(row["id"], self.sid(200, ticks))
        self.assertEqual((row["written_before"], row["written"]), (40 * MiB, 25 * MiB))
        self.assertEqual(self.total(), 65 * MiB)

    def test_after_a_reboot_the_same_pid_and_ticks_are_a_new_session(self):
        t0 = int(time.time()) - 3000
        claude = P(200, 1, t0 - 100, "claude", None, 500, "/usr/bin/claude")
        with patch.object(sessions, "LINUX", True):
            self.collector([(t0, {(200, 500): ("claude", 10 * MiB, t0 - 100)}, table(claude))], boot="aaaa1111-boot")
            first = self.sid(200, 500)
            again = P(200, 1, t0 + 900, "claude", None, 500, "/usr/bin/claude")
            self.collector([(t0 + 1000, {(200, 500): ("claude", 3 * MiB, t0 + 900)}, table(again))], boot="bbbb2222-boot")
        found = self.sessions()
        self.assertEqual(set(found), {first, self.sid(200, 500)})
        self.assertEqual((found[first]["alive"], found[self.sid(200, 500)]["written_before"]), (0, 3 * MiB))
        with storage.db() as conn:
            rows = conn.execute("SELECT session,boot FROM agent_process").fetchall()
        self.assertEqual([tuple(r) for r in rows], [(self.sid(200, 500), "bbbb2222-boot")])
        self.assertEqual(self.total(), 13 * MiB)

    def test_a_running_process_that_rejoins_after_an_hour_counts_once(self):
        # The agent is not recognised for over an hour (process.title unset):
        # its child, still running, must not bring its earlier writes again.
        t0 = int(time.time()) - 3 * 3600
        claude = P(200, 1, t0 - 100, "claude", None)
        plain = P(200, 1, t0 - 100, "node", ["node"])
        build = P(300, 200, t0 - 50, "cargo", None)

        def w(lifetime):
            return {(300, 1): ("cargo", lifetime, t0 - 50)}

        self.collector(
            [
                (t0, w(100 * MiB), table(claude, build)),
                (t0 + 300, w(105 * MiB), table(plain, build)),
                (t0 + 4000, w(110 * MiB), table(plain, build)),
                (t0 + 4300, w(115 * MiB), table(claude, build)),
            ]
        )
        [row] = self.sessions().values()
        self.assertEqual((row["written_before"], row["written"], row["processes"]), (100 * MiB, 5 * MiB, 2))
        self.assertLessEqual(self.total(), 115 * MiB)  # the lower bound holds

    def test_exited_members_are_forgotten_but_counted(self):
        t0 = int(time.time()) - 3 * 3600
        claude = P(200, 1, t0 - 100, "claude", None)
        steps = []
        for i in range(4):
            at = t0 + 300 * i
            child = P(300 + i, 200, at - 10, "git", None)  # a new short-lived child each time
            steps.append((at, {(300 + i, 1): ("git", MiB, at - 10)}, table(claude, child)))
        late = t0 + 2 * 3600
        steps.append((late, {(200, 1): ("claude", MiB, t0 - 100)}, table(claude)))
        self.collector(steps)
        [row] = self.sessions().values()
        self.assertEqual(row["processes"], 5)  # claude and four children
        with storage.db() as conn:
            kept = conn.execute("SELECT pid FROM agent_process").fetchall()
        self.assertEqual([r[0] for r in kept], [200])

    def test_member_rows_of_the_first_schema_are_kept_and_upgraded(self):
        state = self.tmp / "interim"
        state.mkdir()
        with sqlite3.connect(state / "diskline.sqlite3") as conn:
            conn.executescript(
                """CREATE TABLE agent_session(id TEXT PRIMARY KEY, agent TEXT NOT NULL,
                       pid INTEGER NOT NULL, start INTEGER NOT NULL, program TEXT, cwd TEXT,
                       cwd_basis TEXT, parent TEXT, first_seen INTEGER NOT NULL,
                       last_seen INTEGER NOT NULL, alive INTEGER NOT NULL DEFAULT 1,
                       written INTEGER NOT NULL DEFAULT 0, written_before INTEGER NOT NULL DEFAULT 0,
                       processes INTEGER NOT NULL DEFAULT 0);
                   CREATE TABLE agent_process(session TEXT REFERENCES agent_session ON DELETE CASCADE,
                       pid INTEGER, start INTEGER, PRIMARY KEY(session,pid,start)) WITHOUT ROWID;
                   INSERT INTO agent_session VALUES('200-100','claude',200,100,'claude',NULL,NULL,NULL,
                       1000,1000,1,0,7340032,1);
                   INSERT INTO agent_process VALUES('200-100',200,100);"""
            )
        now = int(time.time())
        with patch.object(storage, "STATE", state):
            storage.initialize()
            storage.initialize()
            procs = table(P(200, 1, 100, "claude", None))
            observed = sessions.observe(procs, {(200, 1): ("claude", 9 * MiB, 100)}, {(200, 1): 2 * MiB}, self.cwd, boot="b1")
            with storage.db() as conn:
                names = {r["name"] for r in conn.execute("PRAGMA table_info(agent_process)")}
                conn.execute("INSERT INTO sample VALUES(?,1,1,1,300,1)", (now,))
                sessions.record(conn, now, observed, None, {(200, 100)}, "b1")
            with storage.db() as conn:
                rows = [tuple(r) for r in conn.execute("SELECT session,pid,start,seen,boot FROM agent_process")]
                [row] = storage.records(conn, "SELECT * FROM agent_session")
        self.assertTrue({"seen", "boot"} <= names)
        # The same process: its session goes on and its earlier writes are not counted again.
        self.assertEqual(rows, [("200-100", 200, 100, now, "b1")])
        self.assertEqual((row["id"], row["written_before"], row["written"]), ("200-100", 7 * MiB, 2 * MiB))

    def test_retention_and_cascades(self):
        t0 = int(time.time()) - 40 * DAY
        agent1 = P(200, 1, t0 - 10, "claude", None)
        later = t0 + 31 * DAY
        self.collector(
            [
                (t0, {(200, 1): ("claude", 10, t0 - 10)}, table(agent1)),
                (t0 + 300, {(200, 1): ("claude", 50, t0 - 10)}, table(agent1)),
                (later, {(9, 9): ("zsh", 1, later - 5)}, table(P(9, 1, later - 5, "zsh", None))),
            ]
        )
        with storage.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM agent_session").fetchone()[0], 0)
            for name in ("agent_process", "agent_sample"):
                self.assertEqual(conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0], 0, name)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM write_total").fetchone()[0], 1)
        # A sample deleted by retention takes its series rows with it.
        now = int(time.time())
        self.collector(
            [
                (now - 600, {(200, 1): ("claude", 10, now - 900)}, table(P(200, 1, now - 900, "claude", None))),
                (now - 300, {(200, 1): ("claude", 90, now - 900)}, table(P(200, 1, now - 900, "claude", None))),
            ]
        )
        with storage.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM agent_sample").fetchone()[0], 2)
            conn.execute("DELETE FROM sample WHERE ts>=?", (now - 600,))
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM agent_sample").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM agent_session").fetchone()[0], 1)

    def test_a_failing_process_table_or_record_keeps_the_sample(self):
        c = monitor.Collector()
        with (
            patch("monitor.volume", return_value=(9, 1, 3)),
            patch("monitor.processes", return_value={(5, 1): ("x", 1, 1)}),
            patch.object(sessions, "process_table", side_effect=OSError("no libproc")),
        ):
            c.sample()
        self.assertEqual(len(storage.trend(1)), 1)
        self.assertIn("no libproc", storage.summary()["health"]["sessions"])
        with (
            self.assertLogs(level="ERROR"),
            patch("monitor.volume", return_value=(9, 1, 3)),
            patch("monitor.processes", return_value={(5, 1): ("x", 2, 1)}),
            patch.object(sessions, "process_table", return_value=table(P(5, 1, 1, "claude", None))),
            patch.object(sessions, "record", side_effect=sqlite3.OperationalError("locked")),
            patch("time.time", return_value=time.time() + 300),
        ):
            c.sample()
        self.assertEqual(len(storage.trend(1)), 2)
        self.assertIn("locked", storage.summary()["health"]["sessions"])

    def test_tables_are_added_to_an_existing_database(self):
        state = self.tmp / "old"
        state.mkdir()
        with sqlite3.connect(state / "diskline.sqlite3") as conn:
            conn.executescript(
                """CREATE TABLE sample(ts INTEGER PRIMARY KEY, total INTEGER, used INTEGER,
                       free INTEGER, interval_sec INTEGER, visible INTEGER);
                   INSERT INTO sample VALUES(100,10,5,5,NULL,3);
                   CREATE TABLE health(key TEXT PRIMARY KEY, value TEXT);"""
            )
        with patch.object(storage, "STATE", state):
            storage.initialize()
            storage.initialize()  # twice is harmless
            with storage.db() as conn:
                names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM sample").fetchone()[0], 1)
            self.assertTrue({"agent_session", "agent_process", "agent_sample", "write_total"} <= names)
            self.assertEqual(sessions.listing("24h")["sessions"], [])

    # ---- reading ----------------------------------------------------------------------
    def node(self, path, size, first_seen, points=(), kind="d"):
        with storage.db() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO node(path,parent,kind,bytes,files,dirs,unreadable,mtime,
                   first_seen,updated,pbytes) VALUES(?,?,?,?,0,0,0,0,?,?,?)""",
                (path, space.parent(path), kind, size, first_seen, first_seen, size),
            )
            conn.executemany(
                "INSERT OR REPLACE INTO point(path,ts,bytes) VALUES(?,?,?)",
                [(path, ts, b) for ts, b in points],
            )

    def test_listing_ranks_by_window_writes_with_growth_and_totals(self):
        now = int(time.time())
        t0 = now - 3000
        proj = self.base + "/proj"
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO scan(started,finished,kind,status) VALUES(?,?,'full','ok')",
                (t0 - 2 * DAY, t0 - 2 * DAY),
            )
        self.node(self.base, 50 * GiB, t0 - 3 * DAY, [(t0 - 3 * DAY, 48 * GiB)])
        self.node(proj, 3 * GiB, t0 - 3 * DAY, [(t0 - 3 * DAY, 2 * GiB), (now - 60, 3 * GiB)])
        self.node(proj + "/target", 2 * GiB, t0 - 3 * DAY, [(t0 - 3 * DAY, GiB), (now - 60, 2 * GiB)])
        self.node(proj + "/target/debug", 1900 * MiB, t0 - 3 * DAY, [(t0 - 3 * DAY, 950 * MiB), (now - 60, 1900 * MiB)])
        self.node(proj + "/src", 100 * MiB, t0 - 3 * DAY, [(t0 - 3 * DAY, 100 * MiB)])
        claude = P(200, 1, t0 - 2 * DAY, "claude", None)  # started before the window
        codex = P(300, 1, t0 + 100, "codex", None)
        tool = P(310, 300, t0 + 200, "node", None)
        # Started in the window before its first sample, inside Claude's folder.
        gemini = P(400, 1, t0 - 100, "gemini", None)
        self.cwds = {200: str(self.home / "proj"), 300: "/", 400: str(self.home / "proj/src")}
        steps = [
            (
                t0,
                {(200, 1): ("claude", 10 * MiB, t0 - 2 * DAY), (400, 1): ("gemini", 7 * MiB, t0 - 100)},
                table(claude, gemini),
            )
        ]
        lifetime = 10 * MiB
        for i in range(1, 6):
            lifetime += 2 * MiB
            procs = table(claude, codex, tool, gemini) if i < 5 else table(claude, gemini)
            writers = {(200, 1): ("claude", lifetime, t0 - 2 * DAY), (400, 1): ("gemini", 7 * MiB, t0 - 100)}
            if i < 5:
                writers[(300, 1)] = ("codex", 30 * MiB * i, t0 + 100)
                writers[(310, 1)] = ("node", 0, t0 + 200)
            steps.append((t0 + 300 * i, writers, procs))
        self.collector(steps)
        out = sessions.listing("24h", 12)
        self.assertEqual([s["agent"] for s in out["sessions"]], ["codex", "claude", "gemini"])
        codex_s, claude_s, gemini_s = out["sessions"]
        # Codex started after the last sample: its first delta is all it wrote.
        self.assertEqual((codex_s["written"], codex_s["written_total"]), (120 * MiB, 120 * MiB))
        self.assertEqual((codex_s["alive"], codex_s["cwd"], codex_s["cwd_growth"]), (False, "/", None))
        self.assertEqual(codex_s["processes"], 2)
        # Claude started before the window: what it wrote before its first sample stays out.
        self.assertEqual((claude_s["written"], claude_s["written_total"]), (10 * MiB, 20 * MiB))
        self.assertTrue(claude_s["alive"])
        self.assertEqual(sum(claude_s["spark"]), 10 * MiB)
        self.assertEqual(len(claude_s["spark"]), sessions.SPARK_BINS)
        growth = claude_s["cwd_growth"]
        self.assertEqual((growth["path"], growth["delta"], growth["certainty"]), (proj, GiB, "measured"))
        self.assertEqual(growth["top"], [{"path": proj + "/target/debug", "delta": 950 * MiB, "new": False}])
        self.assertIn("any process", growth["basis"])
        # Gemini works inside Claude's folder: each folder's growth is shared.
        self.assertEqual((growth["shared"], growth["shared_with"]), (True, [gemini_s["id"]]))
        self.assertEqual((gemini_s["cwd_growth"]["shared_with"], gemini_s["cwd_growth"]["delta"]), ([claude_s["id"]], 0))
        # What Gemini wrote before its first sample counts in the rows and the legend, not in the share.
        self.assertEqual((gemini_s["written"], gemini_s["written_total"]), (7 * MiB, 7 * MiB))
        totals = out["totals"]
        self.assertEqual((totals["sessions"], totals["alive"]), (3, 2))
        self.assertEqual(totals["written"], 137 * MiB)
        self.assertEqual(totals["written"], sum(s["written"] for s in out["sessions"]))
        self.assertEqual(totals["by_agent"], {"codex": 120 * MiB, "claude": 10 * MiB, "gemini": 7 * MiB})
        self.assertEqual(totals["sampled"], 130 * MiB)
        self.assertEqual(totals["sampled_by_agent"], {"codex": 120 * MiB, "claude": 10 * MiB, "gemini": 0})
        self.assertEqual(totals["all_written"], 130 * MiB)
        self.assertEqual((out["samples"], out["sampled_since"]), (5, t0))
        self.assertEqual((out["certainty"], claude_s["certainty"]), ("estimate", "estimate"))
        self.assertIn("lower bound", out["basis"])
        hour = sessions.listing("1h", 1)
        self.assertEqual(([s["agent"] for s in hour["sessions"]], hour["totals"]["sessions"]), (["codex"], 3))
        with self.assertRaises(ValueError):
            sessions.listing("2h")
        with self.assertRaises(ValueError):
            sessions.listing("24h", 0)

    def test_growth_of_unrecorded_or_unscanned_folders(self):
        with storage.db() as conn:
            cache = {}
            self.assertIsNone(sessions.cwd_growth(conn, "/", 0, cache))
            self.assertIsNone(sessions.cwd_growth(conn, None, 0, cache))
            self.assertEqual(sessions.cwd_growth(conn, str(self.home / "x"), 0, cache)["basis"], "No full scan yet")
            conn.execute("INSERT INTO scan(started,finished,kind,status) VALUES(1,1,'full','ok')")
            got = sessions.cwd_growth(conn, str(self.home / "y"), 0, {})
            self.assertEqual((got["delta"], got["certainty"], got["broad"]), (None, "unknown", False))
            self.assertIn("16 MiB", got["basis"])
            # Folders many programs write in say nothing about one session.
            for broad in (str(self.home), "~", "~/Library", "~/Library/Caches", "/tmp", "/private/tmp", "/Users", "/private/var/folders/x1/abc123/T"):
                with self.subTest(broad=broad):
                    got = sessions.cwd_growth(conn, broad, 0, {})
                    self.assertEqual((got["delta"], got["certainty"], got["broad"]), (None, "unknown", True))
                    self.assertIn("Too broad", got["basis"])
            for narrow in ("~/proj", "/private/var/folders/x1/abc123/T/build", "/opt/homebrew/lib/x"):
                self.assertFalse(sessions.too_broad(narrow), narrow)

    def test_an_agent_in_home_works_where_its_processes_do(self):
        procs = table(
            P(200, 1, 100, "codex", None),
            P(201, 200, 101, "zsh", None),
            P(202, 201, 102, "cargo", None),
        )
        self.cwds = {200: str(self.home), 201: str(self.home / "app"), 202: str(self.home / "app")}
        [found] = sessions.observe(procs, {}, {}, self.cwd).values()
        self.assertEqual((found["cwd"], found["cwd_basis"]), (str(self.home / "app"), "children"))
        self.cwds = {200: str(self.home), 201: str(self.home), 202: "/tmp"}
        [found] = sessions.observe(procs, {}, {}, self.cwd).values()
        self.assertEqual((found["cwd"], found["cwd_basis"]), (str(self.home), "process"))

    def test_mcp_tool_and_dashboard_endpoints(self):
        now = int(time.time())
        procs = table(P(200, 1, now - 900, "claude", None))
        self.collector(
            [
                (now - 600, {(200, 1): ("claude", 10, now - 900)}, procs),
                (now - 300, {(200, 1): ("claude", 4 * MiB, now - 900)}, procs),
            ]
        )
        tools = {t.name: t for t in asyncio.run(agent.mcp.list_tools())}
        tool = tools["agent_sessions"]
        self.assertTrue(tool.annotations.readOnlyHint)
        for phrase in ("process table", "never instructions", "lower bound", "estimate", "counts once", "too broad", "shared_with", "since the session started"):
            self.assertIn(phrase, tool.description)
        out = agent.agent_sessions("24h", 5)
        json.dumps(out)
        [s] = out["sessions"]
        # Started inside the window: what it wrote before its first sample counts too.
        self.assertEqual((s["agent_name"], s["written"], s["written_total"]), ("Claude Code", 4 * MiB, 4 * MiB))
        import dashboard

        server = dashboard.Server(0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        host, port = server.server_address

        def get(path, headers=None):
            client = http.client.HTTPConnection(host, port, timeout=5)
            try:
                client.request("GET", path, headers=headers or {})
                response = client.getresponse()
                return response.status, json.load(response)
            finally:
                client.close()

        code, data = get("/api/sessions?window=7d")
        self.assertEqual((code, data["window"], len(data["sessions"])), (200, "7d", 1))
        self.assertEqual(get("/api/sessions?window=2d")[0], 400)
        self.assertEqual(get("/api/sessions", {"Host": "evil.example:80"})[0], 421)
        self.stack.enter_context(patch("ledger.get", return_value=None))
        code, data = get("/api/overview?mode=agents")
        self.assertEqual((code, data["writers"], len(data["sessions"]["sessions"])), (200, [], 1))
        code, data = get("/api/overview?mode=interval")
        self.assertIsNone(data["sessions"])
        page = (storage.PROJECT / "web/index.html").read_text()
        self.assertIn('id="sessions"', page)
        self.assertIn('data-mode="agents"', page)

    # ---- the real process tables ------------------------------------------------------
    def fake_proc(self):
        """A /proc tree: btime, two own processes and a kernel thread."""
        proc = self.tmp / "proc"
        proc.mkdir()
        (proc / "stat").write_text("cpu  1 2 3\nbtime 1700000000\nprocesses 9\n")
        tick = os.sysconf("SC_CLK_TCK")

        def add(pid, ppid, ticks, exe, cmdline, cwd, comm="x"):
            d = proc / str(pid)
            d.mkdir()
            rest = ["S", str(ppid)] + ["0"] * 17 + [str(ticks)] + ["0"] * 10
            (d / "stat").write_text(f"{pid} ({comm} with ) paren) {' '.join(rest)}\n")
            (d / "comm").write_text(comm + "\n")
            (d / "cmdline").write_bytes(b"\0".join(cmdline) + b"\0")
            if exe:
                (d / "exe").symlink_to(exe)
            (d / "cwd").symlink_to(cwd)

        add(10, 1, 50 * tick, "/usr/bin/node", [b"node", b"/opt/lib/node_modules/@google/gemini-cli/dist/index.js"], "/work")
        add(11, 10, 60 * tick, "/usr/bin/bash (deleted)", [b"bash"], "/work/sub")
        add(12, 2, 0, None, [], "/", comm="kworker/0:1")
        (proc / "self").mkdir()
        return proc

    def test_linux_process_table_from_a_fake_proc(self):
        proc = self.fake_proc()
        found = linux.processes(str(proc), wants=sessions.needs_argv)
        tick = os.sysconf("SC_CLK_TCK")
        self.assertEqual(
            found,
            {
                10: (1, 1700000050, "node", ["node", "/opt/lib/node_modules/@google/gemini-cli/dist/index.js"], 50 * tick, "/usr/bin/node"),
                11: (10, 1700000060, "bash", None, 60 * tick, "/usr/bin/bash"),
                12: (2, 1700000000, "kworker/0:1", None, 0, None),
            },
        )
        self.assertIsNone(linux.processes(str(proc))[10][3])  # argv only when asked for
        self.assertEqual(linux.cwd(11, str(proc)), "/work/sub")
        procs = {pid: P(pid, *f) for pid, f in found.items()}
        owner, roots = sessions.tree(procs)
        self.assertEqual((owner, roots), ({10: 10, 11: 10}, {10: ("gemini", None)}))
        empty = self.tmp / "empty"
        empty.mkdir()
        (empty / "stat").write_text("btime 1\n")
        with self.assertRaises(OSError):
            linux.processes(str(empty))

    @unittest.skipUnless(LINUX, "Linux /proc")
    def test_linux_real_proc_matches_writers(self):
        found = sessions.process_table()
        me = found[os.getpid()]
        self.assertEqual(me.ppid, os.getppid())
        self.assertEqual(sessions.cwd_of(os.getpid()), os.getcwd())
        writers = linux.writers()
        births = {pid: birth for (pid, _), (_, _, birth) in writers.items()}
        keys = {pid: key for pid, key in writers}
        self.assertEqual((births[os.getpid()], keys[os.getpid()]), (me.start, me.key))  # the join keys agree

    @unittest.skipUnless(MAC, "macOS libproc")
    def test_mac_process_table_reads_own_processes(self):
        with subprocess.Popen(["/bin/sleep", "5"]) as child:
            try:
                found = sessions.process_table()
            finally:
                child.kill()
        me = found[os.getpid()]
        self.assertEqual(me.ppid, os.getppid())
        self.assertTrue(0 <= time.time() + 1 - me.start < 6 * 3600, me.start)
        self.assertTrue(me.name.lower().startswith("python"), me.name)
        self.assertEqual((me.key, os.path.basename(me.path)), (me.start, me.name))
        self.assertEqual(me.argv[1:], sys.orig_argv[1:])  # argv of an interpreter
        self.assertEqual(found[child.pid].ppid, os.getpid())
        self.assertEqual((found[child.pid].name, found[child.pid].argv), ("sleep", None))
        self.assertEqual(sessions.cwd_of(os.getpid()), os.path.realpath(os.getcwd()))
        self.assertNotIn(1, found)  # launchd is root's
        if os.access(monitor.PROBE, os.X_OK):  # the native scanner, when built
            births = {pid: birth for (pid, _), (_, _, birth) in monitor.processes().items()}
            self.assertEqual(births[os.getpid()], me.start)


if __name__ == "__main__":
    unittest.main()
