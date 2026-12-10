"""Per-rule schedules (every N hours, daily, weekly, manual) and run conditions
(free space, AC power, idle time, target size)."""

import contextlib
import http.client
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import cleanup
import space
import storage

HOUR = 3600
DAY = 86400
GiB = 1024**3


@contextlib.contextmanager
def zone(name):
    """Run with the local time zone set to name (an IANA zone)."""
    before = os.environ.get("TZ")
    os.environ["TZ"] = name
    time.tzset()
    try:
        yield
    finally:
        if before is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = before
        time.tzset()


def local(year, month, day, hour=0, minute=0, dst=-1):
    """Epoch seconds of a local wall-clock time."""
    return int(time.mktime((year, month, day, hour, minute, 0, 0, 0, dst)))


def wall(ts):
    t = time.localtime(ts)
    return (t.tm_year, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min)


def rule(**fields):
    base = {
        "scope": "uv_cache",
        "frequency": "every",
        "every_hours": None,
        "at_time": None,
        "weekday": None,
        "last_run": 0,
        "enabled_at": 0,
    }
    return base | fields


class ScheduleMathTests(unittest.TestCase):
    def test_every_n_hours_counts_from_the_last_run_with_the_kinds_default(self):
        self.assertEqual(cleanup.next_due(rule(last_run=1000)), 1000 + DAY)
        self.assertEqual(cleanup.next_due(rule(scope="npm_logs", last_run=1000)), 1000 + HOUR)
        self.assertEqual(cleanup.next_due(rule(scope="custom", last_run=1000)), 1000 + HOUR)
        self.assertEqual(cleanup.next_due(rule(every_hours=6, last_run=1000)), 1000 + 6 * HOUR)
        self.assertFalse(cleanup.due(rule(last_run=1000), 1000 + DAY - 1))
        self.assertTrue(cleanup.due(rule(last_run=1000), 1000 + DAY))
        self.assertTrue(cleanup.due(rule(), int(time.time())))  # never ran: due at once, as before

    def test_manual_is_never_due(self):
        manual = rule(frequency="manual", last_run=0)
        self.assertIsNone(cleanup.next_due(manual))
        self.assertFalse(cleanup.due(manual, 10**10))

    def test_daily_catches_up_missed_slots_as_one_run(self):
        with zone("Europe/Berlin"):
            daily = rule(frequency="daily", at_time="03:00", last_run=local(2026, 6, 1, 3, 5))
            # Asleep from Monday until Thursday 10:00: three slots missed, one run due.
            self.assertEqual(wall(cleanup.next_due(daily)), (2026, 6, 2, 3, 0))
            now = local(2026, 6, 4, 10, 0)
            self.assertTrue(cleanup.due(daily, now))
            daily["last_run"] = now  # the catch-up run
            self.assertFalse(cleanup.due(daily, now + 300))
            self.assertEqual(wall(cleanup.next_due(daily)), (2026, 6, 5, 3, 0))
            # A run at exactly the slot is not due again the same day.
            daily["last_run"] = local(2026, 6, 5, 3, 0)
            self.assertEqual(wall(cleanup.next_due(daily)), (2026, 6, 6, 3, 0))

    def test_weekly_runs_on_its_weekday(self):
        with zone("America/Los_Angeles"):
            # 2026-06-03 is a Wednesday (weekday 2).
            weekly = rule(frequency="weekly", at_time="09:30", weekday=2, last_run=local(2026, 6, 1, 12))
            self.assertEqual(wall(cleanup.next_due(weekly)), (2026, 6, 3, 9, 30))
            weekly["last_run"] = local(2026, 6, 3, 9, 30)
            self.assertEqual(wall(cleanup.next_due(weekly)), (2026, 6, 10, 9, 30))
            weekly["last_run"] = local(2026, 6, 3, 9, 29)
            self.assertEqual(wall(cleanup.next_due(weekly)), (2026, 6, 3, 9, 30))
            # Asleep for three weeks: one run.
            self.assertTrue(cleanup.due(weekly, local(2026, 6, 25)))
            sunday = rule(frequency="weekly", at_time="00:00", weekday=6, last_run=local(2026, 6, 3))
            self.assertEqual(wall(cleanup.next_due(sunday)), (2026, 6, 7, 0, 0))

    def test_daily_keeps_local_time_across_daylight_saving_changes(self):
        with zone("America/New_York"):
            # Spring forward on 2026-03-08: that day has 23 hours.
            daily = rule(frequency="daily", at_time="03:00", last_run=local(2026, 3, 7, 3))
            slot = cleanup.next_due(daily)
            self.assertEqual(wall(slot), (2026, 3, 8, 3, 0))
            self.assertEqual(slot - daily["last_run"], 23 * HOUR)
            # 02:30 does not exist that day: one slot, an hour later, then 02:30 again.
            gap = rule(frequency="daily", at_time="02:30", last_run=local(2026, 3, 7, 2, 30))
            first = cleanup.next_due(gap)
            self.assertEqual(wall(first)[:3], (2026, 3, 8))
            self.assertEqual(wall(cleanup.slot_after(gap, first)), (2026, 3, 9, 2, 30))
            # Fall back on 2026-11-01: 01:30 happens twice and runs once.
            twice = rule(frequency="daily", at_time="01:30", last_run=local(2026, 10, 31, 1, 30))
            first = cleanup.next_due(twice)
            self.assertEqual(wall(first), (2026, 11, 1, 1, 30))
            self.assertEqual(wall(cleanup.slot_after(twice, first)), (2026, 11, 2, 1, 30))
            self.assertEqual(wall(cleanup.slot_after(twice, first + HOUR)), (2026, 11, 2, 1, 30))

    def test_a_daily_rule_turned_on_waits_for_its_time(self):
        with zone("UTC"):
            daily = rule(frequency="daily", at_time="03:00", enabled_at=local(2026, 6, 1, 14))
            self.assertEqual(wall(cleanup.next_due(daily)), (2026, 6, 2, 3, 0))
            self.assertFalse(cleanup.due(daily, local(2026, 6, 1, 14, 5)))


class ScheduledRunTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = tmp / "home"
        self.home.mkdir()
        for module in (storage, cleanup):
            self.stack.enter_context(patch.object(module, "HOME", self.home))
            self.stack.enter_context(patch.object(module, "STATE", tmp / "state"))
        self.stack.enter_context(patch.object(space, "DATA", str(tmp)))
        self.stack.enter_context(patch.object(cleanup, "SYSTEM_BIN", ()))
        self.stack.enter_context(patch("monitor.volume", return_value=(100, 50, 50)))
        storage.initialize()
        self.calls = self.home / "calls"
        tool = self.home / ".local/bin/uv"
        tool.parent.mkdir(parents=True)
        tool.write_text(f'#!/bin/sh\necho "$@" >> "{self.calls}"\n')
        tool.chmod(0o755)
        self.addCleanup(cleanup.WAKE.clear)

    def ran(self):
        return len(self.calls.read_text().splitlines()) if self.calls.exists() else 0

    def configure(self, rule_id="uv-cache", **fields):
        current = cleanup.get_rule(rule_id)
        timing = {k: v for k, v in current.items() if k in cleanup.SCHEDULE} | fields
        if timing["frequency"] != "every":
            timing["every_hours"] = None
        saved = cleanup.save_rule(
            current["name"],
            current["scope"],
            current["days"],
            current["cap_mib"],
            fields.pop("below_gib", current["below_gib"]),
            rule_id,
            current["version"],
            **{k: v for k, v in timing.items() if k != "below_gib"},
        )
        return cleanup.set_enabled(rule_id, saved["version"], True)

    def test_existing_rules_upgrade_to_their_kinds_interval(self):
        with storage.db() as conn:
            conn.executescript(
                """DROP TABLE rule;
                CREATE TABLE rule(id TEXT PRIMARY KEY, name TEXT, scope TEXT, days INTEGER,
                    cap_mib INTEGER, below_gib INTEGER, enabled INTEGER DEFAULT 0,
                    version INTEGER DEFAULT 1, last_run INTEGER DEFAULT 0, root TEXT, patterns TEXT);
                INSERT INTO rule(id,name,scope,days,cap_mib,below_gib,enabled,version,last_run)
                    VALUES('uv-cache','mine','uv_cache',30,100,0,1,4,1000),
                          ('npm-logs','logs','npm_logs',30,100,5,1,2,2000),
                          ('dd','dd','xcode_derived_data',30,100,0,0,1,0);"""
            )
        storage.initialize()
        uv, logs, dd = (cleanup.get_rule(i) for i in ("uv-cache", "npm-logs", "dd"))
        for got in (uv, logs, dd):
            self.assertEqual(
                {k: got[k] for k in ("frequency", "at_time", "weekday", "on_ac", "idle_min", "above_gib", "enabled_at")},
                {"frequency": "every", "at_time": None, "weekday": None, "on_ac": False, "idle_min": 0, "above_gib": 0, "enabled_at": 0},
            )
        self.assertEqual((uv["every_hours"], logs["every_hours"], dd["every_hours"]), (24, 1, 24))
        self.assertEqual((uv["version"], uv["enabled"], uv["last_run"], logs["below_gib"]), (4, 1, 1000, 5))
        with storage.db() as conn:  # stored as the default, not a copy of it
            self.assertIsNone(conn.execute("SELECT every_hours FROM rule WHERE id='uv-cache'").fetchone()[0])
        # Due exactly when it was before.
        self.assertFalse(cleanup.due(uv, 1000 + DAY - 1))
        self.assertTrue(cleanup.due(uv, 1000 + DAY))
        self.assertTrue(cleanup.due(logs, 2000 + HOUR))
        cleanup.run_due(1000 + DAY - 1)
        self.assertEqual(self.ran(), 0)
        cleanup.run_due(1000 + DAY)
        self.assertEqual(self.ran(), 1)

    def test_a_daily_rule_runs_once_after_missed_days(self):
        with zone("Europe/Berlin"):
            self.configure(frequency="daily", at_time="03:00")
            with storage.db() as conn:
                conn.execute("UPDATE rule SET enabled_at=? WHERE id='uv-cache'", (local(2026, 6, 1, 12),))
            cleanup.run_due(local(2026, 6, 2, 2, 55))
            self.assertEqual(self.ran(), 0)  # waits for 03:00
            cleanup.run_due(local(2026, 6, 5, 9))  # asleep since Tuesday: one run
            cleanup.run_due(local(2026, 6, 5, 9, 5))
            self.assertEqual(self.ran(), 1)
            self.assertEqual(cleanup.get_rule("uv-cache")["last_run"], local(2026, 6, 5, 9))
            cleanup.run_due(local(2026, 6, 6, 3, 2))
            self.assertEqual(self.ran(), 2)

    def test_manual_rules_run_only_when_asked(self):
        self.configure(frequency="manual")
        cleanup.run_due(int(time.time()) + 400 * DAY)
        self.assertEqual(self.ran(), 0)
        cleanup.run_now("uv-cache")
        cleanup.run_due()
        self.assertEqual(self.ran(), 1)
        [listed] = [r for r in cleanup.rule_list() if r["id"] == "uv-cache"]
        self.assertEqual((listed["next_run"], listed["waiting"]), (None, None))

    def test_conditions_hold_back_a_scheduled_pass_without_using_it_up(self):
        target = self.home / ".cache/uv"
        target.mkdir(parents=True)
        cases = [
            ({"on_ac": True}, patch.object(cleanup, "on_ac_power", return_value=False), "On battery"),
            ({"on_ac": True}, patch.object(cleanup, "on_ac_power", return_value=None), "Power source unavailable"),
            ({"idle_min": 10}, patch.object(cleanup, "idle_seconds", return_value=599), "Idle under 10 min"),
            ({"idle_min": 10}, patch.object(cleanup, "idle_seconds", return_value=None), "Idle time unavailable"),
            ({"above_gib": 2}, patch.object(cleanup, "recorded", return_value=2 * GiB), "Target under 2 GiB"),
            ({"above_gib": 2}, patch.object(cleanup, "recorded", return_value=None), "Target size unknown"),
            ({"below_gib": 1}, patch("monitor.volume", return_value=(100 * GiB, 0, 30 * GiB)), "Free space is above 1 GiB"),
        ]
        if storage.LINUX:
            cases = [c for c in cases if "idle_min" not in c[0]]
        for fields, reader, reason in cases:
            with self.subTest(reason=reason):
                with storage.db() as conn:
                    conn.execute("DELETE FROM audit")
                off = {"on_ac": False, "idle_min": 0, "above_gib": 0, "below_gib": 0}
                self.configure(**(off | fields))
                with reader:
                    cleanup.run_due()  # scheduled: skips quietly
                    self.assertEqual(self.ran(), 0)
                    self.assertEqual(cleanup.get_rule("uv-cache")["last_run"], 0)
                    self.assertEqual(cleanup.history(), [])
                    [listed] = [r for r in cleanup.rule_list() if r["id"] == "uv-cache"]
                    self.assertEqual(listed["waiting"], reason)
                    cleanup.run_now("uv-cache")  # asked for: says why
                    cleanup.run_due()
                    entry = cleanup.history()[0]
                    self.assertEqual((entry["status"], entry["reason"]), ("skipped", reason))
                    self.assertEqual(self.ran(), 0)
                    self.assertEqual(cleanup.get_rule("uv-cache")["last_run"], 0)
        # Every condition holds: the next pass runs.
        self.configure(on_ac=True, idle_min=0 if storage.LINUX else 10, above_gib=2, below_gib=1)
        with (
            patch.object(cleanup, "on_ac_power", return_value=True),
            patch.object(cleanup, "idle_seconds", return_value=601),
            patch.object(cleanup, "recorded", return_value=3 * GiB),
            patch("monitor.volume", return_value=(100 * GiB, 0, GiB // 2)),
        ):
            [listed] = [r for r in cleanup.rule_list() if r["id"] == "uv-cache"]
            self.assertIsNone(listed["waiting"])
            now = int(time.time())
            cleanup.run_due(now)
        self.assertEqual(self.ran(), 1)
        self.assertEqual(cleanup.get_rule("uv-cache")["last_run"], now)

    def test_target_size_is_what_the_targets_report(self):
        (self.home / ".cache/uv").mkdir(parents=True)
        with patch.object(cleanup, "recorded", return_value=5 * GiB):
            uv = next(t for t in cleanup.targets() if t["scope"] == "uv_cache")
            self.assertEqual(cleanup.target_bytes(cleanup.get_rule("uv-cache")), uv["recorded_bytes"])
        custom = cleanup.save_rule("Logs", "custom", 7, 10, 0, root="~/.cache/tool", patterns=["*.log"], above_gib=1)
        with patch.object(cleanup, "recorded", return_value=7) as seen:
            self.assertEqual(cleanup.target_bytes(custom), 7)
        seen.assert_called_once_with(".cache/tool")

    def test_power_and_idle_readers(self):
        def done(stdout, code=0):
            return type("Done", (), {"stdout": stdout, "returncode": code})()

        with patch.object(cleanup, "LINUX", False):
            with patch("subprocess.run", return_value=done("Now drawing from 'AC Power'\n -InternalBattery-0\t100%; charged;\n")):
                self.assertTrue(cleanup.on_ac_power())
            with patch("subprocess.run", return_value=done("Now drawing from 'Battery Power'\n -InternalBattery-0\t80%; discharging;\n")):
                self.assertFalse(cleanup.on_ac_power())
            with patch("subprocess.run", return_value=done("Now drawing from 'UPS Power'\n")):
                self.assertFalse(cleanup.on_ac_power())
            with patch("subprocess.run", return_value=done("")):  # no battery at all
                self.assertTrue(cleanup.on_ac_power())
            with patch("subprocess.run", side_effect=OSError):
                self.assertIsNone(cleanup.on_ac_power())
            with patch("subprocess.run", return_value=done('    | |   "HIDIdleTime" = 90000000000\n')):
                self.assertEqual(cleanup.idle_seconds(), 90)
            with patch("subprocess.run", return_value=done("no such key\n")):
                self.assertIsNone(cleanup.idle_seconds())
        base = self.home / "power"
        self.assertTrue(cleanup.linux_on_ac(base))  # no power_supply folder
        base.mkdir()
        self.assertTrue(cleanup.linux_on_ac(base))  # no supplies: a desktop

        def supply(name, **files):
            (base / name).mkdir()
            for key, value in files.items():
                (base / name / key).write_text(value + "\n")

        supply("hidpp_battery_0", type="Battery", scope="Device", status="Discharging")
        self.assertTrue(cleanup.linux_on_ac(base))  # a mouse battery does not count
        supply("BAT0", type="Battery", status="Discharging")
        supply("AC", type="Mains", online="0")
        self.assertFalse(cleanup.linux_on_ac(base))
        (base / "AC/online").write_text("1\n")
        self.assertTrue(cleanup.linux_on_ac(base))

    def test_validation_refuses_bad_schedules_and_conditions(self):
        good = cleanup.save_rule("A", "uv_cache", 30, 100, 0, frequency="weekly", at_time="23:59", weekday=6, on_ac=True, idle_min=0 if storage.LINUX else 1440, above_gib=4096)
        self.assertEqual((good["frequency"], good["at_time"], good["weekday"], good["on_ac"], good["above_gib"]), ("weekly", "23:59", 6, True, 4096))
        self.assertEqual(good["enabled"], 0)
        bad = [
            {"frequency": "hourly"},
            {"frequency": None},
            {"every_hours": 0},
            {"every_hours": 169},
            {"every_hours": "3"},
            {"every_hours": 2.0},
            {"every_hours": True},
            {"frequency": "daily"},
            {"frequency": "daily", "at_time": "3:00"},
            {"frequency": "daily", "at_time": "24:00"},
            {"frequency": "daily", "at_time": "12:60"},
            {"frequency": "daily", "at_time": "03:00:00"},
            {"frequency": "daily", "at_time": 300},
            {"frequency": "daily", "at_time": "03:00", "weekday": 1},
            {"frequency": "daily", "at_time": "03:00", "every_hours": 2},
            {"frequency": "weekly", "at_time": "03:00"},
            {"frequency": "weekly", "at_time": "03:00", "weekday": 7},
            {"frequency": "weekly", "at_time": "03:00", "weekday": "Mon"},
            {"frequency": "every", "at_time": "03:00"},
            {"frequency": "manual", "every_hours": 1},
            {"on_ac": 1},
            {"on_ac": "true"},
            {"idle_min": -1},
            {"idle_min": 1441},
            {"idle_min": True},
            {"above_gib": 4097},
            {"above_gib": -1},
        ]
        for fields in bad:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                cleanup.save_rule("B", "uv_cache", 30, 100, 0, **fields)
        with self.assertRaises(TypeError):
            cleanup.save_rule("B", "uv_cache", 30, 100, 0, schedule="daily")
        with patch.object(cleanup, "LINUX", True), self.assertRaisesRegex(ValueError, "Linux"):
            cleanup.save_rule("B", "uv_cache", 30, 100, 0, idle_min=5)

    def test_api_returns_and_validates_schedules(self):
        from dashboard import Server

        self.configure(frequency="manual")
        with Server(0) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join)
            self.addCleanup(server.shutdown)
            host, port = server.server_address

            def call(path, payload=None):
                client = http.client.HTTPConnection(host, port, timeout=5)
                try:
                    if payload is None:
                        client.request("GET", path)
                    else:
                        client.request("POST", path, json.dumps(payload), {"Content-Type": "application/json", "Origin": server.url})
                    response = client.getresponse()
                    return response.status, json.load(response)
                finally:
                    client.close()

            code, data = call("/api/rules")
            self.assertEqual(code, 200)
            rules = {r["id"]: r for r in data["rules"]}
            for listed in rules.values():
                self.assertLessEqual(set(cleanup.SCHEDULE) | {"next_run", "waiting"}, set(listed))
            self.assertEqual((rules["uv-cache"]["frequency"], rules["uv-cache"]["next_run"]), ("manual", None))
            self.assertIsNone(rules["npm-logs"]["next_run"])  # off
            self.assertEqual(rules["npm-logs"]["every_hours"], 1)
            payload = {"name": "Weekly logs", "scope": "npm_logs", "days": 30, "cap_mib": 10, "below_gib": 0, "frequency": "weekly", "at_time": "09:00", "weekday": 0, "on_ac": True, "idle_min": 0, "above_gib": 1}
            code, saved = call("/api/rule/save", payload)
            self.assertEqual(code, 200, saved)
            self.assertEqual((saved["frequency"], saved["weekday"], saved["on_ac"], saved["enabled"]), ("weekly", 0, True, 0))
            cleanup.set_enabled(saved["id"], saved["version"], True)
            code, data = call("/api/rules")
            [listed] = [r for r in data["rules"] if r["id"] == saved["id"]]
            self.assertEqual(time.localtime(listed["next_run"]).tm_wday, 0)
            self.assertEqual(time.strftime("%H:%M", time.localtime(listed["next_run"])), "09:00")
            self.assertGreater(listed["next_run"], time.time())
            self.assertIsNone(listed["waiting"])
            for wrong in ({"weekday": 9}, {"on_ac": "yes"}, {"frequency": "sometimes"}, {"every": 3}):
                code, error = call("/api/rule/save", payload | wrong)
                self.assertEqual(code, 400, wrong)
                self.assertIn("error", error)

    def test_agents_suggest_a_schedule_but_cannot_change_one(self):
        import agent

        storage.set_agent_removal(True)
        draft = agent.draft_cleanup_rule("Old logs", "custom", 7, root="~/.cache/tool", patterns=["*.log"], frequency="daily", at_time="04:15", on_ac=True, above_gib=1)
        self.assertEqual((draft["enabled"], draft["frequency"], draft["at_time"], draft["on_ac"], draft["above_gib"]), (0, "daily", "04:15", True, 1))
        with self.assertRaises(ValueError):  # validated as the dashboard's
            agent.draft_cleanup_rule("x", "custom", 7, root="~/.cache/tool", patterns=["*"], frequency="daily", at_time="25:00")
        # Without a schedule, a draft runs daily at 03:00, as New rule does.
        plain = agent.draft_cleanup_rule("Plain", "npm_logs")
        self.assertEqual((plain["frequency"], plain["at_time"], plain["every_hours"]), ("daily", "03:00", None))
        hourly = agent.draft_cleanup_rule("Hourly", "npm_logs", every_hours=2)
        self.assertEqual((hourly["frequency"], hourly["every_hours"]), ("every", 2))
        # The owner sets a schedule; an agent's revision keeps it.
        owner = cleanup.save_rule("Old logs", "custom", 7, 10, 0, draft["id"], draft["version"], root="~/.cache/tool", patterns=["*.log"], frequency="weekly", at_time="02:00", weekday=3, idle_min=0 if storage.LINUX else 30)
        for change in ({"frequency": "every"}, {"every_hours": 2}, {"at_time": "05:00"}, {"weekday": 1}, {"on_ac": False}, {"idle_min": 0}, {"above_gib": 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                agent.draft_cleanup_rule("Old logs", "custom", 14, root="~/.cache/tool", patterns=["*.log"], rule_id=owner["id"], version=owner["version"], **change)
        revised = agent.draft_cleanup_rule("Old logs", "custom", 14, root="~/.cache/tool", patterns=["*.log", "*.tmp"], rule_id=owner["id"], version=owner["version"])
        kept = {k: owner[k] for k in cleanup.SCHEDULE}
        self.assertEqual({k: revised[k] for k in cleanup.SCHEDULE}, kept)
        self.assertEqual(revised["days"], 14)
        # Turning it on and pausing it keep the schedule too.
        token = agent.preview_cleanup(revised["id"])["review_token"]
        on = agent.enable_cleanup_rule(revised["id"], revised["version"], token)
        self.assertEqual((on["enabled"], {k: on[k] for k in cleanup.SCHEDULE}), (1, kept))
        off = agent.pause_cleanup_rule(on["id"], on["version"])
        self.assertEqual((off["enabled"], {k: off[k] for k in cleanup.SCHEDULE}), (0, kept))
        # A revision of a rule on the kind's default interval keeps it as the default.
        plain = cleanup.save_rule("Plain", "npm_logs", 30, 100, 0)
        self.assertEqual((plain["frequency"], plain["every_hours"]), ("every", 1))
        revised = agent.draft_cleanup_rule("Plain", "uv_cache", rule_id=plain["id"], version=plain["version"])
        self.assertEqual(revised["every_hours"], 24)
        with self.assertRaises(ValueError):
            agent.draft_cleanup_rule("Plain", "uv_cache", rule_id=plain["id"], version=plain["version"])  # stale version
        tools = agent.mcp._tool_manager
        names = {t.name for t in tools.list_tools()}
        self.assertFalse({n for n in names if "schedule" in n})  # no tool edits a schedule


if __name__ == "__main__":
    unittest.main()
