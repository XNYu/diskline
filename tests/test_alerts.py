import contextlib
import http.client
import json
import random
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import agent
import alerts
import cleanup
import menubar
import monitor
import space
import storage

MiB = 2**20
GiB = 2**30
DAY = 86400
# The real sender, kept before setUp replaces it so no test shows a notification.
REAL_SEND = alerts.send

MAC_ONLY = unittest.skipUnless(sys.platform == "darwin", "macOS only")


class AlertTests(unittest.TestCase):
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
        self.send = self.stack.enter_context(
            patch.object(alerts, "send", return_value=True)
        )
        storage.initialize()
        self.now = int(time.time())
        self.base = space.home_key()  # "/home" here

    # ---- fixtures -----------------------------------------------------------
    def samples(self, start, end, free_at, total=500 * GiB, step=300, jitter=0):
        noise = random.Random(7)
        rows = []
        for ts in range(int(start), int(end) + 1, step):
            free = int(free_at(ts) + noise.uniform(-jitter, jitter))
            rows.append((ts, total, total - free, free, step, 0))
        with storage.db() as conn:
            conn.executemany("INSERT OR REPLACE INTO sample VALUES(?,?,?,?,?,?)", rows)

    def node(self, rel, size, points=(), kind="d"):
        path = f"{self.base}/{rel}"
        with storage.db() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO node(path,parent,kind,bytes,files,dirs,unreadable,mtime,
                   first_seen,updated,pbytes) VALUES(?,?,?,?,0,0,0,0,?,?,?)""",
                (
                    path,
                    space.parent(path),
                    kind,
                    size,
                    self.now - 20 * DAY,
                    self.now,
                    size,
                ),
            )
            conn.executemany(
                "INSERT OR REPLACE INTO point(path,ts,bytes) VALUES(?,?,?)",
                [(path, ts, b) for ts, b in points],
            )
        return path

    def points(self, rel, points):
        with storage.db() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO point(path,ts,bytes) VALUES(?,?,?)",
                [(f"{self.base}/{rel}", ts, b) for ts, b in points],
            )

    def covered(self, days=10):
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO scan(started,finished,kind,status,reason) VALUES(?,?,'full','ok','daily')",
                (self.now - days * DAY, self.now - days * DAY),
            )

    def audit(self, ts, rule_id, path, size, status):
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO audit(ts,rule_id,path,bytes,status,reason) VALUES(?,?,?,?,?,'')",
                (ts, rule_id, path, size, status),
            )

    def week(self, free_at, jitter=30 * MiB, **kw):
        self.samples(self.now - 7 * DAY, self.now, free_at, jitter=jitter, **kw)

    # ---- forecast -------------------------------------------------------------
    def test_forecast_follows_a_steady_fall(self):
        start = self.now - 7 * DAY
        self.week(lambda ts: 100 * GiB - 2 * GiB * (ts - start) / DAY)
        f = alerts.forecast(self.now)
        self.assertEqual(
            (f["status"], f["confidence"], f["basis"]), ("falling", "high", "7d")
        )
        self.assertAlmostEqual(f["bytes_per_day"] / GiB, 2, delta=0.1)
        self.assertEqual(f["days_sampled"], 7)
        self.assertEqual(f["ignored_jumps"], 0)
        self.assertAlmostEqual(
            f["days_to_full"], f["free"] / f["bytes_per_day"], places=1
        )
        self.assertAlmostEqual(f["days_to_reserve"], (86 - 10) / 2, delta=1.5)
        self.assertEqual(f["headline"], f"Full in ~{round(f['days_to_full'])} days")
        self.assertIn("10 GiB reserve in ~", f["detail"])
        self.assertIn("high confidence", f["detail"])

    def test_stable_or_rising_free_space_is_not_filling(self):
        self.week(lambda ts: 80 * GiB)
        f = alerts.forecast(self.now)
        self.assertEqual(
            (f["status"], f["falling"], f["confidence"]), ("stable", False, "high")
        )
        self.assertEqual(f["headline"], "Not filling")
        self.assertIsNone(f["days_to_full"])
        start = self.now - 7 * DAY
        with storage.db() as conn:
            conn.execute("DELETE FROM sample")
        self.week(lambda ts: 50 * GiB + GiB * (ts - start) / DAY)
        f = alerts.forecast(self.now)
        self.assertEqual((f["status"], f["headline"]), ("stable", "Not filling"))
        self.assertLess(f["bytes_per_day"], 0)

    def test_cleanup_jump_and_big_download_are_ignored(self):
        start = self.now - 7 * DAY

        def cleaned(ts):
            freed = 30 * GiB if ts >= start + 3.5 * DAY else 0
            return 100 * GiB - 2 * GiB * (ts - start) / DAY + freed

        self.week(cleaned)
        f = alerts.forecast(self.now)
        self.assertEqual((f["status"], f["confidence"]), ("falling", "high"))
        self.assertAlmostEqual(f["bytes_per_day"] / GiB, 2, delta=0.1)
        self.assertEqual(f["ignored_jumps"], 1)
        self.assertAlmostEqual(f["ignored_bytes"] / GiB, 30, delta=0.5)
        # Counting the cleanup, free space rose over the week.
        self.assertLess(f["net_bytes_per_day"], 0)

        with storage.db() as conn:
            conn.execute("DELETE FROM sample")
        self.week(lambda ts: 100 * GiB - (25 * GiB if ts >= start + 5 * DAY else 0))
        f = alerts.forecast(self.now)
        self.assertEqual((f["status"], f["headline"]), ("stable", "Not filling"))
        self.assertEqual(f["ignored_jumps"], 1)

    def test_a_fast_steady_fill_is_not_mistaken_for_jumps(self):
        start = self.now - int(6.5 * 3600)
        self.samples(
            start, self.now, lambda ts: 400 * GiB - 1.5 * GiB * (ts - start) / 300
        )
        f = alerts.forecast(self.now)
        self.assertEqual(
            (f["status"], f["basis"], f["confidence"]), ("falling", "24h", "low")
        )
        self.assertEqual(f["ignored_jumps"], 0)
        self.assertAlmostEqual(f["bytes_per_day"] / GiB, 1.5 * 288, delta=1)
        self.assertEqual(f["headline"], "Full in less than a day")

    def test_a_sustained_fill_after_a_quiet_week_is_the_trend(self):
        # 3 hours at 1.5 GiB every 5 minutes (54 GiB) after a stable week:
        # every step is 1 GiB beyond the weekly pace, but in a run they are trend.
        fill = self.now - 3 * 3600
        self.week(
            lambda ts: 200 * GiB - (1.5 * GiB * (ts - fill) / 300 if ts > fill else 0)
        )
        f = alerts.forecast(self.now)
        self.assertEqual(
            (f["status"], f["basis"], f["confidence"]), ("falling", "24h", "low")
        )
        self.assertEqual(f["ignored_jumps"], 0)
        self.assertAlmostEqual(f["bytes_per_day"] / GiB, 54, delta=1)
        self.assertEqual(f["headline"], "Full in ~3 days")
        # Two big steps in a row in the same direction are still a jump.
        with storage.db() as conn:
            conn.execute("DELETE FROM sample")
        burst = self.now - 2 * DAY
        self.week(
            lambda ts: (
                200 * GiB
                - (6 * GiB if ts >= burst else 0)
                - (6 * GiB if ts >= burst + 300 else 0)
            )
        )
        f = alerts.forecast(self.now)
        self.assertEqual((f["status"], f["ignored_jumps"]), ("stable", 2))

    def test_sleep_counts_as_time_without_change(self):
        # Awake 12 hours a day losing 7.1 GiB, asleep 12 hours with no samples
        # and no change: 7.1 GiB per calendar day, and no sleep is a jump.
        rows, free = [], 200 * GiB
        for ts in range(self.now - 7 * DAY, self.now + 1, 300):
            if (self.now - ts) % DAY >= 12 * 3600:
                continue
            if rows and ts - rows[-1][0] == 300:
                free -= 7.1 * GiB * 300 / (12 * 3600)
            rows.append((ts, 500 * GiB, int(500 * GiB - free), int(free), 300, 0))
        with storage.db() as conn:
            conn.executemany("INSERT INTO sample VALUES(?,?,?,?,?,?)", rows)
        f = alerts.forecast(self.now)
        self.assertEqual(
            (f["status"], f["basis"], f["ignored_jumps"]), ("falling", "7d", 0)
        )
        self.assertAlmostEqual(f["bytes_per_day"] / GiB, 7.1, delta=0.2)
        self.assertNotIn("leaves out", alerts.build_digest(self.now)["text"])

    def test_free_day_is_one_figure_for_every_view(self):
        self.assertIsNone(storage.summary()["free_day"])
        self.samples(self.now - 3600, self.now, lambda ts: 50 * GiB)
        self.assertIsNone(storage.summary()["free_day"])
        self.samples(self.now - 2 * DAY, self.now - DAY, lambda ts: 40 * GiB)
        self.assertEqual(storage.summary()["free_day"], 10 * GiB)
        self.assertEqual(menubar.status()["free_day"], 10 * GiB)

    def test_changes_carry_the_free_change_of_each_window(self):
        for window in ("1h", "24h", "7d", "30d"):
            self.assertIsNone(space.changes(window)["free_delta"])
        # 40 GiB free 31 days ago, then 10 GiB more each step closer to now.
        for ago, free in ((31 * DAY, 40), (8 * DAY, 50), (2 * DAY, 60), (2 * 3600, 70)):
            self.samples(self.now - ago, self.now - ago, lambda ts, f=free: f * GiB)
        self.samples(self.now - 60, self.now - 60, lambda ts: 75 * GiB)
        expected = {"1h": 5, "24h": 15, "7d": 25, "30d": 35}
        for window, gib in expected.items():
            result = space.changes(window)
            self.assertEqual(result["free_delta"], gib * GiB, window)
            if result["summary"] is not None:
                self.assertEqual(result["summary"]["free_delta"], gib * GiB)
        self.assertEqual(storage.summary()["free_day"], 15 * GiB)
        with self.assertRaises(ValueError):
            space.changes("2d")

    def test_volume_name_is_read_once(self):
        plist = (
            b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
            b"<key>VolumeName</key><string>Macintosh HD</string></dict></plist>"
        )
        done = Mock(stdout=plist)
        with patch.object(storage, "_volume_label", None), patch.object(
            storage, "LINUX", False
        ), patch("storage.subprocess.run", return_value=done) as run:
            self.assertEqual(storage.summary()["volume_name"], "Macintosh HD")
            self.assertEqual(storage.volume_label(), "Macintosh HD")
            self.assertEqual(run.call_count, 1)
        with patch.object(storage, "_volume_label", None), patch.object(
            storage, "LINUX", False
        ), patch("storage.subprocess.run", side_effect=OSError("no diskutil")):
            self.assertEqual(storage.volume_label(), "Data volume")
        with patch.object(storage, "_volume_label", None), patch.object(
            storage, "LINUX", True
        ), patch.object(storage, "VOLUME", "/local"), patch(
            "storage.subprocess.run"
        ) as run:
            self.assertEqual(storage.volume_label(), "/local")
            run.assert_not_called()

    def test_forecast_needs_enough_samples(self):
        f = alerts.forecast(self.now)
        self.assertEqual((f["status"], f["confidence"]), ("unknown", "none"))
        self.assertEqual(f["headline"], "Not enough data yet")
        self.samples(self.now - 2 * 3600, self.now, lambda ts: 50 * GiB)
        self.assertEqual(alerts.forecast(self.now)["confidence"], "none")
        # A single day of history is a low-confidence 24-hour estimate.
        start = self.now - DAY
        self.samples(
            start, self.now, lambda ts: 90 * GiB - 3 * GiB * (ts - start) / DAY
        )
        f = alerts.forecast(self.now)
        self.assertEqual((f["basis"], f["confidence"]), ("24h", "low"))
        self.assertAlmostEqual(f["bytes_per_day"] / GiB, 3, delta=0.1)

    # ---- alerts -----------------------------------------------------------------
    def low_space(self, at, free):
        self.samples(at, at, lambda ts: free)
        return alerts.check(
            at, alerts.settings() | {"forecast_days": 0, "growth_gib": 0}
        )

    def test_each_condition_notifies_once_a_day_and_again_only_when_worse(self):
        t = self.now
        first = self.low_space(t, 15 * GiB)
        self.assertEqual([a["kind"] for a in first], ["low_space"])
        self.send.assert_called_once_with(
            f"Only 15 GiB free on the {storage.VOLUME_NAME} (3% of 500 GiB)."
        )
        self.assertEqual(self.low_space(t + 3600, 14 * GiB), [])  # within 24 hours
        self.assertEqual(
            self.low_space(t + 25 * 3600, 14 * GiB), []
        )  # not worse enough
        self.assertEqual(len(self.low_space(t + 26 * 3600, 11 * GiB)), 1)  # worse
        self.assertEqual(self.low_space(t + 27 * 3600, 60 * GiB), [])  # recovered
        self.assertEqual(alerts.active_conditions(), [])
        self.assertEqual(self.low_space(t + 30 * 3600, 15 * GiB), [])  # flapping
        self.assertEqual(len(self.low_space(t + 51 * 3600, 15 * GiB)), 1)  # new episode
        self.assertEqual(self.send.call_count, 3)
        recorded = alerts.recent(10)
        self.assertEqual([a["ts"] for a in recorded], [t + 51 * 3600, t + 26 * 3600, t])
        self.assertTrue(all(a["sent"] for a in recorded))
        # Below the percentage alone also counts; 0 turns both checks off.
        self.samples(t + 80 * 3600, t + 80 * 3600, lambda ts: 30 * GiB)
        config = alerts.settings() | {"forecast_days": 0, "growth_gib": 0}
        found = alerts.conditions(t + 80 * 3600, config)
        self.assertEqual([c[0] for c in found], ["low_space"])
        found = alerts.conditions(
            t + 80 * 3600, config | {"free_gib": 0, "free_percent": 0}
        )
        self.assertEqual(found, [])

    def test_forecast_alert_needs_the_reserve_within_the_window(self):
        start = self.now - 5 * DAY
        self.samples(
            start,
            self.now,
            lambda ts: 70 * GiB - 8 * GiB * (ts - start) / DAY,
            total=200 * GiB,
            jitter=20 * MiB,
        )
        sent = alerts.check(self.now, alerts.settings())
        self.assertEqual([a["kind"] for a in sent], ["forecast"])
        self.assertIn("reaches the 10 GiB reserve in ~", sent[0]["message"])
        self.assertIn("8 GiB/day (high confidence)", sent[0]["message"])
        self.assertEqual(alerts.check(self.now + 60, alerts.settings()), [])
        alerts.save_settings({"forecast_days": 2})
        self.assertEqual(alerts.conditions(self.now, alerts.settings()), [])

    def test_a_low_confidence_forecast_alerts_only_with_a_day_of_history(self):
        config = alerts.settings() | {"growth_gib": 0}
        start = self.now - int(6.5 * 3600)
        self.samples(
            start,
            self.now,
            lambda ts: 400 * GiB - 1.5 * GiB * (ts - start) / 300,
            total=2000 * GiB,
        )
        f = alerts.forecast(self.now)
        self.assertEqual((f["confidence"], f["sampled_hours"]), ("low", 6.5))
        self.assertLess(f["days_to_reserve"], 3)
        self.assertEqual(alerts.conditions(self.now, config), [])
        self.samples(
            self.now - 2 * DAY, start - 300, lambda ts: 400 * GiB, total=2000 * GiB
        )
        self.assertEqual(
            [c[0] for c in alerts.conditions(self.now, config)], ["forecast"]
        )

    def test_below_the_reserve_only_the_low_space_alert_speaks(self):
        start = self.now - 5 * DAY
        self.samples(
            start,
            self.now,
            lambda ts: 45 * GiB - 8 * GiB * (ts - start) / DAY,
            total=200 * GiB,
        )
        config = alerts.settings() | {"growth_gib": 0}
        self.assertEqual(
            [c[0] for c in alerts.conditions(self.now, config)], ["low_space"]
        )
        quiet = config | {"free_gib": 0, "free_percent": 0}
        found = alerts.conditions(self.now, quiet)
        self.assertEqual([c[0] for c in found], ["forecast"])
        self.assertIn("is below the 10 GiB reserve", found[0][3])

    def test_folder_growth_alert_names_the_folder(self):
        self.covered()
        self.node(
            "big", 13 * GiB, [(self.now - 2 * DAY, GiB), (self.now - 60, 13 * GiB)]
        )
        self.node(
            "small", 3 * GiB, [(self.now - 2 * DAY, GiB), (self.now - 60, 3 * GiB)]
        )
        self.samples(self.now, self.now, lambda ts: 200 * GiB)
        sent = alerts.check(self.now, alerts.settings())
        self.assertEqual(
            [(a["kind"], a["subject"], a["message"]) for a in sent],
            [
                (
                    "growth",
                    "growth:" + self.base + "/big",
                    "~/big grew 12 GiB in 24 hours.",
                )
            ],
        )

        # Labelled entries name their purpose. A rename or replaced temp copy
        # counts by its net change: one 1 GiB copy gone and four 3 GiB new is
        # +11 GiB. A folder listed next to its child speaks for both.
        def source(rel, delta, size, **extra):
            path = f"{self.base}/{rel}"
            return {"path": path, "kind": "d", "delta": delta, "bytes": size} | extra

        listed = {
            "sources": [
                source("cache", 20 * GiB, 30 * GiB, label="uv cache"),
                source("cache/sub", 15 * GiB, 15 * GiB),
                source(
                    "tmp/clone.Ab3d9F",
                    11 * GiB,
                    12 * GiB,
                    change="churn",
                    pattern="clone.*",
                ),
                source("moved", 5 * MiB, 20 * GiB, change="moved"),
                source("old", -12 * GiB, 0, change="moved"),
            ]
        }
        with patch.object(space, "changes", return_value=listed):
            found = alerts.conditions(self.now, alerts.settings())
        self.assertEqual(
            [(c[1], c[2], c[3]) for c in found],
            [
                (
                    "growth:" + self.base + "/cache",
                    30 * GiB,
                    "~/cache (uv cache) grew 20 GiB in 24 hours.",
                ),
                (
                    "growth:" + self.base + "/tmp/clone.*",
                    12 * GiB,
                    "~/tmp/clone.* grew 11 GiB in 24 hours.",
                ),
            ],
        )
        self.assertTrue(alerts.noise(listed["sources"][3]))
        self.assertFalse(alerts.noise(listed["sources"][2]))

    def growing(self, *sizes, delta=15 * GiB):
        """Patch the 24-hour change list with folders f0, f1, … that grew."""
        listed = {
            "sources": [
                {"path": f"{self.base}/f{i}", "kind": "d", "delta": delta, "bytes": b}
                for i, b in enumerate(sizes)
            ]
        }
        return patch.object(space, "changes", return_value=listed)

    def test_runaway_growth_notifies_again_once_it_grew_the_threshold_again(self):
        config = alerts.settings() | {"forecast_days": 0}
        t = self.now
        with self.growing(16 * GiB):
            self.assertEqual(len(alerts.check(t, config)), 1)
        with self.growing(31 * GiB):  # 15 GiB a day more, a day later
            self.assertEqual(len(alerts.check(t + 3600, config)), 0)  # within a day
            self.assertEqual(len(alerts.check(t + 25 * 3600, config)), 1)
        with self.growing(35 * GiB):  # only 4 GiB more since the last notice
            self.assertEqual(alerts.check(t + 50 * 3600, config), [])
        with self.growing(46 * GiB):
            self.assertEqual(len(alerts.check(t + 51 * 3600, config)), 1)
        self.assertEqual(self.send.call_count, 3)

    def test_growth_notices_are_capped_and_the_rest_summed_up(self):
        config = alerts.settings() | {"forecast_days": 0}
        with self.growing(*[20 * GiB] * 8, delta=12 * GiB):
            sent = alerts.check(self.now, config)
            self.assertEqual(len(sent), 8)  # all recorded
            self.assertEqual(self.send.call_count, 3)  # three notifications
            self.assertEqual(
                self.send.call_args.args[0],
                "6 more folders grew more than 10 GiB in 24 hours: f2, f3, f4, f5, f6, f7.",
            )
            self.assertEqual(alerts.check(self.now + 300, config), [])
        self.assertEqual(self.send.call_count, 3)
        self.assertEqual(len(alerts.recent(20)), 8)
        self.assertEqual(len(alerts.active_conditions()), 8)

    def test_notifications_off_send_nothing(self):
        alerts.save_settings({"enabled": False})
        self.samples(self.now - 8 * DAY, self.now, lambda ts: 5 * GiB)
        alerts.tick(self.now)
        self.send.assert_not_called()
        self.assertEqual(alerts.recent(), [])
        self.assertIsNotNone(alerts.latest_digest())  # still built for the dashboard

    # ---- settings -----------------------------------------------------------------
    def test_settings_defaults_validation_and_storage(self):
        defaults = {
            "enabled": True,
            "free_gib": 20,
            "free_percent": 10,
            "reserve_gib": 10,
            "forecast_days": 3,
            "growth_gib": 10,
            "digest": True,
        }
        self.assertEqual(alerts.settings(), defaults)
        saved = alerts.save_settings({"free_gib": 30, "digest": False})
        self.assertEqual(saved, defaults | {"free_gib": 30, "digest": False})
        with storage.db() as conn:
            stored = dict(
                conn.execute("SELECT key,value FROM setting WHERE key LIKE 'alert%'")
            )
        self.assertEqual(stored, {"alert_free_gib": "30", "alert_digest": "0"})
        for bad in (
            {},
            [],
            {"free_gib": True},
            {"free_gib": 2.5},
            {"free_gib": "20"},
            {"free_gib": -1},
            {"free_percent": 51},
            {"forecast_days": 91},
            {"enabled": 1},
            {"enabled": "yes"},
            {"surprise": 1},
            {"free_gib": 25, "growth_gib": None},
        ):
            with self.assertRaises(ValueError, msg=bad):
                alerts.save_settings(bad)
        self.assertEqual(
            alerts.settings()["free_gib"], 30
        )  # a bad batch changes nothing
        with storage.db() as conn:
            conn.execute("UPDATE setting SET value='lots' WHERE key='alert_free_gib'")
        self.assertEqual(alerts.settings()["free_gib"], 20)
        self.assertEqual(agent.set_alert_settings(), alerts.settings())

    def test_agents_turn_alerts_off_only_with_the_owners_permission(self):
        for off in (
            {"enabled": False},
            {"digest": False},
            {"free_gib": 0},
            {"free_percent": 0},
            {"reserve_gib": 0},
            {"forecast_days": 0},
            {"growth_gib": 0, "free_gib": 30},
        ):
            with self.assertRaisesRegex(ValueError, "owner's permission", msg=off):
                agent.set_alert_settings(**off)
        self.assertEqual(alerts.settings()["free_gib"], 20)  # nothing changed
        # Making checks stricter, or turning alerts on, works.
        changed = agent.set_alert_settings(free_gib=40, growth_gib=2, enabled=True)
        self.assertEqual((changed["free_gib"], changed["growth_gib"]), (40, 2))
        # Making them fire later mutes them as surely as turning them off.
        for looser in (
            {"growth_gib": 4096},
            {"free_gib": 1},
            {"free_percent": 1},
            {"forecast_days": 1},
            {"reserve_gib": 1},
        ):
            with self.assertRaisesRegex(ValueError, "owner's permission", msg=looser):
                agent.set_alert_settings(**looser)
        self.assertEqual(alerts.settings()["growth_gib"], 2)
        alerts.save_settings({"digest": False})  # the owner may turn things off
        storage.set_agent_removal(True)
        changed = agent.set_alert_settings(growth_gib=0, enabled=False)
        self.assertEqual((changed["growth_gib"], changed["enabled"]), (0, False))

    # ---- came back and digest ---------------------------------------------------------
    def test_came_back_after_rules_and_trash(self):
        now = self.now
        # A command rule freed 4 GiB in ~/.cache/uv; it grew 2 GiB again.
        self.audit(now - 3 * DAY, "uv-cache", "uv cache prune", 4 * GiB, "ran")
        self.node(
            ".cache/uv", 3 * GiB, [(now - 4 * DAY, 5 * GiB), (now - 3 * DAY + 600, GiB)]
        )
        # An item moved to the Trash came back at the same path.
        self.audit(now - 2 * DAY, "manual", "~/Downloads/vm.img", 2 * GiB, "trashed")
        self.points(
            "Downloads/vm.img", [(now - 5 * DAY, 2 * GiB), (now - 2 * DAY + 60, 0)]
        )
        self.node(
            "Downloads/vm.img", int(1.2 * GiB), [(now - DAY, int(1.2 * GiB))], kind="f"
        )
        # Files rule: 600 MiB freed, 200 MiB back: under half and under 1 GiB.
        self.audit(
            now - 2 * DAY, "npm-logs", "~/.npm/_logs/a.log", 600 * MiB, "removed"
        )
        self.node(".npm/_logs", 250 * MiB, [(now - 2 * DAY + 600, 50 * MiB)])
        # Too long ago, and too little freed to follow.
        self.audit(now - 15 * DAY, "manual", "~/old", 5 * GiB, "trashed")
        self.node("old", 5 * GiB, [(now - 15 * DAY + 60, 0)])
        self.audit(now - DAY, "manual", "~/tiny", 100 * MiB, "trashed")
        self.node("tiny", 90 * MiB, [(now - DAY + 60, 0)])
        found = alerts.came_back(now)
        self.assertEqual(
            [(g["path"], g["regrown"], g["by"]) for g in found],
            [
                (self.base + "/.cache/uv", 2 * GiB, "Tidy uv cache"),
                (self.base + "/Downloads/vm.img", int(1.2 * GiB), "Trash"),
            ],
        )
        self.assertIn(
            "~/.cache/uv came back: +2 GiB since “Tidy uv cache” cleaned it on",
            found[0]["message"],
        )
        self.assertIn("(4 GiB freed)", found[0]["message"])
        self.assertIn("since it was moved to the Trash on", found[1]["message"])
        # Half of what was freed is enough below 1 GiB.
        self.node(".npm/_logs", 400 * MiB)
        self.assertIn(
            self.base + "/.npm/_logs", [g["path"] for g in alerts.came_back(now)]
        )
        if sys.platform != "darwin":
            return  # uv has one target folder on Linux
        # uv has two target folders; with both recorded, the 4 GiB it freed is
        # shared between them instead of counted twice.
        self.node("Library/Caches/uv", 100 * MiB, [(now - 4 * DAY, 100 * MiB)])
        freed = {g["path"]: g["freed"] for g in alerts.came_back(now)}
        self.assertEqual(freed[self.base + "/.cache/uv"], 2 * GiB)
        self.assertNotIn(self.base + "/Library/Caches/uv", freed)  # did not grow back

    def test_digest_ranks_growth_by_net_change(self):
        def source(rel, delta, **extra):
            path = f"{self.base}/{rel}"
            entry = {"path": path, "kind": "d", "delta": delta, "label": None}
            return entry | {"bytes": abs(delta)} | extra

        # The change list ranks a folded entry by the bytes it moved.
        listed = {
            "baseline": self.now - 7 * DAY,
            "sources": [
                source(
                    "tmp/c.Ab3d9F",
                    GiB,
                    change="churn",
                    pattern="c.*",
                    moved_bytes=30 * GiB,
                ),
                source("renamed", 4 * MiB, change="moved", moved_bytes=20 * GiB),
                source("a", 2 * GiB),
                source("b", 3 * GiB),
                source("gone", -GiB, kind="gone"),
                source("c", -4 * GiB),
            ],
        }
        with patch.object(space, "changes", return_value=listed):
            digest = alerts.build_digest(self.now)
        self.assertEqual([g["delta"] for g in digest["grew"]], [3 * GiB, 2 * GiB, GiB])
        self.assertEqual([g["delta"] for g in digest["shrank"]], [-4 * GiB, -GiB])
        self.assertIn("~/b +3 GiB, ~/a +2 GiB, ~/tmp/c.* +1 GiB.", digest["text"])

    def test_weekly_digest_content_storage_and_notification(self):
        now = self.now
        start = now - 8 * DAY
        self.samples(start, now, lambda ts: 200 * GiB - GiB * (ts - start) / DAY)
        self.covered()
        self.node("grow", 5 * GiB, [(now - 9 * DAY, 2 * GiB), (now - DAY, 5 * GiB)])
        self.node("old", GiB, [(now - 9 * DAY, 4 * GiB), (now - 2 * DAY, GiB)])
        self.node(
            ".npm/_logs",
            int(1.6 * GiB),
            [
                (now - 9 * DAY, int(1.5 * GiB)),
                (now - 5 * DAY + 600, int(0.3 * GiB)),
                (now - 3600, int(1.6 * GiB)),
            ],
        )
        for name in ("a", "b"):
            self.audit(
                now - 5 * DAY,
                "npm-logs",
                f"~/.npm/_logs/{name}.log",
                int(0.6 * GiB),
                "removed",
            )
        self.audit(now - 3 * DAY, "manual", "~/Downloads/big.iso", 2 * GiB, "trashed")
        self.audit(now - 9 * DAY, "manual", "~/Downloads/older.iso", 9 * GiB, "trashed")
        original = space.changes

        def labelled(window, limit):
            data = original(window, limit)
            for source in data["sources"]:
                source["label"] = (
                    "Build output" if source["path"].endswith("/grow") else None
                )
            return data

        with patch.object(space, "changes", side_effect=labelled):
            digest = alerts.build_digest(now)
        lines = digest["lines"]
        self.assertEqual(lines[0], "Free space fell 7 GiB this week, to 192 GiB.")
        self.assertTrue(
            lines[1].startswith(
                "Grew most: ~/grow (Build output) +3 GiB, ~/.npm/_logs +"
            ),
            lines[1],
        )
        self.assertEqual(lines[2], "Shrank most: ~/old −3 GiB.")
        self.assertEqual(
            lines[3], "Cleanup rules freed 1.2 GiB, 2 GiB moved to the Trash."
        )
        self.assertTrue(lines[4].startswith("Forecast: Full in ~"), lines[4])
        self.assertIn("~/.npm/_logs came back: +1.3 GiB", lines[5])
        self.assertEqual(digest["free_delta"], -7 * GiB)
        self.assertEqual(digest["cleanup"]["rule_files"], 2)
        self.assertEqual(digest["cleanup"]["trash_items"], 1)
        self.assertEqual(digest["grew"][0]["label"], "Build output")
        self.assertTrue(
            digest["summary"].startswith(
                "Free space −7 GiB this week · grew most: Build output +3 GiB · _logs came back · Full in ~"
            )
        )
        # The weekly pass stores it and sends it as one notification.
        alerts.tick(now)
        self.send.assert_called_once()
        self.assertEqual(self.send.call_args.args[0], alerts.latest_digest()["summary"])
        self.assertEqual(alerts.latest_digest()["lines"][0], lines[0])
        self.assertEqual([a["kind"] for a in alerts.recent()], ["digest"])
        alerts.tick(now + 600)
        self.assertEqual(self.send.call_count, 1)
        self.assertFalse(alerts.digest_due(now + 6 * DAY))
        self.assertTrue(alerts.digest_due(now + 7 * DAY))
        stored = agent.weekly_digest()
        self.assertTrue(stored["stored"])
        self.assertFalse(agent.weekly_digest(fresh=True)["stored"])

    # ---- sender and worker -------------------------------------------------------
    def test_message_sizes_and_long_paths_read_plainly(self):
        self.assertEqual(alerts.size(10 * GiB), "10 GiB")
        self.assertEqual(alerts.size(int(-2.34 * GiB), True), "−2.3 GiB")
        self.assertEqual(alerts.size(512 * MiB, True), "+512 MiB")
        self.assertEqual(alerts.shown(self.base), "~")
        self.assertEqual(alerts.shown(self.base + "/.cache/uv"), "~/.cache/uv")
        deep = (
            "/private/var/folders/np/"
            + "x" * 40
            + "/T/com.app/clone.1/App.app/Contents"
        )
        # The middle goes; as many trailing folders stay as fit in 72 characters.
        self.assertEqual(
            alerts.shown(deep), "/private/…/T/com.app/clone.1/App.app/Contents"
        )
        self.assertEqual(alerts.shown(deep, 30), "/private/…/App.app/Contents")
        self.assertEqual(alerts.days_text(0.4), "less than a day")
        self.assertEqual(alerts.days_text(1.2), "~1 day")
        self.assertEqual(alerts.days_text(400), "more than a year")

    @MAC_ONLY  # osascript
    def test_sender_escapes_text_and_runs_without_a_shell(self):
        # Quotes, a backslash, a newline, shell syntax, a right-to-left override, NUL.
        text = 'Disk "full" \\ now\n$(rm -rf ~) `x` ' + chr(0x202E) + "evil\x00"
        with patch.object(
            alerts.subprocess, "run", return_value=Mock(returncode=0)
        ) as run:
            self.assertTrue(REAL_SEND(text))
        args, kwargs = run.call_args
        self.assertEqual(
            args[0],
            [
                "/usr/bin/osascript",
                "-e",
                'display notification "Disk \\"full\\" \\\\ now $(rm -rf ~) `x` evil" with title "Diskline"',
            ],
        )
        self.assertNotIn("shell", kwargs)
        self.assertLessEqual(len(alerts.quote("x" * 1000)), 242)
        with self.assertLogs(level="WARNING"):
            with patch.object(
                alerts.subprocess, "run", return_value=Mock(returncode=1)
            ):
                self.assertFalse(REAL_SEND("x"))
            with patch.object(alerts.subprocess, "run", side_effect=OSError("missing")):
                self.assertFalse(REAL_SEND("x"))

    def test_worker_thread_retries_and_reports_its_health(self):
        self.assertIn("alerts", storage.THREAD_STALE_AFTER)
        self.assertEqual(storage.summary()["threads"]["alerts"]["state"], "unknown")
        stop = Mock()
        stop.is_set.side_effect = [False, True]
        with (
            self.assertLogs(level="ERROR"),
            patch.object(alerts, "tick", side_effect=KeyError("sample")),
        ):
            alerts.loop(stop)
        self.assertIn("sample", storage.summary()["health"]["alerts_error"])
        # The next good pass clears the old error.
        stop.is_set.side_effect = [False, False, True]
        with (
            self.assertLogs(level="ERROR"),
            patch.object(alerts, "CHECK_EVERY", 0),
            patch.object(
                alerts, "tick", side_effect=[KeyError("sample"), None]
            ) as tick,
        ):
            alerts.loop(stop)
        self.assertEqual(tick.call_count, 2)
        health = storage.summary()
        self.assertNotIn("alerts_error", health["health"])
        self.assertEqual(health["health"]["alerts"], "active")
        self.assertEqual(health["threads"]["alerts"]["state"], "active")
        collector = monitor.Collector()
        with patch.object(monitor.threading, "Thread") as thread:
            collector.start()
        self.assertIn("alerts", [c.kwargs["name"] for c in thread.call_args_list])

    # ---- dashboard and MCP ---------------------------------------------------------
    def test_dashboard_routes_and_origin_check(self):
        from dashboard import Server

        with Server(0) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join)
            self.addCleanup(server.shutdown)
            host, port = server.server_address

            def call(path, payload=None, origin=None):
                client = http.client.HTTPConnection(host, port, timeout=5)
                try:
                    if payload is None:
                        client.request("GET", path)
                    else:
                        client.request(
                            "POST",
                            path,
                            json.dumps(payload),
                            {
                                "Content-Type": "application/json",
                                "Origin": origin or server.url,
                            },
                        )
                    response = client.getresponse()
                    return response.status, json.load(response)
                finally:
                    client.close()

            code, _ = call(
                "/api/alerts/settings", {"free_gib": 40}, "https://elsewhere.example"
            )
            self.assertEqual(code, 403)
            self.assertEqual(alerts.settings()["free_gib"], 20)
            code, data = call(
                "/api/alerts/settings", {"free_gib": 40, "enabled": False}
            )
            self.assertEqual((code, data["settings"]["free_gib"]), (200, 40))
            self.assertFalse(alerts.settings()["enabled"])
            code, data = call("/api/alerts/settings", {"free_gib": "40"})
            self.assertEqual(code, 400)
            self.assertIn("whole number", data["error"])
            code, data = call("/api/alerts")
            self.assertEqual((code, data["settings"]["free_gib"]), (200, 40))
            self.assertEqual([f["key"] for f in data["fields"]], list(alerts.SETTINGS))
            code, data = call("/api/overview")
            self.assertEqual(code, 200)
            self.assertEqual(data["forecast"]["headline"], "Not enough data yet")
            self.assertIsNone(data["digest"])
            self.assertEqual(data["alerts"], [])
            code, data = call("/api/rules")
            self.assertEqual((code, data["came_back"]), (200, []))
            code, data = call("/api/digest")
            self.assertEqual(code, 200)
            self.assertIn("Forecast: Not enough data yet", data["digest"]["text"])

    def test_mcp_tools_are_annotated_and_answer(self):
        tools = agent.mcp._tool_manager
        for name in ("disk_forecast", "recent_alerts", "weekly_digest"):
            self.assertTrue(tools.get_tool(name).annotations.readOnlyHint, name)
        write = tools.get_tool("set_alert_settings").annotations
        self.assertEqual((write.readOnlyHint, write.destructiveHint), (False, False))
        self.assertEqual(agent.disk_forecast()["status"], "unknown")
        self.assertEqual(agent.recent_alerts()["alerts"], [])
        self.assertEqual(agent.recent_alerts()["settings"], alerts.settings())
        self.assertFalse(agent.weekly_digest()["stored"])

    def test_replaced_entries_rise_with_their_folder(self):
        # A Replaced entry's own bytes are only its new members, so "worse"
        # follows the folder that holds them.
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO node(path,parent,kind,bytes) VALUES(?,?,?,?)",
                ("/home/.cache/uv/archive-v0", "/home/.cache/uv", "d", 40 * alerts.GiB),
            )
        entry = {
            "path": "/home/.cache/uv/archive-v0/*",
            "parent": "/home/.cache/uv/archive-v0",
            "change": "churn",
            "bytes": 15 * alerts.GiB,
            "delta": 15 * alerts.GiB,
        }
        self.assertEqual(alerts.level(entry), 40 * alerts.GiB)
        self.assertFalse(alerts.noise(entry))
        self.assertTrue(alerts.noise(entry | {"delta": 4 * alerts.MiB}))
        plain = {"path": "/home/x", "bytes": 3, "delta": 3}
        self.assertEqual(alerts.level(plain), 3)


if __name__ == "__main__":
    unittest.main()
