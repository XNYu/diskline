import contextlib
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import cleanup
import dashboard
import monitor
import space
import storage
import trash
from agent import disk_status

MAC_ONLY = unittest.skipUnless(sys.platform == "darwin", "macOS only")


class HardeningTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        for module in (storage, cleanup):
            stack.enter_context(patch.object(module, "HOME", self.home))
            stack.enter_context(patch.object(module, "STATE", self.root / "state"))
        stack.enter_context(patch.object(space, "DATA", str(self.root)))
        storage.initialize()

    @MAC_ONLY  # case-insensitive APFS names and Library
    def test_trash_checks_canonical_name_before_applying_protection(self):
        project = self.home / "Developer/diskline"
        for path in (project, self.home / ".ssh", self.home / "Library/Preferences"):
            path.mkdir(parents=True)
        normal = self.home / "Downloads/Report.txt"
        normal.parent.mkdir()
        normal.touch()
        (self.home / "shortcut").symlink_to(normal.parent)
        rejected = [
            "~/library/Preferences",
            "~/.SSH",
            "~/developer/diskline",
            "~/Library/Preferences",
            "~/.ssh",
            "~/Developer/diskline",
            "~/shortcut/Report.txt",
            "~/Downloads/report.txt",
            "~/Downloads/./Report.txt",
        ]
        with patch.object(storage, "PROJECT", project):
            plan = trash.preview(rejected)
            self.assertIsNone(plan["token"])
            self.assertTrue(all(not item["ok"] for item in plan["items"]))
            for path in (
                "~/Downloads/Report.txt",
                "/home/Downloads/Report.txt",
                str(normal),
            ):
                self.assertIsNotNone(trash.preview([path])["token"], path)
            with patch.object(os, "open", side_effect=AssertionError("live lookup")):
                self.assertTrue(trash.allowed("/home/Downloads/Report.txt"))
                self.assertFalse(trash.allowed("/home/Developer/diskline"))

    def test_trash_revalidates_parent_and_policy_at_execution(self):
        folder = self.home / "Work"
        folder.mkdir()
        item = folder / "note"
        item.touch()
        with patch.object(trash.subprocess, "run") as move:
            token = trash.preview(["~/Work"])["token"]
            with patch.object(storage, "PROJECT", folder):
                self.assertEqual(
                    trash.execute(token)["results"][0]["status"], "skipped"
                )
            token = trash.preview(["~/Work/note"])["token"]
            other = self.home / "Moved"
            folder.rename(other)
            folder.symlink_to(other)
            self.assertEqual(trash.execute(token)["results"][0]["status"], "skipped")
            move.assert_not_called()
            self.assertTrue((other / "note").exists())

    @MAC_ONLY  # the FSEvents helper; Linux watches with inotify (test_linux)
    def test_watch_retries_checkpoint_failure_and_beats_without_events(self):
        collector = monitor.Collector()
        collector.stop = Mock(wraps=threading.Event())
        collector.stop.wait.side_effect = lambda _: collector.stop.is_set()
        child = subprocess.Popen(
            ["/bin/cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        self.addCleanup(child.kill)
        selector = Mock()
        times = []

        def idle(timeout):
            times.append(timeout)
            if len(times) == 2:
                collector.stop.set()
            return []

        selector.select.side_effect = idle
        checkpoint = Mock(side_effect=[KeyError("checkpoint"), storage.db()])
        with (
            self.assertLogs(level="ERROR"),
            patch.object(monitor, "db", checkpoint),
            patch.object(monitor.subprocess, "Popen", return_value=child),
            patch.object(
                monitor.selectors,
                "DefaultSelector",
                return_value=contextlib.nullcontext(selector),
            ),
            patch.object(time, "monotonic", side_effect=lambda: 100 + 31 * len(times)),
            patch.object(time, "time", side_effect=lambda: 1000 + 31 * len(times)),
        ):
            collector.watch()
        health = storage.summary()["health"]
        self.assertEqual(checkpoint.call_count, 2)
        self.assertIn("checkpoint", health["watch_error"])
        self.assertEqual(health["thread_fsevents_last_run"], "1031")
        self.assertIsNotNone(child.returncode)

    def test_sampler_retries_startup_and_sample_errors(self):
        collector = monitor.Collector()
        collector.stop = Mock()
        collector.stop.is_set.side_effect = [False, False, False, True]
        with (
            self.assertLogs(level="ERROR"),
            patch.object(
                monitor, "db", side_effect=[IndexError("latest"), storage.db()]
            ),
            patch.object(
                collector, "sample", side_effect=[KeyError("volume"), None]
            ) as sample,
        ):
            collector.collect()
        self.assertEqual(sample.call_count, 2)
        self.assertEqual(storage.summary()["threads"]["sampler"]["state"], "active")

    def test_cleanup_recovers_before_running_rules_and_retries(self):
        stop = Mock()
        stop.is_set.side_effect = [False, False, False, True]
        with (
            self.assertLogs(level="ERROR"),
            patch.object(
                cleanup, "recover_pending", side_effect=[KeyError("audit"), None]
            ) as recover,
            patch.object(
                cleanup, "run_due", side_effect=[IndexError("rule"), None]
            ) as run,
        ):
            cleanup.scheduler(stop)
        self.assertEqual(recover.call_count, 2)
        self.assertEqual(run.call_count, 2)
        result = storage.summary()
        self.assertEqual(result["health"]["cleanup"], "active")
        self.assertEqual(result["threads"]["cleanup"]["state"], "active")

    def test_health_write_failure_does_not_end_the_loop(self):
        worker = storage.WorkerHealth("sampler")
        with (
            self.assertLogs(level="ERROR"),
            patch.object(storage, "status", side_effect=RuntimeError("busy")),
        ):
            worker.beat()
            worker.failed("collector", ValueError("sample"))
        with patch.object(time, "monotonic", return_value=worker.next_beat):
            worker.beat()
        self.assertEqual(storage.summary()["threads"]["sampler"]["state"], "active")

    def test_scan_backoff_survives_wakeups_caps_and_resets_after_success(self):
        tracker = space.Space()
        stop = threading.Event()
        attempts, elapsed = [], 0

        def run(full):
            self.assertTrue(full)
            attempts.append(elapsed)
            if len(attempts) == 6:
                stop.set()
            elif len(attempts) != 4:
                raise KeyError("scan")

        def wake(timeout):
            nonlocal elapsed
            elapsed += 1
            if elapsed > 40:
                stop.set()

        with (
            self.assertLogs(level="ERROR"),
            patch.object(space, "SCAN_RETRY_INITIAL", 4),
            patch.object(space, "SCAN_RETRY_MAX", 8),
            patch.object(time, "monotonic", side_effect=lambda: elapsed),
            patch.object(tracker.wake, "wait", side_effect=wake),
            patch.object(tracker, "check_access"),
            patch.object(tracker, "flush_activity"),
            patch.object(tracker, "due", return_value="full"),
            patch.object(tracker, "run", side_effect=run),
        ):
            tracker.loop(stop)
        self.assertEqual(attempts, [0, 4, 12, 20, 21, 25])
        self.assertEqual(storage.summary()["threads"]["scan"]["state"], "active")

    def test_failed_incremental_scan_retains_pending_and_arriving_requests(self):
        tracker = space.Space()
        tracker.dirs = {"/home/A", "/home/B"}
        tracker.request(["/home/A"])

        def fail(*args, **kwargs):
            tracker.request(["/home/B"], deep=False)
            raise TypeError("scan output")

        with (
            patch.object(space, "scan", side_effect=fail),
            self.assertRaises(TypeError),
        ):
            tracker.run(False)
        self.assertEqual(tracker.dirty, {"/home/A": True, "/home/B": False})
        self.assertTrue(tracker.urgent)

    def test_quiet_scan_reports_heartbeat_until_the_probe_deadline(self):
        probe = self.root / "quiet-probe"
        probe.write_text("#!/bin/sh\nexec /bin/sleep 60\n")
        probe.chmod(0o700)
        observed = []
        with (
            patch.object(space, "probe_path", return_value=probe),
            patch.object(space, "PROBE_HEARTBEAT", 0.05),
            self.assertRaises(RuntimeError),
        ):
            space.run_probe(b"", 0.5, observed.append)
        self.assertTrue(observed)
        self.assertEqual(set(observed), {0})

    @MAC_ONLY  # Full Disk Access
    def test_full_disk_access_timeout_reaps_its_process_group(self):
        probe = self.root / "probe"
        pidfile = self.root / "child.pid"
        probe.write_text(
            '#!/bin/sh\n/bin/sleep 60 &\necho "$!" > "$DISKLINE_TEST_PIDFILE"\nwait\n'
        )
        probe.chmod(0o700)
        with (
            patch.object(space, "probe_path", return_value=probe),
            # Long enough for the shell to start its child and write the
            # pidfile on a loaded machine; the test is about what happens after.
            patch.object(space, "FDA_TIMEOUT", 2.0),
            patch.dict(os.environ, DISKLINE_TEST_PIDFILE=str(pidfile)),
        ):
            self.assertIsNone(space.full_disk_access())
        self.assertTrue(pidfile.exists(), "the fake probe never started its child")
        pid = int(pidfile.read_text())
        deadline = time.monotonic() + 3
        try:
            while time.monotonic() < deadline:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return
                time.sleep(0.02)
            self.fail("FDA helper's child survived its timeout")
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)

    def test_http_inactivity_timeout_is_applied_to_the_socket(self):
        self.assertEqual(dashboard.Handler.timeout, 30)
        client, request = socket.socketpair()
        with client, request, patch.object(dashboard.Handler, "timeout", 0.1):
            client.sendall(b"GET /api/status HTTP/1.0\r\n")
            handler = threading.Thread(
                target=dashboard.Handler, args=(request, "", None)
            )
            handler.start()
            try:
                handler.join(timeout=2)
                self.assertFalse(handler.is_alive())
                self.assertEqual(request.gettimeout(), 0.1)
            finally:
                client.shutdown(socket.SHUT_WR)
                handler.join(timeout=2)

    def test_http_and_mcp_name_stale_active_and_unknown_workers(self):
        now = int(time.time())
        for name in ("sampler", "scan", storage.EVENTS):
            storage.status(f"thread_{name}_last_run", now)
        storage.status("thread_cleanup_last_run", now - 3600)
        with dashboard.Server(0) as server:
            host, port = server.server_address
            self.assertEqual(host, "127.0.0.1")
            with contextlib.closing(
                http.client.HTTPConnection(host, port, timeout=2)
            ) as client:
                client.request("GET", "/api/status")
                server.handle_request()
                response = client.getresponse()
                self.assertEqual(response.status, 200)
                threads = json.load(response)["summary"]["threads"]
        self.assertEqual(threads, disk_status()["threads"])
        self.assertNotIn("tunnel", threads)
        self.assertEqual(threads["cleanup"], {"last_run": now - 3600, "state": "stale"})
        for name in ("sampler", "scan", storage.EVENTS):
            self.assertEqual(threads[name], {"last_run": now, "state": "active"})
