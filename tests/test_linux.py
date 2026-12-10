import contextlib
import errno
import fcntl
import http.client
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import quote

import remote
import storage

LINUX = sys.platform == "linux"
if LINUX:
    import agent
    import alerts
    import cleanup
    import dashboard
    import explain
    import folders
    import ledger
    import linux
    import monitor
    import space
    import trash

MiB = 2**20


class UnixHTTP(http.client.HTTPConnection):
    """HTTP over the dashboard's Unix socket, as the ssh forward delivers it."""

    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self.unix_path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(self.unix_path)


def http_status(sock, method, path, headers, body=None):
    client = UnixHTTP(sock)
    try:
        client.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for key, value in headers.items():
            client.putheader(key, value)
        if body is not None:
            client.putheader("Content-Length", str(len(body)))
        client.endheaders(body)
        response = client.getresponse()
        return response.status, response.read()
    finally:
        client.close()


@unittest.skipUnless(LINUX, "Linux only")
class LinuxTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.tmp = Path(
            self.stack.enter_context(tempfile.TemporaryDirectory())
        ).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.state = self.tmp / "state"
        for module, key, value in (
            (storage, "HOME", self.home),
            (storage, "STATE", self.state),
            (cleanup, "HOME", self.home),
            (cleanup, "STATE", self.state),
            (space, "DATA", str(self.tmp)),
        ):
            self.stack.enter_context(patch.object(module, key, value))
        env = {k: v for k, v in os.environ.items() if k != "XDG_DATA_HOME"}
        self.stack.enter_context(patch.dict(os.environ, env, clear=True))
        storage.initialize()

    def write(self, rel, size):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(size))
        return path

    def probe(self, root):
        rows = space.run_probe(space.control([root], [], [], []), 30, lambda _: None)
        return {row[1]: row for row in rows}

    def trash_item(self, path):
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            st = os.lstat(path)
            identity = (st.st_dev, st.st_ino)
            return linux.move_to_trash(
                parent, path.name, str(path), identity, self.home
            )
        finally:
            os.close(parent)

    def holder(self, path):
        """Another process of this user holding `path` open until the test ends."""
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import sys,time; f=open(sys.argv[1]); time.sleep(60)",
                path,
            ]
        )
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError):
                fds = os.listdir(f"/proc/{child.pid}/fd")
                if any(
                    os.readlink(f"/proc/{child.pid}/fd/{fd}") == str(path) for fd in fds
                ):
                    return child
            time.sleep(0.05)
        self.fail("the helper did not open the file")

    # ---- scanner ---------------------------------------------------------------
    def test_probe_sizes_links_symlinks_and_denied_folders(self):
        big = self.write("a.bin", 3 * MiB)
        shared = self.write("sub/b.bin", 300 * 1024)
        os.link(shared, self.home / "sub/c.bin")
        (self.home / "link.bin").symlink_to(big)
        (self.home / "ldir").symlink_to(self.home / "sub", target_is_directory=True)
        self.write("locked/inside.bin", MiB)
        (self.home / "locked").chmod(0)
        self.addCleanup((self.home / "locked").chmod, 0o755)
        with patch.object(space, "MIN_BYTES", 1):
            rows = self.probe("/home")
        blocks = lambda p: p.stat().st_blocks * 512
        share = blocks(shared) // 2
        self.assertEqual(rows["/home/a.bin"][:3], ("f", "/home/a.bin", blocks(big)))
        self.assertEqual(rows["/home/sub/b.bin"][2], share)
        self.assertEqual(rows["/home/sub/c.bin"][2], share)
        self.assertEqual(rows["/home/sub"][2:5], (2 * share, 2, 1))
        # No clones: attributed is bytes; the linked file frees only with sub.
        self.assertEqual(rows["/home/sub"][7:9], (2 * share, blocks(shared)))
        self.assertEqual(rows["/home/sub/b.bin"][7:9], (share, 0))
        self.assertNotIn("/home/link.bin", rows)
        self.assertNotIn("/home/ldir", rows)
        self.assertNotIn("/home/locked/inside.bin", rows)
        if os.geteuid():
            self.assertEqual(rows["/home/locked"][0], "x")
            self.assertEqual(rows["/home/locked"][5], 1)  # unreadable
        root = rows["/home"]
        self.assertEqual(root[0], "d")
        self.assertEqual(root[2], blocks(big) + 2 * share)
        self.assertEqual(root[3], 3)  # files: a.bin, b.bin, c.bin
        self.assertEqual(root[6], int(self.home.stat().st_mtime))
        self.assertEqual(root[7:9], (root[2], blocks(big) + blocks(shared)))

    def test_hard_links_in_an_undecodable_folder_are_not_carried(self):
        f = self.write("R/a/f.bin", MiB)
        bad = os.fsencode(self.home / "R") + b"/caf\xe9"  # not UTF-8
        os.mkdir(bad)
        os.link(f, bad + b"/g.bin")
        with (
            patch.object(space, "MIN_BYTES", 1),
            patch.object(space, "DROP_BYTES", 1),
        ):
            space.scan(True, {})
        with storage.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM share").fetchone()[0], 0)
            node = conn.execute(
                "SELECT bytes,exclusive_bytes FROM node WHERE path='/home/R'"
            ).fetchone()
        blocks = f.stat().st_blocks * 512
        self.assertEqual(tuple(node), (blocks, blocks))

    def test_undecodable_names_do_not_break_scans(self):
        folder = self.home / "pics"
        folder.mkdir()
        with open(os.fsencode(folder) + b"/caf\xe9", "wb") as handle:  # not UTF-8
            handle.write(os.urandom(17 * MiB))
        self.write("pics/ok.bin", 17 * MiB)
        self.assertEqual(space.scan(True, {})["kind"], "full")
        pics = space.folder("~/pics")
        self.assertEqual([k["path"] for k in pics["children"]], ["/home/pics/ok.bin"])
        self.assertGreaterEqual(pics["node"]["bytes"], 34 * MiB)  # still counted

    def test_bind_mounted_folder_is_counted_once(self):
        real = self.write("m-real/data.bin", 2 * MiB).parent
        views = [self.home / "a-view", self.home / "z-view"]  # walked before and after
        for view in views:
            view.mkdir()
        bind = (
            'mount --bind "$1" "$2" && mount --bind "$1" "$3" && shift 3 && exec "$@"'
        )
        command = ["unshare", "-Urm", "sh", "-c", bind, "sh", real, *views]
        try:
            check = subprocess.run(
                [*command, "true"], capture_output=True, timeout=30, check=False
            )
        except FileNotFoundError:
            check = None
        if not check or check.returncode:
            self.skipTest("needs unprivileged mount namespaces")
        done = subprocess.run(
            [*command, str(space.probe_path()), "scan", "1"],
            input=space.control(["/home"], [], [], []),
            capture_output=True,
            timeout=60,
            check=True,
        )
        rows = {}
        for record in done.stdout.split(b"\0"):
            if record:
                fields = record.split(b"\t", 8)
                rows[os.fsdecode(fields[8])] = fields
        self.assertIn(str(real), rows)
        for view in views:
            self.assertNotIn(str(view), rows)  # the other views of it are not walked
        self.assertEqual(rows[str(self.home)][1], rows[str(real)][1])

    def test_volume_paths_when_the_volume_is_root(self):
        with patch.object(space, "DATA", "/"):
            self.assertEqual(space.to_disk("/"), "/")
            self.assertEqual(space.to_disk("/usr/lib"), "/usr/lib")
            self.assertEqual(space.from_disk("/usr/"), "/usr")
            self.assertEqual(space.from_disk("/"), "/")

    def test_size_counts_hard_links_once_and_refuses_symlinks(self):
        item = self.home / "item"
        alone = self.write("item/alone.bin", MiB)
        pair = self.write("item/pair.bin", MiB)
        os.link(pair, self.home / "item/pair2.bin")
        out = self.write("item/out.bin", MiB)
        os.link(out, self.home / "elsewhere.bin")
        blocks = lambda p: p.stat().st_blocks * 512
        budget = explain.Budget(10)
        found = explain.size(space.from_disk(str(item)), [], budget)
        self.assertTrue(found["checked"], found)
        total = blocks(alone) + blocks(pair) + blocks(out)
        self.assertEqual(found["allocated"], total)
        self.assertEqual(found["linked"], blocks(out))
        self.assertEqual(found["frees"], total - blocks(out))
        self.assertEqual(found["basis"], "allocated")
        self.assertEqual((found["snapshots"], found["cloned"]), (0, 0))
        both = explain.size(
            [space.from_disk(str(item)), "/home/elsewhere.bin"], [], budget
        )
        self.assertEqual(both["frees"], total)  # the outside link is selected too
        (self.home / "via").symlink_to(item, target_is_directory=True)
        refused = explain.size("/home/via/alone.bin", [], budget)
        self.assertEqual(refused, {"checked": False, "reason": explain.SYMLINK})
        with self.assertRaises(ValueError):
            explain.explain_path("~/via")
        with patch.object(explain, "SIZE_ENTRIES", 2):
            capped = explain.size(space.from_disk(str(item)), [], budget)
        self.assertEqual(capped["partial"], "entries")

    # ---- incremental changes ---------------------------------------------------
    def test_inotify_marks_recorded_folders_dirty_and_caps_watches(self):
        self.write("proj/data.bin", 2 * MiB)
        self.write("proj/deep/more.bin", 2 * MiB)
        with (
            patch.object(space, "MIN_BYTES", MiB),
            patch.object(space, "DROP_BYTES", 1),
        ):
            space.scan(True, {})
        collector = monitor.Collector()
        tracker = collector.space
        self.assertIn("/home/proj/deep", tracker.dirs)
        self.assertEqual(tracker.watch_targets()[0], str(self.tmp))  # shallowest first
        health = storage.WorkerHealth(storage.EVENTS)
        thread = threading.Thread(
            target=collector.watch_inotify, args=(health,), daemon=True
        )
        with patch.object(monitor, "FLUSH_EVERY", 0.1):
            thread.start()
            try:
                time.sleep(0.5)  # initial watch sync
                self.write("proj/deep/new.log", 10)
                deadline = time.monotonic() + 8
                while (
                    time.monotonic() < deadline
                    and "/home/proj/deep" not in tracker.dirty
                ):
                    time.sleep(0.1)
                self.assertEqual(tracker.dirty.get("/home/proj/deep"), False)
                self.assertNotIn("/home/proj", tracker.dirty)
                self.assertFalse(tracker.gap)
                # Over the cap: some folders stay unwatched, which reads as dropped events.
                with patch.object(linux, "watch_cap", return_value=1):
                    tracker.reload()
                    deadline = time.monotonic() + 8
                    while time.monotonic() < deadline and not tracker.gap:
                        time.sleep(0.1)
                self.assertTrue(tracker.gap)
                self.assertEqual(storage.summary()["health"]["watch"], "capped")
            finally:
                collector.stop.set()
                thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(storage.THREAD_STALE_AFTER["inotify"], 120)

    def test_watcher_restart_after_a_failure_marks_a_gap(self):
        self.write("f.bin", MiB)
        space.scan(True, {})
        collector = monitor.Collector()
        collector.watch_runs = 1  # as after a run that ended in an exception
        thread = threading.Thread(
            target=collector.watch_inotify,
            args=(storage.WorkerHealth(storage.EVENTS),),
            daemon=True,
        )
        with patch.object(monitor, "FLUSH_EVERY", 0.1):
            thread.start()
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline and not collector.space.gap:
                time.sleep(0.1)
            collector.stop.set()
            thread.join(timeout=5)
        self.assertTrue(collector.space.gap)

    def test_restart_rescans_only_after_an_hour(self):
        self.write("f.bin", MiB)
        space.scan(True, {})
        tracker = space.Space()
        now = time.time()
        self.assertIsNone(tracker.due(now + 600))
        self.assertFalse(tracker.restarted)
        tracker = space.Space()
        self.assertEqual(tracker.due(now + space.RESTART_FULL_AFTER), "full")
        with patch.object(space, "MIN_BYTES", 1):
            self.assertEqual(tracker.run(True)["reason"], "restart")
        self.assertEqual(space.FULL_EVERY, 6 * 3600)
        self.assertEqual(space.FULL_TIMEOUT, 2 * 3600)
        self.assertEqual(space.protected_state(), [])
        self.assertIsNone(space.full_disk_access())
        with self.assertRaises(ValueError):
            space.open_fda_settings()

    def test_home_link_paths_normalize_to_the_real_home(self):
        with patch.object(storage, "HOME_LINK", "/home/alias"):
            self.assertEqual(space.normalize("/home/alias/x"), "/home/x")
            self.assertEqual(space.normalize("/home/alias"), "/home")
            self.assertEqual(space.normalize("/home/aliased"), "/home/aliased")
            self.assertEqual(space.shown_home(str(self.home / "x")), "/home/alias/x")
            item = self.write("Work/x.txt", 10)
            plan = trash.preview(["/home/alias/Work/x.txt"])
            self.assertTrue(plan["items"][0]["ok"], plan)
            self.assertEqual(plan["items"][0]["path"], space.from_disk(str(item)))

    # ---- trash -----------------------------------------------------------------
    def test_trash_spec_info_collision_and_keep_list(self):
        bin_ = self.home / ".local/share/Trash"
        for rel in (".ssh", ".config", ".kube", ".docker", "Downloads"):
            (self.home / rel).mkdir(parents=True, exist_ok=True)
            self.assertFalse(trash.allowed(space.normalize("~/" + rel)), rel)
        self.assertFalse(trash.allowed(space.normalize("~/.local/share")))
        self.assertFalse(trash.allowed(space.normalize("~/.local/share/Trash/files/x")))
        self.assertTrue(trash.allowed(space.normalize("~/Downloads/x")))
        self.assertTrue(trash.allowed(space.normalize("~/.cache")))
        for round_ in (1, 2):
            item = self.write("Work/a b%.txt", 100)
            plan = trash.preview(["~/Work/a b%.txt"])
            self.assertTrue(plan["items"][0]["ok"], plan)
            tracker = space.Space()
            result = trash.execute(plan["token"], tracker)
            self.assertEqual(result["results"][0]["status"], "trashed", result)
            self.assertFalse(item.exists())
            name = "a b%.txt" if round_ == 1 else "a b%.2.txt"
            self.assertTrue((bin_ / "files" / name).is_file())
            info = (bin_ / "info" / (name + ".trashinfo")).read_text()
            lines = info.splitlines()
            self.assertEqual(lines[0], "[Trash Info]")
            self.assertEqual(lines[1], "Path=" + quote(str(item)))
            self.assertIn("%20", lines[1])
            self.assertIn("%25", lines[1])
            self.assertRegex(lines[2], r"^DeletionDate=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$")
            self.assertTrue(tracker.urgent)
        self.assertEqual(oct((bin_ / "info").stat().st_mode & 0o777), "0o700")
        # Items inside Diskline's own folders do not move either.
        with patch.object(storage, "PROJECT", self.home / "Developer/diskline"):
            self.assertFalse(trash.allowed("/home/Developer/diskline/web/app.js"))
            self.assertFalse(trash.allowed("/home/Developer"))
            self.assertTrue(trash.allowed("/home/Developer/other"))

    def test_trash_refuses_symlinks_and_other_file_systems(self):
        target = self.write("real.txt", 10)
        (self.home / "alias.txt").symlink_to(target)
        plan = trash.preview(["~/alias.txt"])
        self.assertFalse(plan["items"][0]["ok"])
        self.assertIsNone(plan["token"])
        shm = Path("/dev/shm")
        if not shm.is_dir() or shm.stat().st_dev == self.home.stat().st_dev:
            self.skipTest("needs a second file system")
        elsewhere = Path(tempfile.mkdtemp(dir=shm))
        self.addCleanup(subprocess.run, ["rm", "-rf", str(elsewhere)], check=False)
        item = elsewhere / "x.bin"
        item.write_bytes(b"x")
        with self.assertRaises(ValueError):
            self.trash_item(item)
        self.assertTrue(item.exists())
        self.assertEqual(list((self.home / ".local/share/Trash/info").iterdir()), [])

    def test_trash_cleans_up_failures_and_skips_orphans(self):
        local = self.write("y.bin", 10)
        with (
            patch.object(
                linux, "rename_noreplace", side_effect=OSError(errno.EIO, "io")
            ),
            self.assertRaises(OSError),
        ):
            self.trash_item(local)
        self.assertTrue(local.exists())
        self.assertEqual(list((self.home / ".local/share/Trash/info").iterdir()), [])
        # An orphan in files/ without info is skipped, not overwritten.
        (self.home / ".local/share/Trash/files/y.bin").write_text("orphan")
        moved = self.trash_item(local)
        self.assertEqual(moved.name, "y.2.bin")
        self.assertEqual(
            (self.home / ".local/share/Trash/files/y.bin").read_text(), "orphan"
        )

    def test_trash_moves_back_an_item_replaced_after_the_check(self):
        item = self.write("Work/report.txt", 10)
        plan = trash.preview(["~/Work/report.txt"])
        original = linux.rename_noreplace
        swapped = []

        def swap_then_rename(source_fd, source, target_fd, target):
            if not swapped:  # another file takes the name after the check
                swapped.append(1)
                item.rename(item.with_name("moved-away.txt"))
                item.write_text("replacement")
            return original(source_fd, source, target_fd, target)

        with patch.object(linux, "rename_noreplace", side_effect=swap_then_rename):
            result = trash.execute(plan["token"])
        self.assertEqual(result["results"][0]["status"], "skipped", result)
        self.assertEqual(item.read_text(), "replacement")  # put back
        self.assertEqual(item.with_name("moved-away.txt").stat().st_size, 10)
        bin_ = self.home / ".local/share/Trash"
        self.assertEqual(list((bin_ / "files").iterdir()), [])
        self.assertEqual(list((bin_ / "info").iterdir()), [])

    # ---- renameat2 and cleanup -------------------------------------------------
    def test_rename_noreplace(self):
        a, b = self.write("a", 1), self.write("b", 2)
        with self.assertRaises(FileExistsError):
            linux.rename_noreplace(linux.AT_FDCWD, a, linux.AT_FDCWD, b)
        self.assertEqual((a.stat().st_size, b.stat().st_size), (1, 2))
        fd = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY)
        try:
            cleanup.rename_exclusive(fd, "a", fd, "c")
            with self.assertRaises(FileExistsError):
                cleanup.rename_exclusive(fd, "c", fd, "b")
        finally:
            os.close(fd)
        self.assertFalse(a.exists())
        self.assertEqual((self.home / "c").stat().st_size, 1)

    def test_cleanup_offers_linux_scopes_with_linux_paths(self):
        self.assertEqual(set(cleanup.SCOPES), set(cleanup.LINUX_SCOPES))
        for gone in storage.MAC_SCOPES:
            self.assertNotIn(gone, cleanup.SCOPES)
        self.assertEqual(cleanup.SCOPES["pip_wheels"]["roots"], (".cache/pip/wheels",))
        self.assertEqual(cleanup.SCOPES["uv_cache"]["targets"], (".cache/uv",))
        self.assertIn("/var/lib/docker", cleanup.SCOPES["docker_unused"]["targets"])
        self.assertEqual(cleanup.SCOPES["docker_unused"]["needs"], "docker")
        listed = {s["id"] for s in cleanup.scope_list()}
        self.assertEqual(listed, set(cleanup.LINUX_SCOPES) | {"custom"})
        seeded = {r["scope"] for r in cleanup.rules()}
        self.assertFalse(seeded & storage.MAC_SCOPES)
        self.assertIn("uv_cache", seeded)
        targets = {t["scope"] for t in cleanup.targets()}
        self.assertEqual(targets, set(cleanup.LINUX_SCOPES))
        prefix = cleanup.background()
        self.assertEqual(prefix[:3], ["/usr/bin/nice", "-n", "19"])
        if os.access("/usr/bin/ionice", os.X_OK):
            self.assertEqual(prefix[3:], ["/usr/bin/ionice", "-c3"])
        # A rule left over for a scope this platform lacks never runs.
        with storage.db() as conn:
            conn.execute(
                "INSERT INTO rule(id,name,scope,days,cap_mib,below_gib,enabled) VALUES('x','x','xcode_derived_data',1,1,0,1)"
            )
        with patch("monitor.volume", return_value=(100, 50, 50)):
            cleanup.run_due()
        self.assertEqual(cleanup.get_rule("x")["last_run"], 0)

    def test_custom_roots_on_linux(self):
        for root in (
            "~/.ssh/cache",
            "~/Documents/cache",
            "~/Videos/cache",
            "~/.local/share/Trash/files/cache",
            "~/.local/share/keyrings/cache",
            "~/cache",
            "~/.config/gh/cache",
        ):
            with self.assertRaises(ValueError, msg=root):
                cleanup.custom_root(root)
        self.assertEqual(cleanup.custom_root("~/.cache/tool"), ".cache/tool")
        self.assertEqual(cleanup.custom_root("~/Library/Caches"), "Library/Caches")
        self.assertEqual(
            cleanup.custom_root(str(self.home / "work/build")), "work/build"
        )
        with patch.object(cleanup, "HOME_LINK", "/home/alias"):
            self.assertEqual(cleanup.custom_root("/home/alias/.cache/x"), ".cache/x")

    def test_command_lines_resolves_home_link_through_proc(self):
        text = linux.command_lines("/home/alias", str(self.home))
        self.assertIn(os.readlink("/proc/self/exe"), text)
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import time; time.sleep(30)",
                "/home/alias/.local/tools/t/1.0/marker",
            ]
        )
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        text = linux.command_lines("/home/alias", str(self.home))
        self.assertIn(f"{self.home}/.local/tools/t/1.0/marker", text)
        self.assertIn("/home/alias/.local/tools/t/1.0/marker", text)
        with patch.object(linux.os, "listdir", side_effect=PermissionError(13, "x")):
            self.assertIsNone(linux.command_lines("/home/alias", str(self.home)))

    # ---- open files ------------------------------------------------------------
    def test_open_files_come_from_proc_without_lsof(self):
        folder = self.home / "busy"
        held = self.write("busy/data.bin", 10)
        child = self.holder(held)
        with patch.object(linux, "lsof", return_value=None):
            found = linux.open_paths()
            self.assertIn(str(held), found[child.pid]["names"])
            self.assertEqual(found[child.pid]["ppid"], os.getpid())
            # The helper is our own child, which the folders check leaves out
            # too; counted as another process, it keeps the folder.
            self.assertNotIn(folders.normal(str(folder)), folders.open_files())
            with patch.object(folders, "ours", return_value=set()):
                self.assertIn(folders.normal(str(folder)), folders.open_files())
            paths = [space.from_disk(str(folder)), space.from_disk(str(held))]
            result = explain.open_files(paths, explain.Budget(5))
            for path in paths:
                self.assertTrue(result[path]["checked"])
                # The helper is our own child, which the explanation leaves out.
                self.assertEqual(result[path]["processes"], [])
            with patch.object(explain, "held_by", wraps=explain.held_by) as spy:
                explain.open_files(paths, explain.Budget(5))
            procs = spy.call_args[0][0]
            self.assertIn(space.from_disk(str(held)), procs[child.pid]["names"])
            # Zombies and processes that cannot be inspected are skipped.
            real_stat = linux.proc_stat
            with patch.object(
                linux,
                "proc_stat",
                side_effect=lambda pid: [b"Z"] if pid == child.pid else real_stat(pid),
            ):
                self.assertNotIn(child.pid, linux.open_paths())
            real_listdir = os.listdir
            denied = f"/proc/{child.pid}/fd"

            def listdir(path):
                if path == denied:
                    raise PermissionError(13, "denied")
                return real_listdir(path)

            with patch.object(linux.os, "listdir", side_effect=listdir):
                found = linux.open_paths()
            self.assertNotIn(child.pid, found)
            self.assertIn(os.getpid(), found)
            # /proc that cannot be read fails closed.
            with patch.object(
                linux.os, "listdir", side_effect=PermissionError(13, "x")
            ):
                self.assertIsNone(linux.open_paths())
                self.assertIsNone(folders.open_files())
                unknown = explain.open_files(paths, explain.Budget(5))
            self.assertFalse(unknown[paths[0]]["checked"])
            self.assertIn("could not be read", unknown[paths[0]]["reason"])

    def test_deleted_files_still_open_and_ledger_parts(self):
        path = self.home / "held.bin"
        with path.open("wb") as handle:
            handle.write(os.urandom(2 * MiB))
            handle.flush()
            os.fsync(handle.fileno())
            size = os.fstat(handle.fileno()).st_blocks * 512
            device = os.fstat(handle.fileno()).st_dev
            path.unlink()
            files = linux.deleted_open(device)
            mine = [f for f in files if f["path"] == str(path)]
            self.assertEqual(len(mine), 1, files)
            self.assertEqual((mine[0]["bytes"], mine[0]["pid"]), (size, os.getpid()))
            self.assertEqual(linux.deleted_open(device + 1), [])
            with patch.object(space, "DATA", str(self.home)):
                hidden = ledger.get(refresh=True)
        self.assertFalse(
            [f for f in linux.deleted_open(device) if f["path"] == str(path)]
        )
        keys = [p["key"] for p in hidden["parts"]]
        self.assertEqual(keys, ["unreadable", "mounts", "open_deleted", "unexplained"])
        opened = hidden["parts"][2]
        self.assertGreaterEqual(opened["count"], 1)
        self.assertIsNone(hidden["purgeable"])
        self.assertIsNone(hidden["container"])
        self.assertEqual(hidden["errors"], {})
        self.assertIsNone(hidden["parts"][0]["fda"])
        self.assertEqual(hidden["parts"][1]["certainty"], "measured")
        self.assertIn("/proc/self/mountinfo", hidden["parts"][1]["basis"])
        self.assertIn("from /proc", opened["basis"])

    def test_mountinfo_parsing_and_shared_mounts(self):
        raw = (
            b"22 1 259:1 / / rw,noatime shared:1 - ext4 /dev/nvme0n1p1 rw\n"
            b"40 22 259:1 /srv/data /mnt/with\\040space rw - ext4 /dev/nvme0n1p1 rw\n"
            b"41 22 0:5 / /proc rw - proc proc rw\n"
        )
        found = linux.mounts(raw)
        self.assertEqual(found[1]["point"], "/mnt/with space")
        self.assertEqual(found[1]["root"], "/srv/data")
        self.assertEqual(found[0]["device"], (259, 1))
        self.assertEqual(linux.device_name("/", raw), "nvme0n1p1")
        st = SimpleNamespace(st_dev=os.makedev(259, 1))
        with patch.object(linux.os, "stat", return_value=st):
            shared = linux.shared_mounts("/", raw)
        self.assertEqual([m["point"] for m in shared], ["/mnt/with space"])

    # ---- dashboard, alerts and agents ------------------------------------------
    def test_dashboard_is_a_0600_socket_that_accepts_only_the_forward_port(self):
        sock = self.state / "app.sock"
        sock.touch()  # a stale file that is not a socket stays and blocks the bind
        with self.assertRaises(OSError):
            dashboard.SocketServer(sock, 47812)
        sock.unlink()
        with dashboard.SocketServer(sock, 47812) as server:
            self.assertEqual(sock.stat().st_mode & 0o777, 0o600)
            self.assertEqual(server.socket.family, socket.AF_UNIX)  # no TCP at all
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                get = lambda host: http_status(
                    sock, "GET", "/api/status", {"Host": host}
                )[0]
                for host in ("127.0.0.1:47812", "localhost:47812"):
                    self.assertEqual(get(host), 200, host)
                for host in ("127.0.0.1:47811", "evil.example:47812", "127.0.0.1", ""):
                    self.assertEqual(get(host), 421, host)
                pause = json.dumps({"rule_id": "npm-logs", "version": 1}).encode()
                post = lambda origin: http_status(
                    sock,
                    "POST",
                    "/api/rule/pause",
                    {
                        "Host": "127.0.0.1:47812",
                        "Origin": origin,
                        "Content-Type": "application/json",
                    },
                    pause,
                )[0]
                self.assertEqual(post("http://evil.example"), 403)
                self.assertEqual(post("http://127.0.0.1:47811"), 403)
                self.assertEqual(post("http://127.0.0.1:47812"), 200)
                code, body = http_status(
                    sock, "GET", "/api/mcp", {"Host": "localhost:47812"}
                )
                self.assertEqual(code, 200)
                config = json.loads(body)["mcpServers"]["diskline"]
                self.assertEqual(config["command"], "ssh")
                self.assertEqual(
                    config["args"][1:], [str(storage.PROJECT / "diskline"), "mcp"]
                )
                fda = http_status(
                    sock,
                    "POST",
                    "/api/fda/open",
                    {
                        "Host": "127.0.0.1:47812",
                        "Origin": "http://127.0.0.1:47812",
                        "Content-Type": "application/json",
                    },
                    b"{}",
                )
                self.assertEqual(fda[0], 400)
            finally:
                server.shutdown()
                thread.join()
        self.assertFalse(sock.exists())

    def test_access_and_socket_path_command(self):
        access = linux.access(self.state, Path("/opt/disk line"), 47900)
        self.assertEqual(access["socket"], str(self.state / "app.sock"))
        self.assertEqual(access["url"], "http://127.0.0.1:47900/")
        self.assertRegex(
            access["forward"], r"^ssh -N -L 127\.0\.0\.1:47900:\S+/state/app\.sock \S+$"
        )
        server = access["mcp"]["mcpServers"]["diskline"]
        self.assertEqual(server["args"][1:], ["/opt/disk line/diskline", "mcp"])
        self.assertTrue(
            access["remote"].endswith(" --diskline '/opt/disk line/diskline'")
        )
        here = linux.access(self.state, self.home / "diskline", 1, home=str(self.home))
        self.assertNotIn("--diskline", here["remote"])
        tools = linux.access(self.state, self.home / "x/dl", 1, home=str(self.home))
        self.assertTrue(tools["remote"].endswith(" --diskline x/dl/diskline"))
        linked = linux.access(
            self.state, self.home / "diskline", 47812, "/home/alias", str(self.home)
        )
        self.assertEqual(linked["socket"], str(self.state / "app.sock"))
        self.assertEqual(
            linked["mcp"]["mcpServers"]["diskline"]["args"][1],
            "/home/alias/diskline/diskline",
        )
        (self.state / "services.json").write_text(json.dumps({"forward_port": 47999}))
        self.assertEqual(linux.forward_port(self.state), 47999)
        done = subprocess.run(
            [sys.executable, str(storage.PROJECT / "main.py"), "socket-path"],
            capture_output=True,
            text=True,
            env=os.environ | {"DISKLINE_STATE": str(self.state)},
            timeout=60,
            check=True,
        )
        sock, port = done.stdout.splitlines()
        # Shown through $HOME when it links to the real home folder.
        self.assertEqual(Path(sock).resolve(), self.state / "app.sock")
        self.assertEqual(port, "47999")
        self.assertEqual(remote.parse_answer(done.stdout), (sock, 47999))

    def test_alerts_are_recorded_not_sent(self):
        with patch.object(alerts.subprocess, "run", side_effect=AssertionError):
            self.assertFalse(alerts.send("Only 1 GiB free"))
        self.assertEqual(alerts.shown("/"), "home file system")

    def test_mcp_tools_on_linux(self):
        import asyncio

        tools = {t.name: t for t in asyncio.run(agent.mcp.list_tools())}
        self.assertNotIn("full_disk_access", tools)
        self.assertNotIn("set_protected_access", tools)
        self.assertIn("On Linux", tools["hidden_space"].description)
        self.assertIn("freedesktop.org", tools["move_to_trash"].description)
        tracker = space.Space()
        self.assertTrue(agent.request_scan()["requested"])
        tracker.take_requests()
        self.assertEqual(tracker.full_requested, "agent")
        status = agent.disk_status()
        self.assertEqual(status["protected"], [])
        self.assertEqual(status["scan"]["platform"], "linux")
        self.assertIn("inotify", status["threads"])

    # ---- services --------------------------------------------------------------
    def test_crontab_edit_keeps_other_lines(self):
        others = [
            b"MAILTO=me",
            b"# keep this comment",
            b"0 * * * * /usr/bin/job --flag\r\x0c",
            b"",
            b"5 * * * * echo caf\xe9",  # not UTF-8
            b"0 1 * * * /usr/bin/backup # diskline",  # someone else's line
            b"30 2 * * * /usr/bin/other",
        ]
        ours = [
            b"*/5 * * * * DISKLINE_STATE=/old /old/diskline ensure # diskline",
            b"@reboot DISKLINE_STATE=/old /old/diskline ensure >>/old/ensure.log 2>&1 # diskline",
        ]
        existing = b"\n".join(others[:-1] + ours + others[-1:]) + b"\n"
        kept = b"\n".join(others)
        lines = linux.cron_lines(Path("/opt/disk%line"), Path("/s t/state"))
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith(b"@reboot "))
        self.assertTrue(lines[1].startswith(b"*/5 * * * * "))
        for line in lines:
            self.assertTrue(line.endswith(b" # diskline"))
            self.assertIn(b"/opt/disk\\%line/diskline ensure", line)
            self.assertIn(b"DISKLINE_STATE='/s t/state'", line)
        edited = linux.crontab_edit(existing, lines)
        self.assertEqual(edited, kept + b"\n" + b"\n".join(lines) + b"\n")
        self.assertEqual(linux.crontab_edit(edited, lines), edited)
        removed = linux.crontab_edit(edited, [])
        self.assertEqual(removed, kept + b"\n")
        self.assertEqual(linux.crontab_edit(kept, []), kept + b"\n")
        self.assertEqual(linux.crontab_edit(b"", []), b"")
        self.assertEqual(linux.crontab_edit(b"\n", []), b"\n")
        self.assertEqual(linux.crontab_edit(b"", lines), b"\n".join(lines) + b"\n")

    def test_crontab_not_allowed_and_systemd_needs_linger(self):
        denied = subprocess.CompletedProcess(
            ["crontab", "-l"],
            1,
            b"",
            b"You (me) are not allowed to use this program (crontab)\n",
        )
        with (
            patch.object(linux.shutil, "which", return_value="/usr/bin/crontab"),
            patch.object(linux.subprocess, "run", return_value=denied) as run,
        ):
            self.assertIsNone(linux.read_crontab())
            linux.write_crontab([])  # systemd branch and stop: nothing to remove
            with self.assertRaises(SystemExit):
                linux.write_crontab(linux.cron_lines(Path("/p"), Path("/s")))
            self.assertTrue(
                all(c.args[0] == ["crontab", "-l"] for c in run.call_args_list)
            )
        for linger, expected in (("Linger=no", False), ("Linger=yes", True)):

            def fake(args, linger=linger, **kwargs):
                out = linger + "\n" if args[0] == "loginctl" else b""
                return subprocess.CompletedProcess(args, 0, out, b"")

            with patch.object(linux.subprocess, "run", side_effect=fake):
                self.assertIs(linux.systemd_user(), expected)
        failed = subprocess.CompletedProcess([], 1, b"", b"Failed to connect to bus")
        with patch.object(linux.subprocess, "run", return_value=failed):
            self.assertFalse(linux.systemd_user())
            self.assertEqual(linux.systemctl("enable", "x").returncode, 1)
            with self.assertRaises(SystemExit):
                linux.systemctl("enable", "x", check=True)
            self.assertFalse(linux.unit_active())

    def test_cron_install_starts_once_and_systemd_replaces_cron(self):
        project = self.tmp / "project"
        project.mkdir()
        services = {"manager": "cron", "forward_port": 47812, "monitor": ["m"]}
        with (
            patch.object(linux, "unit_active", return_value=False),
            patch.object(linux, "write_crontab") as crontab,
            patch.object(linux, "remove_unit"),
            patch.object(linux, "start") as start,
        ):
            linux.install(self.state, project, services)
            start.assert_called_once_with(self.state, ["m"])
            crontab.assert_called_once_with(linux.cron_lines(project, self.state))
            # ensure does nothing while the monitor holds its lock.
            with (self.state / "collector.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                out = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        "import linux,sys;print(linux.locked(sys.argv[1]))",
                        self.state / "collector.lock",
                    ],
                    capture_output=True,
                    text=True,
                    cwd=storage.PROJECT,
                    check=False,
                )
                self.assertEqual(out.stdout.strip(), "True")
                linux.ensure(self.state, project)
            self.assertEqual(start.call_count, 1)
        with (
            patch.object(linux, "unit_active", return_value=True),
            self.assertRaises(SystemExit),
        ):
            linux.install(self.state, project, services)
        # A cron-started monitor is stopped when switching to a systemd unit.
        fake = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import time; time.sleep(60)",
                project / "main.py",
                "serve",
            ]
        )
        self.addCleanup(fake.wait)
        self.addCleanup(fake.kill)
        (self.state / "monitor.pid").write_text(str(fake.pid))
        ok = subprocess.CompletedProcess([], 0, b"", b"")
        units = self.tmp / "units"
        with (
            patch.object(linux, "systemctl", return_value=ok) as systemctl,
            patch.object(linux, "write_crontab") as crontab,
            patch.object(linux, "unit_dir", return_value=units),
        ):
            linux.install(self.state, project, dict(services, manager="systemd"))
        self.assertEqual(fake.wait(timeout=10), -15)
        crontab.assert_called_once_with([])
        unit = (units / linux.UNIT).read_text()
        self.assertIn("ExecStart=m\n", unit)
        self.assertIn(f"Environment=DISKLINE_STATE={self.state}\n", unit)
        checked = [c.args[0] for c in systemctl.call_args_list if c.kwargs.get("check")]
        self.assertEqual(checked, ["daemon-reload", "enable", "restart"])

    def test_unit_text_and_process_identity(self):
        unit = linux.unit_text(["/a b/diskline", "serve", "50%"], Path("/s"))
        self.assertIn('ExecStart="/a b/diskline" serve 50%%\n', unit)
        self.assertIn("Restart=always", unit)
        child = subprocess.Popen(["sleep", "30"])
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        (self.state / "monitor.pid").write_text(str(child.pid))
        self.assertEqual(linux.running(self.state, [b"sleep", b"30"]), child.pid)
        self.assertIsNone(linux.running(self.state, [b"main.py"]))
        linux.stop_process(self.state, [b"sleep"])
        self.assertEqual(child.wait(timeout=5), -15)
        self.assertFalse((self.state / "monitor.pid").exists())
        # A pidfile rewritten by a newer start while stopping is left alone.
        child = subprocess.Popen(["sleep", "30"])
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        (self.state / "monitor.pid").write_text(str(child.pid))
        kill = os.kill

        def replaced(pid, sig):
            (self.state / "monitor.pid").write_text("1")
            kill(pid, sig)

        with patch.object(linux.os, "kill", side_effect=replaced):
            linux.stop_process(self.state, [b"sleep"])
        self.assertEqual((self.state / "monitor.pid").read_text(), "1")

    # ---- capacity and writers ----------------------------------------------------
    def test_capacity_and_writers(self):
        fake = SimpleNamespace(f_blocks=1000, f_bfree=300, f_bavail=250, f_frsize=4096)
        with patch.object(os, "statvfs", return_value=fake):
            total, used, free = linux.capacity("/")
        self.assertEqual((total, used, free), (1000 * 4096, 700 * 4096, 250 * 4096))
        root = linux.mount_root(self.tmp)
        self.assertEqual(os.stat(root).st_dev, os.stat(self.tmp).st_dev)
        self.assertTrue(
            root == "/" or os.stat(os.path.dirname(root)).st_dev != os.stat(root).st_dev
        )
        real = linux.capacity(storage.VOLUME)
        df = (
            subprocess.check_output(["df", "-kP", storage.VOLUME], text=True)
            .splitlines()[-1]
            .split()
        )
        self.assertLess(abs(real[0] - int(df[1]) * 1024), MiB)
        self.assertLess(abs(real[1] - int(df[2]) * 1024), 64 * MiB)
        first = linux.writers()
        mine = [k for k in first if k[0] == os.getpid()]
        self.assertEqual(len(mine), 1)
        name, _, birth = first[mine[0]]
        self.assertTrue(name.startswith("python"), name)
        self.assertLessEqual(abs(birth - time.time()), 86400 * 365)
        self.assertIn(mine[0], linux.writers())  # identity is stable
        self.assertRegex(linux.boot_id(), r"^[0-9a-f-]{36}$")
        collector = monitor.Collector()
        collector.sample()
        sample = storage.summary()["current"]
        self.assertEqual(sample["total"], real[0])
        self.assertEqual(storage.summary()["health"]["writers"], "active")


class RemoteTests(unittest.TestCase):
    """`diskline remote` on the Mac, with a fake ssh."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.tmp)], check=False)
        self.log = self.tmp / "calls"
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.ssh = self.tmp / "ssh"
        self.ssh.write_text(
            f"#!{sys.executable}\n"
            "import json, socket, sys, time\n"
            f"open({str(self.log)!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "if '-N' not in sys.argv:\n"
            f"    print('/home/me/.local/state/diskline/app.sock')\n"
            f"    print({self.port})\n"
            "    sys.exit(0)\n"
            "spec = sys.argv[sys.argv.index('-L') + 1]\n"
            "host, port, path = spec.split(':', 2)\n"
            "with socket.socket() as s:\n"
            "    s.bind((host, int(port)))\n"
            "    s.listen()\n"
            "    s.accept()\n"
            "    time.sleep(0.3)\n"
        )
        self.ssh.chmod(0o755)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_forward_asks_the_host_then_forwards_to_loopback(self):
        opened = []
        with contextlib.redirect_stdout(io.StringIO()):
            code = remote.run(
                "devbox", None, "~/diskline/diskline", str(self.ssh), opened.append
            )
        self.assertEqual(code, 0)
        self.assertEqual(opened, [f"http://127.0.0.1:{self.port}/"])
        query, forward = self.calls()
        self.assertEqual(query, ["--", "devbox", "diskline/diskline socket-path"])
        spec = f"127.0.0.1:{self.port}:/home/me/.local/state/diskline/app.sock"
        self.assertEqual(
            forward,
            [
                "-N",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "ControlPath=none",
                "-L",
                spec,
                "--",
                "devbox",
            ],
        )
        self.assertFalse(any("StrictHostKeyChecking" in a for a in query + forward))

    def test_wrong_port_and_bad_hosts_are_refused(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(remote.run("devbox", self.port + 1, ssh=str(self.ssh)), 2)
        self.assertEqual(len(self.calls()), 1)  # asked, but never forwarded
        for host in ("-oProxyCommand=x", "a b", ""):
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(remote.run(host, ssh=str(self.ssh)), 2)
        self.assertEqual(
            remote.remote_command("my tools/diskline"),
            "'my tools/diskline' socket-path",
        )
        for bad in (
            "x\n",
            "relative/app.sock\n1",
            "/a:b/app.sock\n1",
            "/a/app.sock\n0",
        ):
            with self.assertRaises(ValueError):
                remote.parse_answer(bad)


if __name__ == "__main__":
    unittest.main()
