"""Linux counterparts of the macOS-only pieces.

Capacity from statvfs, writing processes, open and deleted-but-open files from
/proc, inotify on recorded folders, the freedesktop.org home Trash, renameat2,
and the monitor service through systemd --user or cron. Nothing here imports
the rest of Diskline at module level, so storage can import it.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import fcntl
import getpass
import json
import os
import platform
import select
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import time
from pathlib import Path
from urllib.parse import quote

AT_FDCWD = -100
FORWARD_PORT = 47812  # default local port of the ssh forward on the Mac
SOCKET = "app.sock"


# ---- volume -------------------------------------------------------------------
def mount_root(path):
    """Mount point of the file system holding `path`."""
    path = os.path.realpath(path)
    device = os.stat(path).st_dev
    while path != "/":
        up = os.path.dirname(path)
        if os.stat(up).st_dev != device:
            break
        path = up
    return path


def capacity(root):
    """(total, used, free) like df. total - used - free is the root reserve."""
    st = os.statvfs(root)
    return (
        st.f_blocks * st.f_frsize,
        (st.f_blocks - st.f_bfree) * st.f_frsize,
        st.f_bavail * st.f_frsize,
    )


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def unescape(field):
    """mountinfo escapes space, tab, newline and backslash as \\ooo."""
    out, i = bytearray(), 0
    while i < len(field):
        if field[i : i + 1] == b"\\" and field[i + 1 : i + 4].isdigit():
            out.append(int(field[i + 1 : i + 4], 8) & 0xFF)
            i += 4
        else:
            out += field[i : i + 1]
            i += 1
    return os.fsdecode(bytes(out))


def mounts(raw=None):
    """Mounts from /proc/self/mountinfo: device (major, minor), root (the folder
    of the file system shown there), mount point, type and source."""
    if raw is None:
        raw = Path("/proc/self/mountinfo").read_bytes()
    found = []
    for line in raw.splitlines():
        head, sep, tail = line.partition(b" - ")
        fields, rest = head.split(), tail.split()
        if not sep or len(fields) < 5 or len(rest) < 2:
            continue
        major, _, minor = fields[2].partition(b":")
        try:
            device = (int(major), int(minor))
        except ValueError:
            continue
        found.append(
            {
                "device": device,
                "root": unescape(fields[3]),
                "point": unescape(fields[4]),
                "type": os.fsdecode(rest[0]),
                "source": unescape(rest[1]),
            }
        )
    return found


def shared_mounts(volume, raw=None):
    """Other mounts of the file system holding `volume`: bind mounts that show
    one of its folders a second time. The scanner counts that data once."""
    st = os.stat(volume)
    device = (os.major(st.st_dev), os.minor(st.st_dev))
    listed = [m for m in mounts(raw) if m["device"] == device]
    return [m for m in listed if m["point"] != volume]


def device_name(volume, raw=None):
    """The block device (or other source) mounted at `volume`."""
    for m in reversed(mounts(raw)):  # the last mount on a point is the visible one
        if m["point"] == volume:
            return m["source"].removeprefix("/dev/")
    return None


# ---- processes ----------------------------------------------------------------
def own_pids():
    """Processes whose /proc entry this user owns: the ones whose files and I/O
    counters can be read without root, as lsof and proc_pid_rusage see them."""
    uid = os.getuid()
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            if os.stat(f"/proc/{name}").st_uid == uid:
                yield int(name)
        except OSError:
            continue


def process_name(pid):
    try:
        exe = os.readlink(b"/proc/%d/exe" % pid).removesuffix(b" (deleted)")
        if exe.rsplit(b"/", 1)[-1]:
            return exe.rsplit(b"/", 1)[-1].decode("utf8", "replace")
    except OSError:
        pass
    with open(f"/proc/{pid}/comm", "rb") as f:
        return f.read().strip().decode("utf8", "replace")


def proc_stat(pid):
    """Fields after the command name in /proc/<pid>/stat (state is field 0)."""
    raw = Path(f"/proc/{pid}/stat").read_bytes()
    return raw[raw.rindex(b")") + 2 :].split()


def writers():
    """{(pid, start): (name, lifetime bytes written, start epoch)} for own processes."""
    tick = os.sysconf("SC_CLK_TCK")
    with open("/proc/stat", "rb") as f:
        boot = next(int(line.split()[1]) for line in f if line.startswith(b"btime "))
    snapshot = {}
    for pid in own_pids():
        try:
            start = int(proc_stat(pid)[19])  # field 22, starttime in ticks
            io = Path(f"/proc/{pid}/io").read_bytes()
            written = next(
                int(line.split()[1])
                for line in io.splitlines()
                if line.startswith(b"write_bytes:")
            )
            snapshot[pid, start] = (process_name(pid), written, boot + start // tick)
        except (OSError, ValueError, IndexError, StopIteration):
            continue
    if not snapshot:
        raise OSError(errno.ESRCH, "No readable processes")
    return snapshot


def processes(proc="/proc", wants=None):
    """{pid: (ppid, start epoch, executable name, argv, start ticks, exe path)}
    for own processes, the process tree agent sessions are found in. ppid is
    field 4 of /proc/<pid>/stat and the start field 22 (clock ticks after
    boot, the start key writers() uses); the start epoch is as writers() gives
    it. argv (from cmdline) only where wants(name) is true, None otherwise.
    `proc` is the procfs root (tests)."""
    tick = os.sysconf("SC_CLK_TCK")
    with open(f"{proc}/stat", "rb") as f:
        boot = next(int(line.split()[1]) for line in f if line.startswith(b"btime "))
    uid = os.getuid()
    table = {}
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        base = f"{proc}/{name}"
        try:
            if os.stat(base).st_uid != uid:
                continue
            raw = Path(f"{base}/stat").read_bytes()
            fields = raw[raw.rindex(b")") + 2 :].split()
            ppid, ticks = int(fields[1]), int(fields[19])
            try:
                exe = os.readlink(f"{base}/exe").removesuffix(" (deleted)")
                program = exe.rsplit("/", 1)[-1]
            except OSError:  # kernel threads, other users' setuid programs
                exe, program = None, ""
            if not program:
                program = Path(f"{base}/comm").read_bytes().strip().decode("utf8", "replace")
            argv = None
            if wants and wants(program):
                argv = [
                    os.fsdecode(a)
                    for a in Path(f"{base}/cmdline").read_bytes().split(b"\0")[:64]
                ]
                while argv and not argv[-1]:
                    argv.pop()
            table[int(name)] = (ppid, boot + ticks // tick, program, argv or None, ticks, exe)
        except (OSError, ValueError, IndexError):
            continue  # exited while being read
    if not table:
        raise OSError(errno.ESRCH, "No readable processes")
    return table


def cwd(pid, proc="/proc"):
    """A process's current folder, from /proc/<pid>/cwd."""
    return os.readlink(f"{proc}/{pid}/cwd").removesuffix(" (deleted)")


def deleted_open(device):
    """Deleted files that own processes still hold open on `device`, each once,
    largest first: path, allocated bytes, logical size, pid and process."""
    found = {}
    for pid in own_pids():
        base = b"/proc/%d/fd" % pid
        try:
            fds = os.listdir(base)
        except OSError:
            continue
        name = None
        for fd in fds:
            link = base + b"/" + fd
            try:
                target = os.readlink(link)
                if not target.startswith(b"/") or not target.endswith(b" (deleted)"):
                    continue
                st = os.stat(link)
            except OSError:
                continue
            key = (st.st_dev, st.st_ino)
            if (
                key in found
                or not stat.S_ISREG(st.st_mode)
                or st.st_dev != device
                or st.st_nlink
            ):
                continue
            try:
                name = name or process_name(pid)
            except OSError:
                name = str(pid)
            found[key] = {
                "path": target[: -len(b" (deleted)")].decode("utf8", "replace"),
                "bytes": st.st_blocks * 512,
                "logical": st.st_size,
                "allocated": True,
                "pid": pid,
                "process": name,
            }
    return sorted(found.values(), key=lambda i: -i["bytes"])


def open_paths():
    """{pid: {"name", "ppid", "names"}} for this user's processes, where names
    are the paths they hold: open files, working folder, program and mapped
    files, as lsof lists them. Zombies hold nothing, and processes the kernel
    does not let this user inspect (non-dumpable ones such as ssh-agent) are
    skipped, as lsof skips them. None when /proc cannot be read; callers then
    treat open files as unknown."""
    try:
        pids = list(own_pids())
    except OSError:
        return None
    found = {}
    for pid in pids:
        base = f"/proc/{pid}"
        names = set()
        try:
            fields = proc_stat(pid)
            if fields[0] in (b"Z", b"X"):  # exited, not yet reaped
                continue
            for entry in os.listdir(f"{base}/fd"):
                with contextlib.suppress(FileNotFoundError):
                    names.add(os.readlink(f"{base}/fd/{entry}"))
            for link in ("cwd", "exe"):
                with contextlib.suppress(FileNotFoundError):
                    names.add(os.readlink(f"{base}/{link}"))
            with open(f"{base}/maps", "rb") as f:
                for line in f:
                    parts = line.rstrip(b"\n").split(None, 5)
                    if len(parts) == 6 and parts[5].startswith(b"/"):
                        names.add(os.fsdecode(parts[5]))
            name = process_name(pid)
        except (FileNotFoundError, ProcessLookupError):
            continue  # exited meanwhile
        except PermissionError:
            continue  # not inspectable without root
        except (OSError, ValueError, IndexError):
            return None
        held = set()
        for path in names:
            if path.startswith("/"):
                held.add(path.removesuffix(" (deleted)"))
        found[pid] = {"name": name, "ppid": int(fields[1]), "names": held}
    return found


def command_lines(home_link=None, home=None):
    """Command lines and program paths of all processes, one per line, or None
    when /proc cannot be listed. With home_link, each line is also given with
    the link to the home folder resolved, so either spelling matches."""
    try:
        names = [n for n in os.listdir("/proc") if n.isdigit()]
    except OSError:
        return None
    lines = []
    for name in names:
        with contextlib.suppress(OSError):
            argv = Path(f"/proc/{name}/cmdline").read_bytes().split(b"\0")
            if any(argv):  # kernel threads and zombies have none
                lines.append(os.fsdecode(b" ".join(a for a in argv if a)))
        with contextlib.suppress(OSError):
            lines.append(os.readlink(f"/proc/{name}/exe"))
    if not lines:
        return None
    text = "\n".join(lines)
    if home_link and home and home_link != home:
        text += "\n" + text.replace(home_link + "/", home + "/")
    return text


def lsof():
    """lsof when it is installed (many hosts do not have it), else None."""
    for path in ("/usr/bin/lsof", "/usr/sbin/lsof", "/bin/lsof", "/sbin/lsof"):
        if os.access(path, os.X_OK):
            return path
    return None


# ---- renameat2 ----------------------------------------------------------------
# glibc before 2.28 has no renameat2() wrapper; the raw syscall numbers are for
# the 64-bit ABIs only.
SYS_RENAMEAT2 = {"x86_64": 316, "aarch64": 276}
RENAME_NOREPLACE = 1


def rename_noreplace(source_fd, source, target_fd, target):
    """renameat2 with RENAME_NOREPLACE: never replaces an entry at the target."""
    libc = ctypes.CDLL(None, use_errno=True)
    args = (
        ctypes.c_int(source_fd),
        ctypes.c_char_p(os.fsencode(source)),
        ctypes.c_int(target_fd),
        ctypes.c_char_p(os.fsencode(target)),
        ctypes.c_uint(RENAME_NOREPLACE),
    )
    wrapper = getattr(libc, "renameat2", None)
    if wrapper is not None:
        result = wrapper(*args)
    else:
        number = SYS_RENAMEAT2.get(platform.machine())
        if number is None or ctypes.sizeof(ctypes.c_void_p) != 8:
            raise OSError(errno.ENOSYS, os.strerror(errno.ENOSYS))
        result = libc.syscall(ctypes.c_long(number), *args)
    if result:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def fd_path(fd):
    """The path an open descriptor refers to now (F_GETPATH on macOS)."""
    return os.readlink(f"/proc/self/fd/{fd}")


# ---- trash --------------------------------------------------------------------
def trash_dir(home):
    data = os.environ.get("XDG_DATA_HOME", "")
    return (
        Path(data) if data.startswith("/") else Path(home) / ".local/share"
    ) / "Trash"


def move_to_trash(parent_fd, name, path, identity, home, now=None):
    """freedesktop.org home Trash: claim info/<name>.trashinfo with O_EXCL, then
    rename `name` from the checked parent folder into files/. The moved item must
    still be `identity` (dev, ino); otherwise it is moved back. Items on another
    file system are refused."""
    trash = trash_dir(home)
    for sub in ("files", "info"):
        (trash / sub).mkdir(mode=0o700, parents=True, exist_ok=True)
    files = os.open(
        trash / "files", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    )
    try:
        st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if st.st_dev != os.fstat(files).st_dev:
            raise ValueError("Not on the same file system as the Trash")
        date = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(now))
        body = (
            f"[Trash Info]\nPath={quote(os.fsencode(path), safe='/')}\n"
            f"DeletionDate={date}\n"
        ).encode()
        stem, ext = os.path.splitext(name)
        for n in range(1, 1000):
            candidate = name if n == 1 else f"{stem}.{n}{ext}"
            info = trash / "info" / (candidate + ".trashinfo")
            try:
                fd = os.open(
                    info, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600
                )
            except FileExistsError:
                continue
            try:
                with os.fdopen(fd, "wb") as out:
                    out.write(body)
                rename_noreplace(parent_fd, name, files, candidate)
            except FileExistsError:  # files/<name> without its info file
                info.unlink(missing_ok=True)
                continue
            except BaseException:
                info.unlink(missing_ok=True)
                raise
            moved = os.stat(candidate, dir_fd=files, follow_symlinks=False)
            if (moved.st_dev, moved.st_ino) != tuple(identity):
                try:  # replaced after the check: put it back where it was
                    rename_noreplace(files, candidate, parent_fd, name)
                except OSError:
                    raise ValueError("Item changed; it was left in the Trash") from None
                info.unlink(missing_ok=True)
                raise ValueError("Item changed")
            return trash / "files" / candidate
        raise OSError(errno.EEXIST, "Too many items with this name in the Trash")
    finally:
        os.close(files)


# ---- inotify ------------------------------------------------------------------
IN_MODIFY = 0x2
IN_CLOSE_WRITE = 0x8
IN_MOVED_FROM = 0x40
IN_MOVED_TO = 0x80
IN_CREATE = 0x100
IN_DELETE = 0x200
IN_DELETE_SELF = 0x400
IN_MOVE_SELF = 0x800
IN_Q_OVERFLOW = 0x4000
IN_IGNORED = 0x8000
IN_ONLYDIR = 0x01000000
IN_DONT_FOLLOW = 0x02000000
IN_EXCL_UNLINK = 0x04000000
# IN_MODIFY catches files that grow while held open (logs), as FSEvents does.
MASK = (
    IN_MODIFY
    | IN_CLOSE_WRITE
    | IN_MOVED_FROM
    | IN_MOVED_TO
    | IN_CREATE
    | IN_DELETE
    | IN_DELETE_SELF
    | IN_MOVE_SELF
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
)
WATCH_LIMIT = 50_000


def watch_cap():
    """Leave most of the per-user watch budget to editors and other tools."""
    try:
        budget = int(Path("/proc/sys/fs/inotify/max_user_watches").read_text())
    except (OSError, ValueError):
        budget = 8192
    return min(WATCH_LIMIT, budget // 4)


class Inotify:
    """Non-recursive watches on a set of folders; reports the folder that changed."""

    def __init__(self):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.fd < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        self.paths = {}  # watch descriptor -> folder

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        os.close(self.fd)

    def sync(self, folders, cap):
        """Watch `folders` in priority order. False when some stay unwatched."""
        watched, complete = {}, len(folders) <= cap
        for path in folders[:cap]:
            wd = self.libc.inotify_add_watch(self.fd, os.fsencode(path), MASK)
            if wd < 0:
                if ctypes.get_errno() == errno.ENOSPC:  # per-user limit reached
                    complete = False
                    break
                continue  # gone or unreadable: its parent's watch sees the change
            watched.setdefault(wd, path)
        for wd in set(self.paths) - set(watched):
            self.libc.inotify_rm_watch(self.fd, wd)
        self.paths = watched
        return complete

    def read(self, timeout):
        """Folders with changes, and None for each queue overflow."""
        if not select.select([self.fd], [], [], timeout)[0]:
            return []
        out = []
        for _ in range(64):
            try:
                data = os.read(self.fd, 1 << 16)
            except BlockingIOError:
                break
            offset = 0
            while offset + 16 <= len(data):
                wd, mask, _, length = struct.unpack_from("iIII", data, offset)
                offset += 16 + length
                if mask & IN_Q_OVERFLOW:
                    out.append(None)
                    continue
                path = self.paths.get(wd)
                if path is None:
                    continue
                if mask & IN_IGNORED:
                    del self.paths[wd]
                elif mask & IN_MOVE_SELF:
                    self.libc.inotify_rm_watch(self.fd, wd)  # its path is stale now
                out.append(path)
        return out


# ---- reaching the dashboard ---------------------------------------------------
def socket_path(state):
    return Path(state) / SOCKET


def access(state, project, port, home_link=None, home=None):
    """How to reach this host from a Mac: an ssh local forward to the 0600
    socket for the dashboard, and the MCP server over ssh. Neither needs a
    network listener on this host."""

    def shown(path):
        path = str(path)
        if home_link and home and home_link != home and path.startswith(home + "/"):
            return home_link + path[len(home) :]
        return path

    host = socket.getfqdn()
    sock = shown(socket_path(state))
    forward = f"127.0.0.1:{port}:{sock}"
    program = shown(Path(project) / "diskline")
    helper = f"diskline remote {shlex.quote(host)}"
    base = str(Path(home or Path.home()) / "diskline")
    if str(project) != base:  # `remote` looks for ~/diskline/diskline by default
        inside = home and str(project).startswith(home + "/")
        where = str(project)[len(home) + 1 :] if inside else str(project)
        helper += f" --diskline {shlex.quote(where + '/diskline')}"
    return {
        "socket": sock,
        "port": port,
        "forward": f"ssh -N -L {shlex.quote(forward)} {shlex.quote(host)}",
        "remote": helper,
        "url": f"http://127.0.0.1:{port}/",
        "mcp": {
            "mcpServers": {
                "diskline": {"command": "ssh", "args": [host, program, "mcp"]}
            }
        },
    }


# ---- services -----------------------------------------------------------------
TAG = b"# diskline"
UNIT = "diskline-monitor.service"


def ours(line):
    """A crontab line this tool wrote: the marker and its own DISKLINE_STATE."""
    line = line.rstrip()
    return line.endswith(b" " + TAG) and b"DISKLINE_STATE=" in line


def crontab_edit(text, lines):
    """Replace this tool's lines in a crontab (bytes), keeping every other byte."""
    body = text[:-1] if text.endswith(b"\n") else text
    kept = [line for line in body.split(b"\n") if not ours(line)] if text else []
    out = kept + list(lines)
    return b"\n".join(out) + b"\n" if out else b""


def cron_lines(project, state):
    """@reboot and a 5-minute keepalive; `ensure` does nothing while running."""

    def quoted(path):
        return os.fsencode(shlex.quote(str(path)))

    command = b" ".join(
        (
            b"DISKLINE_STATE=" + quoted(state),
            quoted(Path(project) / "diskline"),
            b"ensure",
            b">>" + quoted(Path(state) / "ensure.log"),
            b"2>&1",
        )
    ).replace(b"%", b"\\%")  # cron turns an unescaped % into a newline
    return [b"@reboot " + command + b" " + TAG, b"*/5 * * * * " + command + b" " + TAG]


def read_crontab():
    """The crontab as bytes; None when this user cannot use cron."""
    if not shutil.which("crontab"):
        return None
    done = subprocess.run(
        ["crontab", "-l"],
        capture_output=True,
        env=os.environ | {"LC_ALL": "C"},
        timeout=30,
        check=False,
    )
    if done.returncode == 0:
        return done.stdout
    if b"no crontab" in done.stderr.lower():
        return b""
    if b"not allowed" in done.stderr.lower():
        return None
    reason = done.stderr.decode("utf8", "replace").strip()
    raise SystemExit(f"Cannot read the crontab: {reason}")


def write_crontab(lines):
    current = read_crontab()
    if current is None:
        if lines:
            raise SystemExit("This user cannot use crontab")
        return  # nothing of ours can be there
    updated = crontab_edit(current, lines)
    if updated != current:
        subprocess.run(["crontab", "-"], input=updated, check=True, timeout=30)


def systemd_user():
    """User units outlive the login session only with lingering; otherwise use cron."""
    try:
        if subprocess.run(
            ["systemctl", "--user", "show-environment"],
            capture_output=True,
            timeout=10,
            check=False,
        ).returncode:
            return False
        linger = subprocess.run(
            ["loginctl", "show-user", getpass.getuser(), "-p", "Linger"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return linger.returncode == 0 and linger.stdout.strip() == "Linger=yes"


def unit_dir():
    config = os.environ.get("XDG_CONFIG_HOME", "")
    base = Path(config) if config.startswith("/") else Path.home() / ".config"
    return base / "systemd/user"


def unit_text(args, state):
    def word(value):
        value = value.replace("%", "%%").replace("$", "$$")
        if not any(c in value for c in " \t\"'\\"):
            return value
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

    return (
        "[Unit]\nDescription=Diskline monitor\n\n[Service]\n"
        f"ExecStart={' '.join(word(a) for a in args)}\n"
        f"Environment={word('DISKLINE_STATE=' + str(state))}\n"
        "Restart=always\nRestartSec=60\n\n[Install]\nWantedBy=default.target\n"
    )


def systemctl(*args, check=False):
    try:
        done = subprocess.run(
            ["systemctl", "--user", *args], check=False, capture_output=True, timeout=60
        )
    except (OSError, subprocess.SubprocessError) as exc:
        done = subprocess.CompletedProcess(args, 1, b"", str(exc).encode())
    if check and done.returncode:
        reason = done.stderr.decode("utf8", "replace").strip()
        raise SystemExit(f"systemctl --user {' '.join(args)} failed: {reason}")
    return done


def unit_active():
    return systemctl("is-active", UNIT).returncode == 0


def load_services(state):
    return json.loads((Path(state) / "services.json").read_text())


def forward_port(state):
    """The ssh forward port the installed service accepts (default 47812)."""
    try:
        port = load_services(state).get("forward_port", FORWARD_PORT)
    except (OSError, ValueError, AttributeError):
        return FORWARD_PORT
    return port if type(port) is int and 1 <= port <= 65535 else FORWARD_PORT


def marker(project):
    return [os.fsencode(Path(project) / "main.py"), b"serve"]


def alive(pid, mark):
    """Whether `pid` is ours and still runs the program `mark` identifies."""
    try:
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        owner = os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return False
    return owner == os.getuid() and all(m in argv for m in mark)


def running(state, mark):
    """PID from the pidfile when that process is ours and still the same program."""
    try:
        pid = int((Path(state) / "monitor.pid").read_text())
    except (OSError, ValueError):
        return None
    return pid if alive(pid, mark) else None


def locked(path):
    """Whether another process holds the lock file (the monitor holds collector.lock)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except FileNotFoundError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def start(state, args):
    state = Path(state)
    with open(state / "monitor.log", "ab") as log:
        child = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            cwd=state,
            start_new_session=True,  # outlives this command and its cron job
            env=os.environ | {"DISKLINE_STATE": str(state)},
        )
    pidfile = state / ".monitor.pid"
    pidfile.write_text(str(child.pid))
    pidfile.replace(state / "monitor.pid")
    return child.pid


def stop_process(state, mark, wait=10):
    pid = running(state, mark)
    if not pid:
        return
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + wait
    while alive(pid, mark) and time.monotonic() < deadline:
        time.sleep(0.2)
    if alive(pid, mark):
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)
    pidfile = Path(state) / "monitor.pid"
    with contextlib.suppress(OSError, ValueError):
        if int(pidfile.read_text()) == pid:  # not replaced by a newer start
            pidfile.unlink()


@contextlib.contextmanager
def exclusive(state):
    """Serializes ensure, install and stop (cron can fire during either)."""
    with open(Path(state) / "ensure.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def ensure(state, project, held=False):
    """Start the monitor when it is not already running."""
    with contextlib.nullcontext() if held else exclusive(state):
        try:
            services = load_services(state)
        except (OSError, ValueError):
            raise SystemExit("Not installed. Run ./diskline install first.") from None
        if services["manager"] == "systemd":
            systemctl("start", UNIT)
            return
        if not running(state, marker(project)) and not locked(
            Path(state) / "collector.lock"
        ):
            start(state, services["monitor"])


def remove_unit():
    folder = unit_dir()
    if (folder / UNIT).exists():
        systemctl("disable", "--now", UNIT)
        (folder / UNIT).unlink(missing_ok=True)
        systemctl("daemon-reload")


def manage(action, state, project, build_probe, port=None):
    if os.getuid() == 0:
        raise SystemExit("Run as the logged-in user, not root")
    state, project = Path(state), Path(project)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    state.chmod(0o700)
    if action == "ensure":
        return ensure(state, project)
    if action == "stop":
        with exclusive(state):
            (state / "services.json").unlink(
                missing_ok=True
            )  # ensure refuses from now on
            remove_unit()
            write_crontab([])
            stop_process(state, marker(project))
        return None
    port = forward_port(state) if port is None else port
    if type(port) is not int or not 1 <= port <= 65535:
        raise SystemExit("The forward port must be 1 to 65535")
    manager = "systemd" if systemd_user() else "cron"
    if manager == "cron" and not shutil.which("crontab"):
        raise SystemExit("Needs systemd user services with lingering, or cron")
    services = {
        "manager": manager,
        "forward_port": port,
        "monitor": [str(project / "diskline"), "serve", "--port", str(port)],
    }
    build_probe()
    with exclusive(state):
        install(state, project, services)
    return services


def install(state, project, services):
    if services["manager"] == "cron" and unit_active():
        raise SystemExit(
            "The systemd user service still runs. Run ./diskline stop first."
        )
    (state / "services.json").write_text(json.dumps(services, indent=2))
    mark = marker(project)
    if services["manager"] == "systemd":
        write_crontab([])
        stop_process(state, mark)  # a copy started by cron's ensure
        folder = unit_dir()
        folder.mkdir(parents=True, exist_ok=True)
        (folder / UNIT).write_text(unit_text(services["monitor"], state))
        systemctl("daemon-reload", check=True)
        systemctl("enable", UNIT, check=True)
        systemctl("restart", UNIT, check=True)  # load updated code
    else:
        remove_unit()
        write_crontab(cron_lines(project, state))
        stop_process(state, mark)  # load updated code
        ensure(state, project, held=True)
