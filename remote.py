"""`diskline remote HOST`: open a Linux host's dashboard from this Mac.

Asks the remote diskline for its socket and forward port over ssh, then runs
`ssh -N -L 127.0.0.1:<port>:<socket> HOST` in the foreground and opens the
browser once the forward answers. Ctrl-C stops it. ssh runs with the owner's
own configuration; host key checking is never changed.
"""

from __future__ import annotations

import contextlib
import shlex
import shutil
import socket
import subprocess
import sys
import time

SSH = "ssh"
QUERY_TIMEOUT = 60
READY_TIMEOUT = 30


def checked_host(host):
    """An ssh destination, never an option: no leading dash, no spaces."""
    if (
        not isinstance(host, str)
        or not host
        or host.startswith("-")
        or any(c.isspace() or ord(c) < 32 for c in host)
    ):
        raise ValueError(f"Not an ssh destination: {host!r}")
    return host


def remote_command(diskline):
    """The command line the remote shell runs. ssh starts in the home folder, so
    ~/x is passed as x; anything else is quoted as one word."""
    diskline = diskline.removeprefix("~/")
    if not diskline or diskline == "~":
        raise ValueError("Give the path of diskline on the host")
    return f"{shlex.quote(diskline)} socket-path"


def parse_answer(text):
    """(socket path, port) from `diskline socket-path`: two lines."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        raise ValueError("The host did not report its dashboard socket")
    path, port = lines[-2], lines[-1]
    if not path.startswith("/") or any(c.isspace() or c == ":" for c in path):
        raise ValueError(f"Unexpected socket path: {path!r}")
    if not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError(f"Unexpected port: {port!r}")
    return path, int(port)


def port_free(port):
    """Whether nothing listens on 127.0.0.1:port here (bind only, no listen)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def answers(port):
    with (
        contextlib.suppress(OSError),
        socket.create_connection(("127.0.0.1", port), timeout=1),
    ):
        return True
    return False


def browser(url):
    """Open url with the desktop's opener, or just print it."""
    opener = "/usr/bin/open" if sys.platform == "darwin" else shutil.which("xdg-open")
    if opener:
        subprocess.run([opener, url], check=False, timeout=30)


def run(host, port=None, diskline="diskline/diskline", ssh=SSH, opener=browser):
    """Forward the dashboard of `host` until Ctrl-C. Returns an exit status."""
    try:
        host = checked_host(host)
        command = remote_command(diskline)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    try:
        done = subprocess.run(
            [ssh, "--", host, command],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=QUERY_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"ssh did not answer: {exc}", file=sys.stderr)
        return 1
    if done.returncode:
        reason = done.stderr.strip().splitlines()[-1:] or [
            f"exit code {done.returncode}"
        ]
        print(f"Could not ask {host} for its dashboard: {reason[0]}", file=sys.stderr)
        return 1
    try:
        path, accepted = parse_answer(done.stdout)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    if port is not None and port != accepted:
        print(
            f"{host} accepts its dashboard only on port {accepted}. Omit --port, or run "
            f"`diskline install --forward-port {port}` on {host}.",
            file=sys.stderr,
        )
        return 2
    port = accepted
    if not port_free(port):
        print(f"Port {port} is already in use on this Mac.", file=sys.stderr)
        return 1
    url = f"http://127.0.0.1:{port}/"
    # ControlPath=none: a shared master connection would own the forward, so
    # Ctrl-C would not close it. Host key checking is left as configured.
    argv = [ssh, "-N", "-o", "ExitOnForwardFailure=yes", "-o", "ControlPath=none"]
    argv += ["-L", f"127.0.0.1:{port}:{path}", "--", host]
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + READY_TIMEOUT
        while child.poll() is None and not answers(port):
            if time.monotonic() >= deadline:
                print("The forward did not come up in time.", file=sys.stderr)
                return 1
            time.sleep(0.2)
        if child.poll() is not None:
            print(f"ssh stopped (exit code {child.returncode}).", file=sys.stderr)
            return 1
        print(f"Dashboard of {host}: {url}  (Ctrl-C stops the forward)")
        opener(url)
        return child.wait()
    except KeyboardInterrupt:
        return 0
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
