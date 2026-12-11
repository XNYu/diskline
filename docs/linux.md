# Linux

Tested on Linux (x86_64, including older distributions whose system Python is 3.7). Needs gcc, git and uv; no root. Because the system Python may be older than 3.11, so the first `install` runs `uv sync --locked --managed-python`, which uses a uv-managed Python 3.11+ (installed by uv if missing) and downloads `mcp` from PyPI. When uv is not on `PATH`, `~/.local/bin/uv` and the other usual places are tried; without uv, `./diskline` prints uv's installer command. There is no menu bar app, scanner signing or prebuilt scanner on Linux: `install` always builds the scanner from source, and `build-scanner` is not offered.

```sh
git clone https://github.com/XNYu/diskline.git ~/diskline && ~/diskline/diskline install   # or: install --forward-port 47900
```

`install` builds `native/probe_linux.c` into `native/Diskline` with gcc (only when the source changed) and starts the monitor; it never builds or touches `Diskline.app` or LaunchAgents. With a systemd user session and lingering on, it registers `diskline-monitor.service` with `systemctl --user`. Otherwise (no user D-Bus session or `Linger=no`), it adds two crontab lines ending in `# diskline`: one `@reboot` and one every 5 minutes, both running `diskline ensure`, which starts the monitor only when it is not running. Other crontab lines are kept byte for byte. `./diskline stop` removes those lines or the unit and stops the monitor; history stays. Data lives in `~/.local/state/diskline/` (or `$XDG_STATE_HOME/diskline`), mode 0700.

On Linux the dashboard listens on no network port at all, only on the Unix socket `app.sock` (mode 0600) in that folder. Open it from the Mac through an ssh local forward. From a Mac checkout of Diskline:

```sh
./diskline remote my-linux-host            # my-linux-host is the host's ssh alias
./diskline remote my-linux-host --diskline tools/diskline/diskline   # when not at ~/diskline
```

`remote` asks the host for its socket and forward port (`ssh my-linux-host diskline/diskline socket-path`), then runs `ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:47812:<socket> my-linux-host` in the foreground and opens `http://127.0.0.1:47812/`. Ctrl-C stops the forward. ssh runs with your own configuration; host key checking is unchanged. Without the helper:

```sh
ssh -N -L 127.0.0.1:47812:/home/<user>/.local/state/diskline/app.sock my-linux-host
```

`./diskline open` on the host prints these commands. The forward port is 47812 by default, next to the Mac's own dashboard on 47811, so both can be open at once. The host accepts only that port: Host must be `127.0.0.1:<port>` or `localhost:<port>` (else 421) and writes need the matching Origin (else 403), as on the Mac. To use another port, run `install --forward-port N` on the host; `remote` then picks it up. Only your account (and root) can connect to the socket on the host.

MCP clients on the Mac run the server on the host over ssh, which needs no server change and no network port. The Agent view on the host shows this form with the real path:

```json
{
  "mcpServers": {
    "diskline": {
      "command": "ssh",
      "args": ["my-linux-host", "/home/<user>/diskline/diskline", "mcp"]
    }
  }
}
```

What is different on Linux:

- **Volume**: the file system that holds the home folder; `/` in paths is its mount point (for example `/`, including when `/home/<user>` links to `/local/home/<user>`). Capacity comes from `statvfs`; the ext4 root reserve shows as "Reserved for root". `/home/<user>/…` paths are accepted and mean the real home folder.
- **Scanning**: `openat`/`readdir`/`fstatat` at nice 10 and the lowest best-effort I/O priority, allocated bytes (`st_blocks × 512`), one file system, no symbolic links, no automounts; a bind mount that shows a folder of the same file system again is counted once. Names that are not UTF-8 are not listed; their bytes count in the parent.
- **Three sizes**: Linux has no APFS clones and reports no private size, so Size equals du (each hard-linked file split between its links, as on the Mac), and the dashboard shows no du line or dashed tail. Frees equals Size except for hard-linked files, such as uv's or pnpm's links into their caches: one frees space only at the lowest folder that holds all its links, and the share bar shows the rest as kept by hard links elsewhere. Incremental scans carry such files forward as the Mac carries clone families. Reflinked copies (`cp --reflink` on XFS or Btrfs) count in full, as `du` counts them.
- **Incremental updates**: inotify watches recorded folders (at most 50,000 and a quarter of the user's watch budget). inotify is not recursive, so growth in unrecorded subfolders waits for the next full scan: full scans run every 6 hours, and on start when the last one is more than an hour old. A cold full scan of a large Linux root file system (474 GiB used, 17.8 million inodes) took 12 minutes. Watches over the limit or a queue overflow count as dropped events.
- **Top writers**: `write_bytes` from `/proc/<pid>/io` of your own processes.
- **Agent sessions**: the process tree from `/proc/<pid>/stat` (field 4 parent PID, field 22 start time in clock ticks, which also keys sessions, so a shifted `btime` changes nothing), `exe`, `cmdline` for interpreters, version-named installs and `goose`, and `cwd`; bytes written from `write_bytes`, counted when pages are dirtied, so a file written and deleted before writeback still counts ([proc(5)](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html), [kernel docs](https://docs.kernel.org/filesystems/proc.html)). Orphans are re-parented to init or a subreaper and leave their session.
- **Hidden space**: used against scanned on that file system, folders the scanner cannot read, other mounts of the same file system (bind mounts) and deleted files your processes still hold open (from `/proc`). There are no snapshots, purgeable space, APFS volumes or Full Disk Access; the protected-folder and Full Disk Access controls, the `set_protected_access` and `full_disk_access` MCP tools are not offered.
- **How sure each number is**: as on the Mac, except that the unseen row compares the file system's used change with the scanned change (unreadable folders and deleted files still open, no clones or snapshots), there is no Other volumes row, and the mounts part is measured from `/proc/self/mountinfo`. Because inotify watches only recorded folders, a change deeper down is found by the next walk of that folder or the next full scan, so it may date from any time since the full scan before; when that scan started before the period, the change counts as an estimate.
- **Labels**: work as on the Mac, but paths match exactly (Linux names are case-sensitive and not Unicode-normalized, and so are the built-ins), `/home/<user>/…` means the real home folder, and `/var`, `/tmp` and `/etc` are folders of their own. Agents may not label the broad folders `~/.cache`, `~/.config`, `~/.local`, `~/.local/share`, `/usr/local`, `/opt`, `/var/lib` and `/var/cache`, the standard ones (Desktop, Documents, Downloads, Music, Pictures, Public, Templates, Videos) or credentials folders.
- **Headroom**: `diskline run` samples the file system that holds the home folder (and the working folder's, when it is another one) with `statvfs`, free space as your account sees it; the rest works as on the Mac.
- **Alerts**: the forecast, alert records, the weekly digest and came-back detection work as on the Mac, but nothing is sent as a notification; alerts are recorded and shown on the dashboard only.
- **Trash**: items move to the freedesktop.org home Trash (`~/.local/share/Trash`, or under `$XDG_DATA_HOME`): Diskline writes `info/<name>.trashinfo` (created exclusively), then renames the item into `files/` with `renameat2(RENAME_NOREPLACE)` and checks its identity, moving it back if it changed. Items on another file system are refused. `.config`, `.local`, `.docker` and the XDG folders themselves, credentials, the Trash and anything inside Diskline's folders cannot be selected.
- **Before deleting**: the size is the allocated size less hard-linked files with links elsewhere; there are no clones or snapshots to detect. Open files come from `/proc/<pid>/fd`, the working folder, program and mapped files of your processes when `lsof` is not installed. Zombies and processes the kernel does not let you inspect (non-dumpable ones such as `ssh-agent`) are skipped, as lsof skips them; when `/proc` cannot be read, open files are unknown and folders rules remove nothing.
- **Cleanup**: only scopes that exist on Linux are offered, with Linux paths: npm logs and cache, pip wheels (`~/.cache/pip/wheels`), uv (`~/.cache/uv`), both Docker rules (same liveness check; data in `/var/lib/docker`), pnpm, old Gradle distributions, Playwright (`~/.cache/ms-playwright`) and Puppeteer builds, stale node_modules, both build-output rules and custom folders. Xcode, simulators, Homebrew and diagnostic reports are macOS-only. Commands run under `nice -n 19 ionice -c3`. A custom folder needs at least two levels under home; Documents, Desktop, Downloads, Pictures, Videos, Music, Templates, the Trash, keyrings and credentials are refused, and there is no Library rule.
