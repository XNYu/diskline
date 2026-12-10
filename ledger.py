"""Hidden space: what the Data volume uses beyond the scanned folder sizes, and
what the other volumes of its APFS container hold.

Everything here is read-only and works without root: diskutil, tmutil,
sysctl, lsof (own processes) and CoreFoundation's volume capacity keys; on
Linux /proc (mounts and the user's own processes) and statvfs. The
probe results are cached in the database for a few minutes; the residual
itself (Data used minus scanned) is recomputed from the latest sample on
every call, so it always matches the overview's capacity bar.
"""

from __future__ import annotations

import collections
import ctypes
import json
import logging
import os
import plistlib
import re
import subprocess
import threading
import time

import certainty
import labels
import owners
import space
from storage import LINUX, db

TTL = 300  # probe results are reused for this many seconds
TIMEOUT = 10
DISKUTIL = "/usr/sbin/diskutil"
TMUTIL = "/usr/bin/tmutil"
SYSCTL = "/usr/sbin/sysctl"
LSOF = "/usr/sbin/lsof"
MOUNT = "/sbin/mount"
DF = "/bin/df"
CORE_FOUNDATION = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
ROLES = {
    "Data": "Your files and apps",
    "System": "macOS itself (sealed, read-only)",
    "Preboot": "Boot files",
    "Recovery": "Recovery system",
    "VM": "Swap and sleep image",
    "Update": "Software update staging",
    "Hardware": "Hardware data",
    "xART": "Secure boot data",
    "Backup": "Time Machine backup",
}
LIBPROC = "/usr/lib/libproc.dylib"
EXAMPLES = 8
log = logging.getLogger(__name__)
_lock = threading.Lock()  # guards _refresh
_collecting = threading.Lock()  # one collection at a time
_refresh = {"thread": None}


def run(args, ok=(0,)):
    done = subprocess.run(
        args,
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=TIMEOUT,
    )
    if done.returncode not in ok:
        raise subprocess.CalledProcessError(done.returncode, args[0])
    return done.stdout


# ---- parsers (pure, tested with captured output) ------------------------------
def parse_df_device(raw):
    """/dev/disk3s5 from df -P output -> disk3s5."""
    line = raw.decode(errors="replace").strip().splitlines()[-1]
    device = line.split()[0]
    return device.removeprefix("/dev/")


def parse_mounts(raw):
    """{device: mount point} from mount output; snapshot mounts map to their volume."""
    found = {}
    for line in raw.decode(errors="replace").splitlines():
        match = re.match(r"^(?:\S+@)?/dev/(disk\d+s\d+)(?:s\d+)? on (.+?) \(", line)
        if match:
            found.setdefault(match.group(1), match.group(2))
    return found


def parse_container(raw, device, mounts):
    """The APFS container holding device, from diskutil apfs list -plist."""
    data = plistlib.loads(raw)
    for box in data.get("Containers", []):
        volumes = box.get("Volumes", [])
        if not any(v.get("DeviceIdentifier") == device for v in volumes):
            continue
        out = []
        for v in volumes:
            ident = v.get("DeviceIdentifier")
            roles = list(v.get("Roles") or [])
            mount = mounts.get(ident)
            found = owners.label(mount or "/Volumes/" + str(v.get("Name", "")))
            out.append(
                {
                    "name": v.get("Name"),
                    "device": ident,
                    "roles": roles,
                    "purpose": next((ROLES[r] for r in roles if r in ROLES), None),
                    "used": int(v.get("CapacityInUse") or 0),
                    "mount": mount,
                    "data": ident == device,
                    "label": found and found["label"],
                }
            )
        out.sort(key=lambda v: (not v["data"], -v["used"]))
        return {
            "device": box.get("ContainerReference"),
            "capacity": box.get("CapacityCeiling"),
            "free": box.get("CapacityFree"),
            "volumes": out,
            "others": sum(v["used"] for v in out if not v["data"]),
        }
    return None


def snapshot_date(name):
    match = re.search(r"(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})(\d{2})", name)
    if not match:
        return None
    y, mo, d, h, mi, s = (int(g) for g in match.groups())
    return int(time.mktime((y, mo, d, h, mi, s, 0, 0, -1)))


def parse_snapshots(listed, tm):
    """Snapshots from diskutil apfs listSnapshots -plist (all kinds) and
    tmutil listlocalsnapshots (Time Machine), merged by name."""
    found = {}
    if listed:
        for item in plistlib.loads(listed).get("Snapshots", []):
            name = item.get("SnapshotName") or item.get("Name")
            if name:
                found[name] = item.get("Purgeable")
    if tm:
        for line in tm.decode(errors="replace").splitlines():
            line = line.strip()
            if line and not line.endswith(":"):
                found.setdefault(line, None)
    return sorted(
        (
            {
                "name": name,
                "date": snapshot_date(name),
                "time_machine": name.startswith("com.apple.TimeMachine."),
                "purgeable": purgeable,
            }
            for name, purgeable in found.items()
        ),
        key=lambda s: (s["date"] or 0, s["name"]),
        reverse=True,
    )


def parse_swap(raw):
    """vm.swapusage: total = 2048.00M  used = 1024.25M  free = ...  (encrypted)"""
    text = raw.decode(errors="replace")
    scale = {"K": 2**10, "M": 2**20, "G": 2**30, "T": 2**40}
    values = {
        key: int(float(number) * scale[unit])
        for key, number, unit in re.findall(
            r"(total|used|free) = ([\d.]+)([KMGT])", text
        )
    }
    if "total" not in values:
        raise ValueError("Unexpected vm.swapusage output")
    return values | {"encrypted": "encrypted" in text}


def parse_lsof(raw, device, allocated=None):
    """Deleted files still open, from lsof +L1 -F output, on one device.
    Each file counts once however many processes hold it. lsof reports the
    logical size, which a sparse or truncated file exceeds on disk; bytes is
    the allocated size from allocated (inode -> bytes) when known, and
    allocated says which one it is."""
    allocated = allocated or {}
    files, command = {}, None
    for line in raw.split(b"\n"):
        fields = {f[:1]: f[1:] for f in line.split(b"\0") if f}
        if b"p" in fields:
            command = fields.get(b"c", b"").decode(errors="replace")
            continue
        if fields.get(b"t") != b"REG" or b"s" not in fields or b"D" not in fields:
            continue
        try:
            dev, inode, size = (
                int(fields[b"D"], 0),
                int(fields.get(b"i", b"0")),
                int(fields[b"s"]),
            )
        except ValueError:
            continue
        if dev == device:
            files.setdefault(
                (dev, inode),
                {
                    "path": space.from_disk(os.fsdecode(fields.get(b"n", b""))),
                    "bytes": allocated.get(inode, size),
                    "logical": size,
                    "allocated": inode in allocated,
                    "process": command,
                },
            )
    return sorted(files.values(), key=lambda f: -f["bytes"])


# ---- allocated size of open deleted files (libproc, own processes) ------------
class _FdInfo(ctypes.Structure):
    _fields_ = [("fd", ctypes.c_int32), ("type", ctypes.c_uint32)]


class _VnodeStat(ctypes.Structure):  # struct vinfo_stat
    _fields_ = [
        ("dev", ctypes.c_uint32),
        ("mode", ctypes.c_uint16),
        ("nlink", ctypes.c_uint16),
        ("ino", ctypes.c_uint64),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("times", ctypes.c_int64 * 8),
        ("size", ctypes.c_int64),
        ("blocks", ctypes.c_int64),
        ("blksize", ctypes.c_int32),
        ("flags", ctypes.c_uint32),
        ("gen", ctypes.c_uint32),
        ("rdev", ctypes.c_uint32),
        ("qspare", ctypes.c_int64 * 2),
    ]


class _VnodePath(ctypes.Structure):  # struct vnode_fdinfowithpath
    _fields_ = [
        ("fileinfo", ctypes.c_uint8 * 24),  # struct proc_fileinfo
        ("stat", _VnodeStat),
        ("type", ctypes.c_int),
        ("pad", ctypes.c_int),
        ("fsid", ctypes.c_int32 * 2),
        ("path", ctypes.c_char * 1024),
    ]


def open_allocated(device):
    """{inode: allocated bytes} of unlinked regular files on device held open
    through a file descriptor by processes this user may inspect. Files only
    mapped into memory have no descriptor and are missing here."""
    if ctypes.sizeof(_VnodePath) != 1200:  # PROC_PIDFDVNODEPATHINFO_SIZE
        raise ValueError("Unexpected libproc structure size")
    lib = ctypes.CDLL(LIBPROC, use_errno=True)
    lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.proc_pidinfo.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    lib.proc_pidfdinfo.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    pids = (ctypes.c_int * (lib.proc_listallpids(None, 0) + 256))()
    count = lib.proc_listallpids(pids, ctypes.sizeof(pids))
    if count <= 0:
        raise OSError("Could not list processes")
    fds = (_FdInfo * 2048)()
    info = _VnodePath()
    found = {}
    for pid in pids[:count]:
        size = ctypes.sizeof(fds)
        got = lib.proc_pidinfo(pid, 1, 0, fds, size)  # PROC_PIDLISTFDS
        while got >= size:  # possibly truncated: grow and ask again
            fds = (_FdInfo * (len(fds) * 2))()
            size = ctypes.sizeof(fds)
            got = lib.proc_pidinfo(pid, 1, 0, fds, size)
        for fd in fds[: max(0, got) // ctypes.sizeof(_FdInfo)]:
            if fd.type != 1:  # PROX_FDTYPE_VNODE
                continue
            # PROC_PIDFDVNODEPATHINFO
            if lib.proc_pidfdinfo(
                pid, fd.fd, 2, ctypes.byref(info), ctypes.sizeof(info)
            ) != ctypes.sizeof(info):
                continue
            stat = info.stat
            if stat.nlink == 0 and stat.dev == device and info.type == 1:  # VREG
                found[stat.ino] = stat.blocks * 512
    return found


# ---- probes -------------------------------------------------------------------
def important_capacity(path):
    """Free space for important use, which macOS reaches by purging caches and
    snapshots. None when CoreFoundation does not report it."""
    cf = ctypes.CDLL(CORE_FOUNDATION)
    cf.CFURLCreateFromFileSystemRepresentation.restype = ctypes.c_void_p
    cf.CFURLCreateFromFileSystemRepresentation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_long,
        ctypes.c_bool,
    ]
    cf.CFURLCopyResourcePropertyForKey.restype = ctypes.c_bool
    cf.CFURLCopyResourcePropertyForKey.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
    ]
    cf.CFGetTypeID.restype = ctypes.c_ulong
    cf.CFGetTypeID.argtypes = [ctypes.c_void_p]
    cf.CFNumberGetTypeID.restype = ctypes.c_ulong
    cf.CFNumberGetValue.restype = ctypes.c_bool
    cf.CFNumberGetValue.argtypes = [ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p]
    cf.CFRelease.argtypes = [ctypes.c_void_p]
    key = ctypes.c_void_p.in_dll(
        cf, "kCFURLVolumeAvailableCapacityForImportantUsageKey"
    )
    raw = os.fsencode(path)
    url = cf.CFURLCreateFromFileSystemRepresentation(None, raw, len(raw), True)
    if not url:
        return None
    try:
        value = ctypes.c_void_p()
        if not cf.CFURLCopyResourcePropertyForKey(url, key, ctypes.byref(value), None):
            return None
        if not value.value:
            return None
        try:
            if cf.CFGetTypeID(value) != cf.CFNumberGetTypeID():
                return None
            number = ctypes.c_int64()
            # kCFNumberSInt64Type
            if not cf.CFNumberGetValue(value, 4, ctypes.byref(number)):
                return None
            return number.value
        finally:
            cf.CFRelease(value)
    finally:
        cf.CFRelease(url)


def purgeable(path):
    important = important_capacity(path)
    if important is None:
        raise ValueError("Volume does not report capacity for important use")
    stats = os.statvfs(path)
    free = stats.f_bavail * stats.f_frsize
    return {"bytes": max(0, important - free), "important": important, "free": free}


def collect():
    """Run every probe once. A failing probe leaves its part empty and its
    message in errors; the others still report."""
    volume = space.DATA
    out, errors = {"updated": int(time.time())}, {}

    def attempt(key, probe):
        # Any failure, including odd output (IndexError, ExpatError), only
        # empties this part; the overview must still load.
        try:
            out[key] = probe()
        except Exception as exc:
            log.exception("Hidden-space probe %s failed", key)
            out[key] = None
            errors[key] = f"{type(exc).__name__}: {exc}"[:300]

    if LINUX:
        # No APFS container, snapshots or purgeable space on Linux: the device,
        # other mounts of the same file system and deleted files still open.
        import linux

        attempt("device", lambda: linux.device_name(volume))
        attempt("mounts", lambda: linux.shared_mounts(volume))
        attempt("open_deleted", lambda: linux.deleted_open(os.stat(volume).st_dev))
        out["errors"] = errors
        return out

    attempt("device", lambda: parse_df_device(run([DF, "-P", volume])))
    attempt("mounts", lambda: parse_mounts(run([MOUNT])))
    device, mounts = out["device"], out.pop("mounts") or {}
    if device:
        attempt(
            "container",
            lambda: parse_container(
                run([DISKUTIL, "apfs", "list", "-plist"]), device, mounts
            ),
        )

        def snapshots():
            found = {}
            for key, args in (
                ("listed", [DISKUTIL, "apfs", "listSnapshots", "-plist", device]),
                ("tm", [TMUTIL, "listlocalsnapshots", "/"]),
            ):
                try:
                    found[key] = run(args)
                except (OSError, subprocess.SubprocessError):
                    found[key] = None
            if not any(found.values()):
                raise OSError("Neither diskutil nor tmutil listed snapshots")
            return parse_snapshots(found["listed"], found["tm"])

        attempt("snapshots", snapshots)
    attempt("swap", lambda: parse_swap(run([SYSCTL, "vm.swapusage"])))
    attempt("purgeable", lambda: purgeable(volume))
    attempt("allocated", lambda: open_allocated(os.stat(volume).st_dev))
    allocated = out.pop("allocated") or {}
    # -b avoids calls that can block on a dead network mount; -w drops the
    # warnings that causes. lsof exits 1 when it finds nothing to list.
    attempt(
        "open_deleted",
        lambda: parse_lsof(
            run([LSOF, "-b", "-w", "-nP", "+L1", "-F", "pctsDin0"], ok=(0, 1)),
            os.stat(volume).st_dev,
            allocated,
        ),
    )
    out["errors"] = errors
    return out


# ---- cache --------------------------------------------------------------------
def load(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS hidden_space(id INTEGER PRIMARY KEY CHECK(id=1), ts INTEGER, value TEXT)"
    )
    row = conn.execute("SELECT value FROM hidden_space WHERE id=1").fetchone()
    if row is None:
        return None
    try:
        return json.loads(row[0])
    except ValueError:
        return None


def save(conn, probe):
    conn.execute(
        "INSERT OR REPLACE INTO hidden_space VALUES(1,?,?)",
        (probe["updated"], json.dumps(probe)),
    )


def cached():
    with db() as conn:
        return load(conn)


def fresh(probe):
    return probe is not None and 0 <= time.time() - probe.get("updated", 0) < TTL


def measure(refresh=True):
    """Collect and store probe results. Without refresh, another caller's
    fresh results are reused instead of measuring twice."""
    with _collecting:
        if not refresh:
            probe = cached()
            if fresh(probe):
                return probe
        probe = collect()
        with db() as conn:
            load(conn)
            save(conn, probe)
        return probe


def _background():
    try:
        measure(refresh=False)
    except Exception:
        log.exception("Hidden-space refresh failed")
    finally:
        with _lock:
            _refresh["thread"] = None


def probes(refresh=False):
    """Probe results. refresh measures now; otherwise stale results are
    returned at once while a background thread measures again, and only the
    very first call waits for a measurement."""
    if refresh:
        return measure()
    probe = cached()
    if probe is None:
        return measure(refresh=False)
    if not fresh(probe):
        with _lock:
            if _refresh["thread"] is None:
                worker = threading.Thread(
                    target=_background, name="hidden-space", daemon=True
                )
                _refresh["thread"] = worker
                worker.start()
    return probe


def wait_refresh(timeout=None):
    """Wait for a background refresh, if any (used by tests)."""
    with _lock:
        worker = _refresh["thread"]
    if worker is not None:
        worker.join(timeout)


# ---- ledger -------------------------------------------------------------------
# Unreadable folders worth naming first: your own data before caches.
PRIORITY = ("personal", "backup", "containers", "ai", "build", "cache", "tools")


def examples(denied):
    """Up to EXAMPLES unreadable folders, one per label (your data first),
    then the shallowest unlabelled ones. Labels resolve as everywhere else:
    the owner's and agents' as well as the built-ins, with label_source."""
    first = {}
    rest = []
    ordered = [{"path": p} for p in sorted(denied, key=lambda p: (p.count("/"), p))]
    for entry in labels.attach(ordered):
        if entry["label"] is None:
            rest.append({"path": entry["path"], "label": None, "label_source": None})
        elif entry["label"] not in first:
            first[entry["label"]] = entry
    rank = {c: i for i, c in enumerate(PRIORITY)}
    named = sorted(
        first.values(), key=lambda e: (rank.get(e["category"], len(rank)), e["path"])
    )
    out = [
        {"path": e["path"], "label": e["label"], "label_source": e["label_source"]}
        for e in named
    ]
    return (out + rest)[:EXAMPLES]


def open_part(opened, residual):
    """Deleted files still open. Sizes are allocated bytes where libproc gave
    them and lsof's logical size otherwise (marked by logical_bytes); the
    total never exceeds the residual it is part of."""
    part = {
        "key": "open_deleted",
        "label": "Deleted files still open",
        "bytes": None,
        "count": None,
        "files": [],
        "logical_bytes": None,
        "capped": False,
        "note": "Freed when the process closes them. Only your own processes are listed.",
    }
    if opened is None:
        return part
    total = sum(f["bytes"] for f in opened)
    part |= {
        "bytes": total,
        "count": len(opened),
        "files": opened[:5],
        "logical_bytes": sum(f["bytes"] for f in opened if not f.get("allocated")),
    }
    if residual is not None and total > residual:
        part |= {"bytes": residual, "capped": True}
    return part


def get(refresh=False):
    """The hidden-space ledger. Probe results are at most TTL seconds old
    unless refresh is set; the residual and the unreadable-folder facts come
    from the database at call time."""
    probe = probes(refresh)
    with db() as conn:
        sample = conn.execute(
            "SELECT ts,total,used,free FROM sample ORDER BY ts DESC LIMIT 1"
        ).fetchone()
        root = conn.execute(
            "SELECT bytes,attributed_bytes,unreadable FROM node WHERE path='/'"
        ).fetchone()
        denied = [r[0] for r in conn.execute("SELECT path FROM node WHERE kind='x'")]
        fda = conn.execute("SELECT value FROM health WHERE key='fda'").fetchone()
    used = sample["used"] if sample else None
    # Scanned space counts each block once: with clones counted in full the
    # scanned total would exceed what the files use and hide real hidden space.
    # Rows from before attributed sizes fall back to bytes until a full scan.
    attributed = root["attributed_bytes"] if root else None
    basis = "bytes" if root and attributed is None else "attributed"
    scanned = (root["bytes"] if attributed is None else attributed) if root else None
    residual = (
        max(0, used - scanned) if used is not None and scanned is not None else None
    )
    fda = fda[0] if fda else None

    picked = examples(denied)
    areas = collections.Counter(space.parent(p) for p in denied)
    locked = [
        {"key": p["key"], "label": p["label"], "path": p["path"]}
        for p in space.protected_state()
        if p["state"] == "locked"
    ]
    snaps = probe.get("snapshots")
    opened = probe.get("open_deleted")
    if LINUX:
        return linux_ledger(
            probe, sample, used, scanned, basis, residual, denied, root
        )
    parts = [
        {
            "key": "unreadable",
            "label": "Folders the scanner cannot read",
            "bytes": None,
            "count": len(denied),
            "items": root["unreadable"] if root else None,
            "fda": fda,
            "areas": [{"path": p, "count": n} for p, n in areas.most_common(5)],
            "examples": picked,
            "note": (
                "Sizes are unknown. Full Disk Access for the Diskline scanner opens most of them."
                if fda != "on"
                else "Sizes are unknown. These belong to root or other users."
            ),
        },
        {
            "key": "protected",
            "label": "Protected folders not scanned",
            "bytes": None,
            "count": len(locked),
            "folders": locked,
            "note": "Sizes are unknown until you allow them on the Space view.",
        },
        {
            "key": "snapshots",
            "label": "Local snapshots",
            "bytes": None,
            "count": None if snaps is None else len(snaps),
            "snapshots": snaps or [],
            "note": "macOS reports snapshot sizes only to root.",
        },
        open_part(opened, residual),
    ]
    known = sum(p["bytes"] or 0 for p in parts)
    parts.append(
        {
            "key": "unexplained",
            "label": "Still unexplained",
            "bytes": None if residual is None else max(0, residual - known),
            "note": "Most of it sits in the folders above that cannot be read; APFS metadata adds a little. Edited clones shift it: an edited copy of a family that still has full copies counts half its shared part on top of the family's data, which makes this smaller by that half; a file whose other copies were deleted while a local snapshot still holds them counts half of what it shares with the snapshot, which makes this larger.",
        }
    )
    swap = probe.get("swap")
    box = probe.get("container")
    if box and swap:
        for volume in box["volumes"]:
            if "VM" in volume["roles"]:
                volume["swap"] = swap
    result = {
        "updated": probe.get("updated"),
        "volume": space.DATA,
        "device": probe.get("device"),
        "sampled": sample["ts"] if sample else None,
        "used": used,
        "scanned": scanned,
        "scanned_basis": basis,
        "scanned_du": root["bytes"] if root else None,
        "residual": residual,
        "parts": parts,
        "purgeable": (probe.get("purgeable") or {"bytes": None})
        | {
            "note": "Space macOS frees on demand (caches, snapshots, iCloud copies). It is part of used space and can overlap the rows above or scanned folders."
        },
        "swap": swap,
        "container": box,
        "errors": probe.get("errors", {}),
    }
    # Each part says how sure it is and what Diskline saw (certainty.py).
    return certainty.hidden_space(result)


def linux_ledger(probe, sample, used, scanned, basis, residual, denied, root):
    """The Linux breakdown: used against scanned on the home file system, folders
    the scanner cannot read, other mounts of the same file system, and deleted
    files the user's processes still hold open."""
    areas = collections.Counter(space.parent(p) for p in denied)
    shared = probe.get("mounts")
    parts = [
        {
            "key": "unreadable",
            "label": "Folders the scanner cannot read",
            "bytes": None,
            "count": len(denied),
            "items": root["unreadable"] if root else None,
            "fda": None,
            "areas": [{"path": p, "count": n} for p, n in areas.most_common(5)],
            "examples": examples(denied),
            "note": "Sizes are unknown. These belong to root or other users.",
        },
        {
            "key": "mounts",
            "label": "Other mounts of this file system",
            "bytes": None,
            "count": None if shared is None else len(shared),
            "mounts": [
                {"point": m["point"], "root": m["root"], "type": m["type"]}
                for m in (shared or [])[:EXAMPLES]
            ],
            "note": "Bind mounts show a folder of this file system a second time; the scanner counts it once.",
        },
        open_part(probe.get("open_deleted"), residual),
    ]
    known = sum(p["bytes"] or 0 for p in parts)
    parts.append(
        {
            "key": "unexplained",
            "label": "Still unexplained",
            "bytes": None if residual is None else max(0, residual - known),
            "note": "Most of it sits in the folders above that cannot be read; file system metadata and the journal add some.",
        }
    )
    result = {
        "updated": probe.get("updated"),
        "volume": space.DATA,
        "device": probe.get("device"),
        "sampled": sample["ts"] if sample else None,
        "used": used,
        "scanned": scanned,
        "scanned_basis": basis,
        "scanned_du": root["bytes"] if root else None,
        "residual": residual,
        "parts": parts,
        "purgeable": None,
        "swap": None,
        "container": None,
        "errors": probe.get("errors", {}),
    }
    return certainty.hidden_space(result)
