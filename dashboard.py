from __future__ import annotations

import contextlib
import json
import logging
import os
import socketserver
import sqlite3
import stat
import subprocess
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

import alerts
import claims
import cleanup
import duplicates
import headroom
import labels
import ledger
import menubar
import sessions
import space
import storage
import trash

HOST = "127.0.0.1"
PORT = int(os.environ.get("DISKLINE_PORT", "47811"))


def url(port=PORT):
    return f"http://{HOST}:{port}"


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """The dashboard listens on loopback only, so it is reachable from this Mac
    and nowhere else. Requests must name the dashboard in Host, which refuses
    pages that rebind their own DNS name to 127.0.0.1; writes must also carry
    the dashboard's own Origin."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port=PORT, tracker=None):
        self.tracker = tracker
        self.reviews = cleanup.Reviews()
        # When the menu bar app last asked for its label: whether it runs.
        self.menubar_seen = None
        super().__init__((HOST, port), Handler)
        port = self.server_address[1]
        self.url = url(port)
        self.hosts = {f"{HOST}:{port}", f"localhost:{port}"}
        self.origins = {"http://" + host for host in self.hosts}


class SocketServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """Linux: no network listener at all. The dashboard answers only on a 0600
    Unix socket in Diskline's 0700 state folder; the owner reaches it from the
    Mac through an ssh local forward to 127.0.0.1:<port>. Host and Origin must
    name exactly that forwarded loopback port, as on the Mac."""

    daemon_threads = True
    bound = False

    def __init__(self, path, port, tracker=None):
        self.tracker = tracker
        self.reviews = cleanup.Reviews()
        path = str(path)
        with contextlib.suppress(FileNotFoundError):
            if stat.S_ISSOCK(os.lstat(path).st_mode):
                os.unlink(path)  # left by a monitor that did not stop cleanly
        super().__init__(path, Handler)
        os.chmod(path, 0o600)
        self.url = url(port)
        self.hosts = {f"{HOST}:{port}", f"localhost:{port}"}
        self.origins = {"http://" + host for host in self.hosts}

    def server_bind(self):
        super().server_bind()
        self.bound = True

    def server_close(self):
        super().server_close()
        if self.bound:  # only the socket this server made, never a file in its way
            with contextlib.suppress(OSError):
                os.unlink(self.server_address)


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def log_message(self, format, *args):
        pass

    def reply(self, code, payload, mime="application/json; charset=utf-8"):
        if not isinstance(payload, bytes):
            payload = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self.known_host():
            return None
        parts = urlsplit(self.path)
        args = parse_qs(parts.query)
        try:
            one = lambda key, default: args.get(key, [default])[0]
            if parts.path == "/api/overview":
                hours = int(one("hours", "24"))
                mode = one("mode", "interval")
                top = home = None
                with contextlib.suppress(ValueError):
                    top = space.folder("/", "24h", 12, 1)
                    home = space.folder("~", "24h", 12, 1)
                hidden = None
                # The hidden-space ledger is extra detail; the overview works
                # without it, whatever went wrong.
                try:
                    hidden = ledger.get()
                except Exception:
                    logging.getLogger(__name__).exception("Hidden space failed")
                # Replaced or moved entries with little net change are not
                # news here; drop them before taking the top entries.
                changes = space.changes("24h", 40)
                changes["sources"] = [
                    s
                    for s in changes["sources"]
                    if not s.get("change") or abs(s["delta"]) >= space.CHANGE_FLOOR
                ][:8]
                return self.reply(
                    200,
                    {
                        "summary": storage.summary(),
                        "scan": space.scan_state(self.server.tracker),
                        "trend": storage.trend(hours),
                        # The card's Agents mode ranks agent sessions instead.
                        "writers": [] if mode == "agents" else storage.writers(mode, 8),
                        "sessions": sessions.listing("24h", 8) if mode == "agents" else None,
                        "top": top,
                        "home": home,
                        "changes": changes,
                        "files": space.largest_files(8),
                        "protected": space.protected_state(),
                        "forecast": alerts.forecast(),
                        "digest": alerts.latest_digest(),
                        "alerts": alerts.recent(5),
                        "hidden": hidden,
                    },
                )
            if parts.path == "/api/sessions":
                return self.reply(200, sessions.listing(one("window", "24h"), 12))
            if parts.path == "/api/alerts":
                return self.reply(
                    200,
                    {
                        "settings": alerts.settings(),
                        "fields": alerts.fields(),
                        "alerts": alerts.recent(20),
                        "active": alerts.active_conditions(),
                    },
                )
            if parts.path == "/api/runs":
                # Runs of `diskline run` and the headroom check for one label
                # (the latest run's when none is asked for).
                known = headroom.labels_seen()
                chosen = one("label", None) or (known[0]["label"] if known else None)
                return self.reply(
                    200,
                    {
                        "runs": headroom.runs(None, 6),
                        "labels": known,
                        "check": headroom.check(chosen) if chosen else None,
                        "interval": headroom.INTERVAL,
                    },
                )
            if parts.path == "/api/digest":
                # Built now from current data; only the weekly digest is stored.
                return self.reply(200, {"digest": alerts.build_digest()})
            if parts.path == "/api/status":
                return self.reply(
                    200,
                    {
                        "summary": storage.summary(),
                        "scan": space.scan_state(self.server.tracker),
                        "failing": cleanup.failing(),
                    },
                )
            if parts.path == "/api/space":
                wanted = labels.check_filter(one("category", None))
                data = space.folder(one("path", "/"), one("window", "24h"), 120, 3)
                for item in (data["node"], *data["children"]):
                    item["deletable"] = item["kind"] in "df" and trash.allowed(
                        item["path"]
                    )
                # Chips count every listed child; the list shows the chosen ones.
                data["label_counts"] = labels.counts(data["children"])
                data["label_total"] = len(data["children"])
                data["filter"] = wanted
                data["children"] = [
                    k for k in data["children"] if labels.matches(k, wanted)
                ]
                return self.reply(
                    200,
                    data
                    | {
                        "protected": space.protected_state(),
                        "scan": space.scan_state(self.server.tracker),
                    },
                )
            if parts.path == "/api/changes":
                wanted = labels.check_filter(one("category", None))
                data = space.changes(one("window", "24h"), 40)
                # Synthetic rows count under All only, in no category chip.
                data["label_counts"] = labels.counts(data["sources"])
                data["label_total"] = len(data["sources"])
                data["filter"] = wanted
                data["sources"] = [
                    s for s in data["sources"] if labels.matches(s, wanted)
                ]
                # Rule runs that freed space in the period: the page names
                # the folders they emptied as cleaned by that rule.
                since = int(time.time()) - space.window_seconds(data["window"])
                return self.reply(
                    200,
                    data
                    | {
                        "active": space.active(12),
                        "scan": space.scan_state(self.server.tracker),
                        "cleaned": cleanup.freed(since),
                        "scopes": cleanup.scope_list(),
                        "storage": storage.summary()["current"],
                    },
                )
            if parts.path == "/api/history":
                data = space.history(one("path", "/"), int(one("days", "30")))
                node = data["node"]
                data["deletable"] = (
                    bool(node) and node["kind"] in "df" and trash.allowed(data["path"])
                )
                data["label"] = labels.lookup(data["path"])
                data["labelable"] = bool(node) and node["kind"] in labels.FOLDER_KINDS
                return self.reply(200, data)
            if parts.path == "/api/labels":
                return self.reply(
                    200,
                    {
                        "labels": labels.listing(
                            one("category", None) or None, one("source", None) or None
                        ),
                        "categories": labels.categories(),
                        "agent_changes": labels.agent_changes(),
                    },
                )
            if parts.path == "/api/duplicates":
                return self.reply(200, duplicates.overview(one("under", "~"), 100))
            if parts.path == "/api/files":
                return self.reply(200, space.largest_files(40, one("path", "/")))
            if parts.path == "/api/rules":
                return self.reply(
                    200,
                    {
                        "rules": cleanup.rule_list(),
                        "scopes": cleanup.scope_list(),
                        "history": cleanup.history(),
                        "came_back": alerts.came_back(),
                        "failing": cleanup.failing(),
                        "queued": cleanup.queued(),
                        "last_runs": cleanup.last_runs(),
                        "freed": cleanup.freed(int(time.time()) - 7 * 86400),
                    },
                )
            if parts.path == "/api/menubar":
                view = one("view", "panel")
                if view not in ("panel", "label"):
                    raise ValueError("Unknown view")
                # The app's own label requests say whether it runs; the
                # dashboard's requests for the setting do not count.
                client = self.headers.get("X-Diskline-Client")
                if view == "label" and client == "menubar":
                    self.server.menubar_seen = int(time.time())
                elif view == "label" and client == "menubar-quit":
                    self.server.menubar_seen = None
                data = menubar.status(self.server.tracker, brief=view == "label")
                data["app"] = {
                    "installed": menubar.app_path().is_dir(),
                    "seen": self.server.menubar_seen,
                    "running": self.server.menubar_seen is not None
                    and time.time() - self.server.menubar_seen < menubar.SEEN_FOR,
                }
                return self.reply(200, data)
            if parts.path == "/api/agent":
                return self.reply(200, {"removal": storage.agent_removal()})
            if parts.path == "/api/claims":
                # Read only: reclaiming is the Trash preview and its token. Cached
                # for 30 s, so an open page does not run lsof and git again and again.
                state = one("state", None) or None
                return self.reply(200, claims.cached_listing(state, 200))
            if parts.path == "/api/mcp":
                if storage.LINUX:  # an MCP client on the Mac runs it over ssh
                    return self.reply(200, linux_access()["mcp"])
                return self.reply(
                    200,
                    {
                        "mcpServers": {
                            "diskline": {
                                "command": str(storage.PROJECT / "diskline"),
                                "args": ["mcp"],
                            }
                        }
                    },
                )
            assets = {
                "/": ("index.html", "text/html"),
                "/tokens.css": ("tokens.css", "text/css"),
                "/app.css": ("app.css", "text/css"),
                "/space.css": ("space.css", "text/css"),
                "/rules.css": ("rules.css", "text/css"),
                "/app.js": ("app.js", "text/javascript"),
                "/mark.svg": ("mark.svg", "image/svg+xml"),
                # The menu bar app's popover.
                "/menubar": ("menubar.html", "text/html"),
                "/menubar.css": ("menubar.css", "text/css"),
                "/menubar.js": ("menubar.js", "text/javascript"),
            }
            if parts.path in assets:
                name, mime = assets[parts.path]
                return self.reply(
                    200,
                    (storage.PROJECT / "web" / name).read_bytes(),
                    mime + "; charset=utf-8",
                )
            self.reply(404, {"error": "Not found"})
        except (KeyError, ValueError, TypeError) as exc:
            self.reply(400, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError):
            self.reply(503, {"error": "Data is temporarily unavailable"})

    def known_host(self):
        if self.headers.get("Host") in self.server.hosts:
            return True
        self.reply(421, {"error": "Invalid host name"})
        return False

    def do_POST(self):
        if not self.known_host():
            return None
        if (
            self.headers.get("Origin") not in self.server.origins
            or self.headers.get_content_type() != "application/json"
        ):
            return self.reply(403, {"error": "Origin check failed"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 65536:
                raise ValueError("Invalid request length")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise TypeError("Invalid request format")
            if self.path == "/api/rule/save":
                result = cleanup.save_rule(**data)
            elif self.path == "/api/rule/preview":
                result = cleanup.preview(data["rule_id"])
                result["review_token"] = self.server.reviews.issue(result["rule"])
            elif self.path == "/api/rule/enable":
                self.server.reviews.consume(
                    data["review_token"], data["rule_id"], data["version"]
                )
                result = cleanup.set_enabled(data["rule_id"], data["version"], True)
            elif self.path == "/api/rule/pause":
                result = cleanup.set_enabled(data["rule_id"], data["version"], False)
            elif self.path == "/api/rule/delete":
                result = cleanup.delete_rule(data["rule_id"], data["version"])
            elif self.path == "/api/cleanup/run":
                if not self.server.tracker:
                    raise ValueError("Monitor service is not running")
                result = cleanup.run_now(data["rule_id"])
            elif self.path == "/api/scan":
                if not self.server.tracker:
                    raise ValueError("Monitor service is not running")
                self.server.tracker.request_full()
                result = {"requested": True}
            elif self.path == "/api/refresh":
                if not self.server.tracker:
                    raise ValueError("Monitor service is not running")
                at = int(time.time())
                path = self.server.tracker.refresh(data["path"])
                result = {"requested": True, "path": path, "at": at}
            elif self.path == "/api/duplicates/run":
                under = data.get("under", "~")
                if not isinstance(under, str):
                    raise TypeError("Invalid folder")
                result = duplicates.start(under)
            elif self.path == "/api/trash/preview":
                result = trash.preview(data["paths"], data.get("keep"), data.get("expected"))
            elif self.path == "/api/trash":
                result = trash.execute(data["token"], self.server.tracker)
            elif self.path == "/api/fda/open":
                space.open_fda_settings()
                result = {"opened": True}
            elif self.path == "/api/fda/check":
                if storage.LINUX:
                    raise ValueError("Full Disk Access is a macOS setting")
                if not self.server.tracker:
                    raise ValueError("Monitor service is not running")
                self.server.tracker.check_now()
                result = {"requested": True}
            elif self.path == "/api/protected":
                keys, allow = data["keys"], data["allow"]
                space.set_protected(keys, allow)
                if self.server.tracker:
                    self.server.tracker.wake.set()
                result = {"protected": space.protected_state()}
            elif self.path == "/api/agent/settings":
                result = {"removal": storage.set_agent_removal(data["removal"])}
            elif self.path == "/api/alerts/settings":
                result = {"settings": alerts.save_settings(data)}
            elif self.path == "/api/label":
                result = labels.set_label(
                    data["path"], data["label"], data["category"], data.get("note")
                )
            elif self.path == "/api/label/remove":
                result = labels.remove_label(data["path"])
            elif self.path == "/api/label/undo":
                result = labels.undo(data["id"])
            elif self.path == "/api/menubar/settings":
                result = {"shown": menubar.set_shown(data["shown"])}
            else:
                return self.reply(404, {"error": "Unknown action"})
            self.reply(200, result)
        except (ValueError, TypeError, KeyError) as exc:
            self.reply(400, {"error": str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (OSError, RuntimeError, sqlite3.Error, subprocess.SubprocessError):
            self.reply(503, {"error": "Action did not finish. Refresh and try again."})


def linux_access():
    """How a Mac reaches this Linux host: ssh forward, URL and MCP config."""
    import linux

    return linux.access(
        storage.STATE,
        storage.PROJECT,
        linux.forward_port(storage.STATE),
        storage.HOME_LINK,
        str(storage.HOME),
    )
