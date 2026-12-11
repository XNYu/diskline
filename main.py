import argparse
import fcntl
import os
import signal
import threading

import storage


def serve(port):
    import cleanup
    from dashboard import Server, SocketServer
    from monitor import Collector

    lock = (storage.STATE / "collector.lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    collector = Collector()
    if storage.LINUX:
        # No network listener on Linux: a 0600 socket for an ssh forward.
        server = SocketServer(storage.STATE / "app.sock", port, collector.space)
    else:
        # The dashboard used to sit behind a Tunnel on this socket.
        (storage.STATE / "app.sock").unlink(missing_ok=True)
        server = Server(port, collector.space)
    with server:
        collector.start()
        worker = threading.Thread(
            target=cleanup.scheduler, args=(collector.stop,), daemon=True
        )
        worker.start()

        def stop(signum, frame):
            threading.Thread(target=server.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        try:
            server.serve_forever()
        finally:
            collector.close()
            worker.join(timeout=3)
    lock.close()


def port_number(text):
    value = int(text)
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError("must be 1 to 65535")
    return value


def need_size(text):
    if text == "auto":
        return text
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be auto or GiB, e.g. 40") from None
    if not 0 <= value <= 65536:
        raise argparse.ArgumentTypeError("must be 0 to 65536 GiB")
    return value


def main():
    # The command `run` starts keeps the caller's umask.
    umask = os.umask(0o077)
    parser = argparse.ArgumentParser(prog="diskline")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("mcp")
    commands.add_parser("status")
    run = commands.add_parser(
        "run",
        help="run a command and record its lowest free space",
        usage="diskline run [--label NAME] [--need auto|GiB] [--strict] -- COMMAND ...",
    )
    run.add_argument("--label", help="name for runs of this command (default: command@folder)")
    run.add_argument(
        "--need",
        type=need_size,
        help="check first: auto from earlier runs, or a size in GiB",
    )
    run.add_argument(
        "--strict",
        action="store_true",
        help="do not start when the check says free space first (exit 75)",
    )
    run.add_argument("command", nargs=argparse.REMAINDER)
    install = commands.add_parser("install")
    commands.add_parser("stop")
    commands.add_parser("open")
    server = commands.add_parser("serve")
    server.add_argument("--port", type=int)
    if storage.LINUX:
        install.add_argument(
            "--forward-port",
            type=port_number,
            help="local port of the ssh forward on the Mac (default 47812)",
        )
        commands.add_parser("ensure", help="start the monitor if it is not running")
        commands.add_parser(
            "socket-path", help="print the dashboard socket and its forward port"
        )
    else:  # the prebuilt scanner is a universal macOS build
        scanner = commands.add_parser(
            "build-scanner", help="regenerate native/prebuilt from native/probe.c"
        )
        scanner.add_argument(
            "--check",
            action="store_true",
            help="rebuild and compare with the committed prebuilt scanner",
        )
    remote = commands.add_parser(
        "remote", help="open a Linux host's dashboard through an ssh forward"
    )
    remote.add_argument(
        "host", help="ssh destination, e.g. an alias from ~/.ssh/config"
    )
    remote.add_argument("--port", type=port_number, help="local forward port")
    remote.add_argument(
        "--diskline",
        default="diskline/diskline",
        help="path of diskline on the host, relative to its home folder or absolute",
    )
    args = parser.parse_args()
    if args.action == "run":
        import headroom

        # Only the first `--` ends Diskline's options; the rest is the command's.
        command = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not command:
            run.error("no command given, e.g. diskline run -- make")
        # Arguments are checked before anything starts; once the command has
        # started, its result is the only one that counts.
        try:
            command, label = headroom.prepare(command, args.label)
        except ValueError as exc:
            run.error(str(exc))
        try:
            code, sig = headroom.run(command, label, args.need, args.strict, umask=umask)
        except KeyboardInterrupt:  # Ctrl-C during the check, before the command started
            code, sig = 128 + signal.SIGINT, signal.SIGINT
        headroom.exit_like(code, sig)
    if args.action == "remote":
        import remote as forward

        raise SystemExit(forward.run(args.host, args.port, args.diskline))
    if args.action == "ensure":  # cron runs this every 5 minutes: keep it light
        import linux

        linux.manage("ensure", storage.STATE, storage.PROJECT, None)
        return
    if args.action in ("install", "stop"):
        from install import manage

        manage(args.action, getattr(args, "forward_port", None))
        return
    if storage.LINUX and args.action in ("open", "socket-path"):
        from dashboard import linux_access

        access = linux_access()
        if args.action == "socket-path":
            print(access["socket"])
            print(access["port"])
        else:
            print(f"On the Mac, run: {access['remote']}")
            print(f"or: {access['forward']}")
            print(f"then open {access['url']}")
        return
    if args.action == "build-scanner":
        from install import build_scanner

        raise SystemExit(build_scanner(check=args.check))
    if args.action == "open":
        import subprocess

        from dashboard import url

        subprocess.run(["/usr/bin/open", url()], check=True)
        return
    storage.initialize()
    if args.action == "mcp":
        from agent import mcp

        mcp.run(transport="stdio")
    elif args.action == "serve":
        if storage.LINUX:
            import linux

            serve(args.port or linux.forward_port(storage.STATE))
        else:
            from dashboard import PORT

            serve(args.port or PORT)
    else:
        import json

        import space

        extra = {}
        if storage.LINUX:  # how to reach this host from the Mac
            from dashboard import linux_access

            extra["access"] = linux_access()
        print(
            json.dumps(
                storage.summary()
                | {"scan": space.scan_state(), "protected": space.protected_state()}
                | extra,
                ensure_ascii=False,
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
