// Diskline --self-check [--url http://127.0.0.1:PORT]
//
// Checks without UI: address rules, the navigation policy, label text and
// symbols, the bundle's Info.plist. With --url (a test server, never the
// installed service's port) it also loads /menubar in an off-screen web view
// and checks that the page renders without script errors, reports its height,
// that a POST from it passes the dashboard's Origin check, and that only the
// window's web view, not the popover's, writes the pasteboard.
import AppKit
import SwiftUI
import WebKit

@MainActor
enum SelfCheck {
    private static var failures: [String] = []
    private static var results: [String: Any] = [:]

    private static func expect(_ ok: Bool, _ what: String) {
        if !ok { failures.append(what) }
    }

    static func run(web: Bool) -> Int32 {
        let base = Config(base: URL(string: "http://127.0.0.1:47811")!, agent: false)
        for good in ["http://127.0.0.1:47811", "http://localhost:1", "http://127.0.0.1:47811/"] {
            expect(Config.loopback(URL(string: good)!), "loopback accepts \(good)")
        }
        for bad in [
            "https://127.0.0.1:47811", "http://example.com:80", "http://127.0.0.1", "http://127.0.0.1:1/x",
            "http://u@127.0.0.1:1", "http://127.0.0.2:47811", "http://127.0.0.1:1?q",
        ] {
            expect(!Config.loopback(URL(string: bad)!), "loopback refuses \(bad)")
        }
        let routes: [(String, Bool, Route)] = [
            ("http://127.0.0.1:47811/#rules", false, .allow),
            ("http://127.0.0.1:47811/menubar", true, .allow),
            ("about:blank", false, .allow),
            ("https://docs.brew.sh/Manpage", true, .browser),
            ("https://docs.brew.sh/Manpage", false, .cancel),
            ("http://127.0.0.1:9/", true, .browser),
            ("file:///etc/hosts", true, .cancel),
            ("javascript:alert(1)", true, .cancel),
            ("diskline:quit", true, .cancel),
        ]
        for (url, clicked, want) in routes {
            expect(Policy.route(URL(string: url), config: base, clicked: clicked) == want, "route \(url) clicked=\(clicked)")
        }
        // Hashes come from the page; none may stop the app.
        let hashes: [(String, String)] = [
            ("#rules=menubar", "#rules=menubar"),
            ("rules=menubar", "#rules=menubar"),
            ("#space=%2FUsers%2Fme%2FMy%20Files", "#space=%2FUsers%2Fme%2FMy%20Files"),
            ("#space=/Users/me/My Files", "#space=/Users/me/My%20Files"),
            ("#space=100%", "#space=100%25"),
            ("#space=%zz%4", "#space=%25zz%254"),
            ("#space=\u{e9}#x", "#space=%C3%A9%23x"),
            ("", ""),
            ("#", ""),
        ]
        for (hash, want) in hashes {
            let got = base.page("/", hash: hash).absoluteString
            expect(got == "http://127.0.0.1:47811/" + want, "page hash \(hash) is \(got)")
        }
        expect(base.page("/menubar").absoluteString == "http://127.0.0.1:47811/menubar", "page path")
        let gib: Int64 = 1 << 30
        let texts: [(Int64?, String)] = [
            (nil, "—"), (64 * gib + gib / 4, "64G"), (gib * 996 / 100, "10G"), (gib * 95 / 10, "9.5G"),
            (gib / 2, "512M"), (2048 * gib, "2.0T"), (12 * 1024 * gib, "12T"), (0, "0M"), (-5, "0M"),
        ]
        for (bytes, want) in texts {
            expect(Format.short(bytes) == want, "short \(String(describing: bytes)) is \(Format.short(bytes)), want \(want)")
        }
        for name in [LabelArt.normal, LabelArt.warning] {
            expect(NSImage(systemSymbolName: name, accessibilityDescription: nil) != nil, "SF Symbol \(name)")
        }
        for alert in [false, true] {
            let image = LabelArt.image(text: "64G", alert: alert)
            expect(image.isTemplate && image.size.width > 30 && image.size.height == 18, "label image alert=\(alert)")
        }
        expect(Mark.icon().size.width == 512, "app icon")
        let info = Bundle.main.infoDictionary ?? [:]
        if Bundle.main.bundleIdentifier != nil {
            expect(info["LSUIElement"] as? Bool == true, "LSUIElement")
            expect(info["CFBundleExecutable"] as? String == "Diskline", "CFBundleExecutable")
            let url = (info["DisklineURL"] as? String).flatMap(URL.init(string:))
            expect(url.map(Config.loopback) == true, "DisklineURL is loopback")
            results["bundle"] = Bundle.main.bundleIdentifier
            results["version"] = info["CFBundleShortVersionString"]
        }
        if web { page() }
        if let i = CommandLine.arguments.firstIndex(of: "--render"), i + 1 < CommandLine.arguments.count {
            render(into: URL(fileURLWithPath: CommandLine.arguments[i + 1]))
        }
        results["failures"] = failures
        results["ok"] = failures.isEmpty
        let data = try? JSONSerialization.data(withJSONObject: results, options: [.sortedKeys, .prettyPrinted])
        print(String(data: data ?? Data(), encoding: .utf8) ?? "{}")
        return failures.isEmpty ? 0 : 1
    }

    /// The label as a light and a dark menu bar tint it, as PNG files.
    private static func render(into folder: URL) {
        for (name, alert) in [("label", false), ("label-alert", true)] {
            let label = LabelArt.image(text: "64G", alert: alert)
            for (scheme, back, ink) in [
                ("light", NSColor(white: 0.93, alpha: 1), NSColor.black), ("dark", NSColor(white: 0.16, alpha: 1), NSColor.white),
            ] {
                let size = NSSize(width: label.size.width + 16, height: 24)
                let image = NSImage(size: size)
                image.lockFocus()
                back.setFill()
                NSRect(origin: .zero, size: size).fill()
                let tinted = NSImage(size: label.size)
                tinted.lockFocus()
                label.draw(at: .zero, from: .zero, operation: .sourceOver, fraction: 1)
                ink.set()
                NSRect(origin: .zero, size: label.size).fill(using: .sourceAtop)
                tinted.unlockFocus()
                tinted.draw(at: NSPoint(x: 8, y: 3), from: .zero, operation: .sourceOver, fraction: 1)
                image.unlockFocus()
                if let tiff = image.tiffRepresentation, let png = NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:]) {
                    try? png.write(to: folder.appendingPathComponent("\(name)-\(scheme).png"))
                }
            }
        }
    }

    /// Spin the run loop until done() or the deadline.
    private static func wait(_ seconds: Double, until done: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while !done() && Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        return done()
    }

    private static func evaluate(_ view: WKWebView, _ body: String) -> Any? {
        var value: Any?
        var finished = false
        view.callAsyncJavaScript(body, arguments: [:], in: nil, in: .page) { result in
            value = try? result.get()
            finished = true
        }
        _ = wait(10) { finished }
        return value
    }

    private static func page() {
        let config = Config.current
        // The installed service starts real scans; check against a test server only.
        guard config.base.port != 47811 else {
            failures.append("--url must name a test server, not the installed service")
            return
        }
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.prohibited)
        Web.debugScript = """
            window.__errors = [];
            addEventListener("error", (e) => __errors.push(String(e.message)));
            addEventListener("unhandledrejection", (e) => __errors.push(String(e.reason)));
            """
        let web = Web(role: .panel)
        var heights: [Double] = []
        var opened: [String] = []
        web.onMessage = { action, body in
            if action == "height", let value = body["value"] as? Double { heights.append(value) }
            if action == "open" { opened.append(body["hash"] as? String ?? "") }
        }
        // Lay the page out at the popover's width.
        let window = NSWindow(
            contentRect: NSRect(x: -4000, y: -4000, width: 340, height: 600), styleMask: [.borderless],
            backing: .buffered, defer: false)
        window.contentView = web.view
        web.load(config.page("/menubar"))
        let rendered = wait(15) {
            (evaluate(web.view, "return document.getElementById('free').textContent") as? String).map { $0 != "—" }
                ?? false
        }
        expect(rendered, "menubar page renders free space")
        expect(!web.offline, "menubar page loaded")
        _ = wait(3) { !heights.isEmpty }
        results["height"] = heights.last
        expect((heights.last ?? 0) > 250, "page reports its height")
        let facts = evaluate(
            web.view,
            """
            return {
              errors: window.__errors,
              free: document.getElementById("free").textContent,
              unit: document.getElementById("unit").textContent,
              day: document.getElementById("day").textContent,
              segments: document.getElementById("bar").children.length,
              rows: document.querySelectorAll(".mb-row").length,
              quit: !document.getElementById("quit").hidden,
              overflow: document.documentElement.scrollWidth > innerWidth,
              width: innerWidth,
            };
            """) as? [String: Any] ?? [:]
        results["page"] = facts
        expect((facts["errors"] as? [Any])?.isEmpty == true, "no script errors")
        expect(facts["quit"] as? Bool == true, "Quit shows in the shell")
        expect(facts["overflow"] as? Bool == false, "no horizontal overflow")
        // A write from the page carries the dashboard's Origin: a test server
        // without a monitor answers 400, the Origin check would answer 403.
        let scan = evaluate(
            web.view,
            """
            const r = await fetch("/api/scan", {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
            return [r.status, (await r.json()).error || ""];
            """) as? [Any]
        results["scan"] = scan
        expect((scan?.first as? Int).map { $0 != 403 } == true, "POST from the page passes the Origin check")
        _ = evaluate(web.view, "document.getElementById('open').click(); return true")
        expect(wait(2) { !opened.isEmpty }, "Open Diskline reaches the app")
        copy(from: web, window: window)
        window.contentView = nil
    }

    /// Only the window's web view may write the pasteboard: a copy message
    /// from the popover's page is dropped. Uses a private pasteboard, never
    /// the owner's clipboard.
    private static func copy(from panel: Web, window: NSWindow) {
        let board = NSPasteboard(name: NSPasteboard.Name("local.diskline.selfcheck.\(getpid())"))
        board.clearContents()
        Web.pasteboard = board
        defer {
            board.releaseGlobally()
            Web.pasteboard = .general
        }
        _ = evaluate(
            panel.view,
            "window.webkit.messageHandlers.diskline.postMessage({action: 'copy', text: 'popover'}); return true")
        let leaked = wait(1) { board.string(forType: .string) != nil }
        expect(!leaked, "the popover's page cannot write the pasteboard")
        let shell = Web(role: .window)
        window.contentView = shell.view
        let page = Config.current.page("/menubar")
        shell.load(page)
        let ready = wait(15) { shell.view.url == page && !shell.view.isLoading }
        expect(ready && !shell.offline, "window web view loads")
        _ = evaluate(shell.view, "await navigator.clipboard.writeText('window'); return true")
        _ = wait(2) { board.string(forType: .string) != nil }
        let copied = board.string(forType: .string)
        results["copy"] = copied ?? NSNull()
        expect(copied == "window", "only the window's Copy reaches the pasteboard, got \(copied ?? "nothing")")
    }
}

/// Diskline --smoke --url http://127.0.0.1:PORT (a test server): runs the
/// real app for about ten seconds: checks the status item, lays out the
/// popover's content (MenuBarExtra opens its window only for real clicks),
/// opens the window from the page's Open Diskline, closes it, prints what it
/// saw and quits through the page's Quit.
@MainActor
enum Smoke {
    private static var seen: [String: Any] = [:]

    static func start() {
        guard Config.current.base.port != 47811 else {
            print("--smoke needs --url with a test server")
            exit(64)
        }
        after(3) { popover() }
    }

    private static func after(_ seconds: Double, _ step: @escaping @MainActor () -> Void) {
        Timer.scheduledTimer(withTimeInterval: seconds, repeats: false) { _ in MainActor.assumeIsolated { step() } }
    }

    private static func views(_ view: NSView) -> [NSView] {
        [view] + view.subviews.flatMap(views)
    }

    private static func popover() {
        let bar = NSApp.windows.filter { String(describing: type(of: $0)).contains("StatusBar") }
        // The item shown in a menu bar; the others are off-screen copies.
        let mine = bar.first { window in NSScreen.screens.contains { $0.frame.intersects(window.frame) } } ?? bar.first
        let button = mine.flatMap { $0.contentView }.map(views)?.compactMap { $0 as? NSStatusBarButton }.first
        seen["statusItem"] = [
            "found": button != nil,
            "width": button?.frame.width ?? 0,
            "imageTemplate": button?.image?.isTemplate ?? false,
            "imageWidth": button?.image?.size.width ?? 0,
            "inserted": Model.shared.inserted,
            "summary": Model.shared.summary,
        ]
        // MenuBarExtra opens its window only for real clicks (its button has
        // no action), so lay the popover's content out the same way instead.
        let host = NSHostingView(rootView: Panel(model: Model.shared))
        let window = NSWindow(
            contentRect: NSRect(x: -4000, y: -4000, width: 340, height: 600), styleMask: [.borderless],
            backing: .buffered, defer: false)
        window.contentView = host
        window.orderFrontRegardless()
        smokeHost = window
        after(2.5) { opened() }
    }

    private static var smokeHost: NSWindow?

    private static func opened() {
        smokeHost?.layoutIfNeeded()
        let window = Model.shared.panel.view.window
        seen["panel"] = [
            "visible": window?.isVisible ?? false,
            "width": window?.frame.width ?? 0,
            "height": window?.frame.height ?? 0,
            "pageHeight": Model.shared.panelHeight,
            "webFrame": "\(Int(Model.shared.panel.view.frame.width))x\(Int(Model.shared.panel.view.frame.height))",
            "fitting": "\(Int(smokeHost?.contentView?.fittingSize.width ?? 0))x\(Int(smokeHost?.contentView?.fittingSize.height ?? 0))",
            "url": Model.shared.panel.view.url?.absoluteString ?? "",
        ]
        Model.shared.panel.view.evaluateJavaScript("document.getElementById('open').click()")
        smokeHost?.orderOut(nil)
        after(3) { dashboard() }
    }

    private static func dashboard() {
        let window = NSApp.windows.first { $0 is DashboardWindow }
        seen["window"] = [
            "open": Dashboard.shared.isOpen,
            "visible": window?.isVisible ?? false,
            "title": window?.title ?? "",
            "regular": NSApp.activationPolicy() == .regular,
            "popoverClosed": Model.shared.panel.view.window?.isVisible != true,
            "menus": NSApp.mainMenu?.items.map(\.title) ?? [],
            "close": NSApp.mainMenu?.item(withTitle: "Window")?.submenu?.item(withTitle: "Close Window")?.keyEquivalent ?? "",
            "url": (window?.contentView as? WKWebView)?.url?.absoluteString ?? "",
            "autosave": window?.frameAutosaveName ?? "",
        ]
        window?.performClose(nil)
        after(1) { closed() }
    }

    private static func closed() {
        seen["afterClose"] = [
            "open": Dashboard.shared.isOpen,
            "accessory": NSApp.activationPolicy() == .accessory,
            "running": true,
        ]
        let data = try? JSONSerialization.data(withJSONObject: seen, options: [.sortedKeys, .prettyPrinted])
        print(String(data: data ?? Data(), encoding: .utf8) ?? "{}")
        fflush(stdout)
        // Quit the way the owner does, from the popover.
        Model.shared.panel.view.evaluateJavaScript("document.getElementById('quit').click()")
    }
}
