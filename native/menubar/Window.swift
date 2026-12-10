// "Open Diskline": the full dashboard in a native window. While it is open
// the app is a regular app (Dock, Cmd-Tab, main menu); closing it returns
// the app to the menu bar. The window remembers its frame.
import AppKit
import WebKit

/// Cmd-W closes, Cmd-R reloads and the edit shortcuts reach the web view
/// whatever main menu SwiftUI installs (it owns NSApp.mainMenu and rebuilds
/// it when replaced, so the app does not set its own).
final class DashboardWindow: NSWindow {
    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        guard flags == .command || flags == [.command, .shift], let key = event.charactersIgnoringModifiers?.lowercased()
        else { return super.performKeyEquivalent(with: event) }
        let actions: [String: String] = [
            "x": "cut:", "c": "copy:", "v": "paste:", "a": "selectAll:", "z": flags.contains(.shift) ? "redo:" : "undo:",
        ]
        if key == "w", flags == .command {
            performClose(nil)
            return true
        }
        if key == "r", flags == .command {
            (delegate as? Dashboard)?.reload()
            return true
        }
        if let name = actions[key], NSApp.sendAction(Selector(name), to: nil, from: self) {
            return true
        }
        return super.performKeyEquivalent(with: event)
    }
}

@MainActor
final class Dashboard: NSObject, NSWindowDelegate {
    static let shared = Dashboard()

    private var window: DashboardWindow?
    private var web: Web?

    /// Open, minimized included, until it closes.
    var isOpen: Bool { window != nil }

    /// Show the dashboard, at hash ("#rules=menubar") when given.
    func open(hash: String) {
        if let window, let web {
            if !hash.isEmpty, !web.offline, Config.current.same(web.view.url) {
                // Navigate inside the page; it keeps its state.
                web.view.callAsyncJavaScript(
                    "location.hash = hash", arguments: ["hash": hash], in: nil, in: .page, completionHandler: nil)
            } else if web.offline {
                web.load(Config.current.page("/", hash: hash))
            }
            show(window)
            return
        }
        let web = Web(role: .window)
        web.onMessage = { action, body in
            if action == "open" { Dashboard.shared.open(hash: body["hash"] as? String ?? "") }
        }
        let window = DashboardWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1280, height: 820),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered, defer: false)
        window.title = "Diskline"
        // One bar: the page's sidebar and header run under a transparent
        // title bar, an empty unified toolbar gives it the height of the
        // page's header and centers the window buttons in it.
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.titlebarSeparatorStyle = .none
        window.toolbar = NSToolbar(identifier: "Diskline")
        window.toolbarStyle = .unified
        window.isReleasedWhenClosed = false
        window.isRestorable = false
        window.minSize = NSSize(width: 720, height: 480)
        window.contentView = web.view
        window.delegate = self
        window.tabbingMode = .disallowed
        window.center()
        // Restores the frame saved when the window last closed or moved.
        window.setFrameAutosaveName("Diskline dashboard")
        web.load(Config.current.page("/", hash: hash))
        self.window = window
        self.web = web
        show(window)
    }

    func reload() {
        if web?.offline == true { web?.retry() } else { web?.view.reload() }
    }

    private func show(_ window: NSWindow) {
        NSApp.setActivationPolicy(.regular)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate()
    }

    // In full screen the window buttons leave; the page takes their room back.
    func windowDidEnterFullScreen(_ notification: Notification) { fullScreen(true) }
    func windowDidExitFullScreen(_ notification: Notification) { fullScreen(false) }

    private func fullScreen(_ on: Bool) {
        web?.view.callAsyncJavaScript(
            "if (on) document.documentElement.dataset.fullscreen = ''; else delete document.documentElement.dataset.fullscreen",
            arguments: ["on": on], in: nil, in: .page, completionHandler: nil)
    }

    func windowWillClose(_ notification: Notification) {
        // Free the page and its web content process; the frame is saved.
        window?.saveFrame(usingName: "Diskline dashboard")
        window?.contentView = nil
        window = nil
        web = nil
        NSApp.setActivationPolicy(.accessory)
        // Let AppKit finish closing before a possible quit.
        DispatchQueue.main.async {
            MainActor.assumeIsolated { Model.shared.windowClosed() }
        }
    }
}
