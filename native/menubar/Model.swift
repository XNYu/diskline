// The menu bar item's state: what the label shows, whether the item is in the
// menu bar, and the popover's web view. It reads /api/menubar?view=label
// every 60 seconds, when the popover opens and when the dashboard says the
// setting changed. It never writes.
import AppKit
import SwiftUI
import WebKit
import notify

/// The fields of /api/menubar?view=label the label needs.
struct LabelStatus: Decodable, Sendable {
    struct Sample: Decodable, Sendable {
        let ts: Int
        let free: Int64
        let total: Int64
    }
    struct Alert: Decodable, Sendable {
        let kind: String
        let message: String
    }
    let shown: Bool
    let sample: Sample?
    let stale: Bool
    let alert: Alert?
    let scanning: Bool
}

@MainActor
final class Model: ObservableObject {
    static let shared = Model()
    static let notification = "local.diskline.menubar.changed"

    /// Whether the item is in the menu bar (MenuBarExtra isInserted).
    @Published private(set) var inserted: Bool
    @Published private(set) var label: NSImage
    @Published private(set) var panelHeight: CGFloat = 520
    @Published private(set) var summary = "Diskline"
    private(set) var status: LabelStatus?
    private(set) var reachable = false
    let panel = Web(role: .panel)
    private var timer: Timer?
    private var retry: Timer?
    private var token: Int32 = NOTIFY_TOKEN_INVALID
    private var started = false
    private var drawn = "—|false"
    private let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: config)
    }()

    /// The setting as last read, so a switched-off item does not flash at
    /// login or show while the service is not answering yet.
    private var lastShown: Bool

    private init() {
        lastShown = UserDefaults.standard.object(forKey: "shown") as? Bool ?? true
        inserted = lastShown
        label = LabelArt.image(text: "—", alert: false)
    }

    /// The menu bar's own changes to isInserted, such as the owner dragging
    /// the item out with Command held.
    func place(_ value: Bool) {
        if inserted != value { inserted = value }
    }

    func start() {
        guard !started else { return }
        started = true
        panel.onMessage = { [weak self] action, body in self?.message(action, body) }
        panel.onOffline = { [weak self] in self?.panelHeight = 130 }
        panel.load(Config.current.page("/menubar"))
        timer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { _ in
            MainActor.assumeIsolated { Model.shared.refresh() }
        }
        timer?.tolerance = 10
        notify_register_dispatch(Model.notification, &token, .main) { _ in
            MainActor.assumeIsolated { Model.shared.refresh() }
        }
        // The popover's window becomes key each time it opens.
        NotificationCenter.default.addObserver(forName: NSWindow.didBecomeKeyNotification, object: nil, queue: .main) {
            note in
            let window = note.object as? NSWindow
            MainActor.assumeIsolated {
                guard let window, window === Model.shared.panel.view.window else { return }
                Model.shared.opened()
            }
        }
        refresh()
    }

    /// The popover opened: fresh numbers in the label and the page.
    func opened() {
        refresh()
        if panel.offline {
            panel.retry()
        } else {
            panel.view.evaluateJavaScript("window.disklineRefresh && window.disklineRefresh()")
        }
    }

    func refresh() {
        Task { await self.fetch() }
    }

    private func request(client: String) -> URLRequest {
        var request = URLRequest(url: Config.current.page("/api/menubar").appending(queryItems: [
            URLQueryItem(name: "view", value: "label")
        ]))
        request.setValue(client, forHTTPHeaderField: "X-Diskline-Client")
        return request
    }

    private func fetch() async {
        do {
            let (data, response) = try await session.data(for: request(client: "menubar"))
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
            apply(try JSONDecoder().decode(LabelStatus.self, from: data))
        } catch {
            unreachable()
        }
    }

    private func apply(_ status: LabelStatus) {
        self.status = status
        reachable = true
        retry?.invalidate()
        lastShown = status.shown
        UserDefaults.standard.set(status.shown, forKey: "shown")
        guard status.shown else {
            // Switched off: leave the menu bar, and quit unless a window is open.
            place(false)
            if !Dashboard.shared.isOpen { NSApp.terminate(nil) }
            return
        }
        place(true)
        draw(status.sample.map { Format.short($0.free) } ?? "—", alert: status.alert != nil)
        if let sample = status.sample {
            let summary = "Diskline, \(Format.short(sample.free)) free" + (status.alert.map { ". \($0.message)" } ?? "")
            if summary != self.summary { self.summary = summary }
        }
    }

    /// A new label image only when its text or symbol changes.
    private func draw(_ text: String, alert: Bool) {
        let key = "\(text)|\(alert)"
        guard key != drawn else { return }
        drawn = key
        label = LabelArt.image(text: text, alert: alert)
    }

    /// The service did not answer (stopped, or still starting at login):
    /// keep the item with a dash and try again soon.
    private func unreachable() {
        reachable = false
        if lastShown { place(true) }
        draw("—", alert: false)
        summary = "Diskline service is not running"
        retry?.invalidate()
        retry = Timer.scheduledTimer(withTimeInterval: 15, repeats: false) { _ in
            MainActor.assumeIsolated { Model.shared.refresh() }
        }
    }

    /// Tell the service the app is going away, so the dashboard does not
    /// report it as running. Best effort: waits at most a second.
    func goodbye() {
        let done = DispatchSemaphore(value: 0)
        var request = request(client: "menubar-quit")
        request.timeoutInterval = 1
        session.dataTask(with: request) { _, _, _ in done.signal() }.resume()
        _ = done.wait(timeout: .now() + 1)
    }

    /// A dashboard window closed: back to the menu bar only, or quit when
    /// the item is switched off.
    func windowClosed() {
        if !inserted { NSApp.terminate(nil) }
    }

    private func message(_ action: String, _ body: [String: Any]) {
        switch action {
        case "open":
            closePanel()
            Dashboard.shared.open(hash: body["hash"] as? String ?? "")
        case "quit":
            NSApp.terminate(nil)
        case "height":
            if let value = body["value"] as? Double, value.isFinite {
                panelHeight = min(max(CGFloat(value), 160), 760)
            }
        default:
            break
        }
    }

    func closePanel() {
        panel.view.window?.orderOut(nil)
    }
}

/// The menu bar label: a template image of the disk symbol and free space,
/// drawn black and tinted by the menu bar for light, dark and tinted modes.
/// An alert swaps in the symbol with an exclamation badge; no color.
enum LabelArt {
    static let normal = "externaldrive"
    static let warning = "externaldrive.badge.exclamationmark"

    @MainActor
    static func symbol(alert: Bool) -> NSImage? {
        let config = NSImage.SymbolConfiguration(pointSize: 14, weight: .regular)
        let names = alert ? [warning, "exclamationmark.triangle"] : [normal, "internaldrive"]
        for name in names {
            if let image = NSImage(systemSymbolName: name, accessibilityDescription: nil)?.withSymbolConfiguration(config) {
                return image
            }
        }
        return nil
    }

    @MainActor
    static func image(text: String, alert: Bool) -> NSImage {
        let symbol = symbol(alert: alert)
        let font = NSFont.monospacedDigitSystemFont(ofSize: NSFont.menuBarFont(ofSize: 0).pointSize, weight: .regular)
        let words = NSAttributedString(string: text, attributes: [.font: font, .foregroundColor: NSColor.black])
        let textSize = words.size()
        let symbolSize = symbol?.size ?? .zero
        let gap: CGFloat = symbol == nil ? 0 : 4
        let size = NSSize(width: ceil(symbolSize.width + gap + textSize.width), height: 18)
        // Drawn when shown, at the scale of the menu bar's screen.
        let image = NSImage(size: size, flipped: false) { _ in
            symbol?.draw(
                in: NSRect(
                    x: 0, y: ((size.height - symbolSize.height) / 2).rounded(), width: symbolSize.width,
                    height: symbolSize.height))
            words.draw(at: NSPoint(x: symbolSize.width + gap, y: ((size.height - textSize.height) / 2).rounded()))
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = "Diskline, \(text) free"
        return image
    }
}
