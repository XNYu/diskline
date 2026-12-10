// The web views that show the dashboard's pages: the popover's /menubar and
// the window's /. They stay on the dashboard's origin; links that leave it
// open in the default browser. Pages talk to the app only through the
// "diskline" message handler, and only from that origin.
import AppKit
import WebKit

enum Route: Equatable {
    case allow, browser, cancel
}

enum Policy {
    /// What a navigation may do: stay on the dashboard, hand a link the owner
    /// clicked to the default browser, or nothing at all.
    static func route(_ url: URL?, config: Config, clicked: Bool) -> Route {
        guard let url else { return .cancel }
        if config.same(url) || url.absoluteString == "about:blank" { return .allow }
        if clicked, ["http", "https", "mailto"].contains(url.scheme?.lowercased() ?? "") {
            return .browser
        }
        return .cancel
    }

    /// Whether a message comes from the dashboard's own page.
    @MainActor
    static func trusted(_ origin: WKSecurityOrigin, config: Config) -> Bool {
        origin.`protocol` == config.base.scheme && origin.host == config.base.host
            && origin.port == config.base.port
    }
}

/// The window's web view under a transparent title bar: a press in the areas
/// the page marks as title bar (data-drag), outside its buttons, moves the
/// window and a double-click zooms or minimizes it as System Settings says,
/// as a press on a title bar does. Until the page reports its areas (or on
/// the offline page) the top band is title bar.
@MainActor
final class TitleBarWebView: WKWebView {
    var areas: [CGRect] = []
    var holes: [CGRect] = []
    var band: CGFloat = 0

    private func inTitleBar(_ event: NSEvent) -> Bool {
        let local = convert(event.locationInWindow, from: nil)
        let point = CGPoint(x: local.x, y: isFlipped ? local.y : bounds.height - local.y)
        if areas.isEmpty { return point.y < band }
        return areas.contains { $0.contains(point) } && !holes.contains { $0.contains(point) }
    }

    override func mouseDown(with event: NSEvent) {
        guard band > 0, let window, inTitleBar(event) else { return super.mouseDown(with: event) }
        if event.clickCount == 2 {
            switch UserDefaults.standard.string(forKey: "AppleActionOnDoubleClick") {
            case "Minimize": window.performMiniaturize(nil)
            case "None": break
            default: window.performZoom(nil)
            }
            return
        }
        window.performDrag(with: event)
    }

    /// Rectangles from the page: [x, y, width, height] in CSS pixels from the
    /// top left, at most limit of them.
    static func rects(_ value: Any?, limit: Int) -> [CGRect]? {
        guard let list = value as? [[Double]], list.count <= limit else { return nil }
        var found: [CGRect] = []
        for r in list {
            guard r.count == 4, r.allSatisfy({ $0.isFinite && abs($0) < 100_000 }), r[2] >= 0, r[3] >= 0 else { return nil }
            found.append(CGRect(x: r[0], y: r[1], width: r[2], height: r[3]))
        }
        return found
    }
}

/// Keeps WKUserContentController from retaining its handler's owner.
@MainActor
private final class WeakHandler: NSObject, WKScriptMessageHandler {
    weak var target: Web?
    init(_ target: Web) { self.target = target }
    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        target?.received(message)
    }
}

@MainActor
final class Web: NSObject, WKNavigationDelegate, WKUIDelegate {
    enum Role { case panel, window }

    let role: Role
    let view: WKWebView
    /// Messages from the page: an action name and its fields.
    var onMessage: ((String, [String: Any]) -> Void)?
    var onOffline: (() -> Void)?
    private(set) var offline = false
    private var wanted: URL?

    /// One store for both views, kept in memory: nothing is written under
    /// ~/Library/WebKit.
    static let store = WKWebsiteDataStore.nonPersistent()
    /// Set by --self-check only: a script run before the page's own.
    static var debugScript: String?
    /// Height of the window's title bar, which the page draws.
    static let titleBar: CGFloat = 52
    /// Where the window's Copy buttons write; --self-check uses a private one.
    static var pasteboard = NSPasteboard.general

    init(role: Role) {
        self.role = role
        let config = WKWebViewConfiguration()
        config.websiteDataStore = Web.store
        config.applicationNameForUserAgent = "Diskline"
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let controller = WKUserContentController()
        if let script = Web.debugScript {
            controller.addUserScript(WKUserScript(source: script, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        }
        if role == .window {
            // The dashboard's Copy buttons use the async clipboard; route them
            // to the pasteboard, which a web view may not offer.
            controller.addUserScript(
                WKUserScript(source: Web.clipboard, injectionTime: .atDocumentEnd, forMainFrameOnly: true))
            // The page draws the title bar: it leaves room for the window
            // buttons and marks the areas that move the window.
            controller.addUserScript(
                WKUserScript(
                    source: "document.documentElement.dataset.shell = 'mac'", injectionTime: .atDocumentStart,
                    forMainFrameOnly: true))
        }
        config.userContentController = controller
        let view = TitleBarWebView(frame: NSRect(x: 0, y: 0, width: 340, height: 520), configuration: config)
        view.band = role == .window ? Web.titleBar : 0
        self.view = view
        super.init()
        controller.add(WeakHandler(self), name: "diskline")
        view.navigationDelegate = self
        view.uiDelegate = self
        // No white flash before the page paints in dark mode.
        view.setValue(false, forKey: "drawsBackground")
        // The window swipes back and forward through the dashboard's views
        // and folders (hash changes); the popover has one page.
        view.allowsBackForwardNavigationGestures = role == .window
        view.allowsMagnification = role == .window
    }

    func load(_ url: URL) {
        (view as? TitleBarWebView)?.areas = []
        wanted = url
        offline = false
        view.load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15))
    }

    func retry() {
        if let wanted { load(wanted) }
    }

    fileprivate func received(_ message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame, Policy.trusted(message.frameInfo.securityOrigin, config: .current),
            let body = message.body as? [String: Any], let action = body["action"] as? String
        else { return }
        if action == "copy" {
            // Only the window's dashboard has Copy buttons (the clipboard
            // script above); the popover's page never writes the pasteboard.
            if role == .window, let text = body["text"] as? String, text.utf8.count <= 65536 {
                Web.pasteboard.clearContents()
                Web.pasteboard.setString(text, forType: .string)
            }
            return
        }
        if action == "drag" {
            // The window's title bar areas, sent again when the layout changes.
            if role == .window, let view = view as? TitleBarWebView,
                let areas = TitleBarWebView.rects(body["areas"], limit: 16),
                let holes = TitleBarWebView.rects(body["holes"], limit: 64)
            {
                view.areas = areas
                view.holes = holes
            }
            return
        }
        onMessage?(action, body)
    }

    // MARK: navigation

    func webView(
        _ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
        decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void
    ) {
        let url = action.request.url
        if url?.scheme == "diskline" {
            // Links on the offline page.
            if offline, action.targetFrame?.isMainFrame == true {
                if url?.absoluteString == "diskline:retry" { retry() }
                if url?.absoluteString == "diskline:quit" { NSApp.terminate(nil) }
            }
            decisionHandler(.cancel)
            return
        }
        let route = Policy.route(url, config: .current, clicked: action.navigationType == .linkActivated)
        if route == .browser, let url { NSWorkspace.shared.open(url) }
        decisionHandler(route == .allow ? .allow : .cancel)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error) {
        let error = error as NSError
        // Navigations refused above end here too.
        if error.domain == NSURLErrorDomain && error.code == NSURLErrorCancelled { return }
        if error.domain == "WebKitErrorDomain" && error.code == 102 { return }
        showOffline()
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        retry()
    }

    private func showOffline() {
        offline = true
        (view as? TitleBarWebView)?.areas = []
        view.loadHTMLString(Web.offlinePage, baseURL: nil)
        onOffline?()
    }

    // MARK: windows and dialogs

    func webView(
        _ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
        for action: WKNavigationAction, windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        // target=_blank and window.open: the dashboard in its window, anything
        // else in the browser. Never a second web view.
        if let url = action.request.url {
            if Config.current.same(url) {
                onMessage?("open", ["hash": url.fragment.map { "#" + $0 } ?? ""])
            } else if Policy.route(url, config: .current, clicked: true) == .browser {
                NSWorkspace.shared.open(url)
            }
        }
        return nil
    }

    func webView(
        _ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping @MainActor @Sendable () -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = message
        alert.addButton(withTitle: "OK")
        present(alert, in: webView) { _ in completionHandler() }
    }

    func webView(
        _ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping @MainActor @Sendable (Bool) -> Void
    ) {
        let alert = NSAlert()
        alert.messageText = message
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")
        present(alert, in: webView) { completionHandler($0 == .alertFirstButtonReturn) }
    }

    private func present(_ alert: NSAlert, in webView: WKWebView, done: @escaping @MainActor (NSApplication.ModalResponse) -> Void) {
        if let window = webView.window, window.isVisible, role == .window {
            alert.beginSheetModal(for: window) { response in MainActor.assumeIsolated { done(response) } }
        } else {
            done(alert.runModal())
        }
    }

    // MARK: pages

    static let clipboard = """
        (() => {
          const bridge = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.diskline;
          if (!bridge || !navigator.clipboard) return;
          navigator.clipboard.writeText = (text) => {
            bridge.postMessage({ action: "copy", text: String(text) });
            return Promise.resolve();
          };
        })();
        """

    static let offlinePage = """
        <!doctype html><html lang="en"><meta charset="utf-8"><meta name="color-scheme" content="light dark">
        <style>
        :root{font:13px -apple-system,BlinkMacSystemFont,sans-serif;color:#15241d;background:#fbfbf7}
        @media (prefers-color-scheme:dark){:root{color:#e9eee5;background:#1d211e}a{color:#d4ea8c}}
        body{margin:0;padding:18px 16px;text-align:center;-webkit-user-select:none}
        b{display:block;font-size:14px;margin-bottom:6px}p{margin:0 0 12px;color:#7d887f}
        a{color:#2c7a4c;font-weight:600;text-decoration:none;margin:0 8px}
        </style>
        <b>Diskline is not running</b><p>Start it with ./diskline install</p>
        <a href="diskline:retry">Try again</a><a href="diskline:quit">Quit</a></html>
        """
}
