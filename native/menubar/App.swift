// Diskline's menu bar item: a thin native shell around the dashboard.
//
// The popover (MenuBarExtra .window) shows the dashboard's /menubar page and
// "Open Diskline" shows / in a window; both pages come from the local service
// at Config.current.base. The launchd job local.diskline.menubar starts the
// app at login with --agent and restarts it only after a crash, so Quit lasts
// until the next login. See docs/menubar.md.
import AppKit
import SwiftUI

@main
enum Main {
    static func main() {
        let args = CommandLine.arguments
        if args.contains("--self-check") {
            exit(MainActor.assumeIsolated { SelfCheck.run(web: args.contains("--url")) })
        }
        DisklineApp.main()
    }
}

struct DisklineApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @ObservedObject private var model = Model.shared

    var body: some Scene {
        // SwiftUI writes this binding back on every update; storing only real
        // changes keeps it from republishing the model in a loop.
        MenuBarExtra(isInserted: Binding(get: { model.inserted }, set: { model.place($0) })) {
            Panel(model: model)
        } label: {
            Image(nsImage: model.label)
                .accessibilityLabel(Text(model.summary))
        }
        .menuBarExtraStyle(.window)
        .commands {
            // A menu bar app gets no File menu; the window still closes with Cmd-W.
            CommandGroup(before: .windowArrangement) {
                Button("Close Window") { NSApp.keyWindow?.performClose(nil) }
                    .keyboardShortcut("w")
                Divider()
            }
        }
    }
}

/// The popover: the /menubar page, sized to its content.
struct Panel: View {
    @ObservedObject var model: Model

    var body: some View {
        WebPanel(view: model.panel.view)
            .frame(width: 340, height: model.panelHeight)
    }
}

struct WebPanel: NSViewRepresentable {
    let view: NSView
    func makeNSView(context: Context) -> NSView { view }
    func updateNSView(_ nsView: NSView, context: Context) {}
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var signals: [DispatchSourceSignal] = []

    func applicationWillFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        // One app at a time: a second copy (the launchd job kicked while the
        // owner had opened the app by hand) leaves quietly.
        let others = NSRunningApplication.runningApplications(
            withBundleIdentifier: Bundle.main.bundleIdentifier ?? "local.diskline.app"
        ).filter { $0.processIdentifier != getpid() }
        if !others.isEmpty {
            if !Config.current.agent { others[0].activate() }
            exit(0)
        }
        NSApp.applicationIconImage = Mark.icon()
        // launchctl bootout and ./diskline stop send SIGTERM: quit cleanly, so
        // launchd sees a successful exit and does not start the app again.
        for number in [SIGTERM, SIGINT, SIGHUP] {
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
            source.setEventHandler { MainActor.assumeIsolated { NSApp.terminate(nil) } }
            source.resume()
            signals.append(source)
        }
        Model.shared.start()
        if CommandLine.arguments.contains("--smoke") {
            Smoke.start()
        } else if !Config.current.agent {
            // Opened by hand (Finder, Spotlight): show the dashboard too.
            Dashboard.shared.open(hash: "")
        }
    }

    /// Opening the app again while it runs shows the dashboard.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        Dashboard.shared.open(hash: "")
        return false
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationWillTerminate(_ notification: Notification) {
        // Synchronous on purpose: terminate can be called from a task on the
        // main actor, where an asynchronous goodbye would never run.
        Model.shared.goodbye()
    }
}

/// The Diskline mark (web/mark.svg) for the Dock and Cmd-Tab while the
/// window is open: three lime layers on forest green.
enum Mark {
    @MainActor
    static func icon(size: CGFloat = 512) -> NSImage {
        let image = NSImage(size: NSSize(width: size, height: size))
        image.lockFocus()
        // Apple's icon grid: the tile fills about 80% of the canvas.
        let inset = size * 0.1
        let unit = (size - 2 * inset) / 40
        let transform = NSAffineTransform()
        transform.translateX(by: inset, yBy: size - inset)
        transform.scaleX(by: unit, yBy: -unit)  // the SVG's y axis points down
        transform.concat()
        NSColor(srgbRed: 0x36 / 255, green: 0x51 / 255, blue: 0x41 / 255, alpha: 1).setFill()
        NSBezierPath(roundedRect: NSRect(x: 0, y: 0, width: 40, height: 40), xRadius: 11, yRadius: 11).fill()
        let layers = NSBezierPath()
        layers.move(to: NSPoint(x: 8, y: 15))
        layers.line(to: NSPoint(x: 20, y: 9))
        layers.line(to: NSPoint(x: 32, y: 15))
        layers.line(to: NSPoint(x: 20, y: 21))
        layers.close()
        for y in [20.0, 25.0] {
            layers.move(to: NSPoint(x: 8, y: y))
            layers.line(to: NSPoint(x: 20, y: y + 6))
            layers.line(to: NSPoint(x: 32, y: y))
        }
        layers.lineWidth = 2.7
        layers.lineCapStyle = .round
        layers.lineJoinStyle = .round
        NSColor(srgbRed: 0xe0 / 255, green: 0xed / 255, blue: 0x9b / 255, alpha: 1).setStroke()
        layers.stroke()
        image.unlockFocus()
        return image
    }
}
