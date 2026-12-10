// Where the dashboard is and how this process was started.
import Foundation

struct Config: Sendable {
    /// The dashboard, always http on loopback: http://127.0.0.1:47811
    let base: URL
    /// Started by the launchd job: quit when the owner switched the item off.
    let agent: Bool

    static let fallback = "http://127.0.0.1:47811"
    static let current = Config.parse(CommandLine.arguments)

    static func parse(_ args: [String]) -> Config {
        var raw = Bundle.main.object(forInfoDictionaryKey: "DisklineURL") as? String ?? fallback
        if let i = args.firstIndex(of: "--url"), i + 1 < args.count {
            raw = args[i + 1]
        }
        guard let url = URL(string: raw), loopback(url) else {
            FileHandle.standardError.write(Data("Diskline: \(raw) is not a loopback dashboard address\n".utf8))
            exit(64)
        }
        return Config(base: url, agent: args.contains("--agent"))
    }

    /// Only the local dashboard: http, 127.0.0.1 or localhost, an explicit
    /// port, no path, user or query.
    static func loopback(_ url: URL) -> Bool {
        guard url.scheme == "http", let host = url.host, url.port != nil else { return false }
        return ["127.0.0.1", "localhost"].contains(host)
            && (url.path.isEmpty || url.path == "/")
            && url.user == nil && url.query == nil && url.fragment == nil
    }

    /// Whether a URL is on the dashboard's own origin.
    func same(_ url: URL?) -> Bool {
        guard let url else { return false }
        return url.scheme == base.scheme && url.host == base.host && url.port == base.port
    }

    /// A dashboard page with an optional #fragment ("#rules=menubar").
    func page(_ path: String, hash: String = "") -> URL {
        var parts = URLComponents(url: base, resolvingAgainstBaseURL: false)!
        parts.path = path
        let fragment = Config.fragment(hash.hasPrefix("#") ? String(hash.dropFirst()) : hash)
        parts.percentEncodedFragment = fragment.isEmpty ? nil : fragment
        return parts.url ?? base
    }

    /// A fragment as URLComponents accepts it. Pages send theirs already
    /// encoded (encodeURIComponent), so valid %XX escapes stay; anything else
    /// a fragment cannot hold (a space, a stray %, #, non-ASCII) is encoded.
    /// Setting percentEncodedFragment to anything else stops the app.
    static func fragment(_ raw: String) -> String {
        let hex = Set("0123456789abcdefABCDEF")
        let chars = Array(raw)
        var out = ""
        var i = 0
        while i < chars.count {
            if chars[i] == "%", i + 2 < chars.count, hex.contains(chars[i + 1]), hex.contains(chars[i + 2]) {
                out += String(chars[i...i + 2])
                i += 3
                continue
            }
            out += String(chars[i]).addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed) ?? ""
            i += 1
        }
        return out
    }
}

/// Free space as the menu bar shows it: 64G, 9.5G, 512M, 1.2T (binary units).
enum Format {
    static func short(_ bytes: Int64?) -> String {
        guard let bytes else { return "—" }
        let gib = Double(max(0, bytes)) / 1_073_741_824
        if gib >= 1024 {
            let tib = gib / 1024
            return tib >= 9.95 ? "\(Int(tib.rounded()))T" : String(format: "%.1fT", tib)
        }
        if gib >= 9.95 { return "\(Int(gib.rounded()))G" }
        if gib >= 0.995 { return String(format: "%.1fG", gib) }
        return "\(Int((gib * 1024).rounded()))M"
    }
}
