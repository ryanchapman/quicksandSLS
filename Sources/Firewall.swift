import Foundation
import Network

/// QuicksandSLS's network firewall for sandboxed copies.
///
/// How it works:
/// - The copy's policy blocks every outbound IP connection except one: to its
///   own port on 127.0.0.1, where QuicksandSLS's firewall proxy listens
///   (`FirewallRules.sandboxRules`). Seatbelt can only filter by address and
///   port, never by host name, so the host check happens in the proxy.
/// - The copy is told to use that proxy: HTTP_PROXY/HTTPS_PROXY/ALL_PROXY in
///   its environment, and --proxy-server for Electron apps. A program that
///   ignores those settings can't connect at all; it can't get around the
///   proxy.
/// - The proxy (`QuicksandSLS --firewall`, a LaunchAgent) knows which copy is
///   connecting from the port, since each copy may reach only its own port.
///   It checks the host against that copy's rules and asks you about new
///   hosts. Your answers are saved as rules in firewall.json.
///
/// firewall.json is in ~/Library/Application Support/QuicksandSLS, which no
/// copy can write to (AppBuilder.protectionRules).

/// The firewall settings baked into a copy (stored in its build recipe).
struct FirewallLink: Codable, Hashable {
    /// The copy's entry in firewall.json.
    var id: String
    /// The proxy port only this copy may connect to.
    var port: Int
    /// Also block the system DNS resolver, so the copy can't look up (or leak
    /// data through) host names itself. The proxy resolves names for it.
    var blockDNS: Bool = false
}

struct FirewallRule: Codable, Identifiable, Hashable {
    enum Action: String, Codable, CaseIterable { case allow, deny }

    var id = UUID()
    /// "example.com", "*.example.com" (the domain and every subdomain),
    /// an IP address, or "*" (everything).
    var host: String
    /// nil = any port.
    var port: Int?
    var action: Action
    var added = Date()
    /// Where the rule came from, e.g. "Asked" or "Added by you".
    var source: String?

    /// How specifically this rule matches, or nil if it doesn't.
    /// Exact hosts beat wildcards, longer wildcards beat shorter ones, and a
    /// rule for a port beats one for any port.
    func specificity(host h: String, port p: Int) -> Int? {
        if let port, port != p { return nil }
        let pattern = FirewallRules.normalize(host)
        var score: Int
        if pattern == "*" {
            score = 0
        } else if pattern.hasPrefix("*.") {
            let domain = String(pattern.dropFirst(2))
            guard h == domain || h.hasSuffix("." + domain) else { return nil }
            score = 1 + domain.count
        } else {
            guard h == pattern else { return nil }
            score = 100_000
        }
        if port != nil { score += 1 }
        return score * 2 + (action == .deny ? 1 : 0)  // equal match: deny wins
    }

    var portLabel: String { port.map(String.init) ?? "any" }
}

struct FirewallApp: Codable, Identifiable, Hashable {
    /// What happens to a host no rule covers.
    enum Mode: String, Codable, CaseIterable {
        case ask, block, allow
        var label: String {
            switch self {
            case .ask: return "Ask me"
            case .block: return "Block"
            case .allow: return "Allow (log only)"
            }
        }
    }

    var id: String
    var name: String
    var path: String
    var port: Int
    var mode: Mode = .ask
    var rules: [FirewallRule] = []
    /// The profile's blocked hosts that were already added to `rules`, so a
    /// rule you change or delete doesn't come back with the next build.
    var addedBlockedHosts: [String]?

    /// Adds a deny rule for each of the profile's blocked hosts that wasn't
    /// added before. A rule you already have for the same host stays as it is.
    mutating func addBlockedHosts(_ hosts: [String]) {
        for host in hosts.map(FirewallRules.normalize) where addedBlockedHosts?.contains(host) != true {
            addedBlockedHosts = (addedBlockedHosts ?? []) + [host]
            if rules.contains(where: { FirewallRules.normalize($0.host) == host && $0.port == nil }) { continue }
            rules.append(FirewallRule(host: host, port: nil, action: .deny, source: "Blocked by the profile"))
        }
    }

    func matchingRule(host: String, port: Int) -> FirewallRule? {
        let h = FirewallRules.normalize(host)
        return rules.compactMap { r in r.specificity(host: h, port: port).map { (r, $0) } }
            .max { $0.1 < $1.1 }?.0
    }
}

struct FirewallConfig: Codable {
    var apps: [FirewallApp] = []
}

/// One connection attempt, as the proxy saw it. Repeats within a minute are
/// folded into `count`.
struct FirewallEvent: Codable, Identifiable, Hashable {
    enum Outcome: String, Codable { case allowed, denied, failed }
    var id = UUID()
    var date: Date
    var host: String
    var port: Int
    var outcome: Outcome
    /// Why: the rule, "no answer", the error…
    var detail: String
    var count = 1
}

// MARK: - Storage

/// firewall.json (rules) and firewall-activity.json (recent connections).
/// Both QuicksandSLS and the firewall agent change the rules, so every change
/// is a locked read-modify-write.
enum FirewallStore {
    /// Updater.supportDir, or $QUICKSANDSLS_FIREWALL_DIR (for testing).
    static var dir: URL {
        if let d = ProcessInfo.processInfo.environment["QUICKSANDSLS_FIREWALL_DIR"], !d.isEmpty {
            return URL(fileURLWithPath: d)
        }
        return Updater.supportDir
    }
    static var url: URL { dir.appendingPathComponent("firewall.json") }
    static var activityURL: URL { dir.appendingPathComponent("firewall-activity.json") }
    private static var lockURL: URL { dir.appendingPathComponent("firewall.lock") }

    /// First port handed out; each copy gets the next free one.
    static let firstPort = 47_100

    static func load() -> FirewallConfig {
        guard let data = try? Data(contentsOf: url),
              let config = try? decoder.decode(FirewallConfig.self, from: data) else { return FirewallConfig() }
        return config
    }

    static func modificationDate(_ file: URL = url) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: file.path))?[.modificationDate] as? Date
    }

    @discardableResult
    static func update(_ change: (inout FirewallConfig) throws -> Void) throws -> FirewallConfig {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let fd = open(lockURL.path, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { throw BuildError("Can't open \(lockURL.path)") }
        defer { close(fd) }
        flock(fd, LOCK_EX)
        defer { flock(fd, LOCK_UN) }
        var config = load()
        try change(&config)
        try encoder.encode(config).write(to: url, options: .atomic)
        return config
    }

    /// The copy's entry: the existing one for this path or ID (keeping its
    /// rules and port), or a new one with the next free port.
    static func register(name: String, path: String, existingID: String? = nil) throws -> FirewallApp {
        var result: FirewallApp!
        try update { config in
            if let i = config.apps.firstIndex(where: { $0.id == existingID || $0.path == path }) {
                config.apps[i].name = name
                config.apps[i].path = path
                result = config.apps[i]
                return
            }
            let used = Set(config.apps.map(\.port))
            var port = firstPort
            while used.contains(port) || portInUse(port) { port += 1 }
            let app = FirewallApp(id: UUID().uuidString.lowercased(), name: name, path: path, port: port)
            config.apps.append(app)
            result = app
        }
        return result
    }

    /// Puts the blocked hosts of the copy's profile into its rules. Every build
    /// and settings change does this, and fails if it can't.
    static func addBlockedHosts(for recipe: BuildRecipe, log: AppBuilder.Log) throws {
        guard let link = recipe.firewall, let id = recipe.profileID,
              let hosts = Profile.builtIn().first(where: { $0.id == id })?.spec.blockedHosts,
              !hosts.isEmpty else { return }
        try update { config in
            guard let i = config.apps.firstIndex(where: { $0.id == link.id }) else {
                throw BuildError("The copy has no entry in \(url.path), so its blocked hosts can't be added.")
            }
            config.apps[i].addBlockedHosts(hosts)
        }
        log("Firewall: the profile blocks \(hosts.joined(separator: ", ")) (unless you changed those rules)")
    }

    /// Whether something already listens on 127.0.0.1:port.
    static func portInUse(_ port: Int) -> Bool {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0 else { return false }
        defer { close(s) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(UInt16(port).bigEndian)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
    }

    static func loadActivity() -> [String: [FirewallEvent]] {
        guard let data = try? Data(contentsOf: activityURL),
              let a = try? decoder.decode([String: [FirewallEvent]].self, from: data) else { return [:] }
        return a
    }

    static func saveActivity(_ activity: [String: [FirewallEvent]]) {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? encoder.encode(activity).write(to: activityURL, options: .atomic)
    }

    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return e
    }()
    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }()
}

// MARK: - What goes into the copy

enum FirewallRules {
    static let policyMarker = ";; ---- Added by QuicksandSLS: network firewall ----"

    /// Appended last to the main policy, and to helpers that may use the
    /// network. `allowProxy: false` (helpers Chromium already keeps off the
    /// network) adds only the block.
    static func sandboxRules(_ link: FirewallLink, allowProxy: Bool = true) -> String {
        var s = """


        \(policyMarker)
        ;; Every outbound IP connection is blocked (TCP and UDP, IPv4 and IPv6,
        ;; this Mac included), except the copy's own firewall proxy on
        ;; 127.0.0.1:\(link.port). The proxy checks each host against the
        ;; copy's rules in QuicksandSLS and asks you about new ones.
        (deny network-outbound (remote ip "*:*"))

        """
        if allowProxy {
            s += "(allow network-outbound (remote ip \"localhost:\(link.port)\"))\n"
        }
        if link.blockDNS {
            s += """
            ;; No DNS lookups of its own: the proxy resolves host names.
            (deny network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))

            """
        }
        return s
    }

    /// Environment the launcher sets, so programs use the proxy. An empty
    /// value unsets the variable (NO_PROXY would let hosts skip the proxy,
    /// and the sandbox would then just block them).
    static func environment(_ link: FirewallLink) -> [(String, String)] {
        let http = "http://127.0.0.1:\(link.port)"
        let socks = "socks5h://127.0.0.1:\(link.port)"
        return [
            ("HTTP_PROXY", http), ("http_proxy", http),
            ("HTTPS_PROXY", http), ("https_proxy", http),
            ("ALL_PROXY", socks), ("all_proxy", socks),
            ("NO_PROXY", ""), ("no_proxy", ""),
            // Node.js 24+: make fetch/http honor the variables above.
            ("NODE_USE_ENV_PROXY", "1"),
        ]
    }

    /// `Contents/Resources/sandboxer-shell`: the launcher points SHELL at this
    /// script. Some apps build the environment for what they start from a
    /// fresh `$SHELL -l -i -c env` that gets only HOME, PATH, SHELL, USER and
    /// SSH_AUTH_SOCK. Claude Desktop does this for Claude Code sessions and
    /// keeps only uppercase HTTP(S)_PROXY, so `curl http://…` (which reads
    /// only lowercase http_proxy) would miss the proxy. The script sets the
    /// firewall environment again, restores SHELL, then runs the real shell.
    static func loginShellWrapper(_ link: FirewallLink) -> String {
        func quote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        let env = environment(link).map { name, value in
            value.isEmpty ? "unset \(name)" : "export \(name)=\(quote(value))"
        }.joined(separator: "\n")
        return """
        #!/bin/sh
        # QuicksandSLS: login-shell wrapper (see FirewallRules.loginShellWrapper).
        # Re-applies the firewall's proxy environment, then runs the real shell.
        \(env)

        shell=${QUICKSANDSLS_LOGIN_SHELL:-}
        case "$shell" in /*) ;; *) shell= ;; esac
        case "$shell" in */\(AppBuilder.shellName)) shell= ;; esac
        if [ -z "$shell" ]; then
            # Apps that start the shell pass on only a few variables, so ask
            # the user database (the 10th field of `id -P`).
            shell=$(/usr/bin/id -P 2>/dev/null | /usr/bin/cut -d: -f10)
            case "$shell" in /*) ;; *) shell=/bin/zsh ;; esac
        fi
        [ -x "$shell" ] || shell=/bin/zsh
        export QUICKSANDSLS_LOGIN_SHELL="$shell"
        export SHELL="$shell"
        exec "$shell" "$@"

        """
    }

    /// Chromium ignores proxy variables on macOS. `<-loopback>` sends even
    /// localhost through the proxy (the sandbox would block it otherwise).
    static func electronArgs(_ link: FirewallLink) -> [String] {
        ["--proxy-server=http://127.0.0.1:\(link.port)", "--proxy-bypass-list=<-loopback>"]
    }

    static func isFirewallArg(_ arg: String) -> Bool {
        arg.hasPrefix("--proxy-server=") || arg.hasPrefix("--proxy-bypass-list=")
    }

    /// The firewall section of a copy's embedded policy, as it is on disk.
    static func installedRules(in copy: URL) -> String? {
        let url = copy.appendingPathComponent("Contents/Resources/\(AppBuilder.policyName)")
        guard let text = try? String(contentsOf: url, encoding: .utf8),
              let r = text.range(of: policyMarker) else { return nil }
        return String(text[r.lowerBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    // MARK: Host names

    static func normalize(_ host: String) -> String {
        var h = host.trimmingCharacters(in: .whitespaces).lowercased()
        if h.hasPrefix("["), h.hasSuffix("]") { h = String(h.dropFirst().dropLast()) }
        while h.hasSuffix(".") { h.removeLast() }
        return h
    }

    static func isIPAddress(_ host: String) -> Bool {
        IPv4Address(host) != nil || IPv6Address(host) != nil
    }

    /// A service on this Mac or the local network, worth a warning.
    static func isLocal(_ host: String) -> Bool {
        let h = normalize(host)
        if h == "localhost" || h.hasSuffix(".localhost") || h.hasSuffix(".local") { return true }
        if let a = IPv4Address(h) {
            let b = [UInt8](a.rawValue)
            return a.isLoopback || a.isLinkLocal || b[0] == 10 || (b[0] == 172 && (16...31).contains(b[1]))
                || (b[0] == 192 && b[1] == 168) || b[0] == 0
        }
        if let a = IPv6Address(h) {
            let b = [UInt8](a.rawValue)
            return a.isLoopback || a.isLinkLocal || a.isAny || (b[0] & 0xFE) == 0xFC
        }
        return false
    }

    /// "api.example.com" → "example.com"; nil for IPs and two-label names.
    static func parentDomain(_ host: String) -> String? {
        guard !isIPAddress(host) else { return nil }
        let labels = host.split(separator: ".")
        guard labels.count > 2 else { return labels.count == 2 ? host : nil }
        return labels.dropFirst().joined(separator: ".")
    }

    static func portName(_ port: Int) -> String {
        switch port {
        case 443: return "HTTPS"
        case 80: return "HTTP"
        case 22: return "SSH"
        case 53: return "DNS"
        default: return "port \(port)"
        }
    }
}
