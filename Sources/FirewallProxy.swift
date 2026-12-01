import AppKit
import Foundation
import Network

/// The firewall agent's core: one proxy listener per sandboxed copy (on
/// 127.0.0.1, the copy's own port), the rule check, and the prompts.
/// Everything except the prompts runs on `queue`.
final class FirewallService {
    static let shared = FirewallService()

    let queue = DispatchQueue(label: "local.quicksandsls.firewall")
    private var config = FirewallConfig()
    private var configDate: Date?
    private var listeners: [Int: NWListener] = [:]
    private var sessions: [ObjectIdentifier: ProxySession] = [:]

    typealias Waiter = (id: UUID, done: (Bool, String) -> Void)
    /// Connections waiting for an answer, by "<app id>|<host>|<port>".
    private var pending: [String: [Waiter]] = [:]
    /// Allows that aren't saved as rules, by app id: "Allow for 5 Minutes",
    /// "Allow for 1 Minute" and "Allow Once" (which also covers new
    /// connections for a few seconds, so one page load doesn't ask 20 times).
    /// They honor the prompt's *.domain and any-port choices.
    private var temporary: [String: [(rule: FirewallRule, until: Date, why: String)]] = [:]
    private var activity: [String: [FirewallEvent]] = FirewallStore.loadActivity()
    private var activityDirty = false

    /// How long a connection waits for your answer before it's refused.
    /// The question stays up; your answer still becomes a rule.
    static let answerTimeout: TimeInterval = 120

    func start() {
        queue.async {
            self.reloadIfChanged(force: true)
            let timer = DispatchSource.makeTimerSource(queue: self.queue)
            timer.schedule(deadline: .now() + 2, repeating: 2)
            timer.setEventHandler {
                self.reloadIfChanged()
                self.flushActivity()
            }
            timer.resume()
            self.timer = timer
        }
    }
    private var timer: DispatchSourceTimer?

    // MARK: Config and listeners

    private func reloadIfChanged(force: Bool = false) {
        let date = FirewallStore.modificationDate()
        guard force || date != configDate else { return }
        configDate = date
        config = FirewallStore.load()
        let wanted = Set(config.apps.map(\.port))
        for (port, listener) in listeners where !wanted.contains(port) {
            listener.cancel()
            listeners[port] = nil
        }
        for port in wanted where listeners[port] == nil { listen(on: port) }
        resolvePendingByRules()
    }

    private func listen(on port: Int) {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else { return }
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: nwPort)
        params.allowLocalEndpointReuse = true
        do {
            let listener = try NWListener(using: params)
            listener.newConnectionHandler = { [weak self] conn in
                guard let self else { return conn.cancel() }
                let session = ProxySession(client: conn, port: port, service: self, queue: self.queue)
                self.sessions[ObjectIdentifier(session)] = session
                session.start()
            }
            listener.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    print("Listening on 127.0.0.1:\(port)")
                case .failed(let error):
                    print("Can't listen on 127.0.0.1:\(port): \(error). Retrying.")
                    listener.cancel()
                    self?.queue.asyncAfter(deadline: .now() + 5) {
                        guard let self, self.listeners[port] === listener else { return }
                        self.listeners[port] = nil
                        self.reloadIfChanged(force: true)
                    }
                default: break
                }
            }
            listener.start(queue: queue)
            listeners[port] = listener
        } catch {
            print("Can't listen on 127.0.0.1:\(port): \(error)")
        }
    }

    func ended(_ session: ProxySession) { sessions[ObjectIdentifier(session)] = nil }

    // MARK: Decisions

    /// Decides whether the copy on `port` may connect to host:destPort.
    /// Calls `done(allowed, why)` on `queue`, maybe after asking you.
    func decide(port: Int, host rawHost: String, destPort: Int, done: @escaping (Bool, String) -> Void) {
        reloadIfChanged()
        let host = FirewallRules.normalize(rawHost)
        guard let app = config.apps.first(where: { $0.port == port }) else {
            return done(false, "no copy uses this port")
        }
        if let rule = app.matchingRule(host: host, port: destPort) {
            let why = "rule \(rule.host):\(rule.portLabel)"
            record(app.id, host, destPort, rule.action == .allow ? .allowed : .denied, why)
            return done(rule.action == .allow, why)
        }
        let key = "\(app.id)|\(host)|\(destPort)"
        if let why = temporaryAllow(app.id, host: host, port: destPort) {
            record(app.id, host, destPort, .allowed, why)
            return done(true, why)
        }
        switch app.mode {
        case .allow:
            record(app.id, host, destPort, .allowed, "no rule (new hosts allowed)")
            done(true, "no rule")
        case .block:
            record(app.id, host, destPort, .denied, "no rule (new hosts blocked)")
            done(false, "no rule")
        case .ask:
            let id = UUID()
            let first = pending[key] == nil
            pending[key, default: []].append((id, done))
            if first {
                let prompt = Prompt(key: key, appID: app.id, appName: app.name, appPath: app.path,
                                    host: host, port: destPort)
                DispatchQueue.main.async { MainActor.assumeIsolated { PromptQueue.shared.add(prompt) } }
            }
            queue.asyncAfter(deadline: .now() + Self.answerTimeout) {
                guard let i = self.pending[key]?.firstIndex(where: { $0.id == id }) else { return }
                let waiter = self.pending[key]!.remove(at: i)
                if self.pending[key]!.isEmpty { self.pending[key] = nil }
                self.record(app.id, host, destPort, .denied, "no answer in time")
                waiter.done(false, "no answer")
            }
        }
    }

    func isPending(_ key: String) -> Bool { queue.sync { pending[key] != nil } }

    /// Why a temporary allow covers host:port, or nil if none does.
    private func temporaryAllow(_ appID: String, host: String, port: Int) -> String? {
        let now = Date()
        temporary[appID]?.removeAll { $0.until <= now }
        return temporary[appID]?
            .compactMap { t in t.rule.specificity(host: host, port: port).map { (t.why, $0) } }
            .max { $0.1 < $1.1 }?.0
    }

    /// Your answer to a prompt. A saved rule or temporary allow may also
    /// answer other waiting connections (a wildcard, or any port).
    func answer(_ prompt: Prompt, _ answer: PromptAnswer) {
        queue.async {
            let allow: Bool, why: String
            switch answer {
            case .save(let rule):
                do {
                    self.config = try FirewallStore.update { config in
                        guard let i = config.apps.firstIndex(where: { $0.id == prompt.appID }) else { return }
                        config.apps[i].rules.removeAll { $0.host == rule.host && $0.port == rule.port }
                        config.apps[i].rules.append(rule)
                    }
                    self.configDate = FirewallStore.modificationDate()
                } catch {
                    print("Couldn't save rule: \(error)")
                }
                allow = rule.action == .allow
                why = "you \(allow ? "allowed" : "denied") \(rule.host):\(rule.portLabel)"
            case .allowFor(let rule, let seconds, let label):
                allow = true
                why = "\(label) (\(rule.host):\(rule.portLabel))"
                self.temporary[prompt.appID, default: []].append((rule, Date() + seconds, why))
            }
            self.finish(prompt.key, allow: allow, why: why, appID: prompt.appID, host: prompt.host, port: prompt.port)
            self.resolvePendingByRules()
        }
    }

    private func finish(_ key: String, allow: Bool, why: String, appID: String, host: String, port: Int) {
        guard let waiters = pending.removeValue(forKey: key) else { return }
        record(appID, host, port, allow ? .allowed : .denied, why)
        for w in waiters { w.done(allow, why) }
    }

    /// Answers waiting connections that a rule now covers (saved from a
    /// prompt or in QuicksandSLS's window).
    private func resolvePendingByRules() {
        for key in Array(pending.keys) {
            let parts = key.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
            guard parts.count == 3, let port = Int(parts[2]),
                  let app = config.apps.first(where: { $0.id == parts[0] }) else { continue }
            if let rule = app.matchingRule(host: parts[1], port: port) {
                finish(key, allow: rule.action == .allow, why: "rule \(rule.host):\(rule.portLabel)",
                       appID: app.id, host: parts[1], port: port)
            } else if let why = temporaryAllow(app.id, host: parts[1], port: port) {
                finish(key, allow: true, why: why, appID: app.id, host: parts[1], port: port)
            } else if app.mode != .ask {
                finish(key, allow: app.mode == .allow, why: "no rule", appID: app.id, host: parts[1], port: port)
            }
        }
    }

    // MARK: Activity

    func record(_ appID: String, _ host: String, _ port: Int, _ outcome: FirewallEvent.Outcome, _ detail: String) {
        var events = activity[appID] ?? []
        if let i = events.lastIndex(where: { $0.host == host && $0.port == port }),
           events[i].outcome == outcome, events[i].detail == detail,
           Date().timeIntervalSince(events[i].date) < 60 {
            events[i].count += 1
            events[i].date = Date()
        } else {
            events.append(FirewallEvent(date: Date(), host: host, port: port, outcome: outcome, detail: detail))
            if events.count > 300 { events.removeFirst(events.count - 300) }
        }
        activity[appID] = events
        activityDirty = true
    }

    private func flushActivity() {
        guard activityDirty else { return }
        activityDirty = false
        FirewallStore.saveActivity(activity)
    }
}

// MARK: - One proxied connection

/// Speaks HTTP proxy (CONNECT, and plain http:// requests) and SOCKS5 on the
/// same port, told apart by the first byte.
final class ProxySession {
    private let client: NWConnection
    private let port: Int
    private unowned let service: FirewallService
    private let queue: DispatchQueue
    private var upstream: NWConnection?
    private var buffer: [UInt8] = []
    private var closed = false
    private var directionsDone = 0

    init(client: NWConnection, port: Int, service: FirewallService, queue: DispatchQueue) {
        self.client = client
        self.port = port
        self.service = service
        self.queue = queue
    }

    func start() {
        client.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.close()
            default: break
            }
        }
        client.start(queue: queue)
        need(1) { [self] in
            if buffer[0] == 0x05 { socksGreeting() } else { readHTTPHeader() }
        }
    }

    private func close() {
        guard !closed else { return }
        closed = true
        client.cancel()
        upstream?.cancel()
        service.ended(self)
    }

    /// Reads until at least `n` bytes are buffered.
    private func need(_ n: Int, _ then: @escaping () -> Void) {
        if buffer.count >= n { return then() }
        client.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [self] data, _, done, error in
            if let data { buffer += data }
            if buffer.count >= n { return then() }
            if error != nil || done { return close() }
            need(n, then)
        }
    }

    private func send(_ bytes: [UInt8], then: (() -> Void)? = nil) {
        client.send(content: Data(bytes), completion: .contentProcessed { [self] error in
            if error != nil { return close() }
            then?()
        })
    }

    // MARK: HTTP

    private static let headerEnd: [UInt8] = Array("\r\n\r\n".utf8)

    private func readHTTPHeader() {
        if let end = findHeaderEnd() { return handleHTTP(headerLength: end) }
        if buffer.count > 65_536 { return refuseHTTP(431, "Request headers too large") }
        need(buffer.count + 1) { [self] in readHTTPHeader() }
    }

    private func findHeaderEnd() -> Int? {
        guard buffer.count >= 4 else { return nil }
        for i in 0...(buffer.count - 4) where buffer[i] == 13 && Array(buffer[i..<i + 4]) == Self.headerEnd {
            return i + 4
        }
        return nil
    }

    private func handleHTTP(headerLength: Int) {
        let header = String(decoding: buffer[0..<headerLength], as: UTF8.self)
        let rest = Array(buffer[headerLength...])
        buffer = []
        var lines = header.components(separatedBy: "\r\n")
        let parts = lines.removeFirst().split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        guard parts.count == 3 else { return refuseHTTP(400, "Bad request") }
        let (method, target, version) = (parts[0], parts[1], parts[2])

        if method.uppercased() == "CONNECT" {
            guard let (host, port) = Self.splitAuthority(target, defaultPort: 443) else {
                return refuseHTTP(400, "Bad CONNECT target")
            }
            return check(host: host, port: port, refuse: { [self] why in refuseHTTP(403, why, host: host) }) { [self] in
                connectUpstream(host: host, port: port, failed: { [self] why in refuseHTTP(502, why, host: host) }) { [self] in
                    send(Array("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)) { [self] in
                        pipeBoth(initialToUpstream: rest)
                    }
                }
            }
        }

        // A plain http:// request in absolute form. One request per
        // connection (Connection: close), so every request is checked.
        guard let url = URLComponents(string: target), url.scheme?.lowercased() == "http",
              let host = url.host, !host.isEmpty else {
            return refuseHTTP(400, "This is QuicksandSLS's firewall proxy; it only forwards requests from sandboxed apps")
        }
        let port = url.port ?? 80
        var path = url.percentEncodedPath.isEmpty ? "/" : url.percentEncodedPath
        if let q = url.percentEncodedQuery { path += "?" + q }
        let dropped: Set<String> = ["proxy-connection", "proxy-authorization", "connection", "keep-alive"]
        var out = "\(method) \(path) \(version)\r\n"
        for line in lines where !line.isEmpty {
            let name = line.prefix { $0 != ":" }.lowercased()
            if !dropped.contains(name) { out += line + "\r\n" }
        }
        out += "Connection: close\r\n\r\n"
        let request = Array(out.utf8) + rest
        check(host: host, port: port, refuse: { [self] why in refuseHTTP(403, why, host: host) }) { [self] in
            connectUpstream(host: host, port: port, failed: { [self] why in refuseHTTP(502, why, host: host) }) { [self] in
                pipeBoth(initialToUpstream: request)
            }
        }
    }

    private func refuseHTTP(_ status: Int, _ why: String, host: String? = nil) {
        let reason = [400: "Bad Request", 403: "Forbidden", 431: "Request Header Fields Too Large",
                      502: "Bad Gateway"][status] ?? "Error"
        let body = "QuicksandSLS firewall: \(host.map { "\($0): " } ?? "")\(why)\n"
        let response = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: text/plain; charset=utf-8\r\n"
            + "Content-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
        send(Array(response.utf8)) { [self] in close() }
    }

    /// "host:port", "[v6]:port" or "host".
    static func splitAuthority(_ s: String, defaultPort: Int) -> (String, Int)? {
        if s.hasPrefix("[") {
            guard let end = s.firstIndex(of: "]") else { return nil }
            let host = String(s[s.index(after: s.startIndex)..<end])
            let tail = s[s.index(after: end)...]
            if tail.isEmpty { return (host, defaultPort) }
            guard tail.hasPrefix(":"), let p = Int(tail.dropFirst()), (1...65_535).contains(p) else { return nil }
            return (host, p)
        }
        let parts = s.split(separator: ":")
        if parts.count == 1 { return (s, defaultPort) }
        guard parts.count == 2, let p = Int(parts[1]), (1...65_535).contains(p), !parts[0].isEmpty else { return nil }
        return (String(parts[0]), p)
    }

    // MARK: SOCKS5 (RFC 1928, no authentication, CONNECT only)

    private func socksGreeting() {
        need(2) { [self] in
            let n = Int(buffer[1])
            need(2 + n) { [self] in
                let methods = buffer[2..<2 + n]
                buffer.removeFirst(2 + n)
                guard methods.contains(0) else { return send([5, 0xFF]) { [self] in close() } }
                send([5, 0]) { [self] in socksRequest() }
            }
        }
    }

    private func socksRequest() {
        need(5) { [self] in
            guard buffer[0] == 5 else { return close() }
            guard buffer[1] == 1 else { return socksReply(7) }  // CONNECT only
            let atyp = buffer[3]
            let length: Int
            switch atyp {
            case 1: length = 4 + 4 + 2
            case 3: length = 5 + Int(buffer[4]) + 2
            case 4: length = 4 + 16 + 2
            default: return socksReply(8)
            }
            need(length) { [self] in
                let host: String
                switch atyp {
                case 1: host = buffer[4..<8].map(String.init).joined(separator: ".")
                case 3: host = String(decoding: buffer[5..<5 + Int(buffer[4])], as: UTF8.self)
                default: host = IPv6Address(Data(buffer[4..<20])).map { "\($0)" } ?? "::"
                }
                let port = Int(buffer[length - 2]) << 8 | Int(buffer[length - 1])
                buffer.removeFirst(length)
                let rest = buffer
                buffer = []
                check(host: host, port: port, refuse: { [self] _ in socksReply(2) }) { [self] in
                    connectUpstream(host: host, port: port, failed: { [self] _ in socksReply(4) }) { [self] in
                        send([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]) { [self] in pipeBoth(initialToUpstream: rest) }
                    }
                }
            }
        }
    }

    private func socksReply(_ code: UInt8) {
        send([5, code, 0, 1, 0, 0, 0, 0, 0, 0]) { [self] in close() }
    }

    // MARK: Checking and connecting

    private func check(host: String, port: Int, refuse: @escaping (String) -> Void, allowed: @escaping () -> Void) {
        service.decide(port: self.port, host: host, destPort: port) { [self] ok, why in
            guard !closed else { return }
            ok ? allowed() : refuse("blocked (\(why))")
        }
    }

    private func connectUpstream(host rawHost: String, port: Int, failed: @escaping (String) -> Void,
                                 ready: @escaping () -> Void) {
        let host = FirewallRules.normalize(rawHost)
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else { return failed("bad port") }
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = 20
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: NWParameters(tls: nil, tcp: tcp))
        upstream = conn
        var reported = false
        conn.stateUpdateHandler = { [self] state in
            guard !reported else {
                if case .failed = state { close() }
                if case .cancelled = state { close() }
                return
            }
            switch state {
            case .ready:
                reported = true
                // A name that turns out to point at this Mac or a link-local
                // address (e.g. cloud metadata, 169.254.169.254) is refused:
                // allowing "example.com" mustn't open local services.
                if !FirewallRules.isIPAddress(host), host != "localhost", !host.hasSuffix(".localhost"),
                   let remote = conn.currentPath?.remoteEndpoint, Self.isLoopbackOrLinkLocal(remote) {
                    drop(conn)
                    service.record(appID, host, port, .failed, "resolves to a local address (\(remote))")
                    return failed("resolves to a local address")
                }
                ready()
            case .waiting(let error), .failed(let error):
                reported = true
                drop(conn)
                service.record(appID, host, port, .failed, "\(error)")
                failed("can't connect: \(error)")
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    /// Gives up on an upstream connection without closing the client, which
    /// still gets told why.
    private func drop(_ conn: NWConnection) {
        conn.stateUpdateHandler = nil
        conn.cancel()
        upstream = nil
    }

    private var appID: String { FirewallStore.load().apps.first { $0.port == port }?.id ?? "?" }

    static func isLoopbackOrLinkLocal(_ endpoint: NWEndpoint) -> Bool {
        guard case .hostPort(let host, _) = endpoint else { return false }
        switch host {
        case .ipv4(let a): return a.isLoopback || a.isLinkLocal || a.rawValue.first == 0
        case .ipv6(let a):
            if let v4 = a.asIPv4 { return v4.isLoopback || v4.isLinkLocal }
            return a.isLoopback || a.isLinkLocal || a.isAny
        default: return false
        }
    }

    // MARK: Relaying

    private func pipeBoth(initialToUpstream: [UInt8]) {
        guard let upstream else { return close() }
        let startPiping = { [self] in
            pipe(from: client, to: upstream)
            pipe(from: upstream, to: client)
        }
        if initialToUpstream.isEmpty { return startPiping() }
        upstream.send(content: Data(initialToUpstream), completion: .contentProcessed { [self] error in
            error == nil ? startPiping() : close()
        })
    }

    /// Copies one direction until it ends, passing the end on (half-close).
    private func pipe(from a: NWConnection, to b: NWConnection) {
        a.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [self] data, _, isComplete, error in
            guard !closed else { return }
            let finish = { [self] in
                if isComplete {
                    b.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
                    directionsDone += 1
                    if directionsDone == 2 { close() }
                } else if error != nil {
                    close()
                } else {
                    pipe(from: a, to: b)
                }
            }
            if let data, !data.isEmpty {
                b.send(content: data, completion: .contentProcessed { [self] sendError in
                    sendError == nil ? finish() : close()
                })
            } else {
                finish()
            }
        }
    }
}

// MARK: - Prompts

struct Prompt {
    let key: String
    let appID: String
    let appName: String
    let appPath: String
    let host: String
    let port: Int
}

enum PromptAnswer {
    /// Always Allow or Deny: saved in firewall.json.
    case save(FirewallRule)
    /// Allowed for a while, in the agent's memory only.
    case allowFor(FirewallRule, TimeInterval, label: String)
}

/// Shows one question at a time, on the main thread.
@MainActor
final class PromptQueue {
    static let shared = PromptQueue()
    private var waiting: [Prompt] = []
    private var showing = false

    func add(_ prompt: Prompt) {
        waiting.append(prompt)
        showNext()
    }

    private func showNext() {
        guard !showing, !waiting.isEmpty else { return }
        let prompt = waiting.removeFirst()
        // Already answered (by a rule) or given up on while it waited.
        guard FirewallService.shared.isPending(prompt.key) else { return showNext() }
        showing = true
        let answer = ask(prompt)
        showing = false
        FirewallService.shared.answer(prompt, answer)
        DispatchQueue.main.async { MainActor.assumeIsolated { self.showNext() } }
    }

    private func ask(_ p: Prompt) -> PromptAnswer {
        let alert = NSAlert()
        alert.messageText = "Allow “\(p.appName)” to connect to \(p.host)?"
        var info = "It wants to open a connection to \(p.host) (\(FirewallRules.portName(p.port)), port \(p.port))."
        if FirewallRules.isLocal(p.host) {
            info += "\n\n⚠︎ This is a service on your Mac or your local network. Sandboxed apps are kept off these unless you allow them."
        }
        info += "\n\nAlways Allow and Deny are saved in the app's firewall rules in QuicksandSLS, where you can change them."
        alert.informativeText = info
        alert.icon = NSWorkspace.shared.icon(forFile: p.appPath)

        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 6
        var wildcard: NSButton?
        if let parent = FirewallRules.parentDomain(p.host) {
            let box = NSButton(checkboxWithTitle: "All of \(parent) (*.\(parent))", target: nil, action: nil)
            stack.addArrangedSubview(box)
            wildcard = box
        }
        let anyPort = NSButton(checkboxWithTitle: "Any port, not just \(p.port)", target: nil, action: nil)
        stack.addArrangedSubview(anyPort)
        stack.frame = NSRect(x: 0, y: 0, width: 320, height: stack.fittingSize.height)
        alert.accessoryView = stack

        // Button order = response order (.alertFirstButtonReturn + index).
        // seconds: nil = saved rule.
        let choices: [(title: String, allow: Bool, seconds: TimeInterval?, label: String)] = [
            ("Always Allow", true, nil, ""),
            ("Allow for 5 Minutes", true, 5 * 60, "allowed for 5 minutes"),
            ("Allow for 1 Minute", true, 60, "allowed for 1 minute"),
            ("Allow Once", true, Self.onceGrace, "allowed once"),
            ("Deny", false, nil, ""),
        ]
        for c in choices {
            let button = alert.addButton(withTitle: c.title)
            if !c.allow { button.keyEquivalent = "\u{1b}" }
        }

        NSApp.activate(ignoringOtherApps: true)
        alert.window.level = .floating
        let index = alert.runModal().rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
        let choice = choices.indices.contains(index) ? choices[index] : choices.last!
        var host = p.host
        if wildcard?.state == .on, let parent = FirewallRules.parentDomain(p.host) { host = "*.\(parent)" }
        let rule = FirewallRule(host: host, port: anyPort.state == .on ? nil : p.port,
                                action: choice.allow ? .allow : .deny, source: "Asked")
        if let seconds = choice.seconds { return .allowFor(rule, seconds, label: choice.label) }
        return .save(rule)
    }

    /// "Allow Once" also lets through new connections for this long, so one
    /// page load doesn't ask again for each of its connections.
    static let onceGrace: TimeInterval = 10
}

// MARK: - The agent

/// `QuicksandSLS --firewall`, run by the LaunchAgent local.quicksandsls.firewall.
enum FirewallAgent {
    static let label = "local.quicksandsls.firewall"

    static var plistURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/\(label).plist")
    }

    static func run() -> Never {
        setvbuf(stdout, nil, _IOLBF, 0)
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        FirewallService.shared.start()
        print("QuicksandSLS firewall started")
        app.run()
        exit(0)
    }

    /// Installs QuicksandSLS where copies can't change it, and (re)starts the
    /// agent if it isn't running or its copy of QuicksandSLS changed.
    static func install(quicksandApp: URL, log: AppBuilder.Log) throws {
        let (installed, changed) = try Updater.installQuicksand(from: quicksandApp)
        let fm = FileManager.default
        let logs = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/QuicksandSLS")
        try fm.createDirectory(at: logs, withIntermediateDirectories: true)
        try fm.createDirectory(at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let plist: [String: Any] = [
            "Label": label,
            "ProgramArguments": [installed.appendingPathComponent("Contents/MacOS/QuicksandSLS").path, "--firewall"],
            "RunAtLoad": true,
            "KeepAlive": true,
            "ProcessType": "Interactive",
            "LimitLoadToSessionType": "Aqua",
            "StandardOutPath": logs.appendingPathComponent("\(label).log").path,
            "StandardErrorPath": logs.appendingPathComponent("\(label).log").path,
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        let plistChanged = (try? Data(contentsOf: plistURL)) != data
        if plistChanged { try data.write(to: plistURL, options: .atomic) }
        guard changed || plistChanged || !isLoaded() else { return }
        let domain = "gui/\(getuid())"
        _ = try? AppBuilder.run("/bin/launchctl", ["bootout", "\(domain)/\(label)"])
        try AppBuilder.runChecked("/bin/launchctl", ["bootstrap", domain, plistURL.path])
        log("Firewall agent running: \(label) (log: ~/Library/Logs/QuicksandSLS/\(label).log)")
    }

    static func isLoaded() -> Bool {
        (try? AppBuilder.run("/bin/launchctl", ["print", "gui/\(getuid())/\(label)"]))?.status == 0
    }
}
