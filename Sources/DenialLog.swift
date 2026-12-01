import Foundation

/// One denied sandbox operation, as macOS logs it, e.g.
///   Sandbox: Sandboxed Claude Helper(5695) deny(1) mach-lookup com.apple.tccd.system
/// The kernel folds repeats into "15 duplicate reports for Sandbox: …".
struct Denial: Identifiable, Hashable {
    let id: Int
    let date: Date
    let process: String
    let pid: Int
    let operation: String
    let target: String
    /// How many times this was reported (kernel-folded repeats included).
    var count: Int

    /// Key for grouping repeats: same process name, operation and target.
    var groupKey: String { "\(process)\u{1}\(operation)\u{1}\(target)" }

    /// A rule that would allow this, to paste into a policy. Only a starting
    /// point: check it's what you mean before you loosen a policy.
    var allowRule: String {
        let quoted = "\"\(target.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\""))\""
        let filter: String?
        switch operation {
        case _ where operation.hasPrefix("file-"):
            filter = target.hasPrefix("/") ? "(literal \(quoted))" : nil
        case "mach-lookup", "mach-register":
            filter = "(global-name \(quoted))"
        case "sysctl-read", "sysctl-write":
            filter = "(sysctl-name \(quoted))"
        case "iokit-open", "iokit-open-user-client":
            filter = "(iokit-user-client-class \(quoted))"
        case "user-preference-read", "user-preference-write":
            filter = "(preference-domain \(quoted))"
        case "ipc-posix-shm-read-data", "ipc-posix-shm-write-data", "ipc-posix-shm-read*", "ipc-posix-shm-write-create":
            filter = "(ipc-posix-name \(quoted))"
        case _ where operation.hasPrefix("network-"):
            filter = target.hasPrefix("/") ? "(literal \(quoted))" : nil
        default:
            filter = nil
        }
        if target.isEmpty { return "(allow \(operation))" }
        if let filter { return "(allow \(operation) \(filter))" }
        return "; no ready-made filter for \(operation); target was: \(target)\n(allow \(operation))"
    }

    private static let pattern = try! NSRegularExpression(
        pattern: #"^(?:(\d+) duplicate reports? for )?Sandbox: (.+?)\((\d+)\) deny\(\d+\) (\S+)(?: (.*))?$"#)

    /// Parses a log message; nil if it isn't a sandbox denial.
    static func parse(message: String, date: Date, id: Int) -> Denial? {
        let line = message.trimmingCharacters(in: .whitespacesAndNewlines)
        let ns = line as NSString
        guard let m = pattern.firstMatch(in: line, range: NSRange(location: 0, length: ns.length)) else { return nil }
        func group(_ i: Int) -> String? {
            let r = m.range(at: i)
            return r.location == NSNotFound ? nil : ns.substring(with: r)
        }
        return Denial(id: id, date: date,
                      process: group(2) ?? "?", pid: Int(group(3) ?? "") ?? 0,
                      operation: group(4) ?? "?", target: group(5) ?? "",
                      count: Int(group(1) ?? "") ?? 1)
    }
}

/// Identical denials (same process name, operation and target), counted.
struct DenialGroup: Identifiable {
    var id: String { key }
    let key: String
    let process: String
    let operation: String
    let target: String
    var first: Date
    var last: Date
    var count: Int
    var pids: Set<Int>
    /// The latest denial in the group.
    var sample: Denial
}

/// Records sandbox denials from the unified log while QuicksandSLS is open.
///
/// macOS keeps almost none of these reports in its stored log (tested: 0 of
/// ~4,300 in 15 seconds), so they can only be seen live. QuicksandSLS therefore
/// starts recording when it opens, not when the window is shown. It runs
/// /usr/bin/log, which doesn't need admin rights for these kernel messages.
@MainActor
final class DenialLog: ObservableObject {
    static let shared = DenialLog()

    /// The latest denials, oldest first, capped at `maxEntries`.
    @Published private(set) var denials: [Denial] = []
    /// Every kind of denial since recording started (or Clear), with counts.
    @Published private(set) var groups: [String: DenialGroup] = [:]
    @Published private(set) var since: Date?
    @Published private(set) var running = false
    @Published private(set) var paused = false
    @Published private(set) var error: String?

    /// A noisy app can log hundreds of denials a second; keep the latest.
    static let maxEntries = 20_000
    /// Also read whatever the stored log kept from just before starting.
    static let backfill = "10m"
    /// Processes of QuicksandSLS copies: every wrapped binary is renamed
    /// "Sandboxed <name>" (see Launcher/launcher.c).
    static let copyPrefix = "Sandboxed "

    private var stream: Process?
    private var nextID = 0
    // Recorded continuously; published at most twice a second, and not at
    // all while paused.
    private var store: [Denial] = []
    private var groupStore: [String: DenialGroup] = [:]
    private var flushScheduled = false
    /// While history is still loading: live entries already recorded, so the
    /// overlap between the two isn't counted twice. nil once history is in.
    private var liveSeen: Set<String>? = nil

    func start() {
        guard !running else { return }
        running = true
        error = nil
        since = Date()
        let predicate = #"sender == "Sandbox""#
        // Follow first, then load history alongside it, so nothing logged
        // while history loads is missed. Both emit one JSON object per line.
        liveSeen = []
        run(["stream", "--style", "ndjson", "--predicate", predicate], history: false) {
            self.running = false
        }
        run(["show", "--last", Self.backfill, "--style", "ndjson", "--predicate", predicate], history: true) {
            self.liveSeen = nil
            self.store.sort { $0.date < $1.date }  // history arrived after some live entries
            self.scheduleFlush()
        }
    }

    func stop() {
        stream?.terminate()
        stream = nil
        running = false
    }

    func setPaused(_ on: Bool) {
        paused = on
        if !on { flush() }
    }

    func clear() {
        store = []
        groupStore = [:]
        since = Date()
        flush()
    }

    private func run(_ args: [String], history: Bool, then done: @escaping @MainActor () -> Void) {
        let follow = !history
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/log")
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        let splitter = LineSplitter()
        out.fileHandleForReading.readabilityHandler = { handle in
            let chunk = handle.availableData
            if chunk.isEmpty { handle.readabilityHandler = nil; return }
            let parsed = splitter.lines(adding: chunk).compactMap(LogLine.decode)
            if !parsed.isEmpty { Task { @MainActor in self.receive(parsed, history: history) } }
        }
        p.terminationHandler = { proc in
            Task { @MainActor in
                if follow && self.running && proc.terminationStatus != 0 && proc.terminationReason != .uncaughtSignal {
                    self.error = "log stream exited (\(proc.terminationStatus))"
                }
                done()
            }
        }
        do {
            try p.run()
            if follow { stream = p }
        } catch {
            self.error = "Couldn't run /usr/bin/log: \(error.localizedDescription)"
            running = false
        }
    }

    private func receive(_ entries: [(String, Date)], history: Bool) {
        for (msg, date) in entries {
            if liveSeen != nil {
                let key = "\(date.timeIntervalSince1970)\u{1}\(msg)"
                if history {
                    if liveSeen!.contains(key) { continue }
                } else {
                    liveSeen!.insert(key)
                }
            }
            guard let d = Denial.parse(message: msg, date: date, id: nextID) else { continue }
            nextID += 1
            store.append(d)
            let key = d.groupKey
            if var g = groupStore[key] {
                g.first = min(g.first, d.date)
                if d.date >= g.last { g.last = d.date; g.sample = d }
                g.count += d.count
                g.pids.insert(d.pid)
                groupStore[key] = g
            } else {
                groupStore[key] = DenialGroup(key: key, process: d.process, operation: d.operation,
                                              target: d.target, first: d.date, last: d.date,
                                              count: d.count, pids: [d.pid], sample: d)
            }
        }
        if store.count > Self.maxEntries + Self.maxEntries / 4 {
            store.removeFirst(store.count - Self.maxEntries)
        }
        scheduleFlush()
    }

    private func scheduleFlush() {
        guard !flushScheduled else { return }
        flushScheduled = true
        Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(500))
            self.flushScheduled = false
            self.flush()
        }
    }

    private func flush() {
        guard !paused else { return }
        if store.count > Self.maxEntries { store.removeFirst(store.count - Self.maxEntries) }
        denials = store
        groups = groupStore
    }
}

/// Splits a byte stream into lines. A pipe's readability handler is called
/// one chunk at a time, never concurrently, so the buffer needs no lock.
private final class LineSplitter: @unchecked Sendable {
    private var buffer = Data()

    func lines(adding chunk: Data) -> [Data] {
        buffer.append(chunk)
        var out: [Data] = []
        while let nl = buffer.firstIndex(of: 0x0A) {
            out.append(buffer[buffer.startIndex..<nl])
            buffer.removeSubrange(buffer.startIndex...nl)
        }
        return out
    }
}

/// Decoding one line of `log --style ndjson` output.
private enum LogLine {
    private struct Entry: Decodable {
        let eventMessage: String?
        let timestamp: String?
    }

    /// e.g. 2026-11-22 15:03:51.098788-0700. Parsed with a fresh formatter
    /// per call site thread; DateFormatter isn't safe to share across threads.
    private static func date(_ s: String) -> Date? {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSSSSSZ"
        return f.date(from: s)
    }

    /// One line → (message, date); nil for non-entries such as log show's
    /// trailing summary.
    static func decode(_ line: Data) -> (String, Date)? {
        guard let e = try? JSONDecoder().decode(Entry.self, from: line), let msg = e.eventMessage,
              msg.contains("Sandbox: ") else { return nil }
        return (msg, e.timestamp.flatMap(date) ?? Date())
    }
}
