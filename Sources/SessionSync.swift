import Darwin
import Foundation

/// Keeps the Claude Code session list in step between the original app and
/// its sandboxed copy.
///
/// The conversations themselves already live in ~/.claude/projects, which both
/// apps share. What each app keeps on its own is the sidebar entry for each
/// session: one `local_<id>.json` file per session in
/// `<app folder>/claude-code-sessions/<account>/<org>/`. This copies entries
/// that one app has and the other doesn't.
///
/// It is deliberately add-only, so it can run while either app is open:
/// - only `local_*.json` session files are copied, never the app's other files
///   there (archived-sessions.idx, scheduled-tasks.json, waiting-input) or
///   anything else in the app's folder;
/// - a file is never overwritten: it's written under a temporary name and
///   renamed into place with RENAME_EXCL, which fails if the name exists;
/// - a session is skipped if the other app already has the same sessionId or
///   conversation (cliSessionId) under any file name;
/// - only into an <account>/<org> folder the other app has already made, so
///   nothing is copied for an account that app hasn't signed in to;
/// - sessions whose folder is inside either app's own folder (scratch
///   workspaces, worktrees) are skipped: they don't work in the other app;
/// - sessions whose conversation isn't in ~/.claude/projects are skipped;
/// - symbolic links are never followed, on either side.
/// Archiving, renaming or deleting a session isn't carried over, and an app
/// may only show new entries after it's restarted.
///
/// Entries copied out of the sandboxed copy into the original app lose their
/// permission grants and injected text (see `sanitizeForOriginal`), because
/// the copy's sandbox can write those files and the original app isn't
/// sandboxed.
enum SessionSync {
    struct Spec: Codable, Hashable {
        /// Session folder of the original app, e.g.
        /// $HOME/Library/Application Support/Claude/claude-code-sessions
        let original: String
        /// Session folder of the sandboxed copy.
        let copy: String
        /// Sessions whose folder is inside one of these are skipped.
        let skipUnder: [String]
        /// Where each session's conversation must exist: <dir>/*/<cliSessionId>.jsonl
        let transcripts: String
    }

    enum Interval: Int, CaseIterable, Identifiable {
        case fiveMinutes = 300
        case hour = 3600
        case day = 86400
        var id: Int { rawValue }
        var label: String {
            switch self {
            case .fiveMinutes: return "Every 5 minutes"
            case .hour: return "Every hour"
            case .day: return "Every 24 hours"
            }
        }
    }

    struct Result {
        var toOriginal = 0
        var toCopy = 0
        var skipped: [String] = []
    }

    static let maxFileSize = 4 << 20

    // MARK: - Sync

    static func spec(for copy: URL) throws -> Spec {
        let recipe = try BuildRecipe.read(from: copy)
        guard let id = recipe.profileID, let profile = Profile.builtIn().first(where: { $0.id == id }),
              let spec = profile.spec.sessionSync else {
            throw BuildError("\(copy.lastPathComponent)'s profile doesn't support session sync")
        }
        return spec
    }

    static func run(copy: URL, log: AppBuilder.Log) throws -> Result {
        try run(spec: spec(for: copy),
                ledgerURL: Updater.supportDir.appendingPathComponent("session-sync/\(Updater.slug(for: copy)).json"),
                log: log)
    }

    static func run(spec: Spec, ledgerURL: URL, log: AppBuilder.Log) throws -> Result {
        let original = URL(fileURLWithPath: AppBuilder.expandHome(spec.original))
        let sandboxed = URL(fileURLWithPath: AppBuilder.expandHome(spec.copy))
        let skip = spec.skipUnder.map { AppBuilder.expandHome($0) }
        let transcripts = Set(transcriptIDs(in: URL(fileURLWithPath: AppBuilder.expandHome(spec.transcripts))))
        let ledger = readLedger(ledgerURL)
        var result = Result()
        result.toCopy = try copyNew(from: original, to: sandboxed, sanitize: false, skipUnder: skip,
                                    transcripts: transcripts, ledger: ledger, result: &result)
        result.toOriginal = try copyNew(from: sandboxed, to: original, sanitize: true, skipUnder: skip,
                                        transcripts: transcripts, ledger: ledger, result: &result)
        // Remember every session both apps now have, so one deleted from
        // either app later isn't copied back.
        let both = allSessionIDs(in: original).intersection(allSessionIDs(in: sandboxed))
        writeLedger(ledger.union(both), to: ledgerURL)
        log("Sessions synced: \(result.toCopy) to the sandboxed copy, \(result.toOriginal) to the original app.")
        for s in result.skipped { log("  skipped \(s)") }
        return result
    }

    private static func copyNew(from src: URL, to dst: URL, sanitize: Bool, skipUnder: [String],
                                transcripts: Set<String>, ledger: Set<String>, result: inout Result) throws -> Int {
        guard isRealDirectory(src), isRealDirectory(dst) else { return 0 }
        var copied = 0
        for account in realSubdirectories(of: src) {
            for org in realSubdirectories(of: account) {
                let rel = account.lastPathComponent + "/" + org.lastPathComponent
                let target = dst.appendingPathComponent(rel)
                // Only into folders the other app made itself, and never through a link.
                guard isRealDirectory(dst.appendingPathComponent(account.lastPathComponent)),
                      isRealDirectory(target) else { continue }
                let existing = sessionKeys(in: target)
                for file in sessionFiles(in: org) where !existing.names.contains(file.lastPathComponent) {
                    guard var object = readSession(file) else { continue }
                    let sid = object["sessionId"] as? String ?? ""
                    let cli = object["cliSessionId"] as? String ?? ""
                    guard "\(sid).json" == file.lastPathComponent else { continue }
                    if existing.ids.contains(sid) || (!cli.isEmpty && existing.clis.contains(cli)) { continue }
                    if ledger.contains(sid) { continue }  // both had it once: deleted here since
                    // The app leaves deleted_<id> (no "local_") when you delete a session.
                    if existing.names.contains("deleted_" + sid.dropFirst("local_".count)) { continue }
                    let title = object["title"] as? String ?? sid
                    let folders = ["cwd", "originCwd"].compactMap { object[$0] as? String }
                    if folders.contains(where: { f in skipUnder.contains { isInside(f, $0) } }) {
                        continue  // scratch workspace or worktree of one app
                    }
                    guard !cli.isEmpty, transcripts.contains(cli) else {
                        result.skipped.append("\"\(title)\": its conversation isn't in ~/.claude/projects")
                        continue
                    }
                    if sanitize { sanitizeForOriginal(&object) }
                    do {
                        let data = try JSONSerialization.data(withJSONObject: object)
                        if try writeNew(data, to: target.appendingPathComponent(file.lastPathComponent)) {
                            copied += 1
                        }
                    } catch {
                        result.skipped.append("\"\(title)\": \(error.localizedDescription)")
                    }
                }
            }
        }
        return copied
    }

    /// Fields that grant permissions or add text to what Claude is told.
    /// The sandboxed copy can write its session files, so these aren't
    /// carried into the unsandboxed original app.
    static let fieldsDroppedForOriginal = [
        "sessionPermissionUpdates", "alwaysAllowedReasons", "chromePermissionMode",
        "cuAllowedApps", "cuGrantFlags", "scheduledTasks", "pendingSystemReminder",
        "queuedSideSessionNotes", "promptAppendSnapshot", "toolSurfaceSnapshot",
        "remoteMcpServersConfig", "connectorKeyHolders", "shellFolders",
    ]
    /// Permission modes kept as they are; anything else becomes "default".
    static let safePermissionModes: Set<String> = ["default", "plan", "auto"]

    static func sanitizeForOriginal(_ object: inout [String: Any]) {
        for key in fieldsDroppedForOriginal { object.removeValue(forKey: key) }
        if let mode = object["permissionMode"] as? String, !safePermissionModes.contains(mode) {
            object["permissionMode"] = "default"
        }
    }

    // MARK: - Ledger

    static func allSessionIDs(in root: URL) -> Set<String> {
        var ids = Set<String>()
        guard isRealDirectory(root) else { return ids }
        for account in realSubdirectories(of: root) {
            for org in realSubdirectories(of: account) {
                for name in (try? FileManager.default.contentsOfDirectory(atPath: org.path)) ?? []
                where name.hasPrefix("local_") && name.hasSuffix(".json") {
                    ids.insert(String(name.dropLast(5)))
                }
            }
        }
        return ids
    }

    static func readLedger(_ url: URL) -> Set<String> {
        guard let data = try? Data(contentsOf: url),
              let ids = try? JSONDecoder().decode([String].self, from: data) else { return [] }
        return Set(ids)
    }

    static func writeLedger(_ ids: Set<String>, to url: URL) {
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(ids.sorted()) { try? data.write(to: url, options: .atomic) }
    }

    // MARK: - Files

    /// lstat-based: true only for a directory that isn't a symbolic link.
    static func isRealDirectory(_ url: URL) -> Bool {
        var st = stat()
        return lstat(url.path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR
    }

    static func isRegularFile(_ url: URL) -> Bool {
        var st = stat()
        return lstat(url.path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG && st.st_size <= maxFileSize
    }

    static func realSubdirectories(of dir: URL) -> [URL] {
        ((try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
            .filter { !$0.lastPathComponent.hasPrefix(".") && isRealDirectory($0) }
    }

    static func sessionFiles(in dir: URL) -> [URL] {
        ((try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.lastPathComponent.hasPrefix("local_") && $0.pathExtension == "json" && isRegularFile($0) }
    }

    static func readSession(_ file: URL) -> [String: Any]? {
        // O_NOFOLLOW: the file may have been swapped for a link since lstat.
        let fd = open(file.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        guard let data = try? handle.read(upToCount: maxFileSize + 1), data.count <= maxFileSize,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return object
    }

    static func sessionKeys(in dir: URL) -> (names: Set<String>, ids: Set<String>, clis: Set<String>) {
        var names = Set<String>(), ids = Set<String>(), clis = Set<String>()
        for name in (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? [] {
            names.insert(name)
            let file = dir.appendingPathComponent(name)
            guard name.hasPrefix("local_"), name.hasSuffix(".json"), let o = readSession(file) else { continue }
            if let s = o["sessionId"] as? String { ids.insert(s) }
            if let c = o["cliSessionId"] as? String { clis.insert(c) }
        }
        return (names, ids, clis)
    }

    /// Writes `data` to `dest` only if nothing is there. Returns false if
    /// something already is.
    static func writeNew(_ data: Data, to dest: URL) throws -> Bool {
        let dir = dest.deletingLastPathComponent()
        let tmp = dir.appendingPathComponent(".quicksandsls-\(UUID().uuidString).tmp")
        let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw BuildError("can't create \(tmp.path): \(String(cString: strerror(errno)))") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        do {
            try handle.write(contentsOf: data)
            try handle.synchronize()
        } catch {
            unlink(tmp.path)
            throw error
        }
        if renamex_np(tmp.path, dest.path, UInt32(RENAME_EXCL)) != 0 {
            let err = errno
            unlink(tmp.path)
            if err == EEXIST { return false }
            throw BuildError(String(cString: strerror(err)))
        }
        return true
    }

    /// Conversation IDs: the names of <dir>/<project>/<id>.jsonl.
    static func transcriptIDs(in dir: URL) -> [String] {
        realSubdirectories(of: dir).flatMap { project in
            ((try? FileManager.default.contentsOfDirectory(atPath: project.path)) ?? [])
                .filter { $0.hasSuffix(".jsonl") }.map { String($0.dropLast(6)) }
        }
    }

    /// Whether `path` is `folder` or inside it, by whole path components.
    static func isInside(_ path: String, _ folder: String) -> Bool {
        let p = URL(fileURLWithPath: path).standardizedFileURL.pathComponents
        let f = URL(fileURLWithPath: folder).standardizedFileURL.pathComponents
        return p.count >= f.count && Array(p.prefix(f.count)) == f
    }

    // MARK: - LaunchAgent

    static func label(for copy: URL) -> String { "local.quicksandsls.sessionsync.\(Updater.slug(for: copy))" }

    static func plistURL(for copy: URL) -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/\(label(for: copy)).plist")
    }

    /// The interval of the installed agent, or nil if sync is off.
    static func installedInterval(for copy: URL) -> Interval? {
        guard let data = try? Data(contentsOf: plistURL(for: copy)),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let seconds = plist["StartInterval"] as? Int else { return nil }
        return Interval(rawValue: seconds) ?? .fiveMinutes
    }

    static func installAgent(copy: URL, interval: Interval, quicksandApp: URL, log: AppBuilder.Log) throws {
        let fm = FileManager.default
        _ = try spec(for: copy)
        let (installed, _) = try Updater.installQuicksand(from: quicksandApp)
        let label = label(for: copy)
        let logs = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/QuicksandSLS")
        try fm.createDirectory(at: logs, withIntermediateDirectories: true)
        let plistURL = plistURL(for: copy)
        try fm.createDirectory(at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        let plist: [String: Any] = [
            "Label": label,
            "ProgramArguments": [installed.appendingPathComponent("Contents/MacOS/QuicksandSLS").path,
                                 "--sync-sessions", copy.path],
            "StartInterval": interval.rawValue,
            "RunAtLoad": true,
            "ProcessType": "Background",
            "LowPriorityIO": true,
            "StandardOutPath": logs.appendingPathComponent("\(label).log").path,
            "StandardErrorPath": logs.appendingPathComponent("\(label).log").path,
        ]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: plistURL, options: .atomic)
        let domain = "gui/\(getuid())"
        _ = try? AppBuilder.run("/bin/launchctl", ["bootout", "\(domain)/\(label)"])
        try AppBuilder.runChecked("/bin/launchctl", ["bootstrap", domain, plistURL.path])
        log("Session sync on, \(interval.label.lowercased()): \(label)")
    }

    static func uninstallAgent(copy: URL, log: AppBuilder.Log) {
        let label = label(for: copy)
        _ = try? AppBuilder.run("/bin/launchctl", ["bootout", "gui/\(getuid())/\(label)"])
        try? FileManager.default.removeItem(at: plistURL(for: copy))
        log("Session sync off for \(copy.lastPathComponent)")
    }
}
