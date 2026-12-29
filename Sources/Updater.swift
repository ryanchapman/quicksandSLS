import CryptoKit
import Foundation

/// Keeps a sandboxed copy up to date from the app's official release feed.
///
/// Flow (`QuicksandSLS --update <copy.app>`, run by a LaunchAgent):
///  1. Read the copy's build recipe (Contents/Resources/sandboxer-build.json).
///  2. At most every `checkInterval`, ask the feed for the current release.
///  3. Download it into ~/Library/Caches/local.quicksandsls and verify it: the
///     feed's SHA-256 and size, the code signature, the Developer ID team, the
///     bundle ID and version, and Apple's notarization.
///  4. Build the new sandboxed copy next to it, with the same settings.
///  5. Swap it into place once the copy isn't running. Until then it waits
///     (each run retries) and the old copy keeps working.
/// The copy's policy can't write to any of these folders (see
/// AppBuilder.protectionRules), because this job runs outside its sandbox.
enum Updater {
    enum Outcome {
        case upToDate(String)
        case notChecked(String)
        case waiting(String)   // ready, but the copy is running
        case updated(String)
    }

    static let checkInterval: TimeInterval = 4 * 3600

    static var supportDir: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/QuicksandSLS")
    }
    static var cacheDir: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Caches/local.quicksandsls")
    }

    struct Release: Codable {
        let version: String
        let url: String
        /// Not every feed has one (Superego's doesn't). Without it, the
        /// download is trusted only by its signature, team and notarization.
        let sha256: String?
        let size: Int?
    }

    /// Per-copy state: when the feed was last asked, and a build waiting to
    /// be swapped in.
    struct State: Codable {
        var lastCheck: Date?
        var readyVersion: String?
    }

    // MARK: - Main entry

    static func run(copy: URL, force: Bool, log: AppBuilder.Log) throws -> Outcome {
        let copy = copy.standardizedFileURL
        let recipe = try BuildRecipe.read(from: copy)
        guard let update = recipe.update else {
            throw BuildError("\(copy.lastPathComponent) wasn't built with an update source")
        }
        let work = cacheDir.appendingPathComponent(slug(for: copy))
        try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
        var state = readState(work)
        let ready = work.appendingPathComponent("ready/\(copy.lastPathComponent)")

        // A build from an earlier run may be waiting for the copy to quit.
        if let v = state.readyVersion, FileManager.default.fileExists(atPath: ready.path),
           isNewer(v, than: recipe.sourceVersion) || force {
            return try install(ready, version: v, over: copy, work: work, state: &state, log: log)
        }

        if !force, let last = state.lastCheck, Date().timeIntervalSince(last) < checkInterval {
            return .notChecked("checked \(Int(Date().timeIntervalSince(last) / 60)) min ago")
        }

        log("Checking for updates to \(recipe.sourceBundleID) (have \(recipe.sourceVersion))…")
        // Recorded first, so an unreachable feed is retried every 4 hours,
        // not every run.
        state.lastCheck = Date()
        writeState(state, work)
        let release = try latestRelease(update, currentVersion: recipe.sourceVersion)
        guard isNewer(release.version, than: recipe.sourceVersion) || force else {
            log("Up to date (\(recipe.sourceVersion)).")
            return .upToDate(recipe.sourceVersion)
        }
        log("Release \(release.version) available.")

        let original = try downloadAndVerify(release, update: update, bundleID: recipe.sourceBundleID,
                                             work: work, log: log)
        try rebuild(copy: copy, from: original, version: release.version, recipe: recipe,
                    into: ready, log: log)
        state.readyVersion = release.version
        writeState(state, work)
        try? FileManager.default.removeItem(at: original.deletingLastPathComponent())  // extracted original
        return try install(ready, version: release.version, over: copy, work: work, state: &state, log: log)
    }

    // MARK: - Feed

    static func latestRelease(_ update: Profile.Update, currentVersion: String) throws -> Release {
        func url(arch: String) -> URL? {
            var s = update.feed
            let values = ["arch": arch, "version": currentVersion,
                          "os_version": ProcessInfo.processInfo.operatingSystemVersionString
                              .components(separatedBy: " ").dropFirst().first ?? "",
                          "device_id": deviceID()]
            for (k, v) in values {
                s = s.replacingOccurrences(of: "{\(k)}",
                                           with: v.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? v)
            }
            return URL(string: s)
        }
        var lastError = "no answer"
        for arch in [nativeArch(), "universal"] {
            guard let feed = url(arch: arch) else { throw BuildError("Bad feed URL in profile") }
            let (data, status) = try fetch(feed)
            guard status == 200 else { lastError = "HTTP \(status)"; continue }
            struct Feed: Decodable {
                struct Entry: Decodable { let updateTo: Release }
                let currentRelease: String?
                let releases: [Entry]
            }
            let f = try JSONDecoder().decode(Feed.self, from: data)
            let releases = f.releases.map(\.updateTo)
            if let r = releases.first(where: { $0.version == f.currentRelease }) ?? releases.first { return r }
            lastError = "feed lists no releases"
        }
        throw BuildError("Update feed: \(lastError)")
    }

    static func nativeArch() -> String {
        var sys = utsname()
        uname(&sys)
        let machine = withUnsafeBytes(of: &sys.machine) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        return machine == "arm64" ? "arm64" : "x64"
    }

    /// A random ID for the feed's required device_id. Deliberately not the
    /// app's own device ID: it identifies only this QuicksandSLS install.
    static func deviceID() -> String {
        let file = supportDir.appendingPathComponent("device-id")
        if let id = try? String(contentsOf: file, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
           !id.isEmpty { return id }
        let id = UUID().uuidString.lowercased()
        try? FileManager.default.createDirectory(at: supportDir, withIntermediateDirectories: true)
        try? id.write(to: file, atomically: true, encoding: .utf8)
        return id
    }

    // MARK: - Download and verify

    static func downloadAndVerify(_ release: Release, update: Profile.Update, bundleID: String,
                                  work: URL, log: AppBuilder.Log) throws -> URL {
        guard let url = URL(string: release.url), url.scheme == "https",
              let host = url.host, update.downloadHosts.contains(host) else {
            throw BuildError("Release URL isn't on an allowed host: \(release.url)")
        }
        let dir = work.appendingPathComponent("download-\(release.version)")
        try? FileManager.default.removeItem(at: dir)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let zip = dir.appendingPathComponent("release.zip")

        log("Downloading \(url.lastPathComponent) (\(ByteCountFormatter.string(fromByteCount: Int64(release.size ?? 0), countStyle: .file)))…")
        try download(url, to: zip)

        let size = (try FileManager.default.attributesOfItem(atPath: zip.path)[.size] as? NSNumber)?.intValue ?? -1
        if let expected = release.size, expected != size {
            throw BuildError("Download is \(size) bytes, the feed says \(expected)")
        }
        if let expected = release.sha256 {
            let digest = try sha256(of: zip)
            guard digest == expected.lowercased() else {
                throw BuildError("SHA-256 mismatch: got \(digest), the feed says \(expected)")
            }
            log("  SHA-256 matches the feed.")
        } else {
            log("  The feed gives no SHA-256; relying on the code signature and notarization.")
        }

        let extracted = dir.appendingPathComponent("extracted")
        try AppBuilder.runChecked("/usr/bin/ditto", ["-x", "-k", zip.path, extracted.path])
        try? FileManager.default.removeItem(at: zip)
        guard let app = try FileManager.default.contentsOfDirectory(at: extracted, includingPropertiesForKeys: nil)
            .first(where: { $0.pathExtension == "app" }) else {
            throw BuildError("The release has no .app inside")
        }
        try verify(app, teamID: update.teamID, bundleID: bundleID, version: release.version, log: log)
        return app
    }

    /// The app must be intact, signed by the expected Developer ID team, the
    /// expected app at the expected version, and notarized by Apple.
    static func verify(_ app: URL, teamID: String, bundleID: String, version: String,
                       log: AppBuilder.Log) throws {
        let sig = try AppBuilder.run("/usr/bin/codesign", ["--verify", "--deep", "--strict", app.path])
        guard sig.status == 0 else { throw BuildError("Code signature is invalid:\n\(sig.err)") }

        let info = try AppBuilder.run("/usr/bin/codesign", ["-dv", "--verbose=2", app.path])
        let details = info.err + info.out
        guard details.contains("TeamIdentifier=\(teamID)\n"),
              details.contains("Authority=Developer ID Application:") else {
            throw BuildError("Not signed by Developer ID team \(teamID)")
        }

        let plist = try AppBuilder.inspect(app: app)
        guard plist.bundleID == bundleID else {
            throw BuildError("Bundle ID is \(plist.bundleID), expected \(bundleID)")
        }
        guard plist.version == version else {
            throw BuildError("App version is \(plist.version), the feed says \(version)")
        }

        let gk = try AppBuilder.run("/usr/sbin/spctl", ["--assess", "--type", "execute", "-vv", app.path])
        guard gk.status == 0, (gk.err + gk.out).contains("source=Notarized Developer ID") else {
            throw BuildError("Gatekeeper rejects it or it isn't notarized:\n\(gk.err)")
        }
        log("  Signed by Developer ID team \(teamID), notarized, \(bundleID) \(version).")
    }

    // MARK: - Rebuild and install

    static func rebuild(copy: URL, from original: URL, version: String, recipe: BuildRecipe,
                        into ready: URL, log: AppBuilder.Log) throws {
        // The current built-in profile if there is one (so fixes carry over),
        // otherwise the policy exactly as it was given.
        let policy: URL
        var next = recipe
        if let id = recipe.profileID, let profile = Profile.builtIn().first(where: { $0.id == id }) {
            policy = profile.policyURL
            next.appSettings = profile.spec.appSettings ?? []
            next.env = profile.spec.env
            log("Using the \(profile.name) profile's current policy and app settings.")
        } else {
            policy = copy.appendingPathComponent("Contents/Resources/\(BuildRecipe.sourcePolicyName)")
        }
        guard let launcher = Bundle.main.url(forResource: "sandboxer-launcher", withExtension: nil) else {
            throw BuildError("Launcher stub missing from QuicksandSLS.app")
        }
        try? FileManager.default.removeItem(at: ready)
        try FileManager.default.createDirectory(at: ready.deletingLastPathComponent(), withIntermediateDirectories: true)
        next.sourceVersion = version
        try AppBuilder.build(app: original, policy: policy, params: recipe.params,
                             launchArgs: recipe.launchArgs, chromiumHelpers: recipe.chromiumHelpers,
                             keepSignature: recipe.keepSignature ?? false, recipe: next, output: ready, launcher: launcher, log: log)
    }

    static func install(_ ready: URL, version: String, over copy: URL, work: URL,
                        state: inout State, log: AppBuilder.Log) throws -> Outcome {
        if isRunning(copy) {
            log("\(copy.lastPathComponent) is running; \(version) will be installed after you quit it.")
            notifyOnce(state: &state, work: work, version: version,
                       "\(version) is ready. Quit \(copy.deletingPathExtension().lastPathComponent) to install it.")
            return .waiting(version)
        }
        _ = try FileManager.default.replaceItemAt(copy, withItemAt: ready)
        state.readyVersion = nil
        writeState(state, work)
        try? FileManager.default.removeItem(at: work.appendingPathComponent("ready"))
        try? FileManager.default.removeItem(at: work.appendingPathComponent("notified"))
        log("Installed \(version) → \(copy.path)")
        notify("\(copy.deletingPathExtension().lastPathComponent) updated to \(version).")
        return .updated(version)
    }

    /// Any process running from inside the copy's bundle.
    static func isRunning(_ copy: URL) -> Bool {
        guard let r = try? AppBuilder.run("/bin/ps", ["-axo", "command="]) else { return false }
        // Processes show the real path (e.g. /private/tmp/…), which a
        // standardized URL may not use (/tmp/…), so check both forms.
        // (URL.resolvingSymlinksInPath strips /private again; realpath doesn't.)
        var real = copy.path
        if let r = realpath(copy.path, nil) { real = String(cString: r); free(r) }
        let prefixes = Set([copy.path, real]).map { $0 + "/Contents/" }
        return r.out.split(separator: "\n").contains { line in prefixes.contains { line.hasPrefix($0) } }
    }

    // MARK: - LaunchAgent

    static func label(for copy: URL) -> String { "local.quicksandsls.update.\(slug(for: copy))" }

    /// Installs QuicksandSLS where the copy can't change it, and a LaunchAgent
    /// that runs `--update` for the copy every 30 minutes (the feed itself is
    /// asked at most every 4 hours).
    @discardableResult
    static func installAgent(copy: URL, quicksandApp: URL, log: AppBuilder.Log) throws -> URL {
        let fm = FileManager.default
        let (installed, _) = try installQuicksand(from: quicksandApp)
        let label = label(for: copy)
        let logs = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/QuicksandSLS")
        try fm.createDirectory(at: logs, withIntermediateDirectories: true)
        let agents = fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents")
        try fm.createDirectory(at: agents, withIntermediateDirectories: true)
        let plistURL = agents.appendingPathComponent("\(label).plist")
        let plist: [String: Any] = [
            "Label": label,
            "ProgramArguments": [installed.appendingPathComponent("Contents/MacOS/QuicksandSLS").path,
                                 "--update", copy.path],
            "StartInterval": 1800,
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
        log("Automatic updates on: \(label) (log: ~/Library/Logs/QuicksandSLS/\(label).log)")
        return plistURL
    }

    /// Copies QuicksandSLS to supportDir, which no sandboxed copy can write
    /// to, unless that copy is already the same. Returns it, and whether it
    /// changed.
    static func installQuicksand(from quicksandApp: URL) throws -> (URL, Bool) {
        let fm = FileManager.default
        try fm.createDirectory(at: supportDir, withIntermediateDirectories: true)
        let installed = supportDir.appendingPathComponent("QuicksandSLS.app")
        guard quicksandApp.standardizedFileURL != installed.standardizedFileURL else { return (installed, false) }
        func same(_ path: String) -> Bool {
            guard let a = try? Data(contentsOf: quicksandApp.appendingPathComponent(path), options: .mappedIfSafe),
                  let b = try? Data(contentsOf: installed.appendingPathComponent(path), options: .mappedIfSafe)
            else { return false }
            return a == b
        }
        if same("Contents/MacOS/QuicksandSLS"), same("Contents/Resources/sandboxer-launcher") {
            return (installed, false)
        }
        try? fm.removeItem(at: installed)
        try AppBuilder.runChecked("/bin/cp", ["-R", quicksandApp.path, installed.path])
        return (installed, true)
    }

    static func uninstallAgent(copy: URL, log: AppBuilder.Log) throws {
        let label = label(for: copy)
        _ = try? AppBuilder.run("/bin/launchctl", ["bootout", "gui/\(getuid())/\(label)"])
        let plist = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/\(label).plist")
        try? FileManager.default.removeItem(at: plist)
        log("Automatic updates off for \(copy.lastPathComponent)")
    }

    // MARK: - Helpers

    static func slug(for copy: URL) -> String {
        let name = copy.deletingPathExtension().lastPathComponent.lowercased()
        let s = name.map { $0.isLetter || $0.isNumber ? String($0) : "-" }.joined()
        return s.split(separator: "-").joined(separator: "-")
    }

    /// Numeric, dot-separated comparison: is `a` newer than `b`?
    static func isNewer(_ a: String, than b: String) -> Bool {
        let x = a.split(separator: ".").map { Int($0) ?? 0 }
        let y = b.split(separator: ".").map { Int($0) ?? 0 }
        for i in 0..<max(x.count, y.count) {
            let p = i < x.count ? x[i] : 0, q = i < y.count ? y[i] : 0
            if p != q { return p > q }
        }
        return false
    }

    static func fetch(_ url: URL) throws -> (Data, Int) {
        var result: Result<(Data, Int), Error> = .failure(BuildError("no response"))
        let done = DispatchSemaphore(value: 0)
        var request = URLRequest(url: url, timeoutInterval: 60)
        request.setValue("QuicksandSLS", forHTTPHeaderField: "User-Agent")
        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error { result = .failure(error) } else {
                result = .success((data ?? Data(), (response as? HTTPURLResponse)?.statusCode ?? 0))
            }
            done.signal()
        }.resume()
        done.wait()
        return try result.get()
    }

    static func download(_ url: URL, to dest: URL) throws {
        var failure: Error?
        let done = DispatchSemaphore(value: 0)
        var request = URLRequest(url: url, timeoutInterval: 600)
        request.setValue("QuicksandSLS", forHTTPHeaderField: "User-Agent")
        URLSession.shared.downloadTask(with: request) { tmp, response, error in
            defer { done.signal() }
            if let error { failure = error; return }
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            guard status == 200, let tmp else { failure = BuildError("Download failed: HTTP \(status)"); return }
            do { try FileManager.default.moveItem(at: tmp, to: dest) } catch { failure = error }
        }.resume()
        done.wait()
        if let failure { throw failure }
    }

    static func sha256(of file: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: file)
        defer { try? handle.close() }
        var hasher = SHA256()
        while let chunk = try handle.read(upToCount: 4 << 20), !chunk.isEmpty { hasher.update(data: chunk) }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    static func readState(_ work: URL) -> State {
        guard let data = try? Data(contentsOf: work.appendingPathComponent("state.json")),
              let s = try? JSONDecoder().decode(State.self, from: data) else { return State() }
        return s
    }

    static func writeState(_ state: State, _ work: URL) {
        if let data = try? JSONEncoder().encode(state) {
            try? data.write(to: work.appendingPathComponent("state.json"), options: .atomic)
        }
    }

    static func notify(_ message: String) {
        let escaped = message.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        _ = try? AppBuilder.run("/usr/bin/osascript", ["-e", "display notification \"\(escaped)\" with title \"QuicksandSLS\""])
    }

    /// "Ready, quit to install" once per version, not every 30 minutes.
    static func notifyOnce(state: inout State, work: URL, version: String, _ message: String) {
        let marker = work.appendingPathComponent("notified")
        if (try? String(contentsOf: marker, encoding: .utf8)) == version { return }
        notify(message)
        try? version.write(to: marker, atomically: true, encoding: .utf8)
    }
}
