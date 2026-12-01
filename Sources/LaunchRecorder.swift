import AppKit
import Foundation

/// Debug Log > Restart & Record: quits a sandboxed copy, resets the denial
/// counts and relaunches it, so the list shows what the sandbox denies from
/// the moment the app opens (many file denials only happen at launch).
@MainActor
final class LaunchRecorder: ObservableObject {
    static let shared = LaunchRecorder()

    enum Phase: Equatable {
        case idle
        case quitting(String)
        /// Didn't quit in time; the user can force it.
        case stuck(String)
        case launching(String)
        /// Recording this launch, started at the given time.
        case recording(String, Date)
        case failed(String)
    }

    @Published private(set) var copies: [URL] = []
    @Published private(set) var phase: Phase = .idle
    @Published private(set) var target: URL?

    var busy: Bool {
        switch phase {
        case .quitting, .launching: return true
        default: return false
        }
    }

    static func name(of copy: URL) -> String { copy.deletingPathExtension().lastPathComponent }

    /// A copy built by QuicksandSLS: its policy is embedded in the bundle.
    static func isCopy(_ url: URL) -> Bool {
        FileManager.default.fileExists(
            atPath: url.appendingPathComponent("Contents/Resources/\(AppBuilder.policyName)").path)
    }

    /// Copies in /Applications and ~/Applications, plus any that are running.
    func refreshCopies() {
        let fm = FileManager.default
        var found = Set<URL>()
        let folders = [URL(fileURLWithPath: "/Applications"),
                       fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications")]
        for folder in folders {
            for url in (try? fm.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []
            where url.pathExtension == "app" && Self.isCopy(url) {
                found.insert(url.standardizedFileURL)
            }
        }
        for app in NSWorkspace.shared.runningApplications {
            if let url = app.bundleURL, Self.isCopy(url) { found.insert(url.standardizedFileURL) }
        }
        copies = found.sorted { Self.name(of: $0) < Self.name(of: $1) }
    }

    private func running(_ copy: URL) -> [NSRunningApplication] {
        let real = copy.resolvingSymlinksInPath()
        return NSWorkspace.shared.runningApplications.filter { $0.bundleURL?.resolvingSymlinksInPath() == real }
    }

    /// The app itself, or any helper process from inside its bundle.
    private func isRunning(_ copy: URL) -> Bool {
        !running(copy).isEmpty || Updater.isRunning(copy)
    }

    /// Quit (if running), reset the counts, relaunch while recording.
    func restart(_ copy: URL, force: Bool = false) async {
        let copy = copy.standardizedFileURL
        let name = Self.name(of: copy)
        target = copy

        if isRunning(copy) {
            phase = .quitting(name)
            for app in running(copy) { _ = force ? app.forceTerminate() : app.terminate() }
            // Some apps ignore the quit request while busy; a SIGTERM to the
            // main process is the same as quitting from the Dock for Electron.
            var waited = 0.0
            while isRunning(copy) && waited < 15 {
                try? await Task.sleep(for: .milliseconds(250))
                waited += 0.25
                if waited == 3 && !force {
                    for app in running(copy) { kill(app.processIdentifier, SIGTERM) }
                }
            }
            if isRunning(copy) {
                phase = .stuck(name)
                return
            }
        }

        // Make sure the log is being followed before the app starts.
        let log = DenialLog.shared
        if !log.running {
            log.start()
            try? await Task.sleep(for: .seconds(1.5))  // let `log stream` attach
        }
        log.setPaused(false)
        log.clear()

        phase = .launching(name)
        let started = Date()
        do {
            let config = NSWorkspace.OpenConfiguration()
            config.activates = true
            // A copy shares its bundle ID with the original app. Without
            // this, macOS just brings a running original forward and reports
            // success. The copy has quit by now, so this starts exactly one.
            config.createsNewApplicationInstance = true
            let app = try await NSWorkspace.shared.openApplication(at: copy, configuration: config)
            // Check that the app that came up is the copy, not the original.
            guard app.bundleURL?.resolvingSymlinksInPath() == copy.resolvingSymlinksInPath() else {
                phase = .failed("macOS opened \(app.bundleURL?.lastPathComponent ?? "another app") instead of \(name)")
                return
            }
            phase = .recording(name, started)
        } catch {
            phase = .failed("Couldn't open \(name): \(error.localizedDescription)")
        }
    }

    func dismiss() { phase = .idle }
}
