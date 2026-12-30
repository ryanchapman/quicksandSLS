import AppKit
import SwiftUI

// MARK: - Window layout

/// Sidebar: "New Sandboxed App" plus every sandboxed copy QuicksandSLS can
/// find. Picking a copy shows its status and settings, firewall included.
struct RootView: View {
    enum Selection: Hashable {
        case new
        case copy(URL)
        /// A terminal program with its own launcher, by its firewall.json ID.
        case terminal(String)
    }

    @StateObject private var model = Model()
    @StateObject private var copies = CopiesModel()
    @ObservedObject private var firewall = FirewallModel.shared
    @State private var selection: Selection? = .new

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                Label("New Sandboxed App", systemImage: "plus.app").tag(Selection.new)
                Section("Sandboxed Apps") {
                    if copies.copies.isEmpty {
                        Text("None found yet").foregroundStyle(.secondary).font(.caption)
                    }
                    ForEach(copies.copies, id: \.self) { url in
                        HStack(spacing: 6) {
                            Image(nsImage: NSWorkspace.shared.icon(forFile: url.path))
                                .resizable().frame(width: 18, height: 18)
                            Text(LaunchRecorder.name(of: url)).lineLimit(1)
                        }
                        .tag(Selection.copy(url))
                        .contextMenu {
                            Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([url]) }
                        }
                    }
                }
                // Added by `QuicksandSLS --firewall-port` (Profiles/pi).
                let programs = firewall.config.apps.filter { !$0.path.hasSuffix(".app") }
                if !programs.isEmpty {
                    Section("Terminal Programs") {
                        ForEach(programs) { app in
                            Label(app.name, systemImage: "terminal").tag(Selection.terminal(app.id))
                        }
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 190, ideal: 220)
            .toolbar {
                Button { copies.refresh() } label: { Image(systemName: "arrow.clockwise") }
                    .help("Look for sandboxed copies again")
            }
        } detail: {
            switch selection {
            case .copy(let url)?:
                CopyDetailView(copy: url).id(url)
            case .terminal(let id)?:
                TerminalProgramView(id: id).id(id)
            default:
                ContentView(model: model)
            }
        }
        .onAppear { copies.refresh() }
        .onChange(of: model.lastOutput) {
            guard let out = model.lastOutput else { return }
            copies.remember(out)
        }
    }
}

/// Copies in /Applications and ~/Applications, running ones, ones with
/// firewall rules, and ones built here.
@MainActor
final class CopiesModel: ObservableObject {
    @Published private(set) var copies: [URL] = []
    private static let builtKey = "builtCopies"

    func refresh() {
        let fm = FileManager.default
        var found = Set<URL>()
        let recorder = LaunchRecorder.shared
        recorder.refreshCopies()
        found.formUnion(recorder.copies)
        let extra = (UserDefaults.standard.stringArray(forKey: Self.builtKey) ?? [])
            + FirewallStore.load().apps.map(\.path)
        for path in extra {
            let url = URL(fileURLWithPath: path).standardizedFileURL
            if fm.fileExists(atPath: url.path), LaunchRecorder.isCopy(url) { found.insert(url) }
        }
        copies = found.sorted { LaunchRecorder.name(of: $0).localizedCaseInsensitiveCompare(LaunchRecorder.name(of: $1)) == .orderedAscending }
    }

    func remember(_ url: URL) {
        var list = UserDefaults.standard.stringArray(forKey: Self.builtKey) ?? []
        if !list.contains(url.path) { list.append(url.path) }
        UserDefaults.standard.set(list, forKey: Self.builtKey)
        refresh()
    }
}

// MARK: - Live firewall state

/// firewall.json and recent activity, re-read when the agent changes them.
@MainActor
final class FirewallModel: ObservableObject {
    static let shared = FirewallModel()

    @Published private(set) var config = FirewallStore.load()
    @Published private(set) var activity: [String: [FirewallEvent]] = FirewallStore.loadActivity()
    /// Ports something is listening on (the agent, if it's running).
    @Published private(set) var listening: Set<Int> = []
    @Published var error: String?

    private var configDate = FirewallStore.modificationDate()
    private var activityDate = FirewallStore.modificationDate(FirewallStore.activityURL)
    private var timer: Timer?

    private init() {
        timer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { _ in
            Task { @MainActor in FirewallModel.shared.poll() }
        }
        checkListening()
        // Keep the agent current with this build of QuicksandSLS.
        if !config.apps.isEmpty {
            let app = Bundle.main.bundleURL
            Task.detached {
                try? FirewallAgent.install(quicksandApp: app, log: { _ in })
                await MainActor.run { FirewallModel.shared.checkListening() }
            }
        }
    }

    func app(_ id: String) -> FirewallApp? { config.apps.first { $0.id == id } }

    private var polls = 0
    private func poll() {
        let c = FirewallStore.modificationDate()
        if c != configDate { configDate = c; config = FirewallStore.load() }
        let a = FirewallStore.modificationDate(FirewallStore.activityURL)
        if a != activityDate { activityDate = a; activity = FirewallStore.loadActivity() }
        polls += 1
        if polls % 3 == 0 { checkListening() }
    }

    func checkListening() {
        let ports = config.apps.map(\.port)
        Task.detached {
            let open = Set(ports.filter { FirewallStore.portInUse($0) })
            await MainActor.run { FirewallModel.shared.listening = open }
        }
    }

    func change(_ id: String, _ body: (inout FirewallApp) -> Void) {
        do {
            config = try FirewallStore.update { config in
                guard let i = config.apps.firstIndex(where: { $0.id == id }) else { return }
                body(&config.apps[i])
            }
            configDate = FirewallStore.modificationDate()
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    func addRule(_ id: String, _ rule: FirewallRule) {
        change(id) { app in
            app.rules.removeAll { FirewallRules.normalize($0.host) == FirewallRules.normalize(rule.host) && $0.port == rule.port }
            app.rules.append(rule)
        }
    }

    func startAgent() {
        let app = Bundle.main.bundleURL
        Task.detached {
            do {
                try FirewallAgent.install(quicksandApp: app, log: { _ in })
            } catch {
                await MainActor.run { FirewallModel.shared.error = error.localizedDescription }
            }
            try? await Task.sleep(for: .seconds(1))
            await MainActor.run { FirewallModel.shared.checkListening() }
        }
    }
}

// MARK: - One copy

@MainActor
final class CopyState: ObservableObject {
    let copy: URL
    @Published private(set) var info: AppBuilder.AppInfo?
    @Published private(set) var recipe: BuildRecipe?
    @Published private(set) var recipeError: String?
    @Published private(set) var running = false
    @Published private(set) var installedRules: String?
    @Published private(set) var profile: Profile?

    // Settings applied by rewriting the copy.
    @Published var firewallOn = false
    @Published var blockDNS = true
    @Published var autoUpdate = false
    @Published var launchArgs = ""
    @Published var paramNames: [String] = []
    @Published var params: [String: String] = [:]

    @Published private(set) var applying = false
    @Published private(set) var log: [String] = []

    // Session sync: applied at once, without rewriting the copy.
    @Published private(set) var syncSupported = false
    @Published private(set) var syncOn = false
    @Published private(set) var syncInterval = SessionSync.Interval.fiveMinutes
    @Published private(set) var syncing = false
    @Published private(set) var syncLog: [String] = []
    private var timer: Timer?

    init(copy: URL) {
        self.copy = copy
        load()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.checkRunning() }
        }
        checkRunning()
    }

    deinit { timer?.invalidate() }

    func load() {
        info = try? AppBuilder.inspect(app: copy)
        installedRules = FirewallRules.installedRules(in: copy)
        do {
            let r = try BuildRecipe.read(from: copy)
            recipe = r
            recipeError = nil
            profile = r.profileID.flatMap { id in Profile.builtIn().first { $0.id == id } }
            firewallOn = r.firewall != nil
            blockDNS = r.firewall?.blockDNS ?? true
            autoUpdate = r.update != nil
            launchArgs = r.launchArgs.filter { !FirewallRules.isFirewallArg($0) }.joined(separator: "\n")
            let policy = profile?.policyURL
                ?? copy.appendingPathComponent("Contents/Resources/\(BuildRecipe.sourcePolicyName)")
            paramNames = AppBuilder.customParams(in: (try? String(contentsOf: policy, encoding: .utf8)) ?? "")
            params = r.params
            syncSupported = profile?.spec.sessionSync != nil
            let installed = SessionSync.installedInterval(for: copy)
            syncOn = installed != nil
            if let installed { syncInterval = installed }
        } catch {
            recipe = nil
            recipeError = error.localizedDescription
        }
    }

    private func checkRunning() {
        let copy = copy
        Task.detached {
            let r = Updater.isRunning(copy)
            await MainActor.run { if self.running != r { self.running = r } }
        }
    }

    var argList: [String] {
        launchArgs.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    var dirty: Bool {
        guard let r = recipe else { return false }
        return firewallOn != (r.firewall != nil)
            || (firewallOn && blockDNS != (r.firewall?.blockDNS ?? false))
            || autoUpdate != (r.update != nil)
            || argList != r.launchArgs.filter { !FirewallRules.isFirewallArg($0) }
            || paramNames.contains { (params[$0] ?? "") != (r.params[$0] ?? "") }
    }

    var updateSource: Profile.Update? { profile?.spec.update ?? recipe?.update }

    func binding(for name: String) -> Binding<String> {
        Binding(get: { self.params[name] ?? "" }, set: { self.params[name] = $0 })
    }

    func quit() {
        let real = copy.resolvingSymlinksInPath()
        for app in NSWorkspace.shared.runningApplications where app.bundleURL?.resolvingSymlinksInPath() == real {
            app.terminate()
        }
    }

    func open() {
        let config = NSWorkspace.OpenConfiguration()
        config.createsNewApplicationInstance = !running
        NSWorkspace.shared.openApplication(at: copy, configuration: config)
    }

    /// Turns session sync on or off, or changes how often it runs.
    func setSync(on: Bool, interval: SessionSync.Interval) {
        syncOn = on
        syncInterval = interval
        syncing = true
        syncLog = []
        let copy = copy, app = Bundle.main.bundleURL
        let append: AppBuilder.Log = { line in Task { @MainActor in self.syncLog.append(line) } }
        Task.detached {
            do {
                if on {
                    try SessionSync.installAgent(copy: copy, interval: interval, quicksandApp: app, log: append)
                } else {
                    SessionSync.uninstallAgent(copy: copy, log: append)
                }
            } catch {
                append("Error: \(error.localizedDescription)")
            }
            await MainActor.run {
                self.syncing = false
                let installed = SessionSync.installedInterval(for: copy)
                self.syncOn = installed != nil
                if let installed { self.syncInterval = installed }
            }
        }
    }

    func syncNow() {
        syncing = true
        syncLog = []
        let copy = copy
        let append: AppBuilder.Log = { line in Task { @MainActor in self.syncLog.append(line) } }
        Task.detached {
            do { _ = try SessionSync.run(copy: copy, log: append) } catch {
                append("Error: \(error.localizedDescription)")
            }
            await MainActor.run { self.syncing = false }
        }
    }

    func apply() {
        guard var next = recipe else { return }
        next.launchArgs = argList
        next.params = params.mapValues { $0.trimmingCharacters(in: .whitespaces) }
        next.update = autoUpdate ? updateSource : nil
        if firewallOn {
            do {
                let entry = try FirewallStore.register(name: LaunchRecorder.name(of: copy), path: copy.path,
                                                       existingID: recipe?.firewall?.id)
                next.firewall = FirewallLink(id: entry.id, port: entry.port, blockDNS: blockDNS)
            } catch {
                log = ["Error: \(error.localizedDescription)"]
                return
            }
        } else {
            next.firewall = nil  // its rules stay in firewall.json for next time
        }
        applying = true
        log = []
        let copy = copy, recipe = next, app = Bundle.main.bundleURL
        let append: AppBuilder.Log = { line in Task { @MainActor in self.log.append(line) } }
        Task.detached {
            do {
                try AppBuilder.reconfigure(copy: copy, recipe: recipe, log: append)
                if recipe.update != nil {
                    try Updater.installAgent(copy: copy, quicksandApp: app, log: append)
                } else {
                    try? Updater.uninstallAgent(copy: copy, log: { _ in })
                }
                if recipe.firewall != nil { try FirewallAgent.install(quicksandApp: app, log: append) }
            } catch {
                append("Error: \(error.localizedDescription)")
            }
            await MainActor.run {
                self.applying = false
                self.load()
                FirewallModel.shared.checkListening()
            }
        }
    }
}

struct CopyDetailView: View {
    @StateObject private var state: CopyState
    @ObservedObject private var firewall = FirewallModel.shared

    init(copy: URL) { _state = StateObject(wrappedValue: CopyState(copy: copy)) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                header
                if let recipe = state.recipe {
                    if let link = recipe.firewall {
                        FirewallSection(link: link, copy: state.copy, installedRules: state.installedRules)
                    } else {
                        GroupBox {
                            Label("No firewall. This copy can connect to any host its policy allows. Turn the firewall on under Settings.",
                                  systemImage: "network")
                                .frame(maxWidth: .infinity, alignment: .leading)
                        } label: { Text("Firewall").font(.headline) }
                    }
                    settings(recipe)
                    if state.syncSupported { sessionSync }
                } else {
                    Label(state.recipeError ?? "No build recipe.", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                    Text("Rebuild it once with this version of QuicksandSLS to see and change its settings.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var header: some View {
        HStack(alignment: .top, spacing: 14) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: state.copy.path))
                .resizable().frame(width: 56, height: 56)
            VStack(alignment: .leading, spacing: 3) {
                Text(LaunchRecorder.name(of: state.copy)).font(.title2.weight(.semibold))
                Text(state.copy.path.replacingOccurrences(of: NSHomeDirectory(), with: "~"))
                    .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                HStack(spacing: 10) {
                    if let info = state.info { Text("\(info.bundleID) \(info.version)") }
                    if let p = state.profile { Text("Profile: \(p.name)") }
                    Label(state.running ? "Running" : "Not running",
                          systemImage: state.running ? "circle.fill" : "circle")
                        .foregroundStyle(state.running ? .green : .secondary)
                }
                .font(.caption)
            }
            Spacer()
            Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([state.copy]) }
            Button(state.running ? "Bring Forward" : "Open") { state.open() }
        }
    }

    private var sessionSync: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Toggle("Sync Claude Code sessions with the original app", isOn: Binding(
                        get: { state.syncOn }, set: { state.setSync(on: $0, interval: state.syncInterval) }))
                    Picker("", selection: Binding(
                        get: { state.syncInterval }, set: { state.setSync(on: true, interval: $0) })) {
                        ForEach(SessionSync.Interval.allCases) { Text($0.label).tag($0) }
                    }
                    .labelsHidden().fixedSize()
                    .disabled(!state.syncOn || state.syncing)
                    Spacer()
                    Button("Sync Now") { state.syncNow() }.disabled(state.syncing)
                    if state.syncing { ProgressView().controlSize(.small) }
                }
                .disabled(state.syncing)
                Text("""
                Conversations are already shared through ~/.claude. This copies each app's list entries for \
                sessions the other app doesn't list. It only adds new entries, never changes or removes one, \
                and doesn't bring back a session you deleted in either app. Scratch and worktree sessions \
                aren't copied. Entries copied into the original app lose their permission grants, and \
                bypass-permissions mode becomes default. An app may show new entries only after it restarts.
                """)
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                if !state.syncLog.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(state.syncLog.enumerated()), id: \.offset) { _, line in
                            Text(line).foregroundStyle(line.hasPrefix("Error") ? .red : .primary)
                        }
                    }
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                    .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
                }
            }
            .padding(6)
        } label: { Text("Session Sync").font(.headline) }
    }

    private func settings(_ recipe: BuildRecipe) -> some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Toggle("Firewall: send all connections through QuicksandSLS and ask about new hosts",
                           isOn: $state.firewallOn)
                    Toggle("Block DNS lookups too (the proxy resolves names; stops DNS being used to leak data)",
                           isOn: $state.blockDNS)
                        .disabled(!state.firewallOn)
                        .padding(.leading, 20)
                        .font(.callout)
                }
                if state.updateSource != nil {
                    Toggle("Keep it updated automatically", isOn: $state.autoUpdate)
                }
                if !state.paramNames.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Policy parameters").font(.subheadline.weight(.semibold))
                        Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                            ForEach(state.paramNames, id: \.self) { name in
                                GridRow {
                                    Text(name).font(.system(.body, design: .monospaced))
                                    TextField("value", text: state.binding(for: name))
                                        .textFieldStyle(.roundedBorder)
                                }
                            }
                        }
                    }
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("Launch arguments (one per line)").font(.subheadline.weight(.semibold))
                    TextEditor(text: $state.launchArgs)
                        .font(.system(.body, design: .monospaced))
                        .frame(height: 64)
                        .overlay(RoundedRectangle(cornerRadius: 4).stroke(.quaternary))
                    if state.firewallOn, state.info?.isElectron == true {
                        Text("The firewall adds --proxy-server and --proxy-bypass-list itself.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                HStack {
                    Button("Apply Changes") { state.apply() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!state.dirty || state.running || state.applying)
                    Button("Revert") { state.load() }.disabled(!state.dirty || state.applying)
                    if state.applying { ProgressView().controlSize(.small) }
                    if state.running && state.dirty {
                        Text("Quit the app to apply changes.").font(.caption).foregroundStyle(.orange)
                        Button("Quit It") { state.quit() }.controlSize(.small)
                    }
                    Spacer()
                }
                Text("Changes rewrite the copy's policy and re-sign it in place. Firewall rules above apply immediately and don't need this.")
                    .font(.caption).foregroundStyle(.secondary)
                if !state.log.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(state.log.enumerated()), id: \.offset) { _, line in
                            Text(line).foregroundStyle(line.hasPrefix("Error") ? .red : .primary)
                        }
                    }
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                    .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
                }
            }
            .padding(6)
        } label: { Text("Settings").font(.headline) }
    }
}

// MARK: - One terminal program

/// A terminal program's firewall. It has no bundle, so there's nothing to
/// build or rebuild: its launcher and policy are in Profiles/<id>.
struct TerminalProgramView: View {
    let id: String
    @ObservedObject private var firewall = FirewallModel.shared

    var body: some View {
        ScrollView {
            if let app = firewall.app(id) {
                let link = FirewallLink(id: app.id, port: app.port, blockDNS: true)
                VStack(alignment: .leading, spacing: 20) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(app.name).font(.title2.weight(.semibold))
                        Text(app.path.replacingOccurrences(of: NSHomeDirectory(), with: "~"))
                            .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    FirewallSection(link: link, copy: URL(fileURLWithPath: app.path),
                                    installedRules: FirewallRules.sandboxRules(link)
                                        .trimmingCharacters(in: .whitespacesAndNewlines))
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

// MARK: - Firewall section

struct FirewallSection: View {
    let link: FirewallLink
    let copy: URL
    let installedRules: String?
    @ObservedObject private var model = FirewallModel.shared

    @State private var newHost = ""
    @State private var newPort = ""
    @State private var newAction = FirewallRule.Action.allow
    @State private var showRules = false

    private var app: FirewallApp? { model.app(link.id) }

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 14) {
                status
                if let app {
                    Picker("Hosts without a rule", selection: Binding(
                        get: { app.mode }, set: { mode in model.change(link.id) { $0.mode = mode } })) {
                        ForEach(FirewallApp.Mode.allCases, id: \.self) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 420)
                    rules(app)
                    activity
                } else {
                    Label("This copy's entry is missing from firewall.json, so every connection is refused. Apply its settings again to recreate it.",
                          systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
                DisclosureGroup("Sandbox rules in place", isExpanded: $showRules) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(installedRules ?? "(the copy's policy has no firewall section; apply its settings again)")
                        Text(";; Environment set by the launcher:\n"
                             + FirewallRules.environment(link).map { "\($0.0)=\($0.1)" }.joined(separator: "\n"))
                    }
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                    .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
                }
                if let error = model.error {
                    Text(error).font(.caption).foregroundStyle(.red)
                }
            }
            .padding(6)
        } label: { Text("Firewall").font(.headline) }
    }

    private var status: some View {
        HStack {
            if model.listening.contains(link.port) {
                Label("On. Every connection goes through the proxy on 127.0.0.1:\(link.port)\(link.blockDNS ? "; DNS lookups blocked" : "").",
                      systemImage: "checkmark.shield.fill").foregroundStyle(.green)
            } else {
                Label("The firewall agent isn't running, so this copy can't connect anywhere.",
                      systemImage: "xmark.shield.fill").foregroundStyle(.red)
                Button("Start It") { model.startAgent() }.controlSize(.small)
            }
            Spacer()
        }
        .font(.callout)
    }

    private func rules(_ app: FirewallApp) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Rules").font(.subheadline.weight(.semibold))
            Text("*.example.com covers example.com and all its subdomains. An exact host beats a wildcard; Deny beats Allow.")
                .font(.caption).foregroundStyle(.secondary)
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                GridRow {
                    Text("Action"); Text("Host"); Text("Port"); Text("Added"); Text("")
                }
                .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                let sorted = app.rules.sorted {
                    let a = $0.host.trimmingCharacters(in: CharacterSet(charactersIn: "*.")), b = $1.host.trimmingCharacters(in: CharacterSet(charactersIn: "*."))
                    return a == b ? ($0.port ?? 0) < ($1.port ?? 0) : a < b
                }
                ForEach(sorted) { rule in
                    GridRow {
                        Picker("", selection: Binding(get: { rule.action }, set: { action in
                            model.change(link.id) { a in
                                if let i = a.rules.firstIndex(where: { $0.id == rule.id }) { a.rules[i].action = action }
                            }
                        })) {
                            Text("Allow").tag(FirewallRule.Action.allow)
                            Text("Deny").tag(FirewallRule.Action.deny)
                        }
                        .labelsHidden().fixedSize()
                        Text(rule.host).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                            .foregroundStyle(rule.action == .allow ? Color.primary : Color.red)
                        Text(rule.portLabel).font(.system(.body, design: .monospaced))
                        Text("\(rule.added.formatted(date: .abbreviated, time: .shortened))\(rule.source.map { " · \($0)" } ?? "")")
                            .font(.caption).foregroundStyle(.secondary)
                        Button {
                            model.change(link.id) { $0.rules.removeAll { $0.id == rule.id } }
                        } label: { Image(systemName: "trash") }
                            .buttonStyle(.borderless).help("Delete this rule")
                    }
                }
                if app.rules.isEmpty {
                    GridRow {
                        Text("No rules yet.").foregroundStyle(.secondary).gridCellColumns(5)
                    }
                }
                GridRow {
                    Picker("", selection: $newAction) {
                        Text("Allow").tag(FirewallRule.Action.allow)
                        Text("Deny").tag(FirewallRule.Action.deny)
                    }
                    .labelsHidden().fixedSize()
                    TextField("example.com or *.example.com", text: $newHost)
                        .textFieldStyle(.roundedBorder).frame(minWidth: 220)
                        .onSubmit(addRule)
                    TextField("any", text: $newPort)
                        .textFieldStyle(.roundedBorder).frame(width: 60)
                        .onSubmit(addRule)
                    Button("Add Rule", action: addRule)
                        .disabled(FirewallRules.normalize(newHost).isEmpty || (!newPort.isEmpty && Int(newPort) == nil))
                    Text("")
                }
            }
        }
    }

    private func addRule() {
        let host = FirewallRules.normalize(newHost)
        guard !host.isEmpty, newPort.isEmpty || Int(newPort) != nil else { return }
        model.addRule(link.id, FirewallRule(host: host, port: Int(newPort), action: newAction, source: "Added by you"))
        newHost = ""
        newPort = ""
    }

    private var activity: some View {
        let events = Array((model.activity[link.id] ?? []).suffix(40).reversed())
        return VStack(alignment: .leading, spacing: 6) {
            Text("Recent connections").font(.subheadline.weight(.semibold))
            if events.isEmpty {
                Text("None yet.").font(.caption).foregroundStyle(.secondary)
            }
            Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 3) {
                ForEach(events) { e in
                    GridRow {
                        Text(e.date.formatted(date: .omitted, time: .standard))
                            .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                        Image(systemName: e.outcome == .allowed ? "checkmark.circle.fill"
                              : e.outcome == .denied ? "nosign" : "exclamationmark.triangle.fill")
                            .foregroundStyle(e.outcome == .allowed ? .green : e.outcome == .denied ? .red : .orange)
                        Text("\(e.host):\(e.port)").font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        Text(e.count > 1 ? "\(e.detail) ×\(e.count)" : e.detail)
                            .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        HStack(spacing: 4) {
                            Button("Allow") {
                                model.addRule(link.id, FirewallRule(host: e.host, port: e.port, action: .allow, source: "Added by you"))
                            }
                            Button("Deny") {
                                model.addRule(link.id, FirewallRule(host: e.host, port: e.port, action: .deny, source: "Added by you"))
                            }
                        }
                        .controlSize(.mini)
                    }
                }
            }
        }
    }
}
