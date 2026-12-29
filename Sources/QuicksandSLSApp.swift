import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct QuicksandSLSApp: App {
    init() {
        // macOS keeps almost no sandbox denial reports, so record them from
        // the moment QuicksandSLS opens (View > Show Debug Log).
        Task { @MainActor in DenialLog.shared.start() }
    }

    var body: some Scene {
        WindowGroup("QuicksandSLS") {
            RootView()
                .frame(minWidth: 820, minHeight: 560)
        }
        .windowResizability(.contentMinSize)
        .commands { DebugLogCommands() }

        Window("Sandbox Debug Log", id: DebugLogView.windowID) {
            DebugLogView()
        }
        .defaultSize(width: 980, height: 520)
    }
}

@MainActor
final class Model: ObservableObject {
    @Published var app: AppBuilder.AppInfo?
    @Published var appError: String?
    @Published var policyURL: URL?
    @Published var policyText = ""
    @Published var policyStatus: AppBuilder.PolicyCheck?
    @Published var log: [String] = []
    @Published var building = false
    @Published var lastOutput: URL?
    /// Policy parameters the launcher doesn't supply itself, and their values.
    @Published var paramNames: [String] = []
    @Published var params: [String: String] = [:]
    /// Extra arguments the app is launched with, one per line.
    @Published var launchArgs = ""
    /// Electron apps: give helper processes Chromium's per-process profiles.
    @Published var chromiumHelpers = true
    /// Keep the original untouched (with its own signature) inside the copy.
    @Published var keepSignature = false

    /// Built-in profiles, and the one in use (nil = a custom policy file).
    let profiles = Profile.builtIn()
    @Published var profile: Profile?
    /// The selected profile's policy has been customized (Profile.customPolicyURL).
    @Published var policyCustomized = false
    /// The policy editor sheet is open.
    @Published var editingPolicy = false
    /// For a profile with its own keychain: whether the entry exists (nil = checking).
    @Published var keychainReady: Bool?
    /// Launch with Chromium's mock keychain instead of the app's own keychain.
    @Published var useMockKeychain = false
    /// Profiles with an update source: keep the copy updated automatically.
    @Published var autoUpdate = true
    /// Route the copy's connections through QuicksandSLS's firewall proxy.
    @Published var firewall = true
    @Published var blockDNS = true

    var missingParams: [String] { paramNames.filter { (params[$0] ?? "").trimmingCharacters(in: .whitespaces).isEmpty } }

    var canBuild: Bool {
        guard let app, !app.alreadyWrapped, policyURL != nil, !building, missingParams.isEmpty else { return false }
        if profile?.spec.keychain != nil && keychainReady == nil { return false }
        if case .invalid = policyStatus { return false }
        return true
    }

    func binding(for name: String) -> Binding<String> {
        Binding(get: { self.params[name] ?? "" },
                set: { self.params[name] = $0; UserDefaults.standard.set($0, forKey: "param.\(name)") })
    }

    func setApp(_ url: URL) {
        appError = nil
        do {
            let info = try AppBuilder.inspect(app: url)
            app = info
            if profile == nil { setLaunchArgsDefault(for: info) }
            if info.alreadyWrapped { appError = "This app is already sandboxed by QuicksandSLS. Drop the original." }
            if let match = Profile.matching(bundleID: info.bundleID, in: profiles) {
                applyProfile(match)
            } else if let profile, !profile.spec.bundleIDs.contains(info.bundleID) {
                applyProfile(nil)  // the selected profile is for another app
            }
        } catch {
            app = nil
            appError = error.localizedDescription
        }
    }

    /// A policy file the user dropped or chose.
    func setPolicy(_ url: URL) {
        profile = nil
        policyCustomized = false
        keychainReady = nil
        useMockKeychain = false
        loadPolicy(url, defaults: [:])
    }

    /// Selects a built-in profile (nil = back to "Custom policy").
    func applyProfile(_ new: Profile?) {
        profile = new
        policyCustomized = new?.isCustomized ?? false
        keychainReady = nil
        useMockKeychain = false
        guard let new else {
            policyURL = nil
            policyText = ""
            paramNames = []
            params = [:]
            policyStatus = nil
            if let app { setLaunchArgsDefault(for: app) }
            return
        }
        loadPolicy(new.policyURL, defaults: new.spec.params)
        chromiumHelpers = new.spec.chromiumHelpers
        keepSignature = new.spec.keepSignature ?? false
        launchArgs = new.spec.launchArgs.joined(separator: "\n")
        recheckKeychain()
    }

    /// Saves an edited policy as the profile's customized one (PolicyEditor
    /// checks that it compiles first). Returns the error, if any.
    func saveCustomPolicy(_ text: String) -> String? {
        guard let profile else { return "No profile selected" }
        do { try profile.saveCustomPolicy(text) } catch { return error.localizedDescription }
        reloadProfilePolicy()
        return nil
    }

    /// Deletes the profile's customized policy, going back to the built-in one.
    func revertToBuiltInPolicy() {
        guard let profile else { return }
        do { try profile.revertToBuiltInPolicy() } catch {
            log = ["Error: \(error.localizedDescription)"]
        }
        reloadProfilePolicy()
    }

    /// Saves the policy in use to a file of your choice.
    func exportPolicy() {
        guard let policyURL else { return }
        let panel = NSSavePanel()
        panel.title = "Save a Copy of the Policy"
        panel.nameFieldStringValue = (profile.map { "\($0.id).sb" }) ?? policyURL.lastPathComponent
        panel.allowedContentTypes = [UTType(filenameExtension: "sb") ?? .plainText]
        guard panel.runModal() == .OK, let out = panel.url else { return }
        do {
            try? FileManager.default.removeItem(at: out)
            try FileManager.default.copyItem(at: policyURL, to: out)
        } catch {
            log = ["Error: \(error.localizedDescription)"]
        }
    }

    /// Re-reads the profile's policy (built-in or customized), keeping the
    /// parameter values already entered.
    private func reloadProfilePolicy() {
        guard let profile else { return }
        let kept = params
        policyCustomized = profile.isCustomized
        loadPolicy(profile.policyURL, defaults: profile.spec.params)
        for name in paramNames { if let v = kept[name], !v.isEmpty { params[name] = v } }
        recheckPolicy()
    }

    /// Compiles `text` as a policy; nil if it compiles (warnings included).
    nonisolated static func compileProblem(_ text: String, params: [String: String]) -> String? {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("quicksandsls-check-\(UUID().uuidString).sb")
        defer { try? FileManager.default.removeItem(at: tmp) }
        do { try text.write(to: tmp, atomically: true, encoding: .utf8) } catch {
            return error.localizedDescription
        }
        if case .invalid(let msg) = AppBuilder.checkPolicy(tmp, params: params) { return msg }
        return nil
    }

    /// Looks for the profile's keychain entry; without it, use the mock keychain.
    func recheckKeychain() {
        guard let profile, let keychain = profile.spec.keychain else { return }
        keychainReady = nil
        Task.detached {
            let ready = keychain.entryExists()
            await MainActor.run {
                guard self.profile == profile else { return }
                self.keychainReady = ready
                self.setMockKeychain(!ready)
            }
        }
    }

    /// Adds or removes the profile's mock-keychain launch argument.
    func setMockKeychain(_ on: Bool) {
        useMockKeychain = on
        guard let arg = profile?.spec.keychain?.mockArgument else { return }
        var lines = launchArgs.split(separator: "\n").map(String.init).filter { $0 != arg }
        if on { lines.append(arg) }
        launchArgs = lines.joined(separator: "\n")
    }

    private func setLaunchArgsDefault(for info: AppBuilder.AppInfo) {
        launchArgs = info.isElectron ? [
            "--no-sandbox",
            "--use-mock-keychain",
            "--user-data-dir=$HOME/Library/Application Support/\(info.url.deletingPathExtension().lastPathComponent)-Sandboxed",
        ].joined(separator: "\n") : ""
    }

    private func loadPolicy(_ url: URL, defaults: [String: String]) {
        policyURL = url
        policyText = (try? String(contentsOf: url, encoding: .utf8)) ?? "(unreadable)"
        paramNames = AppBuilder.customParams(in: policyText)
        params = [:]
        for name in paramNames {
            params[name] = defaults[name] ?? UserDefaults.standard.string(forKey: "param.\(name)") ?? ""
        }
        recheckPolicy()
    }

    /// Re-compiles the policy with the current parameter values.
    func recheckPolicy() {
        guard let url = policyURL else { return }
        policyStatus = nil
        let values = params
        Task.detached {
            let status = AppBuilder.checkPolicy(url, params: values)
            await MainActor.run {
                if self.policyURL == url, self.params == values { self.policyStatus = status }
            }
        }
    }

    func build() {
        guard let app, let policyURL else { return }

        let panel = NSSavePanel()
        panel.title = "Save Sandboxed App"
        panel.directoryURL = app.url.deletingLastPathComponent()
        panel.nameFieldStringValue = app.url.deletingPathExtension().lastPathComponent + " (Sandboxed).app"
        panel.allowedContentTypes = [.applicationBundle]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, var output = panel.url else { return }
        if output.pathExtension != "app" { output.appendPathExtension("app") }

        guard let launcher = Bundle.main.url(forResource: "sandboxer-launcher", withExtension: nil) else {
            log = ["Error: launcher stub missing from QuicksandSLS.app/Contents/Resources"]
            return
        }

        building = true
        lastOutput = nil
        log = []
        let appURL = app.url
        let values = params.mapValues { $0.trimmingCharacters(in: .whitespaces) }
        let args = launchArgs.split(separator: "\n").map(String.init)
        let keepSignature = self.keepSignature
        let chromiumHelpers = self.chromiumHelpers && !keepSignature
        var recipe = BuildRecipe(sourceBundleID: app.bundleID, sourceVersion: app.version,
                                 profileID: profile?.id, params: values, launchArgs: args,
                                 chromiumHelpers: chromiumHelpers,
                                 update: autoUpdate ? profile?.spec.update : nil,
                                 appSettings: profile?.spec.appSettings ?? [])
        recipe.keepSignature = keepSignature
        recipe.env = profile?.spec.env
        if firewall {
            do {
                let entry = try FirewallStore.register(name: output.deletingPathExtension().lastPathComponent,
                                                       path: output.path)
                recipe.firewall = FirewallLink(id: entry.id, port: entry.port, blockDNS: blockDNS)
            } catch {
                log = ["Error: \(error.localizedDescription)"]
                building = false
                return
            }
        }
        let quicksandApp = Bundle.main.bundleURL
        let append: AppBuilder.Log = { line in
            Task { @MainActor in self.log.append(line) }
        }
        Task.detached { [recipe] in
            do {
                try AppBuilder.build(app: appURL, policy: policyURL, params: values, launchArgs: args,
                                     chromiumHelpers: chromiumHelpers, keepSignature: keepSignature,
                                     recipe: recipe, output: output,
                                     launcher: launcher, log: append)
                if recipe.update != nil {
                    try Updater.installAgent(copy: output, quicksandApp: quicksandApp, log: append)
                } else {
                    try? Updater.uninstallAgent(copy: output, log: { _ in })
                }
                if recipe.firewall != nil {
                    try FirewallAgent.install(quicksandApp: quicksandApp, log: append)
                }
                await MainActor.run { self.lastOutput = output }
            } catch {
                append("Error: \(error.localizedDescription)")
            }
            await MainActor.run { self.building = false }
        }
    }
}

struct ContentView: View {
    @ObservedObject var model: Model

    var body: some View {
        // Scrolls when a profile adds more settings than the window can show,
        // instead of letting the overflow push the profile picker under the
        // title bar. When there's room, the build log fills what's left.
        GeometryReader { geo in
            ScrollView(.vertical) {
                form
                    .frame(minHeight: geo.size.height, alignment: .top)
            }
        }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 16) {
            if !model.profiles.isEmpty {
                HStack {
                    Picker("Profile", selection: Binding(get: { model.profile },
                                                         set: { model.applyProfile($0) })) {
                        Text("Custom policy").tag(Profile?.none)
                        Divider()
                        ForEach(model.profiles) { p in Text(p.name).tag(Profile?.some(p)) }
                    }
                    .fixedSize()
                    if let p = model.profile {
                        Text(p.spec.description).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                    } else {
                        Text("Built-in profiles are picked automatically for apps they're made for.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }

            HStack(spacing: 16) {
                DropZone(title: "App", hint: "Drop a .app from Finder",
                         filled: model.app != nil || model.appError != nil,
                         systemImage: "app.dashed", accepts: ["app"],
                         contentTypes: [.applicationBundle]) { model.setApp($0) } content: {
                    if let app = model.app {
                        Image(nsImage: NSWorkspace.shared.icon(forFile: app.url.path))
                            .resizable().frame(width: 56, height: 56)
                        Text(app.name).font(.headline)
                        Text(app.bundleID).font(.caption).foregroundStyle(.secondary)
                    }
                    if let err = model.appError {
                        Text(err).font(.caption).foregroundStyle(.red).multilineTextAlignment(.center)
                    }
                }

                DropZone(title: "Sandbox policy", hint: "Drop a .sb file",
                         filled: model.policyURL != nil,
                         systemImage: "shield.lefthalf.filled", accepts: ["sb", "txt"],
                         contentTypes: [UTType(filenameExtension: "sb"), .plainText].compactMap { $0 }) { model.setPolicy($0) } content: {
                    if let p = model.profile {
                        Image(systemName: "shield.checkered").font(.system(size: 40))
                        Text(p.name).font(.headline)
                        Text(model.policyCustomized ? "Built-in profile, customized policy" : "Built-in profile")
                            .font(.caption).foregroundStyle(model.policyCustomized ? .orange : .secondary)
                        PolicyStatusView(status: model.policyStatus)
                    } else if let url = model.policyURL {
                        Image(systemName: "doc.text").font(.system(size: 40))
                        Text(url.lastPathComponent).font(.headline)
                        PolicyStatusView(status: model.policyStatus)
                    }
                }
            }
            .frame(height: 190)

            if !model.paramNames.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Policy parameters").font(.subheadline.weight(.semibold))
                    Text("~ and $HOME are expanded when the app launches.")
                        .font(.caption).foregroundStyle(.secondary)
                    Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                        ForEach(model.paramNames, id: \.self) { name in
                            GridRow {
                                Text(name).font(.system(.body, design: .monospaced))
                                TextField("e.g. ~/src", text: model.binding(for: name))
                                    .textFieldStyle(.roundedBorder)
                                    .onSubmit { model.recheckPolicy() }
                            }
                        }
                    }
                }
                .onChange(of: model.params) { model.recheckPolicy() }
            }

            VStack(alignment: .leading, spacing: 2) {
                Toggle("Network firewall: ask before the copy connects to a new host", isOn: $model.firewall)
                Toggle("Block DNS lookups too", isOn: $model.blockDNS)
                    .disabled(!model.firewall).padding(.leading, 20).font(.callout)
                Text("All of the copy's connections must go through QuicksandSLS's proxy, which asks you about each new host and saves your answer. Rules can be changed later under Sandboxed Apps.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            if model.profile?.spec.update != nil {
                VStack(alignment: .leading, spacing: 2) {
                    Toggle("Keep it updated automatically", isOn: $model.autoUpdate)
                    Text("Checks the app's official releases every 4 hours. A release is used only if its SHA-256, Developer ID signature and notarization check out. It's rewrapped with these settings and swapped in when the copy isn't running. The copy's own updater is turned off.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }

            if let keychain = model.profile?.spec.keychain {
                KeychainView(keychain: keychain, ready: model.keychainReady,
                             useMock: Binding(get: { model.useMockKeychain },
                                              set: { model.setMockKeychain($0) }),
                             recheck: model.recheckKeychain)
            }

            if model.app != nil {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Launch arguments (one per line)").font(.subheadline.weight(.semibold))
                    TextEditor(text: $model.launchArgs)
                        .font(.system(.body, design: .monospaced))
                        .frame(height: 58)
                        .overlay(RoundedRectangle(cornerRadius: 4).stroke(.quaternary))
                    Toggle("Keep the app's own signature", isOn: $model.keepSignature)
                        .font(.caption)
                        .help("Puts the original, untouched, inside the copy instead of re-signing it, so features tied to its signature keep working (Secure Enclave device keys, keychain access groups). Its helpers then run under your policy rather than Chromium's per-process profiles.")
                    if model.app?.isElectron == true {
                        Toggle("Apply Chromium's per-process sandbox to helpers", isOn: $model.chromiumHelpers)
                            .font(.caption)
                            .disabled(model.keepSignature)
                            .help("Renderer, GPU, network and audio helpers get Chromium's own sandbox profile plus every restriction in your policy.")
                        Text("Electron app: --no-sandbox is required (Chromium can't start its own sandbox inside yours; its helpers stay inside your policy). --use-mock-keychain avoids a startup hang when the policy blocks the keychain. --user-data-dir gives the copy its own profile, which your policy must allow writes to.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }

            if !model.policyText.isEmpty {
                PolicyHeader(model: model)
                ScrollView {
                    Text(model.policyText)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                }
                .frame(height: 110)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
            }

            HStack {
                Button {
                    model.build()
                } label: {
                    Label("Build Sandboxed App…", systemImage: "hammer")
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!model.canBuild)

                if model.building { ProgressView().controlSize(.small) }
                Spacer()
                if let out = model.lastOutput {
                    Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([out]) }
                    Button("Open") { NSWorkspace.shared.open(out) }
                }
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(Array(model.log.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .foregroundStyle(line.hasPrefix("Error") ? .red : .primary)
                    }
                }
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
            }
            .frame(minHeight: 120, maxHeight: .infinity)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
        }
        .padding(20)
        .sheet(isPresented: $model.editingPolicy) {
            if let profile = model.profile {
                PolicyEditor(model: model, profile: profile)
            }
        }
    }
}

/// Title and actions above the policy preview: view, customize, revert, export.
struct PolicyHeader: View {
    @ObservedObject var model: Model
    @State private var confirmRevert = false

    var body: some View {
        HStack(spacing: 8) {
            Text("Policy").font(.subheadline.weight(.semibold))
            if model.profile != nil {
                Text(model.policyCustomized ? "Customized" : "Built-in")
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 6).padding(.vertical, 1)
                    .background((model.policyCustomized ? Color.orange : Color.secondary).opacity(0.2),
                                in: Capsule())
            }
            Spacer()
            if model.profile != nil {
                Button(model.policyCustomized ? "Edit…" : "View & Customize…") { model.editingPolicy = true }
                    .help("Opens the policy in an editor. Saving keeps your version in ~/Library/Application Support/QuicksandSLS/Profiles; builds and automatic updates use it instead of the built-in one.")
                if model.policyCustomized {
                    Button("Revert to Built-in…") { confirmRevert = true }
                }
            } else if let url = model.policyURL {
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([url]) }
            }
            Button("Save a Copy…") { model.exportPolicy() }
                .help("Saves the policy to a .sb file, e.g. to start your own policy from it.")
        }
        .controlSize(.small)
        .confirmationDialog("Revert to the built-in policy?", isPresented: $confirmRevert) {
            Button("Revert", role: .destructive) { model.revertToBuiltInPolicy() }
        } message: {
            Text("Your customized policy will be deleted. Copies you've already built keep the policy they were built with until they're rebuilt or updated.")
        }
    }
}

/// Edits a profile's policy. Opens with the policy in use (customized or
/// built-in); saving stores it as the profile's customized policy.
struct PolicyEditor: View {
    @ObservedObject var model: Model
    let profile: Profile
    @State private var text = ""
    @State private var error: String?
    @State private var saving = false
    @Environment(\.dismiss) private var dismiss

    private var builtInText: String {
        (try? String(contentsOf: profile.builtInPolicyURL, encoding: .utf8)) ?? ""
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("\(profile.name) policy").font(.headline)
            Text("Changes are saved as your own version of this profile's policy. New builds, Apply Changes and automatic updates use it. The built-in policy is never changed, and you can go back to it at any time. QuicksandSLS's protection rules are still added to every copy.")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled()
                .overlay(RoundedRectangle(cornerRadius: 4).stroke(.quaternary))
            if let error {
                Label(error, systemImage: "xmark.octagon.fill")
                    .foregroundStyle(.red).font(.caption).lineLimit(4)
                    .textSelection(.enabled)
            }
            HStack {
                Button("Load Built-in Policy") { text = builtInText; error = nil }
                    .disabled(text == builtInText)
                    .help("Replaces the text with the built-in policy. Nothing is saved until you click Save.")
                Spacer()
                if saving { ProgressView().controlSize(.small) }
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Save") { save() }
                    .keyboardShortcut("s", modifiers: .command)
                    .disabled(saving || text == model.policyText)
            }
        }
        .padding(16)
        .frame(minWidth: 760, minHeight: 560)
        .onAppear { text = model.policyText }
    }

    private func save() {
        saving = true
        error = nil
        let text = self.text, params = model.params
        let isBuiltIn = text == builtInText
        Task {
            // Saving the built-in text unchanged just reverts.
            let problem = isBuiltIn ? nil
                : await Task.detached { Model.compileProblem(text, params: params) }.value
            saving = false
            if let problem { error = "Doesn't compile: \(problem)"; return }
            if isBuiltIn {
                model.revertToBuiltInPolicy()
            } else if let failure = model.saveCustomPolicy(text) {
                error = failure; return
            }
            dismiss()
        }
    }
}

/// Status and setup of a profile's own keychain.
struct KeychainView: View {
    let keychain: Profile.Keychain
    let ready: Bool?
    @Binding var useMock: Bool
    let recheck: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Keychain").font(.subheadline.weight(.semibold))
                Spacer()
                if FileManager.default.fileExists(atPath: keychain.expandedPath) {
                    Button("Open in Keychain Access", action: keychain.openInKeychainAccess)
                        .controlSize(.small)
                        .help("Opens \((keychain.path as NSString).lastPathComponent) in Keychain Access.")
                }
                Button("Check Again", action: recheck).controlSize(.small)
            }
            switch ready {
            case nil:
                ProgressView().controlSize(.small)
            case true?:
                Label("Found \"\(keychain.service)\" in \((keychain.path as NSString).lastPathComponent). The copy uses that real key; the rest of your keychain stays blocked. macOS asks once for access after each build: choose Always Allow.",
                      systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green).font(.caption)
                Toggle("Use a fixed built-in key instead (--use-mock-keychain)", isOn: $useMock)
                    .font(.caption)
            case false?:
                Label("No \"\(keychain.service)\" entry yet, so the copy uses a fixed built-in key (--use-mock-keychain). For a real key that only the copy can read, run these once in Terminal, then click Check Again:",
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange).font(.caption)
                HStack(alignment: .top) {
                    Text(keychain.setupCommands)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(6)
                        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 4))
                    Button("Copy") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(keychain.setupCommands, forType: .string)
                    }.controlSize(.small)
                }
            }
        }
    }
}

struct PolicyStatusView: View {
    let status: AppBuilder.PolicyCheck?
    var body: some View {
        switch status {
        case nil:
            ProgressView().controlSize(.small)
        case .ok:
            Label("Compiles", systemImage: "checkmark.circle.fill").foregroundStyle(.green).font(.caption)
        case .warning(let msg):
            Label(msg, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                .font(.caption).lineLimit(3)
        case .invalid(let msg):
            Label(msg, systemImage: "xmark.octagon.fill").foregroundStyle(.red)
                .font(.caption).lineLimit(3)
        }
    }
}

struct DropZone<Content: View>: View {
    let title: String
    let hint: String
    let filled: Bool
    let systemImage: String
    let accepts: Set<String>
    let contentTypes: [UTType]
    let onURL: (URL) -> Void
    @ViewBuilder let content: () -> Content

    @State private var targeted = false

    init(title: String, hint: String, filled: Bool, systemImage: String, accepts: Set<String>,
         contentTypes: [UTType], onURL: @escaping (URL) -> Void,
         @ViewBuilder content: @escaping () -> Content) {
        self.title = title; self.hint = hint; self.filled = filled; self.systemImage = systemImage
        self.accepts = accepts; self.contentTypes = contentTypes
        self.onURL = onURL; self.content = content
    }

    var body: some View {
        VStack(spacing: 6) {
            Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            Spacer(minLength: 0)
            if !filled {
                Image(systemName: systemImage).font(.system(size: 40)).foregroundStyle(.tertiary)
                Text(hint).foregroundStyle(.secondary)
                Text("or click to choose").font(.caption).foregroundStyle(.tertiary)
            }
            content()
            Spacer(minLength: 0)
        }
        .padding(12)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(style: StrokeStyle(lineWidth: 2, dash: [6]))
                .foregroundStyle(targeted ? Color.accentColor : Color.secondary.opacity(0.4))
        )
        .background(targeted ? Color.accentColor.opacity(0.08) : .clear, in: RoundedRectangle(cornerRadius: 12))
        .contentShape(Rectangle())
        .onTapGesture(perform: choose)
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first(where: { accepts.contains($0.pathExtension.lowercased()) }) else { return false }
            onURL(url)
            return true
        } isTargeted: { targeted = $0 }
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = contentTypes
        panel.canChooseDirectories = false
        panel.treatsFilePackagesAsDirectories = false
        if panel.runModal() == .OK, let url = panel.url { onURL(url) }
    }
}
