import Foundation

struct BuildError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

/// Turns an existing .app into a copy whose main executable runs under a
/// sandbox-exec policy. See Launcher/launcher.c for the runtime side.
enum AppBuilder {
    /// The original executable is renamed "Sandboxed <name>". A prefix, not a
    /// suffix: Electron helpers identify themselves by how their executable
    /// path ends (" (Renderer)", " (GPU)"…).
    static func originalName(_ exec: String) -> String { "Sandboxed " + exec }
    static let policyName = "sandboxer.sb"
    static let paramsName = "sandboxer-params"
    static let argsName = "sandboxer-args"
    static let helperMarkerName = "sandboxer-helper"
    static let chromiumParamsName = "sandboxer-chromium-params"
    static let envName = "sandboxer-env"
    static let shellName = "sandboxer-shell"
    /// Signature-keeping copies: the untouched original lives at
    /// Contents/Helpers/<App>.app and this file names its executable,
    /// relative to Contents (see Launcher/launcher.c).
    static let targetName = "sandboxer-target"

    /// The untouched original inside a signature-keeping copy, if it is one.
    static func nestedOriginal(in copy: URL) -> URL? {
        let target = copy.appendingPathComponent("Contents/Resources/\(targetName)")
        guard let line = try? String(contentsOf: target, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
              let range = line.range(of: ".app/") else { return nil }
        return copy.appendingPathComponent("Contents")
            .appendingPathComponent(String(line[..<range.lowerBound]) + ".app")
    }

    /// Parameters the launcher always passes (see Launcher/launcher.c).
    static let builtInParams: Set<String> = ["APP_BUNDLE", "EXECUTABLE", "HOME", "TMPDIR", "USER"]

    typealias Log = @Sendable (String) -> Void

    // MARK: - Inspection

    struct AppInfo {
        let url: URL
        let name: String
        let bundleID: String
        let version: String
        let executable: String
        let alreadyWrapped: Bool
        /// Electron/Chromium apps apply their own macOS sandbox to helper
        /// processes, which fails inside another sandbox.
        let isElectron: Bool
    }

    static func inspect(app url: URL) throws -> AppInfo {
        let plistURL = url.appendingPathComponent("Contents/Info.plist")
        guard let data = try? Data(contentsOf: plistURL),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
        else { throw BuildError("\(url.lastPathComponent) has no readable Contents/Info.plist") }

        guard let exec = plist["CFBundleExecutable"] as? String, !exec.isEmpty else {
            throw BuildError("Info.plist has no CFBundleExecutable")
        }
        let execURL = url.appendingPathComponent("Contents/MacOS/\(exec)")
        guard FileManager.default.isExecutableFile(atPath: execURL.path) else {
            throw BuildError("Main executable Contents/MacOS/\(exec) is missing or not executable")
        }
        let nested = nestedOriginal(in: url)
        let wrapped = nested != nil
            || FileManager.default.fileExists(
                atPath: execURL.deletingLastPathComponent().appendingPathComponent(originalName(exec)).path)
            || FileManager.default.fileExists(atPath: execURL.path + ".sandboxer-orig")  // older QuicksandSLS
        let name = (plist["CFBundleDisplayName"] as? String)
            ?? (plist["CFBundleName"] as? String)
            ?? url.deletingPathExtension().lastPathComponent
        let electron = FileManager.default.fileExists(
            atPath: (nested ?? url).appendingPathComponent("Contents/Frameworks/Electron Framework.framework").path)
        return AppInfo(url: url, name: name,
                       bundleID: plist["CFBundleIdentifier"] as? String ?? "?",
                       version: plist["CFBundleShortVersionString"] as? String ?? "0",
                       executable: exec, alreadyWrapped: wrapped, isElectron: electron)
    }

    enum PolicyCheck {
        case ok
        case warning(String)
        case invalid(String)
    }

    /// Every `(param "NAME")` the policy uses that the launcher does not supply
    /// itself, in order of first appearance. Comments are ignored.
    static func customParams(in policy: String) -> [String] {
        let code = policy.split(separator: "\n", omittingEmptySubsequences: false)
            .map { line in line.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).first ?? "" }
            .joined(separator: "\n")
        let regex = try! NSRegularExpression(pattern: #"\(\s*param\s+"([^"]+)"\s*\)"#)
        var seen: [String] = []
        for m in regex.matches(in: code, range: NSRange(code.startIndex..., in: code)) {
            guard let r = Range(m.range(at: 1), in: code) else { continue }
            let name = String(code[r])
            if !builtInParams.contains(name), !seen.contains(name) { seen.append(name) }
        }
        return seen
    }

    /// Expands a leading ~ and $HOME / ${HOME}, exactly as the launcher does.
    static func expandHome(_ value: String, home: String = NSHomeDirectory()) -> String {
        var v = value
        if v == "~" || v.hasPrefix("~/") { v = home + v.dropFirst() }
        return v.replacingOccurrences(of: "${HOME}", with: home)
            .replacingOccurrences(of: "$HOME", with: home)
    }

    /// Compiles the policy by running /usr/bin/true under it, passing the same
    /// parameters the launcher will. Missing custom values get a placeholder.
    static func checkPolicy(_ url: URL, params: [String: String] = [:]) -> PolicyCheck {
        let home = NSHomeDirectory()
        var tmp = URL(fileURLWithPath: NSTemporaryDirectory()).resolvingSymlinksInPath().path
        if tmp.count > 1, tmp.hasSuffix("/") { tmp.removeLast() }
        var args = ["-f", url.path,
                    "-D", "APP_BUNDLE=/Applications/Example.app",
                    "-D", "EXECUTABLE=/usr/bin/true",
                    "-D", "HOME=\(home)",
                    "-D", "TMPDIR=\(tmp)",
                    "-D", "USER=\(NSUserName())"]
        let policyText = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
        for name in customParams(in: policyText) {
            let raw = params[name] ?? ""
            let value = raw.isEmpty ? "/nonexistent/sandboxer-placeholder" : expandHome(raw, home: home)
            args += ["-D", "\(name)=\(value)"]
        }
        args.append("/usr/bin/true")
        guard let r = try? run("/usr/bin/sandbox-exec", args) else {
            return .invalid("Could not run /usr/bin/sandbox-exec")
        }
        if r.status == 0 { return .ok }
        let err = r.err.trimmingCharacters(in: .whitespacesAndNewlines)
        if err.contains("execvp()") {
            // The profile compiled, but it would not even let /usr/bin/true run.
            return .warning("Policy compiles, but it denied running a test program (\(err)). "
                + "Make sure it allows process-exec of the app's executable, or the app will not launch.")
        }
        return .invalid(err.isEmpty ? "sandbox-exec exited with status \(r.status)" : err)
    }

    // MARK: - Build

    static func build(app: URL, policy: URL, params: [String: String] = [:],
                      launchArgs: [String] = [], chromiumHelpers: Bool = false,
                      keepSignature: Bool = false, recipe: BuildRecipe? = nil,
                      output: URL, launcher: URL, log: Log) throws {
        let fm = FileManager.default
        let info = try inspect(app: app)
        if info.alreadyWrapped {
            throw BuildError("\(app.lastPathComponent) is already a QuicksandSLS-wrapped app. Use the original.")
        }
        if output.standardizedFileURL == app.standardizedFileURL {
            throw BuildError("Output must be different from the input app")
        }
        let policyText = try String(contentsOf: policy, encoding: .utf8)
        let needed = customParams(in: policyText)
        let missing = needed.filter { (params[$0] ?? "").isEmpty }
        if !missing.isEmpty {
            throw BuildError("Policy needs values for: \(missing.joined(separator: ", "))")
        }
        for (name, value) in params where name.contains("=") || name.contains("\n") || value.contains("\n") {
            throw BuildError("Invalid parameter \(name)")
        }
        if case .invalid(let why) = checkPolicy(policy, params: params) {
            throw BuildError("Sandbox policy does not compile:\n\(why)")
        }

        if !keepSignature,
           let ents = try? run("/usr/bin/codesign", ["-d", "--entitlements", "-", "--xml", app.path]),
           ents.out.contains("com.apple.security.app-sandbox") {
            log("Note: the original uses the App Sandbox entitlement. Re-signing strips it, so your policy replaces Apple's container sandbox.")
        }

        if fm.fileExists(atPath: output.path) {
            log("Moving existing \(output.lastPathComponent) to the Trash…")
            try fm.trashItem(at: output, resultingItemURL: nil)
        }

        let macos = output.appendingPathComponent("Contents/MacOS")
        let exec = macos.appendingPathComponent(info.executable)
        let resources = output.appendingPathComponent("Contents/Resources")
        if keepSignature {
            try buildShell(app: app, info: info, output: output, launcher: launcher, log: log)
        } else {
            log("Copying \(app.lastPathComponent)…")
            // Not ditto: it tries to copy BSD flags, and apps under /System carry
            // the SIP "restricted" flag, which cannot be set on a copy.
            try runChecked("/bin/cp", ["-R", app.path, output.path])

            let orig = macos.appendingPathComponent(originalName(info.executable))
            log("Installing launcher in place of \(info.executable)…")
            try fm.moveItem(at: exec, to: orig)
            try fm.copyItem(at: launcher, to: exec)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: exec.path)
        }

        try fm.createDirectory(at: resources, withIntermediateDirectories: true)
        let policyDest = resources.appendingPathComponent(policyName)
        if fm.fileExists(atPath: policyDest.path) { try fm.removeItem(at: policyDest) }
        let sourceDest = resources.appendingPathComponent(BuildRecipe.sourcePolicyName)
        if fm.fileExists(atPath: sourceDest.path) { try fm.removeItem(at: sourceDest) }
        try fm.copyItem(at: policy, to: sourceDest)

        var helperApps: [URL] = []
        var helperExecutables: [String] = []
        if chromiumHelpers && info.isElectron && !keepSignature {
            (helperApps, helperExecutables) = try wrapHelpers(app: app, output: output,
                                                              mainBundleID: info.bundleID,
                                                              launcher: launcher, log: log)
        }

        try writeSandboxFiles(copy: output, chromiumFrom: app, isElectron: info.isElectron,
                              userPolicy: policyText, params: params, launchArgs: launchArgs,
                              helperExecutables: helperExecutables, env: recipe?.env ?? [:],
                              firewall: recipe?.firewall, log: log)

        if let recipe {
            try FirewallStore.addBlockedHosts(for: recipe, log: log)
            try recipe.write(to: resources)
            for setting in recipe.appSettings { try setting.apply(log: log) }
        }

        // A copy made here is not downloaded, so drop any inherited quarantine
        // flag; otherwise Gatekeeper rejects the ad-hoc signature as "damaged".
        _ = try? run("/usr/bin/xattr", ["-dr", "com.apple.quarantine", output.path])

        try sign(output, helperApps: helperApps, keepSignature: keepSignature, log: log)
        log("Done → \(output.path)")
    }

    /// Signature-keeping layout: a small bundle with the original's Info.plist
    /// and icon, the launcher as its executable, and the original, untouched,
    /// at Contents/Helpers/<App>.app. The original keeps its own signature,
    /// entitlements and provisioning profile, so features tied to them (Secure
    /// Enclave keys, keychain access groups) keep working. The price: helpers
    /// can't be wrapped (that would change the original), so they run under
    /// the main policy, which they inherit, instead of Chromium's per-type
    /// profiles plus yours.
    static func buildShell(app: URL, info: AppInfo, output: URL, launcher: URL, log: Log) throws {
        let fm = FileManager.default
        let contents = output.appendingPathComponent("Contents")
        let helpers = contents.appendingPathComponent("Helpers")
        let macos = contents.appendingPathComponent("MacOS")
        let resources = contents.appendingPathComponent("Resources")
        for dir in [helpers, macos, resources] { try fm.createDirectory(at: dir, withIntermediateDirectories: true) }

        let nested = helpers.appendingPathComponent(app.lastPathComponent)
        log("Copying \(app.lastPathComponent) unchanged into Contents/Helpers…")
        try runChecked("/bin/cp", ["-R", app.path, nested.path])
        _ = try? run("/usr/bin/xattr", ["-dr", "com.apple.quarantine", nested.path])
        let check = try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", nested.path])
        if check.status != 0 {
            throw BuildError("The original's signature doesn't verify, so there's nothing to keep:\n\(check.err)")
        }
        log("The original's own signature verifies and is kept.")

        let source = app.appendingPathComponent("Contents")
        try fm.copyItem(at: source.appendingPathComponent("Info.plist"),
                        to: contents.appendingPathComponent("Info.plist"))
        let pkgInfo = source.appendingPathComponent("PkgInfo")
        if fm.fileExists(atPath: pkgInfo.path) {
            try fm.copyItem(at: pkgInfo, to: contents.appendingPathComponent("PkgInfo"))
        }
        // The icon: CFBundleIconFile (an .icns) and/or the asset catalog.
        var icons = ["Assets.car"]
        if let data = try? Data(contentsOf: source.appendingPathComponent("Info.plist")),
           let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
           let icon = plist["CFBundleIconFile"] as? String, !icon.isEmpty {
            icons.append(icon.hasSuffix(".icns") ? icon : icon + ".icns")
        }
        for icon in icons {
            let from = source.appendingPathComponent("Resources/\(icon)")
            if fm.fileExists(atPath: from.path) {
                try fm.copyItem(at: from, to: resources.appendingPathComponent(icon))
            }
        }

        let exec = macos.appendingPathComponent(info.executable)
        try fm.copyItem(at: launcher, to: exec)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: exec.path)
        try "Helpers/\(app.lastPathComponent)/Contents/MacOS/\(info.executable)\n"
            .write(to: resources.appendingPathComponent(targetName), atomically: true, encoding: .utf8)
        log("Launcher runs Contents/Helpers/\(app.lastPathComponent) under the policy; its helpers inherit it.")
    }

    /// Writes everything the launcher reads (policies, parameters, launch
    /// arguments, environment) into a copy whose executables are already
    /// wrapped. Used by build and by reconfigure.
    static func writeSandboxFiles(copy: URL, chromiumFrom: URL, isElectron: Bool, userPolicy: String,
                                  params: [String: String], launchArgs: [String],
                                  helperExecutables: [String], env extraEnv: [String: String],
                                  firewall: FirewallLink?,
                                  log: Log) throws {
        let fm = FileManager.default
        let resources = copy.appendingPathComponent("Contents/Resources")
        let needed = customParams(in: userPolicy)

        let paramsDest = resources.appendingPathComponent(paramsName)
        if fm.fileExists(atPath: paramsDest.path) { try fm.removeItem(at: paramsDest) }
        if !needed.isEmpty {
            let body = needed.map { "\($0)=\(params[$0]!)" }.joined(separator: "\n") + "\n"
            try body.write(to: paramsDest, atomically: true, encoding: .utf8)
            for name in needed { log("  \(name) = \(params[name]!)") }
        }

        if !helperExecutables.isEmpty {
            try writeHelperPolicies(chromiumFrom: chromiumFrom, copy: copy, userPolicy: userPolicy,
                                    params: params, firewall: firewall, log: log)
        }

        // The main policy: yours, then QuicksandSLS's protections, then (Electron)
        // permission to start the helper stubs, then the firewall.
        var mainPolicy = userPolicy + protectionRules
        if !helperExecutables.isEmpty {
            mainPolicy += ChromiumSandbox.mainPolicyTail(helperExecutables: helperExecutables)
        }
        if let firewall { mainPolicy += FirewallRules.sandboxRules(firewall) }
        let policyDest = resources.appendingPathComponent(policyName)
        try mainPolicy.write(to: policyDest, atomically: true, encoding: .utf8)
        if case .invalid(let why) = checkPolicy(policyDest, params: params) {
            throw BuildError("Policy with QuicksandSLS's rules doesn't compile:\n\(why)")
        }
        log("Embedded policy as Contents/Resources/\(policyName) (yours + QuicksandSLS's protections)")

        let argsDest = resources.appendingPathComponent(argsName)
        if fm.fileExists(atPath: argsDest.path) { try fm.removeItem(at: argsDest) }
        var cleanArgs = launchArgs.map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !FirewallRules.isFirewallArg($0) }
        if let firewall, isElectron { cleanArgs += FirewallRules.electronArgs(firewall) }
        if !cleanArgs.isEmpty {
            try (cleanArgs.joined(separator: "\n") + "\n").write(to: argsDest, atomically: true, encoding: .utf8)
            log("Launch arguments: \(cleanArgs.joined(separator: " "))")
        }

        let envDest = resources.appendingPathComponent(envName)
        let shellDest = resources.appendingPathComponent(shellName)
        for dest in [envDest, shellDest] where fm.fileExists(atPath: dest.path) { try fm.removeItem(at: dest) }
        var env = extraEnv.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }
        if !env.isEmpty { log("Environment: \(env.joined(separator: " "))") }
        if let firewall { env += FirewallRules.environment(firewall).map { "\($0.0)=\($0.1)" } }
        if !env.isEmpty {
            try (env.joined(separator: "\n") + "\n").write(to: envDest, atomically: true, encoding: .utf8)
        }
        if let firewall {
            // Login shells started by the copy get the same environment.
            try FirewallRules.loginShellWrapper(firewall).write(to: shellDest, atomically: true, encoding: .utf8)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: shellDest.path)
            log("Firewall: all connections go through 127.0.0.1:\(firewall.port)"
                + (firewall.blockDNS ? "; DNS lookups blocked" : ""))
        } else {
            log("Firewall: off (the copy's network access is whatever its policy allows)")
        }
    }

    /// Signs the copy with QuicksandSLS's own certificate (SigningIdentity), so
    /// it keeps the same identity across re-signs and keychain "Always Allow"
    /// answers stick. Falls back to ad hoc if the certificate can't be set up.
    /// Helper stubs start outside the app's sandbox, so they get the hardened
    /// runtime: dyld then ignores DYLD_* injection.
    /// A signature-keeping copy signs only its own launcher bundle: never
    /// --deep, which would re-sign the original nested inside it.
    static func sign(_ copy: URL, helperApps: [URL], keepSignature: Bool = false, log: Log) throws {
        func signWith(_ identity: [String]) throws {
            if keepSignature {
                try runChecked("/usr/bin/codesign", ["--force", "--options", "runtime"] + identity + [copy.path])
            } else {
                try signAll(copy, helperApps: helperApps, identity: identity)
            }
        }
        let done: Bool? = try SigningIdentity.withIdentity(log: log) { hash, keychain in
            log("Re-signing\(keepSignature ? " the launcher" : "") with \"\(SigningIdentity.commonName)\"…")
            try signWith(["--keychain", keychain, "--sign", hash])
            return true
        }
        if done == nil {
            log("Re-signing\(keepSignature ? " the launcher" : "") (ad hoc)…")
            try signWith(["--sign", "-"])
        }
        if keepSignature, let nested = nestedOriginal(in: copy) {
            let team = try? run("/usr/bin/codesign", ["-dv", nested.path])
            let line = team?.err.split(separator: "\n").first { $0.hasPrefix("TeamIdentifier=") }
            log("The original inside keeps its own signature (\(line.map(String.init) ?? "team unknown")).")
        }
        let verify = try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", copy.path])
        if verify.status == 0 {
            log("Signature verified.")
        } else {
            log("Warning: signature verification failed:\n\(verify.err)")
        }
    }

    private static func signAll(_ copy: URL, helperApps: [URL], identity: [String]) throws {
        try runChecked("/usr/bin/codesign", ["--force", "--deep"] + identity + [copy.path])
        if !helperApps.isEmpty {
            for helper in helperApps {
                try runChecked("/usr/bin/codesign", ["--force", "--options", "runtime"] + identity + [helper.path])
            }
            try runChecked("/usr/bin/codesign", ["--force", "--options", "runtime"] + identity + [copy.path])
        }
    }

    // MARK: - Changing an existing copy

    /// Changes an existing copy's settings (policy, parameters, launch
    /// arguments, firewall) and re-signs it. The copy must not be running.
    /// The work happens on a duplicate, which replaces the copy only once it's
    /// signed: a step that fails, or opening the app meanwhile, leaves the copy
    /// as it was.
    static func reconfigure(copy: URL, recipe: BuildRecipe, log: Log) throws {
        let fm = FileManager.default
        let copy = copy.standardizedFileURL
        let name = copy.deletingPathExtension().lastPathComponent
        if Updater.isRunning(copy) { throw BuildError("Quit \(name) first.") }
        // In QuicksandSLS's cache folder, where no copy can change it
        // (protectionRules), unlike the temporary folder.
        let work = Updater.cacheDir.appendingPathComponent(Updater.slug(for: copy))
            .appendingPathComponent("settings")
        try? fm.removeItem(at: work)
        try fm.createDirectory(at: work, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: work) }
        let staged = work.appendingPathComponent(copy.lastPathComponent)
        try fm.copyItem(at: copy, to: staged)
        try rewriteSettings(of: staged, recipe: recipe, log: log)
        // sign() only warns about this; here a working copy would be lost.
        guard try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", staged.path]).status == 0 else {
            throw BuildError("The changed copy's signature isn't valid, so nothing was changed.")
        }
        if Updater.isRunning(copy) {
            throw BuildError("\(name) was opened meanwhile, so nothing was changed. Quit it and apply the settings again.")
        }
        _ = try fm.replaceItemAt(copy, withItemAt: staged)
        log("Done. The changes apply the next time you open \(name).")
    }

    /// The changes themselves, made in `copy`. Uses the profile's current
    /// policy if the copy came from one.
    private static func rewriteSettings(of copy: URL, recipe: BuildRecipe, log: Log) throws {
        let fm = FileManager.default
        let info = try inspect(app: copy)
        guard info.alreadyWrapped else { throw BuildError("\(copy.lastPathComponent) isn't a sandboxed copy") }
        let resources = copy.appendingPathComponent("Contents/Resources")
        var recipe = recipe
        let sourceDest = resources.appendingPathComponent(BuildRecipe.sourcePolicyName)
        if let id = recipe.profileID, let profile = Profile.builtIn().first(where: { $0.id == id }) {
            log("Using the \(profile.name) profile's current policy.")
            recipe.appSettings = profile.spec.appSettings ?? []
            recipe.env = profile.spec.env
            if fm.fileExists(atPath: sourceDest.path) { try fm.removeItem(at: sourceDest) }
            try fm.copyItem(at: profile.policyURL, to: sourceDest)
        }
        let userPolicy = try String(contentsOf: sourceDest, encoding: .utf8)
        let missing = customParams(in: userPolicy).filter { (recipe.params[$0] ?? "").isEmpty }
        if !missing.isEmpty { throw BuildError("Policy needs values for: \(missing.joined(separator: ", "))") }

        // Helpers wrapped when the copy was built.
        var helperApps: [URL] = []
        var helperExecutables: [String] = []
        let frameworks = copy.appendingPathComponent("Contents/Frameworks")
        for helper in ((try? fm.contentsOfDirectory(at: frameworks, includingPropertiesForKeys: nil)) ?? [])
            .filter({ $0.pathExtension == "app" }).sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            guard fm.fileExists(atPath: helper.appendingPathComponent("Contents/Resources/\(helperMarkerName)").path),
                  let data = try? Data(contentsOf: helper.appendingPathComponent("Contents/Info.plist")),
                  let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                  let exec = plist["CFBundleExecutable"] as? String else { continue }
            helperApps.append(helper)
            helperExecutables.append("Contents/Frameworks/\(helper.lastPathComponent)/Contents/MacOS/\(exec)")
        }

        try writeSandboxFiles(copy: copy, chromiumFrom: copy, isElectron: info.isElectron,
                              userPolicy: userPolicy, params: recipe.params, launchArgs: recipe.launchArgs,
                              helperExecutables: helperExecutables, env: recipe.env ?? [:],
                              firewall: recipe.firewall, log: log)
        try FirewallStore.addBlockedHosts(for: recipe, log: log)
        try recipe.write(to: resources)
        for setting in recipe.appSettings { try setting.apply(log: log) }
        try sign(copy, helperApps: helperApps, keepSignature: nestedOriginal(in: copy) != nil, log: log)
    }

    // MARK: - Chromium helper sandboxes

    /// Appended to every main policy. The copy must not be able to change
    /// anything that later runs outside its sandbox: its own bundle (stubs and
    /// policies), QuicksandSLS's installed copy and staged downloads (the update
    /// job runs those unsandboxed), or login agents.
    static let protectionRules = """


    ;; ---- Added by QuicksandSLS: protections ----
    ;; Nothing that runs outside this sandbox may be changed from inside it.
    (deny file-write*
      (subpath (param "APP_BUNDLE"))
      (subpath (string-append (param "HOME") "/Library/Application Support/QuicksandSLS"))
      (subpath (string-append (param "HOME") "/Library/Caches/local.quicksandsls"))
      ;; Folders from before the app was renamed from Sandboxer.
      (subpath (string-append (param "HOME") "/Library/Application Support/Sandboxer"))
      (subpath (string-append (param "HOME") "/Library/Caches/local.sandboxer"))
      (subpath (string-append (param "HOME") "/Library/LaunchAgents")))
    ;; QuicksandSLS's signing key: with it a copy could sign other code as itself.
    (deny file-read* file-write*
      (subpath (string-append (param "HOME") "/Library/Application Support/QuicksandSLS/signing")))

    """

    /// Writes the per-type helper policies: Chromium's profile (read from
    /// `chromiumFrom`'s Electron Framework) plus your restrictions and the
    /// firewall.
    static func writeHelperPolicies(chromiumFrom: URL, copy: URL, userPolicy: String,
                                    params: [String: String], firewall: FirewallLink?, log: Log) throws {
        let profiles = try ChromiumSandbox.extractProfiles(app: chromiumFrom, log: log)
        log("Found Chromium \(profiles.chromiumVersion ?? "?") sandbox profiles: "
            + ChromiumSandbox.helperTypes.filter { profiles.byType[$0] != nil }.joined(separator: ", "))
        let resources = copy.appendingPathComponent("Contents/Resources")
        for type in ChromiumSandbox.helperTypes {
            let dest = resources.appendingPathComponent("sandboxer-helper-\(type).sb")
            guard let text = try ChromiumSandbox.helperPolicy(type: type, profiles: profiles,
                                                              userPolicy: userPolicy, firewall: firewall) else {
                try? FileManager.default.removeItem(at: dest)
                log("  \(type) helpers: no Chromium profile found, they get your policy")
                continue
            }
            try text.write(to: dest, atomically: true, encoding: .utf8)
            if let why = checkHelperPolicy(dest, type: type, bundle: copy, params: params) {
                throw BuildError("Generated \(type) helper policy doesn't work:\n\(why)")
            }
            log("  \(type) helpers: Chromium's \(type) profile + your restrictions")
        }
        log("  other helpers (Chromium runs these unsandboxed): your policy")
    }

    /// Wraps each helper app in Contents/Frameworks with the launcher stub.
    /// Returns the helper apps (for signing) and their executables' paths
    /// inside the bundle (for the main policy).
    static func wrapHelpers(app: URL, output: URL, mainBundleID: String, launcher: URL,
                            log: Log) throws -> ([URL], [String]) {
        let fm = FileManager.default
        let resources = output.appendingPathComponent("Contents/Resources")
        // Electron prefixes its Mach rendezvous service with the app's
        // ElectronTeamID, and Chromium's profile builds that name from BUNDLE_ID.
        var chromiumBundleID = mainBundleID
        if let data = try? Data(contentsOf: app.appendingPathComponent("Contents/Info.plist")),
           let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
           let team = plist["ElectronTeamID"] as? String, !team.isEmpty {
            chromiumBundleID = "\(team).\(mainBundleID)"
        }
        try "BUNDLE_ID=\(chromiumBundleID)\n".write(to: resources.appendingPathComponent(chromiumParamsName),
                                                      atomically: true, encoding: .utf8)

        let frameworks = output.appendingPathComponent("Contents/Frameworks")
        let helpers = try fm.contentsOfDirectory(at: frameworks, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "app" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        var executables: [String] = []
        for helper in helpers {
            let plistURL = helper.appendingPathComponent("Contents/Info.plist")
            guard let data = try? Data(contentsOf: plistURL),
                  let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                  let exec = plist["CFBundleExecutable"] as? String else { continue }
            let macos = helper.appendingPathComponent("Contents/MacOS")
            let execURL = macos.appendingPathComponent(exec)
            guard fm.isExecutableFile(atPath: execURL.path) else { continue }
            try fm.moveItem(at: execURL, to: macos.appendingPathComponent(originalName(exec)))
            try fm.copyItem(at: launcher, to: execURL)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: execURL.path)
            let helperResources = helper.appendingPathComponent("Contents/Resources")
            try fm.createDirectory(at: helperResources, withIntermediateDirectories: true)
            let helperID = plist["CFBundleIdentifier"] as? String ?? mainBundleID
            try (helperID + "\n").write(to: helperResources.appendingPathComponent(helperMarkerName),
                                         atomically: true, encoding: .utf8)
            executables.append("Contents/Frameworks/\(helper.lastPathComponent)/Contents/MacOS/\(exec)")
        }
        log("Wrapped \(executables.count) helper apps")
        return (helpers, executables)
    }

    /// Compiles a helper policy and runs /usr/bin/true under it.
    static func checkHelperPolicy(_ url: URL, type: String, bundle: URL, params: [String: String]) -> String? {
        let home = NSHomeDirectory()
        let tmp = URL(fileURLWithPath: NSTemporaryDirectory()).resolvingSymlinksInPath().path
        var args = ["-f", url.path]
        var values: [String: String] = [
            "APP_BUNDLE": bundle.path, "EXECUTABLE": "/usr/bin/true", "HOME": home,
            "TMPDIR": tmp, "USER": NSUserName(), "BUNDLE_ID": "com.example.test",
            "HELPER_BUNDLE_ID": "com.example.test.helper", "BUNDLE_PATH": bundle.path,
            "BROWSER_PID": "1", "EXECUTABLE_PATH": "/usr/bin/true", "USER_HOMEDIR_AS_LITERAL": home,
            "LOG_FILE_PATH": "/dev/null", "OS_VERSION": "2600", "DARWIN_USER_CACHE_DIR": tmp,
            "DARWIN_USER_DIR": tmp, "DARWIN_USER_TEMP_DIR": tmp, "ENABLE_LOGGING": "FALSE",
            "DISABLE_SANDBOX_DENIAL_LOGGING": "FALSE", "DISABLE_METAL_SHADER_CACHE": "FALSE", "ENABLE_DISTRIBUTED_NOTIFICATIONS": "FALSE",
            "NETWORK_USER_DIR_ACCESS": "FALSE", "ODME_USER_DIR_ACCESS": "FALSE",
            "RESTRICT_GPU_DARWIN_USER_DIRS": "TRUE", "NETWORK_SERVICE_STORAGE_PATHS_COUNT": "1",
            "NETWORK_SERVICE_STORAGE_PATH_0": tmp,
        ]
        for (k, v) in params { values[k] = expandHome(v, home: home) }
        for (k, v) in values.sorted(by: { $0.key < $1.key }) { args += ["-D", "\(k)=\(v)"] }
        args.append("/usr/bin/true")
        guard let r = try? run("/usr/bin/sandbox-exec", args) else { return "couldn't run sandbox-exec" }
        return r.status == 0 ? nil : r.err.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    // MARK: - Process helpers

    struct ProcessResult { let status: Int32; let out: String; let err: String }

    static func run(_ path: String, _ args: [String]) throws -> ProcessResult {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let outPipe = Pipe(), errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        try p.run()

        // Drain both pipes concurrently so neither can fill up and block.
        var outData = Data(), errData = Data()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global().async { outData = outPipe.fileHandleForReading.readDataToEndOfFile(); group.leave() }
        group.enter()
        DispatchQueue.global().async { errData = errPipe.fileHandleForReading.readDataToEndOfFile(); group.leave() }
        group.wait()
        p.waitUntilExit()

        return ProcessResult(status: p.terminationStatus,
                             out: String(decoding: outData, as: UTF8.self),
                             err: String(decoding: errData, as: UTF8.self))
    }

    @discardableResult
    static func runChecked(_ path: String, _ args: [String]) throws -> ProcessResult {
        let r = try run(path, args)
        guard r.status == 0 else {
            let tool = URL(fileURLWithPath: path).lastPathComponent
            throw BuildError("\(tool) failed (\(r.status)):\n\(r.err.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        return r
    }
}
