import Foundation

/// Entry point. With no arguments, the window opens. The update job uses:
///   QuicksandSLS --update <copy.app> [--force]
///   QuicksandSLS --install-agent <copy.app>
///   QuicksandSLS --uninstall-agent <copy.app>
/// and the firewall agent:
///   QuicksandSLS --firewall                  (run by local.quicksandsls.firewall)
///   QuicksandSLS --install-firewall-agent
/// and, for terminal programs that bring their own launcher (Profiles/pi), to
/// add them to the firewall, start its agent and print their proxy port:
///   QuicksandSLS --firewall-port <name> <path of the launcher>
/// and, to build a copy without the window (no firewall, no update agent):
///   QuicksandSLS --build <profile-id> <original.app> <output.app>
/// and to print the policy a profile uses (your customized one, if any;
/// --built-in for the one shipped with QuicksandSLS):
///   QuicksandSLS --show-policy <profile-id> [--built-in]
/// and to rebuild an existing copy from a local original with its own saved
/// settings (firewall, updates, parameters), optionally switching it to the
/// signature-keeping layout:
///   QuicksandSLS --rebuild <copy.app> <original.app> [--keep-signature]
/// and to sync Claude Code sessions between the original app and a copy
/// (run by local.quicksandsls.sessionsync.<copy>):
///   QuicksandSLS --sync-sessions <copy.app>
@main
enum Main {
    static func rebuildCopy(_ args: [String]) -> Never {
        let keep = args.contains("--keep-signature")
        let paths = args.filter { $0 != "--keep-signature" }
        guard paths.count == 2 else {
            print("usage: QuicksandSLS --rebuild <copy.app> <original.app> [--keep-signature]")
            exit(64)
        }
        let copy = URL(fileURLWithPath: paths[0]).standardizedFileURL
        let original = URL(fileURLWithPath: paths[1])
        let log: AppBuilder.Log = { print($0) }
        do {
            var recipe = try BuildRecipe.read(from: copy)
            if keep { recipe.keepSignature = true }
            let info = try AppBuilder.inspect(app: original)
            guard !info.alreadyWrapped else { throw BuildError("\(original.path) is a sandboxed copy, not an original") }
            guard info.bundleID == recipe.sourceBundleID else {
                throw BuildError("\(original.lastPathComponent) is \(info.bundleID), but the copy was built from \(recipe.sourceBundleID)")
            }
            if Updater.isRunning(copy) { throw BuildError("Quit \(copy.deletingPathExtension().lastPathComponent) first.") }
            let ready = Updater.cacheDir.appendingPathComponent(Updater.slug(for: copy))
                .appendingPathComponent("rebuild/\(copy.lastPathComponent)")
            try Updater.rebuild(copy: copy, from: original, version: info.version, recipe: recipe,
                                into: ready, log: log)
            if Updater.isRunning(copy) { throw BuildError("\(copy.lastPathComponent) was opened meanwhile; quit it and run this again.") }
            _ = try FileManager.default.replaceItemAt(copy, withItemAt: ready)
            log("Installed → \(copy.path)")
            exit(0)
        } catch {
            print("Error: \(error.localizedDescription)")
            exit(1)
        }
    }

    static func firewallPort(_ args: [String]) -> Never {
        guard args.count == 2 else {
            print("usage: QuicksandSLS --firewall-port <name> <path of the launcher>")
            exit(64)
        }
        // Only the port goes to stdout; the launcher reads it.
        let log: AppBuilder.Log = { FileHandle.standardError.write(Data("\($0)\n".utf8)) }
        do {
            let app = try FirewallStore.register(name: args[0], path: args[1])
            // With a test folder, the test runs its own agent.
            if FirewallStore.dir == Updater.supportDir {
                try FirewallAgent.install(quicksandApp: Bundle.main.bundleURL, log: log)
            }
            print(app.port)
            exit(0)
        } catch {
            log("Error: \(error.localizedDescription)")
            exit(1)
        }
    }

    static func showPolicy(_ args: [String]) -> Never {
        let builtIn = args.contains("--built-in")
        let ids = args.filter { $0 != "--built-in" }
        guard ids.count == 1 else {
            print("usage: QuicksandSLS --show-policy <profile-id> [--built-in]")
            exit(64)
        }
        guard let profile = Profile.builtIn().first(where: { $0.id == ids[0] }) else {
            print("No built-in profile \"\(ids[0])\". Profiles: "
                  + Profile.builtIn().map(\.id).joined(separator: ", "))
            exit(64)
        }
        let url = builtIn ? profile.builtInPolicyURL : profile.policyURL
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            print("Can't read \(url.path)")
            exit(1)
        }
        FileHandle.standardError.write(Data("; \(url == profile.customPolicyURL ? "Customized" : "Built-in") policy: \(url.path)\n".utf8))
        print(text, terminator: text.hasSuffix("\n") ? "" : "\n")
        exit(0)
    }

    static func buildFromProfile(_ args: [String]) -> Never {
        guard args.count == 3 else {
            print("usage: QuicksandSLS --build <profile-id> <original.app> <output.app>")
            exit(64)
        }
        guard let profile = Profile.builtIn().first(where: { $0.id == args[0] }) else {
            print("No built-in profile \"\(args[0])\". Profiles: "
                  + Profile.builtIn().map(\.id).joined(separator: ", "))
            exit(64)
        }
        guard let launcher = Bundle.main.url(forResource: "sandboxer-launcher", withExtension: nil) else {
            print("Launcher stub missing from QuicksandSLS.app")
            exit(1)
        }
        let app = URL(fileURLWithPath: args[1])
        let output = URL(fileURLWithPath: args[2])
        let log: AppBuilder.Log = { print($0) }
        do {
            let info = try AppBuilder.inspect(app: app)
            var launchArgs = profile.spec.launchArgs
            if let keychain = profile.spec.keychain, !keychain.entryExists() {
                launchArgs.append(keychain.mockArgument)
            }
            let keep = profile.spec.keepSignature ?? false
            var recipe = BuildRecipe(sourceBundleID: info.bundleID, sourceVersion: info.version,
                                     profileID: profile.id, params: profile.spec.params,
                                     launchArgs: launchArgs, chromiumHelpers: profile.spec.chromiumHelpers,
                                     update: nil, appSettings: profile.spec.appSettings ?? [])
            recipe.keepSignature = keep
            recipe.env = profile.spec.env
            try AppBuilder.build(app: app, policy: profile.policyURL, params: profile.spec.params,
                                 launchArgs: launchArgs, chromiumHelpers: profile.spec.chromiumHelpers,
                                 keepSignature: keep, recipe: recipe, output: output,
                                 launcher: launcher, log: log)
            exit(0)
        } catch {
            print("Error: \(error.localizedDescription)")
            exit(1)
        }
    }

    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.first == "--firewall" { FirewallAgent.run() }
        if args.first == "--install-firewall-agent" {
            do {
                try FirewallAgent.install(quicksandApp: Bundle.main.bundleURL, log: { print($0) })
                exit(0)
            } catch {
                print("Error: \(error.localizedDescription)")
                exit(1)
            }
        }
        if args.first == "--firewall-port" { firewallPort(Array(args.dropFirst())) }
        if args.first == "--show-policy" { showPolicy(Array(args.dropFirst())) }
        if args.first == "--build" { buildFromProfile(Array(args.dropFirst())) }
        if args.first == "--rebuild" { rebuildCopy(Array(args.dropFirst())) }
        if args.first == "--sync-sessions" {
            guard args.count == 2 else {
                print("usage: QuicksandSLS --sync-sessions <copy.app>")
                exit(64)
            }
            let log: AppBuilder.Log = { print("\(ISO8601DateFormatter().string(from: Date())) \($0)") }
            do {
                let copy = URL(fileURLWithPath: args[1]).standardizedFileURL
                let r = try SessionSync.run(copy: copy, log: log)
                // Each app reads its session list only at launch, so say which to restart.
                func sessions(_ n: Int) -> String { n == 1 ? "1 session" : "\(n) sessions" }
                let copyName = copy.deletingPathExtension().lastPathComponent
                if r.toCopy > 0 {
                    Updater.notify("Synced \(sessions(r.toCopy)) to \(copyName). Restart it to see them.")
                }
                if r.toOriginal > 0 {
                    // "Claude (Sandboxed)" → "Claude". (Looking it up by bundle ID
                    // could find the copy, which shares it.)
                    let stripped = copyName.replacingOccurrences(of: " (Sandboxed)", with: "")
                    let original = stripped == copyName ? "the original app" : stripped
                    Updater.notify("Synced \(sessions(r.toOriginal)) to \(original). Restart it to see them.")
                }
                exit(0)
            } catch {
                log("Error: \(error.localizedDescription)")
                exit(1)
            }
        }
        guard let command = args.first, command.hasPrefix("--"), command != "--",
              ["--update", "--install-agent", "--uninstall-agent"].contains(command) else {
            QuicksandSLSApp.main()
            return
        }
        guard args.count >= 2 else {
            print("usage: QuicksandSLS \(command) <copy.app>")
            exit(64)
        }
        let copy = URL(fileURLWithPath: args[1])
        let log: AppBuilder.Log = { line in
            print("\(ISO8601DateFormatter().string(from: Date())) \(line)")
        }
        do {
            switch command {
            case "--update":
                let outcome = try Updater.run(copy: copy, force: args.contains("--force"), log: log)
                if case .notChecked(let why) = outcome { log("Not checking yet (\(why)).") }
            case "--install-agent":
                try Updater.installAgent(copy: copy, quicksandApp: Bundle.main.bundleURL, log: log)
            default:
                try Updater.uninstallAgent(copy: copy, log: log)
            }
        } catch {
            log("Error: \(error.localizedDescription)")
            if command == "--update" {
                Updater.notify("Couldn't update \(copy.deletingPathExtension().lastPathComponent): \(error.localizedDescription)")
            }
            exit(1)
        }
    }
}
