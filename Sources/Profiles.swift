import AppKit

/// A built-in profile: a sandbox policy for a well-known app plus the
/// settings that make it work. Profiles live in
/// QuicksandSLS.app/Contents/Resources/Profiles/<id>/ (Profiles/ in the repo):
///   profile.json   the settings below
///   policy.sb      the policy
struct Profile: Identifiable, Hashable {
    struct Keychain: Decodable, Hashable {
        /// A keychain file of the app's own, which the policy allows.
        let path: String
        /// The entry the app reads its key from.
        let service: String
        let account: String
        /// Launch argument that avoids the keychain when the entry is missing.
        let mockArgument: String

        var expandedPath: String { AppBuilder.expandHome(path) }
    }

    /// Where the app's releases come from, so QuicksandSLS can update the copy.
    struct Update: Codable, Hashable {
        /// Squirrel JSON feed. Placeholders: {arch} {version} {os_version} {device_id}.
        let feed: String
        /// The only hosts a release may be downloaded from (https).
        let downloadHosts: [String]
        /// A release is used only if it's signed by this Developer ID team
        /// and notarized by Apple.
        let teamID: String
    }

    /// A setting written into the app's own JSON settings file at build time,
    /// e.g. turning off its built-in updater.
    struct AppSetting: Codable, Hashable {
        let file: String
        let key: String
        let value: Value

        /// A JSON true/false or string.
        enum Value: Codable, Hashable, CustomStringConvertible {
            case bool(Bool)
            case string(String)

            init(from decoder: Decoder) throws {
                let c = try decoder.singleValueContainer()
                if let b = try? c.decode(Bool.self) { self = .bool(b) } else { self = .string(try c.decode(String.self)) }
            }
            func encode(to encoder: Encoder) throws {
                var c = encoder.singleValueContainer()
                switch self {
                case .bool(let b): try c.encode(b)
                case .string(let s): try c.encode(s)
                }
            }
            var json: Any { switch self { case .bool(let b): return b; case .string(let s): return s } }
            var description: String { switch self { case .bool(let b): return "\(b)"; case .string(let s): return "\"\(s)\"" } }
        }
    }

    struct Spec: Decodable, Hashable {
        let name: String
        let description: String
        /// Apps this profile is for; dropping one selects the profile.
        let bundleIDs: [String]
        /// File name of the policy, next to profile.json.
        let policy: String
        /// Default values for the policy's own parameters.
        let params: [String: String]
        let launchArgs: [String]
        let chromiumHelpers: Bool
        /// Keep the app's own signature: needed when it relies on restricted
        /// entitlements (keychain access groups, Secure Enclave keys).
        let keepSignature: Bool?
        let keychain: Keychain?
        let update: Update?
        let appSettings: [AppSetting]?
        /// Environment for the app and everything it starts (`~` is expanded),
        /// e.g. to give the agents it runs homes of their own.
        let env: [String: String]?
        /// Hosts the network firewall denies from the start ("*.example.com"
        /// covers the domain too), such as the app's telemetry. They're added
        /// to the copy's rules once, so you're never asked about them
        /// (FirewallStore.addBlockedHosts).
        let blockedHosts: [String]?
        /// Lets QuicksandSLS sync Claude Code sessions between the original
        /// app and the copy (SessionSync).
        let sessionSync: SessionSync.Spec?
    }

    let folder: URL
    let spec: Spec

    var id: String { folder.lastPathComponent }
    var name: String { spec.name }
    /// The policy shipped inside QuicksandSLS.app.
    var builtInPolicyURL: URL { folder.appendingPathComponent(spec.policy) }
    /// Your customized version of it, if you've edited it:
    /// ~/Library/Application Support/QuicksandSLS/Profiles/<id>/<policy>.
    /// Copies can't write there (AppBuilder.protectionRules).
    var customPolicyURL: URL {
        Updater.supportDir.appendingPathComponent("Profiles/\(id)/\(spec.policy)")
    }
    var isCustomized: Bool { FileManager.default.fileExists(atPath: customPolicyURL.path) }
    /// The policy builds and updates use: yours if customized, else the built-in one.
    var policyURL: URL { isCustomized ? customPolicyURL : builtInPolicyURL }

    /// Saves `text` as this profile's customized policy.
    func saveCustomPolicy(_ text: String) throws {
        try FileManager.default.createDirectory(at: customPolicyURL.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        try text.write(to: customPolicyURL, atomically: true, encoding: .utf8)
    }

    /// Deletes the customized policy, going back to the built-in one.
    func revertToBuiltInPolicy() throws {
        guard isCustomized else { return }
        try FileManager.default.removeItem(at: customPolicyURL)
    }

    /// Profiles bundled with QuicksandSLS, sorted by name.
    static func builtIn(in bundle: Bundle = .main) -> [Profile] {
        guard let root = bundle.resourceURL?.appendingPathComponent("Profiles"),
              let folders = try? FileManager.default.contentsOfDirectory(
                at: root, includingPropertiesForKeys: nil) else { return [] }
        return folders.compactMap { folder in
            guard let data = try? Data(contentsOf: folder.appendingPathComponent("profile.json")),
                  let spec = try? JSONDecoder().decode(Spec.self, from: data) else { return nil }
            let profile = Profile(folder: folder, spec: spec)
            return FileManager.default.fileExists(atPath: profile.builtInPolicyURL.path) ? profile : nil
        }.sorted { $0.name < $1.name }
    }

    static func matching(bundleID: String, in profiles: [Profile]) -> Profile? {
        profiles.first { $0.spec.bundleIDs.contains(bundleID) }
    }
}

extension Profile.Keychain {
    /// Whether the app's entry exists in its keychain (reads attributes only).
    func entryExists() -> Bool {
        guard FileManager.default.fileExists(atPath: expandedPath),
              let r = try? AppBuilder.run("/usr/bin/security", [
                  "find-generic-password", "-s", service, "-a", account, expandedPath,
              ]) else { return false }
        return r.status == 0
    }

    /// Opens the app's keychain file in Keychain Access, which shows it in its
    /// sidebar (adding it to the search list if it isn't there yet).
    func openInKeychainAccess() {
        let file = URL(fileURLWithPath: expandedPath)
        let candidates = [
            NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.keychainaccess"),
            URL(fileURLWithPath: "/System/Library/CoreServices/Applications/Keychain Access.app"),
            URL(fileURLWithPath: "/Applications/Utilities/Keychain Access.app"),
        ]
        guard let app = candidates.compactMap({ $0 })
            .first(where: { FileManager.default.fileExists(atPath: $0.path) }) else {
            NSWorkspace.shared.activateFileViewerSelecting([file])
            return
        }
        let config = NSWorkspace.OpenConfiguration()
        config.activates = true
        NSWorkspace.shared.open([file], withApplicationAt: app, configuration: config)
    }

    /// One-time Terminal commands that create the keychain and the entry.
    /// They're for the user to run: they choose the keychain's password, and
    /// adding a keychain to the search list is their call.
    var setupCommands: String {
        let kc = path.replacingOccurrences(of: "$HOME", with: "~")
        return """
        # Create the keychain (you choose its password)
        security create-keychain \(kc)
        # Never auto-lock it
        security set-keychain-settings \(kc)
        # Add it to your keychain search list, after the existing ones
        security list-keychains -d user -s $(security list-keychains -d user | xargs) \(kc)
        # Create the app's entry with a random key
        security add-generic-password -s "\(service)" -a "\(account)" -w "$(openssl rand -base64 24)" \(kc)
        """
    }
}
