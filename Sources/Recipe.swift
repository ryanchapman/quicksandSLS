import Foundation

/// Everything needed to rebuild a sandboxed copy without the window, stored in
/// the copy as Contents/Resources/sandboxer-build.json (next to
/// sandboxer-source.sb, the policy exactly as you gave it).
struct BuildRecipe: Codable {
    var sourceBundleID: String
    var sourceVersion: String
    /// The built-in profile it was made from, if any. Updates use the current
    /// version of that profile's policy, so profile fixes carry over.
    var profileID: String?
    var params: [String: String]
    var launchArgs: [String]
    var chromiumHelpers: Bool
    /// Keep the original untouched inside the copy, with its own signature
    /// (AppBuilder.buildShell). Missing in recipes from before this existed.
    var keepSignature: Bool?
    var update: Profile.Update?
    var appSettings: [Profile.AppSetting]
    /// The profile's extra environment. Missing in older recipes.
    var env: [String: String]?
    /// The network firewall, if the copy has one.
    var firewall: FirewallLink?

    static let fileName = "sandboxer-build.json"
    static let sourcePolicyName = "sandboxer-source.sb"

    static func read(from copy: URL) throws -> BuildRecipe {
        let url = copy.appendingPathComponent("Contents/Resources/\(fileName)")
        guard let data = try? Data(contentsOf: url) else {
            throw BuildError("\(copy.lastPathComponent) has no build recipe. Rebuild it once with this version of QuicksandSLS.")
        }
        return try JSONDecoder().decode(BuildRecipe.self, from: data)
    }

    func write(to resources: URL) throws {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        try enc.encode(self).write(to: resources.appendingPathComponent(Self.fileName))
    }
}

extension Profile.AppSetting {
    /// Sets `key` in the app's JSON settings file, keeping everything else.
    func apply(log: AppBuilder.Log) throws {
        let url = URL(fileURLWithPath: AppBuilder.expandHome(file))
        var object: [String: Any] = [:]
        if let data = try? Data(contentsOf: url), !data.isEmpty {
            guard let existing = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw BuildError("\(url.path) isn't a JSON object; not changing it")
            }
            object = existing
        }
        if let current = object[key], (current as AnyObject).isEqual(value.json) { return }
        object[key] = value.json
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        let data = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
        try data.write(to: url, options: .atomic)
        log("Set \(key) = \(value) in \(url.path.replacingOccurrences(of: NSHomeDirectory(), with: "~"))")
    }
}
