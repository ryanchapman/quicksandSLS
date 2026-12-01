import Foundation

/// Gives Electron/Chromium helper processes Chromium's own per-process sandbox
/// profiles, combined with every restriction from the user's policy.
///
/// Why this is needed: Chromium normally sandboxes each helper itself, but
/// macOS refuses to apply a sandbox inside a process that already has one.
/// So the app runs with --no-sandbox, and QuicksandSLS applies Chromium's
/// profiles itself when each helper starts (see Launcher/launcher.c).
enum ChromiumSandbox {
    /// Helper types that get a Chromium profile. Others (Chromium runs them
    /// unsandboxed, e.g. --service-sandbox-type=none) get the user's policy.
    static let helperTypes = ["renderer", "gpu", "network", "audio"]

    /// Rules a helper type needs on top of Chromium's profile, because
    /// Electron's helpers do more at startup than Chrome's. Each is the
    /// smallest rule found to fix a failure; your restrictions still follow.
    static let typeAdditions: [String: String] = [
        // Without LaunchServices, Electron's audio service exits right after
        // connecting to the app, and Chromium restarts it about 3 times a
        // second (tested: ~24 restarts in 6 s without it, none with it).
        // Chromium's own GPU profile grants this service too.
        "audio": """
        ;; Electron's audio service exits at startup without LaunchServices.
        (allow mach-lookup (global-name "com.apple.coreservices.launchservicesd"))

        """,
    ]

    struct Profiles {
        let common: String
        let byType: [String: String]
        let chromiumVersion: String?
    }

    // MARK: - Extracting the profiles from the app's own Electron build

    /// Content that identifies each profile. Each must match exactly one of the
    /// policy strings in the framework, or that type falls back to the user's
    /// policy (never weaker).
    private static let signatures: [String: [String]] = [
        "common": ["(version 1)", "(define bundle-path"],
        "renderer": ["(allow-font-access)", "kern.tcsm_enable"],
        "gpu": ["com.apple.windowserver.active", "IOAccelerator", "maybe-allow-metal-shader-cache-access"],
        "network": ["NETWORK_SERVICE_STORAGE_PATHS_COUNT"],
        "audio": ["(allow device-microphone)"],
    ]

    static func extractProfiles(app: URL, log: AppBuilder.Log) throws -> Profiles {
        let framework = app.appendingPathComponent(
            "Contents/Frameworks/Electron Framework.framework/Versions/A/Electron Framework")
        let data = try Data(contentsOf: framework, options: .mappedIfSafe)

        var strings: [String] = []
        var starts = Set<Int>()
        for needle in ["(allow ", "(deny ", "(version 1)"] {
            let pattern = Data(needle.utf8)
            var searchFrom = data.startIndex
            while let r = data.range(of: pattern, in: searchFrom..<data.endIndex) {
                searchFrom = r.upperBound
                var s = r.lowerBound
                while s > data.startIndex && data[s - 1] != 0 { s -= 1 }
                guard starts.insert(s).inserted,
                      let end = data[s...].firstIndex(of: 0) else { continue }
                if end - s < 150 { continue }
                if let text = String(data: data[s..<end], encoding: .utf8) { strings.append(text) }
            }
        }

        var found: [String: String] = [:]
        for (name, marks) in signatures {
            let matches = strings.filter { text in marks.allSatisfy { text.contains($0) } }
            if matches.count == 1 {
                found[name] = matches[0]
            } else {
                log("Note: couldn't identify Chromium's \(name) profile (\(matches.count) matches).")
            }
        }
        guard let common = found.removeValue(forKey: "common") else {
            throw BuildError("Couldn't find Chromium's sandbox profiles in Electron Framework")
        }

        var version: String?
        if let r = data.range(of: Data("Chrome/".utf8)) {
            let tail = data[r.upperBound..<min(r.upperBound + 20, data.endIndex)]
            version = String(decoding: tail.prefix { $0 == 0x2E || (0x30...0x39).contains($0) }, as: UTF8.self)
        }
        return Profiles(common: common, byType: found, chromiumVersion: version)
    }

    // MARK: - Turning the user's policy into "restrictions only"

    /// One top-level S-expression of a policy, with its leading symbol.
    struct Form {
        let text: String
        let head: String
    }

    /// Splits SBPL source into top-level forms. Handles ; comments, "strings"
    /// with backslash escapes and #"regex" literals.
    static func topLevelForms(_ source: String) throws -> [Form] {
        let chars = Array(source)
        var forms: [Form] = []
        var i = 0
        var depth = 0
        var start = 0
        while i < chars.count {
            let c = chars[i]
            if c == ";" {
                while i < chars.count && chars[i] != "\n" { i += 1 }
                continue
            }
            if c == "\"" || (c == "#" && i + 1 < chars.count && chars[i + 1] == "\"") {
                let raw = c == "#"
                i += raw ? 2 : 1
                while i < chars.count && chars[i] != "\"" {
                    if !raw && chars[i] == "\\" { i += 1 }
                    i += 1
                }
                i += 1
                continue
            }
            if c == "(" {
                if depth == 0 { start = i }
                depth += 1
            } else if c == ")" {
                depth -= 1
                if depth < 0 { throw BuildError("Unbalanced ) in policy") }
                if depth == 0 {
                    let text = String(chars[start...i])
                    let head = text.dropFirst()
                        .prefix { !$0.isWhitespace && $0 != "(" && $0 != ")" }
                    forms.append(Form(text: text, head: String(head)))
                }
            }
            i += 1
        }
        if depth != 0 { throw BuildError("Unbalanced ( in policy") }
        return forms
    }

    /// The user's policy, rewritten so it can only take permissions away when
    /// appended after a Chromium profile:
    /// - (version …) and (allow default) are dropped (Chromium's denies by default).
    /// - deny rules and defines are kept unchanged.
    /// - file allow rules (the exceptions to your denies) are kept only where
    ///   they overlap the folders Chromium lets that helper write in
    ///   (`chromiumWritable`); other allow rules are dropped.
    /// Anything else that contains an allow rule can't be combined safely.
    static func restrictions(of policy: String, chromiumWritable: [String],
                             onlyIfDefined guardParam: String? = nil) throws -> String {
        var out: [String] = []
        for form in try topLevelForms(policy) {
            switch form.head {
            case "version":
                continue
            case "deny", "define":
                out.append(form.text)
            case "allow":
                let body = form.text.dropFirst("(allow".count).dropLast()
                let ops = body.split(whereSeparator: \.isWhitespace)
                    .prefix { !$0.hasPrefix("(") && !$0.hasPrefix(";") }
                    .map(String.init)
                if ops == ["default"] { continue }
                guard !ops.isEmpty, ops.allSatisfy({ $0.hasPrefix("file") }),
                      !chromiumWritable.isEmpty else { continue }
                let filters = body.drop { $0 != "(" }
                let overlap = chromiumWritable.map { "(subpath \($0))" }.joined(separator: " ")
                var rule = "(allow \(ops.joined(separator: " "))\n  (require-all\n    (require-any \(filters))\n    (require-any \(overlap))))"
                if let guardParam { rule = "(if (param-defined? \"\(guardParam)\")\n\(rule))" }
                out.append(rule)
            default:
                if form.text.contains("(allow") || form.head == "import" {
                    throw BuildError("Your policy uses (\(form.head) …) with rules QuicksandSLS can't combine with Chromium's profiles safely")
                }
                out.append(form.text)
            }
        }
        return out.joined(separator: "\n")
    }

    // MARK: - Policies written into the copy

    static func helperPolicy(type: String, profiles: Profiles, userPolicy: String,
                             firewall: FirewallLink? = nil) throws -> String? {
        guard let profile = profiles.byType[type] else { return nil }
        // Folders this Chromium profile allows full access to that the
        // user's policy may also have exceptions for.
        let writable = type == "network"
            ? [#"(param "NETWORK_SERVICE_STORAGE_PATH_0")"#] : []
        // There's no storage path when the app runs without --user-data-dir.
        let mine = try restrictions(of: userPolicy, chromiumWritable: writable,
                                    onlyIfDefined: type == "network" ? "NETWORK_SERVICE_STORAGE_PATH_0" : nil)
        return """
        ;; Generated by QuicksandSLS for "\(type)" helper processes.
        ;; 1. Chromium \(profiles.chromiumVersion ?? "")'s own sandbox profile for this process type,
        ;;    taken from this app's Electron Framework (common.sb + \(type) profile).
        ;; 2. One addition QuicksandSLS needs (below).
        ;; 3. Every restriction from your policy, applied last so it wins.

        \(profiles.common)

        ;; ---- Chromium \(type) profile ----
        \(profile)

        ;; ---- QuicksandSLS ----
        ;; Chromium applies this profile after the helper has loaded its
        ;; frameworks; QuicksandSLS applies it before the helper starts, so the
        ;; helper must be able to map the app's own code.
        (allow file-map-executable (subpath (param bundle-path)))
        ;; Process startup lists the root folder (names of top-level folders
        ;; only); without it every helper aborts before main().
        (allow file-read-data (literal "/"))
        \(typeAdditions[type] ?? "")
        ;; ---- Your policy's restrictions ----
        \(mine)
        \(firewall.map { FirewallRules.sandboxRules($0, allowProxy: type == "network") } ?? "")

        """
    }

    /// Appended to the main policy: lets the app start the helper stubs
    /// outside its sandbox (they immediately apply their own), and stops
    /// anything from changing the app bundle (the stubs and policies).
    static func mainPolicyTail(helperExecutables: [String]) -> String {
        let literals = helperExecutables.map {
            "  (literal (string-append (param \"APP_BUNDLE\") \"/\($0)\"))"
        }.joined(separator: "\n")
        return """


        ;; ---- Added by QuicksandSLS ----
        ;; Helper processes get their own policies (Chromium's per-process
        ;; profile plus your restrictions). macOS can't stack a second sandbox
        ;; on a sandboxed process, so the app may start only these QuicksandSLS
        ;; stubs without inheriting this sandbox; each stub applies its policy
        ;; before the helper runs.
        (allow process-exec
        \(literals)
          (with no-sandbox))

        """
    }
}
