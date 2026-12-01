import Foundation

/// A self-signed code-signing certificate that every copy is signed with.
///
/// An ad-hoc signature changes with every re-sign (each update, each Apply
/// Changes), and a keychain entry's "Always Allow" is tied to the signature
/// it was given to, so macOS asked again after every re-sign. A fixed
/// certificate gives the copy the same designated requirement
/// (`identifier … and certificate leaf = H"…"`) every time, so the answer sticks.
///
/// The certificate and its key live in a keychain of QuicksandSLS's own,
/// `signing/signing.keychain-db` in the support folder, with a random password
/// kept next to it (mode 600). Copies can't read that folder
/// (AppBuilder.protectionRules). codesign only finds identities in keychains on
/// the user's search list, so the keychain is added to the list just for the
/// signing and removed again afterwards.
enum SigningIdentity {
    static let commonName = "QuicksandSLS Code Signing"

    static var dir: URL { Updater.supportDir.appendingPathComponent("signing", isDirectory: true) }
    static var keychain: URL { dir.appendingPathComponent("signing.keychain-db") }
    static var passwordFile: URL { dir.appendingPathComponent("password") }
    static var certFile: URL { dir.appendingPathComponent("cert.pem") }

    /// Runs `body` with the signing identity available, passing the
    /// certificate's SHA-1 for `codesign --sign`. Creates the identity the
    /// first time. Returns nil (and logs why) if it can't be set up, so the
    /// caller can fall back to ad hoc.
    static func withIdentity<T>(log: AppBuilder.Log, _ body: (_ hash: String, _ keychain: String) throws -> T) throws -> T? {
        let fm = FileManager.default
        try fm.createDirectory(at: dir, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        // One signer at a time: the update agent and the window may both sign,
        // and both change the search list.
        let lockFD = open(dir.appendingPathComponent("lock").path, O_CREAT | O_RDWR, 0o600)
        guard lockFD >= 0 else { log("Signing: can't open the lock file; signing ad hoc."); return nil }
        defer { close(lockFD) }
        flock(lockFD, LOCK_EX)
        defer { flock(lockFD, LOCK_UN) }

        let password: String
        let hash: String
        do {
            if !fm.fileExists(atPath: keychain.path) || !fm.fileExists(atPath: passwordFile.path)
                || !fm.fileExists(atPath: certFile.path) {
                try create(log: log)
            }
            password = try String(contentsOf: passwordFile, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            hash = try certHash()
        } catch {
            log("Signing: couldn't set up the signing certificate (\(error)); signing ad hoc.")
            return nil
        }

        try AppBuilder.runChecked("/usr/bin/security", ["unlock-keychain", "-p", password, keychain.path])
        defer { _ = try? AppBuilder.run("/usr/bin/security", ["lock-keychain", keychain.path]) }
        try addToSearchList()
        defer { removeFromSearchList() }
        return try body(hash, keychain.path)
    }

    // MARK: - Setup

    private static func create(log: AppBuilder.Log) throws {
        let fm = FileManager.default
        log("Signing: creating QuicksandSLS's signing certificate (one time)…")
        if fm.fileExists(atPath: keychain.path) {
            _ = try? AppBuilder.run("/usr/bin/security", ["delete-keychain", keychain.path])
            try? fm.removeItem(at: keychain)
        }
        let work = fm.temporaryDirectory.appendingPathComponent("quicksandsls-signing-\(UUID().uuidString)")
        try fm.createDirectory(at: work, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: work) }

        let password = try randomHex(24)
        let config = work.appendingPathComponent("cert.cnf")
        try """
        [req]
        distinguished_name = dn
        x509_extensions = ext
        prompt = no
        [dn]
        CN = \(commonName)
        [ext]
        basicConstraints = critical,CA:false
        keyUsage = critical,digitalSignature
        extendedKeyUsage = critical,codeSigning

        """.write(to: config, atomically: true, encoding: .utf8)
        let key = work.appendingPathComponent("key.pem")
        let cert = work.appendingPathComponent("cert.pem")
        let p12 = work.appendingPathComponent("identity.p12")
        try AppBuilder.runChecked("/usr/bin/openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key.path, "-out", cert.path, "-days", "7300", "-config", config.path])
        try AppBuilder.runChecked("/usr/bin/openssl", ["pkcs12", "-export", "-inkey", key.path, "-in", cert.path,
            "-out", p12.path, "-passout", "pass:\(password)"])

        try AppBuilder.runChecked("/usr/bin/security", ["create-keychain", "-p", password, keychain.path])
        // No auto-lock: it's unlocked with its password only while signing.
        try AppBuilder.runChecked("/usr/bin/security", ["set-keychain-settings", keychain.path])
        try AppBuilder.runChecked("/usr/bin/security", ["unlock-keychain", "-p", password, keychain.path])
        try AppBuilder.runChecked("/usr/bin/security", ["import", p12.path, "-k", keychain.path,
            "-P", password, "-T", "/usr/bin/codesign"])
        // Lets codesign use the key without asking.
        try AppBuilder.runChecked("/usr/bin/security", ["set-key-partition-list",
            "-S", "apple-tool:,apple:,codesign:", "-s", "-k", password, keychain.path])
        _ = try? AppBuilder.run("/usr/bin/security", ["lock-keychain", keychain.path])

        let pw = passwordFile.path
        fm.createFile(atPath: pw, contents: Data((password + "\n").utf8), attributes: [.posixPermissions: 0o600])
        try fm.copyItem(at: cert, to: certFile)
        log("Signing: certificate \"\(commonName)\" created.")
    }

    private static func certHash() throws -> String {
        let r = try AppBuilder.runChecked("/usr/bin/openssl", ["x509", "-in", certFile.path,
                                                               "-noout", "-fingerprint", "-sha1"])
        // "SHA1 Fingerprint=AB:CD:…"
        guard let value = r.out.split(separator: "=").last else { throw BuildError("bad fingerprint") }
        return value.replacingOccurrences(of: ":", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func randomHex(_ bytes: Int) throws -> String {
        var data = [UInt8](repeating: 0, count: bytes)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes, &data) == errSecSuccess else {
            throw BuildError("no random bytes")
        }
        return data.map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Search list

    private static func searchList() throws -> [String] {
        let r = try AppBuilder.runChecked("/usr/bin/security", ["list-keychains", "-d", "user"])
        return r.out.split(separator: "\n").map {
            $0.trimmingCharacters(in: .whitespaces).trimmingCharacters(in: CharacterSet(charactersIn: "\""))
        }.filter { !$0.isEmpty }
    }

    private static func isOurs(_ path: String) -> Bool {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().path == keychain.resolvingSymlinksInPath().path
    }

    private static func addToSearchList() throws {
        let list = try searchList()
        if list.contains(where: isOurs) { return }
        try AppBuilder.runChecked("/usr/bin/security", ["list-keychains", "-d", "user", "-s"] + list + [keychain.path])
    }

    /// Takes only our keychain off the list, keeping anything else that
    /// changed meanwhile.
    private static func removeFromSearchList() {
        guard let list = try? searchList(), list.contains(where: isOurs) else { return }
        _ = try? AppBuilder.run("/usr/bin/security", ["list-keychains", "-d", "user", "-s"] + list.filter { !isOurs($0) })
    }
}
