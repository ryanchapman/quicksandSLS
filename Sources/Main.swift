import Foundation

/// Entry point. With no arguments, the window opens. The update job uses:
///   QuicksandSLS --update <copy.app> [--force]
///   QuicksandSLS --install-agent <copy.app>
///   QuicksandSLS --uninstall-agent <copy.app>
/// and the firewall agent:
///   QuicksandSLS --firewall                  (run by local.quicksandsls.firewall)
///   QuicksandSLS --install-firewall-agent
@main
enum Main {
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
