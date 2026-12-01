import AppKit
import SwiftUI

/// View > Show Debug Log: a live list of denied sandbox operations.
struct DebugLogCommands: Commands {
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(after: .toolbar) {
            Button("Show Debug Log") { openWindow(id: DebugLogView.windowID) }
                .keyboardShortcut("l", modifiers: [.command, .option])
        }
    }
}

struct DebugLogView: View {
    static let windowID = "debug-log"

    @ObservedObject private var log = DenialLog.shared
    @ObservedObject private var recorder = LaunchRecorder.shared
    @AppStorage("debugLog.copiesOnly") private var copiesOnly = true
    @AppStorage("debugLog.group") private var group = true
    @State private var search = ""
    @State private var selection = Set<Row.ID>()

    /// A table row: one denial, or a group of identical ones.
    struct Row: Identifiable {
        let id: String
        let last: Date
        let first: Date
        let process: String
        let pids: Set<Int>
        let operation: String
        let target: String
        let count: Int
        let sample: Denial

        var line: String {
            "\(process)(\(pids.sorted().map(String.init).joined(separator: ","))) deny \(operation) \(target)"
        }
    }

    private func matches(process: String, operation: String, target: String, query: String) -> Bool {
        (!copiesOnly || process.hasPrefix(DenialLog.copyPrefix))
            && (query.isEmpty || process.lowercased().contains(query)
                || operation.lowercased().contains(query) || target.lowercased().contains(query))
    }

    private var rows: [Row] {
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        if group {
            // Running totals since recording started: complete, unlike the
            // capped list of individual denials.
            return log.groups.values
                .filter { matches(process: $0.process, operation: $0.operation, target: $0.target, query: query) }
                .sorted { $0.last > $1.last }
                .map { g in
                    Row(id: g.key, last: g.last, first: g.first, process: g.process, pids: g.pids,
                        operation: g.operation, target: g.target, count: g.count, sample: g.sample)
                }
        }
        return log.denials.reversed()
            .filter { matches(process: $0.process, operation: $0.operation, target: $0.target, query: query) }
            .map { d in
                Row(id: "\(d.id)", last: d.date, first: d.date, process: d.process, pids: [d.pid],
                    operation: d.operation, target: d.target, count: d.count, sample: d)
            }
    }

    var body: some View {
        let rows = self.rows
        VStack(spacing: 0) {
            if recorder.phase != .idle {
                RestartBanner(recorder: recorder)
                Divider()
            }
            Table(rows, selection: $selection) {
                TableColumn(group ? "Last seen" : "Time") { r in
                    Text(r.last, format: .dateTime.hour().minute().second())
                        .monospacedDigit()
                        .help(group ? "First seen \(r.first.formatted(date: .omitted, time: .standard))" : "")
                }
                .width(min: 64, ideal: 72, max: 90)
                TableColumn("Count") { r in Text("\(r.count)").monospacedDigit() }
                    .width(min: 40, ideal: 48, max: 64)
                TableColumn("Process") { r in
                    Text(r.process).help("PID \(r.pids.sorted().map(String.init).joined(separator: ", "))")
                }
                .width(min: 120, ideal: 190)
                TableColumn("Operation") { r in Text(r.operation).font(.system(.body, design: .monospaced)) }
                    .width(min: 100, ideal: 150)
                TableColumn("Target") { r in
                    Text(r.target).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                        .help(r.target)
                }
            }
            .contextMenu(forSelectionType: Row.ID.self) { ids in
                let picked = rows.filter { ids.contains($0.id) }
                Button("Copy Line") { copy(picked.map(\.line)) }
                Button("Copy Target") { copy(picked.map(\.target)) }
                Divider()
                Button("Copy Rule to Allow This") { copy(picked.map(\.sample.allowRule)) }
            }
            .onCopyCommand { [NSItemProvider(object: rows.filter { selection.contains($0.id) }
                .map(\.line).joined(separator: "\n") as NSString)] }
            .overlay {
                if rows.isEmpty {
                    VStack(spacing: 6) {
                        Image(systemName: "checkmark.shield").font(.system(size: 32)).foregroundStyle(.tertiary)
                        Text(log.running ? "No denials yet" : "Not reading the log").foregroundStyle(.secondary)
                        Text(copiesOnly
                             ? "Showing processes of QuicksandSLS copies (named “Sandboxed …”)."
                             : "Showing every sandbox denial on this Mac.")
                            .font(.caption).foregroundStyle(.tertiary)
                        Text("macOS keeps almost none of these reports, so only denials since QuicksandSLS opened are listed. Reproduce the problem with QuicksandSLS open.")
                            .font(.caption).foregroundStyle(.tertiary).multilineTextAlignment(.center)
                            .frame(maxWidth: 420)
                    }
                }
            }

            Divider()
            HStack(spacing: 6) {
                Circle().fill(log.error != nil ? .red : log.paused ? .orange : log.running ? .green : .gray)
                    .frame(width: 7, height: 7)
                Text(log.error ?? (log.paused ? "Paused" : log.running ? "Live" : "Stopped"))
                Text("· \(rows.count) \(group ? "kinds of denial" : "denials")").foregroundStyle(.secondary)
                if let since = log.since {
                    Text("· recording since \(since.formatted(date: .omitted, time: .shortened))")
                        .foregroundStyle(.secondary)
                }
                if !group && log.denials.count >= DenialLog.maxEntries {
                    Text("· latest \(DenialLog.maxEntries) only (grouped view has all)").foregroundStyle(.orange)
                }
                Spacer()
                Text("Allow rules are a starting point; check before loosening a policy.")
                    .foregroundStyle(.tertiary)
            }
            .font(.caption)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
        }
        .searchable(text: $search, placement: .toolbar, prompt: "Process, operation or path")
        .toolbar {
            ToolbarItemGroup {
                Menu {
                    if recorder.copies.isEmpty {
                        Text("No sandboxed copies in /Applications or ~/Applications")
                    }
                    ForEach(recorder.copies, id: \.self) { copy in
                        Button(LaunchRecorder.name(of: copy)) {
                            Task { await recorder.restart(copy) }
                        }
                    }
                    Divider()
                    Button("Refresh List") { recorder.refreshCopies() }
                } label: {
                    Label("Restart & Record", systemImage: "arrow.clockwise.circle")
                }
                .disabled(recorder.busy)
                .help("Quit a sandboxed copy, reset the counts and relaunch it, to see what's denied from the moment it opens")
                Toggle(isOn: $copiesOnly) { Label("QuicksandSLS Copies Only", systemImage: "app.badge.checkmark") }
                    .help("Only processes of apps built by QuicksandSLS")
                Toggle(isOn: $group) { Label("Group Repeats", systemImage: "square.stack.3d.up") }
                    .help("Combine identical denials into one row")
                Button {
                    log.setPaused(!log.paused)
                } label: {
                    Label(log.paused ? "Resume" : "Pause", systemImage: log.paused ? "play.fill" : "pause.fill")
                }
                .help(log.paused ? "Show new denials again" : "Freeze the list. Recording continues, and new denials appear on resume")
                Button { log.clear() } label: { Label("Clear", systemImage: "trash") }
                    .help("Remove all rows and restart the counts")
            }
        }
        .navigationTitle("Sandbox Debug Log")
        .frame(minWidth: 760, minHeight: 360)
        .onAppear { log.start(); recorder.refreshCopies() }
    }

    private func copy(_ lines: [String]) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
    }
}

/// Progress of Restart & Record, shown above the list.
private struct RestartBanner: View {
    @ObservedObject var recorder: LaunchRecorder

    var body: some View {
        HStack(spacing: 8) {
            switch recorder.phase {
            case .idle:
                EmptyView()
            case .quitting(let name):
                ProgressView().controlSize(.small)
                Text("Quitting \(name)…")
                Spacer()
            case .stuck(let name):
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                Text("\(name) didn't quit. Unsaved work in it would be lost if you force it.")
                Spacer()
                Button("Force Quit and Record") {
                    if let t = recorder.target { Task { await recorder.restart(t, force: true) } }
                }
                Button("Cancel") { recorder.dismiss() }
            case .launching(let name):
                ProgressView().controlSize(.small)
                Text("Launching \(name)…")
                Spacer()
            case .recording(let name, let started):
                Image(systemName: "record.circle").foregroundStyle(.red)
                Text("Recording the launch of \(name) since \(started.formatted(date: .omitted, time: .standard)). Counts start from there.")
                Spacer()
                Button("Restart Again") {
                    if let t = recorder.target { Task { await recorder.restart(t) } }
                }
                Button("Done") { recorder.dismiss() }
            case .failed(let message):
                Image(systemName: "xmark.octagon.fill").foregroundStyle(.red)
                Text(message)
                Spacer()
                Button("OK") { recorder.dismiss() }
            }
        }
        .font(.callout)
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(.bar)
    }
}
