import Foundation
import HallpassCore
import Observation

enum Selection: Hashable {
    case overview
    case entry(EntryKey)
    case collection(String)
}

extension EntryKey {
    /// The entry's whole name, for where nothing else says its profile.
    var words: String { profile.isEmpty ? match : "\(match) in profile \(profile)" }
}

/// What a draft does, and the command that applies exactly that.
struct Review {
    var preview: PlanPreview
    var command: String
}

/// What the window shows: the config as hallpass reports it, and the user's
/// edits to it.
@MainActor @Observable
final class Store {
    private(set) var config: Config?
    private(set) var configError: String?
    private(set) var status: Status?
    private(set) var statusError: String?
    private(set) var isChecking = false
    /// Edits that a change made elsewhere left without a place.
    var lostEdits: [String] = []
    var draft = Draft()
    var selection: Selection? = .overview
    var isNaming = false
    var search = ""
    /// Whether the keyboard should move to the search field, until it has.
    var isFinding = false
    var showsSidebar = true

    private let command: Command
    private var loads = 0
    private var statusLoads = 0
    private static let configPath = "/etc/hallpass/hallpass.toml"

    init() {
        var path = Command.installed
        #if DEBUG
            path = ProcessInfo.processInfo.environment["HALLPASS_APP_BIN"] ?? path
        #endif
        command = Command(path: path)
    }

    var collections: [PolicyCollection] { config.map { draft.collections(in: $0) } ?? [] }

    /// Whether the broker still runs an older config than the file holds.
    var brokerIsBehind: Bool {
        guard let running = status?.config, let config else { return false }
        return running != config.revision
    }

    /// Reloads when the config file changes, and every minute, since temporary
    /// grants end by themselves.
    func watch() async {
        var seen: Date?
        var loaded = Date.distantPast
        while !Task.isCancelled {
            let attributes = try? FileManager.default.attributesOfItem(atPath: Self.configPath)
            let modified = attributes?[.modificationDate] as? Date
            if modified != seen || brokerIsBehind || Date().timeIntervalSince(loaded) > 60 {
                seen = modified
                await reload()
                loaded = Date()
            }
            try? await Task.sleep(for: .seconds(2))
        }
    }

    func reload() async {
        loads += 1
        let load = loads
        do {
            let new = try await command.config()
            guard load == loads else { return } // a later reload has newer settings
            config = new
            configError = nil
            lostEdits += draft.prune(against: new)
            fixSelection()
        } catch {
            guard load == loads else { return }
            configError = error.localizedDescription
        }
        await loadStatus(check: false)
    }

    /// Asks the broker about its credentials, and with check has it confirm
    /// them with GitHub and AWS.
    func loadStatus(check: Bool) async {
        if check { isChecking = true }
        defer { if check { isChecking = false } }
        statusLoads += 1
        let load = statusLoads
        do {
            var new = try await command.status(check: check)
            // A later answer is newer, unless this one has the checks it lacks.
            guard load == statusLoads || (check && new.config == status?.config) else { return }
            // After an edit the credentials may be others.
            if !check, let old = status, old.config == new.config { new.keepChecks(from: old) }
            status = new
            statusError = nil
        } catch {
            guard load == statusLoads else { return }
            statusError = error.localizedDescription
        }
    }

    /// Works out what the draft does now. The review holds the plan that hallpass
    /// looked at, and Terminal gets that one, whatever changes afterward.
    func review() async throws -> Review {
        guard let config else { throw CommandError(message: "There's no config to change.") }
        let plan = try draft.plan(for: config)
        let preview = try await command.preview(plan)
        return Review(preview: preview, command: Command.apply(planAt: try Self.write(plan)))
    }

    /// Writes a plan to a file of its own, since Terminal may still be waiting
    /// to read an earlier one.
    private static func write(_ plan: Data) throws -> String {
        let files = FileManager.default
        let dir = try files.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            .appendingPathComponent("Hallpass/Plans")
        try files.createDirectory(at: dir, withIntermediateDirectories: true)
        for old in try files.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.contentModificationDateKey]) {
            let made = try? old.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
            if let made, made.timeIntervalSinceNow < -86400 { try? files.removeItem(at: old) }
        }
        let url = dir.appendingPathComponent("\(UUID().uuidString).json")
        try plan.write(to: url, options: .atomic)
        return url.path
    }

    /// Has Terminal type the command. A script file for Terminal to open would
    /// be simpler, but an agent could change it before the user's password.
    func runInTerminal(_ command: String) async throws {
        do {
            try await Command.typeInTerminal(command)
        } catch {
            throw CommandError(message: "Hallpass couldn't open Terminal. Copy the command and run it yourself, or allow Hallpass in System Settings › Privacy & Security › Automation.")
        }
    }

    // MARK: Getting around

    /// Whether the overview has a problem to show.
    var needsAttention: Bool {
        guard let s = status, statusError == nil else { return statusError != nil }
        return ([s.token, s.ssh, s.signing].compactMap { $0?.problem ?? $0?.checkError } + (s.aws ?? []).compactMap { $0.problem ?? $0.checkError }).isEmpty == false
    }

    /// Every page, in the sidebar's order.
    private var pages: [Selection] {
        [.overview] + collections.map { .collection($0.name) } + (config?.policies ?? []).flatMap { p in
            p.owners(matching: search).flatMap(\.repos).map { .entry(EntryKey(profile: p.profile, match: $0.match)) }
        }
    }

    func move(by step: Int) {
        let pages = pages
        guard let now = pages.firstIndex(of: selection ?? .overview) else { selection = pages.first; return }
        selection = pages[min(max(now + step, 0), pages.count - 1)]
    }

    func find() {
        showsSidebar = true
        isFinding = true
    }

    func selectFirstFound() {
        guard !search.isEmpty else { return }
        if let first = pages.first(where: { if case .entry = $0 { true } else { false } }) { selection = first }
    }

    // MARK: Edits

    func save(_ collection: PolicyCollection) {
        guard let config else { return }
        draft.save(collection, in: config)
    }

    func create(_ name: String) {
        save(PolicyCollection(name: name))
        selection = .collection(name)
    }

    func remove(_ name: String) {
        guard let config else { return }
        draft.remove(name, in: config)
        fixSelection()
    }

    func use(_ name: String, on key: EntryKey, _ on: Bool) {
        guard let config else { return }
        draft.set(name, on: key, to: on, in: config)
    }

    func isUsing(_ name: String, on key: EntryKey) -> Bool {
        config.map { draft.collections(on: key, in: $0).contains(name) } ?? false
    }

    func discard() {
        draft = Draft()
        fixSelection()
    }

    private func fixSelection() {
        switch selection {
        case .collection(let name) where !collections.contains { $0.name == name }: selection = .overview
        case .entry(let key) where config?.repo(key) == nil: selection = .overview
        default: break
        }
    }
}

extension Status {
    /// A plain status doesn't check credentials, so keep what the last check
    /// found rather than hiding a problem.
    fileprivate mutating func keepChecks(from old: Status) {
        token?.checkError = old.token?.checkError
        ssh?.checkError = old.ssh?.checkError
        aws = aws?.map { a in
            var a = a
            a.checkError = old.aws?.first { $0.name == a.name }?.checkError
            return a
        }
    }
}
