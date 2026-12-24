import Foundation

/// Edits the user has made and not applied. It holds each thing they changed,
/// not the result, so a change that another command makes meanwhile survives.
public struct Draft: Equatable, Sendable {
    /// What changes in one collection.
    struct Edit: Equatable, Sendable {
        var isNew: Bool
        var settings: [String: Setting] = [:]
        /// Paths to protect, or to stop protecting.
        var paths: [String: Bool] = [:]

        func applied(to c: PolicyCollection) -> PolicyCollection {
            var c = c
            for (grant, setting) in settings.sorted(by: { $0.key < $1.key }) { c.set(grant, to: setting) }
            for (path, on) in paths.sorted(by: { $0.key < $1.key }) {
                if !on { c.protectedPaths.removeAll { $0 == path } }
                if on, !c.protectedPaths.contains(path) { c.protectedPaths.append(path) }
            }
            return c
        }

        init(from old: PolicyCollection?, to new: PolicyCollection) {
            isNew = old == nil
            let old = old ?? PolicyCollection(name: new.name)
            for grant in Set(old.allow + old.deny + new.allow + new.deny) where old.setting(grant) != new.setting(grant) {
                settings[grant] = new.setting(grant)
            }
            for path in Set(old.protectedPaths).symmetricDifference(new.protectedPaths) {
                paths[path] = new.protectedPaths.contains(path)
            }
        }
    }

    private(set) var edited: [String: Edit] = [:]
    private(set) var removed: Set<String> = []
    /// Collections to put on an entry, or take off it.
    private(set) var entries: [EntryKey: [String: Bool]] = [:]

    public init() {}

    public var isEmpty: Bool { edited.isEmpty && removed.isEmpty && entries.isEmpty }
    public var count: Int { edited.count + removed.count + entries.count }
    public func changes(_ key: EntryKey) -> Bool { entries[key] != nil }

    /// The collections as the draft would leave them.
    public func collections(in config: Config) -> [PolicyCollection] {
        let kept = config.collections.filter { !removed.contains($0.name) }.map { edited[$0.name]?.applied(to: $0) ?? $0 }
        let known = Set(config.collections.map(\.name))
        let new = edited.filter { !known.contains($0.key) }.sorted { $0.key < $1.key }
        return kept + new.map { $0.value.applied(to: PolicyCollection(name: $0.key)) }
    }

    public func collections(on key: EntryKey, in config: Config) -> [String] {
        let toggles = entries[key] ?? [:]
        let now = config.repo(key)?.collections ?? []
        return now.filter { toggles[$0] != false } + toggles.filter { $0.value && !now.contains($0.key) }.map(\.key).sorted()
    }

    /// The entries in the config, then any repo the draft gives an entry that
    /// the config no longer lists by itself.
    public func entryKeys(in config: Config) -> [EntryKey] {
        let listed = config.entryKeys
        return listed + entries.keys.filter { !listed.contains($0) }.sorted { $0.match < $1.match }
    }

    /// The entries that would use a collection.
    public func uses(of name: String, in config: Config) -> [EntryKey] {
        entryKeys(in: config).filter { collections(on: $0, in: config).contains(name) }
    }

    public mutating func save(_ collection: PolicyCollection, in config: Config) {
        removed.remove(collection.name)
        edited[collection.name] = Edit(from: config.collections.first { $0.name == collection.name }, to: collection)
        prune(against: config)
    }

    /// Takes a collection off everything that uses it, and removes it.
    public mutating func remove(_ name: String, in config: Config) {
        for key in uses(of: name, in: config) { set(name, on: key, to: false, in: config) }
        edited[name] = nil
        if config.collections.contains(where: { $0.name == name }) { removed.insert(name) }
        prune(against: config)
    }

    public mutating func set(_ name: String, on key: EntryKey, to on: Bool, in config: Config) {
        entries[key, default: [:]][name] = on
        prune(against: config)
    }

    /// Drops what the config already has, which is how a draft empties once it's
    /// applied, and what no longer makes sense. It returns what it had to give
    /// up, to tell the user.
    @discardableResult
    public mutating func prune(against config: Config) -> [String] {
        var lost: [String] = []
        let current = Dictionary(config.collections.map { ($0.name, $0) }) { a, _ in a }
        for (name, edit) in edited {
            guard let c = current[name] else {
                if !edit.isNew {
                    edited[name] = nil
                    lost.append("your edits to \(name), which was removed")
                }
                continue
            }
            let left = Edit(from: c, to: edit.applied(to: c))
            edited[name] = left.settings.isEmpty && left.paths.isEmpty ? nil : left
        }
        removed.formIntersection(current.keys)
        // Another command may have put one on more entries, which would keep
        // it from being removed.
        for name in removed {
            for key in config.entryKeys where config.repo(key)?.collections.contains(name) == true {
                entries[key, default: [:]][name] = false
            }
        }

        for (key, toggles) in entries {
            guard config.covers(key) else {
                entries[key] = nil
                lost.append("your changes to \(key.match), which isn't in the allowlist now")
                continue
            }
            let now = config.repo(key)?.collections ?? []
            for (name, on) in toggles where on && current[name] == nil && edited[name] == nil {
                lost.append("\(name) on \(key.match), since \(name) was removed")
            }
            let left = toggles.filter { name, on in
                on != now.contains(name) && (current[name] != nil || edited[name] != nil)
            }
            entries[key] = left.isEmpty ? nil : left
        }
        return lost.sorted()
    }

    /// The plan `hallpass apply` takes, made against config.
    public func plan(for config: Config) throws -> Data {
        let plan = Plan(
            version: 1, base: config.revision,
            collections: collections(in: config).filter { edited[$0.name] != nil }.map {
                var c = $0
                c.usedBy = nil // the plan format doesn't have it
                return c
            },
            remove: removed.sorted(),
            entries: entries.keys.sorted { ($0.profile, $0.match) < ($1.profile, $1.match) }.map {
                PlanEntry(profile: $0.profile, match: $0.match, collections: collections(on: $0, in: config))
            })
        let e = JSONEncoder()
        e.keyEncodingStrategy = .convertToSnakeCase
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try e.encode(plan)
    }
}

struct Plan: Encodable {
    var version: Int
    var base: String
    var collections: [PolicyCollection]
    var remove: [String]
    var entries: [PlanEntry]
}

struct PlanEntry: Encodable {
    var profile: String
    var match: String
    var collections: [String]
}

extension Config {
    public func repo(_ key: EntryKey) -> Repo? {
        policies.first { $0.profile == key.profile }?.repos.first { $0.match == key.match }
    }

    public var entryKeys: [EntryKey] {
        policies.flatMap { p in p.repos.map { EntryKey(profile: p.profile, match: $0.match) } }
    }

    /// Whether an entry covers key, itself or as `owner/*`.
    func covers(_ key: EntryKey) -> Bool {
        let owner = key.match.prefix { $0 != "/" }.lowercased() + "/*"
        return repo(key) != nil || entryKeys.contains { $0.profile == key.profile && $0.match.lowercased() == owner }
    }
}

public enum CollectionName {
    /// Why hallpass would refuse a new collection's name, or nil.
    public static func problem(_ name: String, existing: [String]) -> String? {
        if name.wholeMatch(of: /[a-z0-9][a-z0-9\-]{0,31}/) == nil {
            return "Use up to 32 lowercase letters, digits, and dashes."
        }
        if name == "default" || name == "global" { return "hallpass uses that name for its own settings." }
        return existing.contains(name) ? "There's already a collection with that name." : nil
    }
}
