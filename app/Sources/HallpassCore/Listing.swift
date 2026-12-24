import Foundation

/// The repositories of one owner, as the app lists them.
public struct OwnerGroup: Equatable, Identifiable, Sendable {
    /// Empty for the group that gathers owners with a single entry.
    public var owner: String
    public var repos: [Repo]
    public var id: String { owner.lowercased() }
}

extension Policy {
    /// The entries by owner. GitHub ignores case in a name, so this does too.
    /// Owners with one entry share the last group, or each would need a heading.
    public func owners(matching search: String = "") -> [OwnerGroup] {
        let byOwner = Dictionary(grouping: repos) { $0.owner.lowercased() }
        var groups: [OwnerGroup] = [], single: [Repo] = []
        for (_, repos) in byOwner {
            if repos.count == 1 { single += repos; continue }
            // A repository's own name is likelier to have GitHub's case.
            groups.append(OwnerGroup(owner: (repos.first { !$0.isWildcard } ?? repos[0]).owner, repos: repos))
        }
        groups.sort { $0.id < $1.id }
        if !single.isEmpty { groups.append(OwnerGroup(owner: "", repos: single)) }
        return groups.compactMap { g in
            let kept = g.repos.filter { search.isEmpty || $0.match.localizedCaseInsensitiveContains(search) }.sorted {
                // What covers the rest of an owner reads best after the rest.
                $0.isWildcard == $1.isWildcard || g.owner.isEmpty ? $0.match.lowercased() < $1.match.lowercased() : $1.isWildcard
            }
            return kept.isEmpty ? nil : OwnerGroup(owner: g.owner, repos: kept)
        }
    }
}

extension Repo {
    public var owner: String { String(match.prefix { $0 != "/" }) }
    public var name: String { String(match.dropFirst(owner.count + 1)) }

    /// What a setting decided, rather than hallpass's defaults. Read-only access
    /// turns off every write, which would hide the settings among them.
    public var changed: [Decision] { operations.filter { !$0.isStandard } }

    /// The rest, which is the same wherever nothing is set.
    public var standard: [Decision] { operations.filter(\.isStandard) }

    /// How many API reads something sets.
    public var readCount: Int { reads.reduce(0) { $0 + ($1.allow ?? []).count + ($1.deny ?? []).count } }
}

extension Decision {
    fileprivate var isStandard: Bool { from == "default" || from == "read-only access" }
}

/// What an operation is about, for a list too long to read as one.
public enum Topic: String, CaseIterable, Sendable {
    case pulls = "Pull requests", branches = "Branches", issues = "Issues and comments", workflows = "Workflows and checks", other = "Other"

    /// An operation this app doesn't know goes under Other, never missing.
    public init(_ operation: String) {
        switch operation.prefix(while: { $0 != "." }) {
        case "pr", "review": self = .pulls
        case "push": self = .branches
        case "issue", "comment", "label", "labels", "milestones", "assign": self = .issues
        case "workflow", "status": self = .workflows
        default: self = .other
        }
    }
}
