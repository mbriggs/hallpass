import Foundation

/// What `hallpass config` prints. The command works out every effect, so
/// nothing here decides policy.
public struct Config: Codable, Equatable, Sendable {
    public var version: Int
    public var revision: String
    public var operations: [Operation]
    public var protectedBranches: [String]
    public var builtInPaths: [String]
    public var collections: [PolicyCollection]
    public var policies: [Policy]
    public var grants: [Grant]

    /// The format this app reads.
    public static let supported = 1
}

public struct Operation: Codable, Equatable, Identifiable, Sendable {
    public var name: String
    public var `default`: Bool
    public var does: String
    public var harm: String
    public var id: String { name }
}

public struct PolicyCollection: Codable, Equatable, Identifiable, Sendable {
    public var name: String
    public var allow: [String]
    public var deny: [String]
    public var protectedPaths: [String]
    public var usedBy: [EntryKey]?
    public var id: String { name }

    public init(name: String, allow: [String] = [], deny: [String] = [], protectedPaths: [String] = []) {
        self.name = name
        self.allow = allow
        self.deny = deny
        self.protectedPaths = protectedPaths
    }

    /// Whether both say the same thing, whatever uses them.
    public func says(sameAs other: PolicyCollection) -> Bool {
        name == other.name && allow == other.allow && deny == other.deny && protectedPaths == other.protectedPaths
    }

    public func setting(_ grant: String) -> Setting {
        if deny.contains(grant) { return .deny }
        return allow.contains(grant) ? .allow : .unset
    }

    public mutating func set(_ grant: String, to setting: Setting) {
        guard setting != self.setting(grant) else { return }
        allow.removeAll { $0 == grant }
        deny.removeAll { $0 == grant }
        switch setting {
        case .allow: allow.append(grant)
        case .deny: deny.append(grant)
        case .unset: break
        }
    }

    /// The API reads it names, like `read:deployments/#`.
    public var reads: [String] { (allow + deny).filter { $0.hasPrefix("read:") } }
}

public enum Setting: String, CaseIterable, Sendable {
    case unset, allow, deny
}

/// One allowlist entry: a repo, or `owner/*`, in one policy.
public struct EntryKey: Codable, Hashable, Sendable {
    public var profile: String
    public var match: String

    public init(profile: String, match: String) {
        self.profile = profile
        self.match = match
    }
}

/// The top level's policy, whose profile is "", or one profile's.
public struct Policy: Codable, Equatable, Identifiable, Sendable {
    public var profile: String
    public var uids: [Int]
    public var signing: Bool
    public var aws: [String]
    public var allow: [String]
    public var deny: [String]
    public var protectedPaths: [String]
    public var branches: [BranchLayer]
    public var repos: [Repo]
    public var id: String { profile }
}

/// One allowlist entry, or a repo that only `owner/*` covers and where a
/// temporary grant or the top level makes something differ.
public struct Repo: Codable, Equatable, Sendable {
    public var match: String
    /// The `owner/*` entry, for a repo with no entry of its own.
    public var coveredBy: String
    public var write: Bool
    public var collections: [String]
    public var allow: [String]
    public var deny: [String]
    public var protectedPaths: [String]
    public var operations: [Decision]
    public var reads: [ReadLayer]
    public var paths: [PathLayer]

    public var isWildcard: Bool { match.hasSuffix("/*") }
}

public struct Decision: Codable, Equatable, Sendable {
    public var name: String
    public var on: Bool
    public var from: String
}

public struct ReadLayer: Codable, Equatable, Sendable {
    public var from: String
    public var allow: [String]?
    public var deny: [String]?
}

public struct BranchLayer: Codable, Equatable, Sendable {
    public var from: String
    public var patterns: [String]
}

public struct PathLayer: Codable, Equatable, Sendable {
    public var from: String
    public var paths: [String]?
}

public struct Grant: Codable, Hashable, Sendable {
    public var profile: String
    public var repo: String
    public var allow: [String]
    public var expires: String
}

/// What `hallpass status --json` prints, as far as the app shows it.
public struct Status: Codable, Equatable, Sendable {
    public var token: Credential?
    public var ssh: Credential?
    public var signing: Credential?
    public var aws: [AWSProfile]?
    public var version: String?
    /// The revision of the config the broker runs.
    public var config: String?
}

public struct Credential: Codable, Equatable, Sendable {
    public var login: String?
    public var source: String?
    public var expires: String?
    public var problem: String?
    public var checkError: String?
}

public struct AWSProfile: Codable, Equatable, Sendable {
    public var name: String
    public var roleArn: String
    public var problem: String?
    public var checkError: String?
}

/// What `hallpass apply --dry-run --json` prints.
public struct PlanPreview: Codable, Equatable, Sendable {
    /// What the plan writes, line for line as Terminal shows it.
    public var edits: [String]
    public var changes: [Change]
}

extension Change {
    /// Whether a line of readsAdded lets agents read more.
    public static func opens(added read: String) -> Bool { read.hasPrefix("allow ") }
    /// Whether a line of readsRemoved lets agents read more.
    public static func opens(removed read: String) -> Bool { read.hasPrefix("deny ") }
}

public struct Change: Codable, Hashable, Sendable {
    public var profile: String
    public var match: String
    /// Set where a temporary grant makes now and later differ.
    public var when: String
    public var gains: [String]
    public var loses: [String]
    public var readsAdded: [String]
    public var readsRemoved: [String]
    public var protects: [String]
    public var unprotects: [String]
}

extension JSONDecoder {
    public static var hallpass: JSONDecoder {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return d
    }
}
