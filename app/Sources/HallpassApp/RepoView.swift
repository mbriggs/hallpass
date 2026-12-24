import HallpassCore
import SwiftUI

struct RepoView: View {
    @Environment(Store.self) private var store
    var key: EntryKey
    var repo: Repo
    var config: Config

    private var branches: [String] { config.policies.first { $0.profile == key.profile }?.branches.flatMap(\.patterns) ?? [] }

    var body: some View {
        Page(title: repo.match) {
            Glyph(repo.match, size: 24.5)
        } under: {
            Text(about)
        } actions: {
        } lead: {
            if !store.draft.isEmpty { Note("Your changes aren't counted here until you apply them.", ink: Theme.care) }
            Part("Changed from the defaults", spacing: 0) {
                if repo.changed.isEmpty { Note("Nothing, so agents get what's below.") }
                ForEach(repo.changed, id: \.name) { d in
                    DecisionRow(decision: d, source: d.from == repo.match ? nil : source(d.from, on: repo.match), operation: operation(d.name))
                }
            }
            if !repo.reads.isEmpty { reads }
        } rest: {
            Part(repo.write ? "Defaults" : "Defaults, with read-only access") {
                HStack(alignment: .top, spacing: 44) {
                    column("Agents may", repo.standard.filter(\.on), "checkmark", Theme.allowed)
                    column("Agents may not", repo.standard.filter { !$0.on }, "minus", Theme.muted)
                }
            }
        } rail: {
            collections
            Part("Protected branches") { Names(all: branches) }
            Part("Protected paths", spacing: 10) {
                ForEach(Array(repo.paths.enumerated()), id: \.offset) { _, layer in
                    VStack(alignment: .leading, spacing: 4) {
                        Note(source(layer.from, on: repo.match))
                        Names(all: layer.paths ?? [])
                    }
                }
                VStack(alignment: .leading, spacing: 4) {
                    if !repo.paths.isEmpty { Note("Always") }
                    Names(all: config.builtInPaths)
                }
            }
        }
    }

    private var about: String {
        var parts = [repo.write ? "Read and write" : "Read only"]
        if !key.profile.isEmpty { parts.append("in profile \(key.profile)") }
        let access = parts.joined(separator: " ")
        if repo.isWildcard { return "\(access). Applies to every \(repo.owner) repository, though one with its own entry can override it." }
        return repo.coveredBy.isEmpty ? access : "\(access). Covered by \(repo.coveredBy)."
    }

    private func operation(_ name: String) -> HallpassCore.Operation? { config.operations.first { $0.name == name } }

    private func column(_ title: String, _ all: [Decision], _ symbol: String, _ ink: Color) -> some View {
        VStack(alignment: .leading, spacing: 11) {
            HStack(spacing: 7) {
                Image(systemName: symbol).font(.system(size: 10, weight: .bold)).foregroundStyle(ink).accessibilityHidden(true)
                Text(title).font(.ui(12, .medium)).foregroundStyle(Theme.muted)
            }
            .padding(.bottom, 1).accessibilityElement(children: .combine).accessibilityAddTraits(.isHeader)
            if all.isEmpty { Text("Nothing").foregroundStyle(Theme.muted) }
            ForEach(all, id: \.name) { d in
                let o = operation(d.name)
                Text(sentence(o?.does ?? d.name)).lineSpacing(2).fixedSize(horizontal: false, vertical: true)
                    .help([d.name, o?.harm ?? ""].filter { !$0.isEmpty }.joined(separator: "\n"))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var reads: some View {
        Part("API reads", spacing: 14) {
            ForEach(Array(repo.reads.enumerated()), id: \.offset) { _, layer in
                VStack(alignment: .leading, spacing: 9) {
                    if repo.reads.count > 1 || layer.from != repo.match { Note(source(layer.from, on: repo.match)) }
                    ForEach(layer.allow ?? [], id: \.self) { Route(name: $0, on: true) }
                    ForEach(layer.deny ?? [], id: \.self) { Route(name: $0, on: false) }
                }
            }
            if repo.reads.count > 1 { Note("Where two cover the same read, the lower one wins. Within one, a denial wins.") }
        }
    }

    private var collections: some View {
        Part("Collections", spacing: 4) {
            if store.collections.isEmpty {
                Note("A collection is one policy that many repositories can use.")
                Button("New collection…") { store.isNaming = true }.buttonStyle(FlatButton(look: .plain))
            }
            ForEach(store.collections) { c in
                Check(isOn: Binding { store.isUsing(c.name, on: key) } set: { store.use(c.name, on: key, $0) }) {
                    Text(c.name).font(.ui())
                    Note(summary(c))
                }
            }
            // Only worth saying where there's something for them to win over.
            if !store.collections.isEmpty {
                if !repo.allow.isEmpty || !repo.deny.isEmpty {
                    Note("What's set here wins over a collection.").padding(.top, 4)
                } else if !repo.coveredBy.isEmpty {
                    Note("Turning one on gives this repository an entry of its own.").padding(.top, 4)
                }
            }
        }
    }
}

/// An API route, and whether agents may read it.
struct Route: View {
    var name: String
    var on: Bool

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            StateMark(on: on)
            Text(name.hasPrefix("read:") ? String(name.dropFirst(5)) : name).font(.code()).textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
    }
}

struct StateMark: View {
    var on: Bool

    var body: some View {
        Image(systemName: on ? "checkmark" : "minus").font(.system(size: 11, weight: .semibold))
            .foregroundStyle(on ? Theme.allowed : Theme.failed).frame(width: 14).accessibilityLabel(on ? "Allowed" : "Not allowed")
    }
}

/// Something that isn't as hallpass has it by default: what it is, what could
/// come of it, and which setting decided.
struct DecisionRow: View {
    var decision: Decision
    /// Nil when it's this repository's own setting, as most are.
    var source: String?
    var operation: HallpassCore.Operation?

    private var title: String {
        let does = operation?.does ?? decision.name
        return decision.on ? sentence(does) : "May not \(does)"
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            StateMark(on: decision.on)
            VStack(alignment: .leading, spacing: 5) {
                HStack(alignment: .firstTextBaseline, spacing: 16) {
                    Text(title).font(.ui(13, .medium)).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                    Text(decision.name).font(.code(11.5)).foregroundStyle(Theme.muted).textSelection(.enabled).fixedSize()
                }
                if decision.on, let harm = operation?.harm, !harm.isEmpty { Note(harm).frame(maxWidth: 560, alignment: .leading) }
                if let source { Text(source).font(.ui(12)).foregroundStyle(Theme.muted) }
            }
        }
        .padding(.vertical, 15)
        .overlay(alignment: .top) { Theme.rule.frame(height: 1) }
        .accessibilityElement(children: .combine)
    }
}

/// Says in a few words what a collection holds.
func summary(_ c: PolicyCollection) -> String {
    var parts: [String] = []
    if !c.allow.isEmpty { parts.append("Allows " + c.allow.joined(separator: ", ")) }
    if !c.deny.isEmpty { parts.append("Denies " + c.deny.joined(separator: ", ")) }
    if !c.protectedPaths.isEmpty { parts.append("Protects " + c.protectedPaths.joined(separator: ", ")) }
    return parts.isEmpty ? "Empty" : parts.joined(separator: ". ")
}

/// Names a layer the way the app does, on the page for match. hallpass sends
/// "default", "global", an entry, "the x collection on" an entry, or a profile.
func source(_ from: String, on match: String) -> String {
    switch from {
    case "default": return "Default"
    case "global": return "Set for every repository"
    case match: return "Set here"
    default: break
    }
    if from.hasPrefix("a temporary grant") { return sentence(String(from.dropFirst(2))) }
    guard let c = from.wholeMatch(of: /the (.+) collection on (.+)/) else { return "From \(from)" }
    return c.2 == match ? "From the \(c.1) collection" : "From the \(c.1) collection on \(c.2)"
}

func sentence(_ s: String) -> String { s.prefix(1).uppercased() + s.dropFirst() }
