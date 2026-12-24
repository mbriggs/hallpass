import HallpassCore
import SwiftUI

struct RepoView: View {
    @Environment(Store.self) private var store
    var key: EntryKey
    var repo: Repo
    var config: Config
    @State private var filter = Filter.all

    enum Filter: String, CaseIterable {
        case all = "All"
        case allowed = "Allowed"
        case changed = "Not Default"
    }

    private var branches: [BranchLayer] { config.policies.first { $0.profile == key.profile }?.branches ?? [] }
    private var isEdited: Bool { !store.draft.isEmpty }

    var body: some View {
        Form {
            Section {
                if store.collections.isEmpty {
                    HStack {
                        Text("Create a collection to use the same policy on many repositories.").foregroundStyle(.secondary)
                        Spacer()
                        Button("New Collection…") { store.isNaming = true }
                    }
                }
                ForEach(store.collections) { c in
                    Toggle(isOn: Binding { store.isUsing(c.name, on: key) } set: { store.use(c.name, on: key, $0) }) {
                        Text(c.name)
                        Text(summary(c)).font(.caption).foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("Collections")
            } footer: {
                if !repo.allow.isEmpty || !repo.deny.isEmpty {
                    note("This repository also sets \((repo.allow + repo.deny).joined(separator: ", ")) itself, which wins over its collections.")
                } else if !repo.coveredBy.isEmpty {
                    note("\(repo.coveredBy) covers this repository. Adding a collection here gives it an entry of its own.")
                }
            }

            Section {
                ForEach(shown, id: \.name) { d in
                    DecisionRow(decision: d, match: repo.match, operation: config.operations.first { $0.name == d.name })
                }
            } header: {
                HStack {
                    Text("What Agents May Do")
                    Spacer()
                    Picker("Show", selection: $filter) {
                        ForEach(Filter.allCases, id: \.self) { Text($0.rawValue) }
                    }
                    .pickerStyle(.segmented).labelsHidden().fixedSize()
                }
            } footer: {
                if isEdited { note("This doesn't include your changes yet. Review them to see what they do.") }
            }

            if !repo.reads.isEmpty {
                Section {
                    ForEach(Array(repo.reads.enumerated()), id: \.offset) { _, l in
                        LabeledContent(source(l.from, on: repo.match)) {
                            VStack(alignment: .trailing) {
                                ForEach(l.allow ?? [], id: \.self) { Label($0, systemImage: "checkmark") }
                                ForEach(l.deny ?? [], id: \.self) { Label($0, systemImage: "xmark").foregroundStyle(.red) }
                            }
                            .font(.callout.monospaced())
                        }
                    }
                } header: {
                    Text("API Reads")
                } footer: {
                    note("Where two cover the same read, the lower one wins. Within one, a denial wins.")
                }
            }
            Section("Protected From Pushes") {
                LabeledContent("Always", value: config.builtInPaths.joined(separator: ", "))
                ForEach(Array(repo.paths.enumerated()), id: \.offset) { _, l in
                    LabeledContent(source(l.from, on: repo.match), value: (l.paths ?? []).joined(separator: ", "))
                }
                ForEach(branches, id: \.from) { b in
                    LabeledContent("Branches, \(source(b.from, on: repo.match).lowercased())", value: b.patterns.joined(separator: ", "))
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle(repo.match)
        .navigationSubtitle((repo.write ? "Read and write" : "Read only") + (key.profile.isEmpty ? "" : ", profile \(key.profile)"))
    }

    private var shown: [Decision] {
        switch filter {
        case .all: repo.operations
        case .allowed: repo.operations.filter(\.on)
        case .changed: repo.operations.filter { $0.from != "default" }
        }
    }

    private func note(_ s: String) -> some View {
        Text(s).font(.caption).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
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
    case "global": return "Every repository"
    case match: return "Set here"
    default: break
    }
    guard let c = from.wholeMatch(of: /the (.+) collection on (.+)/) else { return from }
    return c.2 == match ? "\(c.1) collection" : "\(c.1) collection on \(c.2)"
}

struct DecisionRow: View {
    var decision: Decision
    var match: String
    var operation: HallpassCore.Operation?

    var body: some View {
        LabeledContent {
            Text(source(decision.from, on: match)).font(.callout)
        } label: {
            Label {
                Text(sentence(operation?.does ?? decision.name))
                Text(decision.name).font(.caption.monospaced())
            } icon: {
                Image(systemName: decision.on ? "checkmark.circle.fill" : "minus.circle")
                    .foregroundStyle(decision.on ? Color.green : .secondary)
                    .accessibilityLabel(decision.on ? "Allowed" : "Not allowed")
            }
        }
        .help(operation?.harm ?? "")
    }
}

func sentence(_ s: String) -> String { s.prefix(1).uppercased() + s.dropFirst() }
