import HallpassCore
import SwiftUI

struct CollectionView: View {
    @Environment(Store.self) private var store
    var collection: PolicyCollection
    var config: Config
    @State private var newRead = ""
    @State private var newPath = ""
    @State private var isRemoving = false

    private var uses: [EntryKey] { store.draft.uses(of: collection.name, in: config) }

    var body: some View {
        Page(title: collection.name) {
            Image(systemName: "square.stack").font(.system(size: 25, weight: .medium))
        } under: {
            Text(uses.isEmpty ? "A collection no repository uses yet" : "A collection on \(uses.count) allowlist \(uses.count == 1 ? "entry" : "entries")")
        } actions: {
            Button("Remove…") { isRemoving = true }
        } lead: {
        } rest: {
            operations
            reads
            paths
        } rail: {
            repositories
        }
        .confirmationDialog("Remove \(collection.name)?", isPresented: $isRemoving) {
            Button("Remove", role: .destructive) { store.remove(collection.name) }
        } message: {
            Text((uses.isEmpty ? "No repository uses it." : "This takes it off \(uses.map(\.words).formatted()).") + " Nothing changes until you review and apply it.")
        }
    }

    private var operations: some View {
        Part("What agents may do", spacing: 22) {
            Note("Not set leaves an operation to the repository's other settings. When two collections on a repository disagree, Deny wins.")
            ForEach(Topic.allCases, id: \.self) { topic in
                let all = config.operations.filter { Topic($0.name) == topic }
                if !all.isEmpty {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(topic.rawValue).font(.ui(13, 600)).foregroundStyle(Theme.muted).padding(.bottom, 5).accessibilityAddTraits(.isHeader)
                        ForEach(all) { SettingRow(operation: $0, setting: binding($0.name)) }
                    }
                }
            }
        }
    }

    private var reads: some View {
        Part("API reads", spacing: 6) {
            Note("A route under a repository. # is a number, * is one name, and a final ** is the rest.")
            ForEach(collection.reads, id: \.self) { r in
                HStack(spacing: 10) {
                    Text(r.dropFirst(5)).font(.code(12.5))
                    Spacer()
                    SettingMenu(label: r, setting: binding(r), offersUnset: false)
                    removeButton("Remove \(r)") { edit { $0.set(r, to: .unset) } }
                }
            }
            AddRow(label: "API read", prompt: "deployments/#", text: $newRead) { route in
                let route = route.hasPrefix("read:") ? route : "read:" + route
                edit { $0.set(route, to: .allow) }
            }
        }
    }

    private var paths: some View {
        Part("Protected paths", spacing: 6) {
            Note("Files and folders agents can't change in a push.")
            ForEach(collection.protectedPaths, id: \.self) { p in
                HStack(spacing: 10) {
                    Text(p).font(.code(12.5))
                    Spacer()
                    removeButton("Remove \(p)") { edit { c in c.protectedPaths.removeAll { $0 == p } } }
                }
            }
            AddRow(label: "Path", prompt: "scripts/deploy.sh", text: $newPath) { p in
                edit { c in if !c.protectedPaths.contains(p) { c.protectedPaths.append(p) } }
            }
        }
    }

    private var repositories: some View {
        ForEach(config.policies) { policy in
            Part(policy.profile.isEmpty ? "Repositories" : "Repositories in profile \(policy.profile)", spacing: 0) {
                ForEach(keys(policy.profile), id: \.self) { key in
                    Check(isOn: Binding { uses.contains(key) } set: { store.use(collection.name, on: key, $0) }) {
                        Text(key.match).font(.ui(13.5, uses.contains(key) ? 560 : 420))
                        if let repo = config.repo(key) {
                            if !repo.write { Note("Read only, so allowing writes does nothing") }
                            if !repo.coveredBy.isEmpty { Note("Turning this on gives it an entry of its own, apart from \(repo.coveredBy)") }
                            if let clash = clash(repo) { Note(clash, ink: Theme.care) }
                        }
                        if let denied = denied(key) { Note(denied, ink: Theme.care) }
                        if !uses.contains(key), let owner = inherited(key) { Note("Gets it from \(owner)") }
                    }
                }
            }
        }
    }

    private func keys(_ profile: String) -> [EntryKey] {
        store.draft.entryKeys(in: config).filter { $0.profile == profile }.sorted { $0.match.lowercased() < $1.match.lowercased() }
    }

    /// The `owner/*` entry that brings the collection to a repository.
    private func inherited(_ key: EntryKey) -> String? {
        let owner = key.match.prefix { $0 != "/" } + "/*"
        return uses.first { $0.profile == key.profile && $0 != key && $0.match.lowercased() == owner.lowercased() }?.match
    }

    /// What the collection sets and the repository sets differently itself.
    private func clash(_ r: Repo) -> String? {
        let own = collection.allow.filter(r.deny.contains) + collection.deny.filter(r.allow.contains)
        return own.isEmpty ? nil : "Sets \(own.joined(separator: ", ")) the other way itself, which wins"
    }

    /// What another collection on the entry denies that this one allows.
    private func denied(_ key: EntryKey) -> String? {
        guard uses.contains(key) else { return nil }
        let names = store.draft.collections(on: key, in: config)
        for other in store.collections where other.name != collection.name && names.contains(other.name) {
            // What the entry sets itself comes after its collections.
            let own = config.repo(key).map { $0.allow + $0.deny } ?? []
            let both = collection.allow.filter { other.deny.contains($0) && !own.contains($0) }
            if !both.isEmpty { return "\(other.name) denies \(both.joined(separator: ", ")), which wins" }
        }
        return nil
    }

    private func edit(_ change: (inout PolicyCollection) -> Void) {
        var c = collection
        change(&c)
        store.save(c)
    }

    private func binding(_ grant: String) -> Binding<Setting> {
        Binding { collection.setting(grant) } set: { s in edit { $0.set(grant, to: s) } }
    }

    private func removeButton(_ title: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: "xmark").font(.system(size: 10, weight: .semibold)).foregroundStyle(Theme.muted).frame(width: 24, height: 24).contentShape(.rect)
        }
        .buttonStyle(.plain).help(title).accessibilityLabel(title)
    }
}

struct SettingRow: View {
    var operation: HallpassCore.Operation
    @Binding var setting: Setting

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 16) {
            VStack(alignment: .leading, spacing: 2) {
                Text(sentence(operation.does)).font(.ui(13.5, setting == .unset ? 420 : 560)).fixedSize(horizontal: false, vertical: true)
                if setting == .allow, !operation.harm.isEmpty { Note(operation.harm) }
            }
            Spacer(minLength: 0)
            if setting == .unset { Text(operation.default ? "On by default" : "Off by default").font(.ui(12.5)).foregroundStyle(Theme.muted).fixedSize() }
            // A menu sits a point below the baseline it reports.
            SettingMenu(label: operation.does, setting: $setting).offset(y: -1)
        }
        .padding(.vertical, 5)
        .overlay(alignment: .top) { Theme.rule.frame(height: 1) }
        .help([operation.name, operation.harm].filter { !$0.isEmpty }.joined(separator: "\n"))
    }
}

struct SettingMenu: View {
    var label: String
    @Binding var setting: Setting
    var offersUnset = true

    var body: some View {
        QuietMenu(label: label, all: offersUnset ? [.unset, .allow, .deny] : [.allow, .deny], value: $setting,
                  ink: setting == .allow ? Theme.allowed : setting == .deny ? Theme.failed : Theme.muted) {
            switch $0 {
            case .unset: "Not set"
            case .allow: "Allow"
            case .deny: "Deny"
            }
        }
        .frame(width: 74, alignment: .trailing)
    }
}

struct AddRow: View {
    var label: String
    var prompt: String
    @Binding var text: String
    var add: (String) -> Void

    private var value: String { text.trimmingCharacters(in: .whitespaces) }

    var body: some View {
        HStack(spacing: 8) {
            Field(label: label, prompt: prompt, text: $text, isCode: true, submit: submit).frame(maxWidth: 340)
            Button("Add", action: submit).buttonStyle(FlatButton()).disabled(value.isEmpty)
        }
        .padding(.top, 4)
    }

    private func submit() {
        guard !value.isEmpty else { return }
        add(value)
        text = ""
    }
}
