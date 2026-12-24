import HallpassCore
import SwiftUI

struct CollectionView: View {
    @Environment(Store.self) private var store
    var collection: PolicyCollection
    var config: Config
    @State private var newRead = ""
    @State private var newPath = ""
    @State private var isRemoving = false

    @State private var tab = Tab.repositories

    enum Tab: String, CaseIterable {
        case repositories = "Repositories"
        case policy = "Policy"
    }

    private var uses: [EntryKey] { store.draft.uses(of: collection.name, in: config) }
    private var isEmpty: Bool { collection.says(sameAs: PolicyCollection(name: collection.name)) }

    var body: some View {
        Form {
            Section {
                Text(summary(collection)).foregroundStyle(isEmpty ? .secondary : .primary)
                Picker("Show", selection: $tab) {
                    ForEach(Tab.allCases, id: \.self) { Text($0.rawValue) }
                }
                .pickerStyle(.segmented).labelsHidden()
            }
            switch tab {
            case .repositories: repositories
            case .policy: policy
            }
        }
        .formStyle(.grouped)
        .onAppear { if isEmpty { tab = .policy } }
        .navigationTitle(collection.name)
        .navigationSubtitle(uses.count == 1 ? "Used by 1 repository entry" : "Used by \(uses.count) repository entries")
        .toolbar {
            Button("Remove Collection", systemImage: "trash") { isRemoving = true }
        }
        .confirmationDialog("Remove \(collection.name)?", isPresented: $isRemoving) {
            Button("Remove", role: .destructive) { store.remove(collection.name) }
        } message: {
            Text("This takes it off \(uses.count) repository entries. Nothing changes until you review and apply it.")
        }
    }

    @ViewBuilder private var policy: some View {
        Section {
            ForEach(config.operations) { o in
                SettingRow(operation: o, setting: binding(o.name))
            }
        } header: {
            Text("What Agents May Do")
        } footer: {
            Text("Not Set leaves an operation to the repository's other settings. When two collections on a repository disagree, Deny wins.")
                .font(.caption).foregroundStyle(.secondary)
        }

        Section {
            ForEach(collection.reads, id: \.self) { r in
                HStack {
                    Text(r.dropFirst(5)).font(.body.monospaced())
                    Spacer()
                    SettingPicker(setting: binding(r), offersUnset: false)
                    removeButton("Remove \(r)") { edit { $0.set(r, to: .unset) } }
                }
            }
            AddRow(prompt: "deployments/#", text: $newRead) { route in
                let route = route.hasPrefix("read:") ? route : "read:" + route
                edit { $0.set(route, to: .allow) }
            }
        } header: {
            Text("API Reads")
        } footer: {
            Text("A route under a repository. # is a number, * is one name, and a final ** is the rest.")
                .font(.caption).foregroundStyle(.secondary)
        }

        Section("Paths Agents Can't Change") {
            ForEach(collection.protectedPaths, id: \.self) { p in
                HStack {
                    Text(p).font(.body.monospaced())
                    Spacer()
                    removeButton("Remove \(p)") { edit { c in c.protectedPaths.removeAll { $0 == p } } }
                }
            }
            AddRow(prompt: "scripts/deploy.sh", text: $newPath) { p in
                edit { c in if !c.protectedPaths.contains(p) { c.protectedPaths.append(p) } }
            }
        }
    }

    @ViewBuilder private var repositories: some View {
        ForEach(config.policies) { policy in
            Section(policy.profile.isEmpty ? "Used By" : "Used By, Profile \(policy.profile)") {
                ForEach(keys(policy.profile), id: \.self) { key in
                    Toggle(isOn: Binding { uses.contains(key) } set: { store.use(collection.name, on: key, $0) }) {
                        Text(key.match)
                        if let repo = config.repo(key) {
                            if !repo.write { Text("Read only, so allowing writes does nothing").font(.caption).foregroundStyle(.secondary) }
                            if !repo.coveredBy.isEmpty {
                                Text("Turning this on gives it an entry of its own, apart from \(repo.coveredBy)").font(.caption).foregroundStyle(.secondary)
                            }
                            if let clash = clash(repo) { Text(clash).font(.caption).foregroundStyle(.orange) }
                        }
                        if let denied = denied(key) { Text(denied).font(.caption).foregroundStyle(.orange) }
                        if !uses.contains(key), let owner = inherited(key) {
                            Text("Gets it from \(owner)").font(.caption).foregroundStyle(.secondary)
                        }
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
        Button(title, systemImage: "minus.circle", action: action).labelStyle(.iconOnly).buttonStyle(.borderless)
    }
}

struct SettingRow: View {
    var operation: HallpassCore.Operation
    @Binding var setting: Setting

    var body: some View {
        LabeledContent {
            SettingPicker(setting: $setting)
        } label: {
            Text(sentence(operation.does))
            Text(operation.name + (operation.default ? ", on by default" : ", off by default")).font(.caption.monospaced())
            if setting == .allow, !operation.harm.isEmpty {
                Text(operation.harm).font(.caption).foregroundStyle(.orange)
            }
        }
        .help(operation.harm)
    }
}

struct SettingPicker: View {
    @Binding var setting: Setting
    var offersUnset = true

    var body: some View {
        Picker("Setting", selection: $setting) {
            if offersUnset { Text("Not Set").tag(Setting.unset) }
            Text("Allow").tag(Setting.allow)
            Text("Deny").tag(Setting.deny)
        }
        .pickerStyle(.segmented).labelsHidden().fixedSize()
    }
}

struct AddRow: View {
    var prompt: String
    @Binding var text: String
    var add: (String) -> Void

    private var value: String { text.trimmingCharacters(in: .whitespaces) }

    var body: some View {
        HStack {
            TextField("Add", text: $text, prompt: Text(prompt)).font(.body.monospaced()).labelsHidden().onSubmit(submit)
            Button("Add", action: submit).disabled(value.isEmpty)
        }
    }

    private func submit() {
        guard !value.isEmpty else { return }
        add(value)
        text = ""
    }
}
