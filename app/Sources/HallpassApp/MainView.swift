import HallpassCore
import SwiftUI

struct MainView: View {
    @Environment(Store.self) private var store
    @State private var isReviewing = false

    var body: some View {
        @Bindable var store = store
        NavigationSplitView {
            Sidebar()
                .navigationSplitViewColumnWidth(min: 220, ideal: 260)
        } detail: {
            detail
                .safeAreaInset(edge: .bottom, spacing: 0) {
                    if !store.draft.isEmpty { DraftBar(isReviewing: $isReviewing) }
                }
        }
        .sheet(isPresented: $store.isNaming) { NewCollectionSheet() }
        .sheet(isPresented: $isReviewing) { ReviewSheet() }
        .onChange(of: store.draft.isEmpty) { _, empty in
            if empty { isReviewing = false }
        }
    }

    @ViewBuilder private var detail: some View {
        if let config = store.config {
            VStack(spacing: 0) {
                if let error = store.configError {
                    Banner(text: "This may be out of date. \(error)")
                }
                if store.statusError != nil {
                    Banner(text: "The broker isn't answering, so nothing here is in force until it runs.")
                } else if store.brokerIsBehind {
                    Banner(text: "These settings are saved, but the broker still runs the ones before. They apply once it restarts.")
                }
                if !store.lostEdits.isEmpty {
                    Banner(text: "The settings changed elsewhere, so this dropped \(store.lostEdits.formatted()).") {
                        store.lostEdits = []
                    }
                }
                switch store.selection {
                case .entry(let key):
                    if let repo = config.repo(key) { RepoView(key: key, repo: repo, config: config).id(key) }
                case .collection(let name):
                    if let c = store.collections.first(where: { $0.name == name }) {
                        CollectionView(collection: c, config: config).id(name)
                    }
                case .overview, nil: OverviewView(config: config)
                }
            }
        } else if let error = store.configError {
            ContentUnavailableView {
                Label("Can't read hallpass's settings", systemImage: "exclamationmark.triangle")
            } description: {
                Text(error)
            } actions: {
                Button("Try Again") { Task { await store.reload() } }
            }
        } else {
            ProgressView()
        }
    }
}

struct Banner: View {
    var text: String
    var dismiss: (() -> Void)?

    var body: some View {
        HStack {
            Label(text, systemImage: "exclamationmark.triangle")
            Spacer()
            if let dismiss { Button("OK", action: dismiss) }
        }
        .padding(10)
        .background(.yellow.opacity(0.15))
    }
}

struct Sidebar: View {
    @Environment(Store.self) private var store
    @State private var search = ""

    var body: some View {
        @Bindable var store = store
        List(selection: $store.selection) {
            Label("Overview", systemImage: "checkmark.shield").tag(Selection.overview)
            Section("Collections") {
                ForEach(store.collections) { c in
                    Label(c.name, systemImage: "square.stack.3d.up")
                        .badge(store.config.map { store.draft.uses(of: c.name, in: $0).count } ?? 0)
                        .tag(Selection.collection(c.name))
                }
                Button { store.isNaming = true } label: { Label("New Collection…", systemImage: "plus") }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                    .disabled(store.config == nil)
            }
            ForEach(store.config?.policies ?? []) { policy in
                Section(policy.profile.isEmpty ? "Repositories" : "Profile: \(policy.profile)") {
                    ForEach(shown(policy), id: \.match) { repo in
                        RepoRow(repo: repo)
                            .tag(Selection.entry(EntryKey(profile: policy.profile, match: repo.match)))
                    }
                }
            }
        }
        .searchable(text: $search, placement: .sidebar, prompt: "Find a repository")
    }

    private func shown(_ policy: Policy) -> [Repo] {
        policy.repos
            .filter { search.isEmpty || $0.match.localizedCaseInsensitiveContains(search) }
            .sorted { $0.match.localizedCaseInsensitiveCompare($1.match) == .orderedAscending }
    }
}

struct RepoRow: View {
    var repo: Repo

    var body: some View {
        Label {
            HStack {
                Text(repo.match).lineLimit(1).truncationMode(.middle)
                Spacer()
                if !repo.write { Text("Read only").font(.caption).foregroundStyle(.secondary) }
            }
        } icon: {
            Image(systemName: repo.isWildcard ? "folder" : "book.closed")
        }
        .help(repo.isWildcard ? "Every \(repo.match.dropLast(2)) repository without settings of its own" : repo.match)
    }
}

struct NewCollectionSheet: View {
    @Environment(Store.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""

    private var problem: String? {
        CollectionName.problem(name, existing: store.collections.map(\.name) + (store.config?.collections.map(\.name) ?? []))
    }

    var body: some View {
        Form {
            Section {
                TextField("Name", text: $name, prompt: Text("trusted"))
                    .onSubmit(create)
            } header: {
                Text("New Collection")
            } footer: {
                Text(name.isEmpty ? "A collection is a policy you can use on many repositories." : problem ?? " ")
                    .foregroundStyle(name.isEmpty || problem == nil ? Color.secondary : .red)
            }
        }
        .formStyle(.grouped)
        .frame(width: 380)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            ToolbarItem(placement: .confirmationAction) { Button("Create", action: create).disabled(problem != nil) }
        }
    }

    private func create() {
        guard problem == nil else { return }
        store.create(name)
        dismiss()
    }
}
