import HallpassCore
import SwiftUI

struct MainView: View {
    @Environment(Store.self) private var store
    @State private var isReviewing = false

    var body: some View {
        @Bindable var store = store
        HStack(spacing: 0) {
            if store.showsSidebar { Sidebar() }
            VStack(spacing: 0) {
                // Room for the window's own buttons.
                if !store.showsSidebar { Color.clear.frame(height: 26) }
                detail.frame(maxWidth: .infinity, maxHeight: .infinity)
                if !store.draft.isEmpty { DraftBar(isReviewing: $isReviewing) }
            }
            .background { Theme.ground.ignoresSafeArea() }
        }
        .ignoresSafeArea(edges: .top)
        .foregroundStyle(Theme.text)
        .sheet(isPresented: $store.isNaming) { NewCollectionSheet() }
        .sheet(isPresented: $isReviewing) { ReviewSheet() }
        .onChange(of: store.draft.isEmpty) { _, empty in
            if empty { isReviewing = false }
        }
    }

    @ViewBuilder private var detail: some View {
        if let config = store.config {
            VStack(spacing: 0) {
                banners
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
            VStack(spacing: 10) {
                Text("Can't read hallpass's settings").font(.ui(21, 620, width: 94))
                Text(error).font(.ui(14)).foregroundStyle(Theme.muted).multilineTextAlignment(.center).textSelection(.enabled)
                Button("Try again") { Task { await store.reload() } }.buttonStyle(FlatButton()).padding(.top, 6)
            }
            .frame(maxWidth: 440)
        } else {
            Text("Reading hallpass's settings…").font(.ui(14)).foregroundStyle(Theme.muted)
        }
    }

    @ViewBuilder private var banners: some View {
        if let error = store.configError { Banner(text: "This may be out of date. \(error)") }
        if store.statusError != nil {
            Banner(text: "The broker isn't answering, so nothing here is in force until it runs.", ink: Theme.failed)
        } else if store.brokerIsBehind {
            Banner(text: "These settings are saved, but the broker still runs the ones before. They apply once it restarts.")
        }
        if !store.lostEdits.isEmpty {
            Banner(text: "The settings changed elsewhere, so this dropped \(store.lostEdits.formatted()).") { store.lostEdits = [] }
        }
    }
}

struct DraftBar: View {
    @Environment(Store.self) private var store
    @Binding var isReviewing: Bool

    var body: some View {
        HStack(spacing: 18) {
            Text(store.draft.count == 1 ? "1 change not applied" : "\(store.draft.count) changes not applied").font(.ui(13.5, 540))
            Spacer()
            Button("Discard") { store.discard() }.buttonStyle(FlatButton(look: .plain, ink: Theme.muted))
            Button("Review…") { isReviewing = true }.buttonStyle(FlatButton(look: .solid)).keyboardShortcut(.defaultAction)
        }
        .padding(.leading, Measure.edge).padding(.trailing, 16).padding(.vertical, 11)
        .background(Theme.side)
        .overlay(alignment: .top) { Theme.rule.frame(height: 1) }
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
        VStack(alignment: .leading, spacing: 14) {
            Text("New collection").font(.ui(17, 650, width: 96)).accessibilityAddTraits(.isHeader)
            Field(label: "Name", prompt: "trusted", text: $name, submit: create)
            Note(name.isEmpty ? "A collection is a policy you can use on many repositories." : problem ?? "Next, choose what it allows and which repositories use it.",
                 ink: name.isEmpty || problem == nil ? Theme.muted : Theme.failed)
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { dismiss() }.buttonStyle(FlatButton()).keyboardShortcut(.cancelAction)
                Button("Create", action: create).buttonStyle(FlatButton(look: .solid)).keyboardShortcut(.defaultAction).disabled(problem != nil)
            }
            .padding(.top, 4)
        }
        .padding(22).frame(width: 400).background(Theme.ground).foregroundStyle(Theme.text)
    }

    private func create() {
        guard problem == nil else { return }
        store.create(name)
        dismiss()
    }
}
