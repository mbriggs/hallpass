import HallpassCore
import SwiftUI

struct Sidebar: View {
    @Environment(Store.self) private var store
    @FocusState private var isSearching: Bool

    var body: some View {
        @Bindable var store = store
        VStack(spacing: 0) {
            // The window's own buttons sit here.
            Color.clear.frame(height: 40)
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass").font(.system(size: 11)).foregroundStyle(Theme.muted).accessibilityHidden(true)
                TextField("Find a repository", text: $store.search, prompt: Text(verbatim: ""))
                    .textFieldStyle(.plain).font(.ui(13)).focused($isSearching)
                    .placeholder("Find a repository", isShown: store.search.isEmpty, font: .ui(13))
                    .onSubmit { store.selectFirstFound() }
                    .onKeyPress(.escape) { store.search = ""; isSearching = false; return .handled }
            }
            .padding(.horizontal, 10).frame(height: 30).background(Theme.text.opacity(0.06), in: .rect(cornerRadius: 6)).padding(.horizontal, 12)
            ScrollViewReader { scroll in
                ScrollView {
                    VStack(alignment: .leading, spacing: 1) {
                        SidebarRow(page: .overview, title: "Overview") {
                            Image(systemName: "checkmark.shield").font(.system(size: 13)).foregroundStyle(Theme.muted)
                        } trailing: {
                            if store.needsAttention { Rectangle().fill(Theme.failed).frame(width: 7, height: 7).accessibilityLabel("Needs attention") }
                        }
                        .padding(.top, 14)
                        collections
                        ForEach(store.config?.policies ?? []) { entries($0) }
                    }
                    .padding(.horizontal, 8).padding(.bottom, 16)
                }
                .scrollBounceBehavior(.basedOnSize)
                .onChange(of: store.selection) { _, page in if let page { scroll.scrollTo(page) } }
            }
        }
        .frame(width: Measure.sidebar).foregroundStyle(Theme.text)
        .background { Theme.side.ignoresSafeArea() }
        .overlay(alignment: .trailing) { Theme.rule.frame(width: 1).ignoresSafeArea() }
        .onChange(of: store.isFinding, initial: true) { _, finding in
            guard finding else { return }
            store.isFinding = false
            // A field that's only now appearing can't take the keyboard yet.
            Task { isSearching = true }
        }
    }

    @ViewBuilder private var collections: some View {
        heading("Collections") {
            Button { store.isNaming = true } label: {
                Image(systemName: "plus").font(.system(size: 11, weight: .semibold)).foregroundStyle(Theme.muted).frame(width: 24, height: 18).contentShape(.rect)
            }
            .buttonStyle(.plain).disabled(store.config == nil).help("New collection (⌘N)").accessibilityLabel("New collection")
        }
        if store.config != nil, store.collections.isEmpty { Text("None yet").font(.ui(13)).foregroundStyle(Theme.muted).padding(.horizontal, 10).padding(.vertical, 5) }
        ForEach(store.collections) { c in
            SidebarRow(page: .collection(c.name), title: c.name) {
                Image(systemName: "square.stack").font(.system(size: 12)).foregroundStyle(Theme.muted)
            } trailing: {
                let uses = store.config.map { store.draft.uses(of: c.name, in: $0).count } ?? 0
                Text("\(uses)").accessibilityLabel("used by \(uses)")
            }
        }
    }

    @ViewBuilder private func entries(_ policy: Policy) -> some View {
        let groups = policy.owners(matching: store.search)
        ForEach(groups) { group in
            let owner = group.owner.isEmpty ? (policy.owners().count == 1 ? "Repositories" : "Other owners") : group.owner
            heading(policy.profile.isEmpty ? owner : "\(owner), profile \(policy.profile)") {}
            ForEach(group.repos, id: \.match) { repo in
                SidebarRow(page: .entry(EntryKey(profile: policy.profile, match: repo.match)), title: title(repo, in: group), spoken: EntryKey(profile: policy.profile, match: repo.match).words) {
                    Glyph(repo.match, size: 14)
                } trailing: {
                    if !repo.write { Text("Read only") }
                }
                .help(repo.isWildcard ? "Every \(repo.owner) repository, though one with its own entry can override it" : repo.match)
            }
        }
        if groups.isEmpty, !store.search.isEmpty, policy.profile.isEmpty { Text("No repositories match.").font(.ui(13)).foregroundStyle(Theme.muted).padding(10) }
    }

    private func title(_ repo: Repo, in group: OwnerGroup) -> String {
        group.owner.isEmpty || repo.isWildcard ? repo.match : repo.name
    }

    private func heading(_ title: String, @ViewBuilder corner: () -> some View) -> some View {
        HStack(spacing: 0) {
            Text(title).font(.ui(12, 600)).foregroundStyle(Theme.muted).accessibilityAddTraits(.isHeader)
            Spacer(minLength: 0)
            corner()
        }
        .padding(.leading, 10).padding(.trailing, 4).padding(.top, 20).padding(.bottom, 4)
    }
}

private struct SidebarRow<Mark: View, Trailing: View>: View {
    @Environment(Store.self) private var store
    var page: Selection
    var title: String
    /// The whole name, for a title that leaves out what's in the heading.
    var spoken: String?
    @ViewBuilder var mark: Mark
    @ViewBuilder var trailing: Trailing
    @State private var pointed = false

    var body: some View {
        let isOn = store.selection == page
        Button { store.selection = page } label: {
            HStack(spacing: 9) {
                mark.frame(width: 16, height: 16)
                Text(title).font(.ui(13.5, isOn ? 600 : 440)).lineLimit(1).truncationMode(.middle).accessibilityLabel(spoken ?? title)
                Spacer(minLength: 4)
                trailing.font(.ui(12)).foregroundStyle(Theme.muted)
            }
            .padding(.horizontal, 10).frame(height: 28)
            .background(Theme.text.opacity(isOn ? 0.09 : pointed ? 0.04 : 0), in: .rect(cornerRadius: 6)).contentShape(.rect)
        }
        .buttonStyle(.plain).id(page).onHover { pointed = $0 }.accessibilityAddTraits(isOn ? .isSelected : [])
    }
}
