import AppKit
import HallpassCore
import SwiftUI

struct DraftBar: View {
    @Environment(Store.self) private var store
    @Binding var isReviewing: Bool

    var body: some View {
        HStack {
            Text(store.draft.count == 1 ? "1 change not applied" : "\(store.draft.count) changes not applied")
            Spacer()
            Button("Discard") { store.discard() }
            Button("Review…") { isReviewing = true }.keyboardShortcut(.defaultAction)
        }
        .padding(12)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
    }
}

/// Shows what the draft does in each repository, as hallpass works it out, and
/// hands it to Terminal.
struct ReviewSheet: View {
    @Environment(Store.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var review: Review?
    @State private var problem: String?
    @State private var handoffProblem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Review Changes").font(.title2.bold()).padding([.horizontal, .top], 20).padding(.bottom, 10)
            content.frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider().padding(.bottom, 12)
            if let command = review?.command {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Terminal asks for your password, then hallpass lists these changes itself. Check that its list matches this one before you answer y.")
                    HStack {
                        Text(command).font(.caption.monospaced()).textSelection(.enabled).lineLimit(2)
                        Button("Copy", systemImage: "doc.on.doc") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(command, forType: .string)
                        }
                        .labelStyle(.iconOnly).buttonStyle(.borderless)
                    }
                }
                .padding(.horizontal, 20)
            }
            if let handoffProblem {
                Text(handoffProblem).foregroundStyle(.red).padding([.horizontal, .top], 20)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Continue in Terminal") { Task { await apply() } }
                    .keyboardShortcut(.defaultAction)
                    .disabled(review == nil)
            }
            .padding(20)
        }
        .frame(width: 600, height: 520)
        // The whole config, since a grant that ends changes effects and not the file.
        .task(id: store.config) { await load() }
    }

    @ViewBuilder private var content: some View {
        if let problem {
            ContentUnavailableView("Can't apply this", systemImage: "exclamationmark.triangle", description: Text(problem))
        } else if let preview = review?.preview {
            List {
                Section("Edits") {
                    Text(preview.edits.joined(separator: "\n")).font(.callout.monospaced()).textSelection(.enabled)
                }
                Section("What Agents May Do") {
                    if preview.changes.isEmpty { Text("Stays the same in every repository.").foregroundStyle(.secondary) }
                    ForEach(preview.changes, id: \.self) { ChangeRow(change: $0, operations: store.config?.operations ?? []) }
                }
            }
        } else {
            ProgressView()
        }
    }

    private func load() async {
        review = nil
        problem = nil
        do {
            let new = try await store.review()
            if !Task.isCancelled { review = new }
        } catch {
            if !Task.isCancelled { problem = error.localizedDescription }
        }
    }

    private func apply() async {
        guard let review else { return }
        do {
            try await store.runInTerminal(review.command)
            handoffProblem = nil
        } catch {
            handoffProblem = error.localizedDescription
        }
    }
}

struct ChangeRow: View {
    var change: Change
    var operations: [HallpassCore.Operation]

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(change.match + (change.profile.isEmpty ? "" : " in profile \(change.profile)")).font(.headline)
            if let when {
                Text(when).font(.caption).foregroundStyle(.secondary)
            }
            if change.match.hasSuffix("/*") {
                Text("Every current and future repository without settings of its own").font(.caption).foregroundStyle(.secondary)
            }
            ForEach(change.gains, id: \.self) { name in
                line("May " + does(name), "plus.circle.fill", .orange, detail: operations.first { $0.name == name }?.harm)
            }
            ForEach(change.loses, id: \.self) { line("May no longer " + does($0), "minus.circle", .secondary) }
            ForEach(change.readsAdded, id: \.self) { line("Now set: " + $0, "plus.circle", Change.opens(added: $0) ? .orange : .secondary) }
            ForEach(change.readsRemoved, id: \.self) { line("No longer set: " + $0, "minus.circle", Change.opens(removed: $0) ? .orange : .secondary) }
            ForEach(change.unprotects, id: \.self) { line("No longer protected: " + $0, "lock.open.fill", .orange) }
            ForEach(change.protects, id: \.self) { line("Now protected: " + $0, "lock", .secondary) }
        }
        .padding(.vertical, 6)
    }

    private var when: String? {
        switch change.when {
        case "until_grants_end": "Until its temporary grants end"
        case "after_grants_end": "Once its temporary grants end"
        default: nil
        }
    }

    private func does(_ name: String) -> String { operations.first { $0.name == name }?.does ?? name }

    private func line(_ text: String, _ image: String, _ color: Color, detail: String? = nil) -> some View {
        Label {
            VStack(alignment: .leading) {
                Text(text)
                if let detail, !detail.isEmpty { Text(detail).font(.caption).foregroundStyle(.secondary) }
            }
        } icon: {
            Image(systemName: image).foregroundStyle(color)
        }
    }
}
