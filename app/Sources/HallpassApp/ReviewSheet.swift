import AppKit
import HallpassCore
import SwiftUI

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
            Text("Review changes").font(.ui(19, 660, width: 94)).padding(.horizontal, 24).padding(.top, 22).padding(.bottom, 14).accessibilityAddTraits(.isHeader)
            content.frame(maxWidth: .infinity, maxHeight: .infinity)
            VStack(alignment: .leading, spacing: 12) {
                if let command = review?.command {
                    Text("Terminal asks for your password, then hallpass lists these changes itself. Check that its list matches this one before you answer y.")
                        .font(.ui(13)).fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 12) {
                        Text(command).font(.code(11.5)).foregroundStyle(Theme.muted).textSelection(.enabled).lineLimit(1).truncationMode(.middle).help(command)
                        Spacer(minLength: 0)
                        Button("Copy") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(command, forType: .string)
                        }
                        .buttonStyle(FlatButton(look: .plain))
                    }
                }
                if let handoffProblem { Note(handoffProblem, ink: Theme.failed) }
                HStack(spacing: 8) {
                    Spacer()
                    Button("Cancel") { dismiss() }.buttonStyle(FlatButton()).keyboardShortcut(.cancelAction)
                    Button("Continue in Terminal") { Task { await apply() } }
                        .buttonStyle(FlatButton(look: .solid)).keyboardShortcut(.defaultAction).disabled(review == nil)
                }
            }
            .padding(.horizontal, 24).padding(.vertical, 16).background(Theme.side)
            .overlay(alignment: .top) { Theme.rule.frame(height: 1) }
        }
        .frame(width: 640, height: 580).background(Theme.ground).foregroundStyle(Theme.text)
        // The whole config, since a grant that ends changes effects and not the file.
        .task(id: store.config) { await load() }
    }

    @ViewBuilder private var content: some View {
        if let problem {
            VStack(spacing: 8) {
                Text("Can't apply this").font(.ui(16, 620))
                Text(problem).font(.ui(13.5)).foregroundStyle(Theme.muted).multilineTextAlignment(.center).textSelection(.enabled)
            }
            .padding(24)
        } else if let preview = review?.preview {
            ScrollView {
                VStack(alignment: .leading, spacing: 26) {
                    Part("Edits") {
                        Text(preview.edits.joined(separator: "\n")).font(.code(12.5)).lineSpacing(3).textSelection(.enabled)
                    }
                    Part("What agents may do", spacing: 0) {
                        if preview.changes.isEmpty { Note("Stays the same in every repository.") }
                        ForEach(preview.changes, id: \.self) { ChangeRow(change: $0, operations: store.config?.operations ?? []) }
                    }
                }
                .padding(.horizontal, 24).padding(.bottom, 20)
            }
        } else {
            Text("Working out what changes…").font(.ui(13.5)).foregroundStyle(Theme.muted)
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
        HStack(alignment: .top, spacing: 12) {
            Glyph(change.match, size: 14).padding(.top, 2)
            VStack(alignment: .leading, spacing: 7) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(change.match + (change.profile.isEmpty ? "" : " in profile \(change.profile)")).font(.ui(14, 620))
                    if let when { Note(when) }
                    if change.match.hasSuffix("/*") { Note("Every current and future repository without settings of its own") }
                }
                ForEach(change.gains, id: \.self) { name in
                    line("May " + does(name), "plus", Theme.care, detail: operations.first { $0.name == name }?.harm)
                }
                ForEach(change.loses, id: \.self) { line("May no longer " + does($0), "minus", Theme.muted) }
                ForEach(change.readsAdded, id: \.self) { line("Now set: " + $0, "plus", Change.opens(added: $0) ? Theme.care : Theme.muted) }
                ForEach(change.readsRemoved, id: \.self) { line("No longer set: " + $0, "minus", Change.opens(removed: $0) ? Theme.care : Theme.muted) }
                ForEach(change.unprotects, id: \.self) { line("No longer protected: " + $0, "lock.open", Theme.care) }
                ForEach(change.protects, id: \.self) { line("Now protected: " + $0, "lock", Theme.muted) }
            }
        }
        .padding(.vertical, 13).frame(maxWidth: .infinity, alignment: .leading)
        .overlay(alignment: .top) { Theme.rule.frame(height: 1) }
    }

    private var when: String? {
        switch change.when {
        case "until_grants_end": "Until its temporary grants end"
        case "after_grants_end": "Once its temporary grants end"
        default: nil
        }
    }

    private func does(_ name: String) -> String { operations.first { $0.name == name }?.does ?? name }

    private func line(_ text: String, _ image: String, _ ink: Color, detail: String? = nil) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 9) {
            Image(systemName: image).font(.system(size: 10, weight: .bold)).foregroundStyle(ink).frame(width: 12).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(text).font(.ui(13.5)).fixedSize(horizontal: false, vertical: true)
                if let detail, !detail.isEmpty { Note(detail) }
            }
        }
    }
}
