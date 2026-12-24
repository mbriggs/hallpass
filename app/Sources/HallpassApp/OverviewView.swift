import HallpassCore
import SwiftUI

struct OverviewView: View {
    @Environment(Store.self) private var store
    var config: Config

    var body: some View {
        Page(title: "Overview") {
            Image(systemName: "checkmark.shield").font(.system(size: 25, weight: .medium))
        } under: {
            Text(standing)
        } actions: {
        } lead: {
            if !config.grants.isEmpty { grants }
            ForEach(config.policies) { entries($0) }
        } rest: {
        } rail: {
            credentials
            ForEach(config.policies) { everywhere($0) }
            Part("Always protected") { Names(all: config.builtInPaths) }
        }
    }

    private var standing: String {
        if store.statusError != nil { return "The broker isn't answering." }
        let count = config.policies.reduce(0) { $0 + $1.repos.count }
        return "\(count) allowlist \(count == 1 ? "entry" : "entries"). Pick one to see what agents may do there."
    }

    private var grants: some View {
        Part("Temporary grants", spacing: 0) {
            ForEach(config.grants, id: \.self) { g in
                Row {
                    Glyph(g.repo, size: 14)
                } name: {
                    Text(g.repo + (g.profile.isEmpty ? "" : ", profile \(g.profile)"))
                } detail: {
                    Text(g.allow.joined(separator: ", ")).font(.code())
                } end: {
                    Text(ends(g.expires))
                }
            }
        }
    }

    private func entries(_ policy: Policy) -> some View {
        Part(policy.profile.isEmpty ? "Changed from the defaults" : "Changed from the defaults in profile \(policy.profile)", spacing: 0) {
            ForEach(policy.owners().flatMap(\.repos), id: \.match) { repo in
                Button { store.selection = .entry(EntryKey(profile: policy.profile, match: repo.match)) } label: {
                    Row {
                        Glyph(repo.match, size: 14)
                    } name: {
                        Text(repo.match)
                    } detail: {
                        beyond(repo)
                    } end: {
                        if !repo.write { Text("Read only") }
                    }
                }
                .buttonStyle(PointedRow())
            }
        }
    }

    @ViewBuilder private func beyond(_ repo: Repo) -> some View {
        let on = repo.changed.filter(\.on).map(\.name), off = repo.changed.filter { !$0.on }.map(\.name)
        if on.isEmpty, off.isEmpty, repo.readCount == 0 {
            Text("Defaults only").foregroundStyle(Theme.muted)
        } else {
            VStack(alignment: .leading, spacing: 3) {
                if !on.isEmpty { Text(on.joined(separator: ", ")).font(.code()) }
                if !off.isEmpty { Text("Denies " + off.joined(separator: ", ")).font(.code()).foregroundStyle(Theme.failed) }
                if repo.readCount > 0 { Text(repo.readCount == 1 ? "1 API read" : "\(repo.readCount) API reads").foregroundStyle(Theme.muted) }
            }
        }
    }

    private var credentials: some View {
        Part("Credentials") {
            if let error = store.statusError {
                StateFact(name: "Broker", problem: error)
            } else if store.brokerIsBehind {
                StateFact(name: "Broker", problem: "Running an older config. It's restarting, or needs a restart.")
            } else if let s = store.status {
                StateFact(name: "Broker", detail: "Running " + (s.version ?? ""))
            }
            if let s = store.status {
                credential("GitHub", s.token, detail: s.token?.login)
                credential("SSH key", s.ssh, detail: nil)
                credential("Signing key", s.signing, detail: nil)
                ForEach(s.aws ?? [], id: \.name) { a in
                    StateFact(name: "AWS", detail: a.name, problem: a.problem ?? a.checkError).help(a.roleArn)
                }
            }
        } corner: {
            Button(store.isChecking ? "Checking…" : "Check now") { Task { await store.loadStatus(check: true) } }
                .buttonStyle(FlatButton(look: .plain, ink: Theme.muted)).disabled(store.isChecking)
                .help("Confirm each credential with GitHub and AWS")
        }
    }

    @ViewBuilder private func credential(_ name: String, _ c: Credential?, detail: String?) -> some View {
        if let c { StateFact(name: name, detail: detail ?? "Ready", problem: c.problem ?? c.checkError) } else { Fact(name: name) { Text("Not set up").foregroundStyle(Theme.muted) } }
    }

    private func everywhere(_ policy: Policy) -> some View {
        Part(policy.profile.isEmpty ? "Every repository" : "Profile \(policy.profile)") {
            Fact(name: "Allowed") { Names(all: policy.allow) }
            Fact(name: "Denied") { Names(all: policy.deny) }
            Fact(name: "Branches") { Names(all: policy.branches.flatMap(\.patterns)) }.help("Branches agents can't push")
            Fact(name: "Paths") { Names(all: policy.protectedPaths) }.help("Paths agents can't change")
            if !policy.profile.isEmpty {
                Fact(name: "Signing") { Text(policy.signing ? "Yes" : "No") }
                Fact(name: "AWS") { Names(all: policy.aws) }
                Fact(name: "User IDs") { Names(all: policy.uids.map(String.init)) }
                Note("What's denied and protected in every repository also applies here, unless this profile allows it.")
            }
        }
    }

    private func ends(_ s: String) -> String {
        let plain = Date.ISO8601FormatStyle()
        let date = (try? plain.parse(s)) ?? (try? plain.year().month().day().time(includingFractionalSeconds: true).parse(s))
        return date.map { "Ends " + $0.formatted(.relative(presentation: .named)) } ?? "Ends \(s)"
    }
}

/// A repository and what's worth knowing about it, in columns that line up.
private struct Row<Mark: View, Name: View, Detail: View, End: View>: View {
    @ViewBuilder var mark: Mark
    @ViewBuilder var name: Name
    @ViewBuilder var detail: Detail
    @ViewBuilder var end: End

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            mark.frame(width: 14).alignmentGuide(.firstTextBaseline) { $0[.bottom] - 1 }
            name.font(.ui(13.5, 560)).lineLimit(1).truncationMode(.middle).frame(width: 190, alignment: .leading)
            detail.font(.ui(13)).multilineTextAlignment(.leading).frame(maxWidth: .infinity, alignment: .leading)
            end.font(.ui(12.5)).foregroundStyle(Theme.muted).fixedSize()
        }
        .padding(.vertical, 8).contentShape(.rect)
        .overlay(alignment: .top) { Theme.rule.frame(height: 1) }
    }
}

/// Marks the row the pointer is on.
private struct PointedRow: ButtonStyle {
    @State private var pointed = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background { RoundedRectangle(cornerRadius: 6).fill(Theme.text.opacity(configuration.isPressed ? 0.09 : pointed ? 0.045 : 0)).padding(.horizontal, -10) }
            .onHover { pointed = $0 }
    }
}

/// Something that's either fine or has a problem.
private struct StateFact: View {
    var name: String
    var detail = ""
    var problem: String?

    var body: some View {
        Fact(name: name) {
            HStack(alignment: .firstTextBaseline, spacing: 7) {
                Image(systemName: problem == nil ? "checkmark" : "exclamationmark").font(.system(size: 10, weight: .bold))
                    .foregroundStyle(problem == nil ? Theme.allowed : Theme.failed).accessibilityLabel(problem == nil ? "Working" : "Problem")
                Text(problem ?? detail).foregroundStyle(problem == nil ? Theme.text : Theme.failed)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
        }
    }
}
