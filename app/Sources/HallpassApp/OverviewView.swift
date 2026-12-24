import HallpassCore
import SwiftUI

struct OverviewView: View {
    @Environment(Store.self) private var store
    var config: Config

    var body: some View {
        Form {
            Section {
                broker
                if let s = store.status {
                    credential("GitHub token", s.token, detail: s.token?.login)
                    credential("SSH key", s.ssh, detail: nil)
                    credential("Signing key", s.signing, detail: nil)
                    ForEach(s.aws ?? [], id: \.name) { a in
                        StateRow(title: "AWS \(a.name)", detail: a.roleArn, problem: a.problem ?? a.checkError)
                    }
                }
            } header: {
                HStack {
                    Text("Credentials")
                    Spacer()
                    if store.isChecking { ProgressView().controlSize(.small) }
                    Button("Check Now") { Task { await store.loadStatus(check: true) } }
                        .disabled(store.isChecking)
                        .help("Confirm each credential with GitHub and AWS")
                }
            }
            if !config.grants.isEmpty {
                Section("Temporary Grants") {
                    ForEach(config.grants, id: \.self) { g in
                        LabeledContent {
                            Text(ends(g.expires))
                        } label: {
                            Text(g.repo + (g.profile.isEmpty ? "" : " in profile \(g.profile)"))
                            Text(g.allow.joined(separator: ", ")).font(.caption.monospaced())
                        }
                    }
                }
            }
            ForEach(config.policies) { policy in
                Section {
                    LabeledContent("Allowed", value: listed(policy.allow))
                    LabeledContent("Denied", value: listed(policy.deny))
                    LabeledContent("Protected paths", value: listed(policy.protectedPaths))
                    LabeledContent("Protected branches", value: listed(policy.branches.flatMap(\.patterns)))
                    if !policy.profile.isEmpty {
                        LabeledContent("Signs commits", value: policy.signing ? "Yes" : "No")
                        LabeledContent("AWS profiles", value: listed(policy.aws))
                        LabeledContent("User IDs", value: listed(policy.uids.map(String.init)))
                    }
                } header: {
                    Text(policy.profile.isEmpty ? "Every Repository" : "Set in Profile \(policy.profile)")
                } footer: {
                    if !policy.profile.isEmpty {
                        Text("What's denied and protected under Every Repository also applies here, unless this profile allows it.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            Section("Always Protected") {
                Text(config.builtInPaths.joined(separator: ", ")).font(.body.monospaced())
            }
        }
        .formStyle(.grouped)
        .textSelection(.enabled)
        .navigationTitle("Overview")
    }

    @ViewBuilder private var broker: some View {
        if let error = store.statusError {
            StateRow(title: "Broker", detail: nil, problem: error)
        } else if store.brokerIsBehind {
            StateRow(title: "Broker", detail: nil, problem: "Running an older config. It's restarting, or needs a restart.")
        } else if let s = store.status {
            StateRow(title: "Broker", detail: "Running " + (s.version ?? ""), problem: nil)
        }
    }

    @ViewBuilder private func credential(_ title: String, _ c: Credential?, detail: String?) -> some View {
        if let c {
            StateRow(title: title, detail: detail ?? "Ready", problem: c.problem ?? c.checkError)
        } else {
            LabeledContent(title, value: "Not set up")
        }
    }

    private func listed(_ items: [String]) -> String { items.isEmpty ? "None" : items.joined(separator: ", ") }

    private func ends(_ s: String) -> String {
        let plain = Date.ISO8601FormatStyle()
        let date = (try? plain.parse(s)) ?? (try? plain.year().month().day().time(includingFractionalSeconds: true).parse(s))
        return date.map { "Ends " + $0.formatted(.relative(presentation: .named)) } ?? "Ends \(s)"
    }
}

struct StateRow: View {
    var title: String
    var detail: String?
    var problem: String?

    var body: some View {
        LabeledContent {
            if let problem {
                Label(problem, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
            } else {
                Label(detail ?? "", systemImage: "checkmark.circle.fill")
                    .symbolRenderingMode(.multicolor)
                    .lineLimit(1).truncationMode(.middle)
            }
        } label: {
            Text(title)
        }
    }
}
