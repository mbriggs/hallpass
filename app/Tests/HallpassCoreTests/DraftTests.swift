import Foundation
import Testing

@testable import HallpassCore

func entry(_ match: String, _ collections: [String] = []) -> Repo {
    Repo(match: match, coveredBy: "", write: true, collections: collections, allow: [], deny: [], protectedPaths: [], operations: [], reads: [], paths: [])
}

func config(revision: String = "r1", collections: [PolicyCollection] = [PolicyCollection(name: "base", allow: ["pr.merge"])], repos: [Repo]) -> Config {
    Config(
        version: 1, revision: revision, operations: [], protectedBranches: [], builtInPaths: [], collections: collections,
        policies: [Policy(profile: "", uids: [], signing: false, aws: [], allow: [], deny: [], protectedPaths: [], branches: [], repos: repos)], grants: [])
}

let site = EntryKey(profile: "", match: "acme/site")

@Test func undoingAnEditLeavesNothingToApply() {
    let c = config(repos: [entry("acme/site", ["base"])])
    var d = Draft()
    d.set("base", on: site, to: false, in: c)
    #expect(d.count == 1)
    d.set("base", on: site, to: true, in: c)
    #expect(d.isEmpty)

    var base = c.collections[0]
    base.set("labels", to: .deny)
    d.save(base, in: c)
    #expect(d.count == 1)
    base.set("labels", to: .unset)
    d.save(base, in: c)
    #expect(d.isEmpty)
}

@Test func anAppliedDraftEmpties() {
    var d = Draft()
    let before = config(repos: [entry("acme/site")])
    d.save(PolicyCollection(name: "new", deny: ["labels"]), in: before)
    d.set("new", on: site, to: true, in: before)
    var collections = before.collections
    collections.append(PolicyCollection(name: "new", deny: ["labels"]))
    d.prune(against: config(revision: "r2", collections: collections, repos: [entry("acme/site", ["new"])]))
    #expect(d.isEmpty)
}

@Test func removingACollectionTakesItOffItsRepos() {
    let c = config(repos: [entry("acme/site", ["base"]), entry("acme/other")])
    var d = Draft()
    d.remove("base", in: c)
    #expect(d.removed == ["base"])
    #expect(d.collections(on: site, in: c).isEmpty && d.changes(site) && d.count == 2)
    #expect(d.collections(in: c).isEmpty)
}

/// The draft holds what the user changed, so applying it keeps what another
/// command did to the same collection and entry.
@Test func editsMadeElsewhereSurvive() throws {
    let before = config(repos: [entry("acme/site", ["base"])])
    var d = Draft()
    var base = before.collections[0]
    base.set("read:environments", to: .allow)
    d.save(base, in: before)
    d.save(PolicyCollection(name: "mine", deny: ["labels"]), in: before)
    d.set("mine", on: site, to: true, in: before)

    let after = config(
        revision: "r2",
        collections: [PolicyCollection(name: "base", deny: ["pr.merge"], protectedPaths: ["infra"]), PolicyCollection(name: "other")],
        repos: [entry("acme/site", ["other"])])
    #expect(d.prune(against: after).isEmpty)
    #expect(d.collections(in: after)[0].says(sameAs: PolicyCollection(name: "base", allow: ["read:environments"], deny: ["pr.merge"], protectedPaths: ["infra"])))
    #expect(d.collections(on: site, in: after) == ["other", "mine"])
}

@Test func draftSaysWhatItGivesUp() {
    let before = config(repos: [entry("acme/site"), entry("acme/*")])
    var d = Draft()
    var base = before.collections[0]
    base.set("labels", to: .allow)
    d.save(base, in: before)
    d.set("base", on: site, to: true, in: before)
    // The repo was listed for a temporary grant that ended. owner/* covers it.
    let covered = config(repos: [entry("acme/*")])
    #expect(d.prune(against: covered).isEmpty)
    #expect(d.uses(of: "base", in: covered) == [site])
    // Now the collection and the allowlist entry are both gone.
    #expect(d.prune(against: config(collections: [], repos: [])).count == 2)
    #expect(d.isEmpty)
}

@Test func removingACollectionCoversLaterUses() {
    let before = config(repos: [entry("acme/site"), entry("acme/other")])
    var d = Draft()
    d.remove("base", in: before)
    let after = config(repos: [entry("acme/site"), entry("acme/other", ["base"])])
    #expect(d.prune(against: after).isEmpty)
    #expect(d.uses(of: "base", in: after).isEmpty)
}

@Test func draftSaysWhenACollectionItUsesIsGone() {
    let before = config(repos: [entry("acme/site")])
    var d = Draft()
    d.set("base", on: site, to: true, in: before)
    #expect(d.prune(against: config(collections: [], repos: [entry("acme/site")])).count == 1)
    #expect(d.isEmpty)
}

@Test func planNamesItsBaseAndOnlyWhatHallpassTakes() throws {
    let c = config(repos: [entry("acme/site")])
    var d = Draft()
    var base = c.collections[0]
    base.usedBy = [site]
    base.protectedPaths = ["infra"]
    d.save(base, in: c)
    d.set("base", on: site, to: true, in: c)
    let json = try #require(try JSONSerialization.jsonObject(with: d.plan(for: c)) as? [String: Any])
    #expect(json["base"] as? String == "r1")
    let sent = try #require((json["collections"] as? [[String: Any]])?.first)
    #expect(Set(sent.keys) == ["name", "allow", "deny", "protected_paths"])
    let use = try #require((json["entries"] as? [[String: Any]])?.first)
    #expect(use["match"] as? String == "acme/site" && use["collections"] as? [String] == ["base"])
}

@Test func collectionNames() {
    #expect(CollectionName.problem("read-mostly", existing: []) == nil)
    for bad in ["", "Trusted", "-x", "a b", "global", "taken", String(repeating: "a", count: 33)] {
        #expect(CollectionName.problem(bad, existing: ["taken"]) != nil, "\(bad)")
    }
}

@Test func applyCommandQuotesItsPath() {
    #expect(Command.apply(planAt: "/a b/it's") == #"/usr/bin/sudo /opt/hallpass/bin/hallpass apply '/a b/it'\''s'"#)
}

/// Runs the real hallpass from this checkout, so the two can't drift apart.
@Test(.enabled(if: ProcessInfo.processInfo.environment["HALLPASS_TEST_BIN"] != nil))
func readsWhatHallpassPrints() async throws {
    let c = Command(path: ProcessInfo.processInfo.environment["HALLPASS_TEST_BIN"]!)
    let cfg = try await c.config()
    #expect(cfg.operations.contains { $0.name == "pr.merge" })
    var d = Draft()
    d.save(PolicyCollection(name: "app-test", allow: ["pr.merge"], protectedPaths: ["infra"]), in: cfg)
    if let key = cfg.entryKeys.first { d.set("app-test", on: key, to: true, in: cfg) }
    let preview = try await c.preview(d.plan(for: cfg))
    #expect(preview.edits.first == "New collection app-test: allow pr.merge, protect infra")
    await #expect(throws: CommandError.self) { try await c.preview(Data(#"{"version":1,"base":"old"}"#.utf8)) }
}
