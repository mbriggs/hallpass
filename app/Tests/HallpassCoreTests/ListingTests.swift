import Testing

@testable import HallpassCore

@Test func ownersGroupWhateverTheirCase() {
    let c = config(repos: ["solo/one", "acme/*", "Acme/web", "Acme/api", "lone/*"].map { entry($0) })
    let groups = c.policies[0].owners()
    #expect(groups.map(\.owner) == ["Acme", ""])
    #expect(groups[0].repos.map(\.match) == ["Acme/api", "Acme/web", "acme/*"])
    #expect(groups[1].repos.map(\.match) == ["lone/*", "solo/one"])
    // A search keeps a repo under the heading it had.
    #expect(c.policies[0].owners(matching: "WEB").map(\.owner) == ["Acme"])
}

@Test func anUnknownOperationHasATopic() {
    #expect(Topic("push.mine") == .branches && Topic("comment") == .issues && Topic("teleport.now") == .other)
}
