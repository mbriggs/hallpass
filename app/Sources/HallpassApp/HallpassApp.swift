import SwiftUI

@main
struct HallpassApp: App {
    @State private var store = Store()

    var body: some Scene {
        Window("Hallpass", id: "main") {
            MainView()
                .environment(store)
                .frame(minWidth: 860, minHeight: 540)
                .task { await store.watch() }
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 1240, height: 800)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("New Collection…") { store.isNaming = true }
                    .keyboardShortcut("n")
                    .disabled(store.config == nil)
            }
            CommandGroup(replacing: .sidebar) {
                Button(store.showsSidebar ? "Hide Sidebar" : "Show Sidebar") { store.showsSidebar.toggle() }
                    .keyboardShortcut("s", modifiers: [.command, .control])
            }
            CommandGroup(after: .textEditing) {
                Button("Find a Repository") { store.find() }.keyboardShortcut("f")
            }
            CommandMenu("Go") {
                Button("Overview") { store.selection = .overview }.keyboardShortcut("1")
                Button("Previous") { store.move(by: -1) }.keyboardShortcut(.upArrow, modifiers: [.command, .option])
                Button("Next") { store.move(by: 1) }.keyboardShortcut(.downArrow, modifiers: [.command, .option])
            }
            CommandGroup(after: .toolbar) {
                Button("Refresh") { Task { await store.reload() } }.keyboardShortcut("r")
            }
        }
    }
}
