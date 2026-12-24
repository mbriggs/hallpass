import SwiftUI

@main
struct HallpassApp: App {
    @State private var store = Store()

    var body: some Scene {
        Window("Hallpass", id: "main") {
            MainView()
                .environment(store)
                .frame(minWidth: 820, minHeight: 520)
                .task { await store.watch() }
        }
        .defaultSize(width: 1040, height: 720)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("New Collection…") { store.isNaming = true }
                    .keyboardShortcut("n")
                    .disabled(store.config == nil)
            }
            CommandGroup(after: .toolbar) {
                Button("Refresh") { Task { await store.reload() } }.keyboardShortcut("r")
            }
        }
    }
}
