import SwiftUI

@main
struct SesshApp: App {
    @State private var controller = AgentController()

    var body: some Scene {
        MenuBarExtra {
            MenuBarView(controller: controller)
        } label: {
            Image(systemName: controller.menuBarIconName)
                .accessibilityLabel("SEssh SSH Agent")
        }
        .menuBarExtraStyle(.window)
    }
}
