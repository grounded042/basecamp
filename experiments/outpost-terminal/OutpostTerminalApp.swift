import GhosttyTerminal
import SwiftUI

@main
struct OutpostTerminalApp: App {
    var body: some Scene {
        WindowGroup("Terminal Fixture") {
            TerminalScreen()
        }
        #if os(macOS)
        .defaultSize(width: 860, height: 560)
        .windowToolbarStyle(.unified)
        #endif
    }
}

private struct TerminalScreen: View {
    @State private var fixture = TerminalFixture()

    var body: some View {
        #if os(iOS)
        NavigationStack {
            workspace
                .navigationTitle("Terminal Fixture")
                .navigationBarTitleDisplayMode(.inline)
        }
        #else
        workspace
            .frame(minWidth: 350, minHeight: 260)
        #endif
    }

    private var workspace: some View {
        GeometryReader { geometry in
            HStack(spacing: 0) {
                TerminalSurfaceView(context: fixture.terminal)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                if geometry.size.width >= 720 {
                    Divider()
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Fixture controls")
                            .font(.headline)
                        Text("Focus the terminal and type to see the input bytes.")
                        Text("Scroll up to inspect the numbered history.")
                        Text("Resize the window to change the terminal grid.")
                    }
                    .font(.subheadline)
                    .padding(16)
                    .frame(width: 190, alignment: .leading)
                    .frame(maxHeight: .infinity, alignment: .top)
                }
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button("Replay history", systemImage: "arrow.counterclockwise") {
                    fixture.replayHistory()
                }
                .help("Replay history")

                Button("Toggle alternate screen", systemImage: "rectangle.on.rectangle") {
                    fixture.toggleAlternateScreen()
                }
                .help("Toggle alternate screen")
            }
        }
    }
}
