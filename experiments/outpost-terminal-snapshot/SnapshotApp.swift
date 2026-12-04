import Combine
import SwiftUI

@main
struct SnapshotApp: App {
    private let live = CommandLine.arguments.contains("--relay-port")
    private var title: String { live ? "Outpost Terminal Relay" : "Rex Snapshot Fixture" }

    @ViewBuilder
    private var screen: some View {
        if live { LiveTerminalScreen() } else { SnapshotScreen() }
    }

    var body: some Scene {
        #if os(macOS)
        Window(title, id: "fixture") {
            screen
        }
        .defaultSize(width: 860, height: 560)
        .windowToolbarStyle(.unified)
        #else
        WindowGroup {
            NavigationStack {
                screen
                    .navigationTitle(title)
                    .navigationBarTitleDisplayMode(.inline)
            }
        }
        #endif
    }
}

private struct SnapshotScreen: View {
    @State private var terminal: GhosttyTerminal?
    @State private var status = "Loading fixture"
    @State private var busy = true
    @State private var history = false
    @State private var run = 0
    private let clock = Timer.publish(every: 0.04, on: .main, in: .common).autoconnect()

    var body: some View {
        GeometryReader { geometry in
            HStack(spacing: 0) {
                if let terminal {
                    TerminalView(terminal: terminal)
                        .clipped()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                if geometry.size.width >= 720 {
                    Divider()
                    Text("Host grid 80 × 24")
                        .padding(16)
                        .frame(width: 190, alignment: .leading)
                        .frame(maxHeight: .infinity, alignment: .top)
                }
            }
        }
        .safeAreaInset(edge: .bottom) {
            Text(status)
                .font(.footnote)
                .padding(8)
                .frame(maxWidth: .infinity)
                .background(.bar)
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button("Run fixture", systemImage: "arrow.counterclockwise") { run += 1 }
                    .disabled(busy)
                Button(history ? "Show live screen" : "Scroll to history", systemImage: "arrow.up.and.down") {
                    history.toggle()
                    terminal?.scroll(history: history)
                }
                .disabled(busy || terminal == nil)
            }
        }
        .onReceive(clock) { _ in terminal?.tick() }
        .task(id: run) {
            await verify()
        }
    }

    private func verify() async {
        busy = true
        history = false
        var passed = false
        do {
            let terminal = try self.terminal ?? GhosttyTerminal()
            self.terminal = terminal
            guard let directory = Bundle.main.resourceURL?.appendingPathComponent("Fixture") else {
                throw TrialFailure("Fixture resources are missing")
            }
            let trial = SnapshotTrial(terminal: terminal, directory: directory)
            try await trial.run { status = $0 }
            passed = true
            status = "Rex snapshot fixture passed"
            print("SNAPSHOT PASS")
        } catch {
            status = "\(error)"
            print("SNAPSHOT FAIL \(error)")
        }
        busy = false
        if CommandLine.arguments.contains("--verify") { exit(passed ? 0 : 1) }
    }
}

#if os(macOS)
struct TerminalView: NSViewRepresentable {
    let terminal: GhosttyTerminal
    func makeNSView(context: Context) -> TerminalHost { terminal.view }
    func updateNSView(_ view: TerminalHost, context: Context) {}
}
#else
struct TerminalView: UIViewRepresentable {
    let terminal: GhosttyTerminal
    func makeUIView(context: Context) -> TerminalHost { terminal.view }
    func updateUIView(_ view: TerminalHost, context: Context) {}
}
#endif
