import SwiftUI

struct ConversationView: View {
    let conversation: FixtureConversation
    let title: String
    var task: ProjectTask?
    var interrupt: () -> Void = {}
    var cancel: () -> Void = {}

    @State private var terminal: GhosttyTerminal?
    @State private var failure: String?
    @State private var showingDetails = false
    @State private var confirmingCancel = false
    @State private var pendingAccessibilityRefresh = 0

    private var canType: Bool { task == nil || task?.state == .working }

    var body: some View {
        Group {
            if let terminal {
                TerminalView(terminal: terminal)
                    .background(Color(red: 16 / 255, green: 24 / 255, blue: 32 / 255))
                    .clipShape(.rect(cornerRadius: 16))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
            } else if let failure {
                ContentUnavailableView("Terminal unavailable", systemImage: "terminal", description: Text(failure))
                    .glassPanelStyle()
                    .padding()
            } else {
                ProgressView("Opening terminal")
                    .glassPanelStyle()
                    .fixedSize(horizontal: true, vertical: false)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        #if os(macOS)
        .background {
            TwilightArtwork()
                .backgroundExtensionEffect()
                .ignoresSafeArea()
        }
        #endif
        .navigationTitle(title)
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        .containerBackground(.clear, for: .navigation)
        #endif
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                #if os(iOS)
                if canType, let terminal {
                    Button("Show Keyboard", systemImage: "keyboard") { terminal.view.focusInput() }
                        .accessibilityIdentifier("show-terminal-keyboard")
                }
                #endif
                if let state = task?.state {
                    Menu {
                        taskActions(state)
                    } label: {
                        Label(state.title, systemImage: state.symbol)
                    }
                    .accessibilityIdentifier("task-actions")
                    .help(state.title)
                } else if let terminal {
                    Menu("Terminal Actions", systemImage: "terminal") {
                        terminalActions(terminal)
                    }
                }
            }
        }
        .sheet(isPresented: $showingDetails) {
            if let task {
                TaskDetails(task: task)
                    .presentationBackground { TwilightArtwork() }
            }
        }
        .confirmationDialog("Cancel this local task?", isPresented: $confirmingCancel, titleVisibility: .visible) {
            Button("Cancel Task", role: .destructive, action: cancel)
            Button("Keep Task", role: .cancel) {}
        }
        .task { await runTerminal() }
        .onChange(of: task?.state) {
            guard let terminal else { return }
            terminal.acceptsInput = canType
            if !canType { terminal.view.endInput() }
            // Re-open the visible history after a native task action appends an event.
            Task {
                try? await terminal.receive(Data("\u{1B}[2J\u{1B}[H\u{1B}[3J".utf8) + conversation.replay)
                pendingAccessibilityRefresh = 3
            }
        }
    }

    @ViewBuilder
    private func taskActions(_ state: TaskState) -> some View {
        if state == .review {
            Button("Review Details", systemImage: "arrow.up.right.square") { showingDetails = true }
        }
        if state == .blocked {
            Button("Blocker Details", systemImage: "exclamationmark.triangle") { showingDetails = true }
        }
        if state == .working {
            Button("Interrupt", systemImage: "pause.circle", action: interrupt)
        }
        if [.working, .queued, .blocked, .interrupted].contains(state) {
            Button("Cancel Task", systemImage: "xmark.circle", role: .destructive) { confirmingCancel = true }
        }
        if let terminal { terminalActions(terminal) }
    }

    @ViewBuilder
    private func terminalActions(_ terminal: GhosttyTerminal) -> some View {
        if canType {
            Menu("Send Key", systemImage: "keyboard") {
                ForEach(GhosttyTerminal.SpecialKey.allCases, id: \.self) { key in
                    Button(key.rawValue) { terminal.sendSpecial(key) }
                }
            }
        }
        Button("Go to History", systemImage: "arrow.up.to.line") { terminal.scroll(history: true) }
        Button("Go to Latest", systemImage: "arrow.down.to.line") { terminal.scroll(history: false) }
    }

    private func runTerminal() async {
        do {
            let surface = try GhosttyTerminal()
            surface.acceptsInput = canType
            terminal = surface
            // Wait for the native view's first layout before feeding the transcript.
            while surface.view.window == nil || surface.view.bounds.width <= 0 {
                try await Task.sleep(for: .milliseconds(40))
            }
            try await surface.receive(conversation.replay)
            pendingAccessibilityRefresh = 3
            while !Task.isCancelled {
                surface.tick()
                let input = surface.drainInput()
                if surface.acceptsInput, !input.overflow, !input.bytes.isEmpty {
                    let output = conversation.input(input.bytes)
                    if !output.isEmpty {
                        try await surface.receive(output)
                        pendingAccessibilityRefresh = 3
                    }
                }
                if pendingAccessibilityRefresh > 0 {
                    pendingAccessibilityRefresh -= 1
                    if let text = try? surface.text() { surface.view.presentAccessibleText(text) }
                }
                try await Task.sleep(for: .milliseconds(40))
            }
        } catch is CancellationError {
            terminal = nil
        } catch {
            terminal = nil
            failure = String(describing: error)
        }
    }
}

#if os(macOS)
private struct TerminalView: NSViewRepresentable {
    let terminal: GhosttyTerminal
    func makeNSView(context: Context) -> TerminalHost { terminal.view }
    func updateNSView(_ view: TerminalHost, context: Context) {}
}
#else
private struct TerminalView: UIViewRepresentable {
    let terminal: GhosttyTerminal
    func makeUIView(context: Context) -> TerminalHost { terminal.view }
    func updateUIView(_ view: TerminalHost, context: Context) {}
}
#endif
