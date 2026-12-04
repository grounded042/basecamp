import SwiftUI

struct TaskDetails: View {
    @Environment(\.dismiss) private var dismiss
    let task: ProjectTask

    var body: some View {
        #if os(macOS)
        VStack(alignment: .leading, spacing: 0) {
            Text(task.state.title)
                .font(.title2)
                .padding([.top, .horizontal], 20)
            details
            HStack {
                Spacer()
                Button("Done") { dismiss() }
                    .buttonStyle(.glass)
                    .keyboardShortcut(.defaultAction)
            }
            .padding(16)
        }
        .frame(width: 460, height: 360)
        #else
        NavigationStack {
            details
                .containerBackground(.clear, for: .navigation)
                .navigationTitle(task.state.title)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { dismiss() }
                    }
                }
        }
        #endif
    }

    private var details: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if task.state == .review, let review = task.review {
                    VStack(alignment: .leading, spacing: 16) {
                        detail("Summary", review.summary)
                        detail("Verification", review.verification)
                    }
                    .glassPanelStyle()

                    Link(destination: review.pullRequest) {
                        GlassTileLabel(indicator: "arrow.up.right") {
                            Text("Open Sample Pull Request")
                                .font(.headline)
                        }
                    }
                    .glassTileStyle()
                    .accessibilityIdentifier("fixture-pr")
                }
                if task.state == .blocked, let blocker = task.blocker {
                    VStack(alignment: .leading, spacing: 16) {
                        detail(blocker.stage, blocker.reason)
                        detail("Next Step", blocker.nextStep)
                        detail("Last Activity", blocker.lastActivity)
                    }
                    .glassPanelStyle()
                }
            }
            .padding(16)
        }
    }

    private func detail(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            Text(value)
        }
    }
}

#if os(iOS)
struct SettingsSheet: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ConnectionSettings()
                .containerBackground(.clear, for: .navigation)
                .navigationTitle("Settings")
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done", action: dismiss.callAsFunction)
                    }
                }
        }
    }
}
#endif

struct ConnectionSettings: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Basecamp")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                LabeledContent("Connection") {
                    Label("Disconnected", systemImage: "bolt.slash")
                        .accessibilityIdentifier("connection-status")
                }
                LabeledContent("Workspace", value: "Local fixtures")
                Text("Projects and terminal sessions are local to this app run.")
                    .font(.footnote)
            }
            .glassPanelStyle()
            .padding(16)
        }
    }
}
