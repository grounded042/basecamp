import Foundation
import Observation

struct Project: Identifiable {
    let id: String
    let name: String
    let symbol: String
    let planningNote: String
    var tasks: [ProjectTask]

    var activity: String {
        let attention = tasks.filter { $0.state == .review || $0.state == .blocked }.count
        if attention == 1 { return "1 task needs attention" }
        if attention > 1 { return "\(attention) tasks need attention" }
        if tasks.contains(where: { $0.state == .working }) { return "Work in progress" }
        return tasks.isEmpty ? "No tasks yet" : "No tasks need attention"
    }
}

struct ProjectTask: Identifiable {
    let id: String
    let title: String
    var state: TaskState
    let transcript: [String]
    var review: Review?
    var blocker: Blocker?
}

enum TaskState {
    case queued, working, review, blocked, completed, interrupted, canceled

    var title: String {
        switch self {
        case .queued: "Queued"
        case .working: "Working"
        case .review: "Ready for review"
        case .blocked: "Blocked"
        case .completed: "Completed"
        case .interrupted: "Interrupted"
        case .canceled: "Canceled"
        }
    }

    var symbol: String {
        switch self {
        case .queued: "clock"
        case .working: "circle.dotted"
        case .review: "checkmark.seal"
        case .blocked: "exclamationmark.triangle"
        case .completed: "checkmark.circle"
        case .interrupted: "pause.circle"
        case .canceled: "xmark.circle"
        }
    }
}

struct Review {
    let summary: String
    let verification: String
    let pullRequest: URL
}

struct Blocker {
    let stage: String
    let reason: String
    let nextStep: String
    let lastActivity: String
}

enum ConversationRoute: Hashable {
    case planning
    case task(ProjectTask.ID)
}

@MainActor
@Observable
final class Workspace {
    private(set) var projects = Project.fixtures
    private var nextProjectNumber = 1
    private var conversations: [Project.ID: [ConversationRoute: FixtureConversation]] = [:]

    func addProject(named name: String) -> Project.ID? {
        let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !title.isEmpty else { return nil }
        let id = "local-\(nextProjectNumber)"
        nextProjectNumber += 1
        projects.append(Project(id: id, name: title, symbol: "folder",
                                planningNote: "Start outlining this project's goals.", tasks: []))
        return id
    }

    func conversation(for project: Project, route: ConversationRoute) -> FixtureConversation {
        if let existing = conversations[project.id]?[route] { return existing }
        let title: String
        let lines: [String]
        switch route {
        case .planning:
            title = "Planning / \(project.name)"
            lines = [project.planningNote]
        case .task(let id):
            let task = project.tasks.first { $0.id == id }
            title = task?.title ?? "Task"
            lines = task?.transcript ?? []
        }
        let conversation = FixtureConversation(title: title, lines: lines)
        conversations[project.id, default: [:]][route] = conversation
        return conversation
    }

    @discardableResult
    func interrupt(project: Project.ID, task: ProjectTask.ID) -> Bool {
        update(project: project, task: task, allowed: [.working], state: .interrupted)
    }

    func cancel(project: Project.ID, task: ProjectTask.ID) {
        update(project: project, task: task, allowed: [.working, .queued, .blocked, .interrupted], state: .canceled)
    }

    @discardableResult
    private func update(project: Project.ID, task: ProjectTask.ID, allowed: [TaskState], state: TaskState) -> Bool {
        guard let p = projects.firstIndex(where: { $0.id == project }),
              let t = projects[p].tasks.firstIndex(where: { $0.id == task }),
              allowed.contains(projects[p].tasks[t].state) else { return false }
        let conversation = conversation(for: projects[p], route: .task(task))
        projects[p].tasks[t].state = state
        conversation.addEvent("Local task \(state.title.lowercased()).")
        return true
    }
}

private extension Project {
    static let fixtures = [
        Project(
            id: "basecamp", name: "Basecamp", symbol: "folder",
            planningNote: "The current slice is the native Outpost workspace. Keep terminal sessions local during review.",
            tasks: [
                ProjectTask(
                    id: "terminal-workspace", title: "Native terminal workspace", state: .review,
                    transcript: ["The workspace fixture is ready for human review.", "Build and navigation checks are recorded in the fixture PR."],
                    review: Review(
                        summary: "Adds the project workspace and its terminal-first conversations.",
                        verification: "Fixture report: build and navigation checks passed.",
                        pullRequest: URL(string: "https://example.com/basecamp/pull/42")!
                    )
                ),
                ProjectTask(
                    id: "publishing-preflight", title: "Publishing preflight", state: .blocked,
                    transcript: ["Publisher preflight reached the signing identity check.", "The owner signing session is locked."],
                    blocker: Blocker(
                        stage: "Signing preflight",
                        reason: "The draft publisher could not access its signing identity while the owner session was locked.",
                        nextStep: "Run the signing preflight from an unlocked owner session.",
                        lastActivity: "09:20 UTC · Signing check stopped"
                    )
                ),
                ProjectTask(
                    id: "transcript-export", title: "Transcript export", state: .working,
                    transcript: ["The fixture is checking transcript ordering.", "Inspect the sample history or send a line of input."]
                )
            ]
        ),
        Project(
            id: "field-notes", name: "Field Notes", symbol: "book.closed",
            planningNote: "Outline the next field journal and its export format.",
            tasks: [
                ProjectTask(
                    id: "journal-export", title: "Journal export", state: .completed,
                    transcript: ["Exported the sample journal.", "The local fixture completed."]
                )
            ]
        ),
        Project(
            id: "trail-map", name: "Trail Map", symbol: "map",
            planningNote: "Review the trail data and choose the first offline map.",
            tasks: []
        )
    ]
}
