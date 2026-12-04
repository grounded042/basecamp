import SwiftUI

@main
struct OutpostApp: App {
    var body: some Scene {
        #if os(macOS)
        mainWindow
            .defaultSize(width: 1050, height: 700)
            .windowToolbarStyle(.unified)
            .defaultLaunchBehavior(.presented)

        Settings {
            ConnectionSettings()
                .frame(width: 440, height: 240)
                .background { TwilightArtwork() }
        }
        #else
        mainWindow
        #endif
    }

    private var mainWindow: some Scene {
        WindowGroup("Outpost") {
            ProjectNavigation()
        }
    }
}

struct ProjectNavigation: View {
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var workspace = Workspace()
    @State private var selectedProject: Project.ID?
    @State private var paths: [Project.ID: [ConversationRoute]] = [:]
    @State private var compactColumn: NavigationSplitViewColumn = .sidebar
    #if os(iOS)
    @State private var showingSettings = false
    #endif
    @State private var showingNewProject = false
    @State private var projectName = ""

    private var compact: Bool { sizeClass == .compact }

    var body: some View {
        NavigationSplitView(preferredCompactColumn: $compactColumn) {
            projectList
                #if os(iOS)
                .containerBackground(for: .navigation) {
                    if compact {
                        Color.clear
                    } else {
                        Color.clear.glassEffect(.regular, in: .rect)
                    }
                }
                .containerBackground(for: .navigationSplitView) { TwilightArtwork() }
                #endif
                .navigationTitle("Projects")
                .navigationSplitViewColumnWidth(min: 220, ideal: 265, max: 360)
                .toolbar {
                    ToolbarItemGroup(placement: .primaryAction) {
                        #if os(iOS)
                        if compact {
                            addProjectButton
                            settingsButton
                        } else {
                            Menu("Project Actions", systemImage: "ellipsis") {
                                addProjectButton
                                settingsButton
                            }
                            .accessibilityIdentifier("project-actions")
                        }
                        #else
                        addProjectButton
                        SettingsLink { Label("Settings", systemImage: "gearshape") }
                        #endif
                    }
                }
        } detail: {
            #if os(macOS)
            detail
                .background {
                    TwilightArtwork()
                        .backgroundExtensionEffect()
                        .ignoresSafeArea()
                }
            #else
            detail
                .containerBackground(.clear, for: .navigation)
            #endif
        }
        .navigationSplitViewStyle(.balanced)
        .onChange(of: selectedProject) { _, project in
            compactColumn = project == nil ? .sidebar : .detail
        }
        #if os(macOS)
        .frame(minWidth: 550, minHeight: 380)
        #endif
        #if os(iOS)
        .sheet(isPresented: $showingSettings) {
            SettingsSheet()
                .presentationBackground { TwilightArtwork() }
        }
        #endif
        .alert("Add Local Project", isPresented: $showingNewProject) {
            TextField("Project name", text: $projectName)
            Button("Add") {
                if let id = workspace.addProject(named: projectName) {
                    selectedProject = id
                }
                projectName = ""
            }
            Button("Cancel", role: .cancel) { projectName = "" }
        }
    }

    @ViewBuilder
    private var detail: some View {
        if let project = workspace.projects.first(where: { $0.id == selectedProject }) {
            let path = Binding(
                get: { paths[project.id, default: []] },
                set: { routes in
                    paths[project.id] = routes
                    if !routes.isEmpty { compactColumn = .detail }
                }
            )
            NavigationStack(path: path) {
                ProjectWorkspace(project: project)
                    .navigationDestination(for: ConversationRoute.self) { route in
                        switch route {
                        case .planning:
                            ConversationView(conversation: workspace.conversation(for: project, route: route),
                                             title: "Project Conversation")
                        case .task(let id):
                            if let task = project.tasks.first(where: { $0.id == id }) {
                                ConversationView(conversation: workspace.conversation(for: project, route: route),
                                                 title: task.title, task: task,
                                                 interrupt: { workspace.interrupt(project: project.id, task: id) },
                                                 cancel: { workspace.cancel(project: project.id, task: id) })
                            }
                        }
                    }
            }
            .id(project.id)
        } else {
            Text("Select a project")
                .font(.headline)
                .padding(.horizontal, 22)
                .padding(.vertical, 14)
                .glassEffect(.regular, in: .capsule)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var addProjectButton: some View {
        Button("Add Project", systemImage: "plus") { showingNewProject = true }
            .keyboardShortcut("n", modifiers: [.command, .shift])
    }

    #if os(iOS)
    private var settingsButton: some View {
        Button("Settings", systemImage: "gearshape") { showingSettings = true }
    }
    #endif

    @ViewBuilder
    private var projectList: some View {
        #if os(iOS)
        if compact {
            ScrollView {
                VStack(spacing: 16) {
                    ForEach(workspace.projects) { project in
                        Button {
                            selectedProject = project.id
                            compactColumn = .detail
                        } label: {
                            GlassTileLabel {
                                ProjectLabel(project: project, compact: true)
                            }
                        }
                        .glassTileStyle()
                        .accessibilityIdentifier("project-\(project.id)")
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
        } else {
            sidebar
        }
        #else
        sidebar
        #endif
    }

    private var sidebar: some View {
        List(selection: $selectedProject) {
            ForEach(workspace.projects) { project in
                NavigationLink(value: project.id) {
                    ProjectLabel(project: project, compact: false)
                }
                .accessibilityIdentifier("project-\(project.id)")
            }
        }
        .listStyle(.sidebar)
        .scrollContentBackground(.hidden)
    }
}

private struct ProjectLabel: View {
    @Environment(\.colorSchemeContrast) private var contrast
    let project: Project
    let compact: Bool

    var body: some View {
        HStack(spacing: compact ? 12 : 8) {
            Image(systemName: project.symbol)
                .font(compact ? .title3 : .body)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(project.name)
                    .font(compact ? .headline : .body)
                Text(project.activity)
                    .font(.caption)
                    .foregroundStyle(contrast == .increased ? .primary : .secondary)
            }
        }
        .frame(minHeight: compact ? 0 : 36, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

struct TwilightArtwork: View {
    var body: some View {
        GeometryReader { geometry in
            Image(.twilightLandscape)
                .resizable()
                .scaledToFill()
                .frame(width: geometry.size.width, height: geometry.size.height)
                .clipped()
        }
        .accessibilityHidden(true)
    }
}

private struct ProjectWorkspace: View {
    let project: Project

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                NavigationLink(value: ConversationRoute.planning) {
                    GlassTileLabel {
                        Label("Project Conversation", systemImage: "terminal")
                            .font(.headline)
                    }
                }
                .glassTileStyle()
                .accessibilityIdentifier("project-conversation")

                Text("Tasks")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                    .padding(.leading, 8)
                if project.tasks.isEmpty {
                    Text("No tasks yet")
                        .glassPanelStyle()
                }
                ForEach(project.tasks) { task in
                    NavigationLink(value: ConversationRoute.task(task.id)) {
                        GlassTileLabel {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(task.title)
                                    .font(.headline)
                                Label(task.state.title, systemImage: task.state.symbol)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .glassTileStyle()
                    .accessibilityIdentifier("task-\(task.id)")
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
        #if os(iOS)
        .containerBackground(.clear, for: .navigation)
        #endif
        .navigationTitle(project.name)
    }
}
