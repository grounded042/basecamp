import XCTest

final class OutpostUITests: XCTestCase {
    @MainActor
    func testWorkspaceTerminalAndTaskActions() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launch()
        #if os(macOS)
        app.activate()
        #endif

        XCTAssertTrue(element("project-basecamp", in: app).waitForExistence(timeout: 8))
        capture("Projects", in: app)
        activate(element("project-basecamp", in: app))
        XCTAssertTrue(element("project-conversation", in: app).waitForExistence(timeout: 5))
        capture("Workspace", in: app)
        activate(element("project-conversation", in: app))
        let terminal = element("conversation-terminal", in: app)
        XCTAssertTrue(terminal.waitForExistence(timeout: 8))
        activate(terminal)
        #if os(macOS)
        terminal.typeText("fixture\r")
        #else
        app.typeText("fixture\n")
        #endif
        let response = NSPredicate(format: "value CONTAINS %@", "Fixture received: fixture")
        expectation(for: response, evaluatedWith: terminal)
        waitForExpectations(timeout: 8)
        capture("Terminal", in: app)
        #if os(iOS)
        let hideKeyboard = app.buttons["hide-terminal-keyboard"]
        activate(hideKeyboard)
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5))
        activate(app.buttons["show-terminal-keyboard"])
        activate(hideKeyboard)
        #endif

        backToWorkspace(in: app)
        activate(element("task-terminal-workspace", in: app))
        activate(element("task-actions", in: app))
        activate(action("Review Details", in: app))
        XCTAssertTrue(element("fixture-pr", in: app).exists)
        capture("Review", in: app)
        activate(app.buttons["Done"])

        backToWorkspace(in: app)
        activate(element("task-publishing-preflight", in: app))
        activate(element("task-actions", in: app))
        activate(action("Blocker Details", in: app))
        XCTAssertTrue(app.staticTexts["Run the signing preflight from an unlocked owner session."].exists)
        capture("Blocked", in: app)
        activate(app.buttons["Done"])

        backToWorkspace(in: app)
        activate(element("task-transcript-export", in: app))
        activate(element("task-actions", in: app))
        activate(action("Interrupt", in: app))
        let interrupted = NSPredicate(format: "value CONTAINS %@", "Local task interrupted.")
        expectation(for: interrupted, evaluatedWith: terminal)
        waitForExpectations(timeout: 5)

        backToWorkspace(in: app)
        activate(element("project-conversation", in: app))
        expectation(for: response, evaluatedWith: terminal)
        waitForExpectations(timeout: 5)

        backToWorkspace(in: app)
        #if os(iOS)
        if element("project-actions", in: app).exists {
            activate(element("project-actions", in: app))
        } else if !app.buttons["Settings"].exists {
            activate(app.buttons.matching(identifier: "BackButton").firstMatch)
        }
        #endif
        activate(app.buttons["Settings"])
        XCTAssertTrue(element("connection-status", in: app).waitForExistence(timeout: 5))
        capture("Settings", in: app)
    }

    @MainActor
    private func capture(_ name: String, in app: XCUIApplication) {
        let attachment = XCTAttachment(screenshot: app.windows.firstMatch.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    @MainActor
    private func action(_ title: String, in app: XCUIApplication) -> XCUIElement {
        #if os(macOS)
        app.menuItems[title]
        #else
        app.buttons[title]
        #endif
    }

    @MainActor
    private func backToWorkspace(in app: XCUIApplication) {
        #if os(macOS)
        activate(app.toolbars.buttons["Back"])
        #else
        activate(app.buttons.matching(identifier: "BackButton").firstMatch)
        #endif
    }

    @MainActor
    private func element(_ id: String, in app: XCUIApplication) -> XCUIElement {
        app.descendants(matching: .any).matching(identifier: id).firstMatch
    }

    @MainActor
    private func activate(_ element: XCUIElement, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout: 5), "Missing \(element)", file: file, line: line)
        #if os(macOS)
        element.click()
        #else
        element.tap()
        #endif
    }
}
