import Foundation
import GhosttyNextKit
#if os(macOS)
import AppKit
#endif

@MainActor
func verifyLiveTerminal(_ model: LiveTerminalModel) async {
    do {
        try await liveCheck("initial attachment") { model.connected }
        guard let terminal = model.terminal, let grid = model.grid else { throw TrialFailure("Terminal missing") }
        let initial = try terminal.text()
        guard initial.contains("HISTORY 01"), initial.contains("READY"),
              let identity = initial.firstMatch(of: /FIXTURE (pid=[0-9]+)/)?.1 else {
            throw TrialFailure("Initial fixture history or identity missing")
        }
        try await liveCheck("main Metal frame") { (terminal.presentedFrame(grid: grid)?.varied ?? 0) > 40 }

        try enterInitialKeys(terminal.view)
        try await liveCheck("ordered live input") {
            try terminal.text().contains("input=32")
        }
        let main = try terminal.text()
        guard try fixtureInputs(main, identity: identity) == ["31", "32"] else {
            throw TrialFailure("Live input was duplicated, dropped or reordered")
        }

        terminal.typeText("a")
        try await liveCheck("red alternate Metal frame") {
            (terminal.presentedFrame(grid: grid)?.red ?? 0) > 1000 &&
            (try? terminal.text(GHOSTTY_POINT_ACTIVE).contains("ALT SCREEN")) == true
        }
        terminal.sendSpecial(.escape)
        terminal.sendSpecial(.tab)
        terminal.sendSpecial(.up)
        terminal.sendSpecial(.interrupt)
        try await liveCheck("special key input") {
            try terminal.text(GHOSTTY_POINT_ACTIVE).contains("input=03")
        }
        let alt = try terminal.text(GHOSTTY_POINT_ACTIVE)
        guard try fixtureInputs(alt, identity: identity) == ["61", "1b", "09", "1b", "4f", "41", "03"] else {
            throw TrialFailure("Unexpected alternate screen key bytes")
        }
        terminal.typeText("?")
        try await liveCheck("canonical Rex query response") {
            try terminal.text(GHOSTTY_POINT_ACTIVE).contains("input=52")
        }
        // The size probe is a barrier through the same input path. Inspect the
        // raw bytes the fixture received for one CSI cursor report.
        terminal.typeText("s")
        try await liveCheck("query response barrier") {
            try terminal.text(GHOSTTY_POINT_ACTIVE).contains("input=73")
        }
        let query = try fixtureInputs(terminal.text(GHOSTTY_POINT_ACTIVE), identity: identity)
        guard let start = query.firstIndex(of: "3f"), query.last == "73",
              let reply = String(bytes: query[(start+1)..<(query.count-1)].compactMap { UInt8($0, radix: 16) },
                                 encoding: .utf8),
              reply.wholeMatch(of: /\u{001B}\[[0-9]+;[0-9]+R/) != nil else {
            throw TrialFailure("Expected exactly one Rex cursor response")
        }
        terminal.typeText("q")
        try await liveCheck("return to main") { try terminal.text(GHOSTTY_POINT_ACTIVE).contains("input=71") }
        print("Live snapshot, Metal frames, ordered input, Escape, Tab, application Up, Ctrl-C and one Rex query reply passed")

        model.disconnect()
        try await Task.sleep(for: .milliseconds(250))
        model.connect()
        try await liveCheck("fresh attachment") { model.connected }
        let restored = try terminal.text()
        guard restored.contains("HISTORY 01"), restored.contains("FIXTURE \(identity)"),
              try fixtureInputs(restored, identity: identity) == ["31", "32", "71"] else {
            throw TrialFailure("Fresh snapshot did not restore the original main screen and history")
        }
        let fit = TerminalGrid(columns: 72, rows: 22)
        model.resize(fit)
        try await liveCheck("ordered host grid") { model.grid == fit }
        terminal.typeText("s")
        try await liveCheck("PTY resize") {
            let text = try terminal.text()
            return text.contains("SIZE 72x22") && text.contains("input=73")
        }
        let resized = try terminal.text()
        guard resized.contains(identity), (try fixtureInputs(resized, identity: identity)).last == "73" else {
            throw TrialFailure("Resized PTY did not answer on the original fixture")
        }
        try await liveCheck("resized Metal frame") { (terminal.presentedFrame(grid: fit)?.varied ?? 0) > 40 }

        model.disconnect()
        print("Fresh attachment restored the original fixture; canonical grid and live PTY report were 72×22")
        print("LIVE RELAY PASS")
        exit(0)
    } catch {
        model.disconnect()
        print("LIVE RELAY FAIL \(error)")
        exit(1)
    }
}

@MainActor
private func liveCheck(_ label: String, _ condition: () throws -> Bool) async throws {
    for _ in 0..<80 {
        if try condition() { return }
        try await Task.sleep(for: .milliseconds(50))
    }
    throw TrialFailure("Timed out waiting for \(label)")
}

private func fixtureInputs(_ text: String, identity: Substring) throws -> [String] {
    let events = text.matches(of: /EVENT ([0-9]+) (pid=[0-9]+) input=([0-9a-f]{2})/)
    guard events.allSatisfy({ $0.2 == identity }),
          zip(events, events.dropFirst()).allSatisfy({ Int($0.1)! < Int($1.1)! }) else {
        throw TrialFailure("Fixture identity or event order changed")
    }
    return events.map { String($0.3) }
}

@MainActor
private func enterInitialKeys(_ view: TerminalHost) throws {
    #if os(macOS)
    guard let window = view.window, window.makeFirstResponder(view) else {
        throw TrialFailure("AppKit terminal view did not take keyboard focus")
    }
    for (text, code): (String, UInt16) in [("1", 0x12), ("2", 0x13)] {
        guard let event = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
                                         timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                                         context: nil, characters: text, charactersIgnoringModifiers: text,
                                         isARepeat: false, keyCode: code) else {
            throw TrialFailure("Could not create AppKit keyboard event")
        }
        window.sendEvent(event)
    }
    #else
    view.insertText("12")
    #endif
}
