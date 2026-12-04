import Foundation
import GhosttyNextKit

@MainActor
struct SnapshotTrial {
    let terminal: GhosttyTerminal
    let directory: URL

    func run(status: (String) -> Void) async throws {
        let main = try read("main.snp")
        let alternate = try read("alternate.snp")

        var wrongVersion = main
        wrongVersion[8] = 255
        try await rejects(wrongVersion, "unsupported version")
        try await rejects(main.prefix(16), "truncated READY")
        try await rejects(main.dropLast(), "incomplete HISTORY")
        try await rejects(Data(repeating: 0, count: GhosttyTerminal.byteLimit + 1), "oversized snapshot")
        try terminal.setScrollbackLimit(0)
        try await terminal.restore(main)
        let trimmed = try await terminal.state()
        try require(trimmed.historyRows == 0, "zero scrollback limit was not enforced during restore")
        try require(terminal.text(GHOSTTY_POINT_ACTIVE).contains("READY"), "scrollback limit erased the active screen")
        try terminal.setScrollbackLimit(65536)

        status("Main snapshot")
        try await terminal.restore(main)
        let initial = try await terminal.state()
        try require(!initial.alternate && initial.cursorX == 0 && initial.cursorY == 23 && initial.historyRows > 0,
                    "main screen, cursor or history did not restore")
        let screen = try terminal.text()
        try require(screen.contains("HISTORY 01") && screen.contains("HISTORY 40") && screen.contains("e\u{301} 界"),
                    "main screen or restored Unicode history was missing")
        try await waitForFrame(red: false)
        terminal.scroll(history: true)
        try await waitForText("HISTORY 01", in: GHOSTTY_POINT_VIEWPORT)
        terminal.scroll(history: false)
        try await waitForText("READY", in: GHOSTTY_POINT_VIEWPORT)
        try require(terminal.takeWrites().isEmpty, "restore generated terminal replies")
        print("Main snapshot restored, cursor \(initial.cursorX),\(initial.cursorY), \(initial.historyRows) history rows")

        status("Main live output")
        try await terminal.receive(read("main.live"))
        try expectInputs(["73", "31", "32"], in: terminal.text())
        print("Main live events rendered once in order")

        status("Fresh alternate attachment")
        try await terminal.restore(alternate)
        let alt = try await terminal.state()
        try require(alt.alternate && alt.cursorX == 0 && alt.cursorY == 3 && alt.historyRows > 0,
                    "alternate screen, cursor or suspended main history did not restore")
        let active = try terminal.text(GHOSTTY_POINT_ACTIVE)
        try require(active.contains("ALT SCREEN") && !active.contains("HISTORY"), "alternate screen contents differ")
        try expectInputs(["61", "70"], in: active)
        try await waitForFrame(red: true)
        try require(terminal.takeWrites().isEmpty, "alternate restore generated terminal replies")
        terminal.samplePaste()
        try require(terminal.takeWrites() == Data("\u{1b}[200~probe\u{1b}[201~".utf8),
                    "bracketed paste mode did not restore")
        terminal.sampleCursorUp()
        try require(terminal.takeWrites() == Data("\u{1b}OA".utf8), "application cursor keys did not restore")
        print("Fresh alternate snapshot rendered, cursor \(alt.cursorX),\(alt.cursorY), paste and cursor-key modes active")

        status("Continuation and terminal query")
        try await terminal.receive(read("continuation.live"))
        let continued = try await terminal.state()
        let rows = try terminal.text(GHOSTTY_POINT_ACTIVE).components(separatedBy: .newlines)
        try require(rows.count > 5 && rows[5].hasPrefix("          SPLIT-CURSOR") &&
                    continued.cursorX == 0 && continued.cursorY == 7,
                    "cursor placement did not survive the escape split across the snapshot")
        try await terminal.receive(read("query.live"))
        try expectInputs(["61", "70", "66", "3f"], in: terminal.text(GHOSTTY_POINT_ACTIVE))
        try require(terminal.takeWrites().isEmpty, "viewer duplicated the host cursor response")
        print("Split CUP placed text at row 6, column 11. Viewer emitted no cursor response")

        status("Main screen resumed")
        try await terminal.receive(read("return.live"))
        let returned = try await terminal.state()
        let finalText = try terminal.text()
        try require(!returned.alternate && finalText.contains("HISTORY 01") && finalText.contains("SIZE 80x24"),
                    "main screen, history or canonical grid was lost")
        try expectInputs(["73", "31", "32", "78", "71", "73"], in: finalText)
        try require(terminal.takeWrites().isEmpty, "viewer wrote during live output")
        terminal.samplePaste()
        try require(terminal.takeWrites() == Data("probe".utf8), "paste mode did not reset on main screen")
        terminal.sampleCursorUp()
        try require(terminal.takeWrites() == Data("\u{1b}[A".utf8), "cursor-key mode did not reset on main screen")
        try await waitForFrame(red: false)
        print("Main screen and history returned. Offline event and follow-up rendered once in order")
    }

    private func read(_ name: String) throws -> Data {
        let file = try FileHandle(forReadingFrom: directory.appendingPathComponent(name))
        defer { try? file.close() }
        guard let bytes = try file.read(upToCount: GhosttyTerminal.byteLimit + 1),
              !bytes.isEmpty, bytes.count <= GhosttyTerminal.byteLimit else {
            throw TrialFailure("Fixture file \(name) is empty or exceeds 256 KiB")
        }
        return bytes
    }

    private func require(_ condition: @autoclosure () throws -> Bool, _ failure: String) throws {
        guard try condition() else { throw TrialFailure(failure) }
    }

    private func rejects(_ snapshot: Data, _ label: String) async throws {
        do {
            try await terminal.restore(snapshot)
        } catch is TrialFailure {
            return
        }
        throw TrialFailure("Accepted \(label)")
    }

    private func expectInputs(_ expected: [String], in text: String) throws {
        let events = text.matches(of: /EVENT ([0-9]+) pid=([0-9]+) input=([0-9a-f]{2})/)
        let ordered = zip(events, events.dropFirst()).allSatisfy { previous, next in
            previous.1 < next.1 && previous.2 == next.2
        }
        try require(ordered && events.map { String($0.3) } == expected,
                    "Renderer expected inputs \(expected), saw \(events.map { String($0.3) })")
    }

    private func waitForText(_ text: String, in area: ghostty_point_tag_e) async throws {
        for _ in 0..<30 {
            if try terminal.text(area).contains(text) { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw TrialFailure("Expected \(text) in the viewport")
    }

    private func waitForFrame(red: Bool) async throws {
        var last = "no 80×24 IOSurface"
        for _ in 0..<50 {
            if let frame = terminal.presentedFrame() {
                last = "\(frame.red) red samples, \(frame.varied) varied samples"
                if frame.varied > 40, red ? frame.red > 1000 : frame.red < 50 { return }
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw TrialFailure("Native Metal frame lacked the expected \(red ? "red alternate" : "main") screen (\(last))")
    }
}
