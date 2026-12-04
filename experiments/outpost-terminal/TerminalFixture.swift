import Foundation
import GhosttyTerminal

@MainActor
final class TerminalFixture {
    let terminal = TerminalViewState(
        configSource: .none,
        terminalConfiguration: TerminalConfiguration()
            .backgroundOpacity(1)
            .windowPaddingX(10)
            .windowPaddingY(8)
    )

    private static let escape = "\u{1B}"
    private var viewport: InMemoryTerminalViewport?
    private var isAlternate = false
    private var inputNumber = 0
    private var lastInput = "Type or press a special key."

    private lazy var session = InMemoryTerminalSession(
        write: { [weak self] bytes in
            DispatchQueue.main.async { self?.recordInput(bytes) }
        },
        resize: { [weak self] viewport in
            DispatchQueue.main.async { self?.resize(viewport) }
        },
        suppressesPixelOnlyResizes: true
    )

    init() {
        terminal.configuration = TerminalSurfaceOptions(backend: .inMemory(session))
    }

    func replayHistory() {
        isAlternate = false
        inputNumber = 0
        lastInput = "Type or press a special key."
        session.receiveReplay(Data(primaryScreen.utf8))
    }

    func toggleAlternateScreen() {
        isAlternate.toggle()
        if isAlternate {
            session.receive("\(Self.escape)[?1049h" + alternateScreen)
        } else {
            session.receive("\(Self.escape)[?1049l\(Self.escape)[?25h")
        }
    }

    private func resize(_ next: InMemoryTerminalViewport) {
        guard next.columns > 0, next.rows > 0 else { return }
        let previous = viewport
        viewport = next
        if previous == nil {
            session.receive(primaryScreen)
        } else if isAlternate {
            session.receive(alternateScreen)
        } else {
            session.receive("\r\n\(grid)\r\n> ")
        }
    }

    private func recordInput(_ bytes: Data) {
        guard !bytes.isEmpty else { return }
        inputNumber += 1
        let hex = bytes.prefix(8).map { String(format: "%02X", $0) }.joined(separator: " ")
        let suffix = bytes.count > 8 ? " …" : ""
        lastInput = "Input \(inputNumber)  \(hex)\(suffix)"
        if isAlternate, bytes == Data([0x71]) {
            toggleAlternateScreen()
        } else if isAlternate {
            session.receive(alternateScreen)
        } else {
            session.receive("\r\n\(lastInput)\r\n> ")
        }
    }

    private var grid: String {
        guard let viewport else { return "Waiting for terminal size" }
        return "Grid  \(viewport.columns) × \(viewport.rows)"
    }

    private var primaryScreen: String {
        let esc = Self.escape
        let history = (1...100).map { "History \($0)  selectable text\r\n" }.joined()
        return "\(esc)[?1049l\(esc)c\(esc)[3J" + history
            + "\r\n\(esc)[31mRed\(esc)[0m  \(esc)[32mGreen\(esc)[0m  \(esc)[44;97mBlue bg\(esc)[0m\r\n"
            + "\(esc)[1mBold\(esc)[0m  \(esc)[3mItalic\(esc)[0m  \(esc)[4mUnderline\(esc)[0m\r\n"
            + "Unicode  café / e\u{0301} / 日本語 / 🏔️\r\n"
            + "Cells    |12|34|\r\n"
            + "Wide     |界|山|\r\n"
            + "Cursor: [     ]\(esc)[6DOK\(esc)[4C\r\n"
            + "\r\n\(grid)\r\n\(lastInput)\r\n> "
    }

    private var alternateScreen: String {
        let esc = Self.escape
        return "\(esc)[?25l\(esc)[H\(esc)[2J"
            + "\(esc)[1;36mAlternate screen\(esc)[0m\r\n"
            + "\(grid)\r\n\(lastInput)\r\n"
            + "\(esc)[6;1HPress q to return."
    }
}
