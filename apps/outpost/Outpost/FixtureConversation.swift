import Foundation

// A bounded local echo fixture. Its text and input never leave this process.
@MainActor
final class FixtureConversation {
    private let title: String
    private var lines: [String]
    private var draft = ""

    init(title: String, lines: [String]) {
        self.title = title
        self.lines = lines
    }

    var replay: Data {
        var text = "\u{1B}[1;36mOutpost local fixture\u{1B}[0m\r\n\(clean(title))\r\n\r\n"
        text += lines.map { clean($0) + "\r\n\r\n" }.joined()
        text += "> " + draft
        return Data(text.utf8)
    }

    func addEvent(_ line: String) {
        lines.append(line)
        if lines.count > 100 { lines.removeFirst(lines.count - 100) }
    }

    func input(_ bytes: Data) -> Data {
        let string = String(decoding: bytes, as: UTF8.self)
        if let key = Self.keys[string] {
            if string == "\u{03}" { draft = "" }
            return Data("\r\n\(key)\r\n> \(draft)".utf8)
        }

        var output = ""
        for character in string.replacingOccurrences(of: "\r\n", with: "\n") {
            if character == "\r" || character == "\n" {
                if !draft.isEmpty {
                    let message = "Fixture received: \(draft)"
                    addEvent(message)
                    output += "\r\n\(message)"
                    draft = ""
                }
                output += "\r\n> "
            } else if character == "\u{7f}" || character == "\u{08}" {
                guard draft.popLast() != nil else { continue }
                output += "\r\n> \(draft)"
            } else if clean(String(character)) == String(character), draft.utf8.count + String(character).utf8.count <= 512 {
                draft.append(character)
                output.append(character)
            }
        }
        return Data(output.utf8)
    }

    private func clean(_ text: String) -> String {
        String(text.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
    }

    private static let keys = [
        "\u{1B}": "Escape",
        "\t": "Tab",
        "\u{1B}[A": "Up", "\u{1B}[B": "Down", "\u{1B}[C": "Right", "\u{1B}[D": "Left",
        "\u{03}": "Input interrupted"
    ]
}
