import Combine
import Foundation
import SwiftUI

struct RelayConfiguration {
    let url: URL
    let token: String

    init() throws {
        let args = CommandLine.arguments
        guard let p = args.firstIndex(of: "--relay-port"), args.indices.contains(p + 1),
              let port = UInt16(args[p + 1]), port != 0,
              let t = args.firstIndex(of: "--relay-token"), args.indices.contains(t + 1),
              args[t + 1].utf8.count == 32, args[t + 1].utf8.allSatisfy({
                  (48...57).contains($0) || (97...102).contains($0)
              }),
              let url = URL(string: "http://127.0.0.1:\(port)/v1/conversations/fixture/terminal") else {
            throw TrialFailure("Expected a loopback relay port and the synthetic fixture token")
        }
        self.url = url
        self.token = args[t + 1]
    }

    func request(_ operation: String? = nil, lease: String? = nil, body: Data? = nil) -> URLRequest {
        var request = URLRequest(url: operation.map { url.appendingPathComponent($0) } ?? url)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        if let lease {
            request.httpMethod = "POST"
            request.setValue(lease, forHTTPHeaderField: "X-Outpost-Attachment")
            request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
        }
        return request
    }
}

private final class LoopbackDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

private struct RelayFrames {
    var bytes: URLSession.AsyncBytes.AsyncIterator

    mutating func read(_ count: Int) async throws -> Data {
        var data = Data(capacity: count)
        for _ in 0..<count {
            guard let byte = try await bytes.next() else { throw TrialFailure("Relay stream ended") }
            data.append(byte)
        }
        return data
    }

    mutating func next() async throws -> (UInt8, Data) {
        let header = Array(try await read(5))
        let length = header.dropFirst().reduce(0) { ($0 << 8) | Int($1) }
        switch header[0] {
        case 1 where (14...GhosttyTerminal.byteLimit + 4).contains(length),
             2 where (1...65_536).contains(length),
             3 where length == 4:
            return (header[0], try await read(length))
        default:
            throw TrialFailure("Invalid relay frame")
        }
    }
}

private extension TerminalGrid {
    init(_ bytes: Data) throws {
        let prefix = Array(bytes.prefix(4))
        self.init(columns: UInt16(prefix[0]) << 8 | UInt16(prefix[1]),
                  rows: UInt16(prefix[2]) << 8 | UInt16(prefix[3]))
        guard valid else { throw TrialFailure("Relay grid outside experiment limits") }
    }

    var wireBytes: Data {
        Data([UInt8(columns >> 8), UInt8(truncatingIfNeeded: columns),
              UInt8(rows >> 8), UInt8(truncatingIfNeeded: rows)])
    }
}

@MainActor
final class LiveTerminalModel: ObservableObject {
    @Published private(set) var terminal: GhosttyTerminal?
    @Published private(set) var status = "Disconnected"
    @Published private(set) var connected = false
    @Published private(set) var connecting = false
    private(set) var grid: TerminalGrid?
    private var attachment: UUID?
    private var lease: String?
    private var configuration: RelayConfiguration?
    private var session: URLSession?
    private var reader: Task<Void, Never>?
    private var writer: Task<Void, Never>?
    private var pendingResize: TerminalGrid?

    func connect() {
        guard attachment == nil else { return }
        do {
            let configuration = try RelayConfiguration()
            let terminal = try self.terminal ?? GhosttyTerminal()
            self.terminal = terminal
            self.configuration = configuration
            let id = UUID()
            attachment = id
            let options = URLSessionConfiguration.ephemeral
            options.urlCache = nil
            options.urlCredentialStorage = nil
            options.httpShouldSetCookies = false
            options.connectionProxyDictionary = [:]
            options.timeoutIntervalForRequest = 125
            options.timeoutIntervalForResource = 130
            let session = URLSession(configuration: options, delegate: LoopbackDelegate(), delegateQueue: nil)
            self.session = session
            connecting = true
            status = "Connecting"
            reader = Task {
                do {
                    let (bytes, response) = try await session.bytes(for: configuration.request())
                    guard let http = response as? HTTPURLResponse else {
                        throw TrialFailure("Expected a Basecamp relay response")
                    }
                    guard http.statusCode == 200, let lease = http.value(forHTTPHeaderField: "X-Outpost-Attachment") else {
                        throw TrialFailure("Relay attachment failed (HTTP \(http.statusCode))")
                    }
                    var frames = RelayFrames(bytes: bytes.makeAsyncIterator())
                    let (kind, snapshot) = try await frames.next()
                    guard kind == 1 else { throw TrialFailure("Expected an initial snapshot") }
                    let initialGrid = try TerminalGrid(snapshot)
                    guard attachment == id else { return }
                    try await terminal.restore(snapshot.dropFirst(4), grid: initialGrid)
                    guard attachment == id else { return }
                    self.lease = lease
                    setGridStatus(initialGrid)
                    terminal.acceptsInput = true
                    connecting = false
                    connected = true
                    while !Task.isCancelled {
                        let (kind, body) = try await frames.next()
                        guard attachment == id else { return }
                        switch kind {
                        case 2: try await terminal.receive(body)
                        case 3:
                            let hostGrid = try TerminalGrid(body)
                            try await terminal.setGrid(hostGrid)
                            guard attachment == id else { return }
                            setGridStatus(hostGrid)
                        default: throw TrialFailure("Unexpected snapshot on the live stream")
                        }
                    }
                } catch {
                    if attachment == id { disconnect(message: String(describing: error)) }
                }
            }
        } catch {
            status = String(describing: error)
        }
    }

    func disconnect(message: String = "Disconnected") {
        attachment = nil
        lease = nil
        pendingResize = nil
        terminal?.acceptsInput = false
        #if os(iOS)
        terminal?.view.resignFirstResponder()
        #endif
        _ = terminal?.drainInput()
        reader?.cancel()
        reader = nil
        writer?.cancel()
        writer = nil
        session?.invalidateAndCancel()
        session = nil
        connected = false
        connecting = false
        status = message
    }

    private func setGridStatus(_ size: TerminalGrid) {
        grid = size
        status = "Connected · \(size.columns) × \(size.rows)"
    }

    func tick() {
        terminal?.tick()
        guard writer == nil, let terminal, connected else { return }
        let input = terminal.drainInput()
        if input.overflow {
            disconnect(message: "Terminal input queue exceeded its limit")
        } else if !input.bytes.isEmpty {
            send("input", input.bytes)
        } else if let pendingResize {
            self.pendingResize = nil
            send("resize", pendingResize.wireBytes)
        }
    }

    func resize(_ size: TerminalGrid? = nil) {
        guard connected, let grid = size ?? terminal?.viewportGrid(), grid.valid else { return }
        pendingResize = grid
    }

    private func send(_ operation: String, _ body: Data) {
        guard writer == nil, let session, let attachment, let lease, let configuration else { return }
        var request = configuration.request(operation, lease: lease, body: body)
        request.timeoutInterval = 4
        writer = Task {
            do {
                // The relay returns an empty success response and short, fixed errors.
                let (_, response) = try await session.bytes(for: request)
                let status = (response as? HTTPURLResponse)?.statusCode ?? 0
                guard status == 204 else { throw TrialFailure("Terminal command failed (HTTP \(status))") }
                if self.attachment == attachment { writer = nil }
            } catch {
                if self.attachment == attachment { disconnect(message: String(describing: error)) }
            }
        }
    }
}

struct LiveTerminalScreen: View {
    @StateObject private var model = LiveTerminalModel()
    private let clock = Timer.publish(every: 0.04, on: .main, in: .common).autoconnect()

    var body: some View {
        Group {
            if let terminal = model.terminal {
                TerminalView(terminal: terminal)
                    .clipped()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Color.black
            }
        }
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 4) {
                #if os(iOS)
                HStack {
                    Button("Keyboard", systemImage: "keyboard") { model.terminal?.view.becomeFirstResponder() }
                        .labelStyle(.iconOnly)
                    ForEach(GhosttyTerminal.SpecialKey.allCases, id: \.self) { key in
                        Button(key.rawValue) { model.terminal?.sendSpecial(key) }
                    }
                }
                .disabled(!model.connected)
                #endif
                Text(model.status).font(.footnote)
            }
            .padding(8)
            .frame(maxWidth: .infinity)
            .background(.bar)
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                if model.connected || model.connecting {
                    Button("Disconnect", systemImage: "xmark.circle") { model.disconnect() }
                } else {
                    Button("Connect", systemImage: "link") { model.connect() }
                }
                Button("Fit PTY to view", systemImage: "arrow.up.left.and.arrow.down.right") { model.resize() }
                    .disabled(!model.connected)
                Button("Scroll to history", systemImage: "arrow.up.to.line") { model.terminal?.scroll(history: true) }
                Button("Scroll to live output", systemImage: "arrow.down.to.line") { model.terminal?.scroll(history: false) }
            }
        }
        .onReceive(clock) { _ in model.tick() }
        .task {
            model.connect()
            if CommandLine.arguments.contains("--verify-live") { await verifyLiveTerminal(model) }
        }
        .onDisappear { model.disconnect() }
    }
}
