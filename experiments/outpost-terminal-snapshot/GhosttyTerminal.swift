import GhosttyNextKit
import IOSurface
import QuartzCore
import Synchronization
#if os(macOS)
import AppKit
typealias PlatformView = NSView
#else
import UIKit
typealias PlatformView = UIView
#endif

struct TrialFailure: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

struct TerminalScreenState: Equatable {
    let alternate: Bool
    let cursorX: UInt16
    let cursorY: UInt16
    let historyRows: UInt64
}

private final class TerminalWrites: Sendable {
    struct Buffer {
        var bytes = Data()
        var overflow = false
    }

    let buffer = Mutex(Buffer())
}

// Ghostty's output functions share one serial queue. View, input and
// lifecycle operations stay on the main actor.
private struct OutputSurface: @unchecked Sendable {
    let handle: ghostty_surface_t
}

private func runtimeCallbacks() -> ghostty_runtime_config_s {
    ghostty_runtime_config_s(
        userdata: nil, supports_selection_clipboard: false,
        wakeup_cb: { _ in }, action_cb: { _, _, _ in false },
        read_clipboard_cb: { _, _, _, _, _, _ in GHOSTTY_CLIPBOARD_READ_UNAVAILABLE },
        confirm_read_clipboard_cb: { _, _, _, _ in },
        write_clipboard_cb: { _, _, _, _, _ in },
        close_surface_cb: nil)
}

private func recordWrite(_ context: UnsafeMutableRawPointer?, _ bytes: UnsafePointer<CChar>, _ count: UInt) {
    guard let context else { return }
    let sink = Unmanaged<TerminalWrites>.fromOpaque(context).takeUnretainedValue()
    sink.buffer.withLock { buffer in
        guard count <= 1024 - buffer.bytes.count else {
            buffer.overflow = true
            return
        }
        buffer.bytes.append(Data(bytes: bytes, count: Int(count)))
    }
}

@MainActor
final class GhosttyTerminal {
    nonisolated static let byteLimit = 256 * 1024
    private static let initialized = ghostty_init(UInt(CommandLine.argc), CommandLine.unsafeArgv) == GHOSTTY_SUCCESS

    let view = TerminalHost()
    var acceptsInput = false
    private var gridGeneration: UInt64 = 0
    private let app: ghostty_app_t
    private let surface: ghostty_surface_t
    private let writes = TerminalWrites()
    private let output = DispatchQueue(label: "dev.basecamp.outpost.snapshot.output")

    init() throws {
        guard Self.initialized, let config = ghostty_config_new() else {
            throw TrialFailure("Ghostty initialization failed")
        }
        defer { ghostty_config_free(config) }
        Self.configure(config, scrollbackBytes: 65536)
        var callbacks = runtimeCallbacks()
        guard let app = ghostty_app_new(&callbacks, config) else {
            throw TrialFailure("Ghostty app creation failed")
        }
        var options = ghostty_surface_config_new()
        let host = Unmanaged.passUnretained(view).toOpaque()
        #if os(macOS)
        options.platform_tag = GHOSTTY_PLATFORM_MACOS
        options.platform = ghostty_platform_u(macos: ghostty_platform_macos_s(nsview: host))
        #else
        options.platform_tag = GHOSTTY_PLATFORM_IOS
        options.platform = ghostty_platform_u(ios: ghostty_platform_ios_s(uiview: host))
        #endif
        options.io_mode = GHOSTTY_SURFACE_IO_MANUAL_MIRROR
        options.io_write_userdata = Unmanaged.passUnretained(writes).toOpaque()
        options.io_write_cb = recordWrite
        guard let surface = ghostty_surface_new(app, &options) else {
            ghostty_app_free(app)
            throw TrialFailure("Ghostty surface creation failed")
        }
        self.app = app
        self.surface = surface
        view.terminal = self
        ghostty_surface_set_occlusion(surface, true)
        ghostty_surface_set_focus(surface, true)
    }

    isolated deinit {
        ghostty_surface_free(surface)
        ghostty_app_free(app)
    }

    private static func configure(_ config: ghostty_config_t, scrollbackBytes: Int) {
        let settings = "font-size = 9\nscrollback-limit-bytes = \(scrollbackBytes)\ncursor-style-blink = false\n"
        settings.withCString { ghostty_config_load_string(config, $0, UInt(settings.utf8.count), "fixture") }
        ghostty_config_finalize(config)
    }

    func setScrollbackLimit(_ bytes: Int) throws {
        guard let config = ghostty_config_new() else { throw TrialFailure("Ghostty configuration failed") }
        defer { ghostty_config_free(config) }
        Self.configure(config, scrollbackBytes: bytes)
        ghostty_surface_update_config(surface, config)
    }

    func tick() {
        ghostty_app_tick(app)
    }

    func layout(scale: Double, width: Double, height: Double) {
        guard width > 0, height > 0 else { return }
        ghostty_surface_set_content_scale(surface, scale, scale)
        ghostty_surface_set_size(surface, UInt32(width * scale), UInt32(height * scale))
    }

    private func inOrder<T: Sendable>(_ work: @escaping @Sendable (ghostty_surface_t) -> T) async -> T {
        let reference = OutputSurface(handle: surface)
        let result = await withCheckedContinuation { continuation in
            output.async { continuation.resume(returning: work(reference.handle)) }
        }
        withExtendedLifetime(self) {}
        return result
    }

    func restore(_ snapshot: Data, grid: TerminalGrid = TerminalGrid(columns: 80, rows: 24)) async throws {
        guard snapshot.count <= Self.byteLimit else { throw TrialFailure("Snapshot exceeds 256 KiB") }
        let envelope = Array(snapshot.prefix(10))
        guard envelope.count == 10, envelope.prefix(8).elementsEqual("GHOSTSNP".utf8) else {
            throw TrialFailure("Invalid snapshot envelope")
        }
        let version = UInt16(envelope[8]) | (UInt16(envelope[9]) << 8)
        guard version == ghostty_surface_snapshot_version() else {
            throw TrialFailure("Unsupported GHOSTSNP version \(version)")
        }
        gridGeneration += 1
        let generation = gridGeneration
        let restored = await inOrder { handle in
            guard ghostty_surface_set_grid(handle, grid.columns, grid.rows, generation) else { return false }
            let accepted = snapshot.withUnsafeBytes { buffer in
                ghostty_surface_restore_snapshot(handle, buffer.bindMemory(to: UInt8.self).baseAddress,
                                                 buffer.count, GHOSTTY_SURFACE_SNAPSHOT_COMPLETE)
            }
            // COMPLETE accepts READY with partial history for streaming callers.
            // A completed restore has reached FINISH, so HISTORY is now refused.
            return accepted && !ghostty_surface_restore_snapshot(handle, nil, 0, GHOSTTY_SURFACE_SNAPSHOT_HISTORY)
        }
        let actual = ghostty_surface_grid(surface)
        guard restored, actual.locked, actual.columns == grid.columns, actual.rows == grid.rows else {
            throw TrialFailure("Ghostty did not finish restoring the announced snapshot grid")
        }
    }

    func setGrid(_ grid: TerminalGrid) async throws {
        gridGeneration += 1
        let generation = gridGeneration
        guard await inOrder({ ghostty_surface_set_grid($0, grid.columns, grid.rows, generation) }) else {
            throw TrialFailure("Ghostty refused the host grid")
        }
    }

    func viewportGrid() -> TerminalGrid? {
        let size = ghostty_surface_size(surface)
        let grid = TerminalGrid(columns: size.columns, rows: size.rows)
        return grid.valid ? grid : nil
    }

    func receive(_ bytes: Data) async throws {
        guard !bytes.isEmpty, bytes.count <= Self.byteLimit else { throw TrialFailure("Invalid output size") }
        await inOrder { handle in
            bytes.withUnsafeBytes { buffer in
                guard let address = buffer.bindMemory(to: CChar.self).baseAddress else { return }
                ghostty_surface_process_output(handle, address, UInt(buffer.count))
            }
        }
    }

    func state() async throws -> TerminalScreenState {
        let state = await inOrder { handle -> TerminalScreenState? in
            var header = ghostty_surface_screen_digest_s()
            var rows = [UInt64](repeating: 0, count: 24)
            var historyRows: UInt64 = 0
            var history = [UInt8](repeating: 0, count: Int(GHOSTTY_SURFACE_HISTORY_DIGEST_LEN))
            guard ghostty_surface_screen_digest(handle, &header, &rows, rows.count),
                  header.columns == 80, header.rows == 24,
                  ghostty_surface_history_digest(handle, &historyRows, &history, history.count) else { return nil }
            return TerminalScreenState(alternate: header.alternate, cursorX: header.cursor_x,
                                       cursorY: header.cursor_y, historyRows: historyRows)
        }
        guard let state else { throw TrialFailure("Could not read the canonical screen state") }
        return state
    }

    func text(_ area: ghostty_point_tag_e = GHOSTTY_POINT_SCREEN) throws -> String {
        let selection = ghostty_selection_s(
            top_left: ghostty_point_s(tag: area, coord: GHOSTTY_POINT_COORD_TOP_LEFT, x: 0, y: 0),
            bottom_right: ghostty_point_s(tag: area, coord: GHOSTTY_POINT_COORD_BOTTOM_RIGHT, x: 0, y: 0),
            rectangle: false)
        var text = ghostty_text_s()
        guard ghostty_surface_read_text(surface, selection, &text) else {
            throw TrialFailure("Could not read renderer text")
        }
        defer { ghostty_surface_free_text(surface, &text) }
        guard let bytes = text.text else { return "" }
        return String(decoding: UnsafeRawBufferPointer(start: bytes, count: Int(text.text_len)), as: UTF8.self)
    }

    func drainInput() -> (bytes: Data, overflow: Bool) {
        writes.buffer.withLock { buffer in
            defer { buffer = TerminalWrites.Buffer() }
            return (buffer.bytes, buffer.overflow)
        }
    }

    func takeWrites() -> Data { drainInput().bytes }

    func typeText(_ text: String) {
        text.withCString { ghostty_surface_text_input(surface, $0, UInt(text.utf8.count)) }
    }

    func samplePaste() {
        "probe".withCString { ghostty_surface_paste_text(surface, $0, 5) }
    }

    func sampleCursorUp() { sendSpecial(.up) }

    enum SpecialKey: String, CaseIterable {
        case escape = "Esc", tab = "Tab", up = "↑", down = "↓", left = "←", right = "→", interrupt = "Ctrl-C"

        var code: UInt32 {
            #if os(macOS)
            switch self {
            case .escape: 0x35
            case .tab: 0x30
            case .up: 0x7e
            case .down: 0x7d
            case .left: 0x7b
            case .right: 0x7c
            case .interrupt: 0x08
            }
            #else
            switch self {
            case .escape: 0x29
            case .tab: 0x2b
            case .up: 0x52
            case .down: 0x51
            case .left: 0x50
            case .right: 0x4f
            case .interrupt: 0x06
            }
            #endif
        }
    }

    func sendSpecial(_ key: SpecialKey) {
        _ = sendKey(code: key.code, mods: key == .interrupt ? GHOSTTY_MODS_CTRL : GHOSTTY_MODS_NONE,
                    text: key == .interrupt ? "c" : nil, unshifted: key == .interrupt ? 99 : 0)
    }

    func sendKey(code: UInt32, mods: ghostty_input_mods_e = GHOSTTY_MODS_NONE,
                 consumed: ghostty_input_mods_e = GHOSTTY_MODS_NONE,
                 text: String? = nil, unshifted: UInt32 = 0, repeating: Bool = false) -> Bool {
        var event = ghostty_input_key_s(
            action: repeating ? GHOSTTY_ACTION_REPEAT : GHOSTTY_ACTION_PRESS,
            mods: mods, consumed_mods: consumed, keycode: code,
            text: nil, unshifted_codepoint: unshifted, composing: false)
        guard let text else { return ghostty_surface_key(surface, event) }
        return text.withCString {
            event.text = $0
            return ghostty_surface_key(surface, event)
        }
    }

    func scroll(history: Bool) {
        let action = history ? "scroll_to_top" : "scroll_to_bottom"
        _ = action.withCString { ghostty_surface_binding_action(surface, $0, UInt(action.utf8.count)) }
    }

    // Read the renderer's presented Metal IOSurface, which is also used
    // for the on-screen native view on both Apple platforms.
    func presentedFrame(grid: TerminalGrid = TerminalGrid(columns: 80, rows: 24)) -> (red: Int, varied: Int)? {
        ghostty_surface_refresh(surface)
        var columns: UInt16 = 0
        var rows: UInt16 = 0
        guard ghostty_surface_drawn_grid(surface, &columns, &rows), columns == grid.columns, rows == grid.rows,
              let contents = view.rendererLayer?.contents, CFGetTypeID(contents as CFTypeRef) == IOSurfaceGetTypeID()
        else { return nil }
        let frame = contents as! IOSurfaceRef
        guard IOSurfaceLock(frame, .readOnly, nil) == 0 else { return nil }
        defer { IOSurfaceUnlock(frame, .readOnly, nil) }
        let stride = IOSurfaceGetBytesPerRow(frame)
        let base = IOSurfaceGetBaseAddress(frame).assumingMemoryBound(to: UInt8.self)
        var red = 0
        var varied = 0
        for y in Swift.stride(from: 0, to: IOSurfaceGetHeight(frame), by: 4) {
            for x in Swift.stride(from: 0, to: IOSurfaceGetWidth(frame), by: 4) {
                let pixel = base + y * stride + x * 4
                // Display P3 conversion can put sRGB red above zero in the
                // other channels. Compare separation between channels.
                let r = Int(pixel[2])
                if r > 150, r > Int(pixel[1]) + 100, r > Int(pixel[0]) + 100 { red += 1 }
                if pixel[0] != base[0] || pixel[1] != base[1] || pixel[2] != base[2] { varied += 1 }
            }
        }
        return (red, varied)
    }
}

final class TerminalHost: PlatformView {
    weak var terminal: GhosttyTerminal?

    #if os(macOS)
    var rendererLayer: CALayer? { layer }
    override var acceptsFirstResponder: Bool { terminal?.acceptsInput == true }

    override func mouseDown(with event: NSEvent) {
        window?.makeFirstResponder(self)
    }

    override func keyDown(with event: NSEvent) {
        guard let terminal, terminal.acceptsInput else { super.keyDown(with: event); return }
        let flags = event.modifierFlags
        var mods = GHOSTTY_MODS_NONE.rawValue
        if flags.contains(.shift) { mods |= GHOSTTY_MODS_SHIFT.rawValue }
        if flags.contains(.option) { mods |= GHOSTTY_MODS_ALT.rawValue }
        if flags.contains(.control) { mods |= GHOSTTY_MODS_CTRL.rawValue }
        if flags.contains(.command) { mods |= GHOSTTY_MODS_SUPER.rawValue }
        let raw = event.characters(byApplyingModifiers: flags.subtracting(.control)) ?? event.characters
        let scalar = raw?.unicodeScalars.first?.value ?? 0
        let hasText = scalar >= 0x20 && scalar != 0x7f && !(0xf700...0xf8ff).contains(scalar)
        let unshifted = event.characters(byApplyingModifiers: [])?.unicodeScalars.first?.value ?? 0
        if !terminal.sendKey(code: UInt32(event.keyCode), mods: ghostty_input_mods_e(rawValue: mods),
                             consumed: ghostty_input_mods_e(rawValue: mods & (GHOSTTY_MODS_SHIFT.rawValue | GHOSTTY_MODS_ALT.rawValue)),
                             text: hasText ? raw : nil, unshifted: unshifted, repeating: event.isARepeat) {
            super.keyDown(with: event)
        }
    }

    override func layout() {
        super.layout()
        resizeSurface()
    }

    override func viewDidChangeBackingProperties() {
        super.viewDidChangeBackingProperties()
        resizeSurface()
    }

    private func resizeSurface() {
        guard let window else { return }
        terminal?.layout(scale: window.backingScaleFactor, width: bounds.width, height: bounds.height)
    }
    #else
    var rendererLayer: CALayer? { layer.sublayers?.first }
    override var canBecomeFirstResponder: Bool { terminal?.acceptsInput == true }
    var hasText: Bool { true }

    func insertText(_ text: String) {
        guard terminal?.acceptsInput == true else { return }
        terminal?.typeText(text)
    }

    func deleteBackward() {
        guard terminal?.acceptsInput == true else { return }
        _ = terminal?.sendKey(code: 0x2a)
    }

    override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        guard let terminal, terminal.acceptsInput else { super.pressesBegan(presses, with: event); return }
        let remaining = presses.filter { press in
            guard let key = press.key, let special = GhosttyTerminal.SpecialKey.allCases.first(where: {
                $0.code == key.keyCode.rawValue && ($0 != .interrupt || key.modifierFlags.contains(.control))
            }) else { return true }
            terminal.sendSpecial(special)
            return false
        }
        if !remaining.isEmpty { super.pressesBegan(remaining, with: event) }
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        guard let scale = window?.windowScene?.screen.scale else { return }
        terminal?.layout(scale: scale, width: bounds.width, height: bounds.height)
    }
    #endif
}


#if os(iOS)
extension TerminalHost: UIKeyInput {}
#endif

struct TerminalGrid: Equatable {
    let columns: UInt16
    let rows: UInt16

    var valid: Bool { (1...240).contains(columns) && (1...120).contains(rows) }
}
