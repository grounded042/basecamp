// Native GhosttyNextKit mirror adapted from the committed snapshot and relay experiments.
import Foundation
import GhosttyNextKit
import Synchronization
#if os(macOS)
import AppKit
typealias PlatformView = NSView
#else
import UIKit
typealias PlatformView = UIView
#endif

struct TerminalFailure: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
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
    private let app: ghostty_app_t
    private let surface: ghostty_surface_t
    private let writes = TerminalWrites()
    private let output = DispatchQueue(label: "dev.basecamp.outpost.terminal.output")

    init() throws {
        guard Self.initialized, let config = ghostty_config_new() else {
            throw TerminalFailure("Ghostty initialization failed")
        }
        defer { ghostty_config_free(config) }
        Self.configure(config)
        var callbacks = runtimeCallbacks()
        guard let app = ghostty_app_new(&callbacks, config) else {
            throw TerminalFailure("Ghostty app creation failed")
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
            throw TerminalFailure("Ghostty surface creation failed")
        }
        self.app = app
        self.surface = surface
        view.terminal = self
        view.prepareForInput()
        ghostty_surface_set_occlusion(surface, true)
        ghostty_surface_set_focus(surface, true)
    }

    isolated deinit {
        ghostty_surface_free(surface)
        ghostty_app_free(app)
    }

    private static func configure(_ config: ghostty_config_t) {
        let settings = """
        font-size = 11
        background = #101820
        foreground = #E8E4DC
        background-opacity = 1
        window-padding-x = 10
        window-padding-y = 8
        scrollback-limit-bytes = 131072
        cursor-style-blink = false

        """
        settings.withCString { ghostty_config_load_string(config, $0, UInt(settings.utf8.count), "Outpost") }
        ghostty_config_finalize(config)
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

    func receive(_ bytes: Data) async throws {
        guard !bytes.isEmpty, bytes.count <= Self.byteLimit else { throw TerminalFailure("Invalid output size") }
        await inOrder { handle in
            bytes.withUnsafeBytes { buffer in
                guard let address = buffer.bindMemory(to: CChar.self).baseAddress else { return }
                ghostty_surface_process_output(handle, address, UInt(buffer.count))
            }
        }
    }

    func text(_ area: ghostty_point_tag_e = GHOSTTY_POINT_SCREEN) throws -> String {
        let selection = ghostty_selection_s(
            top_left: ghostty_point_s(tag: area, coord: GHOSTTY_POINT_COORD_TOP_LEFT, x: 0, y: 0),
            bottom_right: ghostty_point_s(tag: area, coord: GHOSTTY_POINT_COORD_BOTTOM_RIGHT, x: 0, y: 0),
            rectangle: false)
        var text = ghostty_text_s()
        guard ghostty_surface_read_text(surface, selection, &text) else {
            throw TerminalFailure("Could not read renderer text")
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

    func typeText(_ text: String) {
        text.withCString { ghostty_surface_text_input(surface, $0, UInt(text.utf8.count)) }
    }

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

    func scroll(x: Double, y: Double) {
        ghostty_surface_mouse_scroll(surface, x, y, 0)
    }
}

final class TerminalHost: PlatformView {
    weak var terminal: GhosttyTerminal?

    func prepareForInput() {
        #if os(macOS)
        setAccessibilityElement(true)
        setAccessibilityRole(.textArea)
        setAccessibilityLabel("Conversation terminal")
        setAccessibilityIdentifier("conversation-terminal")
        #else
        isAccessibilityElement = true
        accessibilityLabel = "Conversation terminal"
        accessibilityIdentifier = "conversation-terminal"
        accessibilityTraits = [.allowsDirectInteraction]
        accessibilityHint = "Double-tap to type when input is available."
        let tap = UITapGestureRecognizer(target: self, action: #selector(focusInput))
        let pan = UIPanGestureRecognizer(target: self, action: #selector(scrollInput(_:)))
        addGestureRecognizer(tap)
        addGestureRecognizer(pan)
        #endif
    }

    func presentAccessibleText(_ text: String) {
        #if os(macOS)
        setAccessibilityValue(text)
        #else
        accessibilityValue = text
        #endif
    }

    @objc func focusInput() {
        #if os(macOS)
        window?.makeFirstResponder(self)
        #else
        becomeFirstResponder()
        #endif
    }

    @objc func endInput() {
        #if os(macOS)
        if window?.firstResponder === self { window?.makeFirstResponder(nil) }
        #else
        resignFirstResponder()
        #endif
    }

    #if os(macOS)
    override var acceptsFirstResponder: Bool { terminal?.acceptsInput == true }

    override func mouseDown(with event: NSEvent) {
        focusInput()
    }

    override func scrollWheel(with event: NSEvent) {
        terminal?.scroll(x: event.deltaX, y: event.deltaY)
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
    override var canBecomeFirstResponder: Bool { terminal?.acceptsInput == true }
    override var inputAccessoryView: UIView? { keyboardToolbar }

    private lazy var keyboardToolbar: UIToolbar = {
        let toolbar = UIToolbar()
        let hide = UIBarButtonItem(
            image: UIImage(systemName: "keyboard.chevron.compact.down"),
            style: .plain,
            target: self,
            action: #selector(endInput)
        )
        hide.accessibilityLabel = "Hide Keyboard"
        hide.accessibilityIdentifier = "hide-terminal-keyboard"
        toolbar.items = [.flexibleSpace(), hide]
        toolbar.sizeToFit()
        toolbar.autoresizingMask = [.flexibleWidth]
        return toolbar
    }()

    var hasText: Bool { true }

    override func accessibilityActivate() -> Bool {
        becomeFirstResponder()
    }

    @objc private func scrollInput(_ gesture: UIPanGestureRecognizer) {
        let y = gesture.translation(in: self).y
        if abs(y) >= 12 {
            terminal?.scroll(x: 0, y: y / 12)
            gesture.setTranslation(.zero, in: self)
        }
    }

    func insertText(_ text: String) {
        guard terminal?.acceptsInput == true else { return }
        if text == "\n" {
            _ = terminal?.sendKey(code: 0x28)
        } else {
            terminal?.typeText(text)
        }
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
