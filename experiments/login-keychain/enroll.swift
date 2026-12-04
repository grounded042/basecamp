import Foundation
import Security

struct FixtureError: Error, CustomStringConvertible {
    let description: String
}
func require(_ status: OSStatus, _ operation: String) throws {
    guard status == errSecSuccess else {
        throw FixtureError(description: "\(operation) failed (macOS status \(status))")
    }
}

func access(_ label: String, _ path: String) throws -> SecAccess {
    guard path.hasPrefix("/") else { throw FixtureError(description: "expected an absolute signed executable path") }
    var trusted: SecTrustedApplication?
    try require(SecTrustedApplicationCreateFromPath(path, &trusted), "load trusted application")
    guard let trusted else { throw FixtureError(description: "no trusted application returned") }
    var result: SecAccess?
    try require(SecAccessCreate(label as CFString, [trusted] as CFArray, &result), "create per-item access")
    guard let result else { throw FixtureError(description: "no access list returned") }
    return result
}

func run() throws {
    let args = Array(CommandLine.arguments.dropFirst())
    let operations = ["seed-token", "seed-key", "delete-token", "delete-key"]
    guard (args.count == 2 || args.count == 3), operations.contains(args[0]),
          args[1].range(of: #"^dev\.basecamp\.fixture\.[a-f0-9]{32}-[0-9]{1,2}$"#, options: .regularExpression) != nil,
          args[0].hasPrefix("seed-") == (args.count == 3), getuid() != 0 else {
        throw FixtureError(description: "expected an explicit fixture operation, unique label, and an absolute binary path for enrollment")
    }
    // This flag is process-local. A refusal is reported and ends the run.
    try require(SecKeychainSetUserInteractionAllowed(false), "disable fixture interaction")
    let path = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Keychains/login.keychain-db").path
    var chain: SecKeychain?
    try require(SecKeychainOpen(path, &chain), "open login Keychain")
    guard let chain else { throw FixtureError(description: "no login Keychain returned") }
    var state: SecKeychainStatus = 0
    try require(SecKeychainGetStatus(chain, &state), "check login Keychain status")
    guard (state & 1) == 1 else { throw FixtureError(description: "login Keychain is locked") }
    let label = args[1]
    let tokenQuery: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword, kSecAttrService: label, kSecAttrAccount: "synthetic",
        kSecMatchSearchList: [chain],
    ]
    let keyQuery: [CFString: Any] = [
        kSecClass: kSecClassKey, kSecAttrKeyClass: kSecAttrKeyClassPrivate, kSecAttrKeyType: kSecAttrKeyTypeRSA,
        kSecAttrLabel: label, kSecMatchSearchList: [chain],
    ]
    switch args[0] {
    case "seed-token":
        var item = tokenQuery
        item.removeValue(forKey: kSecMatchSearchList)
        item[kSecUseKeychain] = chain
        item[kSecAttrLabel] = label
        item[kSecAttrAccess] = try access(label, args[2])
        item[kSecValueData] = Data(("synthetic-" + UUID().uuidString).utf8)
        try require(SecItemAdd(item as CFDictionary, nil), "create synthetic password")
    case "seed-key":
        let findStatus = SecItemCopyMatching(keyQuery as CFDictionary, nil)
        guard findStatus == errSecItemNotFound else {
            throw FixtureError(description: "synthetic key label already present or lookup refused (macOS status \(findStatus))")
        }
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048,
        ]
        var pemError: Unmanaged<CFError>?
        guard let generated = SecKeyCreateRandomKey(attrs as CFDictionary, &pemError),
              let keyData = SecKeyCopyExternalRepresentation(generated, &pemError) else {
            throw FixtureError(description: "could not generate disposable RSA fixture input")
        }
        let controls = try access(label, args[2])
        var options = SecItemImportExportKeyParameters()
        options.version = UInt32(SEC_KEY_IMPORT_EXPORT_PARAMS_VERSION)
        options.accessRef = Unmanaged.passUnretained(controls)
        let usage = [kSecAttrCanSign] as CFArray
        let attributes = [kSecAttrIsPermanent, kSecAttrIsSensitive] as CFArray
        options.keyUsage = Unmanaged.passUnretained(usage)
        options.keyAttributes = Unmanaged.passUnretained(attributes)
        var format = SecExternalFormat.formatOpenSSL
        var kind = SecExternalItemType.itemTypePrivateKey
        var imported: CFArray?
        try require(withExtendedLifetime((controls, usage, attributes)) {
            SecItemImport(keyData, nil, &format, &kind, [], &options, chain, &imported)
        }, "import synthetic non-exportable RSA key")
        guard let imported, CFArrayGetCount(imported) == 1 else {
            throw FixtureError(description: "expected one imported synthetic item")
        }
        let item = unsafeBitCast(CFArrayGetValueAtIndex(imported, 0), to: SecKeychainItem.self)
        let status = label.withCString { name in
            var attribute = SecKeychainAttribute(tag: UInt32(kSecKeyPrintName),
                length: UInt32(label.utf8.count), data: UnsafeMutableRawPointer(mutating: name))
            return withUnsafeMutablePointer(to: &attribute) {
                var list = SecKeychainAttributeList(count: 1, attr: $0)
                return SecKeychainItemModifyAttributesAndData(item, &list, 0, nil)
            }
        }
        if status != errSecSuccess {
            try require(SecKeychainItemDelete(item), "clean up the unlabeled synthetic item")
            try require(status, "label the imported synthetic key")
        }
        if SecItemCopyMatching(keyQuery as CFDictionary, nil) != errSecSuccess {
            try require(SecKeychainItemDelete(item), "clean up the synthetic item not found by label")
            throw FixtureError(description: "could not locate the imported synthetic key by label")
        }
        let privateKey = unsafeBitCast(item, to: SecKey.self)
        guard let saved = SecKeyCopyAttributes(privateKey) as? [CFString: Any],
              saved[kSecAttrIsExtractable] as? Bool == false else {
            try require(SecKeychainItemDelete(item), "clean up the synthetic item with unconfirmed protection")
            throw FixtureError(description: "could not confirm non-exportability of the synthetic private key")
        }
    case "delete-token":
        var item: SecKeychainItem?
        let status = SecKeychainFindGenericPassword(chain, UInt32(label.utf8.count), label,
            9, "synthetic", nil, nil, &item)
        if status != errSecItemNotFound {
            try require(status, "find selected synthetic token")
            guard let item else { throw FixtureError(description: "no synthetic token reference") }
            try require(SecKeychainItemDelete(item), "delete selected synthetic token")
        }
    case "delete-key":
        var query = keyQuery
        query[kSecReturnRef] = true
        var key: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &key)
        if status != errSecItemNotFound {
            try require(status, "find selected synthetic private key")
            guard let key else { throw FixtureError(description: "no synthetic private key reference") }
            let item = unsafeBitCast(key, to: SecKeychainItem.self)
            try require(SecKeychainItemDelete(item), "delete selected synthetic private key")
        }
    default:
        break
    }
    print("PASS \(args[0]) \(label)")
}

do {
    try run()
} catch {
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}
