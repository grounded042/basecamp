import Foundation
import SystemConfiguration

private let preferencesID = "com.apple.InternetSharing.default.plist"
private let key = "bootpd" as CFString
private let softnetValue = [
    "DHCPLeaseTimeSecs": 600,
    "dhcp_ignore_client_identifier": true,
] as CFDictionary

private struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private func equal(_ left: CFPropertyList?, _ right: CFPropertyList?) -> Bool {
    switch (left, right) {
    case (nil, nil): return true
    case let (left?, right?): return CFEqual(left, right)
    default: return false
    }
}

private enum RestoreChange {
    case keep, remove, replace(CFPropertyList)
}

private func restoreChange(current: CFPropertyList?, prior: CFPropertyList?) throws -> RestoreChange {
    if equal(current, prior) { return .keep }
    guard equal(current, softnetValue) else {
        throw Failure("The current bootpd value differs from both the snapshot and Softnet's value. Review it before restoring.")
    }
    return prior.map(RestoreChange.replace) ?? .remove
}

private func run() throws {
    let arguments = CommandLine.arguments
    guard arguments.count == 3, ["backup", "restore", "verify"].contains(arguments[1]) else {
        throw Failure("Usage: basecamp-softnet-bootpd backup|restore|verify SNAPSHOT")
    }
    let action = arguments[1]
    let snapshot = URL(fileURLWithPath: arguments[2])
    guard let preferences = SCPreferencesCreate(nil, "basecamp-softnet-bootpd" as CFString, preferencesID as CFString),
          SCPreferencesLock(preferences, false)
    else {
        throw Failure("Could not open or lock the preferences (SCError \(SCError())).")
    }
    defer { SCPreferencesUnlock(preferences) }

    guard let keys = SCPreferencesCopyKeyList(preferences) as? [String] else {
        throw Failure("Could not read the preference keys (SCError \(SCError())).")
    }
    let current = SCPreferencesGetValue(preferences, key)
    if current == nil && keys.contains("bootpd") {
        throw Failure("Could not read the existing bootpd value.")
    }
    if action == "backup" {
        var record: [String: Any] = ["preferences": preferencesID]
        if let current { record["bootpd"] = current }
        let data = try PropertyListSerialization.data(fromPropertyList: record, format: .xml, options: 0)
        try data.write(to: snapshot, options: .withoutOverwriting)
        print(current == nil ? "Saved bootpd as absent." : "Saved the bootpd value.")
        return
    }

    let data = try Data(contentsOf: snapshot)
    guard let record = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
          record["preferences"] as? String == preferencesID,
          record.keys.allSatisfy({ $0 == "preferences" || $0 == "bootpd" })
    else {
        throw Failure("Snapshot does not match the expected preferences.")
    }
    let prior = record["bootpd"].map { $0 as CFPropertyList }
    if action == "verify" {
        guard equal(current, prior) else { throw Failure("The bootpd value differs from the snapshot.") }
        print("Verified the bootpd value against the snapshot.")
        return
    }

    switch try restoreChange(current: current, prior: prior) {
    case .keep: break
    case .remove:
        guard SCPreferencesRemoveValue(preferences, key), SCPreferencesCommitChanges(preferences) else {
            throw Failure("Could not remove the bootpd key (SCError \(SCError())).")
        }
    case .replace(let value):
        guard SCPreferencesSetValue(preferences, key, value), SCPreferencesCommitChanges(preferences) else {
            throw Failure("Could not restore the bootpd value (SCError \(SCError())).")
        }
    }
    guard SCPreferencesApplyChanges(preferences) else {
        throw Failure("The bootpd value matches the snapshot, but SystemConfiguration could not apply it (SCError \(SCError())).")
    }
    print("Restored the bootpd value.")
}

do {
    try run()
} catch {
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}
