import Foundation

// No secrets in this type. Accounts use the raw SSID bytes, never a display name.
struct CredentialKey: Equatable {
    let service: String
    let account: String

    static func lookup(ssid: Data, security: Int, identity: String) -> [CredentialKey] {
        let name = ssid.base64EncodedString()
        let base = "br.com.jonasw8.Ath9kConnectivity."
        func external(_ suffix: String) -> CredentialKey {
            CredentialKey(service: base + "supplicant", account: name + ":\(security):" + suffix)
        }
        switch security {
        case 1, 3:
            var result = [external("")]
            if security == 1 {
                result.insert(CredentialKey(service: base + "wpa2", account: name), at: 0)
            }
            // Versions up to 0.1.31 appended a stale Enterprise identity even for Personal.
            if !identity.isEmpty { result.append(external(identity)) }
            return result
        case 4: return identity.isEmpty ? [] : [external(identity)]
        default: return []
        }
    }
}

enum ConnectionPolicy {
    static let defaultDbm = 20
    static let regulatoryPowerCapability: UInt32 = 1 << 30
    static let automaticCeiling = 63 // half-dBm, reduced by regulatory policy and board

    static func manualLimit(_ saved: Int?, legacy _: Bool) -> Int {
        // A saved 10 dBm may be an explicit preference. Only default if absent.
        guard let saved else { return defaultDbm * 2 }
        return min(defaultDbm * 2, max(2, saved))
    }

    static func powerLevels(_ reply: [String: Any]) -> (requested: Int, effective: Int, descriptor: Int)? {
        guard let requested = (reply["requestedPowerLimitTwiceDb"] as? NSNumber)?.intValue,
              let effective = (reply["effectivePowerLimitTwiceDb"] as? NSNumber)?.intValue,
              let descriptor = (reply["descriptorPowerLimitTwiceDb"] as? NSNumber)?.intValue,
              (1...63).contains(requested), (1...requested).contains(effective),
              (0...effective).contains(descriptor) else { return nil }
        return (requested, effective, descriptor)
    }

    // The vendored parser uses the last quote and copies the enclosed bytes verbatim.
    static func needsBinaryValue(_ value: String) -> Bool {
        // The earlier file reader removes # comments by matching pairs of double quotes.
        value.utf8.contains(0x22) && value.utf8.contains(0x23)
    }

    static func literal(_ value: String) -> String? {
        guard !value.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else { return nil }
        if needsBinaryValue(value) { return value.utf8.map { String(format: "%02x", $0) }.joined() }
        return "\"" + value + "\""
    }

    static func psk(_ value: String, derive: () -> String? = { nil }) -> String? {
        let bytes = value.utf8
        if bytes.count == 64 {
            guard bytes.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }) else { return nil }
            return value
        }
        guard (8...63).contains(bytes.count) else { return nil }
        guard let encoded = literal(value) else { return nil }
        // An unquoted PSK must be a 32-byte key, never a hex-encoded passphrase.
        return needsBinaryValue(value) ? derive() : encoded
    }
}
