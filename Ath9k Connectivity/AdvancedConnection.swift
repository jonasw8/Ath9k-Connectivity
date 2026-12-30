import Foundation
import Security
import Darwin

struct EnterpriseCredentials: Codable {
    var method = "TLS"
    var identity = ""
    var caCertificate = ""
    var serverName = ""
    var clientCertificate = ""
    var privateKey = ""
}

@MainActor
final class AdvancedConnection {
    private var process: Process?
    private var directory: URL?
    private var outputPipe: Pipe?
    private var output: AuthenticatorOutput?
    private var savedDiagnostic = ""
    private var interface = ""
    private var pendingCredential: Data?
    private var pendingQuery: [String: Any]?
    private var pendingProfile: NetworkProfile?
    private func discardCredential() {
        let count = pendingCredential?.count ?? 0
        pendingCredential?.resetBytes(in: 0..<count)
        pendingCredential = nil; pendingQuery = nil; pendingProfile = nil
    }
    func confirmConnection(_ status: [String: Any]) throws {
        guard running, output?.authenticated == true, let profile = pendingProfile,
              (status["phase"] as? NSNumber)?.intValue == 4,
              (status["linkUp"] as? NSNumber)?.boolValue == true,
              status["ssidData"] as? String == profile.ssidData.base64EncodedString(),
              (status["secure"] as? NSNumber)?.boolValue == (profile.security != 0),
              let query = pendingQuery, let password = pendingCredential else { return }
        let attributes: [String: Any] = [kSecValueData as String: password]
        var result = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if result == errSecItemNotFound {
            var item = query; item[kSecValueData as String] = password
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            result = SecItemAdd(item as CFDictionary, nil)
        }
        discardCredential()
        if result != errSecSuccess {
            let message = SecCopyErrorMessageString(result, nil) as String? ?? localized("Error %d", result)
            throw failure(localized("Connected. The password could not be saved (%@).", message))
        }
    }
    var running: Bool { process?.isRunning ?? false }
    var authenticated: Bool { running && output?.authenticated == true }
    var terminationError: String? {
        if running {
            if let output { saveDiagnostic(output.summary) }
            return nil
        }
        guard let process, !process.isRunning else { return nil }
        let detail = output?.summary ?? localized("The process did not report a cause.")
        let message = process.terminationReason == .uncaughtSignal
            ? localized("Authenticator terminated with signal %d. %@", process.terminationStatus, detail)
            : localized("Authenticator exited with code %d. %@", process.terminationStatus, detail)
        saveDiagnostic(message)
        // Reap once so an old exit cannot overwrite a new connection result.
        stop()
        return message
    }
    private func saveDiagnostic(_ message: String) {
        guard message != savedDiagnostic,
              let library = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first else { return }
        do {
            let logs = library.appendingPathComponent("Logs/Ath9kConnectivity", isDirectory: true)
            try FileManager.default.createDirectory(at: logs, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let file = logs.appendingPathComponent("authenticator.log")
            let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
            let text = "Ath9k Connectivity \(version)\n" + ISO8601DateFormatter().string(from: Date()) + "\n" + message + "\n"
            try Data(text.utf8).write(to: file, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            savedDiagnostic = message
        } catch { /* The UI still displays the classified cause. */ }
    }
    private func failure(_ message: String) -> NSError {
        NSError(domain: "Ath9kSupplicant", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
    private func quoted(_ value: String) throws -> String {
        guard let literal = ConnectionPolicy.literal(value) else {
            throw failure(localized("This field contains control characters."))
        }
        return literal
    }
    private func derivedPSK(_ password: String, ssid: Data) -> String? {
        var key = [UInt8](repeating: 0, count: 32)
        defer { key.withUnsafeMutableBytes { Ath9kWipe($0.baseAddress, $0.count) } }
        let ok = ssid.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            password.withCString { ptr in
                Ath9kDerivePMK(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, ptr, password.utf8.count, &key)
            }
        }
        guard ok == 1 else { return nil }
        return key.map { String(format: "%02x", $0) }.joined()
    }
    private func credentialQueries(_ profile: NetworkProfile, _ identity: String) -> [[String: Any]] {
        CredentialKey.lookup(ssid: profile.ssidData, security: profile.security, identity: identity).map { key in
            [kSecClass as String: kSecClassGenericPassword, kSecAttrSynchronizable as String: false,
             kSecAttrService as String: key.service, kSecAttrAccount as String: key.account]
        }
    }
    func start(profile: NetworkProfile, password supplied: String, remember: Bool, interface: String,
               country: String, ht40: Bool, hardwareCCMP: Bool, roaming: Bool, enterprise: EnterpriseCredentials) throws {
        guard interface.hasPrefix("en"), (3...8).contains(interface.utf8.count),
              interface.dropFirst(2).utf8.allSatisfy({ (48...57).contains($0) }),
              profile.ssidData.count > 0, profile.ssidData.count <= 32,
              Ath9kChannelBit(UInt32(clamping: profile.channel)) != 0,
              country == "00" || (country.utf8.count == 2 && country.utf8.allSatisfy({ (65...90).contains($0) })),
              [0, 1, 3, 4].contains(profile.security) else { throw failure(localized("Invalid network profile or interface.")) }
        guard let binary = Bundle.main.url(forAuxiliaryExecutable: "ath9k-supplicant") else {
            throw failure(localized("The app is missing its authenticator. Run scripts/build-supplicant.sh and rebuild."))
        }
        var password = supplied
        let queries = credentialQueries(profile, enterprise.identity)
        if password.isEmpty {
            for var lookup in queries {
                lookup[kSecReturnData as String] = true
                lookup[kSecMatchLimit as String] = kSecMatchLimitOne
                var value: CFTypeRef?
                let result = SecItemCopyMatching(lookup as CFDictionary, &value)
                if result == errSecItemNotFound { continue }
                guard result == errSecSuccess, let bytes = value as? Data,
                      let decoded = String(data: bytes, encoding: .utf8) else {
                    throw failure(SecCopyErrorMessageString(result, nil) as String? ?? localized("Keychain operation failed."))
                }
                password = decoded
                break
            }
        }
        guard let policy = Ath9kSupplicantPolicy(Int32(profile.security), profile.pmfRequired == true ? 1 : 0) else {
            throw failure(localized("The profile security policy is incompatible with this network."))
        }
        var lines = ["country=\(country)", "network={",
                     "ssid=\(profile.ssidData.map { String(format: "%02x", $0) }.joined())",
                     "scan_ssid=\(profile.directedScan == true ? 1 : 0)", String(cString: policy)]
        if Ath9kChannelIsDFS(UInt32(clamping: profile.channel)) != 0 {
            let parts = profile.bssid.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 6, parts.allSatisfy({ $0.count == 2 && $0.allSatisfy { $0.isASCII && $0.isHexDigit } }) else {
                throw failure(localized("Invalid network profile or interface."))
            }
            lines.append("bssid=\(profile.bssid)")
            lines.append("freq_list=\(Ath9kChannelFrequency(UInt32(profile.channel)))")
        }
        if roaming { lines.append("bgscan=\"simple:30:-67:120\"") }
        switch profile.security {
        case 0: break
        case 1:
            guard let encoded = ConnectionPolicy.psk(password, derive: { self.derivedPSK(password, ssid: profile.ssidData) }) else {
                throw failure(localized("Enter a WPA2 password of 8–63 bytes or a 64-character hexadecimal PSK."))
            }
            lines.append("psk=\(encoded)")
        case 3:
            guard !password.isEmpty, password.utf8.count <= 63 else { throw failure(localized("Enter the SAE password.")) }
            lines.append("sae_password=\(try quoted(password))")
        case 4:
            guard ["TLS", "PEAP", "TTLS"].contains(enterprise.method), !enterprise.identity.isEmpty,
                  !enterprise.caCertificate.isEmpty, !enterprise.serverName.isEmpty,
                  FileManager.default.isReadableFile(atPath: enterprise.caCertificate),
                  !enterprise.serverName.contains(";") else {
                throw failure(localized("EAP requires an identity, a CA certificate and the expected server name."))
            }
            lines += ["eap=\(enterprise.method)",
                      "identity=\(try quoted(enterprise.identity))", "ca_cert=\(try quoted(enterprise.caCertificate))",
                      "domain_match=\(try quoted(enterprise.serverName))"]
            if enterprise.method == "TLS" {
                guard FileManager.default.isReadableFile(atPath: enterprise.clientCertificate),
                      FileManager.default.isReadableFile(atPath: enterprise.privateKey) else {
                    throw failure(localized("EAP-TLS requires a readable client certificate and private key."))
                }
                lines += ["client_cert=\(try quoted(enterprise.clientCertificate))", "private_key=\(try quoted(enterprise.privateKey))"]
                if !password.isEmpty { lines.append("private_key_passwd=\(try quoted(password))") }
            } else {
                guard !password.isEmpty else { throw failure(localized("Enter the EAP password.")) }
                lines += ["password=\(try quoted(password))", "phase2=\"auth=MSCHAPV2\""]
            }
        default: throw failure(localized("Unsupported security."))
        }
        lines.append("}")
        guard stop() else { throw failure(localized("Wait for the previous authenticator to stop before reconnecting.")) }
        // Darwin Unix-domain sockets have a short path limit. Keep the private
        // control directory short even with a long user/container TMPDIR.
        let folder = URL(fileURLWithPath: "/tmp", isDirectory: true).appendingPathComponent("ath9k-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        do {
            let config = folder.appendingPathComponent("network.conf")
            let text = "ctrl_interface=\(folder.path)\n" + lines.joined(separator: "\n") + "\n"
            guard FileManager.default.createFile(atPath: config.path, contents: Data(text.utf8), attributes: [.posixPermissions: 0o600]) else {
                throw failure(localized("Could not create the private configuration file."))
            }
            let worker = Process(); worker.executableURL = binary
            worker.arguments = ["-Dath9kmac", "-i\(interface)", "-c\(config.path)",
                                "-pht40=\(ht40 ? 1 : 0),hwccmp=\(hardwareCCMP ? 1 : 0),rxccmp=\(profile.hardwareRXCCMP == true ? 1 : 0),powersave=\(profile.powerSave == true ? 1 : 0),amsdu=\(profile.amsdu == true ? 1 : 0),power=\(profile.requestedPowerTwiceDb),security=\(profile.security),initial_scan_channel=\(profile.channel)"]
            // Never use -K or command-line credentials. The parser retains only
            // classified causes and numeric IOKit status, never raw log lines.
            let capture = AuthenticatorOutput()
            let pipe = Pipe()
            pipe.fileHandleForReading.readabilityHandler = { handle in
                let data = handle.availableData
                if data.isEmpty { handle.readabilityHandler = nil }
                else { capture.consume(data) }
            }
            worker.standardOutput = pipe; worker.standardError = pipe
            do { try worker.run() }
            catch { pipe.fileHandleForReading.readabilityHandler = nil; throw error }
            process = worker; directory = folder; self.interface = interface
            output = capture; outputPipe = pipe; savedDiagnostic = ""
            saveDiagnostic(localized("Authenticator started. Waiting for network authorization."))
            if remember && !password.isEmpty, let query = queries.first {
                pendingCredential = Data(password.utf8); pendingQuery = query; pendingProfile = profile
            }
        } catch { try? FileManager.default.removeItem(at: folder); throw error }
        password = ""
    }
    func command(_ arguments: [String]) throws {
        guard running, let directory,
              let binary = Bundle.main.url(forAuxiliaryExecutable: "ath9k-supplicant-cli") else { throw failure(localized("Authenticator unavailable.")) }
        let task = Process(); task.executableURL = binary
        task.arguments = ["-p", directory.path, "-i", interface] + arguments
        task.standardOutput = FileHandle.nullDevice; task.standardError = FileHandle.nullDevice
        try task.run()
    }
    func forget(profile: NetworkProfile, identity: String) throws {
        // The bridge owns the canonical WPA2 item and its identity-free legacy alias.
        let keys = credentialQueries(profile, identity)
        for query in keys.dropFirst(profile.security == 1 ? 2 : 0) {
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw failure(SecCopyErrorMessageString(status, nil) as String? ?? localized("Keychain operation failed."))
            }
        }
    }
    @discardableResult
    func stop() -> Bool {
        discardCredential()
        if let process, process.isRunning {
            process.terminate()
            // Release the single-owner UserClient before starting a replacement.
            for _ in 0..<100 { if !process.isRunning { break }; Thread.sleep(forTimeInterval: 0.01) }
            if process.isRunning { Darwin.kill(process.processIdentifier, SIGKILL) }
            for _ in 0..<50 { if !process.isRunning { break }; Thread.sleep(forTimeInterval: 0.01) }
            guard !process.isRunning else { return false }
        }
        outputPipe?.fileHandleForReading.readabilityHandler = nil
        outputPipe = nil; output = nil
        process = nil
        if let directory { try? FileManager.default.removeItem(at: directory) }
        directory = nil
        return true
    }
}
