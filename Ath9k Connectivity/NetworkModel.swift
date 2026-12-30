import AppKit
import Combine
import Foundation

struct WirelessNetwork: Identifiable {
    let ssid: String
    let ssidData: Data
    let bssid: String
    let channel: Int
    let security: Int
    let rssi: Int
    let needsExternal: Bool
    let pmfRequired: Bool
    let nativeWPA2: Bool
    let wpa2: Bool
    let advertisedProtection: String
    let pairwiseCCMP: Bool
    let groupTKIP: Bool
    let dfsClient: Bool
    let provisionalChannel: Bool
    var id: String { bssid }
    var supported: Bool { [0, 1, 3, 4].contains(security) }
    var hidden: Bool { ssidData.isEmpty }
    func securityForRadio(external: Bool) -> Int {
        if !external && nativeWPA2 { return 1 }
        return security
    }
    func advertises(_ selected: Int) -> Bool {
        !provisionalChannel && supported && (selected == security || (selected == 1 && wpa2))
    }
    func requiresExternal(for selected: Int) -> Bool {
        selected >= 3 || pmfRequired || (needsExternal && !nativeWPA2)
    }
    var securityName: String {
        let mode: String
        switch security {
        case 0: return localized("Open")
        case 1: mode = "WPA2-Personal"
        case 3: mode = wpa2 ? "WPA2/WPA3-Personal" : "WPA3-Personal"
        case 4: mode = "Enterprise (EAP)"
        default: return advertisedProtection.isEmpty ? localized("Unknown security") : advertisedProtection
        }
        guard pairwiseCCMP else { return mode }
        return mode + " · " + (groupTKIP ? localized("CCMP, TKIP group cipher") : "CCMP")
    }

    init?(reply: [String: Any]) {
        guard let encoded = reply["ssidData"] as? String, let data = Data(base64Encoded: encoded), data.count <= 32,
              let bssid = reply["bssid"] as? String, let channel = (reply["channel"] as? NSNumber)?.intValue,
              let security = (reply["security"] as? NSNumber)?.intValue, Ath9kChannelBit(UInt32(clamping: channel)) != 0,
              (0...2).contains(security) else { return nil }
        self.ssidData = data
        self.ssid = reply["ssid"] as? String ?? localized("(hidden network)")
        self.bssid = bssid
        self.channel = channel
        let flags = (reply["flags"] as? NSNumber)?.uint32Value ?? 0
        self.dfsClient = flags & (1 << 27) != 0 && Ath9kChannelIsDFS(UInt32(channel)) != 0
        self.provisionalChannel = flags & (1 << 26) != 0
        self.pmfRequired = flags & 512 != 0
        let native = security == 1 && flags & 512 == 0
        let hasPSK = native || (reply["rsnPSK"] as? NSNumber)?.boolValue == true
        self.nativeWPA2 = native
        self.wpa2 = hasPSK
        self.needsExternal = flags & 512 != 0 || flags & 192 != 0 || flags & 1024 != 0 || (hasPSK && !native)
        self.security = flags & 64 != 0 ? 3 : flags & 128 != 0 ? 4 : hasPSK || flags & 1024 != 0 ? 1 : security
        self.advertisedProtection = reply["advertisedProtection"] as? String ?? ""
        self.pairwiseCCMP = (reply["rsnPairwiseCCMP"] as? NSNumber)?.boolValue == true
        self.groupTKIP = (reply["rsnGroupTKIP"] as? NSNumber)?.boolValue == true
        self.rssi = (reply["rssi"] as? NSNumber)?.intValue ?? -128
    }
}

// Only public profile metadata is encoded in preferences. Password/PMK are
// absent from this type; the Objective-C service owns transient credentials.
struct NetworkProfile: Codable, Sendable {
    let ssid: String
    let ssidData: Data
    var bssid: String
    var channel: Int
    let security: Int
    let amsdu: Bool?
    var powerSave: Bool? // Optional keeps earlier saved profiles readable.
    var needsExternal: Bool? = nil
    var pmfRequired: Bool? = nil
    var groupTKIP: Bool? = nil
    var directedScan: Bool? = nil
    var advanced: Bool? = nil
    var ht40: Bool? = nil
    var hardwareCCMP: Bool? = nil
    var hardwareRXCCMP: Bool? = nil
    var powerLimitTwiceDb: Int? = nil
    // nil identifies a pre-0.1.32 profile, including the old 10 dBm default.
    var automaticPower: Bool? = nil
    var requestedPowerTwiceDb: Int {
        automaticPower == true ? ConnectionPolicy.automaticCeiling :
            ConnectionPolicy.manualLimit(powerLimitTwiceDb, legacy: automaticPower == nil)
    }

    var dictionary: [String: Any] {
        ["ssid": ssid, "ssidData": ssidData.base64EncodedString(), "bssid": bssid,
         "channel": channel, "security": security, "powerSave": powerSave ?? false, "amsdu": amsdu ?? false,
         "ht40": ht40 ?? false, "powerLimitTwiceDb": requestedPowerTwiceDb]
    }
}

enum RadioPhase: Int {
    case idle, preparing, scanning, connecting, connected, sleeping, failed
}

enum NetworkSettingsTab: Hashable {
    case general, radio, security
}

struct LinkMetrics {
    let widthMHz: Int
    let rxRateKbps: Int
    let txRateKbps: Int
}

@MainActor
final class NetworkModel: NSObject, ObservableObject {
    private enum StartupReconnect {
        case waiting
        case scanning(requestSerial: UInt32, scanSerial: UInt32)
    }

    private struct ConnectionAttempt {
        let profile: NetworkProfile
        var requestSerial: UInt32? = nil
        var enterprise: EnterpriseCredentials? = nil
    }

    private(set) var latestNetworkCount = 0
    @Published private(set) var networks: [WirelessNetwork] = []
    @Published private(set) var radioCountry = "00"
    @Published private(set) var txChannelMask: UInt64 = 0
    @Published var rememberPassword = true
    @Published var useAdvanced = false {
        didSet { UserDefaults.standard.set(useAdvanced, forKey: "preferExternalAuthenticator") }
    }
    @Published var automaticRoaming = false {
        didSet { UserDefaults.standard.set(automaticRoaming, forKey: "automaticRoaming") }
    }
    @Published var ht40 = false
    @Published var hardwareCCMP = false
    @Published var hardwareRXCCMP = false
    @Published var powerLimitDbm = ConnectionPolicy.defaultDbm
    @Published var automaticPower = false
    var automaticPowerAvailable: Bool { capabilities & ConnectionPolicy.regulatoryPowerCapability != 0 }
    @Published var securityChoice = 0
    @Published var enterprise = EnterpriseCredentials()
    private let advanced = AdvancedConnection()
    @Published var amsdu = false
    @Published private(set) var amsduAvailable = false
    @Published var powerSave = false
    @Published private(set) var powerSaveAvailable = false
    @Published var settingsTab: NetworkSettingsTab = .general
    @Published private(set) var savedProfile: NetworkProfile?
    @Published private(set) var phase = RadioPhase.idle
    @Published private(set) var statusAvailable = false
    @Published private(set) var capabilities: UInt32 = 0
    @Published private(set) var linked = false {
        didSet { if oldValue != linked { onLinkChange?(linked) } }
    }
    @Published private(set) var scanning = false
    @Published private(set) var operationPending = false
    @Published private(set) var interfaceName = ""
    @Published private(set) var ipv4 = ""
    @Published private(set) var connectedSSID = ""
    @Published private(set) var connectedBSSID = ""
    @Published private(set) var connectedChannel = 0
    @Published private(set) var linkMetrics: LinkMetrics?
    @Published private(set) var radioDiagnostic = ""
    @Published private(set) var powerDiagnostic = ""
    private var lastCounters: [String:NSNumber] = [:]
    private func observeRadio(_ counters: [String:NSNumber]) {
        defer { lastCounters = counters }
        guard let rx = counters["StationEthernetRXBytes"]?.uint64Value,
              let tx = counters["StationEthernetTXBytes"]?.uint64Value,
              let oldRX = lastCounters["StationEthernetRXBytes"]?.uint64Value,
              let oldTX = lastCounters["StationEthernetTXBytes"]?.uint64Value,
              counters["DiagnosticResetGeneration"] == lastCounters["DiagnosticResetGeneration"],
              counters["FamilyAssociationSerial"] == lastCounters["FamilyAssociationSerial"],
              rx >= oldRX, tx >= oldTX else { radioDiagnostic = ""; return }
        func increased(_ name: String) -> Bool {
            guard let now = counters[name], let old = lastCounters[name] else { return false }
            return now.uint64Value > old.uint64Value
        }
        if increased("FamilyTXTimeouts") || increased("FamilyTXTransportErrors") {
            radioDiagnostic = localized("TX timeout or transport error")
        } else if increased("FamilyDMARecoveries") || increased("FamilyTXRecoveries") {
            radioDiagnostic = localized("Radio recovery recorded")
        } else if counters["FamilyDMAActive"]?.boolValue == false {
            radioDiagnostic = localized("DMA inactive")
        } else {
            radioDiagnostic = localized("Last interval · RX %llu B · TX %llu B",rx-oldRX,tx-oldTX)
        }
    }
    @Published private(set) var requiresPowerCycle = false
    @Published private(set) var radioError: String?
    @Published private(set) var commandError: String?
    @Published private(set) var pollingError: String?
    @Published private var attempt: ConnectionAttempt?

    var onLinkChange: ((Bool) -> Void)?
    private let service = Ath9kService()
    private var timer: Timer?
    private var fetching = false
    private var stopped = false
    private var startupReconnect: StartupReconnect?
    private var preloginWaitUntil: TimeInterval = 0

    override init() {
        super.init()
        useAdvanced = UserDefaults.standard.bool(forKey: "preferExternalAuthenticator")
        automaticRoaming = UserDefaults.standard.bool(forKey: "automaticRoaming")
        if let data = UserDefaults.standard.data(forKey: "enterpriseProfile"),
           let saved = try? JSONDecoder().decode(EnterpriseCredentials.self, from: data) { enterprise = saved }
        if let data = UserDefaults.standard.data(forKey: "connectionProfile"),
           var profile = try? JSONDecoder().decode(NetworkProfile.self, from: data),
           !profile.ssidData.isEmpty, profile.ssidData.count <= 32, Ath9kChannelBit(UInt32(clamping: profile.channel)) != 0,
           [0, 1, 3, 4].contains(profile.security) {
            if profile.automaticPower == nil {
                profile.powerLimitTwiceDb = ConnectionPolicy.manualLimit(profile.powerLimitTwiceDb, legacy: true)
                profile.automaticPower = false
                if let updated = try? JSONEncoder().encode(profile) {
                    UserDefaults.standard.set(updated, forKey: "connectionProfile")
                }
            }
            savedProfile = profile
            powerSave = profile.powerSave ?? false
            amsdu = profile.amsdu ?? false
            ht40 = profile.ht40 ?? false
            hardwareCCMP = profile.hardwareCCMP ?? false
            hardwareRXCCMP = profile.hardwareRXCCMP ?? false
            powerLimitDbm = ConnectionPolicy.manualLimit(profile.powerLimitTwiceDb, legacy: false) / 2
            automaticPower = profile.automaticPower == true
        }
    }

    var advancedAvailable: Bool { capabilities & 16384 != 0 }
    var ht40Available: Bool { capabilities & 1024 != 0 }
    var hardwareCCMPAvailable: Bool { advancedAvailable && capabilities & 2048 != 0 }
    var hardwareRXCCMPAvailable: Bool { advancedAvailable && capabilities & 1_048_576 != 0 }
    var pendingProfile: NetworkProfile? { attempt?.profile }
    var isConnecting: Bool {
        pendingProfile != nil || (!linked && !scanning && phase == .connecting)
    }
    private var acceptsRadioRequests: Bool {
        !requiresPowerCycle && (phase == .idle || phase == .connected || phase == .failed)
    }
    var canScan: Bool {
        statusAvailable && capabilities & 1 != 0 && !operationPending && !scanning && !isConnecting &&
            acceptsRadioRequests && (!linked || capabilities & 4096 != 0)
    }
    var canJoin: Bool {
        statusAvailable && capabilities & 2 != 0 && !operationPending && !scanning && !isConnecting &&
            acceptsRadioRequests && (!linked || advancedAvailable)
    }
    var canDisconnect: Bool { !operationPending && (linked || isConnecting || advanced.running) }
    var canReconnect: Bool {
        guard canJoin, let profile = savedProfile else { return false }
        return supports(profile.security, needsExternal: profile.needsExternal == true || profile.pmfRequired == true)
    }

    func isCurrent(_ network: WirelessNetwork) -> Bool {
        linked && network.bssid.caseInsensitiveCompare(connectedBSSID) == .orderedSame
    }
    func security(for network: WirelessNetwork) -> Int {
        securityChoice == 0 ? network.securityForRadio(external: advancedAvailable) : securityChoice
    }
    func supports(_ network: WirelessNetwork) -> Bool {
        let selected = security(for: network)
        return network.advertises(selected) &&
            supports(selected, needsExternal: network.requiresExternal(for: selected))
    }
    func canJoinBSS(_ network: WirelessNetwork) -> Bool {
        if Ath9kChannelIsDFS(UInt32(clamping: network.channel)) != 0 {
            return network.dfsClient && !network.provisionalChannel && !network.hidden
        }
        return canTransmit(on: network.channel)
    }
    private func canJoinProfile(_ profile: NetworkProfile) -> Bool {
        if Ath9kChannelIsDFS(UInt32(clamping: profile.channel)) == 0 {
            return canTransmit(on: profile.channel)
        }
        return networks.contains {
            $0.channel == profile.channel && $0.ssidData == profile.ssidData &&
                $0.bssid.caseInsensitiveCompare(profile.bssid) == .orderedSame && canJoinBSS($0)
        }
    }
    func canTransmit(on channel: Int) -> Bool {
        txChannelMask & Ath9kChannelBit(UInt32(clamping: channel)) != 0
    }
    private func supports(_ security: Int, needsExternal: Bool) -> Bool {
        [0, 1, 3, 4].contains(security) && (advancedAvailable || (security <= 1 && !needsExternal))
    }

    var statusTitle: String {
        guard statusAvailable else {
            return pollingError == nil ? localized("Checking adapter…") : localized("Adapter unavailable")
        }
        if linked { return localized("Connected") }
        if scanning { return localized("Scanning for networks…") }
        if isConnecting { return localized("Connecting…") }
        switch phase {
        case .sleeping: return localized("Sleeping")
        case .failed: return localized("Adapter stopped")
        default: return localized("Disconnected")
        }
    }
    var errorText: String? {
        // A later NotReady must not mask the reason the radio stopped.
        if phase == .failed, let radioError { return radioError }
        return commandError ?? radioError ?? pollingError
    }

    func start() {
        guard timer == nil else { return }
        preloginWaitUntil = ProcessInfo.processInfo.systemUptime + 8
        startupReconnect = .waiting
        timer = Timer.scheduledTimer(timeInterval: 1, target: self, selector: #selector(tick(_:)),
                                     userInfo: nil, repeats: true)
        poll()
    }
    func stop() {
        stopped = true
        timer?.invalidate()
        timer = nil
        advanced.stop()
        service.shutdown()
    }
    @objc private func tick(_ timer: Timer) { poll() }
    // The Objective-C service delivers every completion on the main queue.
    private func onReply(
        _ handle: @escaping @MainActor @Sendable (NetworkModel, [String: Any]?, Error?) -> Void = {
            model, reply, error in model.finish(reply, error)
        }
    ) -> @Sendable ([String: Any]?, Error?) -> Void {
        { [weak self] reply, error in
            MainActor.assumeIsolated {
                guard let self, !self.stopped else { return }
                handle(self, reply, error)
            }
        }
    }

    func poll() {
        guard !fetching, !stopped else { return }
        fetching = true
        service.status(completion: onReply { model, reply, error in
            model.fetching = false
            if let message = model.advanced.terminationError {
                if model.pendingProfile?.advanced == true { model.attempt = nil }
                model.commandError = message
            }
            model.pollingError = error?.localizedDescription
            if let reply {
                model.apply(reply)
                model.advanceStartupReconnect(reply)
            } else {
                model.invalidateStatus()
            }
        })
    }

    private func advanceStartupReconnect(_ reply: [String: Any]) {
        guard let step = startupReconnect else { return }
        if ProcessInfo.processInfo.systemUptime < preloginWaitUntil,
           FileManager.default.fileExists(atPath: "/private/var/run/br.com.jonasw8.ath9k.prelogin.active") {
            return
        }
        if linked {
            startupReconnect = nil
            return
        }
        guard !operationPending, !isConnecting, !advanced.running else { return }

        switch step {
        case .waiting:
            guard canScan, !interfaceName.isEmpty,
                  phase == .idle || phase == .failed else { return }
            operationPending = true
            service.scan(completion: onReply { model, result, error in
                if model.startupReconnect != nil {
                    if error == nil, let result, (result["scanning"] as? NSNumber)?.boolValue == true,
                       let request = (result["requestSerial"] as? NSNumber)?.uint32Value,
                       let scan = (result["scanSerial"] as? NSNumber)?.uint32Value {
                        model.startupReconnect = .scanning(requestSerial: request, scanSerial: scan)
                    } else {
                        model.startupReconnect = nil
                    }
                }
                model.finish(result, error)
            })
        case let .scanning(requestSerial, scanSerial):
            guard (reply["requestSerial"] as? NSNumber)?.uint32Value == requestSerial else {
                startupReconnect = nil
                return
            }
            guard !scanning else { return }
            startupReconnect = nil
            // A foreground scan clears the cache and advances its serial on completion.
            guard phase == .idle, let saved = savedProfile, canReconnect,
                  (reply["scanSerial"] as? NSNumber)?.uint32Value == (scanSerial &+ 1) else { return }
            let candidates = networks.filter {
                $0.ssidData == saved.ssidData && $0.advertises(saved.security) &&
                    (saved.pmfRequired != true || $0.pmfRequired) &&
                    supports(saved.security, needsExternal: $0.requiresExternal(for: saved.security)) &&
                    canJoinBSS($0)
            }
            var target = saved
            let previousAccessPoint = candidates.first { $0.bssid.caseInsensitiveCompare(saved.bssid) == .orderedSame }
            if let accessPoint = previousAccessPoint ?? candidates.first {
                target.bssid = accessPoint.bssid
                target.channel = accessPoint.channel
                target.needsExternal = accessPoint.requiresExternal(for: saved.security)
                target.pmfRequired = accessPoint.pmfRequired
                target.groupTKIP = accessPoint.groupTKIP
            } else {
                let savedAccessPointIsVisible = networks.contains {
                    $0.ssidData == saved.ssidData && $0.bssid.caseInsensitiveCompare(saved.bssid) == .orderedSame
                }
                guard saved.directedScan == true, !savedAccessPointIsVisible, canTransmit(on: saved.channel) else {
                    commandError = localized("The saved network was not found on an available channel.")
                    return
                }
            }
            connect(target, password: "", remember: false)
        }
    }

    private func invalidateStatus() {
        statusAvailable = false
        capabilities = 0
        powerSaveAvailable = false
        amsduAvailable = false
        radioCountry = "00"
        txChannelMask = 0
        linked = false
        powerDiagnostic = ""
        lastCounters = [:]
        radioDiagnostic = ""
        phase = .idle
        scanning = false
        connectedSSID = ""
        connectedBSSID = ""
        connectedChannel = 0
        linkMetrics = nil
        interfaceName = ""
        ipv4 = ""
        radioError = nil
        requiresPowerCycle = false
        latestNetworkCount = 0
        networks = []
    }
    private func apply(_ reply: [String: Any]) {
        statusAvailable = true
        capabilities = (reply["capabilities"] as? NSNumber)?.uint32Value ?? 0
        radioCountry = reply["country"] as? String ?? "00"
        txChannelMask = (reply["txChannelMask64"] as? NSNumber)?.uint64Value
            ?? (reply["txChannelMask"] as? NSNumber)?.uint64Value ?? 0
        if !advancedAvailable && securityChoice > 1 { securityChoice = 0 }
        powerSaveAvailable = capabilities & 64 != 0
        amsduAvailable = capabilities & 512 != 0
        phase = RadioPhase(rawValue: (reply["phase"] as? NSNumber)?.intValue ?? 0) ?? .idle
        linked = (reply["linkUp"] as? NSNumber)?.boolValue ?? false
        scanning = (reply["scanning"] as? NSNumber)?.boolValue ?? false
        connectedSSID = linked ? reply["ssid"] as? String ?? "" : ""
        connectedBSSID = linked ? reply["bssid"] as? String ?? "" : ""
        connectedChannel = (reply["channel"] as? NSNumber)?.intValue ?? 0
        if let counters = reply["radioCounters"] as? [String:NSNumber] { observeRadio(counters) }
        else { lastCounters = [:]; radioDiagnostic = "" }
        if linked, !scanning, let levels = ConnectionPolicy.powerLevels(reply) {
            func dbm(_ value: Int) -> String {
                if value == 0 { return "—" }
                return String(format: "%.1f dBm", locale: Locale.current, Double(value) / 2.0)
            }
            powerDiagnostic = localized("Requested %@ · HAL %@ · TX %@", dbm(levels.requested),
                                        dbm(levels.effective), dbm(levels.descriptor))
        } else {
            powerDiagnostic = ""
        }
        if linked, let width = reply["linkWidthMHz"] as? NSNumber {
            linkMetrics = LinkMetrics(widthMHz: width.intValue,
                                      rxRateKbps: (reply["linkRXRateKbps"] as? NSNumber)?.intValue ?? 0,
                                      txRateKbps: (reply["linkTXRateKbps"] as? NSNumber)?.intValue ?? 0)
        } else {
            linkMetrics = nil
        }
        if let name = reply["interface"] as? String { interfaceName = name }
        if let address = reply["ipv4"] as? String { ipv4 = address }
        let message = reply["error"] as? String ?? ""
        let wasBlocked = requiresPowerCycle
        let held = (reply["requiresPowerCycle"] as? NSNumber)?.boolValue == true
        requiresPowerCycle = phase == .failed && (held || message == "radio-requires-power-cycle")
        if requiresPowerCycle {
            startupReconnect = nil
            attempt = nil
            commandError = nil
            if !wasBlocked && advanced.running { _ = advanced.stop() }
        }
        switch message {
        case "background-fast-away-failed":
            radioError = localized("The scan stopped while leaving the connected channel.")
        case "background-fast-home-failed":
            radioError = localized("The scan stopped while returning to the connected channel.")
        case "": radioError = nil
        case "network-interface-disabled": radioError = localized("The Ath9k interface is disabled in Network settings.")
        case "association-or-key-handshake-timed-out": radioError = localized("Association or the key handshake timed out.")
        case "station-not-ready-timed-out": radioError = localized("The radio did not become ready for authentication.")
        case "beacon-wait-timed-out": radioError = localized("No compatible beacon arrived in time.")
        case "open-authentication-timed-out": radioError = localized("802.11 authentication with the access point timed out.")
        case "association-timed-out": radioError = localized("The driver did not confirm 802.11 association in time.")
        case "wpa2-message-1-timed-out": radioError = localized("The station associated but did not process the first WPA2 message.")
        case "wpa2-message-3-timed-out": radioError = localized("The driver processed WPA2 message 1 but did not complete message 3.")
        case "wpa2-message-4-ack-timed-out": radioError = localized("The access point did not acknowledge the final WPA2 message.")
        default: radioError = message
        }
        if requiresPowerCycle || message == "background-fast-away-failed" || message == "background-fast-home-failed" {
            var parts: [String] = []
            if let reason = radioError, reason != message { parts.append(reason) }
            if requiresPowerCycle { parts.append(localized("Shut down your Mac completely, then turn it back on.")) }
            if !message.isEmpty { parts.append("(" + message + ")") }
            radioError = parts.joined(separator: " ")
        }
        let window = reply["networks"] as? [[String: Any]] ?? []
        latestNetworkCount = window.count
        let entries = reply["visibleNetworks"] as? [[String: Any]] ?? window
        networks = entries.compactMap(WirelessNetwork.init(reply:)).sorted {
            $0.rssi == $1.rssi ? $0.bssid < $1.bssid : $0.rssi > $1.rssi
        }
        confirmProfile(reply)
        do { try advanced.confirmConnection(reply) } catch { commandError = error.localizedDescription }
    }
    private func confirmProfile(_ reply: [String: Any]) {
        guard let attempt else { return }
        var profile = attempt.profile
        let external = profile.advanced == true
        if !external && (phase == .failed || phase == .idle || phase == .sleeping ||
                         attempt.requestSerial != (reply["requestSerial"] as? NSNumber)?.uint32Value) {
            self.attempt = nil
            return
        }
        guard linked, phase == .connected,
              reply["ssidData"] as? String == profile.ssidData.base64EncodedString(),
              (reply["secure"] as? NSNumber)?.boolValue == (profile.security != 0),
              !connectedBSSID.isEmpty, Ath9kChannelBit(UInt32(clamping: connectedChannel)) != 0,
              !external || advanced.authenticated
        else { return }
        profile.bssid = connectedBSSID
        profile.channel = connectedChannel
        self.attempt = nil
        savedProfile = profile
        if let credentials = attempt.enterprise, let data = try? JSONEncoder().encode(credentials) {
            UserDefaults.standard.set(data, forKey: "enterpriseProfile")
        }
        if let data = try? JSONEncoder().encode(profile) {
            UserDefaults.standard.set(data, forKey: "connectionProfile")
        }
    }
    private func finish(_ reply: [String: Any]?, _ error: Error?) {
        operationPending = false
        commandError = error?.localizedDescription
        if let reply = reply { apply(reply) }
        poll()
    }
    func scan() {
        guard canScan else { return }
        startupReconnect = nil
        commandError = nil
        if advanced.running {
            do {
                try advanced.command(["scan", "TYPE=ONLY"])
                service.watchExternalScan()
            } catch { commandError = error.localizedDescription }
            return
        }
        operationPending = true
        service.scan(completion: onReply())
    }
    func cancelScan() {
        guard !operationPending, scanning, !isConnecting else { return }
        startupReconnect = nil
        if advanced.running { do { try advanced.command(["scan_abort"]) } catch { commandError = error.localizedDescription }; return }
        operationPending = true
        service.cancelScan(completion: onReply())
    }
    func disconnect() {
        guard canDisconnect else { return }
        startupReconnect = nil
        attempt = nil
        commandError = nil
        guard stopAuthenticator() else { return }
        operationPending = true
        service.disconnect(completion: onReply())
    }
    func join(_ network: WirelessNetwork, password: String) {
        guard canJoin, supports(network), canJoinBSS(network), !network.hidden, !isCurrent(network) else { return }
        var profile = makeProfile(ssid: network.ssid, data: network.ssidData, bssid: network.bssid,
                                  channel: network.channel, security: security(for: network))
        profile.needsExternal = network.requiresExternal(for: profile.security)
        profile.pmfRequired = network.pmfRequired
        profile.groupTKIP = network.groupTKIP
        connect(profile, password: password, remember: rememberPassword)
    }

    func reconnect(password: String) {
        guard canReconnect, let saved = savedProfile else { return }
        var profile = makeProfile(ssid: saved.ssid, data: saved.ssidData, bssid: saved.bssid,
                                  channel: saved.channel, security: saved.security)
        profile.needsExternal = saved.needsExternal
        profile.pmfRequired = saved.pmfRequired
        profile.groupTKIP = saved.groupTKIP
        profile.directedScan = saved.directedScan
        connect(profile, password: password, remember: rememberPassword)
    }

    func connectManual(ssid: String, bssid: String, channel: Int, security: Int, password: String) {
        guard canJoin else { return }
        let data = Data(ssid.utf8)
        guard !data.isEmpty, data.count <= 32, Ath9kChannelBit(UInt32(clamping: channel)) != 0 else {
            commandError = localized("Enter an SSID of up to 32 bytes and a supported channel.")
            return
        }
        var profile = makeProfile(ssid: ssid, data: data, bssid: bssid.trimmingCharacters(in: .whitespacesAndNewlines),
                                  channel: channel, security: security)
        profile.directedScan = true
        connect(profile, password: password, remember: rememberPassword)
    }

    private func makeProfile(ssid: String, data: Data, bssid: String, channel: Int, security: Int) -> NetworkProfile {
        NetworkProfile(ssid: ssid, ssidData: data, bssid: bssid, channel: channel, security: security,
                       amsdu: amsduAvailable && amsdu, powerSave: powerSaveAvailable && powerSave)
    }

    private func connect(_ proposed: NetworkProfile, password: String, remember: Bool) {
        startupReconnect = nil
        var profile = proposed
        if let advertised = networks.first(where: {
            $0.bssid.caseInsensitiveCompare(profile.bssid) == .orderedSame && $0.ssidData == profile.ssidData
        }) {
            guard !advertised.provisionalChannel else {
                commandError = localized("Channel not confirmed. Scan again before joining.")
                return
            }
            guard profile.pmfRequired != true || advertised.pmfRequired,
                  profile.directedScan == true || advertised.advertises(profile.security) else {
                commandError = localized("The access point does not advertise the selected security mode.")
                return
            }
            profile.needsExternal = advertised.requiresExternal(for: profile.security)
            profile.pmfRequired = advertised.pmfRequired
            profile.groupTKIP = advertised.groupTKIP
        }
        if profile.pmfRequired == true { profile.needsExternal = true }
        if !supports(profile.security, needsExternal: profile.needsExternal == true) {
            commandError = localized("This adapter supports open networks and WPA2-Personal with AES and optional PMF.")
            return
        }
        let dfs = Ath9kChannelIsDFS(UInt32(clamping: profile.channel)) != 0
        if dfs {
            guard canJoinProfile(profile) else {
                commandError = localized("Channel not confirmed. Scan again before joining.")
                return
            }
            profile.powerSave = false
            profile.directedScan = false
        }
        let enableHT40 = ht40Available && ht40 && !dfs
        let route = Ath9kGroupRoute(Int32(profile.security), profile.groupTKIP == true ? 1 : 0,
                                    profile.needsExternal == true ? 1 : 0, profile.pmfRequired == true ? 1 : 0)
        guard route >= 0 else {
            commandError = localized("TKIP group cipher is incompatible with the required authentication.")
            return
        }
        let allowOffload = profile.security != 0 && route == 0
        let enableHardwareCCMP = allowOffload && hardwareCCMPAvailable && hardwareCCMP
        let enableHardwareRXCCMP = !dfs && allowOffload && hardwareRXCCMPAvailable && hardwareRXCCMP
        profile.advanced = route == 0 && advancedAvailable && (useAdvanced || automaticRoaming || profile.needsExternal == true ||
            profile.security >= 3 || enableHT40 || enableHardwareCCMP || enableHardwareRXCCMP)
        profile.ht40 = enableHT40
        profile.hardwareCCMP = enableHardwareCCMP
        profile.hardwareRXCCMP = enableHardwareRXCCMP
        profile.powerLimitTwiceDb = ConnectionPolicy.manualLimit(powerLimitDbm * 2, legacy: false)
        profile.automaticPower = automaticPowerAvailable && automaticPower
        commandError = nil
        if profile.advanced == true {
            operationPending = true
            service.prepareCountry(completion: onReply { [profile] model, reply, error in
                model.finish(reply, error)
                guard error == nil, model.acceptsRadioRequests, let country = reply?["country"] as? String else { return }
                guard model.canJoinProfile(profile) else {
                    model.commandError = localized("The current radio policy does not allow transmission on this channel.")
                    return
                }
                do {
                    try model.advanced.start(profile: profile, password: password, remember: remember, interface: model.interfaceName,
                                             country: country, ht40: enableHT40, hardwareCCMP: enableHardwareCCMP,
                                             roaming: model.automaticRoaming && !dfs, enterprise: model.enterprise)
                    model.attempt = ConnectionAttempt(profile: profile, enterprise: profile.security == 4 ? model.enterprise : nil)
                } catch { model.commandError = error.localizedDescription }
            })
            return
        }
        guard stopAuthenticator() else { return }
        operationPending = true
        service.connect(network: profile.dictionary, password: password, remember: remember,
                        completion: onReply { [profile] model, reply, error in
            if let reply, error == nil {
                model.attempt = ConnectionAttempt(profile: profile, requestSerial: (reply["requestSerial"] as? NSNumber)?.uint32Value)
            }
            model.finish(reply, error)
        })
    }
    private func stopAuthenticator() -> Bool {
        if advanced.stop() { return true }
        commandError = localized("The authenticator is still shutting down. Try again shortly.")
        return false
    }
    func forget() {
        guard !operationPending, let profile = savedProfile else { return }
        startupReconnect = nil
        guard stopAuthenticator() else { return }
        attempt = nil
        do { try advanced.forget(profile: profile, identity: enterprise.identity) }
        catch { commandError = error.localizedDescription; return }
        // An SAE or EAP network may have the same SSID as a saved WPA2 network.
        let ssid = profile.security == 1 ? profile.ssidData : Data()
        savedProfile = nil
        UserDefaults.standard.removeObject(forKey: "connectionProfile")
        UserDefaults.standard.removeObject(forKey: "enterpriseProfile")
        operationPending = true
        service.forget(ssid: ssid, completion: onReply())
    }
    func openNetworkSettings() {
        guard let url = URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension") else { return }
        NSWorkspace.shared.open(url)
    }
}
