import AppKit
import SwiftUI

@MainActor
struct ContentView: View {
    static let panelSize = NSSize(width: 356, height: 418)

    @ObservedObject var model: NetworkModel
    let openSettings: (NetworkSettingsTab) -> Void
    let checkForUpdates: () -> Void
    @State private var destination: JoinDestination?

    private enum JoinDestination {
        case network(WirelessNetwork)
        case saved
        case manual(WirelessNetwork?)
    }

    var body: some View {
        Group {
            switch destination {
            case .network(let network):
                NetworkPasswordView(model: model, name: network.ssid, security: model.security(for: network),
                                    canJoin: model.canJoin && model.supports(network),
                                    back: goBack, openSecurity: { openSettings(.security) }) { password in
                    model.join(network, password: password)
                    goBack()
                }
            case .saved:
                if let profile = model.savedProfile {
                    NetworkPasswordView(model: model, name: profile.ssid, security: profile.security,
                                        canJoin: model.canReconnect, back: goBack,
                                        openSecurity: { openSettings(.security) }) { password in
                        model.reconnect(password: password)
                        goBack()
                    }
                } else {
                    networkPanel
                }
            case .manual(let network):
                ManualNetworkView(model: model, network: network, back: goBack,
                                  openSecurity: { openSettings(.security) })
            case nil:
                networkPanel
            }
        }
        .padding(14)
        .frame(width: Self.panelSize.width, height: Self.panelSize.height)
    }

    private var scanSummary: String {
        let channels = Set(model.networks.map { $0.channel }).sorted().map { String($0) }
        let incompatible = model.networks.filter { !model.supports($0) }.count
        let ccmp = model.networks.filter { $0.pairwiseCCMP }.count
        return localized("Latest driver reply · %ld\nListed with unicast CCMP · %ld\nIncompatible · %ld\nChannels in the list · %@",
                         model.latestNetworkCount, ccmp, incompatible,
                         channels.isEmpty ? "—" : channels.joined(separator: ", "))
    }

    private var networkPanel: some View {
        VStack(alignment: .leading, spacing: 11) {
            header
            connection
            if let error = model.errorText {
                Label {
                    Text(verbatim: error).lineLimit(model.phase == .failed ? 4 : 2)
                } icon: {
                    Image(systemName: "exclamationmark.circle")
                }
                .font(.caption)
                .foregroundColor(.primary)
                .help(error)
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.orange.opacity(0.14)))
                .accessibilityElement(children: .combine)
            }

            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Text("Available networks").font(.subheadline.weight(.semibold))
                    Text(verbatim: String(model.networks.count))
                        .font(.caption.monospacedDigit())
                        .foregroundColor(.secondary)
                        .help(scanSummary)
                    Spacer()
                    if !model.linked, let profile = model.savedProfile {
                        Button("Reconnect", action: reconnect)
                            .font(.caption)
                            .disabled(!model.canReconnect)
                            .help(localized("Last network · %@", profile.ssid))
                    }
                }
                .padding(.horizontal, 3)
                networks
            }
            .frame(maxHeight: .infinity)

            Divider()
            footer
        }
    }

    private var header: some View {
        HStack(spacing: 8) {
            Image("Ath9kMark")
                .resizable()
                .interpolation(.high)
                .frame(width: 36, height: 36)
                .accessibilityHidden(true)
            Text("Ath9k Wi‑Fi")
                .font(.system(size: 17, weight: .semibold))
                .accessibilityAddTraits(.isHeader)
            Spacer()

            if model.scanning && !model.isConnecting {
                Button(action: model.cancelScan) {
                    Image(systemName: "stop.fill").frame(width: 14, height: 14)
                }
                .disabled(model.operationPending)
                .accessibilityLabel("Cancel scan")
                .help("Cancel scan")
            } else {
                Button(action: model.scan) {
                    Image(systemName: "arrow.clockwise").frame(width: 14, height: 14)
                }
                .disabled(!model.canScan)
                .accessibilityLabel("Scan for networks")
                .help("Scan for networks")
            }
        }
    }

    private var connection: some View {
        HStack(spacing: 9) {
            ZStack {
                Circle()
                    .fill(model.linked ? Color.accentColor : Color.secondary.opacity(0.14))
                    .frame(width: 34, height: 34)
                if !model.linked && (model.scanning || model.isConnecting || model.operationPending) {
                    ProgressView().controlSize(.small)
                } else {
                    Image(systemName: model.linked ? "wifi" : "wifi.slash")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundColor(model.linked ? .white : .secondary)
                }
            }
            .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                if model.linked && !model.connectedSSID.isEmpty {
                    Text(verbatim: model.connectedSSID).font(.subheadline.weight(.semibold)).lineLimit(1)
                } else {
                    Text(model.statusTitle).font(.subheadline.weight(.semibold)).lineLimit(1)
                }
                Text(verbatim: connectionDetail)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                    .help(model.linked ? localized("Channel %ld · %@", model.connectedChannel, model.connectedBSSID) : model.statusTitle)
                if model.linked, let metrics = model.linkMetrics {
                    Text(verbatim: localized("%@ · RX/TX %@/%@ Mbps", localized("%ld MHz", metrics.widthMHz),
                                             linkRate(metrics.rxRateKbps), linkRate(metrics.txRateKbps)))
                        .font(.caption.monospacedDigit())
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                        .help(model.radioDiagnostic.isEmpty ? localized("Wi-Fi link rates · receive/transmit") : model.radioDiagnostic)
                }
            }
            .accessibilityElement(children: .combine)
            Spacer(minLength: 4)
            if model.linked || model.isConnecting || model.canDisconnect {
                Button(model.linked ? localized("Disconnect") : localized("Cancel"), action: model.disconnect)
                    .controlSize(.small)
                    .disabled(!model.canDisconnect)
            }
        }
        .padding(9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.primary.opacity(0.055)))
    }

    private var connectionDetail: String {
        if model.linked {
            let address = model.ipv4.isEmpty ? localized("Waiting for IPv4") : model.ipv4
            let adapter = model.interfaceName.isEmpty ? localized("Connected") : model.interfaceName
            return "\(adapter) · \(address)"
        }
        if let attempt = model.pendingProfile {
            return attempt.advanced == true ? localized("External authenticator") : localized("Driver authentication")
        }
        if model.scanning { return localized("Looking for access points") }
        return model.interfaceName.isEmpty ? "Ath9k WLAN Adapter" : "Ath9k WLAN Adapter · \(model.interfaceName)"
    }

    private func linkRate(_ kbps: Int) -> String {
        guard kbps > 0 else { return "—" }
        return String(format: kbps % 1000 == 0 ? "%.0f" : "%.1f", locale: Locale.current, Double(kbps) / 1000)
    }

    private var networks: some View {
        Group {
            if model.networks.isEmpty {
                VStack(spacing: 7) {
                    Image(systemName: "wifi").font(.title2)
                    Text(model.requiresPowerCycle ? localized("Adapter stopped") :
                         model.scanning ? localized("Waiting for networks…") : localized("No networks found"))
                        .font(.subheadline.weight(.medium))
                    if model.canScan {
                        Button("Scan for networks", action: model.scan)
                            .controlSize(.small)
                    }
                }
                .foregroundColor(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 1) {
                        ForEach(model.networks) { network in
                            NetworkRow(network: network,
                                       compatible: model.supports(network),
                                       transmitAllowed: model.canJoinBSS(network),
                                       canJoin: model.canJoin,
                                       current: model.isCurrent(network)) {
                                select(network)
                            }
                        }
                    }
                    .padding(.horizontal, 2)
                    .padding(.vertical, 1)
                }
            }
        }
    }

    private var footer: some View {
        HStack {
            Button {
                destination = .manual(nil)
            } label: {
                Label("Other network…", systemImage: "plus")
            }
            .disabled(!model.canJoin)
            Spacer()
            Menu {
                Button("Ath9k Settings…") { openSettings(.general) }
                Button("macOS Network Settings…", action: model.openNetworkSettings)
                Button("Check for Updates…", action: checkForUpdates)
                Divider()
                Button("Quit Ath9k Connectivity") { NSApp.terminate(nil) }
            } label: {
                Label("Options", systemImage: "gearshape")
            }
            .fixedSize()
        }
        .controlSize(.small)
    }

    private func select(_ network: WirelessNetwork) {
        if network.hidden {
            destination = .manual(network)
        } else if model.security(for: network) == 0 {
            model.join(network, password: "")
        } else {
            destination = .network(network)
        }
    }

    private func reconnect() {
        if model.savedProfile?.security == 0 {
            model.reconnect(password: "")
        } else {
            destination = .saved
        }
    }

    private func goBack() { destination = nil }
}

@MainActor
private struct NetworkRow: View {
    let network: WirelessNetwork
    let compatible: Bool
    let transmitAllowed: Bool
    let canJoin: Bool
    let current: Bool
    let action: () -> Void
    @State private var hovering = false
    private var available: Bool { compatible && transmitAllowed }
    private var protection: String {
        let name = network.securityName
        if network.provisionalChannel { return localized("%@ · Unconfirmed channel", name) }
        if !compatible { return localized("%@ · Incompatible", name) }
        if !transmitAllowed && Ath9kChannelIsDFS(UInt32(clamping: network.channel)) != 0 {
            return localized("%@ · DFS · Receive only", name)
        }
        if transmitAllowed && network.dfsClient { return localized("%@ · DFS · Client", name) }
        if !transmitAllowed { return localized("%@ · Receive-only channel", name) }
        return name
    }

    var body: some View {
        Group {
            // Keep unsupported SSIDs legible without offering a join action.
            if current || !available {
                row
            } else {
                Button(action: action) { row }
                    .buttonStyle(PlainButtonStyle())
                    .disabled(!canJoin)
            }
        }
        .help("\(network.bssid) · \(network.rssi) dBm · \(protection)")
    }

    private var row: some View {
        HStack(spacing: 9) {
            signal
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(current ? .accentColor : .secondary)
                .frame(width: 23)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: network.ssid).font(.subheadline.weight(.medium)).lineLimit(1)
                Text(verbatim: localized("Channel %ld · %@", network.channel, protection))
                    .font(.caption2)
                    .foregroundColor(.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 4)
            if network.security != 0 {
                Image(systemName: "lock.fill")
                    .font(.system(size: 9, weight: .medium))
                    .foregroundColor(.secondary)
                    .accessibilityHidden(true)
            }
            if current {
                Image(systemName: "checkmark")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.accentColor)
                    .accessibilityLabel("Connected")
            }
        }
        .padding(.horizontal, 8)
        .frame(minHeight: 38)
        .contentShape(Rectangle())
        .background(RoundedRectangle(cornerRadius: 7).fill(rowColor))
        .onHover { hovering = $0 }
        .accessibilityElement(children: .combine)
    }

    private var rowColor: Color {
        if current { return Color.accentColor.opacity(0.12) }
        return canJoin && available && hovering ? Color.primary.opacity(0.065) : .clear
    }

    @ViewBuilder
    private var signal: some View {
        let level: Double = network.rssi >= -58 ? 1 : network.rssi >= -70 ? 0.67 : network.rssi >= -82 ? 0.34 : 0.12
        if #available(macOS 13.0, *) {
            Image(systemName: "wifi", variableValue: level)
        } else {
            Image(systemName: "wifi").opacity(0.42 + 0.58 * level)
        }
    }
}
