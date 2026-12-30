import Foundation
import SwiftUI

@MainActor
struct NetworkPasswordView: View {
    @ObservedObject var model: NetworkModel
    let name: String
    let security: Int
    let canJoin: Bool
    let back: () -> Void
    let openSecurity: () -> Void
    let join: (String) -> Void
    @State private var password = ""

    var body: some View {
        JoinPanel(title: name, subtitle: securityLabel(security), symbol: "lock",
                  back: back, canSubmit: canJoin, submit: submit) {
            PasswordFields(password: $password, remember: $model.rememberPassword,
                           keyPassphrase: security == 4 && model.enterprise.method == "TLS")

            if security == 4 {
                Button("802.1X Settings…", action: openSecurity)
            }
        }
        .onDisappear { password = "" }
    }

    private func submit() {
        join(password)
        password = ""
    }
}

@MainActor
struct ManualNetworkView: View {
    @ObservedObject var model: NetworkModel
    let back: () -> Void
    let openSecurity: () -> Void
    @State private var ssid: String
    @State private var bssid: String
    @State private var channel: String
    @State private var security: Int
    @State private var password = ""

    init(model: NetworkModel, network: WirelessNetwork?, back: @escaping () -> Void,
         openSecurity: @escaping () -> Void) {
        self.model = model
        self.back = back
        self.openSecurity = openSecurity
        _ssid = State(initialValue: network.flatMap { $0.hidden ? nil : $0.ssid } ?? "")
        _bssid = State(initialValue: network?.bssid ?? "")
        _channel = State(initialValue: String(network?.channel ?? 1))
        _security = State(initialValue: network.map { model.security(for: $0) } ??
                          (model.securityChoice == 0 ? 1 : model.securityChoice))
    }

    var body: some View {
        JoinPanel(title: localized("Other network"), subtitle: localized("Manual connection"), symbol: "wifi",
                  back: back, canSubmit: formIsValid, submit: submit) {
            TextField("Network name (SSID)", text: $ssid)
            TextField("Access point BSSID", text: $bssid)
                .help("Example · 02:11:22:33:44:55")
            HStack(spacing: 10) {
                TextField("Channel", text: $channel)
                    .frame(width: 55)
                    .help("Enter the access point's channel.")
                Picker("Security", selection: $security) {
                    Text("Open").tag(0)
                    Text("WPA2-Personal").tag(1)
                    if model.advancedAvailable || security == 3 {
                        Text("WPA3-Personal").tag(3).disabled(!model.advancedAvailable)
                    }
                    if model.advancedAvailable || security == 4 {
                        Text("Enterprise (802.1X)").tag(4).disabled(!model.advancedAvailable)
                    }
                }
                .labelsHidden()
                .accessibilityLabel("Security")
            }
            if security != 0 {
                PasswordFields(password: $password, remember: $model.rememberPassword,
                               keyPassphrase: security == 4 && model.enterprise.method == "TLS")
            }
            if security == 4 {
                Button("802.1X Settings…", action: openSecurity)
            }
        }
        .onDisappear { password = "" }
    }

    private var formIsValid: Bool {
        let parts = bssid.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: ":", omittingEmptySubsequences: false)
        return model.canJoin && !ssid.isEmpty && ssid.utf8.count <= 32 &&
            Ath9kChannelBit(UInt32(channel) ?? 0) != 0 &&
            (model.advancedAvailable || security <= 1) && parts.count == 6 &&
            parts.allSatisfy { $0.utf8.count == 2 && UInt8($0, radix: 16) != nil }
    }

    private func submit() {
        guard let channel = Int(channel) else { return }
        model.connectManual(ssid: ssid, bssid: bssid, channel: channel, security: security,
                            password: security == 0 ? "" : password)
        password = ""
        back()
    }
}

private func securityLabel(_ security: Int) -> String {
    switch security {
    case 1: return "WPA2-Personal"
    case 3: return "WPA3-Personal"
    case 4: return localized("Enterprise (802.1X)")
    default: return localized("Open network")
    }
}

private struct PasswordFields: View {
    @Binding var password: String
    @Binding var remember: Bool
    let keyPassphrase: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SecureField(keyPassphrase ? localized("Private key passphrase (optional)") : localized("Network password"), text: $password)
            Text("Leave blank to use the saved password if available.")
                .font(.caption)
                .foregroundColor(.secondary)
            Toggle("Save in Keychain", isOn: $remember)
        }
    }
}

@MainActor
private struct JoinPanel<Fields: View>: View {
    let title: String
    let subtitle: String
    let symbol: String
    let back: () -> Void
    let canSubmit: Bool
    let submit: () -> Void
    @ViewBuilder let fields: () -> Fields

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Button(action: back) {
                Label("Back", systemImage: "chevron.left")
            }
            .keyboardShortcut(.cancelAction)
            .controlSize(.small)

            HStack(spacing: 10) {
                Image(systemName: symbol)
                    .font(.system(size: 18, weight: .medium))
                    .foregroundColor(.accentColor)
                    .frame(width: 35, height: 35)
                    .background(Circle().fill(Color.accentColor.opacity(0.14)))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: title).font(.headline).lineLimit(1)
                    Text(verbatim: subtitle).font(.caption).foregroundColor(.secondary)
                }
            }
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 11, content: fields)
                    .textFieldStyle(RoundedBorderTextFieldStyle())
                    .padding(2)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            Divider()
            HStack {
                Spacer()
                Button("Connect", action: submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSubmit)
            }
        }
    }
}
