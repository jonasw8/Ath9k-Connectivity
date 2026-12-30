import AppKit
import Combine
import ServiceManagement
import SwiftUI

@MainActor
struct NetworkSettingsView: View {
    @ObservedObject var model: NetworkModel
    @State private var confirmingForget = false
    @AppStorage("Ath9kRadioCountryOverride") private var radioCountryOverride = ""

    var body: some View {
        TabView(selection: $model.settingsTab) {
            settingsPage { general }
                .tabItem { Label("Network", systemImage: "network") }
                .tag(NetworkSettingsTab.general)
            settingsPage { radio }
                .tabItem { Label("Radio", systemImage: "antenna.radiowaves.left.and.right") }
                .tag(NetworkSettingsTab.radio)
            settingsPage { security }
                .tabItem { Label("Security", systemImage: "lock") }
                .tag(NetworkSettingsTab.security)
        }
        .padding(16)
        .frame(minWidth: 440, minHeight: 360)
        .alert(isPresented: $confirmingForget) {
            Alert(title: Text("Forget the last network?"),
                  message: Text("The saved credential for this profile will be removed from Keychain."),
                  primaryButton: .destructive(Text("Forget"), action: model.forget),
                  secondaryButton: .cancel())
        }
    }

    private func settingsPage<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        ScrollView {
            content()
                .frame(maxWidth: .infinity, alignment: .leading)
                .textFieldStyle(RoundedBorderTextFieldStyle())
                .padding(14)
        }
    }

    private var general: some View {
        VStack(alignment: .leading, spacing: 13) {
            if #available(macOS 13, *) {
                LoginItemSettings()
            } else {
                Toggle("Launch at login", isOn: .constant(false))
                    .disabled(true)
                    .help("Requires macOS 13 or later.")
            }
            HStack {
                Text("Radio country")
                Spacer()
                Text(verbatim: model.radioCountry == "00" ? localized("World profile") : model.radioCountry)
                    .foregroundColor(.secondary)
            }
            .help("The app checks macOS Wi-Fi and uses the world profile when no country is available.")
            HStack {
                Text("Country override")
                Spacer()
                TextField("Automatic", text: $radioCountryOverride)
                    .frame(width: 90)
                    .onChange(of: radioCountryOverride) { value in
                        let letters = value.uppercased().utf8.filter { (65...90).contains($0) }
                        let code = String(decoding: letters.prefix(2), as: UTF8.self)
                        if code != value { radioCountryOverride = code }
                    }
            }
            .help("Enter the two-letter code for your location. Leave empty for automatic detection.")
            Toggle("Save passwords in Keychain", isOn: $model.rememberPassword)
            Divider()
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Last network")
                    Text(verbatim: model.savedProfile?.ssid ?? localized("No saved profile"))
                        .font(.caption).foregroundColor(.secondary)
                }
                Spacer()
                Button("Forget…") { confirmingForget = true }
                    .disabled(model.savedProfile == nil || model.operationPending)
            }
            Divider()
            Button("macOS Network Settings…", action: model.openNetworkSettings)
        }
    }

    private var radio: some View {
        VStack(alignment: .leading, spacing: 13) {
            if model.automaticPowerAvailable {
                Toggle("Automatic power limit", isOn: $model.automaticPower)
            }
            if !model.automaticPowerAvailable || !model.automaticPower {
                Stepper(localized("Power limit · %ld dBm", model.powerLimitDbm), value: $model.powerLimitDbm, in: 1...20)
            }
            if model.linked && !model.powerDiagnostic.isEmpty {
                Text(verbatim: model.powerDiagnostic)
                    .font(.caption.monospacedDigit())
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .help("Limits for the current connection. TX is the last descriptor. These are software values.")
            }
            Toggle("Allow HT40", isOn: $model.ht40)
                .disabled(!model.ht40Available)
            Toggle("Power saving", isOn: $model.powerSave)
                .disabled(!model.powerSaveAvailable)
            Toggle("Aggregate small frames", isOn: $model.amsdu)
                .disabled(!model.amsduAvailable)
            if model.advancedAvailable {
                Divider()
                Toggle("Prefer the external authenticator", isOn: $model.useAdvanced)
                Toggle("Automatic roaming", isOn: $model.automaticRoaming)
                    .help("Enables periodic scans on the next connection through the external authenticator.")
            }
        }
    }

    private var security: some View {
        VStack(alignment: .leading, spacing: 13) {
            Picker("Preferred authentication", selection: $model.securityChoice) {
                Text("Detect from network").tag(0)
                Text("WPA2-Personal").tag(1)
                if model.advancedAvailable {
                    Text("WPA3-Personal (SAE + PMF)").tag(3)
                    Text("Enterprise (802.1X)").tag(4)
                }
            }
            Toggle("Hardware CCMP for TX", isOn: $model.hardwareCCMP)
                .disabled(!model.hardwareCCMPAvailable)
            Toggle("Hardware CCMP for RX", isOn: $model.hardwareRXCCMP)
                .disabled(!model.hardwareRXCCMPAvailable)

            if model.advancedAvailable {
                GroupBox(label: Label("802.1X credentials", systemImage: "person.badge.key")) {
                    VStack(alignment: .leading, spacing: 9) {
                        Picker("EAP method", selection: $model.enterprise.method) {
                            Text("TLS").tag("TLS")
                            Text("PEAP").tag("PEAP")
                            Text("TTLS").tag("TTLS")
                        }
                        TextField("Identity", text: $model.enterprise.identity)
                        TextField("CA certificate (PEM)", text: $model.enterprise.caCertificate)
                        TextField("RADIUS server DNS name", text: $model.enterprise.serverName)
                        if model.enterprise.method == "TLS" {
                            TextField("Client certificate (PEM)", text: $model.enterprise.clientCertificate)
                            TextField("Client private key (PEM)", text: $model.enterprise.privateKey)
                        }
                    }
                    .padding(5)
                }
            }
        }
    }
}

@available(macOS 13, *)
@MainActor
private struct LoginItemSettings: View {
    @State private var status: SMAppService.Status = .notRegistered
    @State private var errorMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Toggle("Launch at login", isOn: Binding(
                get: { status == .enabled || status == .requiresApproval },
                set: setEnabled
            ))
            if status == .requiresApproval {
                Text("Allow Ath9k Connectivity in Login Items to launch it at login.")
                    .font(.caption).foregroundColor(.secondary)
                Button("Open Login Items…") { SMAppService.openSystemSettingsLoginItems() }
            }
            if let errorMessage {
                Text(verbatim: errorMessage)
                    .font(.caption).foregroundColor(.red)
            }
        }
        .onAppear(perform: refresh)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            refresh()
        }
    }

    private func refresh() {
        status = SMAppService.mainApp.status
    }

    private func setEnabled(_ enabled: Bool) {
        let item = SMAppService.mainApp
        errorMessage = nil
        do {
            if enabled {
                try item.register()
            } else {
                try item.unregister()
            }
        } catch {
            errorMessage = localized("Could not update the login item. %@", error.localizedDescription)
        }
        refresh()
    }
}
